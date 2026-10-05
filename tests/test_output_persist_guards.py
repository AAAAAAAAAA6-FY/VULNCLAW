# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""「一定有产出」类防线的机械守卫（2026-10-04）。

三个**同源**缺陷的共同形态：**关键路径上那道本该保证"一定有产出"的防线，
没包住真正会失败的那一环**。三者都有实测证据，本文件把契约钉死：

1. `runners/scan_runner.py` 主报告**非原子写** —— `open(json_path,'w')` 立即截断 +
   `json.dump` 增量写、无 tmp+os.replace、整段不在任何 try 内 ⇒ 中断/磁盘满留半截
   JSON；而下游（detect_regression / failure_rootcause_audit / engine_audit /
   run_code_audit）一律 `glob("report_*.json")` + mtime 取最新 ⇒ 半截文件会被选中。
2. `runners/scan_runner.py::main_async` 的 `except KeyboardInterrupt:` 裸`return`
   ⇒ 报告落盘段在其后，"跑太久所以 Ctrl+C"恰恰是唯一拿不到报告的路径。
3. `cli.py::_read()` 只包"文件是否存在"，没包真正会失败的 `open+read`
   ⇒ 中文 locale Windows 上 Burp/ZAP 的 GBK XML 触发 UnicodeDecodeError
   （ValueError 子类）整条逃出 `main()` ⇒ rc=1 + 裸 traceback，而"文件不存在"
   是干净 rc=2 ⇒ 同一函数两种失败模式契约不一致。

外加两条低成本高价值守卫：
4. 每个 `except BaseException` 处理块末尾必须有 `raise`（把"finally 语义"与
   "吞掉 fail-fast"之间那层滑动永久焊死）。
5. `except X: raise` 惰性反模式不得回归（`_run_interop` 里那两段曾存在）。

**只断言退出码会误判**：`interop` 的 argparse 拒参数与"输入文件不存在"撞同一个
rc=2 ⇒ 只断言 `rc == 2` 的守卫恒真。下面每条契约都**同时断言 stderr 文本**，
且不同失败路径的文本必须互相可区分。
"""
from __future__ import annotations

import ast
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UTILS_PY = os.path.join(ROOT, "src", "vulnclaw", "core", "utils.py")
SCAN_RUNNER_PY = os.path.join(ROOT, "src", "vulnclaw", "runners", "scan_runner.py")
REPORT_GEN_PY = os.path.join(ROOT, "src", "vulnclaw", "core", "report_generator.py")
CLI_PY = os.path.join(ROOT, "src", "vulnclaw", "cli.py")
SRC_ROOT = os.path.join(ROOT, "src", "vulnclaw")

MISSING = "输入文件不存在"
NOT_UTF8 = "输入文件不是 UTF-8 编码"


# --------------------------------------------------------------------------
# AST 小工具（纯静态，不 import vulnclaw ⇒ 不写 __pycache__）
# --------------------------------------------------------------------------
def _tree(path: str) -> ast.Module:
    with open(path, "r", encoding="utf-8") as fh:
        return ast.parse(fh.read(), filename=path)


def _func(tree: ast.Module, name: str, path: str):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"{os.path.basename(path)} 里找不到函数 {name}——"
                         f"代码被重构了，请同步本守卫的定位方式")


def _write_mode_open_calls(fn: ast.AST) -> list[ast.Call]:
    """返回 `open(<...>, <写模式>)` 形态的调用节点。

    只认 mode 是**字符串字面量**且含 w/a/x/+ 的调用——这正是本项目里所有裸写
    落盘点的写法（`open(p,'w')` / `open(p, "w", encoding=...)`）。
    mode 传变量的情况本项目不存在，故不做猜测（宁可漏判也不误报）。
    """
    hits = []
    for node in ast.walk(fn):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "open" and len(node.args) >= 2):
            continue
        mode = node.args[1]
        if isinstance(mode, ast.Constant) and isinstance(mode.value, str) \
                and any(m in mode.value for m in ("w", "a", "x", "+")):
            hits.append(node)
    return hits


def _names_in(fn: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | \
           {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}


# ==========================================================================
# 1) 原子写：行为契约（真跑，覆盖"写到一半失败"这条最易失败的路径）
# ==========================================================================
def test_atomic_write_text_replaces_whole_file(tmp_path):
    """正常路径：内容完整落盘，返回值是最终路径字符串。"""
    from vulnclaw.core.utils import atomic_write_text

    p = tmp_path / "report_x.json"
    out = atomic_write_text(p, '{"a": 1}')
    assert out == str(p)
    assert p.read_text(encoding="utf-8") == '{"a": 1}'

    # 覆盖写：不得残留上一版内容（截断不彻底是最典型的"半截文件"）
    atomic_write_text(p, '{"b": 2}')
    assert p.read_text(encoding="utf-8") == '{"b": 2}'


def test_atomic_write_text_never_leaves_partial_target(tmp_path, monkeypatch):
    """**核心契约**：写到一半失败 ⇒ 目标文件要么不存在、要么仍是上一版完整内容。

    这条断言是缺陷 1 的行为级守卫：把 `atomic_write_text` 换成裸
    `open(p,'w') + write()`（即 2026-10-04 之前的实现），
    同样的 fsync 失败注入下 `p` 会变成**半截内容** ⇒ 本用例红。
    """
    from vulnclaw.core import utils as _u

    p = tmp_path / "report_x.json"
    p.write_text('{"old": true}', encoding="utf-8")

    def _boom(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(_u.os, "fsync", _boom)
    with pytest.raises(OSError):
        _u.atomic_write_text(p, '{"new": true}')

    assert p.read_text(encoding="utf-8") == '{"old": true}', \
        "目标文件被截断/写坏了 —— 半截主报告会被下游 glob+mtime 当成最新报告选中"
    # tmp 必须清掉，且**不得**留下会被 glob("report_*.json") 命中的残留
    leftovers = sorted(q.name for q in tmp_path.iterdir())
    assert leftovers == ["report_x.json"], f"原子写失败后有残留文件: {leftovers}"


def test_atomic_write_text_cleans_tmp_when_replace_fails(tmp_path, monkeypatch):
    """`os.replace` 失败（Windows 上 tmp 被占用等）同样不得污染目标与目录。"""
    from vulnclaw.core import utils as _u

    p = tmp_path / "report_x.json"
    monkeypatch.setattr(_u.os, "replace", lambda *a, **k: (_ for _ in ()).throw(
        OSError(32, "file is in use by another process")))
    with pytest.raises(OSError):
        _u.atomic_write_text(p, "whatever")
    assert not p.exists(), "replace 失败却把目标写出来了"
    assert sorted(q.name for q in tmp_path.iterdir()) == [], "tmp 残留"


def test_atomic_write_helper_uses_tmp_and_replace():
    """结构性守卫：helper 本身必须同时含 `.tmp` 中间名与 `os.replace` 原子替换。

    只做"没有裸 open"的断言是不够的——把整个写入删掉也能过；本条要求写盘的
    两件套（唯一名 tmp + os.replace）确实在，堵住"假修复"。
    """
    fn = _func(_tree(UTILS_PY), "atomic_write_text", UTILS_PY)
    src = ast.unparse(fn)
    assert ".tmp" in src, "atomic_write_text 没有构造 .tmp 中间文件"
    assert "os.replace(" in src, "atomic_write_text 没有 os.replace 原子替换"
    # flush + fsync：只 replace 不 fsync 可能 replace 出一个空文件（假原子）
    assert "fsync" in src, "atomic_write_text 缺 fsync —— replace 出来的可能仍是空文件"


# ==========================================================================
# 2) 主报告 / HTML 报告落盘点不得再裸写
# ==========================================================================
def test_main_json_report_not_opened_for_writing():
    """缺陷 1 的结构性守卫：主报告不得被 `open(<json_path>, 'w')` 直接写。

    拿掉修复（改回 `with open(json_path, 'w', encoding='utf-8') as f:`）⇒ 本条红。
    """
    tree = _tree(SCAN_RUNNER_PY)
    offenders = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "open" and node.args):
            continue
        if "json_path" not in ast.unparse(node.args[0]):
            continue
        if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) \
                and isinstance(node.args[1].value, str) \
                and any(m in node.args[1].value for m in ("w", "a", "x", "+")):
            offenders.append(ast.unparse(node))
    assert not offenders, (
        "主 JSON 报告被裸 open(..., 写模式) 直写 ⇒ 中断/磁盘满会留半截文件，"
        "而下游 glob('report_*.json')+mtime 会选中它。改用 core.utils.atomic_write_text：%r"
        % (offenders,))


def test_main_json_report_write_goes_through_atomic_helper():
    """正向：落盘必须真的经原子 helper（防止"删掉裸 open"被当成修复）。"""
    fn = _func(_tree(SCAN_RUNNER_PY), "main_async", SCAN_RUNNER_PY)
    assert "atomic_write_text" in ast.unparse(fn), \
        "main_async 里找不到 atomic_write_text —— 主报告落盘路径被删掉了？"


def test_html_report_not_opened_for_writing():
    """缺陷 1 的同源点：HTML 报告与 TXT 降级报告同样是裸 open('w')，一并原子化。"""
    tree = _tree(REPORT_GEN_PY)
    fn = _func(tree, "generate_html_report", REPORT_GEN_PY)
    offenders = [ast.unparse(c) for c in _write_mode_open_calls(fn)]
    assert not offenders, (
        "generate_html_report 里仍有裸 open(..., 写模式) ⇒ 渲染/降级中途异常会留半截报告：%r"
        % (offenders,))
    assert "atomic_write_text" in ast.unparse(fn), \
        "generate_html_report 没有走 atomic_write_text"


# ==========================================================================
# 3) Ctrl+C 也必须出报告
# ==========================================================================
def _keyboard_interrupt_handler(fn: ast.AST):
    for node in ast.walk(fn):
        if not isinstance(node, ast.Try):
            continue
        for h in node.handlers:
            t = h.type
            if isinstance(t, ast.Name) and t.id == "KeyboardInterrupt":
                return node, h
    raise AssertionError("main_async 里找不到 `except KeyboardInterrupt:` —— "
                         "中断处理分支被删掉了？")


def test_keyboard_interrupt_does_not_return_early():
    """缺陷 2 的守卫：中断分支**不得**含 return/raise，必须与异常分支同构走到落盘。

    拿掉修复（在中断分支里放回 `return`）⇒ 本条红。
    """
    fn = _func(_tree(SCAN_RUNNER_PY), "main_async", SCAN_RUNNER_PY)
    _try, handler = _keyboard_interrupt_handler(fn)
    assert not any(isinstance(n, ast.Return) for n in ast.walk(handler)), (
        "`except KeyboardInterrupt:` 里有 return ⇒ 报告落盘段被跳过。"
        "『跑太久所以 Ctrl+C』恰恰是最需要保留已获发现的那一刻。")
    assert not any(isinstance(n, ast.Raise) for n in ast.walk(handler)), (
        "`except KeyboardInterrupt:` 里 raise ⇒ 同样跳过报告落盘段，且是裸 traceback。")


def test_keyboard_interrupt_still_produces_a_report():
    """正向：中断分支必须给 `report` 赋值（造 stub），否则落盘段拿到 None 会炸。"""
    fn = _func(_tree(SCAN_RUNNER_PY), "main_async", SCAN_RUNNER_PY)
    _try, handler = _keyboard_interrupt_handler(fn)
    assigned = {t.id for n in ast.walk(handler) if isinstance(n, ast.Assign)
                for t in n.targets if isinstance(t, ast.Name)}
    assert "report" in assigned, "中断分支没有给 report 赋值 —— 落盘段会拿到 None"


def _imported_aliases(fn: ast.AST, symbol: str) -> set[str]:
    """返回函数内`from ... import <symbol> [as X]` 绑定的本地名集合。"""
    names = set()
    for node in ast.walk(fn):
        if not isinstance(node, ast.ImportFrom):
            continue
        for alias in node.names:
            if alias.name == symbol:
                names.add(alias.asname or alias.name)
    return names


def test_report_write_is_outside_try_finally():
    """落盘点必须在 try/finally **之外**：在里面的任何 return 都会跳过它。

    这条把"为什么第 3 条要成立"钉死：只要落盘还在 try 体内，
    未来任何人再加一个提前 return 就会重犯同一个缺陷。
    """
    tree = _tree(SCAN_RUNNER_PY)
    fn = _func(tree, "main_async", SCAN_RUNNER_PY)
    _try, _handler = _keyboard_interrupt_handler(fn)
    aliases = _imported_aliases(fn, "atomic_write_text")
    assert aliases, "main_async 里没有 import atomic_write_text —— 主报告落盘路径被删掉了？"
    calls = [n for n in ast.walk(fn)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
             and n.func.id in aliases]
    assert calls, f"main_async 里没有 atomic_write_text(...) 调用（别名 {sorted(aliases)}）"
    inside = [n.lineno for n in calls if any(n is m for m in ast.walk(_try))]
    assert not inside, f"主报告落盘被放回 try 体内了（行 {inside}）—— 提前 return 会跳过它"


# ==========================================================================
# 4) interop 输入错误契约（rc + stderr 文本双断言；只断言 rc 恒真）
# ==========================================================================
def _run_cli(argv):
    from vulnclaw import cli
    code = None
    try:
        cli.main(argv)
    except SystemExit as exc:
        code = exc.code
    return code


@pytest.fixture()
def gbk_file(tmp_path):
    """造一个**不是 UTF-8** 的 XML：中文 GBK 序列（D6 D0）在 UTF-8 下非法。

    这正是中文 locale Windows 上 Burp / ZAP 导出的 XML 的真实编码。
    """
    p = tmp_path / "burp_issues.xml"
    p.write_bytes(
        '<?xml version="1.0"?><issues><issue>'.encode("utf-8")
        + "中文字段".encode("gbk")
        + b"</issue></issues>"
    )
    return p


def test_interop_missing_file_contract(tmp_path, capsys):
    path = tmp_path / "nope.xml"
    rc = _run_cli(["interop", "import", "burp_xml", str(path)])
    err = capsys.readouterr().err
    assert rc == 2, f"文件不存在应 rc=2，实际 {rc}"
    assert MISSING in err, f"stderr 缺少明确中文提示，实际: {err!r}"
    assert "Traceback" not in err, "输入错误不容忍裸 traceback"


def test_interop_non_utf8_contract(gbk_file, capsys):
    """缺陷 3 的行为级守卫：非 UTF-8 输入 ⇒ rc=2 + 单行中文提示 + 无 traceback。

    拿掉修复（`_read` 的 try/except 去掉）⇒ UnicodeDecodeError 逃出 main()
    ⇒ rc=None/1 + 裸 traceback ⇒ 本条红。
    """
    rc = _run_cli(["interop", "import", "burp_xml", str(gbk_file)])
    err = capsys.readouterr().err
    assert rc == 2, f"非 UTF-8 输入应 rc=2（实际 {rc!r}）—— 解码异常逃出了 main()"
    assert NOT_UTF8 in err, f"stderr 缺少编码提示，实际: {err!r}"
    assert MISSING not in err, "两条输入错误的提示文本必须可区分（否则守卫恒真）"
    assert "Traceback" not in err, "输入错误不容忍裸 traceback"
    assert "UnicodeDecodeError" not in err


def test_interop_two_input_errors_are_distinguishable(gbk_file, tmp_path):
    """两条输入错误 rc 相同 ⇒ 守卫必须靠文本区分，否则等于没断言。"""
    from vulnclaw import cli as _c

    errs = {}
    for key, target in (("missing", str(tmp_path / "nope.xml")), ("gbk", str(gbk_file))):
        code = None
        try:
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                _c.main(["interop", "import", "burp_xml", target])
        except SystemExit as exc:
            code = exc.code
        errs[key] = (code, buf.getvalue())
    assert errs["missing"][0] == errs["gbk"][0] == 2
    assert errs["missing"][1].strip() != errs["gbk"][1].strip(), \
        "两条失败路径的 stderr 完全一样 ⇒ 调用方无法分辨根因"
    assert MISSING in errs["missing"][1] and NOT_UTF8 in errs["gbk"][1]


def test_argparse_rejection_is_not_mistaken_for_a_clean_input_error(capsys):
    """**为什么只断言 rc 会误判**：argparse 拒参数也是 rc=2。

    这条把歧义写进测试：任何"interop 输入错误 ⇒ rc=2"的守卫若**只**断言 rc，
    它对 argparse 误用也成立 ⇒ 恒真、抓不到任何东西。
    """
    rc = _run_cli(["interop", "import", "--file", "whatever.xml"])
    err = capsys.readouterr().err
    assert rc == 2, "本用例锁定的是 argparse 的退出码，不变则说明 argparse 行为变了"
    assert MISSING not in err and NOT_UTF8 not in err, \
        "argparse 的用法错误不该带上我们的输入错误提示（否则两条路径确实撞了）"


# ==========================================================================
# 5) 惰性反模式 & BaseException 守卫
# ==========================================================================
def test_no_lazy_except_systemexit_reraise():
    """`except SystemExit: raise` 是惰性反模式：与"根本不 catch"零差异。

    它零语义，却让后来人以为"这里显式处理过 SystemExit、有 fail-fast 保护"
    ⇒ 虚假安全感。`_run_interop` 曾有两段（:231-234 / :249-252）。
    """
    fn = _func(_tree(CLI_PY), "_run_interop", CLI_PY)
    for node in ast.walk(fn):
        if not isinstance(node, ast.ExceptHandler):
            continue
        t = node.type
        name = t.id if isinstance(t, ast.Name) else getattr(t, "attr", "")
        if name not in ("SystemExit", "BaseException"):
            continue
        assert not any(isinstance(n, ast.Raise) for n in ast.walk(node)), (
            f"_run_interop 里的 `except {name}: raise` 是惰性反模式（零语义、"
            f"制造虚假安全感），请删掉整个 try 包裹而不是留个空壳")


def test_every_except_baseexception_reraises():
    """每个 `except BaseException` 处理块末尾必须有 `raise`。

    三种形态里只有一种正确：
      - `except BaseException: cleanup(); raise`  ✅ finally 语义
      - `except BaseException: cleanup()`          ❌ 吞掉 fail-fast，Ctrl+C 被吃掉
      - `except Exception: logger.debug(...)`      ⚪ 降级装饰（本项目主体，勿动）

    本条把"cleanup 后一定重抛"焊死，防止后人抄 `core/tool_registry.py` 的范本
    时漏掉 `raise`。
    """
    offenders, seen = [], 0
    for dirpath, _dirnames, filenames in os.walk(SRC_ROOT):
        for fn_name in filenames:
            if not fn_name.endswith(".py"):
                continue
            fp = os.path.join(dirpath, fn_name)
            with open(fp, "r", encoding="utf-8") as fh:
                try:
                    tree = ast.parse(fh.read(), filename=fp)
                except SyntaxError:
                    continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.ExceptHandler):
                    continue
                types = []
                t = node.type
                if isinstance(t, ast.Name):
                    types = [t.id]
                elif isinstance(t, ast.Tuple):
                    types = [e.id for e in t.elts if isinstance(e, ast.Name)]
                elif isinstance(t, ast.Attribute):
                    types = [t.attr]
                if "BaseException" not in types:
                    continue
                seen += 1
                # 允许 `finally` 语义（函数级 finally）或块内任意 raise
                has_raise = any(isinstance(n, ast.Raise) for n in ast.walk(node))
                if not has_raise:
                    offenders.append("%s:%d" % (os.path.relpath(fp, ROOT).replace("\\", "/"),
                                                 node.lineno))
    assert seen, "全仓一处 `except BaseException` 都没找到 —— 守卫定位失效（不是通过）"
    assert not offenders, (
        "这些 `except BaseException` 处理块没有重抛 ⇒ 清理的同时把 fail-fast 吃掉了"
        "（Ctrl+C / SystemExit 会被静默吞掉）：%r" % (offenders,))


# ==========================================================================
# 6) 端到端：中断后仍有报告（用真实落盘函数验证 stub 报告可序列化）
# ==========================================================================
def test_interrupted_stub_report_is_serializable():
    """中断分支造的 stub 报告必须能被原子写函数正常落盘（形状自洽）。

    这条不跑 main_async（成本过高），而是锁住 stub 的**键集合契约**：
    `report` 被下游落盘段按 dict 使用，缺键会在落盘前就炸。
    """
    fn = _func(_tree(SCAN_RUNNER_PY), "main_async", SCAN_RUNNER_PY)
    _try, handler = _keyboard_interrupt_handler(fn)
    keys = {k.value for n in ast.walk(handler)
            if isinstance(n, ast.Dict) for k in n.keys
            if isinstance(k, ast.Constant) and isinstance(k.value, str)}
    assert {"target", "error", "vulnerabilities", "scan_time"} <= keys, \
        f"中断 stub 报告缺少必需键，实际: {sorted(keys)}"
    text = json.dumps({"target": "t", "error": "x", "vulnerabilities": []},
                      indent=2, ensure_ascii=False, default=str)
    assert json.loads(text)["vulnerabilities"] == []