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
   ⇒ 中文 locale Windows 上外部扫描器导出的 GBK XML 触发 UnicodeDecodeError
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


# ---------------------------------------------------------------- 阶段闭包
def _reachable_phase_fns(tree, root_name="main_async"):
    """返回 `root_name` 及其**实际调用**的模块级函数（传递闭包，按名解析）。

    2026-10-26：main_async 拆成阶段函数后，计时器埋点/落盘/挂载都搬进了阶段函数。
    守卫的意图是「接线存在」，不是「字面写在 main_async 体内」⇒ 用可达闭包定位。
    只沿**模块级函数**的调用边展开（不猜方法调用），找不到就是找不到 ⇒ 不会假绿。
    """
    defs = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs[n.name] = n
    if root_name not in defs:
        return []
    seen, stack = {root_name}, [root_name]
    while stack:
        cur = stack.pop()
        for c in ast.walk(defs[cur]):
            if (isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                    and c.func.id in defs and c.func.id not in seen):
                seen.add(c.func.id)
                stack.append(c.func.id)
    return [defs[k] for k in defs if k in seen]


def _fns_with_root(tree, root_name="main_async"):
    """闭包内所有函数节点（供 `ast.walk` 逐个扫）。"""
    return _reachable_phase_fns(tree, root_name)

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
    # 2026-10-26：扫描范围 = main_async + 它实际调用的阶段函数（闭包）。
    # 落盘搬进了 _phase_persist_json，但「必须经原子 helper」这条**不变**。
    fns = _fns_with_root(_tree(SCAN_RUNNER_PY))
    assert fns, "找不到 main_async（函数改名？守卫需同步）"
    assert any("atomic_write_text" in ast.unparse(f) for f in fns), \
        "main_async（含阶段函数）里找不到 atomic_write_text —— 主报告落盘路径被删掉了？"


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
    # 2026-10-26：落盘已搬进 _phase_persist_json ⇒ 在闭包里找别名与调用。
    # 断言「不得被 try 包住」的口径不变：闭包里任何一处落盘若落回 try 体内 ⇒ 红。
    fns = _fns_with_root(tree)
    aliases = set()
    for f in fns:
        aliases |= _imported_aliases(f, "atomic_write_text")
    assert aliases, "main_async（含阶段函数）里没有 import atomic_write_text —— 主报告落盘路径被删掉了？"
    calls = [n for f in fns for n in ast.walk(f)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
             and n.func.id in aliases]
    assert calls, f"main_async（含阶段函数）里没有 atomic_write_text(...) 调用（别名 {sorted(aliases)}）"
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

    这正是中文 locale Windows 上外部扫描器导出的 XML 的真实编码。
    """
    p = tmp_path / "issues.xml"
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


# ==========================================================================
# 7) 审计脚本的「报告消费」契约（2026-10-05）
#
# 同源缺陷：归档轮转（`core/utils.py::_roll_runtime`）把冷 `report_*` **全量**收进
# `reports/reports_archive.zip`（活文件保护窗口默认 1h），而消费方才发现自己只
# glob 了**活目录**。实测：`live_report_json=0` / `archived_report_json=13`。
#
#   F-001  `engine_audit.load_recent_hits` 只读活目录 ⇒ 命中列全 0、KEEP 恒 0
#   F-002  `engine_audit` 的引擎集合用 AST 口径（96）而非 `ENGINE_REGISTRY`（87），
#          且命中数按 finding 的 engine 字段（注册名）统计 ⇒ 那 6 个永远 join 不上
#   F-003  `failure_rootcause_audit._load` 静默 `return []` ⇒ 读不到 == "无异常 + exit 0"；
#          且 `_latest_report` 用 `*.json` 会把 `coverage.json` 当扫描报告选中
#
# 这一节用 importlib **按路径加载脚本模块本身**（`scripts/` 不是包）；
# 不 import vulnclaw 的模块（除 F-002 那条必须比对注册表），避免额外 __pycache__。
# ==========================================================================
SCRIPTS_DIR = os.path.join(ROOT, "scripts")
ENGINE_AUDIT_PY = os.path.join(SCRIPTS_DIR, "engine_audit.py")
ROOTCAUSE_PY = os.path.join(SCRIPTS_DIR, "failure_rootcause_audit.py")


def _load_script(path: str, name: str):
    """按路径加载 `scripts/*.py`（它不是包，import 语句用不了）。"""
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_rootcause_audit_ignores_non_report_json(tmp_path, monkeypatch):
    """「最新报告」必须只认 `report_*.json`。

    归档后活目录只剩 `coverage.json` / `needs_review_*.json` 等**非报告** JSON，
    用 `*.json` 会把它们当成扫描报告选中 ⇒ 统计一份根本不是报告的产物。
    """
    mod = _load_script(ROOTCAUSE_PY, "fra_glob_guard")
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "coverage.json").write_text("{}", encoding="utf-8")
    (reports / "needs_review_x.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr(mod, "REPORTS", reports)
    assert mod._latest_report() is None, (
        "coverage.json 之类非报告 JSON 被当成扫描报告选中了 —— "
        "glob 必须收窄到 report_*.json")


def test_rootcause_audit_load_fails_loudly(tmp_path, monkeypatch, capsys):
    """读不到报告必须**响亮失败**，不能静默成 `FINDINGS=0` + exit 0。"""
    import sys

    mod = _load_script(ROOTCAUSE_PY, "fra_loud_guard")
    missing = tmp_path / "nope.json"
    with pytest.raises(Exception):
        mod._load(str(missing))
    monkeypatch.setattr(sys, "argv", ["failure_rootcause_audit.py",
                                      "--report", str(missing)])
    rc = mod.main()
    out = capsys.readouterr().out
    assert rc != 0, "读不到报告却返回 0 ⇒ 与『报告里 0 条 finding』不可区分"
    assert "LOAD_FAILED" in out, f"缺少 LOAD_FAILED 标识，实际输出: {out!r}"


def test_engine_audit_reads_archived_reports(tmp_path, monkeypatch):
    """归档 zip 里的 `report_*.json` 也必须被统计（否则命中列恒 0、KEEP 恒 0）。"""
    import zipfile

    mod = _load_script(ENGINE_AUDIT_PY, "ea_archive_guard")
    fake_root = tmp_path / "proj"
    reports = fake_root / "_runtime_cache" / "reports"
    reports.mkdir(parents=True)
    payload = {"vulnerabilities": [{"engine": "xss_scanner"},
                                   {"engine": "xss_scanner"},
                                   {"engine": "sqli_scanner"}]}
    with zipfile.ZipFile(reports / "reports_archive.zip", "w") as z:
        z.writestr("report_t_20261004_123436_111.json", json.dumps(payload))
        # 重复归档变体（同名加 `<epoch>_` 前缀）——不得被当成第二份报告
        z.writestr("1791088476_report_t_20261004_123436_111.json",
                   json.dumps(payload))
    monkeypatch.setattr(mod, "ROOT", fake_root)
    hits, labels = mod.load_recent_hits(3)
    assert hits.get("xss_scanner") == 2, f"归档报告未被统计，hits={hits}"
    assert len(labels) == 1, f"同一份报告的重复归档变体被重复计入: {labels}"
    assert labels[0].endswith("(archived)"), f"归档来源未标注: {labels}"


def test_engine_audit_reads_rolled_archives(tmp_path, monkeypatch):
    """滚动归档 `reports_archive.<n>.zip` 也必须读。

    2026-10-05 **外部交叉验证**提出、已核实：`core/utils.py::_roll_if_oversize`
    在归档超限时会把 `reports_archive.zip` 轮转成带编号文件
    （`utils.py:1693` 用 `glob("%s.*.zip" % stem)` 收拾），只读第一个会漏掉更早的报告。
    """
    import zipfile

    mod = _load_script(ENGINE_AUDIT_PY, "ea_rolled_guard")
    fake_root = tmp_path / "proj"
    reports = fake_root / "_runtime_cache" / "reports"
    reports.mkdir(parents=True)
    with zipfile.ZipFile(reports / "reports_archive.1.zip", "w") as z:
        z.writestr("report_t_20261001_010101_1.json",
                   json.dumps({"vulnerabilities": [{"engine": "rolled_only"}]}))
    monkeypatch.setattr(mod, "ROOT", fake_root)
    hits, labels = mod.load_recent_hits(3)
    assert hits.get("rolled_only") == 1, f"滚动归档未被读取: hits={hits} labels={labels}"


def test_engine_audit_surfaces_unreadable_archive(tmp_path, monkeypatch):
    """归档**读不出来必须可见**，不得静默等同"归档里没有报告"。

    2026-10-05 **外部交叉验证**指出这是修复自身引入的静默失败（`except: pass`），
    与本项目静默失败家族同型 ⇒ 必须留下可见痕迹。
    """
    mod = _load_script(ENGINE_AUDIT_PY, "ea_warn_guard")
    fake_root = tmp_path / "proj"
    reports = fake_root / "_runtime_cache" / "reports"
    reports.mkdir(parents=True)
    (reports / "reports_archive.zip").write_bytes(b"this is not a zip file")
    monkeypatch.setattr(mod, "ROOT", fake_root)
    _hits, labels = mod.load_recent_hits(3)
    assert any("ARCHIVE_UNREADABLE" in x for x in labels), (
        "损坏的归档被静默吞掉 ⇒ 与『归档里没有报告』不可区分: "
        f"labels={labels}")


def test_engine_audit_engine_set_matches_registry():
    """引擎集合必须等于 `ENGINE_REGISTRY`（MEMORY 铁律 13）。

    AST 口径（`iter_engine_classes`）会混入 `BaseEngine` / `CaseInsensitiveDict` /
    `Playbook` / `_ProbeEngine` 等**非引擎实体**，并把 6 个注册引擎记成类名
    （`api_version` ↔ `APIVersionEngine` 等）⇒ 实测 96 vs 注册表 87。
    """
    from vulnclaw.engines import ENGINE_REGISTRY

    mod = _load_script(ENGINE_AUDIT_PY, "ea_registry_guard")
    engines, dropped, _registry_only = mod.select_engines(mod.iter_engine_classes())
    names = {str(e["name"]) for e in engines}
    assert names == set(ENGINE_REGISTRY), (
        "审计报告的引擎集合偏离 ENGINE_REGISTRY：多出 %r，缺少 %r"
        % (sorted(names - set(ENGINE_REGISTRY))[:8],
           sorted(set(ENGINE_REGISTRY) - names)[:8]))
    assert dropped, (
        "AST 口径本应剔除若干非引擎实体，实际一个都没剔除 —— "
        "守卫定位可能失效（不是通过）")


def test_rootcause_audit_reads_vulnerabilities_key(tmp_path, monkeypatch, capsys):
    """真实扫描报告把 finding 列表写在 `vulnerabilities` 下 —— 必须能读出来。

    2026-10-05 **外部交叉验证**发现（已实测复现）：`_load` 原先只认
    `findings` / `results`，而扫描器主报告用的是 `vulnerabilities`
    ⇒ 一份含 **117 条** finding 的真实报告被读成 **0 条**，仍输出
    `FINDINGS=0` + exit 0。即：把"文件读不到"改成响亮失败**并没有**堵住
    主路径的静默零（铁律 12：只修第一处＝假闭环）。
    """
    import sys

    mod = _load_script(ROOTCAUSE_PY, "fra_vulnkey_guard")
    p = tmp_path / "report_x.json"
    p.write_text(json.dumps({
        "target": "t",
        "vulnerabilities": [
            {"severity": "High", "type": "sqli", "url": "http://a/1"},
            {"severity": "Low", "type": "xss", "url": "http://a/2"},
        ],
    }), encoding="utf-8")
    assert len(mod._load(str(p))) == 2, (
        "报告用 `vulnerabilities` 键时被读成 0 条 ⇒ 主路径静默零"
        "（实测真实报告 117 条被读成 0）")
    monkeypatch.setattr(sys, "argv",
                        ["failure_rootcause_audit.py", "--report", str(p)])
    rc = mod.main()
    out = capsys.readouterr().out
    assert rc == 0, f"合法报告不应非零退出，实际 {rc}"
    assert "FINDINGS=2" in out, f"真实报告应报 2 条 finding，实际输出: {out!r}"


def test_report_archive_helpers_find_rolled_and_reject_paths(tmp_path):
    """共享归档 helper：滚动归档要列全、条目要能读、**必须拒绝路径片段**。

    这三个 helper（`core/utils.py`）是 dashboard / MCP / 审计脚本的共用查找面
    —— 同一语义只能有一处实现（铁律 12）。
    """
    import zipfile

    from vulnclaw.core.utils import (iter_report_archives,
                                     list_archived_report_names,
                                     read_archived_report_text)

    d = tmp_path / "reports"
    d.mkdir()
    with zipfile.ZipFile(d / "reports_archive.2.zip", "w") as z:
        z.writestr("report_t_20261001_000000_1.json",
                   json.dumps({"vulnerabilities": [{"a": 1}]}))
    with zipfile.ZipFile(d / "reports_archive.zip", "w") as z:
        z.writestr("report_t_20261002_000000_2.json",
                   json.dumps({"vulnerabilities": [{"b": 2}]}))

    assert len(iter_report_archives(d)) == 2, "滚动归档没被列全（reports_archive.<n>.zip）"
    names = list_archived_report_names(d)
    assert len(names) == 2, f"归档条目没列全: {names}"
    text = read_archived_report_text(d, names[0])
    assert text and json.loads(text)["vulnerabilities"], "归档条目读不出来"
    # 只接受裸条目名 ⇒ 否则退化成"任意读 zip 成员"。
    # ⚠️ 断言必须**有判别力**：只断言 `None` 会被"该成员本来就不存在"蒙混过关
    # （变异验证实测 SURVIVED）。故在 zip 里**真的放一个带斜杠的成员**——
    # 一旦防护被去掉，它就会被读出来 ⇒ 断言才会红。
    with zipfile.ZipFile(d / "reports_archive.2.zip", "a") as z:
        z.writestr("sub/inner.json", json.dumps({"vulnerabilities": [{"c": 3}]}))
    assert read_archived_report_text(d, "sub/inner.json") is None, (
        "带路径片段的条目名被接受了 ⇒ 退化成任意读 zip 成员")
    assert read_archived_report_text(d, "../" + names[0]) is None


def test_governance_probe_classifies_missing_dependency_as_unexecutable():
    """探针必须把"能启动但缺依赖"的脚本入口判成 UNEXECUTABLE。

    2026-10-05：`_BAD_MARKERS` 原先漏了 `No module named` / traceback ⇒
    一个因缺依赖而必然失败的脚本包装入口会被判成 **EXECUTABLE**（假阳性）。
    机制来自诊断报告 `SCANNER_DIAGNOSIS_20261005.md` 的 P0-1，经复核实为真。

    ⚠️ 这条守卫**同时**断言"正常用法提示必须判 EXECUTABLE" —— 防止有人照该报告
    的建议改成 `rc == 0`（`-h` 在多数 CLI 上返回 1/2，那会把**大量能正常跑的工具
    误杀**，比假阳性更糟：会让人去补一个本来好好的工具）。
    """
    mod = _load_script(os.path.join(SCRIPTS_DIR, "tool_governance_audit.py"),
                       "tga_probe_guard")
    for blob in (
        "C:\\Python\\python.exe: No module named sqlmap",
        # ⚠️ 这条**必须只含 traceback 这一个特征串**：早先的写法里同时带了
        # `ImportError`，于是删掉 traceback 特征串后守卫仍绿（变异验证实测 SURVIVED）。
        # 每条用例都要能**单独**证明对应特征串在起作用。
        'Traceback (most recent call last):\n  File "x.py", line 3\nValueError: boom',
        "ImportError: cannot import name 'x'",
        "python: can't open file 'x.py': [Errno 2] No such file or directory",
        "",
    ):
        assert mod._classify_probe(blob) == "UNEXECUTABLE", f"未识别为不可用: {blob!r}"
    for blob in ("Usage: sqlmap [options]", "Usage of fff.exe:",
                 "___\n       __H__\n ___ ___[)]_____"):
        assert mod._classify_probe(blob) == "EXECUTABLE", f"误杀正常输出: {blob!r}"


def test_engine_audit_engine_selection_wired_in_main():
    """`main()` 必须真的**走**注册表口径，而不只是"存在一个正确的辅助函数"。

    变异验证教训（2026-10-05 实测）：只断言 `select_engines()` 的语义时，把 `main`
    里的调用点退回 `iter_engine_classes()`（即 `engines, dropped, only = iter_engine_classes(), [], []`）
    **守卫仍然全绿（SURVIVED）** —— 守住了实现，没守住**接线**，属"覆盖错觉"。
    故补这条 AST 接线断言，与上面的语义断言**成对**才构成完整防线。
    """
    tree = _tree(ENGINE_AUDIT_PY)
    fn = _func(tree, "main", ENGINE_AUDIT_PY)
    wired = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.Assign):
            continue
        # ⚠️ 目标是**元组解包**（`engines, dropped, only = select_engines(...)`），
        # 不是裸 Name —— 只匹配 ast.Name 会让本守卫在干净代码上恒红（实测踩过）。
        names: list[str] = []
        for t in node.targets:
            if isinstance(t, ast.Name):
                names.append(t.id)
            elif isinstance(t, (ast.Tuple, ast.List)):
                names.extend(e.id for e in t.elts if isinstance(e, ast.Name))
        if "engines" not in names:
            continue
        if isinstance(node.value, ast.Call):
            f = node.value.func
            wired.append(f.id if isinstance(f, ast.Name)
                         else getattr(f, "attr", "<expr>"))
    assert "select_engines" in wired, (
        "main() 里 `engines` 不是经 select_engines() 赋值的 ⇒ 引擎集合又回到 AST 口径"
        f"（实际调用: {wired!r}）")

# ==========================================================================
# 8) report 阶段超时 ⇒ _phase_v100_scan 不得向下游透传 None（2026-10-30）
# ==========================================================================
# 实测事故：第 6 次 8791 扫描 report 阶段超时 900s，SH17.1 语义让
# V100Orchestrator.run() 返回 None ⇒ _phase_v100_scan 原样透传 ⇒
# _phase_persist_json 写出 4 字节 "null" 主报告 + HTML/降级报告全炸
# （'NoneType' object has no attribute 'get'），整轮 findings 全丢。
# 修复契约：_phase_v100_scan 收到非 dict 时必须自造 error stub（与
# except KeyboardInterrupt/except 分支同构），让下游永远拿到可落盘的 dict。
class _FakeTimer:
    """_ptimer 最小桩：_phase_v100_scan 只调 add_duration。"""
    def add_duration(self, *_a, **_k):
        pass


def test_v100_phase_none_return_becomes_stub_report():
    """run_v100_scan 返回 None（report 阶段超时）⇒ _phase_v100_scan 返回 stub dict。"""
    import asyncio
    from types import SimpleNamespace

    from vulnclaw.runners import scan_runner as sr

    async def _fake_none(*a, **k):
        return None

    orig = sr.run_v100_scan
    sr.run_v100_scan = _fake_none
    try:
        args = SimpleNamespace(dag=False, max_tasks=10, initial_qps=5,
                               resume_scan=False, profile="fast", adaptive=False,
                               deep=False, dangerous=False)
        report = asyncio.run(sr._phase_v100_scan(args, "http://t", None, _FakeTimer()))
    finally:
        sr.run_v100_scan = orig
    assert isinstance(report, dict), (
        f"report 阶段超时（SH17.1 返回 None）被原样透传 ⇒ 落盘段拿 None 会炸出 4B null 报告，"
        f"实际返回: {type(report).__name__}")
    assert report.get("vulnerabilities") == []
    assert "error" in report