# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLI flag 兼容性 / 新默认值 —— **纯解析层**断言，绝不执行扫描。

## 为什么是"解析层"而不是跑命令

```
src/vulnclaw/cli.py:857   parser = argparse.ArgumentParser(prog="vulnclaw", ...)
src/vulnclaw/cli.py:865   scan_parser = subparsers.add_parser("scan", ...)
src/vulnclaw/cli.py:1559  args = parser.parse_args(argv)      # ← 本文件在这里"截断"
src/vulnclaw/cli.py:1562  if args.command == "scan":          # ← 从这里开始才是扫描
src/vulnclaw/cli.py:42-46 _run_scan_main -> vulnclaw.scan_main.main()   # 真扫描
```

`cli.py` 把解析器**内联建在 `main()` 里**（没有 `_build_parser()` / `build_parser()`
这种可复用入口 —— 全仓 `grep "def .*parser"` 只命中 `cli.py:857` 那一处
`argparse.ArgumentParser(` 构造），所以不能用"import 一个函数拿 parser"的常规做法。

因此本文件的做法是：**monkeypatch `argparse.ArgumentParser.parse_args`**，
在 `main()` 走到 `cli.py:1559` 的瞬间把 `self`（= 已完整构建好的解析器）捕获下来，
并立刻抛异常中断 —— `cli.py:1562` 之后的分发、`_authz_scan_gate`、`_run_scan_main`
一行都到不了。捕获后**立刻 undo**，再用真 `parse_args` 在同一个解析器上做
`["scan", "-t", ...]` 的解析，只取值、不执行。

双保险（`test_capture_never_dispatches`）：捕获期间把 `_run_scan_main` 与
`_authz_scan_gate` 换成会记账的哨兵，断言**一次都没被调用** —— 这是"没有扫描"
的可执行证据，而不是口头承诺。

## 断言覆盖（对应任务的 5 条）

1. 兼容旗标 dest 不变：`--dag` / `--deep(--deep-recon)` / `--cookie` /
   `--instruction` / `--instruction-file` / `--report-detail`（`cli.py:911-1045`）。
2. `--adaptive` 新默认：不传 = `True`（`cli.py:897-909`，`default=True` + `--no-adaptive`
   为 `store_false`）。
3. 新名等价：`--mode dag` ⇒ `mode == "dag"` 且 `dag is False`（`cli.py:916-921`）；
   `--deep-recon` 与 `--deep` 同 dest（`cli.py:929-934`）。
4. `--auth` 三种写法（`@文件` / 含 `=` 的 Cookie 串 / 其余内联指令）都只落到
   `args.auth` 字符串，解析层不分类、不发请求（`cli.py:1027-1031`）。
5. `--report` 与 `--report-detail` 同 dest `report_detail`（`cli.py:997-1003`）。

目标 `TARGET` 用 `http://127.0.0.1:1` —— 只占位，任何分支都不会去连它。
"""
from __future__ import annotations

import argparse

import pytest

# 只占位：不传真的可路由目标，万一有分支漏出去也连不上
TARGET = "http://127.0.0.1:1"


class ParseCaptured(Exception):
    """在 `parse_args` 处中断 `main()`，把已构建好的解析器带出来。"""


def _never_call(name: str, hits: list):
    """分发分支哨兵：真被调用就记账（并且炸），用于证明"没有扫描"。"""

    def _boom(*_args, **_kwargs):
        hits.append(name)
        raise AssertionError(
            "禁止执行扫描：{} 被调用了（说明走到了 cli.py:1562 之后的分发分支）".format(name)
        )

    return _boom


def capture_scan_parser(hits: list | None = None) -> argparse.ArgumentParser:
    """拿到 `cli.main()` 内部构建的**根解析器**，且绝不进入扫描分发。

    返回的是 `prog="vulnclaw"` 的根 parser，测试里用它
    `parser.parse_args(["scan", "-t", TARGET, ...])` 拿 Namespace。
    """
    from vulnclaw import cli

    hits = [] if hits is None else hits
    captured: dict[str, argparse.ArgumentParser] = {}

    def _fake_parse_args(self, args=None, namespace=None):
        captured["parser"] = self
        raise ParseCaptured("parse_args 拦截成功（未进入分发）")

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(argparse.ArgumentParser, "parse_args", _fake_parse_args)
        mp.setattr(cli, "_run_scan_main", _never_call("_run_scan_main", hits))
        mp.setattr(cli, "_authz_scan_gate", _never_call("_authz_scan_gate", hits))
        with pytest.raises(ParseCaptured):
            cli.main(["scan", "-t", TARGET])
    finally:
        mp.undo()

    parser = captured.get("parser")
    assert parser is not None, "没有捕获到解析器：cli.main() 未走到 parse_args"
    assert parser.prog == "vulnclaw"
    return parser


@pytest.fixture(scope="module")
def scan_parser() -> argparse.ArgumentParser:
    """模块级复用：解析器构建是纯函数式动作（无 IO、无扫描），建一次足够。"""
    return capture_scan_parser()


def scan_subparser(root: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """从根解析器里取出 `scan` 子解析器（`cli.py:865` 建的那个）。"""
    for action in root._actions:
        if isinstance(action, argparse._SubParsersAction):
            sub = action.choices.get("scan")
            assert sub is not None, "scan 子命令缺失"
            return sub
    raise AssertionError("根解析器没有 subparsers action")


def iter_actions(parser: argparse.ArgumentParser):
    """遍历 parser 的全部 action，含 mutually-exclusive group 里的成员。

    `--instruction` / `--instruction-file` 是挂在
    `add_mutually_exclusive_group()`（`cli.py:1032`）上的，只扫 `_actions`
    会漏掉它们（"声明≠实际"家族的老坑），所以两个容器都扫。
    """
    seen = set()
    for action in parser._actions:
        if id(action) not in seen:
            seen.add(id(action))
            yield action
    for group in getattr(parser, "_mutually_exclusive_groups", []):
        for action in getattr(group, "_group_actions", []):
            if id(action) not in seen:
                seen.add(id(action))
                yield action


def option_dests(parser: argparse.ArgumentParser) -> dict[str, str]:
    """option 字符串 -> dest 的映射（dest 稳定性断言用）。"""
    mapping: dict[str, str] = {}
    for action in iter_actions(parser):
        for opt in action.option_strings:
            mapping[opt] = action.dest
    return mapping


def parse_scan(root: argparse.ArgumentParser, *extra: str) -> argparse.Namespace:
    """只解析，不执行：等价于 `vulnclaw scan -t TARGET <extra>` 的解析结果。"""
    return root.parse_args(["scan", "-t", TARGET, *extra])


# ---------------------------------------------------------------- 双保险：证明没扫描


def test_capture_never_dispatches(monkeypatch):
    """捕获期间 `_run_scan_main` / `_authz_scan_gate` 一次都没被调用 = 没有扫描。"""
    from vulnclaw import cli

    hits: list = []
    monkeypatch.setattr(cli, "_run_scan_main", _never_call("_run_scan_main", hits))
    monkeypatch.setattr(cli, "_authz_scan_gate", _never_call("_authz_scan_gate", hits))

    seen: dict = {}

    def _fake_parse_args(self, args=None, namespace=None):
        seen["argv"] = list(args or [])
        raise ParseCaptured("拦截")

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", _fake_parse_args)
    with pytest.raises(ParseCaptured):
        cli.main(["scan", "-t", TARGET, "--dag", "--deep"])

    assert hits == [], "扫描分支被触达: {}".format(hits)
    # 截断点在 parse_args 内，说明 argv 已经完整流到 argparse（参数本身被接受）
    assert seen["argv"] == ["scan", "-t", TARGET, "--dag", "--deep"]


# ---------------------------------------------------------------- 1) 兼容旗标 dest 不变


def test_compat_flags_keep_dest(scan_parser):
    """`--dag`/`--deep`/`--cookie`/`--instruction`/`--instruction-file`/`--report-detail` dest 不变。"""
    dests = option_dests(scan_subparser(scan_parser))

    assert dests["--dag"] == "dag"
    assert dests["--deep"] == "deep"
    assert dests["--cookie"] == "cookie"
    assert dests["--instruction"] == "instruction"
    assert dests["--instruction-file"] == "instruction_file"
    assert dests["--report-detail"] == "report_detail"


def test_compat_flags_parse_values(scan_parser):
    """兼容旗标连值一起解析：老命令行的写法仍然被接受。"""
    ns = parse_scan(
        scan_parser,
        "--dag",
        "--deep",
        "--cookie",
        "sessionid=abc123; csrftoken=zzz",
        "--instruction",
        "Login with email: admin@example.com, password: Pass123",
        "--report-detail",
        "summary",
    )

    assert ns.command == "scan"
    assert ns.target == TARGET
    assert ns.dag is True
    assert ns.deep is True
    assert ns.cookie == "sessionid=abc123; csrftoken=zzz"
    assert ns.instruction == "Login with email: admin@example.com, password: Pass123"
    assert ns.report_detail == "summary"

    # --instruction-file 与 --instruction 互斥（cli.py:1032），单独解析一次
    ns_file = parse_scan(scan_parser, "--instruction-file", "auth/instruction.txt")
    assert ns_file.instruction_file == "auth/instruction.txt"
    assert ns_file.instruction is None
    assert ns_file.report_detail == "full"  # 默认值仍为 full（cli.py:1001）


# ---------------------------------------------------------------- 2) --adaptive 新默认


def test_adaptive_default_is_true(scan_parser):
    """不传 `--adaptive` ⇒ `args.adaptive is True`（cli.py:901 default=True）。"""
    ns = parse_scan(scan_parser)
    assert ns.adaptive is True


def test_no_adaptive_turns_it_off(scan_parser):
    """`--no-adaptive` ⇒ `args.adaptive is False`（cli.py:904-908 store_false）。"""
    ns = parse_scan(scan_parser, "--no-adaptive")
    assert ns.adaptive is False


def test_adaptive_and_no_adaptive_share_dest(scan_parser):
    """两个开关同 dest `adaptive`；显式 `--adaptive` 仍是 True。"""
    dests = option_dests(scan_subparser(scan_parser))
    assert dests["--adaptive"] == dests["--no-adaptive"] == "adaptive"
    assert parse_scan(scan_parser, "--adaptive").adaptive is True


# ---------------------------------------------------------------- 3) 新名等价


def test_mode_dag_equivalent_to_flag(scan_parser):
    """`--mode dag` ⇒ mode=='dag'，而 `dag` 保持 False（新名不写旧 dest）。"""
    ns = parse_scan(scan_parser, "--mode", "dag")
    assert ns.mode == "dag"
    assert ns.dag is False
    assert ns.agents == 3  # --agents 默认仍为 3（cli.py:922-927）

    # 旧写法仍然只写 dag，不写 mode
    ns_old = parse_scan(scan_parser, "--dag")
    assert ns_old.dag is True
    assert ns_old.mode == "default"

    # 默认两者都不开
    ns_plain = parse_scan(scan_parser)
    assert ns_plain.mode == "default"
    assert ns_plain.dag is False


def test_deep_recon_shares_dest_with_deep(scan_parser):
    """`--deep-recon` 与 `--deep` 是同一参数的别名（cli.py:929），dest 都是 `deep`。"""
    dests = option_dests(scan_subparser(scan_parser))
    assert dests["--deep"] == dests["--deep-recon"] == "deep"

    assert parse_scan(scan_parser, "--deep").deep is True
    assert parse_scan(scan_parser, "--deep-recon").deep is True
    assert parse_scan(scan_parser).deep is False


# ---------------------------------------------------------------- 4) --auth 三种写法


def test_auth_three_forms_parse(scan_parser):
    """`--auth` 三种写法都只解析成字符串，不分类、不发请求（cli.py:1027-1031）。

    `@文件` = 指令文件；含 `=` = Cookie 串；其余 = 内联指令。分类发生在扫描期，
    解析层只需保证**不被 argparse 拒**且值原样落到 `args.auth`。
    """
    assert option_dests(scan_subparser(scan_parser))["--auth"] == "auth"

    forms = [
        "@auth/instruction.txt",                                  # ① @文件
        "sessionid=abc123; csrftoken=zzz",                        # ② 含 '=' ⇒ Cookie 串
        "Login with email: admin@example.com, password: Pass123",  # ③ 其余 ⇒ 内联指令
        "a=b",                                                     # ② 最小 Cookie 形态
        "扫描 /admin，排除 /logout",                                # ③ 非 ASCII 内联指令
    ]
    for form in forms:
        ns = parse_scan(scan_parser, "--auth", form)
        assert ns.auth == form
        # 解析层不预分类：兼容 flag 保持 None
        assert ns.cookie is None
        assert ns.instruction is None
        assert ns.instruction_file is None


def test_auth_does_not_require_compat_flags(scan_parser):
    """`--auth` 单独出现即可；与 `--cookie` 并存时两者各自独立解析（互斥判定在扫描期）。"""
    ns = parse_scan(scan_parser, "--auth", "@auth/i.txt", "--cookie", "sid=1")
    assert ns.auth == "@auth/i.txt"
    assert ns.cookie == "sid=1"


# ---------------------------------------------------------------- 5) --report == --report-detail


def test_report_and_report_detail_share_dest(scan_parser):
    """`--report` 与 `--report-detail` 同 dest `report_detail`（cli.py:997-1003）。"""
    dests = option_dests(scan_subparser(scan_parser))
    assert dests["--report"] == dests["--report-detail"] == "report_detail"

    assert parse_scan(scan_parser).report_detail == "full"
    for value in ("full", "summary", "compact"):
        assert parse_scan(scan_parser, "--report", value).report_detail == value
        assert parse_scan(scan_parser, "--report-detail", value).report_detail == value


def test_report_choices_still_enforced(scan_parser):
    """别名不削弱 choices：非法详细度在**解析层**就被拒（SystemExit，不进入扫描）。"""
    with pytest.raises(SystemExit):
        scan_parser.parse_args(["scan", "-t", TARGET, "--report", "verbose"])


def test_scan_requires_target(scan_parser):
    """`-t/--target` 仍然 required（cli.py:872）—— 解析层拒绝，不进入扫描。"""
    with pytest.raises(SystemExit):
        scan_parser.parse_args(["scan", "--dag"])


# --- auth classifier (review F2) -------------------------------------------
from vulnclaw import cli  # noqa: E402 - module import for the pure classifier


def test_auth_instruction_with_equals_stays_instruction():
    """A login instruction routinely contains '='; it must not become a cookie."""
    assert cli._classify_auth("Login with email=admin@x.com", "auto")[0] == "instruction"
    assert cli._classify_auth("target=/admin?id=1", "auto")[0] in ("cookie", "instruction")


def test_auth_strict_cookie_string_is_a_cookie():
    assert cli._classify_auth("a=b", "auto")[0] == "cookie"
    assert cli._classify_auth("sid=1; token=abc", "auto")[0] == "cookie"


def test_auth_at_prefix_is_a_file_and_kind_override_wins():
    kind, value = cli._classify_auth("@some/file.txt", "auto")
    assert kind == "file" and value == "some/file.txt"
    assert cli._classify_auth("a=b", "instruction")[0] == "instruction"
    assert cli._classify_auth("Login x", "cookie")[0] == "cookie"


def test_no_adaptive_exists_and_flips_the_default(scan_parser):
    a = parse_scan(scan_parser)
    assert a.adaptive is True, "adaptive must default ON (B-round decision)"
    b = parse_scan(scan_parser, "--no-adaptive")
    assert b.adaptive is False


# --- forwarder behaviour (review F4 / F8 / F10) -----------------------------
def _forwarded(argv):
    """Run cli.main up to the forward, capturing the argv handed to scan_main."""
    from vulnclaw import cli
    seen = {}

    def _capture(fwd):
        seen["argv"] = list(fwd)

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(cli, "_run_scan_main", _capture)
        mp.setattr(cli, "_authz_scan_gate", lambda *_a, **_k: None)
        cli.main(list(argv))
    finally:
        mp.undo()
    return seen.get("argv")


def test_handoff_is_accepted_but_warns(capsys):
    fwd = _forwarded(["scan", "-t", "http://127.0.0.1:1", "--handoff"])
    assert fwd is not None
    assert "--handoff" not in fwd, "下游没有这个参数，绝不能转发"
    # 2026-12-11：handoff 已接线（phases_report 自动导出移交包），提示从"未接线"
    # 升级为"已生效"说明——同步断言（参数仍不转发下游）。
    err = capsys.readouterr().err
    assert "已生效" in err and "未接线" not in err, err


def test_dag_with_mode_default_is_a_conflict(capsys):
    from vulnclaw import cli
    with pytest.raises(SystemExit) as exc:
        _forwarded(["scan", "-t", "http://127.0.0.1:1", "--dag", "--mode", "default"])
    assert exc.value.code == 2
    assert "冲突" in capsys.readouterr().err


def test_compat_entry_translates_mode_dag():
    """python scan.py -t X --mode dag must reach scan_main as --dag (review F10)."""
    fwd = _forwarded(["-t", "http://127.0.0.1:1", "--mode", "dag"])
    assert fwd is not None
    assert "--dag" in fwd, fwd
    assert "--mode" not in fwd
