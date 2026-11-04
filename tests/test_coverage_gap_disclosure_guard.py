"""覆盖缺口披露守卫（P2 收尾）。

## 为什么需要它

`coverage.json` 的 `gaps` 段一直有 `never_ran`，但终端和报告都看不到——因为
**两处都拿「注册表全集」当 fullset**：

* `src/vulnclaw/runners/scan_runner.py::_phase_print_summary` 调 `coverage_verdict()`
  不带 fullset ⇒ `never_ran` 恒空 ⇒ `_bits` 里永远只有 failed/blocked。
* `src/vulnclaw/core/report_generator.py::_coverage_evidence()` 同样不传 ⇒ 本文件
  `:2379` 与 `:2572` 两段 `never_ran` 展示是**死代码**。

而即便改成「注册表全集」，结果也是噪音而非信息：实测一次 testasp fast 扫描，
全集口径 62 个「未执行」、档位口径只有 1 个（`log4shell`）。62 个里绝大多数
**本来就不该被 fast 档调度**。噪音大到没人看，真正的 1 个就被盖掉了。

修法：新增 `profile_engine_fullset(name)` 取「本次**应跑**集」；拿不到档位名时
返回 `[]` ⇒ 调用方不传 fullset（保持旧行为）。`never_ran` **不参与**
`clean_claim_allowed`（口径见 `core/coverage.py::verdict` docstring：拿它当闸门
会让每份干净报告都带警告 ⇒ 噪音 ⇒ 被忽略），所以 CLA 为真时用 `ℹ️` 而非 `⚠️`。

## 判据设计纪律（本会话已踩过两次的坑）

* **守卫必须与被变异的那段代码在同一条调用链上。** 这里的行为用例全部打
  `_phase_print_summary` / `_coverage_evidence` 本身，而不是打下层 utils。
* **反向对照不可省**：每个「必须出现」的断言都要配一个「不该出现」的断言，
  否则「永远打印这句话」的实现也能过。
* **测试会污染全局账本**：`coverage._LEDGER` 是模块级单例，用例前后必须还原
  **引用本身**（不能用 `reset_coverage_ledger()`——那会建一个空账本，语义不同）。
"""

from __future__ import annotations

import asyncio
import ast
import contextlib
import io
from pathlib import Path

import pytest

import vulnclaw.core.coverage as covmod
from vulnclaw.core.coverage import CoverageLedger, coverage_verdict, profile_engine_fullset
from vulnclaw.core.report_generator import _coverage_evidence, render_pending_review_section
from vulnclaw.core.scanner import get_all_engines
from vulnclaw.runners.scan_runner import _phase_print_summary


# ----------------------------------------------------------------------
# 夹具
# ----------------------------------------------------------------------
@pytest.fixture()
def clean_ledger(monkeypatch):
    """干净账本：跑了 fast 档的 sqli，扫描标记完整。"""
    led = CoverageLedger(target="http://lab.local/")
    led.record_run("http://lab.local/", "sqli")
    led.mark_scan_complete()
    monkeypatch.setattr(covmod, "_LEDGER", led)
    return led


@pytest.fixture()
def broken_ledger(monkeypatch):
    """有缺口的账本：sqli 失败（⇒ CLA 为假），另一个档位引擎从未跑过。"""
    led = CoverageLedger(target="http://lab.local/")
    led.record_run("http://lab.local/", "sqli")
    led.record_failed("http://lab.local/", "xss", "boom")
    led.mark_scan_complete()
    monkeypatch.setattr(covmod, "_LEDGER", led)
    return led


def _report(profile="fast"):
    return {
        "target": "http://lab.local/",
        "scan_profile": profile,
        "vulnerabilities": [],
        "summary": {},
        "elapsed_seconds": 1,
        "processed_tasks": 1,
        "total_engine_calls": 1,
    }


def _run_summary(report):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        asyncio.run(_phase_print_summary(report, None))
    return buf.getvalue()


# ----------------------------------------------------------------------
# 1. profile_engine_fullset —— 「本次应跑集」
# ----------------------------------------------------------------------
def test_profile_fullset_returns_profile_engines():
    fast = profile_engine_fullset("fast")
    assert len(fast) >= 10, f"fast 档位应跑集过小: {fast!r}"
    assert "sqli" in fast and "xss" in fast


def test_profile_fullset_is_a_strict_subset_of_registry():
    """档位集必须是注册表真子集——否则「收敛口径」这件事根本没发生。"""
    registry = {getattr(e, "name", type(e).__name__) for e in get_all_engines()}
    fast = set(profile_engine_fullset("fast"))
    assert fast <= registry
    assert fast != registry, "档位集等于注册表全集 ⇒ 与修复前的口径完全相同"


def test_profile_fullset_is_case_and_space_insensitive():
    assert profile_engine_fullset("  FAST ") == profile_engine_fullset("fast")


@pytest.mark.parametrize("name", ["", "   ", None, "no-such-profile", "None"])
def test_profile_fullset_returns_empty_when_unknown(name):
    """返回 `[]` 的语义 = 「不知道本次应跑什么」⇒ 调用方不传 fullset。

    绝不能在这里回退到注册表全集：那正是本次要消除的口径。
    """
    assert profile_engine_fullset(name) == []


# ----------------------------------------------------------------------
# 2. verdict —— never_ran 用档位口径，且不影响 clean_claim_allowed
# ----------------------------------------------------------------------
def test_verdict_never_ran_uses_profile_scope(clean_ledger):
    registry = [getattr(e, "name", type(e).__name__) for e in get_all_engines()]
    v_all = coverage_verdict(engine_fullset=registry)
    v_prof = coverage_verdict(engine_fullset=profile_engine_fullset("fast"))
    assert len(v_prof["never_ran"]) < len(v_all["never_ran"]), (
        "档位口径的 never_ran 必须显著小于注册表口径，否则口径收敛无效"
    )
    assert "sqli" not in v_all["never_ran"], "已 ran 的引擎在两个口径下都不该算未执行"
    assert "sqli" not in v_prof["never_ran"]


def test_never_ran_does_not_gate_clean_claim(clean_ledger):
    """`never_ran` 刻意不进 CLA——它是「档位内还没跑到」，不是「跑失败了」。"""
    v = coverage_verdict(engine_fullset=profile_engine_fullset("fast"))
    assert v["never_ran"], "本用例要求 never_ran 非空，否则判据空过"
    assert v["clean_claim_allowed"] is True


# ----------------------------------------------------------------------
# 3. _coverage_evidence —— 透传档位 fullset + fail-safe
# ----------------------------------------------------------------------
def test_coverage_evidence_passes_profile_fullset(monkeypatch):
    seen = {}

    def _spy(engine_fullset=None):
        seen["fullset"] = engine_fullset
        return {"clean_claim_allowed": True, "never_ran": []}

    monkeypatch.setattr(covmod, "coverage_verdict", _spy)
    _coverage_evidence({"scan_profile": "fast"})
    assert seen["fullset"], "必须把档位应跑集传给 coverage_verdict"
    assert set(seen["fullset"]) == set(profile_engine_fullset("fast"))


@pytest.mark.parametrize("report_data", [None, {}, {"scan_profile": ""}, {"scan_profile": "nope"}])
def test_coverage_evidence_omits_fullset_without_profile(monkeypatch, report_data):
    """无档位名 ⇒ 传 None（保持旧行为，`never_ran=[]`）。

    `code_audit_runner.py` 也调 `generate_html_report`，那里的 report_data
    没有 `scan_profile`；若在这里回退到注册表全集，代码审计报告会突然冒出
    几十条「未执行引擎」。
    """
    seen = {}

    def _spy(engine_fullset=None):
        seen["fullset"] = engine_fullset
        return {"clean_claim_allowed": True, "never_ran": []}

    monkeypatch.setattr(covmod, "coverage_verdict", _spy)
    _coverage_evidence(report_data)
    assert seen["fullset"] is None


def test_coverage_evidence_fails_safe(monkeypatch):
    """取证据失败必须返回 None（=「未获覆盖证据」），而不是默认干净。"""

    def _boom(engine_fullset=None):
        raise RuntimeError("ledger exploded")

    monkeypatch.setattr(covmod, "coverage_verdict", _boom)
    assert _coverage_evidence({"scan_profile": "fast"}) is None


def test_render_pending_review_section_accepts_new_signature(clean_ledger):
    """旧调用点（只传 vulns）仍可用；新调用点（传 report_data）也要能吃。"""
    assert isinstance(render_pending_review_section([]), str)
    assert isinstance(render_pending_review_section([], {"scan_profile": "fast"}), str)


# ----------------------------------------------------------------------
# 4. CLI 收尾 —— 把缺口说出来（行为，不是源码字面量）
# ----------------------------------------------------------------------
def test_cli_discloses_profile_never_ran_when_claim_is_blocked(broken_ledger):
    """CLA 为假时，`_bits` 必须带上「按档位未执行引擎 N 个」。

    修复前这里只有「失败引擎 1 个」，「按档位该跑但一个都没跑」的引擎完全不出现。
    """
    out = _run_summary(_report())
    assert "覆盖面未经证实" in out
    assert "按档位未执行引擎" in out, out


def test_cli_reports_info_line_when_claim_holds_but_engines_missing(clean_ledger):
    """CLA 为真但档位内仍有未执行的 ⇒ 用 ℹ️ 如实披露，不用 ⚠️ 冒充「结论不成立」。"""
    out = _run_summary(_report())
    assert "覆盖提示" in out, out
    assert "个应跑引擎未执行" in out, out
    assert "覆盖面未经证实" not in out, "CLA 为真时不得声称「结论不成立」"


def test_cli_is_silent_when_everything_ran(clean_ledger):
    """反向对照：`never_ran` 为空时连 ℹ️ 都不该出现，否则就是新噪音。"""
    # 让「应跑集」只剩已经跑过的 sqli
    import vulnclaw.core.coverage as _c

    orig = _c.profile_engine_fullset
    try:
        _c.profile_engine_fullset = lambda name: ["sqli"]
        out = _run_summary(_report())
    finally:
        _c.profile_engine_fullset = orig
    assert "覆盖提示" not in out, out
    assert "按档位未执行引擎" not in out, out
    assert "覆盖面未经证实" not in out, out


def test_cli_still_flags_missing_ledger(monkeypatch):
    """账本不存在时的既有措辞不能因本次改动而丢失。"""
    monkeypatch.setattr(covmod, "_LEDGER", None)
    out = _run_summary(_report())
    assert "本次未产生覆盖账本" in out, out


# ----------------------------------------------------------------------
# 5. 结构性守卫 —— 调用点传的实参名必须在该处作用域里
# ----------------------------------------------------------------------
_SCOPE_CALLEES = {
    "_coverage_evidence",
    "coverage_verdict",
    "profile_engine_fullset",
    "render_pending_review_section",
}


def _available_names(fn: ast.AST) -> set[str]:
    """函数作用域内可用的名字：形参 + 局部赋值/import/内层 def + builtins。"""
    import builtins

    names: set[str] = {n for n in dir(builtins) if not n.startswith("__")}
    a = fn.args
    for arg in list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs):
        names.add(arg.arg)
    if a.vararg:
        names.add(a.vararg.arg)
    if a.kwarg:
        names.add(a.kwarg.arg)
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                for sub in ast.walk(t):
                    if isinstance(sub, ast.Name):
                        names.add(sub.id)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    names.add(sub.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for al in node.names:
                names.add((al.asname or al.name).split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    names.add(sub.id)
    return names


def _out_of_scope_call_args(rel_path: str) -> list[str]:
    """返回 [(文件:行 函数名 未定义名字)]；空列表 = 全部实参名在当前作用域内。"""
    path = Path(rel_path)
    tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))

    owners: dict[int, ast.AST] = {}

    def walk(node: ast.AST, cur: ast.AST | None) -> None:
        for child in ast.iter_child_nodes(node):
            nxt = child if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else cur
            if isinstance(child, ast.Call):
                owners[id(child)] = nxt if nxt is not None else node
            walk(child, nxt)

    walk(tree, None)

    faults: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        name = fn.id if isinstance(fn, ast.Name) else (
            fn.attr if isinstance(fn, ast.Attribute) else "")
        if name not in _SCOPE_CALLEES:
            continue
        owner = owners.get(id(node))
        if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        avail = _available_names(owner)
        for arg in list(node.args) + [k.value for k in node.keywords]:
            for sub in ast.walk(arg):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                    if sub.id not in avail:
                        faults.append(f"{rel_path}:{node.lineno} {owner.name}() 未定义名字 {sub.id!r}")
    return faults


_SCOPE_FILES = [
    "src/vulnclaw/core/report_generator.py",
    "src/vulnclaw/runners/scan_runner.py",
]


def test_call_site_args_are_in_scope():
    """2026-11-04 事故：给 `_coverage_evidence()` 加参数后，把 `report_generator.py:2244`
    的调用点写成 `render_pending_review_section(vulns, report_data)`——但那处在
    `render_html(enhanced_report, ...)`（`:1951`）里，形参叫 `enhanced_report`。

    静态自校验当时只检查了「needle 在不在文件里」，没检查「这个名字在不在作用域里」，
    于是等到实弹才炸出 `NameError: name 'report_data' is not defined`。
    这类错误纯静态可判，不该等回归。

    刻意**不做 parametrize**：负向对照要按节点名点这条守卫，带参数的节点名要点到
    具体 param id 才算数（点父节点会 rc=4「found no collectors」），少一层就少一个坑。
    """
    faults: list[str] = []
    for rel in _SCOPE_FILES:
        faults.extend(_out_of_scope_call_args(rel))
    assert not faults, faults


def test_out_of_scope_detector_has_teeth():
    """牙齿对照：把 `render_html` 里的实参改回 `report_data` 必须被识别。"""
    src = Path("src/vulnclaw/core/report_generator.py").read_text(encoding="utf-8", errors="replace")
    broken = src.replace(
        "render_pending_review_section(vulns, enhanced_report)",
        "render_pending_review_section(vulns, report_data)",
        1,
    )
    assert broken != src, "反向对照失效：找不到要替换的调用点"
    tree = ast.parse(broken)
    owner: dict[int, ast.AST] = {}

    def walk(node: ast.AST, cur: ast.AST | None) -> None:
        for child in ast.iter_child_nodes(node):
            nxt = child if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else cur
            if isinstance(child, ast.Call):
                owner[id(child)] = nxt if nxt is not None else node
            walk(child, nxt)

    walk(tree, None)
    names = {n.lineno: n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    faults = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if not (isinstance(fn, ast.Name) and fn.id == "render_pending_review_section"):
            continue
        o = owner.get(id(node))
        if not isinstance(o, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        avail = _available_names(o)
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id not in avail:
                faults.append(f"{names.get(node.lineno, '?')}() 未定义名字 {sub.id!r}")
    assert faults, "变异后必须报错，否则这个守卫是空过"
