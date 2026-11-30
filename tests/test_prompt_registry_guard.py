# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""prompt 注册表「接线守卫」：把一次性人工复核固化为可执行断言。

背景
----
本仓库把散落在 30+ 模块里的 LLM 提示词收口到 ``ai/prompt_registry``，范式是
**注册表优先 + 内嵌原文兜底**：

    prompt = _rof("some.pid", "内嵌原文（模板）", var=value)

该设计有两个**必须持续成立**的不变量。一旦破坏，行为会**静默漂移**（不报错、
不崩，只是 prompt 悄悄变了），所以必须由回归测试看守：

不变量 1（引用完整性）
    代码引用的 pid 必须都已注册；已注册的 pid 也必须都被引用。
    - 引用了未注册的 pid → 每次调用都走 fallback，**失去版本/样例治理**
    - 注册了却无人引用 → **死条目**，改它没有任何效果

不变量 2（降级等价性）
    ``_rof(pid, fallback)`` 里的 fallback 必须与注册表 ``template`` **逐字一致**。
    因为注册表不可用时会 fail-open 用 fallback；若二者漂移，**降级路径的
    行为就不再等于主路径**（例如注册表删了某条安全约束、fallback 还留着，
    或反之），而这条路径平时不会被触发，极易长期潜伏。

此前这两个不变量只靠人工核对（逐条 eval 原表达式、与渲染结果比对），
本文件把它们固化为守卫：任何 PR 破坏都会在 pytest 阶段被拦住。
"""
import ast
from pathlib import Path

import pytest

from vulnclaw.ai.prompt_registry import get_prompt, list_prompts

PROJECT = Path(__file__).resolve().parents[1]
SCAN_ROOTS = ("src/vulnclaw", "scripts", "tests")
# 收口后统一使用的工厂/渲染入口（首参为 pid、次参为内嵌原文兜底）
FACTORIES = ("_rof", "_prompt", "_role_system", "render_or_fallback")
# 渲染入口（只有 pid，没有内嵌原文，不参与不变量 2）
RENDERERS = ("render", "_render_prompt")


def _iter_py_files():
    for rel in SCAN_ROOTS:
        base = PROJECT / rel
        if not base.exists():
            continue
        for p in sorted(base.rglob("*.py")):
            yield p


def _fn_name(node: ast.Call) -> str:
    return getattr(node.func, "id", "") or getattr(node.func, "attr", "")


def _collect_calls():
    """返回 (factory_calls, renderer_calls)。

    factory_calls: [(py, lineno, pid, fallback)]，仅取 pid 与 fallback **都是
    字符串字面量**的调用（隐式拼接在 AST 里本身就是单个 Constant，天然覆盖）。
    renderer_calls: [(py, lineno, pid)]
    """
    factory_calls, renderer_calls = [], []
    for p in _iter_py_files():
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):  # pragma: no cover - 坏文件不该阻断守卫
            continue
        rel = str(p.relative_to(PROJECT))
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call) or not n.args:
                continue
            fn = _fn_name(n)
            a0 = n.args[0]
            pid = a0.value if isinstance(a0, ast.Constant) and isinstance(a0.value, str) else None
            # pid 必须像 "a.b" 这样的注册表键（排除 render(变量) 这类动态调用）
            # R11：URL 形态首参不是注册表键（crawler.render(url) 会让 http://... 误判成 pid）
            if not pid or "." not in pid or pid.startswith(("http://", "https://")):
                continue
            if fn in FACTORIES and len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) \
                    and isinstance(n.args[1].value, str):
                factory_calls.append((rel, n.lineno, pid, n.args[1].value))
            elif fn in RENDERERS:
                renderer_calls.append((rel, n.lineno, pid))
    return factory_calls, renderer_calls


FACTORY_CALLS, RENDERER_CALLS = _collect_calls()
REGISTERED_IDS = [r["id"] for r in list_prompts()]

# 测试里会**刻意构造无效 pid** 来验证 fail-open 语义（例如
# `render("does.not.exist") == ""` / `get_version("does.not.exist") == ""`）。
# 那不是在"引用注册表条目"，而是把它当"不存在的键"来用，因此白名单排除，
# 否则守卫 1a 会被自己的反向用例误伤。
INTENTIONALLY_INVALID_PID_PREFIXES = (
    "does.not.exist", "no.such", "nonexistent", "unknown.", "missing.",
)

ALL_REFERENCED = {c[2] for c in FACTORY_CALLS} | {c[2] for c in RENDERER_CALLS}
ALL_REFERENCED = {
    pid for pid in ALL_REFERENCED
    if not pid.startswith(INTENTIONALLY_INVALID_PID_PREFIXES)
}


def test_guard_scans_a_meaningful_surface():
    """守卫自身的防退化：扫描逻辑一旦失效（路径写错/正则错），
    下面几条断言会因为「空集合」而全部静默通过 —— 这里先把住底盘。"""
    assert len(REGISTERED_IDS) >= 50, f"注册表条目异常偏少：{len(REGISTERED_IDS)}"
    assert len(FACTORY_CALLS) >= 40, f"带内嵌原文的工厂调用异常偏少：{len(FACTORY_CALLS)}"
    assert len(ALL_REFERENCED) >= 50, f"引用到的 pid 异常偏少：{len(ALL_REFERENCED)}"


def test_invariant1_no_unregistered_reference():
    """不变量 1a：代码引用的 pid 必须都已注册。

    违反后果：该调用每次都走内嵌原文兜底 —— 不报错，但**永远不受注册表
    的版本管理与样例门禁约束**，等于收口没做到。
    """
    unregistered = sorted(ALL_REFERENCED - set(REGISTERED_IDS))
    assert not unregistered, (
        "以下 pid 被代码引用但未在注册表注册（会静默走 fallback，失去治理）：\n"
        + "\n".join(
            "  - %s   ← %s" % (pid, ", ".join(
                "%s:%d" % (c[0], c[1])
                for c in (FACTORY_CALLS + [(r[0], r[1], r[2], None) for r in RENDERER_CALLS])
                if c[2] == pid)[:3])
            for pid in unregistered
        )
    )


def test_invariant1_no_orphan_registered_prompt():
    """不变量 1b：已注册的 pid 必须都被代码引用。

    违反后果：死条目 —— 改它的 template / 加样例都不会影响任何真实调用，
    还会让注册表体积与维护成本虚涨。
    """
    orphans = sorted(set(REGISTERED_IDS) - ALL_REFERENCED)
    assert not orphans, (
        "以下 pid 已在注册表注册但不被任何代码引用（死条目）：\n  - "
        + "\n  - ".join(orphans)
    )


def test_invariant2_fallback_matches_registry_template():
    """不变量 2：``_rof(pid, fallback)`` 的 fallback 必须与注册表 template 逐字一致。

    违反后果：注册表不可用（fail-open）时走的降级文本与主路径不等价 ——
    典型情形是只改了注册表（或只改了内嵌原文）导致二者悄然分叉，
    而这条路径平时不触发，问题会长期潜伏。
    """
    mismatched = []
    for rel, lineno, pid, fallback in FACTORY_CALLS:
        spec = get_prompt(pid)
        if not spec:
            continue  # 未注册由不变量 1a 负责报告，这里不重复报
        tpl = spec.get("template") or ""
        if fallback != tpl:
            mismatched.append((rel, lineno, pid, len(fallback), len(tpl), fallback, tpl))

    if mismatched:
        lines = []
        for rel, lineno, pid, lf, lt, fb, tpl in mismatched:
            lines.append("  - %s:%d  pid=%s  fallback=%d字符 / template=%d字符" % (
                rel, lineno, pid, lf, lt))
            # 给一个可直接定位的最小差异提示（首个不同字符位置）
            for i, (ca, cb) in enumerate(zip(fb, tpl)):
                if ca != cb:
                    lines.append("      首个差异在 offset %d：fallback=%r template=%r" % (
                        i, fb[max(0, i - 30):i + 30], tpl[max(0, i - 30):i + 30]))
                    break
            else:
                lines.append("      长度不同，共同前缀完全一致（疑似被截断/追加）")
        pytest.fail(
            "以下调用点的内嵌原文与注册表 template 不一致（降级路径与主路径会漂移）：\n"
            + "\n".join(lines)
        )


def test_invariant2_has_inputs_and_key_ids_covered():
    """确保不变量 2 真的检到了东西（而非因调用点写法变化而空跑）。"""
    assert FACTORY_CALLS, "没有采集到任何 (pid, fallback) 调用点，守卫等于失效"
    covered = {c[2] for c in FACTORY_CALLS}
    for pid in ("agent.role.recon", "core.wrap_data", "probe.generate"):
        assert pid in covered, f"{pid} 未被不变量 2 覆盖（调用点写法可能变了）"
