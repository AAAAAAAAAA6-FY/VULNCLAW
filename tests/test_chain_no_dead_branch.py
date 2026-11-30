# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""攻击链「死分支」守卫 —— 机械判定，不靠人工 review。

存在理由（本仓库的**历史病**，实测两例）
----------------------------------------
本仓库反复长出「写得很好、测试全绿、生产永不调用」的模块。攻击链这块实测到 2 例：

  ① `ai/orchestration/correlate.py::correlate_findings` —— AI 语义关联层。模块 300+ 行、
     自带 `tests/test_correlate.py`（6 个用例全绿），但 `src/` 内除自身
     `__all__` 与 `def` 外**零引用** ⇒ 整层从未跑过。
  ② `planning/chain_verifier.execute_chain` —— 真执行通路。只被
     `planning/__init__.py` 再导出，无任何生产调用 ⇒ 从未执行过一条链。

`tests/` 里的单元测试**永远发现不了**这类缺陷：它们直接 import 函数并调用，
恰好绕过了"生产入口是否接线"这个唯一重要的问题。Astra 的原话是
"禁止以直接调用 `_chain_upload` 等单元测试替代这项守卫"。

本模块因此只做一件事：**从生产入口可达性**判定每个链符号是否有活调用点。
判定口径刻意保守：
  · 只认 `src/` 下的引用（`tests/` 引用不算——那正是漏检来源）；
  · 排除 `__all__` 字符串、`def`/`class` 定义行、注释行、docstring 行；
  · 排除**同模块内**引用（自引用不算接线）；
  · 允许显式白名单，但白名单条目必须写明"为什么允许它是死代码"。
"""
import ast
import io
import os
import re
from typing import Dict, List, Set, Tuple

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO_ROOT, "src")

#: 必须从生产入口可达的链**入口**符号 → 定义所在文件（相对 src/）。
#: 新增链模块时**必须**在这里登记，否则它就是一出生就死。
#: 只登记**对外入口**：模块内部的辅助函数不该在这里（否则会假红）。
CHAIN_SYMBOLS: Dict[str, str] = {
    "correlate_findings": "vulnclaw/ai/orchestration/correlate.py",
    "run_chain_planner_line": "vulnclaw/ai/orchestration/planning/line.py",
    "plan_chains": "vulnclaw/ai/orchestration/planning/planner.py",
    "verify_chain": "vulnclaw/ai/orchestration/planning/chain_verifier.py",
    "execute_chain": "vulnclaw/ai/orchestration/planning/chain_verifier.py",
    "dry_run": "vulnclaw/ai/orchestration/planning/chain_verifier.py",
    "parse_chain_paths": "vulnclaw/ai/orchestration/planning/capabilities.py",
    "path_is_evidence_backed": "vulnclaw/ai/orchestration/planning/capabilities.py",
    "build_capabilities": "vulnclaw/ai/orchestration/planning/capabilities.py",
    "_run_chain_router": "vulnclaw/ai/orchestration/phases/phases_executor.py",
    "_chain_ssrf": "vulnclaw/ai/orchestration/phases/phases_executor.py",
    "_chain_upload": "vulnclaw/ai/orchestration/phases/phases_executor.py",
}

#: 模块内部辅助函数 → 由哪个**已接线入口**覆盖。
#: 登记它们是为了：① 断言它们确实只被入口调用（不被人绕过入口直接用）；
#: ② 入口一旦消失，它们一起进 ALLOWED_DEAD 审查。
INTERNAL_HELPERS: Dict[str, Tuple[str, str]] = {
    # 辅助函数: (定义文件, 覆盖它的已接线入口)
    "build_chain_finding": ("vulnclaw/ai/orchestration/correlate.py", "correlate_findings"),
    "parse_chains": ("vulnclaw/ai/orchestration/correlate.py", "correlate_findings"),
}

#: 允许"当前无生产调用点"的符号 → **必须**说明理由与恢复条件。
#: 白名单不是免责声明：每条都必须能被下一个人验证。
ALLOWED_DEAD: Dict[str, str] = {
    "execute_chain": (
        "真执行通路，默认三重闸（链闭合 → allow_real → danger_guard）全部关闭。"
        "生产编排器尚未接管，属**已知未接线**而非遗漏："
        "接线前置是 core/chain_proof 的判据层（2026-10-27 已落地），"
        "下一步由 run_chain_planner_line 在 allow_real=True 时调用。"
        "恢复条件：planning/line.py 出现 execute_chain 调用点。"
    ),
}


def _iter_src_files():
    for dirpath, dirnames, filenames in os.walk(SRC):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for fn in filenames:
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def _strip_comments_and_docstrings(text: str) -> str:
    """去掉注释与 docstring，避免"文档里提到函数名"被算成接线。"""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return text
    lines = text.split("\n")
    drop: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start)
            for ln in range(start, end + 1):
                drop.add(ln)
    return "\n".join(l for i, l in enumerate(lines, 1) if i not in drop)


def _dispatch_table_refs(symbol: str, own_rel: str) -> List[Tuple[str, int, str]]:
    """**同模块内**的派发表引用。

    为什么这算接线：执行器是通过
    ``getattr(self, _CHAIN_EXECUTORS[goal])`` 动态绑定的，
    唯一"引用"就是派发表里的**字符串值**。若把"同模块引用不算"一刀切，
    就会把真接线报成死分支（假红 ⇒ 守卫反而失效）。
    判定口径：该名字作为字符串字面量出现在**非 `__all__`** 的行上。
    """
    p = os.path.join(SRC, own_rel.replace("/", os.sep))
    if not os.path.isfile(p):
        return []
    try:
        raw = io.open(p, encoding="utf-8", errors="replace").read()
    except Exception:  # noqa: BLE001
        return []
    text = _strip_comments_and_docstrings(raw)
    lines = text.split("\n")
    hits: List[Tuple[str, int, str]] = []
    for m in re.finditer(r"""(["'])%s\1""" % re.escape(symbol), text):
        ln = text[: m.start()].count("\n") + 1
        line = lines[ln - 1].strip() if ln - 1 < len(lines) else ""
        if "__all__" in line:
            continue
        hits.append((own_rel, ln, line[:110]))
    return hits


def _production_refs(symbol: str, own_rel: str) -> List[Tuple[str, int, str]]:
    """`src/` 内的活引用（跨模块调用 + 同模块派发表绑定）。"""
    return _production_refs_cross(symbol, own_rel) or _dispatch_table_refs(symbol, own_rel)


def _production_refs_cross(symbol: str, own_rel: str) -> List[Tuple[str, int, str]]:
    """`src/` 内**非自身模块**的活引用（行号 + 原文）。"""
    pat = re.compile(r"\b%s\b" % re.escape(symbol))
    own_abs = os.path.join(SRC, own_rel.replace("/", os.sep))
    hits: List[Tuple[str, int, str]] = []
    for path in _iter_src_files():
        if os.path.abspath(path) == os.path.abspath(own_abs):
            continue
        try:
            raw = io.open(path, encoding="utf-8", errors="replace").read()
        except Exception:  # noqa: BLE001
            continue
        text = _strip_comments_and_docstrings(raw)
        lines = text.split("\n")
        for m in pat.finditer(text):
            ln = text[: m.start()].count("\n") + 1
            line = lines[ln - 1].strip() if ln - 1 < len(lines) else ""
            if not line or line.startswith("#"):
                continue
            if re.match(r"^(async\s+)?def\s|^class\s", line):
                continue
            # 只排除 `__all__` 条目本身。注意**不能**一刀切排除所有以引号开头的行：
            # `_CHAIN_EXECUTORS = {"chain:x": "_chain_ssrf", ...}` 这种**字符串派发表**
            # 正是执行器的真实接线点（getattr(self, method_name) 靠它解析）。
            if "__all__" in line:
                continue
            rel = os.path.relpath(path, SRC).replace(os.sep, "/")
            hits.append((rel, ln, line[:110]))
    return hits


class TestNoChainDeadBranch:
    """链符号必须有生产调用点，或出现在写明理由的白名单里。"""

    @pytest.mark.parametrize("symbol,own_rel", sorted(CHAIN_SYMBOLS.items()))
    def test_chain_symbol_is_reachable_from_production(self, symbol, own_rel):
        hits = _production_refs(symbol, own_rel)
        if hits:
            return
        assert symbol in ALLOWED_DEAD, (
            "%s 在 src/ 内零生产调用点 —— 这是「写得很好但永不执行」的死分支。\n"
            "要么接线，要么在 ALLOWED_DEAD 里写明为什么允许它是死代码。" % symbol)

    def test_allowed_dead_entries_explain_themselves(self):
        """白名单不是免责声明：每条都要有实质理由 + 恢复条件。"""
        for sym, reason in ALLOWED_DEAD.items():
            assert sym in CHAIN_SYMBOLS, "%s 不在 CHAIN_SYMBOLS，白名单条目悬空" % sym
            assert len(reason) >= 60, "%s 的豁免理由太短，等于没写" % sym
            assert ("恢复条件" in reason or "前置" in reason), (
                "%s 的豁免必须写明恢复条件/接线前置" % sym)

    @pytest.mark.parametrize("helper,spec", sorted(INTERNAL_HELPERS.items()))
    def test_internal_helper_has_no_outside_caller(self, helper, spec):
        """内部辅助函数**不得**被模块外直接调用。

        为什么：辅助函数绕过入口被直接用，等于再造一条平行通路 ——
        本仓库攻击链已经有 5 套互不连通的通路（astra 指出的核心结构问题）。
        它们只应通过自己的入口被间接调用。
        """
        own_rel, entry = spec
        cross = _production_refs_cross(helper, own_rel)
        assert not cross, (
            "%s 是内部辅助函数，却在模块外被直接调用 %s；"
            "必须改为通过入口 %s 调用，避免长出平行通路" % (helper, cross[:2], entry))

    @pytest.mark.parametrize("helper,spec", sorted(INTERNAL_HELPERS.items()))
    def test_internal_helper_entry_is_alive(self, helper, spec):
        """辅助函数的入口本身必须是活的（否则辅助函数连带变成死代码）。"""
        _own_rel, entry = spec
        # 入口已在 CHAIN_SYMBOLS 里被可达性守卫覆盖，这里只确认登记一致
        assert entry in CHAIN_SYMBOLS, (
            "%s 登记的入口 %s 不在 CHAIN_SYMBOLS，守卫漏覆盖" % (helper, entry))

    def test_orchestrator_called_line_methods_are_bound(self):
        """orchestrator 调用的产线方法必须真被 `bind_phase_methods` 绑定。

        为什么要这条：`phases/__init__.bind_phase_methods` **只遍历 `__all__`**
        做 setattr。若一个方法被 orchestrator 调用了却不在 `__all__` 里，
        `self._run_xxx()` 会在运行时 AttributeError —— 而 orchestrator
        那个调用点外层有 try/except，异常会被吞成"该阶段跳过"，
        于是**静默变成又一个死分支**（与本仓库既有历史病同型）。
        """
        import inspect

        import vulnclaw.ai.orchestration.orchestrator as orch

        src = io.open(os.path.join(SRC, "vulnclaw/ai/orchestration/orchestrator.py"),
                      encoding="utf-8", errors="replace").read()
        from vulnclaw.ai.orchestration import phases

        exported = set()
        for mod in phases._PHASES:
            exported |= set(getattr(mod, "__all__", ()))

        # 关键：**排除 orchestrator 自己类里定义的方法**。
        # `_run_agent_coordinator` / `_run_browser_passive` / `_run_extras_block` /
        # `_run_react_gated_deep_dive` 都定义在 orchestrator.py 自身类体内，
        # 不走 bind_phase_methods（那是 phases_* 模块的机制）。
        # 若不加这一步排除，守卫会把 4 个正常方法报成缺陷（假红 ⇒ 守卫失效）。
        try:
            tree = ast.parse(src)
        except SyntaxError:  # pragma: no cover
            pytest.fail("orchestrator.py 无法解析")
        self_defined = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self_defined.add(sub.name)

        called = sorted(set(re.findall(r"self\.(_run_[a-z_]+)\(\)", src)))
        unbound = [m for m in called if m not in exported and m not in self_defined]
        assert not unbound, (
            "orchestrator 调用了这些方法，但它们既不在任何 phases 模块的 __all__ "
            "（⇒ bind_phase_methods 不会绑定）、也不是 orchestrator 自身定义 "
            "⇒ 运行时 AttributeError 会被外层吞掉，静默变成死分支: %s" % unbound)
        # 守卫自检：必须真的解析到 phases 提供的方法，否则等于没覆盖
        assert [m for m in called if m in exported], (
            "没解析到任何由 phases_* 提供并被调用的 _run_* 方法，守卫本身失效了")

    def test_ai_correlate_line_is_wired_and_bound(self):
        """专项：ai_correlate 线的**端到端**接线（orchestrator → 方法 → 绑定）。

        这条对应实测到的真实缺陷：correlate 层写了 300+ 行、单元测试 6 个全绿，
        但生产零调用点。这里一次性钉住三个环节，缺任一环即红。
        """
        import vulnclaw.ai.orchestration.orchestrator as orch
        from vulnclaw.ai.orchestration import phases

        src = io.open(os.path.join(SRC, "vulnclaw/ai/orchestration/orchestrator.py"),
                      encoding="utf-8", errors="replace").read()
        assert "self._run_ai_correlate()" in src, "orchestrator 必须调用 ai_correlate 线"
        assert "_run_ai_correlate" in phases._taskgen.__all__, (
            "必须在 phases_taskgen.__all__ 里，否则 bind_phase_methods 不绑定")

        # 该方法内部必须真的调用 correlate_findings（不是空壳）
        tsrc = io.open(os.path.join(SRC, "vulnclaw/ai/orchestration/phases/phases_taskgen.py"),
                       encoding="utf-8", errors="replace").read()
        body = tsrc.split("async def _run_ai_correlate", 1)[1][:4000]
        assert "correlate_findings(self)" in body, (
            "_run_ai_correlate 必须真的调用 correlate_findings，空壳等于没接线")

    def test_chain_symbols_file_exists(self):
        for sym, rel in CHAIN_SYMBOLS.items():
            p = os.path.join(SRC, rel.replace("/", os.sep))
            assert os.path.isfile(p), "%s 登记的文件不存在: %s" % (sym, rel)

    def test_chain_symbol_is_actually_defined(self):
        """防止符号改名后守卫静默失效（守卫盯一个不存在的名字＝零覆盖）。"""
        for sym, rel in CHAIN_SYMBOLS.items():
            p = os.path.join(SRC, rel.replace("/", os.sep))
            text = io.open(p, encoding="utf-8", errors="replace").read()
            try:
                tree = ast.parse(text)
            except SyntaxError:  # pragma: no cover
                pytest.fail("%s 无法解析: %s" % (rel, sym))
            names = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    names.add(node.name)
                elif isinstance(node, ast.ClassDef):
                    names.add(node.name)
            assert sym in names, "%s 未在 %s 中定义（符号改名？守卫已失效）" % (sym, rel)


class TestCoreProofModulesAllListsAreHonest:
    """`core/` 判据模块的 `__all__` 必须诚实（符号改名/删除不得漂移）。

    为什么单独加：仓库既有的 `tests/test_phase_binding.py::TestAllListsAreHonest`
    只覆盖 4 个 phases 模块（那是 `bind_phase_methods` 的机制）。
    本轮新增的两个**判据模块**在 `core/` 下，不参与 phase 绑定，
    既有守卫**不会**覆盖它们 ⇒ 符号改名后 `__all__` 不更新也不会红，
    正是本仓库反复出现的"假保证"。
    """

    @pytest.mark.parametrize("modname", [
        "vulnclaw.core.chain_proof",
        "vulnclaw.core.hypothesis",
    ])
    def test_all_names_exist_and_are_public(self, modname):
        import importlib

        mod = importlib.import_module(modname)
        exported = list(getattr(mod, "__all__", ()))
        assert exported, "%s 的 __all__ 为空（守卫失去意义）" % modname
        for name in exported:
            obj = getattr(mod, name, None)
            assert obj is not None, (
                "%s.__all__ 里的 %s 不存在（改名或删除后未同步）" % (modname, name))

    @pytest.mark.parametrize("modname", [
        "vulnclaw.core.chain_proof",
        "vulnclaw.core.hypothesis",
    ])
    def test_no_dunder_or_private_in_all(self, modname):
        """`__all__` 不得混入私有/双下划线名字（说明写错了）。"""
        import importlib

        mod = importlib.import_module(modname)
        for name in getattr(mod, "__all__", ()):
            assert not name.startswith("_"), (
                "%s.__all__ 含私有名 %s" % (modname, name))

    def test_deprecated_fingerprint_is_not_used_by_production(self):
        """`claim_fingerprint` 只覆盖 2 字段（astra 批评过的漏洞）⇒ 生产不得使用。

        存在意义：仓库里曾有**两套指纹**并存 ——
        `chain_proof.claim_fingerprint`（弱，只 claim_id+version）
        与 `hypothesis.fingerprint_predicate`（强，覆盖 scope/alternatives/obligations）。
        弱版生产零调用，但它躺在那里就有人会误用。本守卫把"不得误用"变成机械断言。
        """
        import io as _io

        own = os.path.join(SRC, "vulnclaw/core/chain_proof.py")
        hits = []
        for path in _iter_src_files():
            if os.path.abspath(path) == os.path.abspath(own):
                continue                  # 自身定义不算
            text = _io.open(path, encoding="utf-8", errors="replace").read()
            if "claim_fingerprint" in text:
                hits.append(os.path.relpath(path, SRC).replace(os.sep, "/"))
        assert not hits, (
            "claim_fingerprint 已被 fingerprint_predicate 取代（覆盖更全），"
            "生产代码不得再使用它: %s" % hits)

    def test_strong_fingerprint_covers_more_than_two_fields(self):
        """强指纹的覆盖面必须显著大于弱指纹（否则"取代"没有意义）。"""
        from vulnclaw.core.chain_proof import claim_fingerprint
        from vulnclaw.core.hypothesis import PredicateSpec, fingerprint_predicate

        spec = PredicateSpec(predicate_id="p", version="1",
                            required_obligations=("a", "b"),
                            input_schema_digest="s1", code_digest="c1")
        base = dict(scope={"t": "x"}, claim="c", alternatives=("alt",),
                    support_predicate=spec, falsify_predicate=None,
                    required_obligations=("a", "b"))
        strong_a = fingerprint_predicate(**base)
        # 同 claim_id/version，但换 scope ⇒ 强指纹必须变，弱指纹不变
        moved = dict(base, scope={"t": "y"})
        strong_b = fingerprint_predicate(**moved)
        weak_a = claim_fingerprint("c", "1")
        weak_b = claim_fingerprint("c", "1")
        assert strong_a != strong_b, "强指纹必须随 scope 变化"
        assert weak_a == weak_b, (
            "弱指纹不随 scope 变化 —— 这正是它被废弃的原因（会误继承旧见证）")

    def test_hypothesis_public_api_covers_core_operations(self):
        """关键 API 必须在 `__all__` 里，否则调用方只能靠私有名（易碎）。"""
        import vulnclaw.core.hypothesis as H

        for name in ("propose", "declare", "begin_test", "evaluate",
                     "dedupe_key", "fingerprint_predicate",
                     "observations_from_idor_legs", "can_transition"):
            assert name in H.__all__, "%s 未导出 ⇒ 调用方拿不到" % name

    def test_chain_proof_public_api_covers_core_operations(self):
        import vulnclaw.core.chain_proof as C

        for name in ("assess_upload_artifact", "assess_ssrf",
                     "aggregate_chain_strength", "classify_endpoint_role",
                     "is_scanner_own_endpoint", "claim_fingerprint"):
            assert name in C.__all__, "%s 未导出 ⇒ 调用方拿不到" % name


class TestChainExecutionWiring:
    """真执行通路接线守卫（`chain_verifier.execute_chain` 曾是第 2 例死分支）。

    口径：**执行过 ≠ 证明成立**。执行产出必须经 `core/chain_proof` 裁决，
    只有整链 proven（同一次执行 + 完整见证）才配谈入报告。
    """

    def test_allow_real_defaults_off(self):
        """默认必须关闭 ⇒ 与接线前行为逐字一致（真执行是有副作用的动作）。"""
        from vulnclaw.config.settings import Settings
        from vulnclaw.core.settings import settings

        assert Settings.model_fields["chain_planner_allow_real"].default is False
        assert settings.chain_planner_allow_real is False

    def test_step_runner_reports_unregistered_step_as_not_run(self):
        """未登记执行器的步骤必须记 not_run —— **绝不**假装成功。"""
        from vulnclaw.ai.orchestration.planning import line as L

        class _Step:
            capability_id = "chain:no_such_step"
            requires = ()
            produces = ()

        class _O:
            pass

        import asyncio

        r = asyncio.run(L._make_step_runner(_O())(_Step()))
        assert r.get("executed") is False
        assert "no_executor_for_step" in str(r.get("reason"))

    def test_unexecuted_chain_is_never_proven(self):
        from vulnclaw.ai.orchestration.planning import line as L

        r = L._adjudicate_execution(object(), {"executed": False, "reason": "x"})
        assert r["strength"] == "static_only"
        assert r["claim_status"] == "inconclusive", "未执行 ⇒ 绝不 proven"

    def test_all_steps_proven_same_run_is_proven(self):
        from vulnclaw.ai.orchestration.planning import line as L

        class _C:
            id = "chain1"

        res = {"executed": True, "results": [
            {"capability": "a", "executed": True},
            {"capability": "b", "executed": True}]}
        r = L._adjudicate_execution(_C(), res)
        assert r["claim_status"] == "proven"
        assert r["strength"] == "executed_once"

    def test_step_error_does_not_count_as_proven(self):
        """单步报错必须如实记为未证明，不能被当成成功。"""
        from vulnclaw.ai.orchestration.planning import line as L

        class _C:
            id = "chain1"

        res = {"executed": True, "results": [
            {"capability": "a", "executed": True},
            {"capability": "b", "executed": False, "error": "boom"}]}
        r = L._adjudicate_execution(_C(), res)
        assert r["claim_status"] != "proven"
        assert "b" in r.get("failed_steps", [])

    def test_step_seed_never_invents_evidence(self):
        """步骤→finding 种子的投影**不得**凭空造证据（否则执行器会被假证据喂出 finding）。"""
        from vulnclaw.ai.orchestration.planning import line as L

        class _Step:
            capability_id = "chain:x"
            path = ""
            requires = ()
            produces = ()

        seed = L._step_to_finding_seed(_Step())
        assert seed["url"] == ""
        assert seed["evidence"] == "", "不得凭空造 evidence"
        assert seed["parameter"] == ""

    def test_executor_table_is_not_empty(self):
        """注册表为空 ⇒ 整条真执行通路静默空转（又一类死分支）。"""
        from vulnclaw.ai.orchestration.planning import line as L

        assert L._registered_step_executors(), (
            "执行器注册表为空 ⇒ 真执行没有任何步可跑，却仍会报 executed=True")


class TestPlannerSeesChainCapabilities:
    """规划器**必须**看得见内置链能力（第 2 例死分支的结构根因）。

    实测（2026-10-27）：`build_capabilities` 只从 IR endpoints / IR transitions /
    findings 构建，`CHAIN_CAPABILITIES` 的 4 条 `chain:*` 能力**只**在 `_step_pool()`
    里被 `parse_chain_paths` 合并 ⇒ **后向搜索规划器完全看不见它们**。
    后果：`run_chain_planner_line` 规划出的链里永远不会出现 `chain:*` 步骤，
    只能拼出"访问某端点"这类与攻击链无关的序列 ——
    astra 说的"跑得通但产出与链无关"。
    """

    def test_build_capabilities_includes_chain_capabilities(self):
        from vulnclaw.ai.orchestration.planning.capabilities import (
            CHAIN_CAPABILITIES,
            build_capabilities,
        )

        caps = build_capabilities(None, [])
        ids = {c.id for c in caps}
        for c in CHAIN_CAPABILITIES:
            assert c.id in ids, (
                "%s 未进入规划器动作集 ⇒ 规划器永远规划不出链步骤" % c.id)

    def test_planner_produces_real_chain_steps(self):
        """端到端：给定 SSRF finding，必须规划出含 chain:* 步骤的可行链。"""
        from vulnclaw.ai.orchestration.planning.capabilities import build_capabilities
        from vulnclaw.ai.orchestration.planning.planner import plan_chains

        findings = [{"type": "SSRF", "url": "http://t/f?u=1", "parameter": "u"}]
        goals = [{"id": "internal_access",
                  "requires_facts": ["access:internal_service"]}]
        caps = build_capabilities(None, findings)
        chains = plan_chains(ir=None, findings=findings, goals=goals,
                             capabilities=caps, initial_facts=["finding:ssrf"],
                             allow_side_effect=False, max_chains=3, max_depth=6)
        feasible = [c for c in chains if c.feasible]
        assert feasible, "有 SSRF finding 且链能力已纳入，却规划不出可行链"
        steps = [s.capability_id for c in feasible for s in c.steps]
        assert any(str(s).startswith("chain:") for s in steps), (
            "规划结果里没有任何 chain:* 步骤 ⇒ 规划器又退化成只看 IR 端点: %s" % steps)

    def test_without_chain_capabilities_planner_cannot_reach_goal(self):
        """RED 对照：关掉并入（旧行为）⇒ 目标事实无从获得（feasible=False）。

        这条把"修复前是什么样"钉成断言，防止有人以为这个开关可有可无。
        """
        from vulnclaw.ai.orchestration.planning.capabilities import build_capabilities
        from vulnclaw.ai.orchestration.planning.planner import plan_chains

        findings = [{"type": "SSRF", "url": "http://t/f?u=1", "parameter": "u"}]
        goals = [{"id": "internal_access",
                  "requires_facts": ["access:internal_service"]}]
        caps = build_capabilities(None, findings,
                                  include_chain_capabilities=False)
        chains = plan_chains(ir=None, findings=findings, goals=goals,
                             capabilities=caps, initial_facts=["finding:ssrf"],
                             max_chains=3, max_depth=6)
        assert not [c for c in chains if c.feasible], (
            "不并入链能力时不应规划出可行链（否则说明目标靠 IR 端点就能达成，"
            "本守卫失去意义）")

    def test_chain_capabilities_survive_dedup(self):
        """链能力不得被 IR/ findings 动作覆盖（同 id 保留先到者）。"""
        from vulnclaw.ai.orchestration.planning.capabilities import (
            CHAIN_CAPABILITIES,
            Capability,
            build_capabilities,
        )

        caps = build_capabilities(None, [], extra=[])
        by_id = {c.id: c for c in caps}
        for c in CHAIN_CAPABILITIES:
            assert by_id[c.id].kind == "chain", (
                "%s 被非链动作覆盖（kind=%s）" % (c.id, by_id[c.id].kind))


class TestChainCapabilitiesHaveExecutors:
    """每条链能力都必须有执行器，或显式标注"仅规划"。

    `_CHAIN_EXECUTORS` 只登记 2 条，而 `CHAIN_CAPABILITIES` 有 4 条：
    前 2 条是**路径中间步**（establish 事实），后 2 条是**末步**（有 impact）。
    只有末步需要执行器。这条守卫把"哪些步必须可执行"变成结构断言，
    避免以后新增末步却忘了登记执行器（那样路径会被解析出来、派发时却静默跳过）。
    """

    def test_every_impact_capability_has_executor(self):
        from vulnclaw.ai.orchestration.phases.phases_executor import _CHAIN_EXECUTORS
        from vulnclaw.ai.orchestration.planning.capabilities import (
            CHAIN_CAPABILITIES,
            _IMPACT_PREFIXES,
        )

        impact_caps = [
            c.id for c in CHAIN_CAPABILITIES
            if any(str(f).lower().startswith(_IMPACT_PREFIXES) for f in c.produces)
        ]
        assert impact_caps, "CHAIN_CAPABILITIES 里必须至少有一条产生 impact 的末步"
        missing = [c for c in impact_caps if c not in _CHAIN_EXECUTORS]
        assert not missing, (
            "这些末步会产生 impact 却没有执行器 ⇒ 路径解析得出来、派发时静默跳过: %s"
            % missing)

    def test_every_executor_targets_a_real_capability(self):
        from vulnclaw.ai.orchestration.phases.phases_executor import _CHAIN_EXECUTORS
        from vulnclaw.ai.orchestration.planning.capabilities import CHAIN_CAPABILITIES

        ids = {c.id for c in CHAIN_CAPABILITIES}
        for cap_id in _CHAIN_EXECUTORS:
            assert cap_id in ids, (
                "%s 在 _CHAIN_EXECUTORS 里登记，但 CHAIN_CAPABILITIES 里没有"
                " ⇒ 这个执行器永远派发不到（假旋钮）" % cap_id)

    def test_executor_methods_are_exported(self):
        """执行器必须真被绑定（在 `__all__` 里），否则 getattr 拿不到。"""
        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        for cap_id, method in pe._CHAIN_EXECUTORS.items():
            assert method in pe.__all__, (
                "%s -> %s 不在 __all__ ⇒ 永不被绑定" % (cap_id, method))
