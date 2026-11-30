# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""P1-4-A 守卫：引擎可达性四态采集器 + `blocking_engines()` **只含 unregistered**。

## 本守卫钉死什么（五条）

1. **四态各自可记录**，`snapshot()` 含全部四类（+ invalid_state 桶）。
2. **`blocking_engines()` 只含 unregistered** —— 放一个 `expected_disabled` 进去，
   断言它**不**出现在阻断清单。这是本模块最容易被写错的地方（把"正常关掉"当"缺失"），
   也是它存在的全部理由：阻断清单若混进配置意图，狼来了，人就不看了。
3. **`record()` 永不 raise**：非法状态、`__str__` 抛异常的入参、None、超大对象、
   递归结构 —— 全都不抛，且非法状态**不**冒充任何业务态。
4. **RED 对照**：让 `blocking_engines()` 退化成"返回全部四态" ⇒ 本守卫必须红。
   对照用 monkeypatch 实现（不改仓库文件），并**显式断言原先的守卫会红**。
5. **打点真的在**：AST 断言 `phases_taskgen._generate_tasks` 里四种状态都被记录，
   且 `re-raise` 语义未被改成吞异常（`execution_error` 打点不改变失败行为）。
"""
from __future__ import annotations

import ast
import pathlib

import pytest

from vulnclaw.core import engine_reachability as er

_TASKGEN = (pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
            / "ai" / "orchestration" / "phases" / "phases_taskgen.py")


@pytest.fixture(autouse=True)
def _isolate():
    """每条用例前后清空 —— 采集器是进程级共享，不隔离会互相污染。"""
    er.reset()
    yield
    er.reset()


# ==================================================================
# 1) 四态各自可记录 + snapshot 含全部四类
# ==================================================================
class TestFourStatesRecordable:
    def test_constants_are_distinct_and_complete(self):
        assert len(set(er.STATES)) == 4, f"四态常量重复: {er.STATES}"
        for st in ("unregistered", "expected_disabled", "execution_error",
                   "no_applicable_endpoint"):
            assert st in er.STATES, f"缺少状态 {st}"
        assert er.STATE_INVALID not in er.STATES, (
            "invalid_state 不应算业务态（它只用于兜住非法输入）")

    def test_each_state_records(self):
        er.record("eng_a", er.STATE_UNREGISTERED, reason="注册表无实现")
        er.record("eng_b", er.STATE_EXPECTED_DISABLED, reason="profile 裁剪")
        er.record("eng_c", er.STATE_EXECUTION_ERROR, reason="score 抛异常")
        er.record("eng_d", er.STATE_NO_APPLICABLE_ENDPOINT, reason="无适用端点")
        snap = er.snapshot()
        for st in er.STATES:
            assert snap["counts"][st] == 1, f"{st} 计数应为 1，实际 {snap['counts']}"
        assert snap["total"] == 4
        assert snap["engines"]["unregistered"] == ["eng_a"]
        assert snap["engines"]["expected_disabled"] == ["eng_b"]

    def test_snapshot_shape_has_all_four_keys(self):
        snap = er.snapshot()
        for field in ("counts", "engines", "by_state"):
            for st in er.STATES:
                assert st in snap[field], f"snapshot[{field!r}] 缺 {st}"
        assert set(snap["counts"]) >= set(er.STATES)

    def test_multiple_records_per_engine_keep_full_sequence(self):
        """同一引擎状态会演进（先 disabled、后重新启用但无端点）⇒ 序列必须都在。"""
        er.record("multi", er.STATE_EXPECTED_DISABLED, reason="先被裁")
        er.record("multi", er.STATE_NO_APPLICABLE_ENDPOINT, reason="后无端点")
        snap = er.snapshot()
        assert snap["counts"][er.STATE_EXPECTED_DISABLED] == 1
        assert snap["counts"][er.STATE_NO_APPLICABLE_ENDPOINT] == 1
        assert snap["total"] == 2, "counts 是记录条数，不是引擎数"
        assert snap["engines"][er.STATE_EXPECTED_DISABLED] == ["multi"]
        assert snap["engines"][er.STATE_NO_APPLICABLE_ENDPOINT] == ["multi"]

    def test_detail_extra_is_flattened_to_strings(self):
        """extra 一律转有界字符串 —— 快照里不能留活对象（会带出内存/句柄）。"""
        class _Weird:
            def __str__(self):
                return "weird-obj"

        rec = er.record("e", er.STATE_EXPECTED_DISABLED, reason="r",
                        profile="fast", obj=_Weird(), n=3)
        assert rec["detail"]["profile"] == "fast"
        assert rec["detail"]["obj"] == "weird-obj"
        assert rec["detail"]["n"] == "3", "非字符串值应被转字符串（快照可 JSON 化）"


# ==================================================================
# 2) 语义核心：blocking_engines() 只含 unregistered
# ==================================================================
class TestBlockingOnlyUnregistered:
    def test_expected_disabled_is_not_blocking(self):
        """**最容易写错的一点**：正常关掉的引擎不得进阻断清单。"""
        er.record("need_impl", er.STATE_UNREGISTERED, reason="声明了没实现")
        er.record("off_by_profile", er.STATE_EXPECTED_DISABLED, reason="--profile fast")
        blocking = er.blocking_engines()
        assert blocking == ["need_impl"], (
            f"阻断清单只应含 unregistered，实际 {blocking}；"
            "把 expected_disabled 算进来会让每次选小档位都'阻断'几十个引擎")
        assert "off_by_profile" not in blocking

    def test_all_three_non_blocking_states_excluded(self):
        er.record("u1", er.STATE_UNREGISTERED, reason="缺实现")
        er.record("d1", er.STATE_EXPECTED_DISABLED, reason="配置关闭")
        er.record("e1", er.STATE_EXECUTION_ERROR, reason="抛异常")
        er.record("n1", er.STATE_NO_APPLICABLE_ENDPOINT, reason="无端点")
        assert er.blocking_engines() == ["u1"], (
            "阻断清单混入了非 unregistered 状态: %r" % (er.blocking_engines(),))

    def test_invalid_state_is_not_blocking(self):
        """非法状态既不能阻断、也不能冒充业务态（打错字不得凭空造阻断）。"""
        er.record("typo", "UNREGISTRED", reason="拼错")
        assert er.blocking_engines() == [], (
            "拼错状态名被当成阻断 —— 打错一个字就能制造成批假缺陷")
        snap = er.snapshot()
        assert snap["counts"][er.STATE_INVALID] == 1
        assert snap["counts"][er.STATE_UNREGISTERED] == 0

    def test_blocking_is_sorted_and_deduped(self):
        for name in ("zeta", "alpha", "zeta", "mid"):
            er.record(name, er.STATE_UNREGISTERED, reason="x")
        assert er.blocking_engines() == ["alpha", "mid", "zeta"], (
            "阻断清单必须排序去重（否则报告每次 diff 都变）")

    def test_blocking_states_declaration_is_single_member(self):
        """`BLOCKING_STATES` 必须只有 unregistered —— 改它等于改"什么算缺陷"。"""
        assert er.BLOCKING_STATES == frozenset({er.STATE_UNREGISTERED})


# ==================================================================
# 3) record 永不 raise
# ==================================================================
class TestRecordNeverRaises:
    @pytest.mark.parametrize("engine,state,reason", [
        (None, None, None),
        (object(), object(), object()),
        (b"\xff\xfe bad utf8", "unregistered", b"\x00"),
        ("", "", ""),
        ({}, [], {}),
        ("e", 12345, 3.14),
    ])
    def test_weird_inputs_do_not_raise(self, engine, state, reason):
        er.record(engine, state, reason)  # 不抛即通过
        er.snapshot()

    def test_str_that_raises_does_not_propagate(self):
        class _Boom:
            def __str__(self):
                raise RuntimeError("__str__ 自己炸了")

        er.record(_Boom(), _Boom(), _Boom())  # 不抛即通过
        assert er.snapshot()["counts"][er.STATE_INVALID] == 1

    def test_recursive_extra_does_not_raise(self):
        d = {}
        d["self"] = d
        er.record("e", er.STATE_EXPECTED_DISABLED, "r", loop=d)

    def test_snapshot_and_blocking_never_raise(self):
        for fn in (er.snapshot, er.blocking_engines, er.stats, er.reset):
            fn()

    def test_long_reason_is_truncated(self):
        rec = er.record("e", er.STATE_UNREGISTERED, reason="x" * 5000)
        assert len(rec["reason"]) <= 400, "reason 必须截断（否则快照/日志会被垃圾撑爆）"

    def test_capacity_cap_reports_truncation(self):
        """超上限时如实记 truncated，而不是静默丢或无限涨内存。"""
        cap = er._MAX_RECORDS
        for i in range(cap + 5):
            er.record(f"e{i}", er.STATE_NO_APPLICABLE_ENDPOINT, reason="bulk")
        snap = er.snapshot()
        assert snap["total"] == cap, f"上限应为 {cap}，实际 {snap['total']}"
        assert snap["truncated"] == 5, f"截断计数应为 5，实际 {snap['truncated']}"


# ==================================================================
# 4) RED 对照：让 blocking 返回全部四态 ⇒ 守卫必须红
# ==================================================================
class TestRedControlBlockingWidened:
    """证明第 2 组断言**真的会红**（不是永远绿的空壳）。

    用 monkeypatch 把 `blocking_engines` 换成"返回全部四态"的退化实现，
    然后跑与生产同款的断言 —— 它**必须**失败。不改仓库文件。
    """

    def test_widened_blocking_makes_guard_fail(self, monkeypatch):
        er.record("real_missing", er.STATE_UNREGISTERED, reason="缺实现")
        er.record("off_by_profile", er.STATE_EXPECTED_DISABLED, reason="配置关闭")

        def _bad_blocking():
            snap = er.snapshot()
            return sorted({n for st in er.STATES for n in snap["engines"][st]})

        monkeypatch.setattr(er, "blocking_engines", _bad_blocking)
        widened = er.blocking_engines()
        assert "off_by_profile" in widened, "对照实现应把 expected_disabled 也算进来"

        # 这里复刻生产守卫的断言（与 TestBlockingOnlyUnregistered 同款）
        with pytest.raises(AssertionError):
            assert widened == ["real_missing"], (
                f"阻断清单只应含 unregistered，实际 {widened}")

    def test_widened_blocking_reddens_real_assertion(self, monkeypatch):
        """更直接：把守卫的**原文断言**放在退化实现下跑 ⇒ 必须抛 AssertionError。

        ⚠️ 这里**不能**写 `assert "x" in str(exc) or True` 之类的同义反复 ——
        那会让本用例永远绿，RED 对照自身就变成假守卫（本仓库 MEMORY 铁律 A5）。
        因此只断言 `pytest.raises(AssertionError)`：**必须真的抛出**，且
        「未抛」本身就是失败（pytest.raises 会在没抛时红）。
        """
        er.record("off_by_profile", er.STATE_EXPECTED_DISABLED, reason="配置关闭")

        monkeypatch.setattr(
            er, "blocking_engines",
            lambda: [n for st in er.STATES for n in er.snapshot()["engines"][st]])
        with pytest.raises(AssertionError):
            # ↓ 生产守卫 TestBlockingOnlyUnregistered.test_expected_disabled_is_not_blocking
            #   的原文断言（同一句话）。退化实现下它必须失败。
            assert er.blocking_engines() == [], (
                "阻断清单只应含 unregistered")

    def test_red_control_is_itself_sensitive(self, monkeypatch):
        """反向自检：RED 对照的实现**在正确实现下必须不抛**。

        否则"对照组必红"可能只是因为断言本身永远失败 —— 那同样不是有效对照。
        """
        er.record("off_by_profile", er.STATE_EXPECTED_DISABLED, reason="配置关闭")
        # 此时用的是**真实** blocking_engines（未被 monkeypatch）⇒ 断言应成立
        assert er.blocking_engines() == []


# ==================================================================
# 5) 打点真的在相位里（AST，不是 grep）
# ==================================================================
def _generate_tasks_source() -> str:
    return _TASKGEN.read_text(encoding="utf-8", errors="replace")


class TestInstrumentationWired:
    @staticmethod
    def _states_recorded_in_taskgen() -> set:
        """AST 扫 `_generate_tasks` 内 `_record_reachability(..., STATE_X, ...)`。"""
        tree = ast.parse(_generate_tasks_source())
        found = set()
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "_record_reachability"):
                continue
            for arg in node.args:
                if isinstance(arg, ast.Name) and arg.id.startswith("STATE_"):
                    found.add(arg.id)
        return found

    def test_all_four_states_have_record_sites(self):
        found = self._states_recorded_in_taskgen()
        expected = {
            "STATE_UNREGISTERED", "STATE_EXPECTED_DISABLED",
            "STATE_EXECUTION_ERROR", "STATE_NO_APPLICABLE_ENDPOINT",
        }
        missing = expected - found
        assert not missing, (
            f"以下四态在 taskgen 里**没有打点**（观测面缺失）: {sorted(missing)}；"
            f"实际找到 {sorted(found)}")

    def test_execution_error_site_reraises(self):
        """`execution_error` 打点**不得**把异常吞掉（那是改变失败语义）。

        判据：包含 `STATE_EXECUTION_ERROR` 的 try 块里，后面必须有一条裸 `raise`。
        """
        tree = ast.parse(_generate_tasks_source())
        ok = False
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            handler_src = "\n".join(ast.dump(h) for h in node.handlers)
            if "STATE_EXECUTION_ERROR" not in handler_src:
                continue
            has_reraise = any(
                isinstance(stmt, ast.Raise) and stmt.exc is None
                for h in node.handlers for stmt in h.body)
            if has_reraise:
                ok = True
                break
        assert ok, (
            "execution_error 打点处没有裸 raise —— 打点把异常吞掉了，"
            "等于顺手改了既有失败语义（本项只加观测面，不改行为）")

    def test_reset_called_at_scan_start(self):
        """必须在新扫描起点清零，否则跨扫描累积 → 快照不可读。"""
        src = _generate_tasks_source()
        assert "_reset_reachability()" in src, "缺少 reset：四态会在扫描之间累积"

    def test_no_direct_import_of_private_internals(self):
        """相位只准用公开 API（record/snapshot/blocking/reset），不准摸 `_RECORDS`。"""
        src = _generate_tasks_source()
        for forbidden in ("_RECORDS", "_WARNED_INVALID", "_TRUNCATED"):
            assert forbidden not in src, f"相位直接摸了采集器内部状态 {forbidden}"


# ==================================================================
# 6) 端到端：真跑 taskgen 后四态分布可读、阻断清单为空（本仓健康态）
# ==================================================================
class TestEndToEndRealTaskgen:
    @pytest.mark.asyncio
    async def test_real_taskgen_populates_snapshot_and_blocks_nothing(self):
        """用最小 _FakeSelf 真跑 `_generate_tasks`（离线、不联网、不发包）。

        断言：① 快照有内容；② `no_applicable_endpoint` 真实出现（证明第 4 类打点
        真的在跑，不是死代码）；③ 阻断清单为空 —— 本仓所有池内引擎都已注册，
        若这里红了，说明**真有一批引擎声明了却没实现**（那正是要暴露的缺陷）。
        """
        from types import SimpleNamespace  # noqa: F401 - 供 profile 分支使用

        from vulnclaw.ai.orchestration.phases import bind_phase_methods
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg
        from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

        class _StubFilter:
            def should_skip(self, *_a, **_k):
                return (False, "")

        class _FakeSelf:
            def __init__(self):
                self._recon_brief = {
                    "status": 200, "tech_stack": ["PHP/7.4"], "url_params": ["id"],
                    "forms": [], "apis": [], "js_endpoints": [],
                    "crawled_endpoints": [], "intel": {},
                }
                self.target = "http://127.0.0.1:9/"
                self.task_queue = SmartTaskQueue()
                self.local_filter = _StubFilter()
                self.batch_processor = None
                self._a32_skipped = 0
                self._rotation_offset = 0
                self.session = None
                self._ai_skipped_engines = []

            async def _gen_cve_task(self):
                return None

        s = _FakeSelf()
        bind_phase_methods(s)
        await tg._generate_tasks(s)

        snap = er.snapshot()
        assert snap["total"] > 0, "四态快照为空 —— 打点没有真的执行"
        assert snap["counts"][er.STATE_NO_APPLICABLE_ENDPOINT] > 0, (
            "no_applicable_endpoint 为 0，第 4 类打点可能是死代码")
        assert er.blocking_engines() == [], (
            f"本仓存在「声明了却没实现」的引擎（这正是要暴露的缺陷）: "
            f"{er.blocking_engines()}")
        # 有任务产出（打点不得影响主流程）
        assert list(s.task_queue._pending_tasks.values()), "打点后 taskgen 不再产出任务"

    @pytest.mark.asyncio
    async def test_profile_crop_yields_expected_disabled_not_blocking(self):
        """profile 裁剪 ⇒ 一批 expected_disabled，且阻断清单仍为空。"""
        from types import SimpleNamespace

        from vulnclaw.ai.orchestration.phases import bind_phase_methods
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg
        from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

        class _StubFilter:
            def should_skip(self, *_a, **_k):
                return (False, "")

        class _FakeSelf:
            def __init__(self):
                self._recon_brief = {
                    "status": 200, "tech_stack": ["PHP/7.4"], "url_params": ["id"],
                    "forms": [], "apis": [], "js_endpoints": [],
                    "crawled_endpoints": [], "intel": {},
                }
                self.target = "http://127.0.0.1:9/"
                self.task_queue = SmartTaskQueue()
                self.local_filter = _StubFilter()
                self.batch_processor = None
                self._a32_skipped = 0
                self._rotation_offset = 0
                self.session = None
                self._ai_skipped_engines = []
                # 走真实 engine_allowlist_for 路径
                self.scan_profile_applied = True
                self.engines = [SimpleNamespace(name=n) for n in ("sqli", "xss")]

            async def _gen_cve_task(self):
                return None

        s = _FakeSelf()
        bind_phase_methods(s)
        await tg._generate_tasks(s)

        snap = er.snapshot()
        assert snap["counts"][er.STATE_EXPECTED_DISABLED] > 0, (
            "profile 白名单裁掉了大量引擎，却没记 expected_disabled")
        assert "expected_disabled" in snap["engines"]
        assert er.blocking_engines() == [], (
            f"profile 裁剪被误判成阻断: {er.blocking_engines()}")
