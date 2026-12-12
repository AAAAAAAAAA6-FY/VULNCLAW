# -*- coding: utf-8 -*-
"""P2-9 队列确定性 + P3-1 冷启动分层表 —— 守卫（2026-10-25）。

## 为什么两件事共用一个文件（先说清楚，免得后人以为放错）

本批交付的写域只放开两个新测试文件：`tests/test_replay_record.py`
（指纹/留痕 API 本体）与本文件。P3-1 的守卫**没有任何既有文件可以追加**，
所以它落在这里，并在类 docstring 里单独说明数据来源与重跑命令。

两个主题的共同点其实是同一个：**"同输入 ⇒ 同行为"**。
- P2-9 盯的是**出队顺序**（同候选集不得因随机采样而变）；
- P3-1 盯的是**超时先验**（新表不得在开关关闭时偷偷改变基线）。

## 本文件钉住的核心结论（P2-9）

1. `smart_queue.py` **自身没有随机源**（设计文档"去随机性"的前提是错的）；
2. 非确定性来自可选挂件 `bandit.py` 的 `random.betavariate`（Thompson 采样），
   用两个**固定 seed** 可复现地证明它确实能改变出队序；
3. 打点（P2-9 留痕）**没有改变**出队顺序 —— 同优先级严格 FIFO；
4. 同一 seed 出队序可复现 ⇒ 留痕记下 random state 指纹后，回放可比对。

## 本文件钉住的核心结论（P3-1）

1. 分层表每档必须有 `n` / `source` / `method`；
2. `n < 30` 的档必须标"不足"，且**不得**给出软/硬数值；
3. `target_class` 层实测样本不足（每档独立目标 1~6）⇒ 必须显式 `insufficient`；
4. 开关**默认关闭**时行为与旧版逐字一致（等于 `timeout_resolver.DEFAULT_TIMEOUT_S`）。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vulnclaw.core import replay_record as rr  # noqa: E402
from vulnclaw.core.replay_record import fingerprint, replay_record_path  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_replay_ledger(tmp_path, monkeypatch):
    """隔离回放账本目录（不让测试写进真实 `_runtime_cache/ledger/`）。"""
    from vulnclaw.core import task_ledger

    monkeypatch.setattr(task_ledger, "LEDGER_DIR", str(tmp_path), raising=False)
    monkeypatch.setattr(rr, "_disabled", False, raising=False)
    yield tmp_path


# =====================================================================
# P2-9：队列侧确定性
# =====================================================================
class TestQueueDeterminism:
    """队列「同输入两次构造 ⇒ 指纹相同」；并钉住非确定性的真实来源。"""

    @staticmethod
    def _tasks():
        return [
            {"engine": "sqli", "url": "http://t/a", "param": "id", "source": "taskgen"},
            {"engine": "xss", "url": "http://t/b", "param": "q", "source": "taskgen"},
            {"engine": "lfi", "url": "http://t/c", "param": "file", "source": "crawled"},
            {"engine": "ssrf", "url": "http://t/d", "param": "url", "source": "api"},
        ]

    async def _drain(self, bandit, priority=5):
        from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

        q = SmartTaskQueue(max_size=1000, bandit=bandit)
        for t in self._tasks():
            await q.add_task(dict(t), priority=priority)
        order = []
        while True:
            got = await q.get_next_full()
            if got is None:
                break
            tid, td = got
            order.append((td.get("engine"), td.get("url"), td.get("param")))
            await q.complete_task(tid, success=True)
        return q, order

    # ---------------- 指纹稳定性 ----------------
    def test_candidate_fingerprint_identical_across_two_queues(self):
        """同输入两次构造候选集 ⇒ 指纹相同（回放的前提）。"""
        async def go():
            from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

            fps = []
            for _ in range(2):
                q = SmartTaskQueue(max_size=1000, bandit=None)
                for t in self._tasks():
                    await q.add_task(dict(t), priority=5)
                fps.append(fingerprint(q._replay_candidates))
                await q.mark_production_done(1)
            return fps

        fps = asyncio.run(go())
        assert fps[0] == fps[1]
        assert len(fps[0]) == 64

    def test_candidate_fingerprint_ignores_enqueue_order(self):
        """入队顺序颠倒 ⇒ 候选集指纹仍相同（集合语义）。"""
        async def go():
            from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

            out = []
            for seq in (self._tasks(), list(reversed(self._tasks()))):
                q = SmartTaskQueue(max_size=1000, bandit=None)
                for t in seq:
                    await q.add_task(dict(t), priority=5)
                out.append(fingerprint(q._replay_candidates))
                await q.mark_production_done(1)
            return out

        out = asyncio.run(go())
        assert out[0] == out[1]

    # ---------------- 零回归：打点不得改顺序 ----------------
    def test_instrumentation_does_not_change_dispatch_order(self):
        """打点必须零回归：无 bandit 时出队序 = 按入队序的严格 FIFO。"""
        async def go():
            return await self._drain(None)

        _, order = asyncio.run(go())
        expected = [(t["engine"], t["url"], t["param"]) for t in self._tasks()]
        assert order == expected, "同优先级下必须严格 FIFO（打点不得插队）"

    def test_replay_note_does_not_touch_priority(self):
        """留痕只读：候选明细里的 priority 是**副本**，改它不得影响队列内任务对象。"""
        async def go():
            from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

            q = SmartTaskQueue(max_size=100, bandit=None)
            for t in self._tasks():
                await q.add_task(dict(t), priority=7)
            recorded = [c.get("priority") for c in q._replay_candidates]
            live = sorted({t.priority for t in q._pending_tasks.values()})
            return recorded, live

        recorded, live = asyncio.run(go())
        assert recorded == [7, 7, 7, 7]
        assert live == [7]

    # ---------------- 落盘幂等 ----------------
    def test_flush_is_idempotent_and_one_line(self):
        """`flush_replay_record` 幂等：重复触发只落一条。"""
        async def go():
            from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

            q = SmartTaskQueue(max_size=100, bandit=None)
            for t in self._tasks():
                await q.add_task(dict(t), priority=5)
            return (q.flush_replay_record(reason="explicit"),
                    q.flush_replay_record(reason="explicit"),
                    q.flush_replay_record(reason="again"))

        r1, r2, r3 = asyncio.run(go())
        assert isinstance(r1, dict)
        assert r2 is None and r3 is None
        with open(replay_record_path(), encoding="utf-8") as f:
            lines = [ln for ln in f if ln.strip()]
        assert len(lines) == 1
        rec = json.loads(lines[0])
        assert rec["candidate_count"] == len(self._tasks())
        assert rec["strategy"]["kind"] == "none"

    def test_production_done_flushes_once(self):
        """封板即落记录，且候选数 = 实际入队数（两次封板不得落两条）。"""
        async def go():
            from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

            q = SmartTaskQueue(max_size=100, bandit=None)
            for t in self._tasks():
                await q.add_task(dict(t), priority=5)
            await q.mark_production_done(2)
            await q.mark_production_done(1)

        asyncio.run(go())
        with open(replay_record_path(), encoding="utf-8") as f:
            lines = [ln for ln in f if ln.strip()]
        assert len(lines) == 1
        rec = json.loads(lines[0])
        assert rec["candidate_count"] == len(self._tasks())
        assert rec["reason"] == "production_done"

    # ---------------- 真随机源定位（P2-9 核心结论） ----------------
    def test_smart_queue_has_no_random_source(self):
        """P2-9 前提纠错：`smart_queue.py` 自身**没有**任何随机源。

        用 AST 而不是 grep：本文件与 `smart_queue.py` 的注释里都写着
        `random.betavariate`（解释非确定性来源），纯文本匹配会把注释误判成代码。
        """
        import ast

        path = os.path.join(_SRC, "vulnclaw", "ai", "orchestration", "smart_queue.py")
        with open(path, encoding="utf-8") as f:
            src = f.read()
        tree = ast.parse(src)

        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
        assert not any(m == "random" or m.startswith("random.")
                       for m in imported), (
            f"smart_queue.py 出现随机模块 import {imported} —— P2-9 的结论"
            "（队列无随机源）需要重新评估"
        )

        bad = [n.attr for n in ast.walk(tree)
               if isinstance(n, ast.Attribute) and n.attr in ("shuffle", "seed", "betavariate")]
        assert not bad, f"smart_queue.py 出现随机 API 调用 {bad} —— 需重新评估 P2-9"

        # 反向确认：非确定性确实来自 bandit（仓库里 betavariate 的调用点）
        with open(os.path.join(_SRC, "vulnclaw", "ai", "orchestration", "bandit.py"),
                  encoding="utf-8") as f:
            bandit_src = f.read()
        assert "betavariate" in bandit_src, (
            "bandit.py 里找不到 betavariate ⇒ P2-9『非确定性来自 Thompson 采样』结论失效")

    def test_nondeterminism_comes_from_bandit_thompson(self):
        """非确定性的真实来源：bandit 的 Beta 采样（用**显式 seed** 做确定性证明）。

        2026-10-26 更新：原用例靠 `random.seed(seed)` 影响全局 random 来制造差异。
        但本轮修复后 bandit **不再使用全局 random**（那是实测出来的最大单一抖动源，
        见 docs/reports/RUN_TO_RUN_VARIANCE.md：vulns 极差 15 / 波动 17.4%）——
        改为按 (key, hits, fails) 派生确定性子种子，同命中史必然同决策。

        本用例的**意图不变**（证明"随机源确实能改变出队序"且"同 seed 可复现"），
        改法换成构造函数的 `seed=` 注入点：
          · 同 seed ⇒ 同 p ⇒ 同出队序（可复现）
          · 不同 seed ⇒ 不同 p ⇒ 不同出队序（证明它真的在影响调度）
        不写"跑两次看是否不同"（那会 flaky）。
        """
        from vulnclaw.ai.orchestration.bandit import ContextualBandit, key_from_task

        async def order_with_seed(seed):
            b = ContextualBandit(influence=2, seed=seed)
            for t in self._tasks():
                b.record(key_from_task(t, v2=True), hit=False)   # hits=0,fails>=1 ⇒ 走 Thompson
            _, order = await self._drain(b)
            return order

        o1 = asyncio.run(order_with_seed(1))
        o1b = asyncio.run(order_with_seed(1))
        o2 = asyncio.run(order_with_seed(2))
        assert o1 == o1b, "同一 seed 必须可复现（否则连留痕都对不上）"
        assert o1 != o2, (
            "不同 seed 应给出不同出队序 —— 若相等，说明测试数据没触发 Thompson 采样，"
            "该断言失去证明力")

    def test_bandit_is_deterministic_without_explicit_seed(self):
        """**本轮修复的核心**：不传 seed 时，同命中史必须给出同决策。

        这正是 RUN_TO_RUN_VARIANCE 实验定位的病灶：bandit 原先吃**全局** random，
        导致同目标三轮扫出三个候选优先级集合（vulns 极差 15、发现集波动 17.4%）。
        现在改为按 (key, hits, fails) 派生确定性子种子 ⇒ 生产扫描默认可复现。
        """
        from vulnclaw.ai.orchestration.bandit import ContextualBandit, key_from_task

        def _fresh():
            b = ContextualBandit(influence=2)   # 不传 seed
            for t in self._tasks():
                b.record(key_from_task(t, v2=True), hit=False)
            return b

        a, c = _fresh(), _fresh()
        va = [a.adjust(5, key_from_task(t)) for t in self._tasks()]
        vc = [c.adjust(5, key_from_task(t)) for t in self._tasks()]
        assert va == vc, "未传 seed 时同命中史竟给出不同决策（可复现性回归）"

    def test_bandit_strategy_snapshot_recorded(self):
        """有 bandit 时策略快照必须带 state 指纹（回放要判断"策略是否同一份"）。"""
        from vulnclaw.ai.orchestration.bandit import ContextualBandit, key_from_task

        async def go():
            from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

            b = ContextualBandit(influence=2)
            for t in self._tasks():
                b.record(key_from_task(t, v2=True), hit=False)
            q = SmartTaskQueue(max_size=100, bandit=b)
            for t in self._tasks():
                await q.add_task(dict(t), priority=5)
            return q.flush_replay_record(reason="unit-test")

        rec = asyncio.run(go())
        strat = rec["strategy"]
        assert strat["kind"] == "bandit"
        assert strat["samples"] == len(self._tasks())
        assert isinstance(strat["state_fingerprint"], str)
        assert len(strat["state_fingerprint"]) == 64

    def test_bandit_state_change_changes_strategy_fingerprint(self):
        """策略内容变了（同 key 再记一次 fail）⇒ 策略指纹必须变。"""
        from vulnclaw.ai.orchestration.bandit import ContextualBandit, key_from_task

        async def snap(extra_fail: bool):
            from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

            b = ContextualBandit(influence=2)
            for t in self._tasks():
                b.record(key_from_task(t, v2=True), hit=False)
            if extra_fail:
                b.record(key_from_task(self._tasks()[0]), hit=False)
            q = SmartTaskQueue(max_size=100, bandit=b)
            await q.add_task(dict(self._tasks()[0]), priority=5)
            return q.flush_replay_record(reason="fp-test")["strategy"]["state_fingerprint"]

        assert asyncio.run(snap(False)) != asyncio.run(snap(True))


# =====================================================================
# P3-1：冷启动分层表
# =====================================================================
class TestColdStartPriorsP31:
    """分层冷启动表：每档必须有 n/source；n<30 必须标"不足"；开关默认关闭行为不变。

    数据来源与重跑命令见 `src/vulnclaw/core/data/cold_start_priors.py` docstring。

    ## 2026-10-27 更正（体检反馈 #1）

    本类原 docstring 与 `test_target_class_layer_is_marked_insufficient`
    都写死「target_class 三档必然不足（每档 1~6 个独立目标）」，依据是
    2026-10-25 的实测。**那个前提已经过期**：P3-1 建好 target 侧采集管线后，
    真实补采了 90 个独立目标 ⇒ 三档 40/52/40，全部越过阈值 30。

    旧断言因此恒红（实测 `test_target_class_layer_is_marked_insufficient`
    FAILED：`static_root 未标 insufficient`）。处置原则与
    `test_cold_start_target_class_layer.py` 一致：**保留防护内核，改掉过期前提**。

    保留下来的内核（这些才是这条守卫真正要防的东西）：
      1. 每档必须**显式**给出 `insufficient` 布尔（不是"缺字段默认 False"）；
      2. 每档必须有 source（不得凭空来数）；
      3. 达标也**不得**凭空给 `soft_s`/`hard_s` —— 假精度比没有更坏；
      4. 三档都要在表里（不得只留一档充数）。
    """

    @staticmethod
    def _mod():
        from vulnclaw.core.data import cold_start_priors as m
        return m

    def test_every_layer_has_n_and_source(self):
        m = self._mod()
        assert m.CAPABILITY_LAYER, "分层表不得为空"
        for name, row in m.CAPABILITY_LAYER.items():
            assert "n" in row, f"{name} 缺 n"
            assert isinstance(row["n"], int) and row["n"] >= 0, f"{name} 的 n 非法"
            assert row.get("source"), f"{name} 缺 source"
            assert row.get("method"), f"{name} 缺 method（分位数口径必须可见）"
            assert isinstance(row.get("soft_s"), (int, float)), f"{name} 缺 soft_s"
            assert isinstance(row.get("hard_s"), (int, float)), f"{name} 缺 hard_s"

    def test_source_points_at_real_metrics_file(self):
        """source 必须指向**真实存在**的度量文件（防止编出来源）。"""
        m = self._mod()
        for name, row in m.CAPABILITY_LAYER.items():
            assert row["source"].startswith("tool_usage.jsonl:capability="), (
                f"{name} 的 source 未指向 tool_usage.jsonl 的 capability 维: {row['source']}")
        assert m.MEASUREMENT["source"].endswith("tool_usage.jsonl")

    def test_target_class_layer_is_marked_insufficient(self):
        """target_class 每档必须**显式**标注是否不足，且标注必须与数字一致。

        2026-10-27 改（体检反馈 #1）：原断言是「三档必然 insufficient 且 n<30」，
        在补采 90 个实测目标后恒红。现在断言更强也更耐久的一条：
        **标注不得与数字矛盾** —— 这正是"把不足糊成完成"要防的东西。

        RED 对照：把某档 `insufficient` 删掉（缺字段）或改成与 n 矛盾的值 ⇒ 红。
        """
        m = self._mod()
        seen = 0
        for name, row in m.TARGET_CLASS_LAYER.items():
            if name.startswith("_"):
                continue
            seen += 1
            assert "insufficient" in row, (
                f"{name} 缺 insufficient 字段 —— 不得靠默认值表达状态")
            n = row["n"]
            if n >= m.MIN_SAMPLES:
                assert row["insufficient"] is False, (
                    f"{name} n={n} 已达阈值 {m.MIN_SAMPLES} 却仍标 insufficient")
            else:
                assert row["insufficient"] is True, (
                    f"{name} n={n} 不足阈值 {m.MIN_SAMPLES} 却没标 insufficient")
            assert row.get("source"), f"{name} 缺 source"
            # 达标不等于有资格给耗时数值：补采样是 loopback 空服务，外部效度不足。
            assert "soft_s" not in row and "hard_s" not in row, (
                f"{name} 给了耗时数值 —— 补采样全是本地空服务，这会用上假精度")
        assert seen >= 3, "target_class 层至少要登记 static_root/has_param/has_login 三档"

    def test_target_class_status_matches_threshold_not_hardcoded(self):
        """`_meta.status` 必须由三档实际数字推出，不得写死。

        体检反馈 #1 的病灶本质是「两处真相」：表里达标了，另一处还写着不足。
        这条钉住的是**同一文件内部**不得再出现这种矛盾。
        """
        m = self._mod()
        rows = [r for k, r in m.TARGET_CLASS_LAYER.items() if not k.startswith("_")]
        all_enough = all(r["n"] >= m.MIN_SAMPLES for r in rows)
        declared = m.TARGET_CLASS_LAYER["_meta"]["status"]
        if all_enough:
            assert declared != "insufficient", (
                f"三档 n={[r['n'] for r in rows]} 全部达标，_meta 却仍写 insufficient")
        else:
            assert declared == "insufficient", (
                f"三档 n={[r['n'] for r in rows]} 未全部达标，_meta 却写 {declared}")

    def test_low_sample_layers_flagged(self):
        """n < MIN_SAMPLES 的档必须被标出来；n 够的档不得被误标。"""
        m = self._mod()
        flagged = m.insufficient_layers()
        for name, row in m.CAPABILITY_LAYER.items():
            if row["n"] < m.MIN_SAMPLES:
                assert row.get("insufficient") is True, (
                    f"{name} n={row['n']} < {m.MIN_SAMPLES} 却没标 insufficient")
                assert ("capability:" + name) in flagged
            else:
                assert not row.get("insufficient"), f"{name} n={row['n']} 足够却被标不足"

    def test_switch_default_off_and_legacy_behaviour_unchanged(self, monkeypatch):
        """开关关闭（默认）⇒ 恒返回旧口径，且与 `timeout_resolver` 默认值一致。"""
        m = self._mod()
        from vulnclaw.core.timeout_resolver import DEFAULT_TIMEOUT_S

        monkeypatch.delenv(m.LAYERED_ENV, raising=False)
        assert m.layered_enabled() is False
        for cap in list(m.CAPABILITY_LAYER) + [None, "", "no-such-capability"]:
            got = m.cold_start_prior(cap)
            assert got["layered"] is False
            assert got["source"] == "legacy_global_default"
            assert got["soft_s"] == float(DEFAULT_TIMEOUT_S), (
                "关闭态必须与 timeout_resolver 的全局默认同值，否则开关一关就改变了基线")

    def test_invalid_switch_value_fails_closed(self, monkeypatch):
        """非法开关值一律当关闭（fail-closed 到旧行为）。"""
        m = self._mod()
        for bad in ("", "0", "false", "no", "off", "maybe", "  "):
            monkeypatch.setenv(m.LAYERED_ENV, bad)
            assert m.layered_enabled() is False, f"{bad!r} 不应被当成开启"

    def test_switch_on_returns_layered_values(self, monkeypatch):
        """开关打开 ⇒ 样本足够的档返回该档数值，且带 n/source/method。"""
        m = self._mod()
        monkeypatch.setenv(m.LAYERED_ENV, "1")
        got = m.cold_start_prior("dir_brute")
        assert got["layered"] is True
        assert got["n"] == m.CAPABILITY_LAYER["dir_brute"]["n"]
        assert got["source"].startswith("tool_usage.jsonl")
        assert got["soft_s"] == m.CAPABILITY_LAYER["dir_brute"]["soft_s"]
        assert got["method"] == m.CAPABILITY_LAYER["dir_brute"]["method"]

    def test_switch_on_still_falls_back_for_small_n(self, monkeypatch):
        """开关打开但该档 n < 30 ⇒ 仍沿用全局默认（不许拿小样本做决策）。"""
        m = self._mod()
        monkeypatch.setenv(m.LAYERED_ENV, "1")
        small = [k for k, v in m.CAPABILITY_LAYER.items() if v["n"] < m.MIN_SAMPLES]
        assert small, "测试前提失效：表里应至少有一个小样本档"
        for cap in small:
            got = m.cold_start_prior(cap)
            assert got["layered"] is False
            assert "insufficient_reason" in got

    def test_switch_on_target_class_still_falls_back(self, monkeypatch):
        """target_class 恒沿用全局默认（数据不足是既成事实，开关绕不过）。"""
        m = self._mod()
        monkeypatch.setenv(m.LAYERED_ENV, "1")
        for tc in ("static_root", "has_param", "has_login"):
            got = m.cold_start_prior("dir_brute", target_class=tc)
            assert got["layered"] is False
            assert "target_class" in got["insufficient_reason"]

    def test_hard_is_clamped_and_not_below_soft(self):
        """hard 必须落在 [10, 600] 且不低于 soft（平台硬顶口径）。"""
        m = self._mod()
        for name, row in m.CAPABILITY_LAYER.items():
            assert 10.0 <= row["hard_s"] <= 600.0, f"{name} hard_s 越界: {row['hard_s']}"
            assert row["hard_s"] >= min(row["soft_s"], 600.0), f"{name} hard < soft"

    def test_measurement_metadata_present(self):
        """表必须写明"哪来的、多少行、怎么处理删失"——否则无法复核。"""
        m = self._mod()
        md = m.MEASUREMENT
        assert md["source"].endswith("tool_usage.jsonl")
        assert int(md["source_rows_at_measure"]) > 0
        assert "Timeout" in md["censoring_rule"]
        assert md["measured_at"] == "2026-10-25"

    def test_high_censoring_layers_marked_low_confidence(self):
        """删失比 >= 40% 的档必须标 low_confidence（分位数外推不可信）。"""
        m = self._mod()
        for name, row in m.CAPABILITY_LAYER.items():
            if row.get("censored_ratio", 0) >= 0.40:
                assert row.get("low_confidence") is True, (
                    f"{name} 删失比 {row['censored_ratio']} 却未标 low_confidence")
                assert row.get("low_confidence_reason"), f"{name} 缺 low_confidence_reason"

    def test_no_wiring_claim_mismatch(self):
        """如实边界：本模块目前**没有生产调用点**（写域不含 timeout_resolver）。

        一旦有人把它接进 `timeout_resolver`，这条会红，提醒同步更新守卫与文档，
        避免"文档说没接线、代码其实接了"的口径分裂。
        """
        path = os.path.join(_SRC, "vulnclaw", "core", "timeout_resolver.py")
        with open(path, encoding="utf-8") as f:
            src = f.read()
        assert "cold_start_priors" not in src, (
            "timeout_resolver 已引用冷启动分层表 ⇒ 请更新本守卫与 cold_start_priors "
            "docstring 的接线状态，并补一条开关关闭时解析结果不变的断言")
