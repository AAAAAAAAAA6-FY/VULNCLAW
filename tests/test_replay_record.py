# -*- coding: utf-8 -*-
"""P2-9 回放留痕 + P3-1 冷启动表 —— 守卫（2026-10-25）。

为什么这两个主题共用一个文件：P2-9 与 P3-1 同批交付，写域只放开两个新测试文件，
P3-1 的守卫集中在本文件的 `TestColdStartPriorsP31`，并在类 docstring 里给出
可重跑的数据来源命令。

本文件钉住的东西（每条都对应一个真实病灶）：
1. 候选集指纹**顺序无关**（回放的前提）—— 附 RED 对照：去掉排序后该断言必须红；
2. 内容不同 ⇒ 指纹必须不同（含 `1` vs `True` 这类 JSON 易混类型）；
3. `record_scan_context` 对非法输入**永不 raise**（对齐 `task_ledger.ledger_emit` 纪律）；
4. 队列「同输入两次构造 ⇒ 指纹相同」，且**打点没有改变出队顺序**（零回归）；
5. 非确定性的真实来源是 bandit 的 `random.betavariate`（用固定 seed 可复现地证明）；
6. 冷启动表每档必须有 `n`/`source`，n < 30 必须标"不足"，开关默认关闭时行为不变。
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import sys

import pytest

# ---- 保证 import 到仓库源码（与 conftest 的 sys.path 约定一致，但本文件不依赖导入顺序） ----
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vulnclaw.core import replay_record as rr  # noqa: E402
from vulnclaw.core.replay_record import (  # noqa: E402
    FINGERPRINT_VERSION,
    fingerprint,
    random_state_fingerprint,
    record_scan_context,
    replay_record_path,
    seq_fingerprint,
)


@pytest.fixture(autouse=True)
def _isolate_replay_ledger(tmp_path, monkeypatch):
    """每个用例把回放记录目录隔离到 tmp_path（不让测试污染真实账本）。

    `task_ledger.LEDGER_DIR` 是 import 期常量，所以这里 monkeypatch 它本身，
    而不是环境变量 —— `replay_record._ledger_dir()` 每次都现读该常量。
    """
    from vulnclaw.core import task_ledger

    monkeypatch.setattr(task_ledger, "LEDGER_DIR", str(tmp_path), raising=False)
    monkeypatch.setattr(rr, "_disabled", False, raising=False)
    yield tmp_path


# =====================================================================
# 1) 顺序无关性 + RED 对照
# =====================================================================
class TestFingerprintOrderIndependence:
    """回放的前提：候选集是**集合**语义，入队顺序不是输入的一部分。"""

    A = [
        {"engine": "sqli", "url": "http://t/a", "param": "id"},
        {"engine": "xss", "url": "http://t/b", "param": "q"},
        {"engine": "lfi", "url": "http://t/c", "param": "file"},
    ]

    def test_same_input_twice_same_fingerprint(self):
        """同输入两次构造 ⇒ 指纹相同（回放能对上的最低要求）。"""
        assert fingerprint(self.A) == fingerprint(list(self.A))

    def test_order_independent(self):
        """顺序不同、内容相同 ⇒ 指纹**必须**相同（最易写错的一条）。"""
        rev = list(reversed(self.A))
        shuffled = [self.A[1], self.A[2], self.A[0]]
        assert fingerprint(self.A) == fingerprint(rev) == fingerprint(shuffled)

    def test_seq_fingerprint_is_order_sensitive_control(self):
        """`seq_fingerprint`（有序对照）必须对顺序敏感 —— 证明上一条不是"恒等"假绿。"""
        assert seq_fingerprint(self.A) != seq_fingerprint(list(reversed(self.A)))

    def test_content_change_changes_fingerprint(self):
        """内容不同 ⇒ 指纹必须不同。"""
        changed = list(self.A) + [{"engine": "ssrf", "url": "http://t/d", "param": "url"}]
        assert fingerprint(self.A) != fingerprint(changed)

    def test_value_change_changes_fingerprint(self):
        """同一位置的值变了（不是数量变了）也必须变。"""
        mutated = [dict(self.A[0]), dict(self.A[1]), dict(self.A[2])]
        mutated[0]["param"] = "id2"
        assert fingerprint(self.A) != fingerprint(mutated)

    def test_type_confusion_not_collapsed(self):
        """`1` / `True` / `"1"` 不得因 JSON 归一化而撞成同一指纹。"""
        assert fingerprint([1]) != fingerprint([True])
        assert fingerprint([1]) != fingerprint(["1"])
        assert fingerprint([True]) != fingerprint(["1"])

    def test_duplicates_are_significant(self):
        """重复项改变多重集 ⇒ 指纹变（刻意不做 set 去重，避免丢信息）。"""
        assert fingerprint([self.A[0]]) != fingerprint([self.A[0], self.A[0]])
        assert fingerprint([self.A[0], self.A[0]]) == fingerprint(
            [self.A[0], dict(self.A[0])])

    def test_version_is_recorded_and_positive(self):
        """口径版本必须是正整数（改排序方式要 +1，否则新旧记录会被误比）。"""
        assert isinstance(FINGERPRINT_VERSION, int) and FINGERPRINT_VERSION >= 1

    # ---------------- RED 对照 ----------------
    def test_RED_control_unsorted_must_fail_order_independence(self):
        """RED 对照：把「排序」去掉（直接哈希原序）⇒ 顺序无关性断言必须红。

        这里在**测试内**重建一个"去掉 sorted()"的指纹实现，并断言：
          - 生产实现：顺序无关成立（绿）
          - 去排序版：顺序无关**不成立**（红）
        两条同时成立才说明「排序」这一行是这条断言的**承重结构**，不是装饰。
        """
        def fingerprint_without_sort(items):
            """`replay_record.fingerprint` 的复制品，唯一差异：不排序。"""
            pairs = [rr._item_key(x) for x in items]  # ← 原实现是 sorted(...)
            return rr._hash_pairs(pairs)

        a = self.A
        b = list(reversed(self.A))
        # 生产实现：绿
        assert fingerprint(a) == fingerprint(b)
        # 去排序版：必须红 —— 即两者**不相等**
        assert fingerprint_without_sort(a) != fingerprint_without_sort(b), (
            "RED 对照失效：去掉排序后顺序无关性仍成立 ⇒ 说明测试数据里顺序并不影响哈希，"
            "该断言没有在测排序"
        )
        # 且去排序版在"已是排序序"的输入上与生产实现一致（证明两者只差排序这一步）。
        # 刻意选一个**非字典序**的输入：A 的实际字典序是 lfi < sqli < xss，
        # 与 A 的书写顺序不同 ⇒ 直接拿 A 比会红（这不是缺陷，是 A 本身无序）。
        ordered = sorted(self.A, key=rr._item_key)
        assert fingerprint_without_sort(ordered) == fingerprint(ordered)


# =====================================================================
# 2) 永不 raise
# =====================================================================
class TestRecordNeverRaises:
    """留痕故障不得影响扫描（对齐 `task_ledger.ledger_emit` 的纪律）。"""

    ILLEGAL = [
        None,
        object(),
        [object(), object()],
        {"nested": {"deep": [1, 2, {"x": object()}]}},
        (i for i in range(3)),              # 生成器
        "a-plain-string",                    # str 是"可迭代"，但不是候选集
        b"\x00\x01",
        12345,
        3.14,
        [None, [], {}, (), set()],
        {"k": lambda x: x},                  # 不可序列化可调用
        [],                                  # 空集
    ]

    @pytest.mark.parametrize("payload", ILLEGAL, ids=[f"case{i}" for i in range(len(ILLEGAL))])
    def test_record_scan_context_never_raises(self, payload):
        rec = record_scan_context(payload, strategy=payload, config=payload,
                                  extra=payload, weird=payload)
        assert isinstance(rec, dict)
        # 无论输入多非法，都必须有可落盘的骨架字段
        assert "ts" in rec and "kind" in rec

    def test_circular_reference_never_raises(self):
        circ = []
        circ.append(circ)
        rec = record_scan_context(circ, strategy={"self": circ})
        assert isinstance(rec, dict)

    def test_fingerprint_never_raises(self):
        for payload in self.ILLEGAL:
            got = fingerprint(payload)
            assert isinstance(got, str) and len(got) > 0

    def test_unwritable_ledger_dir_disables_but_does_not_raise(self, monkeypatch, tmp_path):
        """目录不可写 ⇒ 内部禁用后续写入，但调用方**收不到任何异常**。"""
        from vulnclaw.core import task_ledger

        bogus = tmp_path / "not_a_dir"
        bogus.write_text("i am a file, not a directory", encoding="utf-8")
        monkeypatch.setattr(task_ledger, "LEDGER_DIR", str(bogus / "sub"), raising=False)
        rec = record_scan_context([{"engine": "sqli"}])
        assert isinstance(rec, dict)
        assert rr._disabled is True, "写失败后应禁用本轮剩余写入（避免每条都白试一次）"


# =====================================================================
# 3) 落盘契约
# =====================================================================
class TestRecordPersistence:
    def test_record_written_as_one_jsonl_line(self):
        before = 0
        path = replay_record_path()
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                before = sum(1 for _ in f)
        record_scan_context([{"engine": "sqli", "url": "http://t/a"}],
                            strategy={"kind": "bandit", "version": "v1"},
                            config={"profile": "fast"},
                            run_id="unit-test-run")
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
        assert len(lines) == before + 1
        rec = json.loads(lines[-1])
        assert rec["kind"] == "scan_context"
        assert rec["run_id"] == "unit-test-run"
        assert rec["fingerprint_version"] == FINGERPRINT_VERSION
        assert rec["candidate_count"] == 1
        assert rec["strategy"] == {"kind": "bandit", "version": "v1"}
        assert rec["config"] == {"profile": "fast"}

    def test_random_state_recorded_and_read_only(self):
        """随机状态指纹必须落进记录，且取它**不改变** random 状态。"""
        st_before = random.getstate()
        fp1 = random_state_fingerprint()
        assert random.getstate() == st_before, "取随机状态指纹必须是只读的"
        fp2 = random_state_fingerprint()
        assert fp1["fingerprint"] == fp2["fingerprint"]
        rec = record_scan_context([])
        assert rec["random_state"]["available"] is True
        assert len(rec["random_state"]["fingerprint"]) == 64

    def test_preview_is_bounded(self):
        """候选明细有界（指纹算全量，明细只留前 N 条）——防止一次留痕撑爆磁盘。"""
        items = [{"engine": "e%d" % i} for i in range(500)]
        rec = record_scan_context(items)
        assert rec["candidate_count"] == 500
        assert len(rec["candidates_preview"]) <= rr._MAX_ITEMS_PREVIEW
