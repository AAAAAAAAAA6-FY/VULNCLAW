# -*- coding: utf-8 -*-
"""方向4 蒸馏数据管线：过滤门槛 / 去重 / 格式 / 算力探测。"""
import json

from vulnclaw.growth import distill_data as dd


def _write_ledger(path, rows):
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def _finding(vuln_type="xss", verdict="confirm", confidence="high",
             payload="<script>", param="q", evidence="反射<script>到响应"):
    return {
        "kind": "finding", "vuln_type": vuln_type, "verdict": verdict,
        "confidence": confidence, "payload": payload, "param": param,
        "evidence": evidence, "severity": "medium",
    }


class TestFilterThreshold:
    def test_confirm_high_exported(self, tmp_path):
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [_finding()])
        res = dd.export_training_data(str(ledger), str(out))
        assert res["exported"] == 1
        assert res["total_records"] == 1

    def test_fp_skipped(self, tmp_path):
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [_finding(verdict="fp")])
        res = dd.export_training_data(str(ledger), str(out))
        assert res["exported"] == 0

    def test_low_confidence_skipped(self, tmp_path):
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [_finding(confidence="low")])
        res = dd.export_training_data(str(ledger), str(out))
        assert res["exported"] == 0

    def test_reconfirmed_and_fixed_ok(self, tmp_path):
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [
            _finding(verdict="reconfirmed", evidence="A"),
            _finding(verdict="fixed", evidence="B"),
        ])
        res = dd.export_training_data(str(ledger), str(out))
        assert res["exported"] == 2


class TestFormatAndDedup:
    def test_messages_format(self, tmp_path):
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [_finding()])
        dd.export_training_data(str(ledger), str(out))
        with open(out, "r", encoding="utf-8") as fh:
            rec = json.loads(fh.readline())
        assert {"system", "user", "assistant"} == {m["role"] for m in rec["messages"]}
        assert "确认（xss）" in rec["messages"][-1]["content"]

    def test_duplicate_fingerprint_not_reexported(self, tmp_path):
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [_finding(), _finding()])  # 完全相同两条
        res = dd.export_training_data(str(ledger), str(out))
        assert res["exported"] == 1
        assert res["total_records"] == 1

    def test_dedup_uses_structured_fingerprint_not_truncated_text(self, tmp_path):
        """回归（2026-09-18）：去重键必须只由**结构化内容**决定。

        原实现拿渲染后的 `messages[-1].content` 当去重键，而 assistant 文本里嵌的是
        `evidence[:200]`（**被截断**）⇒ 两条真实样本只要前 200 字符相同就被判为重复而
        丢弃（训练集样本数偏少）。本模块 docstring 声明的口径本就是
        「vuln_type|param|payload 指纹」，此用例把"实现与声明一致"锁住。
        """
        common = "A" * 200
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [
            _finding(evidence=common + "尾部甲"),
            _finding(evidence=common + "尾部乙"),
        ])
        res = dd.export_training_data(str(ledger), str(out))
        assert res["exported"] == 2, "仅截断区之后不同的两条样本必须都保留"

        recs = [json.loads(line) for line in
                out.read_text(encoding="utf-8").splitlines() if line.strip()]
        # 前提校验：渲染出的 assistant 文本确实完全相同（否则本用例失去意义）
        assert recs[0]["messages"][-1]["content"] == recs[1]["messages"][-1]["content"]
        assert recs[0]["fingerprint"] != recs[1]["fingerprint"]

    def test_legacy_records_without_fingerprint_still_dedup(self, tmp_path):
        """向后兼容：升级前导出的历史文件（无 fingerprint 字段）不得被重复导出。

        历史行无法反算新指纹（文本里的 evidence 被截断过），但其 messages 渲染文本
        与新记录逐字一致（本次改动只**新增** fingerprint 字段）⇒ 按原文本键继续去重。
        """
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [_finding()])
        dd.export_training_data(str(ledger), str(out))
        rec = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
        rec.pop("fingerprint")  # 模拟升级前的历史文件
        out.write_text(json.dumps(rec, ensure_ascii=False) + "\n", encoding="utf-8")

        res = dd.export_training_data(str(ledger), str(out))
        assert res["exported"] == 0, "历史记录应仍被识别为已存在，不得重复导出"
        assert res["total_records"] == 1

    def test_dedup_is_stable_across_runs(self, tmp_path):
        """同一账本重复导出必须幂等（第二次新增 0）。"""
        ledger = tmp_path / "ledger.jsonl"
        out = tmp_path / "ds.jsonl"
        _write_ledger(ledger, [_finding(), _finding(evidence="另一条证据")])
        assert dd.export_training_data(str(ledger), str(out))["exported"] == 2
        assert dd.export_training_data(str(ledger), str(out))["exported"] == 0

    def test_missing_ledger_raises(self, tmp_path):
        import pytest
        with pytest.raises(FileNotFoundError):
            dd.export_training_data(str(tmp_path / "nope.jsonl"), str(tmp_path / "ds.jsonl"))


class TestGpuProbe:
    def test_gpu_available_is_bool(self):
        assert isinstance(dd.gpu_available(), bool)

    def test_train_without_gpu_reports_reason(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dd, "gpu_available", lambda: False)
        ds = tmp_path / "ds.jsonl"
        ds.write_text('{"messages": []}\n', encoding="utf-8")
        res = dd.train_lor_a(str(ds))
        assert res["trained"] is False
        assert "GPU" in res["reason"]

    def test_status_never_raises(self, tmp_path):
        status = dd.distill_status()
        assert "dataset_records" in status
        assert "gpu_available" in status