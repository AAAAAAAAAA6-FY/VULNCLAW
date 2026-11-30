# -*- coding: utf-8 -*-
"""IaC 审计的**覆盖结论**与**修复建议透传**（2026-11-19，离线，不跑 trivy 二进制）。

本文件钉住引擎 `iac_misconfig_engine.py` 文末原先自认的两个缺口：

  缺口 A：trivy 原始 JSON 的 `Misconfigurations[].Resolution` 在 `_normalize_entry`
          被丢弃 ⇒ 引擎拿不到修复建议（只能留 `RESOLUTION_UNAVAILABLE` 空标记）。
  缺口 B：适配器不回传「扫了几个文件」⇒ 引擎拿到 `[]` 时无法区分
          「扫过 N 个文件且干净」与「一个文件都没扫」。

样本取自 trivy `config --skip-check-update -q -f json --exit-code 0` 的真实形状
（同 `tests/test_sprint2.py::TestTrivyAdapter._RAW` 的实测导出体），这里补上
`Resolution` 与**多文件** `Results`，并按缺陷把断言写成两条：
① 修复建议与覆盖统计**原样透传**；② 两种 0-finding 场景产出**不同 type**。

设计口径（与仓库既有约束一致）：
  · 13 字段契约被 `test_sprint2.py::TestTrivyAdapter::test_normalized_fields_match_sibling_adapters`
    钉死为「与 semgrep 完全一致」⇒ 本测试**必须**证明加通道后 13 键没被污染；
  · 引擎侧两个覆盖结论的 `type` / `severity` / evidence 都必须不同，否则报告层
    仍然无法分辨「扫过」与「没扫」。
"""

from __future__ import annotations

import asyncio
import json

from vulnclaw.code.engines.trivy_adapter import TrivyAdapter, TrivyScanResult

# ============================================================
# 构造的 trivy JSON（含 Resolution、两个 Results 文件、1 条 secret）
# ============================================================

RES_DOCKER_ROOT = "Remove the last USER root instruction"
RES_DOCKER_MAINTAINER = "Use LABEL instead of MAINTAINER"

RAW_TWO_FILES = {
    "SchemaVersion": 2,
    "ArtifactName": "fixtures",
    "ArtifactType": "filesystem",
    "Results": [
        {
            "Target": "Dockerfile",
            "Class": "config",
            "Type": "dockerfile",
            "MisconfSummary": {"Successes": 25, "Failures": 2},
            "Misconfigurations": [
                {
                    "Type": "Dockerfile Security Check",
                    "ID": "DS-0002",
                    "Title": "Image user should not be 'root'",
                    "Message": "Last USER command in Dockerfile should not be 'root'",
                    "Resolution": RES_DOCKER_ROOT,
                    "Severity": "HIGH",
                    "References": [
                        "https://cwe.mitre.org/data/definitions/250.html"
                    ],
                    "CauseMetadata": {
                        "StartLine": 2,
                        "EndLine": 2,
                        "Code": {"Lines": [
                            {"Number": 2, "Content": "USER root", "IsCause": True},
                        ]},
                    },
                },
                {
                    "Type": "Dockerfile Security Check",
                    "ID": "DS-0026",
                    "Title": "MAINTAINER is deprecated",
                    "Message": "MAINTAINER is deprecated, use LABEL",
                    "Resolution": RES_DOCKER_MAINTAINER,
                    "Severity": "LOW",
                    "CauseMetadata": {
                        "StartLine": 1,
                        "EndLine": 1,
                        "Code": {"Lines": []},
                    },
                },
            ],
            "Secrets": [
                {
                    "RuleID": "aws-access-token",
                    "Category": "AWS",
                    "Severity": "CRITICAL",
                    "Title": "AWS Access Key ID",
                    "StartLine": 7,
                    "EndLine": 7,
                    "Match": "AKIA-redacted",
                    "Code": {"Lines": [
                        {"Number": 7, "Content": "KEY = 'AKIA-redacted'", "IsCause": True},
                    ]},
                }
            ],
        },
        {
            "Target": "terraform/main.tf",
            "Class": "config",
            "Type": "terraform",
            "Misconfigurations": [
                {
                    # 刻意**不带** Resolution：证明缺失时是空串，不是 "None" 这种伪文本
                    "Type": "Terraform Security Check",
                    "ID": "AVD-AWS-0086",
                    "Title": "S3 bucket public access block not set",
                    "Message": "Public access block is not set",
                    "Severity": "MEDIUM",
                    "CauseMetadata": {
                        "StartLine": 12,
                        "EndLine": 12,
                        "Code": {"Lines": []},
                    },
                }
            ],
        },
    ],
}

EXPECTED_13_KEYS = sorted([
    "id", "engine", "rule_id", "severity", "confidence",
    "file", "line", "column", "end_line", "message",
    "code_snippet", "cwe", "owasp",
])


# ============================================================
# 缺口 A：Resolution 透传（适配器归一化层）
# ============================================================

class TestAdapterResolutionAndCoverage:
    """适配器必须把 `Resolution` 与「扫了几个文件」回传给调用方。"""

    def test_normalize_with_meta_keeps_resolution_aligned(self):
        """缺口 A：resolutions 与 findings **同序等长**，原文透传、缺失为空串。"""
        adapter = TrivyAdapter()

        findings, resolutions, meta = adapter._normalize_with_meta(RAW_TWO_FILES)

        assert len(findings) == 4, f"应归一化 2 条 Dockerfile + 1 条 secret + 1 条 tf：{findings}"
        assert len(resolutions) == len(findings), (
            "resolutions 必须与 findings 同序等长（索引配对），"
            f"实际 {len(resolutions)} vs {len(findings)}"
        )
        # 顺序：Results[0] 的 Misconfigurations → Secrets；再 Results[1] 的 Misconfigurations
        assert [f["rule_id"] for f in findings] == [
            "DS-0002", "DS-0026", "aws-access-token", "AVD-AWS-0086",
        ]
        assert resolutions[0] == RES_DOCKER_ROOT
        assert resolutions[1] == RES_DOCKER_MAINTAINER
        assert resolutions[2] == "", "secret 条目没有 Resolution ⇒ 空串（不是编造的文本）"
        assert resolutions[3] == "", "缺失 Resolution ⇒ 空串，且不得出现 'None'"
        assert "None" not in resolutions, f"缺失字段被写成了伪文本：{resolutions!r}"

    def test_normalize_with_meta_reports_scanned_files_and_hits(self):
        """缺口 B：scanned_files = Results 条目数；hit_count = 原始命中条目数。"""
        _, _, meta = TrivyAdapter()._normalize_with_meta(RAW_TWO_FILES)

        assert meta["result_entries"] == 2
        assert meta["scanned_files"] == 2, (
            "两个 Results 条目 = 两个被真正分析的文件（Dockerfile / terraform/main.tf）"
        )
        assert meta["hit_count"] == 4, "2 条 misconfig + 1 条 secret + 1 条 misconfig = 4"

    def test_13_field_contract_not_polluted(self):
        """加通道**不得**污染 13 字段契约（与 semgrep 适配器完全一致）。"""
        findings = TrivyAdapter()._normalize(RAW_TWO_FILES)
        assert sorted(findings[0].keys()) == EXPECTED_13_KEYS, (
            f"Trivy 归一化字段已漂移：{sorted(findings[0].keys())}"
        )
        assert len(EXPECTED_13_KEYS) == 13

    def test_empty_results_means_zero_scanned(self):
        """0 条 Results ⇒ scanned_files=0（「一个文件都没扫」的信号源）。"""
        findings, resolutions, meta = TrivyAdapter()._normalize_with_meta({"SchemaVersion": 2})
        assert findings == [] and resolutions == []
        assert meta["scanned_files"] == 0 and meta["hit_count"] == 0


# ============================================================
# 缺口 A+B：走完整 scan_report（仍离线，替身进程返回构造 JSON）
# ============================================================

class _FakeProc:
    """`asyncio.create_subprocess_exec` 的替身：stdout 直接给构造好的 JSON。"""

    def __init__(self, payload: dict):
        self._stdout = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.returncode = 0
        self.pid = None

    async def communicate(self):
        return self._stdout, b""


def test_scan_report_returns_coverage_and_keeps_cli_unchanged(monkeypatch, tmp_path):
    """`scan_report()` 回传覆盖与建议；**命令行参数一字未改**（退出码语义同旧）。"""
    import vulnclaw.code.engines.trivy_adapter as ta

    recorded = {}

    async def _fake_exec(*args, **kwargs):
        recorded["cmd"] = list(args)
        return _FakeProc(RAW_TWO_FILES)

    monkeypatch.setattr(ta, "get_tool_path", lambda _name: "trivy")
    monkeypatch.setattr(ta.settings, "enable_sast", True)
    monkeypatch.setattr(ta.asyncio, "create_subprocess_exec", _fake_exec)

    target = str(tmp_path)
    result = asyncio.run(TrivyAdapter().scan_report(target))

    assert isinstance(result, TrivyScanResult)
    assert result.executed is True, "stdout 是合法 JSON 对象 ⇒ executed 必须是 True"
    assert result.scanned_files == 2
    assert result.hit_count == 4
    assert len(result.findings) == 4
    assert result.resolutions[0] == RES_DOCKER_ROOT

    # CLI 契约：参数与顺序保持不变（缺省 config="auto" ⇒ 只做 misconfig，走 config 子命令）
    assert recorded["cmd"] == [
        "trivy", "config", "--skip-check-update", "-q", "-f", "json",
        "--exit-code", "0", target,
    ], f"命令行参数被改动了：{recorded['cmd']}"


def test_scan_stays_list_api(monkeypatch, tmp_path):
    """`scan()` 仍是「只返回列表」的旧 API（code_audit_runner 的 extend 依赖它）。"""
    import vulnclaw.code.engines.trivy_adapter as ta

    async def _fake_exec(*args, **kwargs):
        return _FakeProc(RAW_TWO_FILES)

    monkeypatch.setattr(ta, "get_tool_path", lambda _name: "trivy")
    monkeypatch.setattr(ta.settings, "enable_sast", True)
    monkeypatch.setattr(ta.asyncio, "create_subprocess_exec", _fake_exec)

    findings = asyncio.run(TrivyAdapter().scan(str(tmp_path)))
    assert isinstance(findings, list) and len(findings) == 4
    assert sorted(findings[0].keys()) == EXPECTED_13_KEYS


def test_scan_report_flags_unparsable_output(monkeypatch, tmp_path):
    """stdout 非 JSON ⇒ executed=False（「没执行」不许被记成「扫了 0 个文件」）。"""
    import vulnclaw.code.engines.trivy_adapter as ta

    class _BadProc:
        returncode = 1
        pid = None

        async def communicate(self):
            return b"", b"FATAL something bad"

    async def _fake_exec(*args, **kwargs):
        return _BadProc()

    monkeypatch.setattr(ta, "get_tool_path", lambda _name: "trivy")
    monkeypatch.setattr(ta.settings, "enable_sast", True)
    monkeypatch.setattr(ta.asyncio, "create_subprocess_exec", _fake_exec)

    result = asyncio.run(TrivyAdapter().scan_report(str(tmp_path)))
    assert result.executed is False
    assert result.scanned_files == 0
    assert result.findings == []


# ============================================================
# 缺口 A+B：引擎侧（finding 字段 + 两种覆盖结论）
# ============================================================

def _stub_engine_adapter(monkeypatch, result: TrivyScanResult):
    """把引擎内部 `TrivyAdapter.scan_report` 换成返回固定结果的替身。

    引擎的 `scan()` 内部 `from vulnclaw.code.engines.trivy_adapter import TrivyAdapter`
    是**函数内导入**，因此必须打在类上（而不是模块属性上）。
    """
    import vulnclaw.core.utils as utils
    from vulnclaw.core.settings import settings

    async def _fake(self, path, scanners=None):  # noqa: ANN001 - 与真实签名一致
        return result

    monkeypatch.setattr(TrivyAdapter, "scan_report", _fake)
    monkeypatch.setattr(utils, "get_tool_path", lambda _name: "trivy")
    monkeypatch.setattr(settings, "enable_sast", True)


def _run_engine(tmp_path):
    import vulnclaw.engines.iac_misconfig_engine as iac

    return asyncio.run(iac.IacMisconfigEngine().scan(str(tmp_path), None))


def test_resolution_filled_into_recommendation(monkeypatch, tmp_path):
    """缺口 A（引擎侧）：resolution 非空 ⇒ 填进 `recommendation` / `remediation`。"""
    findings, resolutions, meta = TrivyAdapter()._normalize_with_meta(RAW_TWO_FILES)
    _stub_engine_adapter(
        monkeypatch,
        TrivyScanResult(
            findings=findings,
            resolutions=resolutions,
            scanned_files=meta["scanned_files"],
            hit_count=meta["hit_count"],
            executed=True,
        ),
    )

    out = _run_engine(tmp_path)
    by_rule = {f["type"]: f for f in out}

    root = by_rule["iac_misconfig_DS-0002"]
    assert root["recommendation"] == RES_DOCKER_ROOT, "修复建议没进 recommendation"
    assert root["remediation"] == RES_DOCKER_ROOT, (
        "报告层/自动修复读 remediation（core/report_generator.py:904、core/autofix.py:219）"
    )
    assert root["resolution"] == RES_DOCKER_ROOT, "原始 Resolution 必须原样保留"
    assert f"resolution={RES_DOCKER_ROOT}" in root["evidence"], "evidence 里必须能看到建议原文"
    assert "不可得" not in root["evidence"], "过期文案（未保留 Resolution）不得残留"

    # 缺失 Resolution 的条目：不得凭空造建议，也不得把空串写成键
    tf = by_rule["iac_misconfig_AVD-AWS-0086"]
    assert "recommendation" not in tf
    assert "remediation" not in tf
    assert tf["resolution"] == ""
    assert "resolution=" not in tf["evidence"]


def test_scanned_but_clean_yields_info_clean_finding(monkeypatch, tmp_path):
    """0 finding 且 scanned_files>0 ⇒ `iac_scan_clean`（Info）+ 「已扫描 N 个文件」。"""
    _stub_engine_adapter(
        monkeypatch,
        TrivyScanResult(findings=[], resolutions=[], scanned_files=3, hit_count=0, executed=True),
    )

    out = _run_engine(tmp_path)
    assert len(out) == 1, f"零发现时应恰好一条覆盖结论：{out}"
    clean = out[0]
    assert clean["type"] == "iac_scan_clean"
    assert clean["severity"] == "Info"
    assert "已扫描 3 个文件，未命中规则" in clean["evidence"]


def test_no_file_scanned_yields_low_empty_finding(monkeypatch, tmp_path):
    """0 finding 且 scanned_files==0 ⇒ `iac_scan_empty`（Low）+ 未识别到 IaC 文件。"""
    _stub_engine_adapter(
        monkeypatch,
        TrivyScanResult(findings=[], resolutions=[], scanned_files=0, hit_count=0, executed=True),
    )

    out = _run_engine(tmp_path)
    assert len(out) == 1
    empty = out[0]
    assert empty["type"] == "iac_scan_empty"
    assert empty["severity"] == "Low"
    assert "未扫描到 trivy 可识别的 IaC 文件" in empty["evidence"]


def test_two_zero_finding_scenarios_are_distinguishable(monkeypatch, tmp_path):
    """两种 0-finding 的 type / severity / evidence **全不同**（报告层能分辨）。"""
    _stub_engine_adapter(
        monkeypatch,
        TrivyScanResult(findings=[], resolutions=[], scanned_files=2, hit_count=0, executed=True),
    )
    clean = _run_engine(tmp_path)[0]

    _stub_engine_adapter(
        monkeypatch,
        TrivyScanResult(findings=[], resolutions=[], scanned_files=0, hit_count=0, executed=True),
    )
    empty = _run_engine(tmp_path)[0]

    assert clean["type"] != empty["type"]
    assert clean["severity"] != empty["severity"]
    assert clean["evidence"] != empty["evidence"]
    assert clean["type"] == "iac_scan_clean" and empty["type"] == "iac_scan_empty"


def test_failed_execution_is_not_reported_as_empty_scan(monkeypatch, tmp_path):
    """`executed=False`（trivy 没产出可解析结果）⇒ `[]`，**不得**伪装成 `iac_scan_empty`。"""
    _stub_engine_adapter(
        monkeypatch,
        TrivyScanResult(executed=False, note="stdout 为空：没有任何文件被分析"),
    )

    assert _run_engine(tmp_path) == []
