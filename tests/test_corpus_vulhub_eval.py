#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""scripts/corpus_vulhub_eval.py 纯函数测试（内联夹具，不依赖网络语料/trivy）。

覆盖面：rule 匹配、finding 分桶、TP/FP/FN 分类（含 FP 口径边界与 compose 新增覆盖
不判 FP 的口径锁）、--only 过滤、trivy probe JSON 解析、汇总指标计算、报告渲染。
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT_PATH = HERE.parent / "scripts" / "corpus_vulhub_eval.py"


def _load_mod():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("corpus_vulhub_eval", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_mod()


# --------------------------------------------------------------------------
# 内联夹具（模拟引擎 finding 形状：见 iac_misconfig_engine._finding/_to_finding）
# --------------------------------------------------------------------------
F_DET = [
    {"type": "iac_misconfig_DS-0002", "rule_id": "DS-0002", "severity": "High",
     "misconfig_file": "Dockerfile", "misconfig_line": 0, "evidence": "rule_id=DS-0002"},
    {"type": "iac_misconfig_DS-0026", "rule_id": "DS-0026", "severity": "Low",
     "misconfig_file": "Dockerfile", "misconfig_line": 0, "evidence": "rule_id=DS-0026"},
]
F_METADATA = {"type": "iac_misconfig_metadata", "parameter": "Dockerfile", "evidence": "无规则标识"}
F_COVERAGE_EMPTY = {"type": "iac_scan_empty", "severity": "Low", "evidence": "未扫描到"}
F_ENGINE_ERROR = {"type": "", "evidence": "engine exception: RuntimeError: boom"}

F_EXPS = [
    {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
     "file": "Dockerfile", "line": 0, "detail": "无 USER"},
    {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
     "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
    {"cat": "compose_port_published", "carrier": "compose", "hint": [],
     "file": "docker-compose.yml", "line": 5, "detail": "8080:8080"},
    {"cat": "conf_alias_traversal", "carrier": "conf", "hint": [],
     "file": "error2.conf", "line": 10, "detail": "alias /home/ 越权"},
]

F_TRIVY_JSON = {
    "Results": [
        {"Target": "docker-compose.yml", "Type": "docker-compose",
         "Misconfigurations": [{"ID": "DS-0012"}]},
        {"Target": "Dockerfile", "Type": "dockerfile",
         "Misconfigurations": [{"ID": "DS-0002"}, {"ID": "DS-0026"}]},
    ]
}


# --------------------------------------------------------------------------
def test_match_rule_exact_wildcard_negative():
    assert MOD.match_rule("DS-0002", ["DS-0002"]) is True
    assert MOD.match_rule("DS-0002", ["DS-000*"]) is True
    assert MOD.match_rule("DS-0013", ["DS-0002"]) is False
    assert MOD.match_rule(None, ["DS-0002"]) is False
    assert MOD.match_rule("DS-0002", []) is False
    assert MOD.match_rule("", ["DS-0002"]) is False


def test_split_findings_four_buckets():
    b = MOD.split_findings(F_DET + [F_METADATA, F_COVERAGE_EMPTY, F_ENGINE_ERROR])
    assert len(b["detections"]) == 2
    assert len(b["metadata"]) == 1
    assert b["coverage"][0]["type"] == "iac_scan_empty"
    assert len(b["other"]) == 1  # 引擎异常记录必须可见，不得吞掉


def test_split_findings_detection_without_rule_id_goes_metadata():
    b = MOD.split_findings([{"type": "iac_misconfig_weird", "misconfig_file": "Dockerfile"}])
    assert len(b["detections"]) == 0
    assert len(b["metadata"]) == 1


def test_classify_tp_fp_fn_observation():
    r = MOD.classify_case(F_EXPS, F_DET + [F_METADATA, F_COVERAGE_EMPTY])
    assert [x["finding"]["rule_id"] for x in r["tp"]] == ["DS-0002", "DS-0026"]
    assert r["fp"] == []
    assert len(r["fn"]) == 1
    assert r["fn"][0]["exp"]["cat"] == "compose_port_published"
    assert r["fn"][0]["reason"] == "unreachable-type"
    assert [x["cat"] for x in r["observations"]] == ["conf_alias_traversal"]


def test_classify_fp_unmatched_dockerfile_detection():
    extra = {"type": "iac_misconfig_DS-9999", "rule_id": "DS-9999", "severity": "High",
             "misconfig_file": "Dockerfile", "misconfig_line": 3}
    r = MOD.classify_case(F_EXPS, F_DET + [extra])
    assert len(r["fp"]) == 1
    assert r["fp"][0]["rule_id"] == "DS-9999"


def test_classify_compose_detection_is_new_coverage_not_fp():
    # 口径锁：未来 trivy 恢复 compose 扫描时，compose 命中是「新增覆盖」，不判 FP
    compose_hit = {"type": "iac_misconfig_DS-0012", "rule_id": "DS-0012", "severity": "High",
                   "misconfig_file": "docker-compose.yml", "misconfig_line": 6}
    r = MOD.classify_case(F_EXPS, F_DET + [compose_hit])
    assert r["fp"] == []
    assert len(r["compose_extra"]) == 1
    assert r["compose_extra"][0]["rule_id"] == "DS-0012"


def test_filter_selection_only_and_unknown_warning():
    sel = [("a", "X"), ("b", "Y"), ("c", "Z")]
    got, warns = MOD.filter_selection(sel, "a,c,ghost")
    assert [c for c, _ in got] == ["a", "c"]
    assert warns == ["--only 中未知案例: ghost"]
    got_all, warns_all = MOD.filter_selection(sel, "")
    assert [c for c, _ in got_all] == ["a", "b", "c"]
    assert warns_all == []


def test_parse_trivy_probe_json_and_garbage():
    parsed = MOD.parse_trivy_probe_json(json.dumps(F_TRIVY_JSON))
    assert parsed == {"docker-compose.yml": ["DS-0012"], "Dockerfile": ["DS-0002", "DS-0026"]}
    assert MOD.parse_trivy_probe_json("") == {}
    assert MOD.parse_trivy_probe_json("not json at all") == {}
    assert MOD.parse_trivy_probe_json("[1,2,3]") == {}


def test_summarize_precision_recall_and_coverage():
    case_a = MOD.classify_case(F_EXPS, F_DET + [F_COVERAGE_EMPTY])
    exp_b = [{"cat": "compose_privileged", "carrier": "compose", "hint": [],
              "file": "docker-compose.yml", "line": 6, "detail": "privileged"}]
    fp_det = [{"type": "iac_misconfig_DS-9999", "rule_id": "DS-9999", "severity": "High",
               "misconfig_file": "Dockerfile", "misconfig_line": 3}]
    case_b = MOD.classify_case(exp_b, fp_det)
    total = MOD.summarize({"caseA": case_a, "caseB": case_b})
    assert total["tp"] == 2 and total["fp"] == 1 and total["fn"] == 2
    assert total["observations"] == 1
    assert abs(total["precision"] - 2 / 3) < 1e-9
    assert abs(total["recall"] - 2 / 4) < 1e-9
    assert total["fn_unreachable"] == 2 and total["fn_tool_miss"] == 0
    assert total["empty"] == 1 and total["with_detections"] == 2
    assert total["cases"] == 2


def test_render_report_contains_core_sections():
    case_a = MOD.classify_case(F_EXPS, F_DET + [F_COVERAGE_EMPTY])
    total = MOD.summarize({"caseA": case_a})
    stats = {"size_mb": 117.0, "files": 1375, "top_products": 80, "compose_files": 170,
             "docker_files": 222, "conf_files": 23, "compose_cases": 168, "docker_cases": 140}
    text = MOD.render_report(
        {"caseA": case_a}, total, stats, [], [], "trivy 0.74.0", False)
    assert "CORPUS_VULHUB_DEPTH" in text
    assert "caseA" in text
    assert "TP（检出×真值）" in text
    assert "缺口与建议" in text
    assert "iac_scan_empty" in text
    assert "unreachable-type" in text


def test_render_report_probe_rows_appear():
    case_a = MOD.classify_case(F_EXPS, F_DET)
    total = MOD.summarize({"caseA": case_a})
    stats = {"size_mb": 1.0, "files": 10, "top_products": 1, "compose_files": 1,
             "docker_files": 1, "conf_files": 0, "compose_cases": 1, "docker_cases": 1}
    probe_rows = [{"case": "redis/4-unacc",
                   "config": {"rc": 0, "parsed": {}, "stderr_head": ""},
                   "fs": {"rc": 0, "parsed": {}, "stderr_head": ""},
                   "verdict": "等价：都只识别 Dockerfile"}]
    text = MOD.render_report({"caseA": case_a}, total, stats, probe_rows, [], "trivy 0.74.0", False)
    assert "redis/4-unacc" in text
    assert "等价：都只识别 Dockerfile" in text


def test_selection_and_expectations_consistency():
    names = [c for c, _ in MOD.SELECTION]
    assert len(names) >= 25
    assert len(set(names)) == len(names)
    assert set(names) == set(MOD.EXPECTATIONS.keys())
    for case, exps in MOD.EXPECTATIONS.items():
        assert exps, f"真值表案例无条目: {case}"
        for e in exps:
            assert e.get("carrier") in {"compose", "dockerfile", "conf", "image"}, e
            assert set(e.keys()) >= {"cat", "carrier", "hint", "file", "line", "detail"}, e


def test_module_import_is_side_effect_free_for_logging():
    # 模块被 import 时不得进程级压掉日志（防全量回归 caplog 断雷）
    import logging
    assert logging.disable is not None
    # 模块顶层不应已调用 logging.disable(logging.INFO)：
    # 表现特征：给 INFO logger 发一条记录，默认 logger 级别下仍可被 root handler 处理。
    # 这里用根 logger 的 manager 状态间接校验：logging.root.manager.disable 不应为 INFO 以上。
    assert logging.root.manager.disable < logging.INFO
