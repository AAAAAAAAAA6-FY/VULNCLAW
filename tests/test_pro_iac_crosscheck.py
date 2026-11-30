#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""scripts/pro_iac_crosscheck.py 纯函数测试（内联夹具，不依赖网络/语料/工具二进制）。

覆盖面：路径归一、JSON 容错解析（checkov dict/NDJSON/坏输入、kics results.json）、
映射命中判定（cat×文件 basename 对齐 + 映射外独有检出）、CM 命中复用、矩阵行/汇总、
盲区三分类、工具独有检出聚合、映射表常量完整性、报告渲染冒烟。
"""
import importlib.util
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT_PATH = HERE.parent / "scripts" / "pro_iac_crosscheck.py"


def _load_mod():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("pro_iac_crosscheck", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_mod()


# --------------------------------------------------------------------------
# 内联夹具
# --------------------------------------------------------------------------
CKOV_DOC = {
    "check_type": "dockerfile",
    "results": {"passed_checks": [], "skipped_checks": [], "parsing_errors": [],
                "failed_checks": [{
                    "check_id": "CKV_DOCKER_3",
                    "check_name": "Ensure that a user for the container has been created",
                    "file_path": "/Dockerfile",
                    "file_abs_path": "C:/x/_runtime_cache/corpus/vulhub/struts2/s2-001/Dockerfile",
                    "resource": "/Dockerfile.USER",
                }]},
}

KICS_DOC = {
    "kics_version": "2.1.20",
    "queries": [{
        "query_name": "Healthcheck Not Set",
        "query_id": "698ed579-b239-4f8f-a388-baa4bcb13ef8",
        "severity": "MEDIUM",
        "files": [{"file_name": "_runtime_cache\\corpus\\vulhub\\struts2\\s2-001\\docker-compose.yml",
                   "line": 3, "issue_type": "MissingAttribute"}],
    }],
}

EXPS_S2001 = [
    {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
     "file": "Dockerfile", "line": 0, "detail": "无 USER 指令"},
    {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
     "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
    {"cat": "compose_port_published", "carrier": "compose", "hint": ["CM-0006"],
     "file": "docker-compose.yml", "line": 5, "detail": "8080 发布到宿主"},
    {"cat": "conf_alias_traversal", "carrier": "conf", "hint": [],
     "file": "error2.conf", "line": 10, "detail": "alias 越权"},
]


# --------------------------------------------------------------------------
def test_normalize_and_basename():
    assert MOD.basename_of("C:/x/y/Dockerfile") == "dockerfile"
    assert MOD.basename_of("_runtime_cache\\corpus\\v\\a\\docker-compose.yml") == "docker-compose.yml"
    assert MOD.basename_of("/Dockerfile") == "dockerfile"
    assert MOD.basename_of("") == ""
    assert MOD.basename_of(None) == ""


def test_iter_json_docs_whole_ndjson_and_garbage():
    assert MOD.iter_json_docs('{"a": 1}') == [{"a": 1}]
    assert MOD.iter_json_docs('{"a": 1}\n{"b": 2}') == [{"a": 1}, {"b": 2}]
    assert MOD.iter_json_docs("not json at all") == []
    assert MOD.iter_json_docs("") == []


def test_parse_checkov_json_dict_shape():
    fs = MOD.parse_checkov_json(_dumps(CKOV_DOC))
    assert len(fs) == 1
    f = fs[0]
    assert f["tool"] == "checkov" and f["check_id"] == "CKV_DOCKER_3"
    assert f["file"] == "dockerfile"


def test_parse_checkov_json_ndjson_and_garbage():
    raw = _dumps(CKOV_DOC) + "\n" + _dumps(CKOV_DOC)
    assert len(MOD.parse_checkov_json(raw)) == 2
    assert MOD.parse_checkov_json("<html>boom</html>") == []
    assert MOD.parse_checkov_json("") == []


def test_parse_kics_json_flatten():
    fs = MOD.parse_kics_json(_dumps(KICS_DOC))
    assert len(fs) == 1
    f = fs[0]
    assert f["tool"] == "kics"
    assert f["query_name"] == "Healthcheck Not Set"
    assert f["file"] == "docker-compose.yml"
    assert f["line"] == 3
    assert MOD.parse_kics_json("{broken") == []


def test_tool_hits_file_aligned_cat_mapping():
    ck_findings = MOD.parse_checkov_json(_dumps(CKOV_DOC))
    ks_findings = MOD.parse_kics_json(_dumps(KICS_DOC))
    ck = MOD.tool_hits(EXPS_S2001, ck_findings, MOD.CHECKOV_CAT_MAP)
    ks = MOD.tool_hits(EXPS_S2001, ks_findings, MOD.KICS_CAT_MAP)
    # CKV_DOCKER_3 命中 no_user_nonroot 且文件是 Dockerfile → exp0 命中
    assert 0 in ck["hits"] and ck["hits"][0] == ["CKV_DOCKER_3"]
    # Healthcheck Not Set 是 compose 文件 → 命中的是 exp2 载体对齐的……不，exp2 是端口发布；
    # compose healthcheck 没有对应 cat（no_healthcheck 载体是 dockerfile）⇒ 不落任何 exp → unmapped
    assert 2 not in ks["hits"]
    # CKV_DOCKER_2 只映射 no_healthcheck（Dockerfile）而本夹具只有 compose healthcheck
    assert 1 not in ck["hits"] and 1 not in ks["hits"]


def test_tool_hits_cross_file_no_credit_and_unmapped_bucket():
    # 同 id 但文件不对齐 → 不给命中；完全映射外的 id → unmapped
    findings = [{"tool": "checkov", "check_id": "CKV_DOCKER_3", "file": "other.Dockerfile"},
                {"tool": "kics", "query_name": "Memory Not Limited", "file": "docker-compose.yml"}]
    res = MOD.tool_hits(EXPS_S2001, findings, MOD.CHECKOV_CAT_MAP)
    assert res["hits"] == {}
    unmapped_ids = [f.get("check_id") or f.get("query_name") for f in res["unmapped"]]
    assert "CKV_DOCKER_3" in unmapped_ids and "Memory Not Limited" in unmapped_ids


def test_tool_hits_image_carrier_never_matches():
    exps = [{"cat": "image_no_auth", "carrier": "image", "hint": [],
             "file": "(image)", "line": 0, "detail": "镜像内语义"}]
    findings = [{"tool": "kics", "query_name": "Missing User Instruction", "file": "(image)"}]
    res = MOD.tool_hits(exps, findings, MOD.KICS_CAT_MAP)
    assert res["hits"] == {}


def test_mapping_constants_shape():
    # 映射表约定：compose 类在 Checkov 全空（3.4.9 无 docker_compose 框架，版本事实）
    for cat in MOD.CHECKOV_CAT_MAP:
        ids = MOD.CHECKOV_CAT_MAP[cat]
        assert isinstance(ids, list)
        if cat.startswith("compose"):
            assert ids == [], f"checkov compose 盲区口径被破坏: {cat}"
    # 关键 dockerfile 语义锁定（3.4.9 实证）：_2=HEALTHCHECK _3=USER _4=ADD _6=MAINTAINER _7=tag
    assert MOD.CHECKOV_CAT_MAP["no_healthcheck"] == ["CKV_DOCKER_2"]
    assert MOD.CHECKOV_CAT_MAP["no_user_nonroot"] == ["CKV_DOCKER_3"]
    assert MOD.CHECKOV_CAT_MAP["add_local_instead_copy"] == ["CKV_DOCKER_4"]
    assert MOD.CHECKOV_CAT_MAP["maintainer_deprecated"] == ["CKV_DOCKER_6"]
    assert MOD.CHECKOV_CAT_MAP["from_missing_tag"] == ["CKV_DOCKER_7"]
    # KICS 关键 queryName 存在性（来自查询库枚举）
    kics_all = {n for ids in MOD.KICS_CAT_MAP.values() for n in ids}
    for name in ("Missing User Instruction", "Healthcheck Not Set", "MAINTAINER Instruction Being Used",
                 "Add Instead of Copy", "Privileged Containers Enabled"):
        assert name in kics_all
    # KICS 弱口令/浮动 tag 是显式盲区（空映射）
    assert MOD.KICS_CAT_MAP["compose_weak_env_cred"] == []
    assert MOD.KICS_CAT_MAP["compose_floating_tag"] == []


def test_invert_map_multi_cat():
    inv = MOD.invert_map({"a": ["X"], "b": ["X", "Y"]})
    assert inv == {"X": ["a", "b"], "Y": ["b"]}


def test_cm_hits_reuses_classify_case():
    exps = [{"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
             "file": "Dockerfile", "line": 0, "detail": ""}]
    findings = [{"type": "iac_misconfig_DS-0002", "rule_id": "DS-0002", "severity": "High",
                 "misconfig_file": "Dockerfile", "misconfig_line": 0, "evidence": "r"}]
    assert MOD.cm_hits(exps, findings) == {0: "DS-0002"}
    assert MOD.cm_hits(exps, []) == {}


def test_case_matrix_and_summarize_blind_classes():
    exps = [EXPS_S2001[0], EXPS_S2001[1], EXPS_S2001[2]]
    cm = {0: "DS-0002", 1: "DS-0026"}
    ckov = {"hits": {0: ["CKV_DOCKER_3"]}}
    kics = {"hits": {1: ["Healthcheck Instruction Missing"]}}
    rows = MOD.case_matrix_row("struts2/s2-001", exps, cm, ckov, kics)
    assert len(rows) == 3
    assert rows[0]["cm"] == "DS-0002" and rows[0]["checkov"] == "CKV_DOCKER_3" and rows[0]["kics"] == "-"
    s = MOD.summarize_matrix(rows)
    assert s["counted"] == 3 and s["cm"] == 2 and s["checkov"] == 1 and s["kics"] == 1
    # CM 盲区 = CM 漏而专业工具命中（这里只有 exp2 端口发布 CM 漏但无工具命中 → 不是 CM 盲区）
    assert s["cm_blind"] == []
    # 工具盲区 = CM 命中而该工具未命中：exp1（CM=DS-0026, checkov 无）→ checkov 盲区
    assert len(s["checkov_blind"]) == 1 and len(s["kics_blind"]) == 1


def test_summarize_out_of_scope_excluded():
    exps = [EXPS_S2001[3]]  # carrier=conf → 覆盖外
    rows = MOD.case_matrix_row("c", exps, {}, {"hits": {}}, {"hits": {}})
    s = MOD.summarize_matrix(rows)
    assert s["counted"] == 0 and s["out_of_scope"] == 1


def test_aggregate_unmapped_counts_and_sorts():
    data = [("c1", [{"tool": "checkov", "check_id": "CKV_DOCKER_5", "check_name": "apt"}]),
            ("c2", [{"tool": "checkov", "check_id": "CKV_DOCKER_5", "check_name": "apt"}]),
            ("c2", [{"tool": "kics", "query_name": "Memory Not Limited", "check_name": "mem"}])]
    agg = MOD.aggregate_unmapped(data)
    assert agg[0]["id"] == "CKV_DOCKER_5" and agg[0]["count"] == 2 and agg[0]["first_case"] == "c1"


def test_render_report_smoke():
    rows = MOD.case_matrix_row("struts2/s2-001", EXPS_S2001, {0: "DS-0002"}, {"hits": {}}, {"hits": {}})
    s = MOD.summarize_matrix(rows)
    md = MOD.render_report(rows, s, [], {"checkov_version": "3.4.9", "kics_version": "2.1.20"},
                           [], {"corpus": "vulhub"})
    assert "# PRO_IAC_CROSSCHECK" in md
    assert "## 3. 三方对照矩阵" in md
    assert "## 4. 盲区分析" in md
    assert "Invalid frameworks specified: docker_compose" in md
    assert "6cad124791e829ccf55431498c6f94db0a43a8ae7208e8ba74850ca7580730fb" in md


def _dumps(obj) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False)
