# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# R17a (2026-12-20) 确定性确认状态机守卫。
"""真实报告 2422 条 finding 的 verdict 全是 suspicious/pending_review —— 零 confirm。

根因：`_classify_finding_verdict` 把 confirm 系在 ai_verdict=="真实漏洞"，而 AI
降级时写的正是「待人工复核（引擎证据充分，LLM未确认）」⇒ 硬证据永远无法升级。

本文件验证 core/confirmation.py 的四条硬约束：
  1. 家族 hard 证据 → confirm，AI 反对不降级（ai_dissent=True）；
  2. AI 说确认但无 check → 不得 confirm（ai_only=True）；
  3. 未知家族 fail-closed → suspicious；
  4. advisory 不进主列表。
"""
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.core.confirmation import (
    VERDICTS, LEVELS, classify, extract_checks, infer_family,
    is_advisory, build_evidence_bundle,
)


def test_levels_and_verdicts_contract():
    assert LEVELS == ("none", "weak", "differential", "hard")
    assert "confirm" in VERDICTS and "rejected" in VERDICTS


def test_sqli_hard_time_ab_confirms_even_when_ai_dissents():
    f = {
        "type": "SQL注入-时间盲注(MySQL)", "time_based": True, "method": "time_based",
        "engine_confidence": "高", "evidence": "确认延迟 7.9s (对比请求正常)；复测稳定",
        "ai_verdict": "非漏洞（误报）",
    }
    r = classify(f)
    assert r["verdict"] == "confirm"
    assert r["level"] == "hard"
    assert r["ai_dissent"] is True
    assert "time_ab_verified" in r["checks"]


def test_sqli_new_sql_error_confirms():
    f = {"type": "SQL注入-报错注入", "evidence": "You have an error in your SQL syntax near...",
         "confidence": "中", "ai_verdict": "待人工复核（LLM未确认）"}
    r = classify(f)
    assert r["verdict"] == "confirm" and r["checks"]["new_sql_error"]


def test_sqli_weak_timeout_only_stays_suspicious():
    """真实 finding 口径：'请求超时 20s 可能 SLEEP' 无 A/B 无差分 ⇒ 只 suspicious。

    （真实报告那条同时带 echo_feature/diff_signal 才升级 likely——没有证据就保守）
    """
    f = {"type": "SQL注入-时间盲注", "time_based": True, "method": "time_based",
         "engine_confidence": "高", "evidence": "请求超时 (20.0s)，可能触发 SLEEP"}
    r = classify(f)
    assert r["verdict"] == "suspicious"
    assert r["level"] == "weak"
    assert not r["checks"].get("time_ab_verified")


def test_ai_cannot_confirm_alone():
    f = {"type": "SQL注入-时间盲注(MySQL)", "ai_verdict": "真实漏洞", "evidence": "", "confidence": "中"}
    r = classify(f)
    assert r["verdict"] != "confirm"
    assert r["ai_only"] is True


def test_unknown_family_fail_closed():
    f = {"type": "某新型漏洞", "verified": True, "ai_verdict": "真实漏洞"}
    r = classify(f)
    assert r["verdict"] == "suspicious"
    assert r["reason"] == "unknown_family_fail_closed"


def test_advisory_never_confirms():
    for t in ("缺少安全头: X-Frame-Options", "Server 头版本泄露", "cookie 缺少 secure 标志",
              "缓存策略未配置", "前端组件漏洞（组件 · CVE-2020-11022）：jQuery 1.9.1"):
        assert is_advisory({"type": t}) is True, t
        r = classify({"type": t, "verified": True, "ai_verdict": "真实漏洞"})
        assert r["verdict"] != "confirm", t


def test_component_cve_with_kev_is_not_advisory():
    f = {"type": "前端组件漏洞（组件 · CVE-2024-9999）", "kev": True}
    assert is_advisory(f) is False


def test_cmdi_cmd_output_hard():
    f = {"type": "命令注入-回显", "evidence": "root:x:0:0:root:/root:/bin/bash",
         "ai_verdict": "待人工复核"}
    r = classify(f)
    assert r["verdict"] == "confirm" and r["checks"]["cmd_output_evidence"]


def test_cmdi_weak_diff_likely():
    f = {"type": "命令注入-时间盲注", "evidence": "响应时间差异 0.4s", "diff_ratio": 0.4}
    r = classify(f)
    assert r["verdict"] == "likely"


def test_ssrf_oob_callback_hard():
    f = {"type": "SSRF-OOB", "oob_success": True, "evidence": "interactsh callback received"}
    r = classify(f)
    assert r["verdict"] == "confirm" and r["checks"]["oob_callback"]


def test_lfi_file_signature_hard():
    f = {"type": "文件包含-LFI", "evidence": "root:x:0:0:root:/root:/bin/bash"}
    assert classify(f)["verdict"] == "confirm"


def test_upload_artifact_executed_hard():
    f = {"type": "文件上传-路径泄露", "exploited": True, "evidence": "shell executed"}
    assert classify(f)["verdict"] == "confirm"


def test_idor_cross_identity_hard():
    f = {"type": "IDOR-越权", "cross_confirmed": True, "evidence": "使用身份B的Cookie成功读取身份A的资源"}
    assert classify(f)["verdict"] == "confirm"


def test_xss_browser_verified_hard():
    f = {"type": "XSS-存储型", "browser_verified": True}
    assert classify(f)["verdict"] == "confirm"


def test_xss_echo_only_likely():
    f = {"type": "XSS-反射型", "echo_feature": True, "evidence": "payload reflected in body"}
    assert classify(f)["verdict"] == "likely"


def test_family_inference_from_real_types():
    assert infer_family({"type": "SQL注入-时间盲注(MySQL时间盲注(双引号闭合))"}) == "sqli"
    assert infer_family({"type": "目录列表: /files"}) == "directory_listing"
    assert infer_family({"type": "源码/版本控制泄露(includes/secret.inc)"}) == "source_code_leak"
    assert infer_family({"type": "会话-文件注入(PHP session 换行字段注入)"}) == "auth_bypass" or infer_family({"type": "会话-文件注入(PHP session 换行字段注入)"}) in ("deser", "unknown")


def test_extract_checks_uses_real_field_names():
    """旧字段适配面：必须认识真实报告里出现过的字段名。"""
    f = {"verified": True, "reproduced": True, "oob_success": True,
         "cross_confirmed": True, "echo_feature": True, "has_response_diff": True,
         "time_based": True, "diff_ratio": 0.5}
    c = extract_checks(f)
    assert c["exploited"] and c["oob_callback"] and c["echo_feature"]
    assert c["has_response_diff"] if "has_response_diff" in c else c["diff_signal"]


def test_evidence_bundle_has_replay_and_hash():
    b = build_evidence_bundle({"type": "SQL注入-时间盲注", "url": "http://h/?id=1",
                               "payload": "1 AND SLEEP(5)", "evidence": "确认延迟 7.9s",
                               "time_based": True, "engine_confidence": "高",
                               "curl_command": "curl -u h 'http://h/?id=1'"})
    assert b["curl_command"].startswith("curl")
    assert b["payload"] == "1 AND SLEEP(5)"
    assert len(b["sha256"]) == 64
    assert b["verdict"] == "confirm"


def test_classify_is_pure_no_mutation():
    f = {"type": "SQL注入-时间盲注", "evidence": "确认延迟 7.9s", "time_based": True,
         "engine_confidence": "高"}
    import copy
    before = copy.deepcopy(f)
    classify(f)
    assert f == before, "classify 不得修改入参（纯函数）"
