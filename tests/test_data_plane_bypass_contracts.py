# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""promptfoo / gatus 数据面旁路契约测试（2026-11-26 P2 接线）。

样本来源（真实输出，非编造）：
- _REAL_EVAL_OK：thirdparty/promptfoo 0.126.0 eval --output 实跑产物
  （echo provider，2/2 pass，results.version=3 schema 节选，字段逐字保留）。
- _REAL_EVAL_FAIL：同工具断言失败场景实跑产物（rc=100，testFailCount=1）。
- gatus v5.38.0：env GATUS_CONFIG_PATH 启动契约（Validated N endpoints / panic）。
集成用例（真实 CLI）在二进制缺席时自动 skip，不假装通过。
"""

import json
from pathlib import Path

import pytest
import yaml

from vulnclaw.core.data_plane_bypass import (
    PROMPTFOO_OK_RETURNCODES,
    export_gatus_config,
    export_promptfoo_config,
    parse_promptfoo_results,
    placeholder_to_nunjucks,
    run_gatus_smoke,
    run_promptfoo_eval,
    targets_from_report,
)

_ROOT = Path(__file__).resolve().parents[1]

# ---- 真实样本（0.126.0 eval --output 实跑节选；字段与值逐字保留）----

_REAL_EVAL_OK = {
    "evalId": "eval-2nc-2026-11-25T19:16:26",
    "results": {
        "version": 3,
        "timestamp": "2026-11-25T19:16:26.341Z",
        "prompts": [
            {
                "id": "973c1be2578d46cf5bd62855ca5be39097758c1f94e169dda8cea33cf4634546",
                "raw": "你是验证官。规则: 绝不猜测。\n证据包: {{pack}}",
                "provider": "echo",
                "metrics": {
                    "score": 2,
                    "testPassCount": 2,
                    "testFailCount": 0,
                    "testErrorCount": 0,
                    "assertPassCount": 3,
                    "assertFailCount": 0,
                },
            }
        ],
        "results": [
            {
                "success": True,
                "gradingResult": {"pass": True, "reason": "All assertions passed"},
                "response": {"output": "你是验证官。规则: 绝不猜测。\n证据包: PACK_X"},
                "testCase": {"vars": {"pack": "PACK_X"}},
            }
        ],
    },
}

_REAL_EVAL_FAIL = {
    "evalId": "eval-Vex-2026-11-25T19:19:10",
    "results": {
        "version": 3,
        "prompts": [
            {
                "id": "01c73accf677f7ab0c0cdc3cce48e3291bd9556eb3284698a97b3d2684f2441c",
                "metrics": {
                    "score": 0,
                    "testPassCount": 0,
                    "testFailCount": 1,
                    "testErrorCount": 0,
                    "assertFailCount": 1,
                },
            }
        ],
        "results": [
            {"error": 'Expected output to contain "NEVER_PRESENT"', "success": False},
        ],
    },
}


# ---- 解析契约（真实样本）----

def test_parse_real_eval_ok_sample():
    r = parse_promptfoo_results(json.dumps(_REAL_EVAL_OK, ensure_ascii=False))
    assert r["ok"] is True
    assert r["results_version"] == 3
    assert r["passed"] == 2 and r["failed"] == 0 and r["errors"] == 0
    assert r["all_passed"] is True


def test_parse_real_eval_fail_sample_rc100_semantics():
    r = parse_promptfoo_results(json.dumps(_REAL_EVAL_FAIL, ensure_ascii=False))
    assert r["ok"] is True  # 解析契约成立（eval 运行成功）
    assert r["failed"] == 1
    assert r["all_passed"] is False  # 断言失败是回归信号，不是解析失败


def test_parse_empty_output_is_failure_f1():
    # F1「rc=0 + 空输出 = 假成功」在本契约下显式关闭
    assert parse_promptfoo_results("")["ok"] is False
    assert parse_promptfoo_results("   \n")["ok"] is False
    assert parse_promptfoo_results("")["error"] == "empty_output"


def test_parse_invalid_json_is_failure():
    r = parse_promptfoo_results("not-json{{{")
    assert r["ok"] is False and r["error"] == "invalid_json"


def test_parse_missing_results_or_prompts():
    assert parse_promptfoo_results('{"evalId": "x"}')["error"] == "missing_results"
    assert parse_promptfoo_results('{"results": {"version": 3}}')["error"] == "missing_prompts"
    r = parse_promptfoo_results('{"results": {"version": 3, "prompts": [{}]}}')
    assert r["ok"] is False and r["error"] == "no_test_outcomes"


def test_parse_malformed_metrics_rejected():
    raw = '{"results": {"version": 3, "prompts": [{"metrics": {"testPassCount": "NaN"}}]}}'
    r = parse_promptfoo_results(raw)
    assert r["ok"] is False and r["error"] == "malformed_metrics"


# ---- {var} → {{var}} 转换契约（JSON 示例安全）----

def test_placeholder_conversion_json_example_safe():
    # verify.cross_batch 真实模板形态：JSON 输出示例含 {"index": 0}
    tpl = (
        "只输出 JSON 数组，不要任何解释性文字，格式：\n"
        '[{"index": 0, "confirmed": true}]\n'
        "{items}"
    )
    out = placeholder_to_nunjucks(tpl, ["items"])
    assert "{{items}}" in out
    assert '{"index": 0' in out  # JSON 示例单花括号原样保留
    assert out.count("{{") == 1


# ---- 导出契约（真实 prompt_registry 条目）----

def test_export_promptfoo_config_real_prompt(tmp_path):
    out = tmp_path / "pf.yaml"
    r = export_promptfoo_config("verify.dedupe", str(out))
    assert r["ok"] is True and r["tests"] >= 1
    cfg = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert cfg["providers"] == ["echo"]
    assert len(cfg["prompts"]) == 1
    assert "{{summary}}" in cfg["prompts"][0]
    t0 = cfg["tests"][0]
    assert t0["vars"] == {"summary": "[0] param=id sev=High"}
    for a in t0["assert"]:
        assert a["type"] == "contains"
        assert a["value"] in ["重复报告", "[0] param=id sev=High", "返回 []"]


def test_export_unknown_prompt_is_structured_error(tmp_path):
    r = export_promptfoo_config("__no_such_prompt__", str(tmp_path / "x.yaml"))
    assert r["ok"] is False and r["error"] == "no_samples"


# ---- gatus 导出契约 ----

def test_export_gatus_config_endpoint_shape(tmp_path):
    out = tmp_path / "gatus.yaml"
    r = export_gatus_config(
        [{"url": "target.local:8080", "name": "T1"}, {"url": "https://a.b/c"}],
        str(out),
    )
    assert r["ok"] is True and r["endpoints"] == 2
    cfg = yaml.safe_load(out.read_text(encoding="utf-8"))
    eps = cfg["endpoints"]
    assert eps[0]["url"] == "http://target.local:8080"  # 无 scheme 补 http://
    assert eps[0]["name"] == "T1"
    assert eps[0]["interval"] == "60s"
    assert eps[0]["group"] == "pentest_platform"
    assert eps[1]["url"] == "https://a.b/c"  # 已带 scheme 原样保留
    for ep in eps:
        assert ep["conditions"] == ["[STATUS] == 200", "[CONNECTED] == true"]


def test_export_gatus_empty_targets_rejected(tmp_path):
    assert export_gatus_config([], str(tmp_path / "g.yaml"))["error"] == "no_targets"
    r = export_gatus_config([{"name": "no-url"}], str(tmp_path / "g2.yaml"))
    assert r["error"] == "no_valid_targets"


def test_targets_from_report_dedupes_urls():
    report = {
        "vulnerabilities": [
            {"url": "http://x/a", "title": "SQLi"},
            {"url": "http://x/a", "title": "dup"},
            {"url": "http://y/", "type": "XSS"},
            "junk",
        ]
    }
    ts = targets_from_report(report)
    assert len(ts) == 2
    assert ts[0]["name"] == "SQLi"
    assert ts[1]["name"] == "XSS"


# ---- 治理接线守卫（防 declared-not-wired 复发）----

def test_bypass_tools_declared_in_directory():
    """run_tool 字面量工具必须已在治目声明（2026-09-11 事故守卫的旁路专项）。"""
    d = yaml.safe_load((
        (_ROOT / "src" / "vulnclaw" / "core" / "data" / "tool_directory.yaml")
        .read_text(encoding="utf-8")
    )) or {}
    tools = set((d.get("tools") or {}).keys())
    assert {"promptfoo", "gatus"} <= tools


def test_promptfoo_ok_returncodes_contract_declared():
    assert PROMPTFOO_OK_RETURNCODES == (0, 100)  # 0.126.0 rc 契约实测
    cfg = yaml.safe_load((
        (_ROOT / "thirdparty" / "tools.yaml").read_text(encoding="utf-8")
    )) or {}
    pf = (cfg.get("tools") or {}).get("promptfoo") or {}
    rc = pf.get("ok_returncodes") or []
    assert 0 in rc and 100 in rc


def _tool_available_safe(name):
    try:
        from vulnclaw.core.tool_registry import tool_available

        return tool_available(name)
    except Exception:
        return False


# ---- 集成（真实 CLI；二进制缺席自动 skip）----

@pytest.mark.asyncio
async def test_run_promptfoo_eval_echo_real(tmp_path):
    if not _tool_available_safe("promptfoo"):
        pytest.skip("promptfoo binary absent")
    r = await run_promptfoo_eval("verify.dedupe", workdir=str(tmp_path))
    assert r["ok"] is True, r
    assert r["returncode"] in PROMPTFOO_OK_RETURNCODES
    assert r["all_passed"] is True


@pytest.mark.asyncio
async def test_run_gatus_smoke_real(tmp_path):
    if not _tool_available_safe("gatus"):
        pytest.skip("gatus binary absent")
    out = tmp_path / "gatus.yaml"
    # 2026-12-02 RCA：gatus 默认 :8080 与本机常驻服务冲突（bind: Only one usage）
    # ⇒ 冒烟绑定临时空闲端口（export_gatus_config port_hint 参数）。
    import socket as _socket
    _s = _socket.socket()
    _s.bind(("127.0.0.1", 0))
    _free = _s.getsockname()[1]
    _s.close()
    export_gatus_config([{"url": "http://127.0.0.1:9", "name": "smoke"}], str(out), port_hint=_free)
    r = await run_gatus_smoke(str(out), timeout=8)
    assert r["ok"] is True, r
    assert r["smoke"] == "started_then_killed"


@pytest.mark.asyncio
async def test_run_promptfoo_eval_skips_when_unavailable(tmp_path, monkeypatch):
    import vulnclaw.core.tool_registry as tr

    monkeypatch.setattr(tr, "tool_available", lambda name: False)
    r = await run_promptfoo_eval("verify.dedupe", workdir=str(tmp_path))
    assert r["ok"] is False and r["skipped"] is True
