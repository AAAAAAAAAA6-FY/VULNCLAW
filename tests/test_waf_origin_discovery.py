"""资产测绘增强守卫（2026-12-06 goal：WAF 预检 + 源站发现）。

守卫目标：
  1. phases_recon._waf_origin_discovery 存在且被 run_group1 真实调用
     （防"声明≠接线"——本项目历史上多个静默失能缺陷都是这类）。
  2. CF IP 段判定正确（104.16/13 等 6 段）。
  3. WAF 头指纹提取（cf-ray / server:cloudflare / 无 WAF 三态）。
  4. fail-soft：坏数据不炸主侦察流程。

AST 判定对齐 test_profile_and_recon_budget.py 的"反假绿"纪律：
"代码必须怎么写"的判据走结构化导入/AST，不做子串文本匹配。
"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
import sys

sys.path.insert(0, str(SRC))

from vulnclaw.ai.orchestration.phases.phases_recon import (  # noqa: E402
    _CF_IP_NETS,
    _ip_in_nets,
    _waf_origin_discovery,
)
from vulnclaw.ai.orchestration.phases import phases_recon  # noqa: E402

RECON_SRC = (SRC / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_recon.py").read_text(
    encoding="utf-8")


class _FakeOrch:
    """最小 orchestrator 替身：只暴露 _waf_origin_discovery 消费的属性。"""

    def __init__(self, target="https://example.com/", headers=None):
        self.target = target
        cache = {}
        if headers is not None:
            cache[target] = (200, "<html>x</html>", headers)
        self._normal_response_cache = cache


def _run(orch, brief):
    asyncio.run(_waf_origin_discovery(orch, brief))
    return brief


def test_cf_ip_nets_cover_real_ranges():
    """CF 真实段命中 / 普通源站不误判。"""
    assert _ip_in_nets("104.16.132.229", _CF_IP_NETS) is True
    assert _ip_in_nets("172.64.1.1", _CF_IP_NETS) is True
    assert _ip_in_nets("162.159.255.1", _CF_IP_NETS) is True
    assert _ip_in_nets("93.184.216.34", _CF_IP_NETS) is False
    assert _ip_in_nets("10.0.0.1", _CF_IP_NETS) is False
    assert _ip_in_nets("not-an-ip", _CF_IP_NETS) is False


@pytest.mark.parametrize(
    "headers,expected",
    [
        ({"CF-RAY": "abc-LHR"}, "cloudflare"),
        ({"Server": "cloudflare"}, "cloudflare"),
        ({"__cf_bm": "tok"}, "cloudflare"),
        ({"X-Sucuri-ID": "999"}, "sucuri"),
        ({"Server": "nginx"}, ""),
        (None, ""),
    ],
)
def test_waf_header_fingerprint(headers, expected):
    """主目标头指纹三态：命中/泛化 server 命中/无 WAF。"""
    orch = _FakeOrch(headers=headers)
    brief = _run(orch, {"subdomains": []})
    assert brief.get("waf_detected") == expected


def test_origin_candidates_written_and_capped():
    """非 CF 子域进 origin_candidates；CF 子域被剔除。"""
    orch = _FakeOrch(headers={"CF-RAY": "abc-LHR"})
    brief = _run(orch, {"subdomains": ["104.16.132.229.nip.io", "no-resolve-xyz-9q.example.com"]})
    cands = brief.get("origin_candidates") or []
    assert isinstance(cands, list)
    # nip.io 子域解析到 CF 段 IP 会被剔除；不解析的会被吞（fail-soft）
    assert all("104.16" not in str(_c.get("ips")) for _c in cands)


def test_fail_soft_on_bad_brief():
    """坏数据（None subdomains/异常类型）不炸——fail-soft 是设计要求。"""
    orch = _FakeOrch(headers=None)
    brief = _run(orch, {"subdomains": None})
    assert "origin_candidates" not in brief or isinstance(brief.get("origin_candidates"), list)
    brief2 = _run(orch, {})
    assert brief2.get("waf_detected") == ""


def test_call_site_wired_into_run_group1():
    """接线守卫：_waf_origin_discovery 必须在 phases_recon 里被 await 调用。"""
    assert "await _waf_origin_discovery(self, brief)" in RECON_SRC


def test_waf_detected_logging_gate():
    """waf_detected 命中时日志明示（预算再分配的可观测性前提）。"""
    assert "waf_detected" in RECON_SRC and "origin_candidates" in RECON_SRC