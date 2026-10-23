"""靶场豁免守卫（2026-10-17）。

钉住 danger_guard 的靶场豁免边界：合规模式下，只有
「验证类动作 + 本机回环目标」这一组合放行，其余一律维持原硬上限。
任何一边松动都会让对外部资产的合规约束失效。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


@pytest.fixture()
def guard_on(monkeypatch):
    """合规模式开启的 guard（复现默认生产配置）。"""
    from vulnclaw.core import danger_guard as dg

    g = dg.DangerGuard()
    g.set_compliance(True)
    g.set_mode("deny")
    return g


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8090",
    "http://127.0.0.1:8090/xss?q=1",
    "http://localhost:8090/a",
    "http://[::1]:8090/a",
])
def test_loopback_verify_is_exempt(guard_on, url):
    """回环目标上的 exploit_verify 必须放行（否则靶场永远拿不到 verdict）。"""
    assert guard_on.require_approval("exploit_verify", "type=SSTI url=" + url) is True


@pytest.mark.parametrize("url", [
    "https://example.com/a",
    "https://signup.ticketmaster.com/bugbountytest",
    "http://10.0.0.5/a",
])
def test_external_verify_still_denied(guard_on, url):
    """外部资产上的 exploit_verify 必须维持拒绝（豁免不得外溢）。"""
    assert guard_on.require_approval("exploit_verify", "type=SQLi url=" + url) is False


@pytest.mark.parametrize("op", ["msf_shell_write", "exploit_chain", "msf_exploit",
                                "remote_task_execution", "db_data_extraction"])
def test_non_verify_ops_never_exempt(guard_on, op):
    """非验证类危险动作即使在回环目标上也必须拒绝。"""
    assert guard_on.require_approval(op, "url=http://127.0.0.1:8090") is False


def test_missing_url_does_not_exempt(guard_on):
    """detail 里没有 url 时不得豁免（防止信息缺失被当成回环）。"""
    assert guard_on.require_approval("exploit_verify", "type=SSTI") is False
