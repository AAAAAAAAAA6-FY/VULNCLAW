"""R17b 守卫：loopback 豁免必须精确判定 + safe_verify 只读拆权策略。

背景（WorkBuddy 审查 R17-2 / G-05）：``danger_guard._loopback_exempt`` 曾用
``("127.", "::1", "localhost", "0.0.0.0")`` 子串匹配 detail URL，
``http://localhost.evil.com`` / ``http://evil.com/?u=http://127.0.0.1`` 会被
误判为本地靶场，从而在 COMPLIANCE=1 下把真实利用载荷放行。本文件先钉死
精确判定：真实回环仍放行，域名伪装/查询串伪装一律拒绝。

safe_verify 拆权部分（WorkBuddy 1061 行争议）**裁决：暂缓**。``safe_verify_vulnerability``
当前只是``SafeExploit.auto_exploit`` 的薄封装，而 ``_auto_exploit`` 所有分支都发
``;id`` / ``$(())`` 等执行型 payload；把它重标为只读 ``safe_verify`` 会拆掉
``COMPLIANCE=1`` 对远程目标的硬上限。因此本文件只钉死"收紧侧"：未记住的
``safe_verify`` 命名不得借``is_dangerous()`` 恒假绕过合规闸门（伪绿灯已删）。
真正只读的 ``safe_verify`` 操作待从 ``auto_exploit`` 拆出后再单独申请拆权。
"""
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "src"))

# R16ax: tests.lab 的固定回环常量（B 类，不随 VULNCLAW_TEST_LAB_BASE 漂移）。
from tests.lab import LOOPBACK_BASE  # noqa: E402


@pytest.fixture(autouse=True)
def _restore_guard():
    from vulnclaw.core.danger_guard import guard
    snap = guard.compliance
    yield
    guard.set_compliance(snap)


@pytest.mark.parametrize("url", [
    LOOPBACK_BASE,
    "http://127.42.1.5",            # 127/8 整段都是回环
    "http://[::1]:8090",
    "http://localhost",
    "http://svc.localhost:3000",    # RFC 6761 保留本地域名
])
def test_loopback_exempt_accepts_real_loopback(url):
    from vulnclaw.core.danger_guard import _loopback_exempt
    assert _loopback_exempt("exploit_verify", f"type=SSTI url={url}") is True, url


@pytest.mark.parametrize("url", [
    "http://localhost.evil.com",
    "http://evil.com/?u=http://127.0.0.1",
    "http://127.0.0.1.evil.com",
    "http://example.com/#::1",
    "http://[::1].evil.com",
])
def test_loopback_exempt_rejects_spoofed_host(url):
    from vulnclaw.core.danger_guard import _loopback_exempt
    assert _loopback_exempt("exploit_verify", f"type=SSTI url={url}") is False, url


def test_loopback_exempt_requires_allowlisted_op():
    from vulnclaw.core.danger_guard import _loopback_exempt
    assert _loopback_exempt("msf_shell_write", "url=http://127.0.0.1") is False


def test_compliance_blocks_remote_exploit_verify_without_loopback():
    from vulnclaw.core.danger_guard import guard
    guard.set_compliance(True)
    assert guard.require_approval("exploit_verify", "url=http://example.com") is False


def test_compliance_allows_real_loopback_exploit_verify():
    from vulnclaw.core.danger_guard import guard
    guard.set_compliance(True)
    assert guard.require_approval("exploit_verify", "url=http://127.0.0.1:8080") is True


def test_remote_safe_verify_not_registered_is_not_a_backdoor():
    """G-05 裁决：safe_verify 未注册进 DANGEROUS_OPS，require_approval 恒 True
    是 ``is_dangerous()`` 短路的结果，不是合规授权。拆权暂缓期间，任何调用点
    都不得把 ``safe_verify`` 当成"合规可远程执行"的掩盖名。"""
    from vulnclaw.core.danger_guard import guard, DANGEROUS_OPS
    assert "safe_verify" not in DANGEROUS_OPS
    guard.set_compliance(True)
    # is_dangerous 恒假 = 不经过合规闸门；记录现状，防止被误读为"允许远程执行"。
    assert guard.is_dangerous("safe_verify") is False
    assert guard.require_approval("safe_verify", "url=http://example.com") is True


def test_remote_safe_verify_respects_scope():
    """scope 仍强制：越界目标即使 safe_verify 也不得放行（由 http_client 层保证）。"""
    from vulnclaw.core.http_client import url_in_scope
    assert url_in_scope("http://example.com", ["internal.example.com"]) is False


def test_exploit_verify_still_denied_under_compliance():
    from vulnclaw.core.danger_guard import guard
    guard.set_compliance(True)
    assert guard.require_approval("exploit_verify", "url=http://example.com") is False
