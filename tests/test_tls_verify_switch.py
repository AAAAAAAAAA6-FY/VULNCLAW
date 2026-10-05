# -*- coding: utf-8 -*-
"""TLS 证书校验开关守卫（2026-10-04）。

背景：全仓曾有 **7 处硬编码 `verify=False`**（requests/httpx），其中
`core/auth/auth_helper.py` 的登录 POST 与 `core/auth/instruction_auth.py` 的表单登录
会**提交用户名密码**——校验关闭时凭证可被中间人截获，且当时**完全静默**，用户无从得知。

为什么不直接改成 `verify=True`：本项目面向**自签名证书的靶机**
（`http_client.py` 注释明说"与 aiohttp ssl=False 保持一致"），改 True 会让大量
内网/自签靶机直接连不上 ⇒ 那是砸主场景，不是修缺陷。

因此：`config/settings.py` 新增 `tls_verify`（默认 False = 维持历史行为），
7 处调用点统一读它；用户按场景用 `VULNCLAW_TLS_VERIFY=1` 收紧；
**凭证提交处额外显式告警**（让静默风险变成可见风险）。

本文件钉住：①开关真的生效；②**不残留硬编码**（AST 扫描，防漏改）；
③默认行为未变（零回归）；④凭证提交前有告警。
"""

import ast
import inspect
import pathlib
import re

import pytest

from vulnclaw.config.settings import Settings

SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"


class TestSwitchIsConfigurable:
    def test_default_is_off_preserving_pentest_behaviour(self):
        """默认 False：自签靶机是主场景，改True 就是砸功能而不是修缺陷。"""
        assert Settings(_env_file=None).tls_verify is False

    @pytest.mark.parametrize("raw,expect", [
        ("1", True), ("true", True), ("True", True), ("yes", True), ("on", True),
        ("0", False), ("false", False), ("no", False), ("", False),
    ])
    def test_env_override(self, raw, expect):
        s = Settings(_env_file=None, VULNCLAW_TLS_VERIFY=raw)
        assert s.tls_verify is expect

    def test_alias_is_vulnclaw_prefixed(self):
        """env 名沿用项目 VULNCLAW_* 惯例（与 VULNCLAW_BRIDGE_DIR 等一致）。"""
        assert "VULNCLAW_TLS_VERIFY" in Settings.model_fields["tls_verify"].alias


class TestNoHardcodedVerifyLeft:
    """AST 扫描：不得再有硬编码 `verify=False`（注释/字符串不算）。"""

    def _hardcoded(self):
        hits = []
        for p in sorted(SRC.rglob("*.py")):
            try:
                tree = ast.parse(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                continue
            for node in ast.walk(tree):
                # 只看真正的调用关键字：Call(..., keywords=[verify=False])
                if not isinstance(node, ast.Call):
                    continue
                for kw in node.keywords:
                    if kw.arg == "verify":
                        v = kw.value
                        if isinstance(v, ast.Constant) and v.value is False:
                            hits.append(f"{p.relative_to(SRC)}:{node.lineno}")
        return hits

    def test_no_hardcoded_verify_false_in_call_keywords(self):
        hits = self._hardcoded()
        assert not hits, "仍有硬编码 verify=False 的真实调用: " + repr(hits)

    def test_every_verify_arg_is_config_driven(self):
        """`verify=` 不得用 `False` 字面量（必须读配置）。

        `verify=True` **允许且正确**——`engines/net_tls_dns_engines.py::_chain_verify_error`
        故意用系统信任库做完整证书链校验，那是 TLS 审计功能本身，
        与"HTTP 客户端是否跳过校验"无关，改它反而破坏功能。
        """
        bad = []
        for p in sorted(SRC.rglob("*.py")):
            try:
                tree = ast.parse(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                for kw in node.keywords:
                    if kw.arg != "verify":
                        continue
                    v = kw.value
                    if isinstance(v, ast.Constant) and v.value is False:
                        bad.append(f"{p.relative_to(SRC)}:{node.lineno}")
        assert not bad, "verify=False 字面量残留: " + repr(bad)

    def test_tls_auditor_may_still_use_verify_true(self):
        """反向守卫：确认证书链校验功能没被误伤（它是审计能力，不是缺陷）。"""
        from vulnclaw.engines import net_tls_dns_engines as e
        src = inspect.getsource(e)
        assert "verify=True" in src, "TLS 证书链校验能力被误删"


class TestCredentialsWarnBeforeSubmit:
    """静默风险必须变成可见风险。"""

    def test_auth_helper_warns_on_credential_post(self):
        from vulnclaw.core.auth import auth_helper
        src = inspect.getsource(auth_helper)
        # 提交凭证的 POST 之前必须有告警，且告警要说明如何开启校验
        assert "证书校验已关闭" in src
        assert "VULNCLAW_TLS_VERIFY" in src
        post_at = src.index("session.post(")
        warn_at = src.index("证书校验已关闭")
        assert warn_at < post_at, "告警必须在提交凭证之前"

    def test_instruction_auth_warns_on_credential_post(self):
        from vulnclaw.core.auth import instruction_auth
        src = inspect.getsource(instruction_auth)
        assert "证书校验已关闭" in src
        assert "VULNCLAW_TLS_VERIFY" in src

    def test_warning_not_emitted_when_verify_on(self):
        """开关打开时不该再喊狼来了——噪音会让人忽略真告警。"""
        from vulnclaw.core.auth import auth_helper
        src = inspect.getsource(auth_helper)
        # 告警必须被 tls_verify 开关包住
        assert re.search(r"if not TLS_VERIFY:", src), "告警未受开关控制"


class TestNoBehaviourChange:
    def test_verify_cookie_sync_uses_switch(self):
        from vulnclaw.core.auth import auth_helper
        assert "verify=TLS_VERIFY" in inspect.getsource(auth_helper)
        assert not re.search(r"requests\.get\([^)]*verify=False", inspect.getsource(auth_helper))

    def test_http_client_uses_switch(self):
        from vulnclaw.core import http_client
        assert "tls_verify" in inspect.getsource(http_client)
