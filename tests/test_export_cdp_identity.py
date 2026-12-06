# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：G1 双会话身份导出脚本（export_cdp_identity.py）契约必须成立。

## 事故背景（2026-12-05，IDOR 深化计划 G1）

CDP 收割快照（_runtime_cache/cookies/*.json）与 IdentityMatrix._load_role_file
的角色文件契约（顶层按 domain 键 -> identity_b 字典）之间没有导出桥，
导致双会话 IDOR 对照（idor_dual_session 线）一直 missing_prerequisite=56。
本守卫钉住三件事：

1. 导出脚本的格式转换：CDP 快照 -> 契约格式，_TOKEN_KEYS 分流，domain 归一化
   （scheme/端口/www 剥离）必须与 _load_role_file 的 clean 逻辑对齐；
2. 真链路接线：真 import SessionManager + IdentityMatrix，identity_a 注册为
   default 角色 + IDOR_ROLE_COOKIES_FILE 指向导出文件 -> ensure_second_identity
   必须返回 oracle_b 且 identity_pairs 非（打桩测不到接线——2026-10-18 教训）；
3. fail-closed：缺文件/空 cookies/坏 JSON 必须 ValueError 或非零退出，
   绝不静默产出空角色文件。

零外网依赖：本地临时快照 + 真模块 import。
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC = str(PROJECT_ROOT / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

SCRIPT = PROJECT_ROOT / "scripts" / "export_cdp_identity.py"


def _load_script_module():
    spec = importlib.util.spec_from_file_location("export_cdp_identity", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_snapshot(path, url, cookies, account="acct"):
    path.write_text(json.dumps({
        "url": url, "harvested_at": "2026-12-05T21:50:10", "account": account,
        "cookies": cookies,
    }, ensure_ascii=False), encoding="utf-8")


@pytest.fixture(scope="module")
def mod():
    return _load_script_module()


class TestCleanDomain:
    """domain 归一化必须对齐 _load_role_file（L1033-1035 clean 逻辑）。"""

    def test_strips_scheme_port_www(self, mod):
        assert mod.clean_domain("https://studio.arc.io/") == "studio.arc.io"
        assert mod.clean_domain("http://studio.arc.io:8080") == "studio.arc.io"
        assert mod.clean_domain("www.arc.io") == "arc.io"
        assert mod.clean_domain("https://WWW.ARC.IO") == "arc.io"
        assert mod.clean_domain("") == ""
        assert mod.clean_domain(None) == ""

    def test_keeps_ipv6_literal(self, mod):
        # 多冒号不做端口剥离（IPv6 字面量不误伤）
        assert mod.clean_domain("[::1]:8080") == "[::1]:8080"


class TestSnapshotParsing:
    """CDP 快照解析：token 分流 + 畸形项告警 + fail-closed。"""

    def _cdp_cookies(self):
        return [
            {"name": "__session", "value": "s-v-a-l"},
            {"name": "Authorization", "value": "Bearer tk"},
            {"name": "x-api-key", "value": "k1"},
            {"name": None, "value": "bad"},
            {"name": "empty", "value": None},
        ]

    def test_token_split_and_malformed_skip(self, mod, tmp_path):
        f = tmp_path / "snap.json"
        _write_snapshot(f, "https://studio.arc.io/", self._cdp_cookies())
        dom, cookies, tokens, warnings = mod.load_cdp_snapshot(str(f))
        assert dom == "studio.arc.io"
        assert cookies == {"__session": "s-v-a-l"}
        assert tokens == {"Authorization": "Bearer tk", "x-api-key": "k1"}
        assert len(warnings) == 2  # 两条畸形项各一条 warn

    def test_missing_file_raises(self, mod, tmp_path):
        with pytest.raises(ValueError, match="snapshot not found"):
            mod.load_cdp_snapshot(str(tmp_path / "nope.json"))

    def test_bad_json_raises(self, mod, tmp_path):
        f = tmp_path / "bad.json"
        f.write_text("{not json", encoding="utf-8")
        with pytest.raises(ValueError, match="parse failed"):
            mod.load_cdp_snapshot(str(f))

    def test_empty_cookies_raises(self, mod, tmp_path):
        f = tmp_path / "empty.json"
        _write_snapshot(f, "https://studio.arc.io/", [])
        with pytest.raises(ValueError, match="no cookies"):
            mod.load_cdp_snapshot(str(f))

    def test_domain_inferred_from_cookie_domains(self, mod, tmp_path):
        f = tmp_path / "nourl.json"
        f.write_text(json.dumps({"cookies": [
            {"name": "a", "value": "1", "domain": ".arc.io"},
            {"name": "b", "value": "2", "domain": ".arc.io"},
            {"name": "c", "value": "3", "domain": ".other.io"},
        ]}), encoding="utf-8")
        dom, cookies, tokens, warnings = mod.load_cdp_snapshot(str(f))
        assert dom == "arc.io"
        assert any("inferred domain" in w for w in warnings)

    def test_zero_usable_credentials_raises(self, mod, tmp_path):
        # 带 url 字段绕开 domain 推断路径，专测"全部条目畸形 => 零可用凭据"
        f = tmp_path / "mal.json"
        f.write_text(json.dumps({"url": "https://studio.arc.io/", "cookies": [
            {"name": None, "value": "x"}, {"name": "e", "value": None},
        ]}), encoding="utf-8")
        with pytest.raises(ValueError, match="zero usable"):
            mod.load_cdp_snapshot(str(f))


class TestBuildRoleFile:
    """合成契约格式：同域双身份 + 跨域兜底 + identity_b 硬键。"""

    def test_same_domain_pairing(self, mod, tmp_path):
        a = tmp_path / "a.json"; b = tmp_path / "b.json"
        _write_snapshot(a, "https://studio.arc.io/", [{"name": "s", "value": "sa"}], "acctA")
        _write_snapshot(b, "https://studio.arc.io/", [{"name": "s", "value": "sb"}], "acctB")
        roles, warnings = mod.build_role_file(str(a), str(b))
        assert set(roles.keys()) == {"studio.arc.io"}
        entry = roles["studio.arc.io"]
        assert entry["identity_a"]["cookies"] == {"s": "sa"}
        assert entry["identity_b"]["cookies"] == {"s": "sb"}

    def test_cross_domain_fallback(self, mod, tmp_path):
        a = tmp_path / "a.json"; b = tmp_path / "b.json"
        _write_snapshot(a, "https://x.example.com/", [{"name": "s", "value": "va"}])
        _write_snapshot(b, "https://y.example.com/", [{"name": "s", "value": "vb"}])
        roles, _ = mod.build_role_file(str(a), str(b))
        assert set(roles.keys()) == {"x.example.com", "y.example.com"}
        assert roles["y.example.com"]["identity_b"]["cookies"] == {"s": "vb"}


class TestRealWiring:
    """真链路：SessionManager + IdentityMatrix 真 import，打桩测不到接线。"""

    def test_ensure_second_identity_returns_oracle_b(self, mod, tmp_path, monkeypatch):
        import asyncio
        a = tmp_path / "a.json"; b = tmp_path / "b.json"
        _write_snapshot(a, "https://studio.arc.io/", [
            {"name": "__session", "value": "valA"}], "acctA")
        _write_snapshot(b, "https://studio.arc.io/", [
            {"name": "__session", "value": "valB"}], "acctB")
        roles, _ = mod.build_role_file(str(a), str(b))
        role_file = tmp_path / "idor_roles.json"
        role_file.write_text(json.dumps(roles), encoding="utf-8")
        from vulnclaw.config.settings import settings as cfg
        # settings 是单例且 pydantic alias 在 import 时固化 env：直接钉属性（可被 monkeypatch 还原）
        monkeypatch.setattr(cfg, "idor_role_cookies_file", str(role_file))

        from vulnclaw.core.auth.session_manager import SessionManager
        from vulnclaw.core.biz_oracle import IdentityMatrix
        mgr = SessionManager()
        entry = roles["studio.arc.io"]
        mgr.add_session(role="default", cookie_dict=entry["identity_a"]["cookies"], domain="studio.arc.io")
        im = IdentityMatrix(mgr)
        b_role = asyncio.run(im.ensure_second_identity("studio.arc.io", base_url="https://studio.arc.io/"))
        assert b_role == "oracle_b"
        assert ("default", "oracle_b") in (im.identity_pairs() or [])

    def test_missing_identity_b_key_is_fail_closed(self, mod, tmp_path, monkeypatch):
        import asyncio
        roles = {"studio.arc.io": {"identity_a": {"cookies": {"s": "v"}}}}
        role_file = tmp_path / "roles.json"
        role_file.write_text(json.dumps(roles), encoding="utf-8")
        from vulnclaw.config.settings import settings as cfg
        monkeypatch.setattr(cfg, "idor_role_cookies_file", str(role_file))
        from vulnclaw.core.auth.session_manager import SessionManager
        from vulnclaw.core.biz_oracle import IdentityMatrix
        mgr = SessionManager()
        mgr.add_session(role="default", cookie_dict={"s": "v"}, domain="studio.arc.io")
        im = IdentityMatrix(mgr)
        b_role = asyncio.run(im.ensure_second_identity("studio.arc.io", base_url="https://studio.arc.io/"))
        # 文件无 identity_b -> 走阶梯 -> 失败 -> anon 兜底（idor_anon_pair 默认 True）
        # 关键断言：绝不把 identity_a 冒充为 B
        assert b_role in (None, "oracle_anon")
        assert b_role != "default"