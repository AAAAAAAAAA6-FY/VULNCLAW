# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""NoSQL 凭据对联合门探测（joint-pair probe）验证（2026-12-02 lead）。

契约：
  * 单参数 $ne 无结构差异 ⇒ 不判（诚实红线不变）；
  * 联合探测（兄弟位=原值/admin + 当前位=$ne，≤2 请求）打开联合门 ⇒ 判疑似，
    joint_pair=True + evidence 带联合 URL 与结构差异；
  * 无联合门语义 ⇒ fail-closed 不产出。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.engines import web_injection_engines as W  # noqa: E402
from vulnclaw.engines.web_injection_engines import NoSQLEngine  # noqa: E402

FLAG = "picoCTF{joint_gate}"


class _Resp:
    def __init__(self, status, text):
        self.status = status
        self._text = text

    async def text(self):
        return self._text


def _server(query: dict) -> str:
    user = query.get("user", [""])[0]
    pw = query.get("pass", [""])[0]
    probes = ("$ne", "$gt", "$regex", "%7b", "%24ne", "{{")
    if user == "admin" and pw and any(p in pw.lower() for p in probes):
        return FLAG
    return "no match"


@pytest.mark.asyncio
async def test_joint_gate_opens_with_sibling(monkeypatch):
    """联合门：两参数联合（user=admin + pass=$ne）应打开并产出。"""
    eng = NoSQLEngine()
    eng.max_payloads = 8
    seen_urls = []

    async def fake_get(url, **kw):
        seen_urls.append(url)
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(url).query)
        return _Resp(200, _server(q))

    monkeypatch.setattr(W, "async_get", fake_get)

    url = "http://t/login?user=&pass="
    r = await eng.check(url, "pass", (200, "no match", {}), "user=&pass=", None)
    assert isinstance(r, dict), f"联合门应打开: {r}"
    assert r.get("joint_pair") is True
    assert "admin" in str(r.get("payload", "")) or "admin" in str(r.get("evidence", ""))
    joint_urls = [u for u in seen_urls if "user=admin" in u]
    assert joint_urls, f"应发出 user=admin 联合请求: {seen_urls}"


@pytest.mark.asyncio
async def test_joint_gate_fail_closed_when_no_struct_change(monkeypatch):
    """无联合门语义（恒 no match）⇒ 不产出（诚实红线）。"""
    eng = NoSQLEngine()
    eng.max_payloads = 8

    async def fake_get(url, **kw):
        return _Resp(200, "no match")

    monkeypatch.setattr(W, "async_get", fake_get)

    url = "http://t/login?user=&pass="
    r = await eng.check(url, "pass", (200, "no match", {}), "user=&pass=", None)
    assert r is None, f"无结构差异不得判: {r}"
