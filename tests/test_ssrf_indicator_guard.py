# -*- coding: utf-8 -*-
"""SSRF 指标泛词恒真回归守卫（2026-11-08）。

背景
----
旧 `SSRFEngine.SSRF_INDICATORS` 混进了一堆**泛词**：
``220`` / ``SSH`` / ``ssh`` / ``instance`` / ``api-version`` / ``HELO`` /
``EHLO`` / ``127.0.0.1`` / ``localhost`` / ``MySQL`` / ``Redis`` / ``root:`` …
而判定是"表内任意串 anywhere 命中"（`_has_ssrf_indicator`）⇒
**任意普通页面**只要含这些词就报出 ``High`` SSRF —— 误报放大器
（审计 M9/M10，见 docs/reports/ENGINE_PROVENANCE_AUDIT.md）。

本守卫钉死三件事：
  ① 普通页面含 220 / instance / api-version / EHLO / HELO / SSH / ssh
     字样 ⇒ 不报 SSRF High；
  ② 真 SSH banner / 真云元数据 JSON ⇒ **仍报**（不能把召回一起砍掉）；
  ③ 判据表里不得再出现裸泛词（源码级断言，防回潮）。

判定口径（与引擎实现同源）：
  · 指标表 SSRF_INDICATORS = 模块级权威串表 SSRF_REPLY_SIGNS 去掉
    _SSRF_NON_INDICATOR_SIGNS（普通页面也会出现的串），再补 internal_secret；
  · 数字类（220 等）不进串表，改由协议应答位置专用判定
    （_SSRF_PROTOCOL_PATTERNS）。
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from vulnclaw.engines.net_ssrf_engines import (
    SSRFEngine,
    SSRF_REPLY_SIGNS,
    _SSRF_NON_INDICATOR_SIGNS,
)

ENGINE_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "vulnclaw"
    / "engines"
    / "net_ssrf_engines.py"
)

#: 判定表里绝不允许再出现的裸泛词（anywhere 命中 = 恒真）。
FORBIDDEN_GENERIC_WORDS = frozenset({
    "220",
    "SSH",
    "ssh",
    "ssh-rsa",
    "HELO",
    "EHLO",
    "instance",
    "api-version",
    "127.0.0.1",
    "localhost",
    "MySQL",
    "Redis",
    "PostgreSQL",
    "MongoDB",
    "Elasticsearch",
    "root:",
    "nobody:",
    "daemon:",
    "bin:",
    "user-data",
    "meta-data",
    "security-credentials",
    "public-keys",
    "project-id",
    "service-accounts",
})

#: 普通页面：含 220 / instance / api-version / EHLO / HELO / SSH / ssh 字样，
#: 但**不是**任何服务的 banner ⇒ 不得报 SSRF High。
BENIGN_PAGE = """<html><body>
<h1>Service changelog</h1>
<p>220 items remain in the backlog.</p>
<p>Order #220 shipped; the post-220 rollout finished last week.</p>
<p>Each instance exposes an api-version field in the admin console.</p>
<p>Our mail relay answers EHLO then HELO to the edge proxy.</p>
<p>Keep the ssh config and the SSH jump host unchanged.</p>
<p>Nothing else to report.</p>
</body></html>"""

#: 真 SSH banner（协议前缀形态）。
SSH_BANNER = "SSH-2.0-OpenSSH_7.4\r\n"

#: 真 SSH 主机公钥行。
SSH_HOST_KEY = (
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7vbqajDhA lab@target\r\n"
)

#: 真 SMTP banner（220 出现在协议应答位置 + SMTP 特征形态）。
SMTP_BANNER = "220 mail.target.example ESMTP Postfix\r\n"

#: 真云元数据 JSON（AWS EC2 IMDS 形态）。
METADATA_JSON = (
    '{"amiId":"ami-0abcdef1234567890","instanceId":"i-0abc1234567890"}'
)


def _resp(body, status=200, headers=None):
    return (status, body, headers or {"Content-Type": "text/plain"})


# ============================================================
# ① 普通页面含泛词 ⇒ 不报 SSRF High
# ============================================================

@pytest.mark.asyncio
async def test_benign_page_with_generic_words_not_reported(monkeypatch):
    """含 220 / instance / api-version / EHLO / SSH 字样的普通页面不报 SSRF。"""

    async def _fake_async_get(url, session=None, **kwargs):
        return _resp(BENIGN_PAGE)

    monkeypatch.setattr(
        "vulnclaw.engines.net_ssrf_engines.async_get", _fake_async_get
    )
    eng = SSRFEngine()
    finding = await eng.check(
        url="http://t/ssrf",
        param="url",
        normal_resp=_resp(BENIGN_PAGE),
        parsed_query="url=http://example.com",
        session=None,
    )
    assert finding is None, f"普通页面被误判为 SSRF: {finding}"


@pytest.mark.parametrize(
    "text",
    [
        "220",
        "220 items in the backlog",
        "220 items remain in the backlog.",
        "Order #220 shipped",
        "the post-220 rollout finished",
        "ticket 220 was closed",
        "api-version=2021-02-01",
        "each instance has an id",
        "EHLO",
        "HELO example.com",
        "SSH",
        "ssh",
        "How to configure SSH access with our jump host",
        "the ssh config file lives in ~/.ssh",
        "127.0.0.1 refused the connection",
        "localhost is not allowed here",
    ],
)
def test_generic_words_alone_do_not_trigger_indicator(text):
    """裸泛词（任意位置）都不得触发 SSRF 指标。"""
    assert SSRFEngine()._has_ssrf_indicator(text) is False, (
        f"泛词触发了 SSRF 指标: {text!r}"
    )


# ============================================================
# ② 真 SSRF 形态 ⇒ 仍然命中
# ============================================================

@pytest.mark.parametrize(
    "text",
    [
        SSH_BANNER,
        SSH_HOST_KEY,
        SMTP_BANNER,
        METADATA_JSON,
        "root:x:0:0:root:/root:/bin/bash",
        "redis_version:6.2.6",
        "$1\r\nredis_version\r\n",
        "ami-id: ami-0abcdef1234567890&security-credentials",
        "internal_secret=lab-only",
        '{"ApiVersion":"1.41","MinAPIVersion":"1.12"}',
    ],
)
def test_real_ssrf_shapes_still_detected(text):
    """真 banner / 真元数据形态仍必须命中。"""
    assert SSRFEngine()._has_ssrf_indicator(text) is True, (
        f"真 SSRF 形态未命中: {text!r}"
    )


@pytest.mark.asyncio
async def test_real_ssh_banner_still_reported_end_to_end(monkeypatch):
    """端到端：内网服务返回明确 SSH banner ⇒ 必须报出 SSRF。"""

    async def _fake_async_get(url, session=None, **kwargs):
        return _resp(SSH_BANNER)

    monkeypatch.setattr(
        "vulnclaw.engines.net_ssrf_engines.async_get", _fake_async_get
    )
    eng = SSRFEngine()
    finding = await eng.check(
        url="http://t/ssrf",
        param="url",
        normal_resp=_resp("<html><body>ok</body></html>"),
        parsed_query="url=http://example.com",
        session=None,
    )
    assert finding is not None, "真 SSH banner 未产出 finding"
    assert "SSRF" in finding["type"], finding


@pytest.mark.asyncio
async def test_real_metadata_json_still_reported_end_to_end(monkeypatch):
    """端到端：云元数据服务返回真实 JSON ⇒ 必须报出 SSRF。"""

    async def _fake_async_get(url, session=None, **kwargs):
        return _resp(METADATA_JSON)

    monkeypatch.setattr(
        "vulnclaw.engines.net_ssrf_engines.async_get", _fake_async_get
    )
    eng = SSRFEngine()
    finding = await eng.check(
        url="http://t/ssrf",
        param="url",
        normal_resp=_resp("<html><body>ok</body></html>"),
        parsed_query="url=http://example.com",
        session=None,
    )
    assert finding is not None, "真云元数据 JSON 未产出 finding"
    assert "SSRF" in finding["type"], finding


# ============================================================
# ③ 判据表源码级守卫：不得再出现裸泛词
# ============================================================

def test_indicator_tables_have_no_bare_generic_words():
    """运行时判定：指标表 / 权威串表里不得再出现裸泛词。"""
    engine = SSRFEngine()
    for word in FORBIDDEN_GENERIC_WORDS:
        assert word not in engine.SSRF_INDICATORS, (
            f"指标表混入裸泛词: {word!r}"
        )
        assert word not in SSRF_REPLY_SIGNS, (
            f"权威串表混入裸泛词: {word!r}"
        )
        assert word not in _SSRF_NON_INDICATOR_SIGNS, (
            f"排除表混入裸泛词: {word!r}"
        )
    # 纯数字指标一律不允许（数字类只能走协议应答位置专用判定）
    for indicator in engine.SSRF_INDICATORS:
        assert not re.fullmatch(r"\d+", str(indicator)), (
            f"指标表混入纯数字泛词: {indicator!r}"
        )


def _assignment_node(tree, name):
    """取模块级 / 类级某个赋值的 AST 节点（含带注解的 AnnAssign）。"""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    return node
        elif isinstance(node, ast.AnnAssign):
            target = node.target
            if isinstance(target, ast.Name) and target.id == name:
                return node
    return None


def test_source_level_no_bare_generic_literals_in_indicator_tables():
    """源码级断言：指标表 / 权威串表里不得再出现裸泛词**字面量**。

    注释里出现 "SSH"（说明为何删掉裸 SSH）不算违规 —— 只看**字符串常量**。
    """
    source = ENGINE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for name in ("SSRF_REPLY_SIGNS", "_SSRF_NON_INDICATOR_SIGNS",
                  "SSRF_INDICATORS"):
        node = _assignment_node(tree, name)
        assert node is not None, f"找不到赋值: {name}"
        literals = [
            child.value
            for child in ast.walk(node)
            if isinstance(child, ast.Constant) and isinstance(child.value, str)
        ]
        for word in FORBIDDEN_GENERIC_WORDS:
            assert word not in literals, (
                f"{name} 源码里出现裸泛词字面量 {word!r}"
            )
        for literal in literals:
            assert not re.fullmatch(r"\d+", literal), (
                f"{name} 里混入纯数字泛词字面量: {literal!r}"
            )


def test_indicator_and_reply_signs_share_single_source_of_truth():
    """指标表与回显证据表必须同源（不造第二套判据）。"""
    engine = SSRFEngine()
    assert engine._SSRF_REPLY_SIGNS is SSRF_REPLY_SIGNS
    allowed = set(SSRF_REPLY_SIGNS) | {"internal_secret"}
    assert set(engine.SSRF_INDICATORS) <= allowed, (
        set(engine.SSRF_INDICATORS) - allowed
    )

