# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""攻击链 C 路守卫：上传回执必须**真正**从引擎流到链判据。

## 修的是什么（2026-11-05）

`input_content_engines._verify_uploaded_access` 已经算出本次上传内容的
sha256（`expect_hash`）与产物定位 URL，并调 `chain_proof.assess_upload_artifact`
做 PROVEN 判定；但它的返回值只有 `url/status/echoed/claim_id`，调用点
`test_upload` 也只把 `access` 翻译成 `upload_verified`/severity/type。

下游 `phases_executor._chain_upload`（:2111-2112）从 finding 读
`upload_artifact_locator` / `upload_content_hash` ⇒ 恒为 None ⇒
`assess_upload_artifact` 的第 1 层「产物可取回」与第 2 层「服务端执行」
在**生产路径上恒不可达**，上传链零产出。

## 锁死的不变量

R1 PROVEN（取回内容 == 本次上传内容）⇒ finding 必须带回执三键，且键名与
   `_chain_upload` 读取的完全一致；
R2 非 PROVEN（取回的是表单页 / 软 404 / 别的页面）⇒ **绝不**写这三键、
   绝不把 severity 抬成 Critical、绝不声称产物可访问；
R3 端到端：带真实回执的 finding 交给真实 `_chain_upload` 必须能产出
   「文件上传-产物可取回」（第 1 层），而不是 inconclusive。

全部离线：HTTP 一律打桩，不碰真目标、不依赖外网。
"""
import hashlib
import inspect
import re

import pytest

from vulnclaw.ai.orchestration.phases import phases_executor as pe
from vulnclaw.engines import input_content_engines as ice

PAYLOAD = "VL_UPLOAD_RECEIPT_PAYLOAD_20261105"
UPLOAD_URL = "http://t/upload"
ARTIFACT_URL = "http://t/uploads/probe.txt"
EXPECT_HASH = hashlib.sha256(PAYLOAD.encode("utf-8", "replace")).hexdigest()

#: 引擎写回 finding 的三键（lead 指定的回执契约）
RECEIPT_KEYS = ("upload_artifact_locator", "upload_content_hash", "upload_claim_id")

TEST_FILE = ("probe.txt", PAYLOAD, "TXT文件", "text/plain")


def _engine():
    return ice.FileUploadEngine()


def _patch_http(monkeypatch, *, fetch_body, fetch_status=200, ctype="text/plain"):
    """把真实 HTTP 打桩：POST 恒报「上传成功」，GET 返回指定取回内容。

    返回调用记录，用于断言「PROVEN 场景确实发起了回连验证」。
    """
    calls = {"post": [], "get": []}

    async def _post(url, **kw):
        calls["post"].append(url)
        # 含成功标志 + 可提取的产物路径（/_uploads/ 命中 PATH_PATTERNS）
        return (200, "uploaded successfully /uploads/probe.txt", {})

    async def _get(url, **kw):
        calls["get"].append(url)
        return (fetch_status, fetch_body, {"content-type": ctype})

    monkeypatch.setattr(ice, "async_post", _post)
    monkeypatch.setattr(ice, "async_get", _get)
    return calls


class _ChainStub:
    """phases_executor._chain_upload 的最小宿主（不碰网络）。"""

    def __init__(self):
        self.session = None
        self.added = []

    def _add_finding(self, f):
        self.added.append(f)


def _chain_reader_keys():
    """从 _chain_upload 源码里取出它实际 `finding.get("...")` 的键集。

    用源码而非手写副本：键名一旦被并行线改掉，守卫自动跟随、不会腐烂成
    一份「看起来对齐」的硬编码。
    """
    src = inspect.getsource(pe._chain_upload)
    return set(re.findall(r'finding\.get\(\s*["\']([a-zA-Z0-9_]+)["\']', src))


# ============================================================
# R0：键名契约 —— 引擎写回的键必须就是链判据读的键
# ============================================================
def test_receipt_key_names_match_chain_upload_reader():
    read = _chain_reader_keys()
    assert "upload_artifact_locator" in read, (
        "_chain_upload 不再读 upload_artifact_locator ⇒ 引擎写回的键要同步改名")
    assert "upload_content_hash" in read, (
        "_chain_upload 不再读 upload_content_hash ⇒ 引擎写回的键要同步改名")
    # upload_claim_id 是回执留痕（lead 要求），_chain_upload 不消费它；
    # 但它必须与另两键一起出现，不得悄悄少一个。
    assert set(RECEIPT_KEYS) == {
        "upload_artifact_locator", "upload_content_hash", "upload_claim_id"}


# ============================================================
# R1a：_verify_uploaded_access 本身在 PROVEN 时必须带回执
# ============================================================
@pytest.mark.asyncio
async def test_verify_uploaded_access_returns_receipt_on_proven(monkeypatch):
    calls = _patch_http(monkeypatch, fetch_body=PAYLOAD)
    eng = _engine()
    access = await eng._verify_uploaded_access(
        UPLOAD_URL, "/uploads/probe.txt", "probe.txt", session=None, content=PAYLOAD)
    assert access is not None, "哈希一致 ⇒ 必须判 PROVEN 并回执"
    assert calls["get"], "必须真的发起回连 GET"
    assert access["locator"] == ARTIFACT_URL
    assert access["content_hash"] == EXPECT_HASH
    assert access["claim_id"] == "uploaded_artifact_retrievable"
    assert access["echoed"] is True


# ============================================================
# R1b：test_upload 把三键写回 finding（键名 == _chain_upload 读取的）
# ============================================================
@pytest.mark.asyncio
async def test_proven_finding_carries_upload_receipt(monkeypatch):
    calls = _patch_http(monkeypatch, fetch_body=PAYLOAD)
    eng = _engine()
    f = await eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None)
    assert f is not None
    assert f.get("upload_verified") is True
    assert calls["get"], "PROVEN 场景必须真的回连验证了产物"

    read = _chain_reader_keys()
    for key in RECEIPT_KEYS:
        assert key in f, f"finding 缺回执键 {key}"
    # 两个被 _chain_upload 消费的键，名字逐字对齐源码
    assert "upload_artifact_locator" in read
    assert "upload_content_hash" in read
    assert f["upload_artifact_locator"] == ARTIFACT_URL
    assert f["upload_content_hash"] == EXPECT_HASH
    assert f["upload_claim_id"] == "uploaded_artifact_retrievable"


# ============================================================
# R2：非 PROVEN —— 取回表单页/软 404 ⇒ 绝不写三键、绝不声称可访问
# ============================================================
@pytest.mark.asyncio
async def test_non_proven_finding_has_no_receipt(monkeypatch):
    form_page = "<html>upload form / soft 404 — not the artifact</html>"
    calls = _patch_http(monkeypatch, fetch_body=form_page, ctype="text/html")
    eng = _engine()
    f = await eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None)
    assert f is not None, "上传本身成功 ⇒ 仍应有主 finding，只是不带回执"
    assert calls["get"], "仍要回连验证，只是判据不成立"
    for key in RECEIPT_KEYS:
        assert key not in f, (
            f"取回的是表单页/软 404（哈希不一致）却写了 {key} ⇒ 假回执会导致误报")
    assert not f.get("upload_verified"), "哈希不一致 ⇒ 不得声称产物可访问"
    assert f.get("severity") != "Critical", "未证明可取回 ⇒ 不得抬到 Critical"


@pytest.mark.asyncio
async def test_verify_uploaded_access_returns_none_on_hash_mismatch(monkeypatch):
    _patch_http(monkeypatch, fetch_body="<html>not the artifact</html>", ctype="text/html")
    eng = _engine()
    access = await eng._verify_uploaded_access(
        UPLOAD_URL, "/uploads/probe.txt", "probe.txt", session=None, content=PAYLOAD)
    assert access is None, "取回内容 != 本次上传内容 ⇒ 必须返回 None"


# ============================================================
# R3：端到端 —— 真实回执交给真实 _chain_upload，第 1 层必须可达
# ============================================================
@pytest.mark.asyncio
async def test_receipt_reaches_chain_upload_proven(monkeypatch):
    from vulnclaw.core.settings import settings

    # ① 引擎产出带真实回执的 finding
    _patch_http(monkeypatch, fetch_body=PAYLOAD)
    finding = await _engine().test_upload(UPLOAD_URL, "file", TEST_FILE, session=None)
    assert finding is not None
    assert finding.get("upload_content_hash") == EXPECT_HASH

    # ② _chain_upload 的 GET 打桩：产物可被取回（与上传内容一致）
    async def _chain_get(url, **kw):
        return (200, PAYLOAD, {"content-type": "text/plain"})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _chain_get)
    monkeypatch.setattr(settings, "max_upload_urls", 3, raising=False)

    stub = _ChainStub()
    n = await pe._chain_upload(stub, finding)
    assert n == 1, (
        "带回执的 finding 仍让链判据零产出 ⇒ 第 1 层在生产路径上不可达")
    assert stub.added, "_chain_upload 必须真的产出链 finding"
    chain_f = stub.added[-1]
    assert chain_f["type"] == "文件上传-产物可取回", (
        "只证明可取回，不得声称服务端执行")
    assert chain_f["severity"] == "Medium"
    assert chain_f["chain_proof"]["claim_id"] == "uploaded_artifact_retrievable"


@pytest.mark.asyncio
async def test_no_receipt_finding_does_not_reach_chain_claim(monkeypatch):
    from vulnclaw.core.settings import settings

    # 非 PROVEN 的 finding（无三键），即便 evidence 里带 URL 也零产出
    _patch_http(monkeypatch, fetch_body="<html>form</html>", ctype="text/html")
    finding = await _engine().test_upload(UPLOAD_URL, "file", TEST_FILE, session=None)
    assert finding is not None
    assert all(k not in finding for k in RECEIPT_KEYS)

    async def _chain_get(url, **kw):
        return (200, PAYLOAD, {"content-type": "text/plain"})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _chain_get)
    monkeypatch.setattr(settings, "max_upload_urls", 3, raising=False)
    stub = _ChainStub()
    n = await pe._chain_upload(stub, dict(finding, evidence=f"上传成功 {ARTIFACT_URL}"))
    assert n == 0, "无回执 ⇒ 链判据不得产出（fail-closed 不变量）"
    assert stub.added == []
