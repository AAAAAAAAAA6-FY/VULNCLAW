# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""上传执行探针守卫（`core/upload_probe.py` + `chain_proof` 的探针助手）。

这是此前判为"能力缺口"的那一块：`file_upload` 引擎只做端点发现，
从不真实上传 ⇒ 上传链第 1/2 层判据不可达。

守卫要点：
  R1 探针内容**不含答案**（必须上传后由服务端算出来才算执行）
  R2 产物 URL 解析必须拼 **origin**（不是完整 base_url）
  R3 拿不到产物 URL ⇒ 明确 reason，不得假装上传成功可复现
  R4 探针**不产出 verdict**（判据与执行分离，不能既当运动员又当裁判）
  R5 判据层对"假上传"必须 fail-closed（实测靶场场景）
"""
import hashlib

import pytest

from vulnclaw.core.chain_proof import (
    PROBE_ECHO_MARKER,
    assess_upload_artifact,
    build_upload_probe,
    extract_artifact_url,
)
from vulnclaw.core.upload_probe import build_multipart, run_upload_probe


class TestProbeContentCarriesNoAnswer:
    """R1：探针必须"必须被解释器执行才有输出"，不能预埋固定输出。"""

    def test_probe_contains_challenge(self):
        probe = build_upload_probe("CHAL-123")
        assert "CHAL-123" in probe

    def test_probe_contains_marker(self):
        probe = build_upload_probe("x")
        assert PROBE_ECHO_MARKER in probe

    def test_probe_does_not_contain_precomputed_result(self):
        """探针里**不得**出现"标记:挑战"的完整输出形态 —— 否则原样回显即可冒充执行。"""
        probe = build_upload_probe("CHAL-123")
        assert ("%s:CHAL-123" % PROBE_ECHO_MARKER) not in probe, (
            "探针里出现了完整输出串 ⇒ 服务端原样返回就能骗过执行判定")

    def test_different_challenges_differ(self):
        assert build_upload_probe("A") != build_upload_probe("B")


class TestArtifactUrlExtraction:
    """R2：相对路径必须拼 origin。"""

    def test_relative_path_uses_origin_not_full_path(self):
        got = extract_artifact_url("saved /uploads/a.txt",
                                   base_url="http://h:8080/upload")
        assert got == "http://h:8080/uploads/a.txt", (
            "拼成了完整 base_url ⇒ 多一层 /upload，取回的是表单页而非产物")

    def test_relative_path_with_bare_origin(self):
        got = extract_artifact_url("/uploads/a.txt", base_url="http://h:8080")
        assert got == "http://h:8080/uploads/a.txt"

    def test_absolute_url_passthrough(self):
        got = extract_artifact_url("see http://cdn/x.php for more")
        assert got == "http://cdn/x.php"

    def test_common_static_dirs_recognised(self):
        for d in ("uploads", "files", "media", "tmp", "assets"):
            got = extract_artifact_url("/%s/x" % d, base_url="http://h:1")
            assert got == "http://h:1/%s/x" % d

    def test_no_url_returns_empty(self):
        assert extract_artifact_url("nothing here") == ""

    def test_empty_base_with_relative_returns_empty(self):
        """没有 origin 就不猜 —— 返回空串（调用方据此判不可取回）。"""
        assert extract_artifact_url("/uploads/a", base_url="") == ""

    def test_malformed_base_returns_empty(self):
        assert extract_artifact_url("/uploads/a", base_url="not-a-url") == ""


class TestMultipartBuilder:
    def test_builds_formdata(self):
        from aiohttp import FormData

        fd = build_multipart("p.txt", "hello")
        assert isinstance(fd, FormData)

    def test_custom_field_name(self):
        from aiohttp import FormData

        fd = build_multipart("p.txt", "hello", "upload")
        assert isinstance(fd, FormData)


class TestProbeReturnsObservationsNotVerdict:
    """R4：探针只产观测，判据由 chain_proof 给。"""

    def test_result_has_no_verdict_key(self):
        import inspect

        src = inspect.getsource(run_upload_probe)
        for banned in ('"verdict"', "'verdict'", "VERDICT_PROVEN"):
            assert banned not in src, (
                "探针里出现 %s ⇒ 执行层在自判结论（应交给判据层）" % banned)

    def test_result_shape(self):
        import asyncio

        r = asyncio.run(run_upload_probe("", probe_content="x"))
        assert r["uploaded"] is False
        for k in ("uploaded", "upload_status", "artifact_url", "fetched",
                  "fetch_status", "fetch_body", "fetch_content_type", "reason"):
            assert k in r

    def test_empty_url_is_not_uploaded(self):
        import asyncio

        r = asyncio.run(run_upload_probe("", probe_content="x", timeout=1))
        assert r["uploaded"] is False
        assert r["reason"]


class TestFailClosedAgainstFakeUpload:
    """R5：对"假上传"（回固定文案、不存文件）必须 fail-closed。

    这是本地靶场 `/upload` 的真实形态 —— 实测已验证判 `disproven`。
    """

    def test_content_mismatch_is_disproven(self):
        probe = "<?php echo 'VLPROBE:'.('CHAL-1'); ?>"
        # 取回的是上传表单页（不是探针文件）
        form_page = ('<html><body><h1>Upload Point</h1>'
                     '<form method="post" enctype="multipart/form-data"></form></body></html>')
        v = assess_upload_artifact(
            fetch_status=200, fetch_body=form_page,
            fetch_content_type="text/html",
            upload_artifact_locator="http://h:8080/uploads/test.txt",
            upload_content_hash=hashlib.sha256(probe.encode()).hexdigest(),
            challenge_expected="CHAL-1", challenge_observed="",
            challenge_generated_after_upload=True)
        assert v["verdict"] == "disproven"
        assert v["claim_id"] == "uploaded_artifact_retrievable"

    def test_no_artifact_url_means_inconclusive(self):
        v = assess_upload_artifact(
            fetch_status=200, fetch_body="ok", fetch_content_type="text/html")
        assert v["verdict"] == "inconclusive"
        assert v["strength"] == "static_only"

    def test_executed_only_with_real_challenge_result(self):
        """正对照：只有"上传后的挑战被算出且非反射"才算 executed。"""
        probe = "artifact"
        h = hashlib.sha256(probe.encode()).hexdigest()
        # 产物内容 == 探针内容（绑定成立），且响应里出现挑战答案但**不等于**原样探针
        v = assess_upload_artifact(
            fetch_status=200, fetch_body="result:CHAL-9", fetch_content_type="text/html",
            upload_artifact_locator="http://h/x.php", upload_content_hash=h,
            challenge_expected="CHAL-9", challenge_observed="CHAL-9",
            challenge_generated_after_upload=True)
        # 注意：body 是 "result:CHAL-9"，与探针内容不同 ⇒ 哈希不匹配 ⇒ 不可取回
        # 因此这里应走到 disproven（绑定失败），而不是 executed
        assert v["verdict"] in ("disproven", "inconclusive")


class TestProbeIsGated:
    """探针是**主动写入**动作 —— 文档必须写明需要显式放行。"""

    def test_module_docstring_mentions_danger_guard(self):
        import inspect

        import vulnclaw.core.upload_probe as up

        doc = inspect.getdoc(up) or ""
        assert "danger_guard" in doc, (
            "主动上传必须写明需 danger_guard 放行（否则会被当默认动作）")

    def test_module_docstring_states_no_language_specific_payload(self):
        import inspect

        import vulnclaw.core.upload_probe as up

        doc = inspect.getdoc(up) or ""
        assert "语言特化" in doc, "必须写明不生成语言特化 payload（避免猜错语言）"
