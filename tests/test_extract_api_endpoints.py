# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：G2 端点提取器（extract_api_endpoints.py）纯函数契约。

钉住：/api/ 字面量提取（三种引号包裹）、模板串归一（${t} -> {X}）、
write/read 分类词典命中、js URL 拼装（相对/绝对/协议相对）。
零外网依赖：纯函数 + 本地样张。
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "scripts" / "extract_api_endpoints.py"


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("extract_api_endpoints", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class TestExtractApiPaths:
    def test_three_quote_styles(self, mod):
        js = "" + chr(34) + "/api/apps" + chr(34) + " " + chr(39) + "/api/threads" + chr(39) + " " + chr(96) + "/api/usage" + chr(96)
        assert mod.extract_api_paths(js) == {"/api/apps", "/api/threads", "/api/usage"}

    def test_template_literal_normalized(self, mod):
        js = chr(96) + "/api/v2/${t}/detail" + chr(96)
        assert mod.extract_api_paths(js) == {"/api/v2/{X}/detail"}

    def test_no_api_paths(self, mod):
        assert mod.extract_api_paths("fetch(x); const a=1;") == set()

    def test_empty_input(self, mod):
        assert mod.extract_api_paths("") == set()
        assert mod.extract_api_paths(None) == set()


class TestClassify:
    def test_write_verbs(self, mod):
        assert mod.classify("/api/sandbox-file-write") == "write"
        assert mod.classify("/api/github-push") == "write"
        assert mod.classify("/api/vercel/disconnect") == "write"

    def test_read_hints(self, mod):
        assert mod.classify("/api/apps") == "read"
        assert mod.classify("/api/plan-status") == "read"

    def test_unknown(self, mod):
        assert mod.classify("/api/WagmiProvider") == "unknown"


class TestJsUrl:
    def test_absolute_passthrough(self, mod):
        assert mod._js_url("https://x.io/", "https://cdn.io/a.js") == "https://cdn.io/a.js"

    def test_root_relative(self, mod):
        assert mod._js_url("https://x.io/app", "/assets/a.js") == "https://x.io/assets/a.js"

    def test_dir_relative(self, mod):
        assert mod._js_url("https://x.io/app/page", "b.js") == "https://x.io/app/b.js"

    def test_protocol_relative(self, mod):
        assert mod._js_url("https://x.io/", "//cdn.io/a.js") == "https://cdn.io/a.js"


class TestScriptRefs:
    def test_extracts_src_and_href(self, mod):
        html = "<link href=" + chr(34) + "/b.js" + chr(34) + "> <script src=" + chr(39) + "/c.js" + chr(39) + ">"
        refs = mod.extract_script_refs(html)
        assert "/b.js" in refs and "/c.js" in refs