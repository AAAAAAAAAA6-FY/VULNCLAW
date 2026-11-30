# -*- coding: utf-8 -*-
"""SecLists 字典接入守卫（2026-11-25，审计分册三 Top5-2 采纳）。

能力变更口径（有意变更，非回归）：
  1. ffuf 目录字典（引擎侧 run_ffuf_async + AI 侧 ai/tools._ffuf_wordlist）
     = 内置 settings.common_dirs（563 条）∪ settings.seclists_dir/common.txt
       （SecLists Discovery/Web-Content/common.txt，去重补充；文件缺失 → 仅内置）。
  2. API 端点发现（engines/api_security_engines._discover_api_endpoints）
     = 内置 6 条 ∪ settings.seclists_dir/api-endpoints.txt
       （去重、上限 _SECLISTS_API_MAX=80；缺失 → 仅内置 6 条）。
  3. arjun 不吃 api-endpoints.txt：arjun -w 是**参数名**字典，端点路径字典语义不同。
  4. settings.common_dirs 字段本身不得被污染（test_wellknown_path_probe 的
     C 类守卫继续有效）——合并只发生在消费点。

全部用例离线：不启动 ffuf、不联网；仓库字典依赖用 skipif 条件化。
"""
import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnclaw.config.settings import Settings  # noqa: E402
from vulnclaw.core.settings import settings  # noqa: E402
import vulnclaw.ai.tools as T  # noqa: E402
from vulnclaw.modules.vuln_scanner import directory_ffuf as D  # noqa: E402
import vulnclaw.engines.api_security_engines as E  # noqa: E402
from vulnclaw.engines.api_security_engines import (  # noqa: E402
    APISecurityEngine,
    _SECLISTS_API_MAX,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECLISTS_COMMON = os.path.join(REPO_ROOT, "thirdparty", "wordlists", "seclists", "common.txt")


# ------------------------------------------------- 配置层：字段声明与默认值
def test_settings_declares_seclists_dir():
    """新增配置必须先声明（幽灵引用守卫前置口径），默认指向仓库 seclists 目录。"""
    assert "seclists_dir" in Settings.model_fields
    default = Settings.model_fields["seclists_dir"].default
    assert isinstance(default, str) and default, "seclists_dir 必须有非空默认值"
    assert default.replace("\\", "/").endswith("thirdparty/wordlists/seclists")


# ------------------------------------------------- AI 侧 ffuf 字典：union + 失败回退
def test_ffuf_wordlist_unions_seclists(monkeypatch, tmp_path):
    wl = tmp_path / "common.txt"
    wl.write_text("beta\ndup\n# 注释行应被跳过\n\n", encoding="utf-8")
    monkeypatch.setattr(T.settings, "common_dirs", ["alpha", "dup"], raising=False)
    monkeypatch.setattr(T.settings, "seclists_dir", str(tmp_path), raising=False)
    monkeypatch.setattr(T, "_FFUF_WORDLIST_PATH", None, raising=False)
    try:
        path = T._ffuf_wordlist()
        assert path and os.path.isfile(path)
        with open(path, "r", encoding="utf-8") as fh:
            words = [ln.strip() for ln in fh if ln.strip()]
        assert words == ["alpha", "dup", "beta"], f"内置在前、SecLists 去重补充在后: {words}"
    finally:
        if T._FFUF_WORDLIST_PATH and os.path.exists(T._FFUF_WORDLIST_PATH):
            os.remove(T._FFUF_WORDLIST_PATH)
        monkeypatch.setattr(T, "_FFUF_WORDLIST_PATH", None, raising=False)


def test_ffuf_wordlist_missing_seclists_falls_back(monkeypatch, tmp_path):
    monkeypatch.setattr(T.settings, "common_dirs", ["only-base"], raising=False)
    monkeypatch.setattr(T.settings, "seclists_dir", str(tmp_path / "no-such-dir"), raising=False)
    monkeypatch.setattr(T, "_FFUF_WORDLIST_PATH", None, raising=False)
    try:
        path = T._ffuf_wordlist()
        assert path and os.path.isfile(path)
        with open(path, "r", encoding="utf-8") as fh:
            words = [ln.strip() for ln in fh if ln.strip()]
        assert words == ["only-base"], "文件缺失必须回退为仅内置字典"
    finally:
        if T._FFUF_WORDLIST_PATH and os.path.exists(T._FFUF_WORDLIST_PATH):
            os.remove(T._FFUF_WORDLIST_PATH)
        monkeypatch.setattr(T, "_FFUF_WORDLIST_PATH", None, raising=False)


# ------------------------------------------------- 引擎侧 ffuf 字典：union + 原样回退
def test_directory_ffuf_merge_seclists(monkeypatch, tmp_path):
    wl = tmp_path / "common.txt"
    wl.write_text("zzz\nadmin\n# comment\n\n", encoding="utf-8")
    monkeypatch.setattr(D.settings, "seclists_dir", str(tmp_path), raising=False)
    assert D._merge_seclists_common(["admin", "backup"]) == ["admin", "backup", "zzz"]


def test_directory_ffuf_merge_missing_or_blank(monkeypatch, tmp_path):
    monkeypatch.setattr(D.settings, "seclists_dir", str(tmp_path / "nope"), raising=False)
    assert D._merge_seclists_common(["a"]) == ["a"]
    monkeypatch.setattr(D.settings, "seclists_dir", "", raising=False)
    assert D._merge_seclists_common(["a"]) == ["a"]


def test_common_dirs_field_not_mutated_by_merge(monkeypatch, tmp_path):
    """C 类守卫的同型防线：合并只发生在消费点，不得回写 settings.common_dirs。"""
    wl = tmp_path / "common.txt"
    wl.write_text("extra\n", encoding="utf-8")
    before = list(settings.common_dirs or [])
    monkeypatch.setattr(D.settings, "seclists_dir", str(tmp_path), raising=False)
    D._merge_seclists_common(["base"])
    assert list(settings.common_dirs or []) == before


# ------------------------------------------------- API 端点发现：union + 上限 + 回退
def _fake_async_get(status=200):
    async def _fake(url, **kwargs):
        return (status, "ok", {})
    return _fake


def test_discover_api_endpoints_unions_seclists(monkeypatch, tmp_path):
    wl = tmp_path / "api-endpoints.txt"
    wl.write_text("api/ads\napi\nv1\n# comment\n\n", encoding="utf-8")
    monkeypatch.setattr(E.settings, "seclists_dir", str(tmp_path), raising=False)
    monkeypatch.setattr(E, "async_get", _fake_async_get(200), raising=False)
    eng = APISecurityEngine.__new__(APISecurityEngine)
    urls = asyncio.run(APISecurityEngine._discover_api_endpoints(eng, "http://t.example", None))
    assert any(u.endswith("/api/ads") for u in urls)
    assert len(urls) == 7, f"内置6 + 去重补充1 = 7, got {urls}"


def test_discover_api_endpoints_cap(monkeypatch, tmp_path):
    wl = tmp_path / "api-endpoints.txt"
    wl.write_text("".join(f"api/p{i}\n" for i in range(200)), encoding="utf-8")
    monkeypatch.setattr(E.settings, "seclists_dir", str(tmp_path), raising=False)
    monkeypatch.setattr(E, "async_get", _fake_async_get(200), raising=False)
    eng = APISecurityEngine.__new__(APISecurityEngine)
    urls = asyncio.run(APISecurityEngine._discover_api_endpoints(eng, "http://t.example", None))
    assert len(urls) == 6 + _SECLISTS_API_MAX, f"补充候选必须受 _SECLISTS_API_MAX 上限约束, got {len(urls)}"


def test_discover_api_endpoints_missing_file_falls_back(monkeypatch, tmp_path):
    monkeypatch.setattr(E.settings, "seclists_dir", str(tmp_path / "nope"), raising=False)
    monkeypatch.setattr(E, "async_get", _fake_async_get(200), raising=False)
    eng = APISecurityEngine.__new__(APISecurityEngine)
    urls = asyncio.run(APISecurityEngine._discover_api_endpoints(eng, "http://t.example", None))
    assert len(urls) == 6, "文件缺失必须回退为仅内置 6 条"


# ------------------------------------------------- DNS 兜底候选：默认口径不变
def test_resolver_keeps_core_data_first():
    from vulnclaw.modules.recon import _resolve_wordlist_path

    resolved = _resolve_wordlist_path("subdomains_top5000.txt")
    assert resolved.endswith("subdomains_top5000.txt")


# ------------------------------------------------- 仓库字典落地（条件化，不依赖磁盘状态也全绿）
@pytest.mark.skipif(not os.path.isfile(SECLISTS_COMMON), reason="thirdparty 字典未落地（gitignore 目录）")
def test_seclists_common_landed_nonempty():
    with open(SECLISTS_COMMON, "rb") as fh:
        data = fh.read()
    lines = [ln for ln in data.decode("utf-8", "ignore").splitlines() if ln.strip()]
    assert len(lines) >= 4700, f"common.txt 行数异常: {len(lines)}"
