# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# 守卫：InfoLeakEngine.scan 的「target 自身即敏感文件」直检语义（2026-10-21 R19）。

import inspect


from vulnclaw.engines.input_content_engines import InfoLeakEngine


SRC = inspect.getsource(InfoLeakEngine.scan)


def _plan(monkeypatch, target, max_paths=50):
    """把 async_get 换成记录器，回放 _plan_urls(target, max_paths) 的真实拼接序列。"""
    seen = []

    async def fake_get(url, session=None, timeout=None, **kw):
        seen.append(url)
        return (404, "", {})

    monkeypatch.setattr("vulnclaw.engines.input_content_engines.async_get", fake_get)
    return seen


def _urls(monkeypatch, target, max_paths=50):
    seen = _plan(monkeypatch, target, max_paths)
    import asyncio
    asyncio.run(InfoLeakEngine().scan(target, session=None, max_paths=max_paths))
    return seen


def test_self_sensitive_path_is_fetched_directly(monkeypatch):
    urls = _urls(monkeypatch, "http://h:8090/secrets.js")
    assert urls[0] == "http://h:8090/secrets.js"
    assert "http://h:8090/secrets.js/.git/HEAD" not in urls
    assert all(u.startswith("http://h:8090/") for u in urls)


def test_other_paths_hang_on_origin_root_not_parent(monkeypatch):
    urls = _urls(monkeypatch, "http://h:8090/secrets.js")
    # /.git/HEAD 必须挂 origin 根，不能是 http://h:8090/secrets.js/.git/HEAD
    assert "http://h:8090/.git/HEAD" in urls
    assert not any(u.startswith("http://h:8090/secrets.js/") for u in urls)


def test_env_self_target_keeps_env_semantics(monkeypatch):
    urls = _urls(monkeypatch, "http://h:8090/.env")
    assert urls[0] == "http://h:8090/.env"
    assert "http://h:8090/.git/HEAD" in urls


def test_non_sensitive_target_keeps_legacy_base_plus_path(monkeypatch):
    urls = _urls(monkeypatch, "http://h:8090/index.html")
    # 族9b（2026-12-04）根页首扫占 urls[0]；legacy base+path 挂载语义仍必须在计划中
    assert urls[0] == "http://h:8090/index.html"
    assert "http://h:8090/index.html/.git/HEAD" in urls


def test_relative_target_never_upgrades_scheme(monkeypatch):
    # 端点池喂相对路径的退化场景：不得 ensure_scheme 成 https://secrets.js
    urls = _urls(monkeypatch, "/secrets.js")
    assert all(u.startswith("/") for u in urls)


def test_no_duplicate_self_path_in_plan(monkeypatch):
    urls = _urls(monkeypatch, "http://h:8090/secrets.js")
    # 计划区（去掉末尾那次「响应头检测」对 target 自身的 GET）不得有重复项。
    plan = urls[:-1]
    assert len(plan) == len(set(plan))
    assert plan.count("http://h:8090/secrets.js") == 1
    assert urls[-1] == "http://h:8090/secrets.js"  # scan 末尾的 header 泄露检查


def test_trailing_slash_target_still_detected(monkeypatch):
    urls = _urls(monkeypatch, "http://h:8090/gradle.lockfile/")
    # rstrip('/') 后仍是敏感路径
    assert urls[0] == "http://h:8090/gradle.lockfile"


def test_scan_still_returns_list(monkeypatch):
    import asyncio
    _plan(monkeypatch, "http://h:8090/secrets.js")
    out = asyncio.run(InfoLeakEngine().scan("http://h:8090/secrets.js", session=None))
    assert isinstance(out, list)
