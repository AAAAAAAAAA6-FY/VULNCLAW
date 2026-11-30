# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""dependency_manifest 引擎的**端点路由**回归守卫（2026-10-20）。

事故：全局调度（phases_taskgen 的 `global_scan` 任务）只把**扫描根**当 target
传下来，而本引擎是按「URL basename」识别清单格式的 ⇒ 根路径 `path="/"` 必然
`_detect_format` 返回 None ⇒ `if not fmt: return findings` 一次请求都不发，
20 个依赖清单端点**全部零检出**。引擎本身 100% 可用（单独喂 /requirements.txt
就出 finding），所以这是纯路由问题。

修法：`scan()` 改为路由层，消费 `kwargs["endpoints"]` 候选池，用
`_detect_format` 过滤出真清单 URL（去重保序、上限 `_MAX_ENDPOINTS=50`），
逐个走原单 URL 逻辑（`_scan_single`）并合并 findings；无候选时**完全维持**
原行为（只扫 target）。

本文件守的正是这条：**没有 endpoints 时必须零行为，有 endpoints 时必须逐个命中**。
测试全部用 monkeypatch 掉的 `async_get`（零网络、零端口），只验证路由契约。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import pytest

from vulnclaw.engines import dependency_manifest_engine as dme
from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine

ROOT = LAB_BASE + ""

#: 与 GT 一致的 20 个依赖清单端点（basename）
MANIFEST_NAMES = [
    "package.json",
    "requirements.txt",
    "composer.json",
    "pom.xml",
    "Gemfile.lock",
    "go.mod",
    "spring-pom.xml",
    "requirements-extra.txt",
    "deps.json",
    "deps-npm-extra.json",
    "requirements-more.txt",
    "fastjson-pom.xml",
    "package-lock.json",
    "yarn.lock",
    "poetry.lock",
    "Pipfile.lock",
    "composer.lock",
    "gradle.lockfile",
    "jackson-pom.xml",
    "struts-pom.xml",
]

_POM = (
    '<project><dependencies><dependency>'
    '<groupId>org.apache.logging.log4j</groupId>'
    '<artifactId>log4j-core</artifactId><version>2.14.1</version>'
    '</dependency></dependencies></project>'
)

#: 每个格式一条**能解析出依赖**的真实样本（保证 2 条 finding：基线 + 危险包）
BODY_BY_FORMAT = {
    "npm_json": '{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.0","express":"4.17.0"}}',
    "npm_lock": '{"lockfileVersion":2,"packages":{"node_modules/lodash":{"version":"4.17.0"}}}',
    "yarn_lock": '# yarn lockfile v1\n\nlodash@^4.17.0:\n  version "4.17.0"\n',
    "maven": _POM,
    "gradle_lock": "org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\n",
    "composer_json": '{"require":{"monolog/monolog":"1.0.0"}}',
    "composer_lock": '{"packages":[{"name":"monolog/monolog","version":"1.0.0"}]}',
    "gemfile_lock": "GEM\n  specs:\n    nokogiri (1.10.0)\n\nPLATFORMS\n  ruby\n",
    "go_mod": "module example.com/app\n\ngo 1.20\n\nrequire golang.org/x/text v0.3.0\n",
    "requirements": "django==3.0.0\npyyaml==5.0\n",
    "poetry_lock": '[[package]]\nname = "django"\nversion = "3.0.0"\n',
    "pipfile_lock": '{"_meta":{"hash":{"sha256":"x"}},"default":{"django":{"version":"==3.0.0"}}}',
    "deps_json": '{"libraries":{"Newtonsoft.Json":"12.0.1"},"targets":{}}',
}


def _body_for(url: str) -> str:
    """按 URL basename 反推格式，取该格式的真实样本；未识别则给通用文本。"""
    url_path = "/" + url.split("://", 1)[-1].split("/", 1)[-1]
    fmt = DependencyManifestEngine._detect_format(url_path, "")
    return BODY_BY_FORMAT.get(fmt or "", "unknown-manifest-content")


class _FakeHttp:
    """替身 async_get：记录被请求的 URL，按 basename 返回样本 body。"""

    def __init__(self, status: int = 200, boom_on: str = ""):
        self.status = status
        self.boom_on = boom_on
        self.requested = []

    async def __call__(self, url, session=None, **kwargs):
        self.requested.append(url)
        if self.boom_on and url.endswith(self.boom_on):
            raise RuntimeError("simulated transport failure")
        return (self.status, _body_for(url), {})


@pytest.fixture()
def engine(monkeypatch):
    # 本套件守「端点路由契约」（docstring 零网络零端口口径）：osv-scanner 二进制探测
    # 打桩为缺失 ⇒ 版本级判定走自研表；外包分支专项单测见 tests/test_dependency_manifest.py
    # （2026-11-25 osv-scanner 接线后二进制在本机真实存在，不打桩会引入真实子进程+网络）。
    eng = DependencyManifestEngine()
    monkeypatch.setattr(DependencyManifestEngine, "_resolve_osv_binary",
                        staticmethod(lambda: ""))
    return eng


@pytest.mark.asyncio
async def test_endpoints_route_every_manifest_url(engine, monkeypatch):
    """核心回归：20 个清单端点必须**逐个被请求**且各产出 >=1 finding。"""
    fake = _FakeHttp()
    monkeypatch.setattr(dme, "async_get", fake)
    urls = [ROOT + "/" + n for n in MANIFEST_NAMES]

    findings = await engine.scan(ROOT, None, endpoints=list(urls))

    assert sorted(fake.requested) == sorted(urls), (
        "端点未被逐个请求：%d/%d" % (len(set(fake.requested)), len(urls))
    )
    hit = {}
    for f in findings:
        hit[f["url"]] = hit.get(f["url"], 0) + 1
    missing = [u for u in urls if hit.get(u, 0) < 1]
    assert not missing, "零检出的清单端点: %s" % missing
    assert len(hit) == 20


@pytest.mark.asyncio
async def test_endpoints_merged_findings_keep_dangerous_upgrade(engine, monkeypatch):
    """合并后的 findings 仍含危险包升级条（packages 字段供 CVE 索引消费）。"""
    fake = _FakeHttp()
    monkeypatch.setattr(dme, "async_get", fake)
    findings = await engine.scan(ROOT, None, endpoints=[ROOT + "/requirements.txt"])

    assert len(findings) == 2
    types = [f["type"] for f in findings]
    assert any("信息暴露" in t for t in types)
    danger = [f for f in findings if "危险依赖版本" in f["type"]]
    assert danger and danger[0]["packages"]


@pytest.mark.asyncio
async def test_no_endpoints_keeps_old_behavior(engine, monkeypatch):
    """零回归：没给 endpoints / 给了空列表 ⇒ 与改动前完全一致（只扫 target）。"""
    fake = _FakeHttp()
    monkeypatch.setattr(dme, "async_get", fake)

    assert await engine.scan(ROOT, None) == []
    assert await engine.scan(ROOT, None, endpoints=[]) == []
    assert await engine.scan(ROOT, None, endpoints=None) == []
    assert fake.requested == [], "根路径不该发任何请求（改动前就是零发包）"


@pytest.mark.asyncio
async def test_non_manifest_endpoints_are_filtered(engine, monkeypatch):
    """端点池里的非清单 URL 必须被 _detect_format 过滤掉，不浪费请求。"""
    fake = _FakeHttp()
    monkeypatch.setattr(dme, "async_get", fake)

    endpoints = [
        ROOT,
        ROOT + "/",
        ROOT + "/login",
        ROOT + "/api/v1/users",
        ROOT + "/static/app.js",
        ROOT + "/requirements.txt",
    ]
    findings = await engine.scan(ROOT, None, endpoints=endpoints)

    assert fake.requested == [ROOT + "/requirements.txt"]
    assert len(findings) == 2


@pytest.mark.asyncio
async def test_endpoints_dedup_and_order(engine, monkeypatch):
    """同一清单的 query 变体必须去重（只请求一次），且保持入参顺序。"""
    fake = _FakeHttp()
    monkeypatch.setattr(dme, "async_get", fake)
    endpoints = [
        ROOT + "/package.json",
        ROOT + "/package.json?v=2",
        ROOT + "/package.json#frag",
        ROOT + "/pom.xml",
    ]

    await engine.scan(ROOT, None, endpoints=endpoints)

    assert fake.requested == [ROOT + "/package.json", ROOT + "/pom.xml"]


@pytest.mark.asyncio
async def test_endpoints_capped_at_max(monkeypatch):
    """候选上限 _MAX_ENDPOINTS=50：60 个候选只扫前 50 个（防请求风暴）。"""
    seen = []

    class _Recorder(DependencyManifestEngine):
        async def _scan_single(self, target, session):
            seen.append(target)
            return []

    many = [ROOT + "/p%02d/package.json" % i for i in range(60)]
    await _Recorder().scan(ROOT, None, endpoints=many)

    assert len(seen) == DependencyManifestEngine._MAX_ENDPOINTS == 50
    assert seen == many[:50], "必须保持入参顺序"


@pytest.mark.asyncio
async def test_one_endpoint_failure_does_not_abort_others(engine, monkeypatch):
    """单个端点抛异常 ⇒ 被吞掉，其余端点照常产出（不许整体中断）。"""
    fake = _FakeHttp(boom_on="/package.json")
    monkeypatch.setattr(dme, "async_get", fake)

    findings = await engine.scan(
        ROOT, None, endpoints=[ROOT + "/package.json", ROOT + "/requirements.txt"]
    )

    assert len(findings) == 2
    assert {f["url"] for f in findings} == {ROOT + "/requirements.txt"}


@pytest.mark.asyncio
async def test_single_url_scan_unchanged(engine, monkeypatch):
    """单 URL 直调（endpoints 未参与）行为不变：2 条 finding，类型不变。"""
    fake = _FakeHttp()
    monkeypatch.setattr(dme, "async_get", fake)

    direct = await engine.scan(ROOT + "/requirements.txt", None)
    via_empty = await engine.scan(ROOT + "/requirements.txt", None, endpoints=[])

    assert len(direct) == 2
    assert [(f["url"], f["type"], f["payload"]) for f in direct] == [
        (f["url"], f["type"], f["payload"]) for f in via_empty
    ]
    assert direct[0]["payload"] == "requirements.txt"


@pytest.mark.asyncio
async def test_non_200_endpoint_yields_nothing(engine, monkeypatch):
    """404 端点不产 finding（保持原有 fail-closed 语义）。"""
    fake = _FakeHttp(status=404)
    monkeypatch.setattr(dme, "async_get", fake)

    findings = await engine.scan(
        ROOT, None, endpoints=[ROOT + "/requirements.txt", ROOT + "/pom.xml"]
    )

    assert findings == []
    assert len(fake.requested) == 2
