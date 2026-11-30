# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""依赖清单端点 -> dependency_manifest 全局任务映射 单元测试。

背景：dependency_manifest 引擎的 _detect_format 只看 target 的 path，
      而全局引擎默认只拿到根 URL（path="/"）⇒ 永远零行为。
      phases_taskgen 的「无参端点覆盖」分支必须把清单 URL 自身当 target
      映射成 global_scan 任务（这是全代码唯一能把非根 target 交给全局引擎的机制）。

覆盖：
  1. DEPENDENCY_MANIFEST_BASENAMES 恰好 20 个，且与 GT 文件名集合逐字一致；
  2. _is_manifest_basename 对 20 个清单 basename 全部 True（含大小写混合）；
  3. 非清单 URL 全部 False（/admin、/api/v1/users、静态 js、/safe、/index.html、
     /package.json.bak —— 后缀/子串不得误命中）；
  4. 映射分支顺序：新分支必须排在 jwt/idor/weak_credential/ssrf 之后，不抢占；
  5. 真实链路（非 mock）：真跑 _generate_tasks，断言清单端点产出 global_scan 任务形状
     （type/engine/target/source 四要素）；
  6. 真实链路不抢占：jwt/idor/weak_credential/ssrf 路径真跑后仍走原分支；
  7. 真实链路 profile 白名单裁剪：白名单不含 dependency_manifest 时不发任务。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnclaw.ai.orchestration.phases import phases_taskgen as m
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue


# GT 口径的 20 个依赖清单文件名（大小写按真实文件名）
GT_BASENAMES = [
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

# 必须判 False 的 URL（既有四分支的路径 + 静态资源 + 相似名）
NON_MANIFEST_URLS = [
    "/admin",
    "/api/v1/users",
    "/static/jquery-1.7.1.js",
    "/safe",
    "/index.html",
    "/package.json.bak",
]


def test_manifest_set_size_and_content():
    """集合恰好 20 个，且与 GT 文件名逐字一致（大小写不敏感比对）。"""
    s = m.DEPENDENCY_MANIFEST_BASENAMES
    assert len(s) == 20, f"清单集合应为 20 个，实际 {len(s)}"
    assert {x.lower() for x in GT_BASENAMES} == set(s)


def test_all_gt_basenames_matched():
    """20 个清单 basename 全部命中（带 scheme 与纯路径两种形态）。"""
    miss = []
    for name in GT_BASENAMES:
        for url in (f"http://127.0.0.1:8080/{name}", f"/{name}"):
            if m._is_manifest_basename(url) is not True:
                miss.append(url)
    assert miss == [], f"应命中却未命中: {miss}"


def test_case_insensitive_and_query_stripped():
    """Gemfile.lock / Pipfile.lock 大小写混合，且 query/fragment 必须剥掉再比。"""
    assert m._is_manifest_basename("http://t/dir/Gemfile.lock") is True
    assert m._is_manifest_basename("http://t/dir/gemfile.lock") is True
    assert m._is_manifest_basename("http://t/Pipfile.lock") is True
    assert m._is_manifest_basename("http://t/pipfile.lock") is True
    assert m._is_manifest_basename("http://t/package.json?v=2") is True
    assert m._is_manifest_basename("http://t/package.json#frag") is True
    assert m._is_manifest_basename("http://t/deps/deps.json?a=1&b=2") is True


def test_non_manifest_urls_rejected():
    """非清单 URL 一律 False —— 尤其 /package.json.bak 这种后缀伪装。"""
    wrong = [u for u in NON_MANIFEST_URLS if m._is_manifest_basename(u) is not False]
    assert wrong == [], f"不应命中却命中: {wrong}"


def test_empty_and_root_rejected():
    """空串 / 根路径 / 目录路径不得命中（防 rsplit 出空串）。"""
    for url in ("", None, "http://t", "http://t/", "http://t/a/b/", "http://t/admin"):
        assert m._is_manifest_basename(url) is False, url


def test_branch_order_not_preempting():
    """源码级守卫：清单分支必须排在既有四条分支之后（elif 链顺序）。

    否则 /user/package.json 这类 URL 会被 idor 抢走，或 /admin 被清单抢走。
    """
    src = Path(m.__file__).read_text(encoding="utf-8")
    idx = {
        "jwt": src.find("_mapped_engine = \"jwt\""),
        "idor": src.find("_mapped_engine = \"idor\""),
        "weak_credential": src.find("_mapped_engine = \"weak_credential\""),
        "dependency_manifest": src.find("_mapped_engine = \"dependency_manifest\""),
    }
    for k, v in idx.items():
        assert v > 0, f"源码中找不到 {k} 的映射赋值"
    assert idx["jwt"] < idx["idor"] < idx["weak_credential"] < idx["dependency_manifest"], idx
    # ssrf 分支（发 engine_bundle，不设 _mapped_engine）也必须排在清单之前
    ssrf = src.find("crawl_noparam_ssrf")
    assert 0 < ssrf < idx["dependency_manifest"], "ssrf 分支必须排在清单分支之前"
    # 清单分支必须真的是 elif（不是并列 if 抢跑）
    m2 = re.search(r"elif _is_manifest_basename\(_etarget\):", src)
    assert m2 is not None, "清单分支必须是 elif 链的一环"



# ---------------------------------------------------------------------------
# 真实链路用例（非纯 mock）：真构造最小 self 桩 + 真跑模块级 _generate_tasks
#
# 策略说明：映射分支藏在 async 方法 _generate_tasks(self) 内部（phases_taskgen.py:1836-1876），
# 没有可单独调用的纯函数入口。因此这里不 mock 分支本身，而是真调用整条链路：
#   _FakeSelf 提供该链路真实读到的属性/方法 → await m._generate_tasks(stub)
#   → 再从 SmartTaskQueue 真队列里读 task_data。
# 下游重活（CVE 任务、AI 战术评估）用 async 空实现替掉，避免触网；
# 内容折叠用 monkeypatch 关掉（settings.content_fold_enable 默认 1，开着会真发包指纹）。
# 局限：桩是"最小属性集"，PhaseTaskGen 后续新增属性读取会以 AttributeError 暴露（好事），
#       但它不覆盖真实 __init__ 的完整初始化路径；队列侧也只读 _pending_tasks。
# ---------------------------------------------------------------------------
SCAN_TARGET = LAB_BASE + "/"
_ORIGIN = SCAN_TARGET.rstrip("/")


class _StubFilter:
    """最小 local_filter 桩：永不放行 skip。"""

    def should_skip(self, *_a, **_k):
        return (False, "")


class _FakeSelf:
    """最小 self 桩：只提供 _generate_tasks 真实路径上被读到的属性/方法。"""

    def __init__(self, brief, target=SCAN_TARGET, prof=None):
        self._recon_brief = brief
        self.target = target
        self.task_queue = SmartTaskQueue()
        self.local_filter = _StubFilter()
        self.batch_processor = None
        self._a32_skipped = 0
        self._rotation_offset = 0
        if prof is not None:
            # 走真实 engine_allowlist_for(self) 路径（phases_taskgen.py:1447）
            self.scan_profile_applied = True
            self.engines = [SimpleNamespace(name=n) for n in prof]

    async def _gen_cve_task(self):
        return None

    async def _ai_tactical_assessment(self, engine_priority):
        return None


def _brief(endpoints, js_endpoints=None):
    return {
        "status": 200,
        "tech_stack": [],
        "url_params": [],
        "forms": [],
        "apis": [],
        "js_endpoints": js_endpoints or [],
        "crawled_endpoints": endpoints,
        "intel": {},
        "param_mining": [],
    }


def _eps(paths):
    return [{"url": _ORIGIN + p, "params": []} for p in paths]


def _run(paths, prof=None, js_endpoints=None):
    """真跑一次 taskgen，返回队列里所有 task_data。

    js_endpoints 用于模拟真实 recon 形态：_js_param_hints 对无 query 的 JS 端点
    一律补成 ["id"]（phases_taskgen.py:199 `return _sane or ["id"]`），从而抢走
    清单/shiro 端点的无参映射分支。传 None 保持既有用例的旧形态（js_endpoints=[]）。
    """
    s = _FakeSelf(_brief(_eps(paths), js_endpoints=js_endpoints), prof=prof)
    asyncio.run(m._generate_tasks(s))
    return [t.task_data for t in s.task_queue._pending_tasks.values()]


def _crawl_noparam(tasks, engine):
    return [t for t in tasks
            if t.get("engine") == engine and t.get("source") == "crawl_noparam"]


@pytest.fixture
def offline(monkeypatch):
    """关掉内容折叠，避免 _generate_tasks 真发包做指纹（content_fold_enable 默认 1）。"""
    monkeypatch.setattr(m.settings, "content_fold_enable", 0, raising=False)


def test_real_drive_manifest_endpoint_emits_mapped_global_scan(offline):
    """(d) 真跑 taskgen：清单端点产出 dependency_manifest 的 global_scan，target 是端点自身。

    target 必须是非根 URL —— 全局引擎默认只拿根 URL（path="/"），
    dependency_manifest._detect_format 会永远判不出格式 ⇒ 零行为。
    """
    tasks = _run(["/package.json", "/requirements.txt"])
    hits = _crawl_noparam(tasks, "dependency_manifest")
    assert len(hits) == 2, f"应发 2 条 crawl_noparam 清单任务，实际 {len(hits)}"
    by_target = {t["target"]: t for t in hits}
    assert set(by_target) == {_ORIGIN + "/package.json", _ORIGIN + "/requirements.txt"}, sorted(by_target)
    for tgt, t in by_target.items():
        assert t["type"] == "global_scan", t
        assert t["engine"] == "dependency_manifest", t
        assert t["source"] == "crawl_noparam", t
        assert t["target"] == tgt
        assert t["target"] != SCAN_TARGET, "不得把根 URL 当 target（path=/ 判不出格式）"
        assert t.get("param") is None, "清单任务不该带 param"
        assert isinstance(t.get("priority"), int), t


def test_real_drive_case_variant_and_fragment_map(offline):
    """(d') 真实链路同样大小写不敏感：大写清单名、带 fragment 的清单 URL 也映射。

    实测：_etarget 只剥 query（phases_taskgen.py:1814 `_ep_url.split('?')[0]`），
    fragment 会保留在 target 里；_is_manifest_basename 自身去 fragment 再比 basename，
    故映射仍成立（下游 _detect_format 也只读 urlparse().path）。此处记录该相邻观察，
    非本次修复项。
    """
    tasks = _run(["/PACKAGE.JSON", "/deps/deps.json#frag"])
    hits = _crawl_noparam(tasks, "dependency_manifest")
    assert len(hits) == 2, (
        f"实际 {len(hits)}；任务="
        f"{[(t.get('engine'), t.get('target')) for t in tasks if t.get('source') == 'crawl_noparam']}"
    )
    assert {t["target"] for t in hits} == {
        _ORIGIN + "/PACKAGE.JSON",
        _ORIGIN + "/deps/deps.json#frag",
    }


def test_real_drive_query_bearing_manifest_goes_param_branch(offline):
    """(d'') 带 query 的清单 URL 落到参数级分支（params 由 query 派生），不是清单映射。

    实测：/package.json?q=1 的 params 由 phases_taskgen.py:1821-1830 兜底派生为 ['q']，
    于是走下面的参数级 engine_bundle（source='crawl'）分支。这是设计意图（query 由
    param 注入），在此固化为契约，防将来误改成"清单映射吞掉参数级检测"。
    """
    tasks = _run(["/package.json?q=1"])
    assert _crawl_noparam(tasks, "dependency_manifest") == [], "带 query 的清单端点不应走无参映射"
    assert any(t.get("source") == "crawl" for t in tasks), (
        f"应落到参数级分支，实际={[(t.get('source'), t.get('engine')) for t in tasks]}"
    )


PREEMPT_PATHS = [
    ("/jwt", "jwt"),
    ("/idor", "idor"),
    ("/profile", "idor"),
    ("/user", "idor"),
    ("/account", "idor"),
    ("/admin", "weak_credential"),
    ("/manage", "weak_credential"),
    ("/console", "weak_credential"),
]


@pytest.mark.parametrize("path,engine", PREEMPT_PATHS)
def test_real_drive_existing_branches_not_preempted(offline, path, engine):
    """(c) 既有四条分支不被抢占：真跑后这些无参路径仍走原引擎。"""
    tasks = _run([path])
    assert _crawl_noparam(tasks, "dependency_manifest") == [], f"{path} 被清单分支抢占"
    hit = _crawl_noparam(tasks, engine)
    assert len(hit) == 1, (
        f"{path} 应走 {engine} 分支，实际 crawl_noparam 任务="
        f"{[(t.get('engine'), t.get('target')) for t in tasks if t.get('source') == 'crawl_noparam']}"
    )
    assert hit[0]["target"] == _ORIGIN + path


@pytest.mark.parametrize("path", ["/ssrf", "/fetch", "/proxy"])
def test_real_drive_ssrf_branch_not_preempted(offline, path):
    """(c') ssrf 分支（发 engine_bundle，不设 _mapped_engine）也不被清单抢占。"""
    tasks = _run([path])
    assert _crawl_noparam(tasks, "dependency_manifest") == [], f"{path} 被清单分支抢占"
    hits = [t for t in tasks if t.get("source") == "crawl_noparam_ssrf"]
    assert len(hits) == 1, f"{path} 应走 ssrf 分支，实际 {len(hits)}"
    assert hits[0]["type"] == "engine_bundle", hits[0]
    assert hits[0]["engines"] == ["ssrf"], hits[0]
    assert hits[0]["param"] == "url", hits[0]
    assert hits[0]["target"] == _ORIGIN + path


def test_real_drive_compound_path_keeps_prior_branch(offline):
    """(c'') basename 是清单名但路径命中更早分支时，仍由更早分支接管。

    /user/package.json：basename 命中清单，但 elif 链先匹配 /user ⇒ idor。
    """
    tasks = _run(["/user/package.json"])
    assert _crawl_noparam(tasks, "dependency_manifest") == [], "/user/package.json 被清单分支抢占"
    assert len(_crawl_noparam(tasks, "idor")) == 1


def test_real_drive_profile_allowlist_prunes_manifest(offline):
    """(e) profile 白名单不含 dependency_manifest 时不发清单任务（端点级与目标级都不发）。"""
    tasks = _run(["/package.json", "/requirements.txt"], prof=["sqli", "xss"])
    assert _crawl_noparam(tasks, "dependency_manifest") == []
    assert [t for t in tasks if t.get("engine") == "dependency_manifest"] == []


def test_real_drive_profile_allowlist_keeps_manifest_when_allowed(offline):
    """(e') 白名单含 dependency_manifest 时照发（对照，防"白名单一律裁剪"式假绿）。"""
    tasks = _run(["/package.json", "/requirements.txt"], prof=["sqli", "dependency_manifest"])
    assert len(_crawl_noparam(tasks, "dependency_manifest")) == 2


def test_real_drive_no_profile_keeps_manifest(offline):
    """(e'') 无 profile（_prof_allow is None）时不裁剪。"""
    tasks = _run(["/package.json"])
    assert len(_crawl_noparam(tasks, "dependency_manifest")) == 1

