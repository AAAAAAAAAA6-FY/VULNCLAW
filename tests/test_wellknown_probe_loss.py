# -*- coding: utf-8 -*-
"""well-known 探测「候选静默丢失」回归测试（2026-10-21）。

R16 实测根因（不是预算截断、不是 _detect_format 认不出、不是候选表缺名字）：
  · async_get 真正发包前会 await _global_rate_limit.acquire()（settings.rps=2 ⇒
    全局串行，每请求最小间隔 0.5s）；扫描并发组同时在跑参数挖掘时，单请求排队
    可达数十秒；
  · probe_wellknown_paths 的 _one 用 asyncio.wait_for(..., timeout=10) 包请求，
    排队超时即被取消；旧实现在 except 分支**直接 return None，既不重试也不记账**
    ⇒ 候选被静默丢弃，报告里看不出漏了什么。
R16 的 5 个被丢候选恰好是 A 类依赖清单（含 4 个 GT：/spring-pom.xml
/fastjson-pom.xml /struts-pom.xml /gradle.lockfile）。

本测试锁住两条修复契约：
  1) 一次瞬时取消不得永久丢掉 A 类候选（必须有重试）；
  2) 真丢弃时必须可诊断（result['failed'] / result['failed_paths']）。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio


from vulnclaw.core import utils as U
from vulnclaw.modules import recon as R

BASE = LAB_BASE + ""
# R16 报告中漏掉的 4 个 GT 依赖清单端点（A 类）
GT_A_CLASS_LOST = [
    "/spring-pom.xml", "/fastjson-pom.xml", "/struts-pom.xml", "/gradle.lockfile",
]


class _FlakyGet:
    """第 1 次调用抛 TimeoutError（模拟外层 wait_for 取消/限流排队超时），之后返回 200。"""

    def __init__(self, flaky_paths):
        self.flaky = set(flaky_paths)
        self.calls = {}

    async def __call__(self, url, *args, **kwargs):
        path = url[len(BASE):] if url.startswith(BASE) else url
        n = self.calls.get(path, 0) + 1
        self.calls[path] = n
        if path in self.flaky and n == 1:
            raise asyncio.TimeoutError()
        # R137 软404折叠语义: 同指纹 body>=5 次会被折叠, 模拟体必须按路径给出不同内容（真实清单文件互不相同）
        return (200, "ok-" + path, {})


class _DeadGet:
    """A 类路径永远超时（真丢），其余路径正常 200。"""

    def __init__(self, dead_paths):
        self.dead = set(dead_paths)
        self.calls = {}

    async def __call__(self, url, *args, **kwargs):
        path = url[len(BASE):] if url.startswith(BASE) else url
        self.calls[path] = self.calls.get(path, 0) + 1
        if path in self.dead:
            raise asyncio.TimeoutError()
        # R137 软404折叠语义: 同指纹 body>=5 次会被折叠, 模拟体必须按路径给出不同内容（真实清单文件互不相同）
        return (200, "ok-" + path, {})


def test_a_class_candidate_survives_one_transient_cancel(monkeypatch):
    """红线：一次瞬时取消后，4 个 GT 依赖清单必须仍然出现在 hits 里。"""
    fake = _FlakyGet(GT_A_CLASS_LOST)
    monkeypatch.setattr(U, "async_get", fake)
    res = asyncio.run(R.probe_wellknown_paths(BASE, deadline_s=60))
    missing = [p for p in GT_A_CLASS_LOST if p not in res["paths"]]
    assert missing == [], (
        "A 类候选被一次瞬时取消永久丢弃: %s（R16 就是这样漏掉 4 个 GT 依赖清单）" % missing
    )
    # 重试确实发生过：每个被取消的候选被请求了 >= 2 次
    for p in GT_A_CLASS_LOST:
        assert fake.calls.get(p, 0) >= 2, (p, fake.calls.get(p))


def test_lost_candidates_are_recorded_not_silent(monkeypatch):
    """可诊断性：真的探测失败必须记进 result['failed'] / ['failed_paths']。"""
    fake = _DeadGet(GT_A_CLASS_LOST)
    monkeypatch.setattr(U, "async_get", fake)
    res = asyncio.run(R.probe_wellknown_paths(BASE, deadline_s=60))
    assert "failed" in res and "failed_paths" in res, sorted(res)
    for p in GT_A_CLASS_LOST:
        assert p not in res["paths"]
        assert p in res["failed_paths"], (p, res["failed_paths"][:10])
    assert res["failed"] >= len(GT_A_CLASS_LOST)


def test_info_leak_engine_knows_gradle_lockfile():
    """info_leak 的敏感路径表必须认识 /gradle.lockfile（构建清单泄露）。"""
    from vulnclaw.engines.input_content_engines import InfoLeakEngine
    assert "/gradle.lockfile" in InfoLeakEngine.SENSITIVE_PATHS
