# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""astra 路线图第 ⑥ 步（泛化链）回归：依赖路径 + 证据闸 + 派发替换。

锁死的红线：
  * 每条路径的**每一步**都必须说明 requires（需要什么）/ establishes（确立什么）；
  * **无证据来源的步不得进入路径**（不是降级 —— 是整条不产出）；
  * 无证据支撑 / 未演示影响的路径**不得派发**（拒绝"只涨严重性、不涨已演示影响"的链）；
  * 能力图解析不出路径时**必须**退回既有字符串匹配派发（零回归）。

全部离线：HTTP 一律打桩，不碰真目标。
"""
import inspect

import pytest

from vulnclaw.ai.orchestration.phases import phases_executor as pe
from vulnclaw.ai.orchestration.planning.capabilities import (
    CHAIN_CAPABILITIES,
    Capability,
    ChainStep,
    parse_chain_paths,
    path_is_evidence_backed,
)

SSRF_FINDING = {"type": "SSRF", "url": "http://t/fetch?u=1", "parameter": "u",
                "evidence": "回显 http://127.0.0.1:6379/"}
UPLOAD_FINDING = {"type": "文件上传", "url": "http://t/upload",
                  "evidence": "上传成功 http://t/uploads/a.php"}
#: 2026-11-07（阶段④ 第 5 条链）：跨身份绑定验证的起点 finding。
#: 没有它，`chain:identity_binding_check` 在 `parse_chain_paths` 里规划不出来 ⇒
#: 会被下方"假旋钮"守卫判成登记了却永不可达。这不是实现缺陷，是夹具缺一条输入。
IDOR_FINDING = {"type": "IDOR", "url": "http://t/api/user?id=1", "parameter": "id",
                "evidence": "身份 A 读到身份 B 的资源"}

#: 造一个**前置永远无人满足**的动作：它必须被"缺证据"闸剪掉，不得出现在任何路径里
BROKEN_CAP = Capability(id="chain:broken_no_evidence", kind="chain",
                        requires=("finding:never_seen",), produces=("access:root",))


class _Stub:
    """phases_executor._run_chain_router 的宿主：执行器打桩，不碰网络。"""

    def __init__(self, findings):
        self.findings = list(findings)
        self.session = None
        self.target = "http://t"
        self.added = []
        self.calls = []
        self._recon_brief = {}

    def _add_finding(self, f):
        self.added.append(f)

    async def _chain_ssrf(self, finding):
        self.calls.append(("ssrf", finding))
        return 1

    async def _chain_upload(self, finding):
        self.calls.append(("upload", finding))
        return 1


# ============================================================
# 1) 依赖路径：从一条 SSRF finding 出发必须是**多步**路径
# ============================================================
def test_ssrf_finding_yields_multi_step_path():
    paths = parse_chain_paths(capabilities=[], findings=[SSRF_FINDING])
    assert paths, "SSRF finding 必须能解析出依赖路径（否则派发无路径可用）"
    p = paths[0]
    assert len(p["steps"]) >= 2, "路径必须多步（每步说明确立什么/下一步需要什么）"
    # 2026-12-03 能力图扩展（P1-7 注册 redis_unauth_exec，requires reach:internal_service）
    # ⇒ 同一 SSRF finding 可产出多条合法路径；改为集合断言：必含完整 ssrf 两步路径，全部证据支撑
    all_ids = [[s.capability_id for s in q["steps"]] for q in paths]
    # 2026-12-03 能力图扩展后：一条 SSRF finding 派发两条证据支撑路径
    # （reach→internal→redis 延长链 与 reach→redis→internal 交叉链），goal 覆盖两者
    assert all(ids[0] == "chain:ssrf_reach_intranet" for ids in all_ids)
    assert all("chain:ssrf_internal_access" in ids for ids in all_ids)
    assert any("chain:redis_unauth_exec" in ids for ids in all_ids)
    assert {q["goal"] for q in paths} == {"chain:ssrf_internal_access", "chain:redis_unauth_exec"}
    assert all(path_is_evidence_backed(q) for q in paths)
    assert p["finding_index"] == 0
    assert p["evidence_backed"] is True
    assert p["demonstrated_impact"]


# ============================================================
# 2) astra 逐字要求：每一步都有 establishes 与 requires
# ============================================================
def test_every_step_declares_establishes_and_requires():
    paths = parse_chain_paths(capabilities=[], findings=[SSRF_FINDING, UPLOAD_FINDING])
    assert paths
    for p in paths:
        assert len(p["steps"]) >= 2
        for s in p["steps"]:
            assert s.requires, "步 %s 未声明 requires（需要什么）" % s.capability_id
            assert s.establishes, "步 %s 未声明 establishes（确立什么）" % s.capability_id
            assert s.evidence_kind, "步 %s 未声明证据来源" % s.capability_id
    assert "chain:upload_exec_impact" in {p["goal"] for p in paths}


# ============================================================
# 3) 无证据来源的步**不得**出现在路径里（关键：删掉闸即变红）
# ============================================================
def test_unbacked_step_never_enters_path():
    paths = parse_chain_paths(capabilities=[BROKEN_CAP], findings=[SSRF_FINDING])
    assert paths
    for p in paths:
        ids = [s.capability_id for s in p["steps"]]
        assert BROKEN_CAP.id not in ids, "无证据来源的步不得出现在路径里"
        assert BROKEN_CAP.id in p["rejected_steps"], "被剪掉的动作必须留下诊断痕迹"
    # 同一个 id、但前置**能**被 finding 满足 ⇒ 闸放行（证明判据看的是证据，不是 id 长得像谁）
    ok_cap = Capability(id=BROKEN_CAP.id, kind="chain",
                        requires=("finding:ssrf",), produces=("access:root",))
    paths2 = parse_chain_paths(capabilities=[ok_cap], findings=[SSRF_FINDING])
    assert any(BROKEN_CAP.id in [s.capability_id for s in p["steps"]] for p in paths2)


# ============================================================
# 4) path_is_evidence_backed：有未支撑步 ⇒ False（astra 的拒绝判据）
# ============================================================
def test_path_is_evidence_backed_rejects_unbacked_step():
    paths = parse_chain_paths(capabilities=[BROKEN_CAP], findings=[SSRF_FINDING])
    assert paths
    for p in paths:
        assert all(s.evidence_kind for s in p["steps"]), "路径里出现了无证据来源的步"
        assert path_is_evidence_backed(p) is True
    # 人工注入一个"没有证据来源"的步（模拟将来某处放宽了闸）⇒ 判据必须拒绝
    ghost = ChainStep("chain:ghost", establishes=("access:root",), requires=("finding:ghost",))
    bad = dict(paths[0])
    bad["steps"] = list(paths[0]["steps"]) + [ghost]
    assert path_is_evidence_backed(bad) is False
    # 未演示影响 ⇒ 同样拒绝（astra：不得只涨严重性、不涨已演示影响）
    assert path_is_evidence_backed(dict(paths[0], demonstrated_impact=[])) is False
    assert path_is_evidence_backed(dict(paths[0], evidence_backed=False,
                                        unbacked_steps=["x"])) is False
    assert path_is_evidence_backed(None) is False
    assert path_is_evidence_backed({}) is False


# ============================================================
# 5) 深度上限（防爆炸）
# ============================================================
def test_max_depth_caps_path_length():
    deeper = Capability(id="t:deeper", kind="chain",
                        requires=("finding:ssrf_internal_service",), produces=("access:deep",))
    p2 = parse_chain_paths(capabilities=[deeper], findings=[SSRF_FINDING], max_depth=2)
    assert p2 and all(len(p["steps"]) <= 2 for p in p2)
    p4 = parse_chain_paths(capabilities=[deeper], findings=[SSRF_FINDING], max_depth=4)
    # 2026-12-03 能力图扩展后 ssrf 链在 internal_access 后接 redis 分支，合法路径最长 4 步
    assert max(len(p["steps"]) for p in p4) == 4, "上限必须真的生效（否则 2 步就停是无意义的）"
    assert parse_chain_paths(capabilities=[deeper], findings=[SSRF_FINDING], max_depth=0) == []


# ============================================================
# 6) fail-open：坏输入一律 [] 且**不抛**
# ============================================================
def test_fail_open_on_bad_input():
    assert parse_chain_paths(capabilities=None, findings=None) == []
    assert parse_chain_paths(capabilities=[], findings=[]) == []
    assert parse_chain_paths(capabilities="not-a-list", findings=[None, 3, "x", {}]) == []
    assert parse_chain_paths(capabilities=[BROKEN_CAP], findings=[{"type": ""}]) == []
    assert isinstance(parse_chain_paths(capabilities=[], findings=[SSRF_FINDING],
                                        max_depth="nope"), list)


# ============================================================
# 7) 派发替换：能力图能解析 ⇒ 走路径派发；解析不出 ⇒ 退回字符串匹配
# ============================================================
@pytest.mark.asyncio
async def test_dispatch_switches_to_dependency_paths(monkeypatch):
    from vulnclaw.ai.orchestration.planning import capabilities as capmod
    from vulnclaw.core.settings import settings

    monkeypatch.setattr(settings, "enable_chain_router", True, raising=False)

    # ① 真能力图：SSRF finding ⇒ 按依赖路径派发到 _chain_ssrf
    stub = _Stub([SSRF_FINDING])
    await pe._run_chain_router(stub)
    assert [c[0] for c in stub.calls] == ["ssrf"]

    # ② 判别用例：路径末步是 upload 执行器，而 finding 类型仍是 SSRF
    #    若派发仍是 "ssrf" in ftype 的字符串匹配 ⇒ 必然调 _chain_ssrf；
    #    实际调了 _chain_upload ⇒ 证明派发来自**依赖路径**而不是类型字符串。
    fake = [{"steps": [ChainStep("chain:upload_exec_impact", requires=("finding:upload",),
                                 establishes=("access:webshell",), evidence_kind="finding")],
             "goal": "chain:upload_exec_impact", "evidence_backed": True,
             "unbacked_steps": [], "demonstrated_impact": ["access:webshell"],
             "finding_index": 0, "path_id": "chain:upload_exec_impact",
             "rejected_steps": []}]
    monkeypatch.setattr(capmod, "parse_chain_paths", lambda **kw: fake)
    stub2 = _Stub([SSRF_FINDING])
    await pe._run_chain_router(stub2)
    assert [c[0] for c in stub2.calls] == ["upload"]

    # ③ 无证据支撑的路径 ⇒ 不派发（也**不**退回字符串匹配：路径存在就不走兜底）
    fake_bad = [dict(fake[0], evidence_backed=False, unbacked_steps=["chain:ghost"])]
    monkeypatch.setattr(capmod, "parse_chain_paths", lambda **kw: fake_bad)
    stub3 = _Stub([SSRF_FINDING])
    await pe._run_chain_router(stub3)
    assert stub3.calls == []

    # ④ 能力图解析不出任何路径 ⇒ 退回**既有**字符串匹配派发（零回归，两条都测）
    monkeypatch.setattr(capmod, "parse_chain_paths", lambda **kw: [])
    stub4 = _Stub([SSRF_FINDING, UPLOAD_FINDING])
    await pe._run_chain_router(stub4)
    assert [c[0] for c in stub4.calls] == ["ssrf", "upload"]


# ============================================================
# 8) 回归：_chain_ssrf / _chain_upload 签名与 semantics 未变 + 派发表可达性守卫
# ============================================================
@pytest.mark.asyncio
async def test_legacy_executors_and_dispatch_map_unchanged(monkeypatch):
    from vulnclaw.core.settings import settings

    # ① 既有执行器签名未变（仍可被直接调用：self, finding -> int）
    for fn in (pe._chain_ssrf, pe._chain_upload):
        assert inspect.iscoroutinefunction(fn)
        assert list(inspect.signature(fn).parameters) == ["self", "finding"]

    # ② 派发表里的执行器必须真的存在且会被 bind（在 __all__ 里）
    assert pe._CHAIN_EXECUTORS, "派发表不得为空"
    for cap_id, method_name in pe._CHAIN_EXECUTORS.items():
        assert method_name in pe.__all__, "%s -> %s 不在 __all__ ⇒ 永不被绑定" % (
            cap_id, method_name)
        assert inspect.iscoroutinefunction(getattr(pe, method_name, None))
    # 登记了却**永不可达**的映射 = 假旋钮 ⇒ 必须能被真实 finding 解析出来。
    #
    # 2026-10-28 口径修正：`_CHAIN_EXECUTORS` 现在同时含
    #   · **末步**（有 impact，如 chain:ssrf_internal_access）——由 goal 派发
    #   · **中间步**（如 chain:ssrf_reach_intranet）——由路径**逐步骤**执行
    # 而 `parse_chain_paths` 的 `goal` 只取末步，故"每个 key 都必须是某个
    # goal"这条断言对中间步不成立（旧口径过窄，会把合法中间步执行器判成假旋钮）。
    # 正确口径：每个 key 必须是**某条路径上的步**（末步或中间步都算）。
    # 夹具必须覆盖**所有**已登记执行器的起点 finding，否则"某条路径规划不出来"
    # 会被误判成假旋钮（2026-11-07 新增 identity_binding 时实测红过一次）。
    paths = list(parse_chain_paths(
        capabilities=[], findings=[SSRF_FINDING, UPLOAD_FINDING, IDOR_FINDING]))
    goals = {p["goal"] for p in paths}
    on_path = set()
    for p in paths:
        for st in (p.get("steps") or []):
            cid = getattr(st, "capability_id", None)
            if cid:
                on_path.add(str(cid))
    assert set(pe._CHAIN_EXECUTORS) <= (goals | on_path), (
        "这些执行器既不是任何路径的末步、也不在任何路径上 ⇒ 假旋钮: %s"
        % (set(pe._CHAIN_EXECUTORS) - (goals | on_path)))
    assert CHAIN_CAPABILITIES

    # ③ 语义未变（HTTP 打桩，零网络）
    probed = []

    async def _redis_get(url, **kw):
        probed.append(url)
        return (200, "redis_version:7.0.0", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _redis_get)
    monkeypatch.setattr(settings, "max_intranet_addrs", 3, raising=False)
    stub = _Stub([])
    n = await pe._chain_ssrf(stub, {"url": "http://t/f?u=1", "parameter": "u",
                                    "evidence": "回显 http://127.0.0.1:6379/"})
    # 探针**确实发出**（本次只换派发，执行器语义不得被破坏），且不抛、返回 int。
    # 注：这里故意**不**断言"Redis 分支产出 finding" —— 该分支受一处**既有**缺陷影响
    # （re.match(r"^[+-$*:]") 在 py3.14 抛 bad character range，异常被本函数兜底 except 吞掉）。
    # 那一行不在本次改动范围、行为与改动前完全一致，故不把缺陷写成期望值（详见交付说明）。
    assert probed, "SSRF 内网探针必须照样发出"
    assert isinstance(n, int)
    # 无 url/param ⇒ 直接 0；无内网地址 ⇒ 不发请求、返回 0（原语义）
    assert await pe._chain_ssrf(stub, {"evidence": "x"}) == 0
    assert await pe._chain_ssrf(stub, {"url": "http://t/f?u=1", "parameter": "u",
                                       "evidence": "没有内网地址"}) == 0
    assert len(probed) == 1

    async def _html_get(url, **kw):
        return (200, "<html>ok</html>", {"content-type": "text/html"})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _html_get)
    monkeypatch.setattr(settings, "max_upload_urls", 3, raising=False)
    # 2026-10-27 判据重建：**普通 HTML 页面不再产出"可执行文件"**。
    # 旧断言 `n2 == 1` 把 bug 写成了期望值 —— 旧谓词
    # `bool(text) and (not ctype or "text/html" in ctype or "text/plain" in ctype)`
    # 只排除空 body，普通首页/404页/无ctype/纯文本全部为 True，
    # 实测在 91 份真实报告里产出 31 条 High 误报。
    # 现在第 0 层「URL 返回非空 200」= 纯观测、无漏洞含义 ⇒ 不得产出 finding。
    n2 = await pe._chain_upload(stub, {"evidence": "上传成功 http://t/uploads/a.php"})
    assert n2 == 0, "普通 HTML 页面不得被报成「可执行文件」（该观测无漏洞含义）"
    assert not [f for f in stub.added if "可执行" in str(f.get("type"))]
    assert await pe._chain_upload(stub, {"evidence": "没有 URL"}) == 0


@pytest.mark.asyncio
async def test_upload_claim_requires_artifact_binding(monkeypatch):
    """RED 对照：只有「URL 返回非空 200」时**任何**内容类型都不得产出 finding。

    这条守卫的存在意义：证明新判据不是"换了个更窄的 content-type 白名单"，
    而是**结构性**地要求上传回执绑定 —— 没有绑定，200 + 任意 body 都不算证据。
    """
    from vulnclaw.core.settings import settings

    cases = [
        ("<html>hello</html>", "text/html; charset=utf-8"),
        ("<html>not found</html>", "text/html"),
        ("anything", ""),
        ("plain", "text/plain"),
        ("uid=33(www-data)", "text/html"),
        ("", "image/png"),
    ]
    monkeypatch.setattr(settings, "max_upload_urls", 8, raising=False)
    for body, ctype in cases:
        async def _get(url, _b=body, _c=ctype, **kw):
            return (200, _b, {"content-type": _c})

        monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)
        stub = _Stub([])
        n = await pe._chain_upload(
            stub, {"evidence": "上传成功 http://t/uploads/a.php"})
        assert n == 0, f"无上传回执时 body={body!r} ctype={ctype!r} 不得产出 finding"
        assert stub.added == []


@pytest.mark.asyncio
async def test_upload_claim_proven_when_hash_binds(monkeypatch):
    """正对照：有上传回执且取回内容哈希一致 ⇒ 只证明「可取回」，**不**证明执行。"""
    import hashlib

    from vulnclaw.core.settings import settings

    payload = "<html>artifact</html>"
    good = hashlib.sha256(payload.encode()).hexdigest()

    async def _get(url, **kw):
        return (200, payload, {"content-type": "text/html"})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)
    monkeypatch.setattr(settings, "max_upload_urls", 3, raising=False)
    stub = _Stub([])
    n = await pe._chain_upload(stub, {
        "evidence": "上传成功 http://t/uploads/a.php",
        "upload_artifact_locator": "http://t/uploads/a.php",
        "upload_content_hash": good,
    })
    assert n == 1
    f = stub.added[-1]
    assert f["type"] == "文件上传-产物可取回", "只证明可取回，不得声称执行"
    assert f["severity"] == "Medium", "未证明执行 ⇒ 不得给 High"
    assert f["chain_proof"]["claim_id"] == "uploaded_artifact_retrievable"
