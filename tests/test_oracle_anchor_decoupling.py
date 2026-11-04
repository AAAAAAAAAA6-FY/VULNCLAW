# -*- coding: utf-8 -*-
"""oracle 锚点解耦守卫（2026-10-30）。

背景（事故）：vulnspec 的"靶场锚点"（path / param / value）原先被硬编码成**单个值**，
runner 侧又是**严格路径相等**（`urlparse(spec.url).path != path → return None`），
于是同一条 spec 只能在一套靶场上生效：

  · biz_negative_amount 只认 /api/order?price=   ⇒ mega_lab 的 /logic/vuln/charge 恒 FN
  · biz_coupon_reuse    只认 /api/coupon?code=   ⇒ mega_lab 的 /logic/vuln/coupon 恒 FN
  · idor_unauthorized_access 未进锚点表 ⇒ extra 恒空 ⇒ _probe_idor 恒 None（从未生效）

解耦口径（本文件锁死）：
  1. 锚点允许 `str | list[str]`：同一条 spec 的 path/param/value 可以登记**多套靶场**的
     取值，runner 按当前 URL 选中命中的那一套（多 param 时逐个尝试）；
  2. 判据（patterns / success_patterns / marker）留在声明里，**与靶场绑定无关**——
     换靶场只动锚点表，不动判据；
  3. **fail-closed 不变**：当前 URL 不在任何已登记锚点里 ⇒ return None（绝不兜底推断）；
     idor 的匿名差分（anon_probe）四键缺一即放弃，baseline 自身含隐私标记也视为公开数据不出。
  4. **禁止恒真判据**：任何 spec 的判据模式里不得出现该 spec 自己的 payload 原文
     （历史上反复出现"payload 原文被当错误特征"⇒ 打什么中什么 ⇒ 恒真）。
"""
import asyncio

import pytest

from vulnclaw.core.attack_surface import spec_from_url
from vulnclaw.core.vulnspec import SpecRunner, from_dict, get_spec
from vulnclaw.core.vulnspec import builtin as B


def _req_for(mapping, default=(200, "ok", {})):
    """按 URL 片段分派响应（用于区分不同 path / 不同参数名的请求）。"""
    async def _req(spec):
        for needle, resp in mapping.items():
            if needle in spec.url:
                return resp
        return default
    return _req


def _run(spec, url, requester):
    return asyncio.run(SpecRunner(specs=[spec], requester=requester).run(
        spec_from_url(url, "GET"), specs=[spec]))


def _biz_decl(spec_id, mode, paths, params, values=None,
              patterns=None, payloads=None, success=None):
    """构造一条 biz_logic 声明，锚点可为 str 或 list（解耦后的形态）。"""
    logic = {"mode": mode}
    if paths is not None:
        logic["path"] = paths
    if params is not None:
        logic["param"] = params
    if values is not None:
        logic["value"] = values
    if success is not None:
        logic["success_patterns"] = success
    if patterns is not None:
        logic["violation"] = {"patterns": patterns}
    return from_dict({
        "id": spec_id, "name": spec_id, "category": "business_logic",
        "payloads": payloads or ["-100", "-1"],
        "severity": "medium", "cvss": 6.5, "confidence": "medium",
        "detect": {"type": "biz_logic", "extra": {"logic": logic}},
    })


# ================================================================== 1) 锚点多值解耦
@pytest.mark.asyncio
async def test_biz_anchor_path_list_serves_two_different_labs():
    """同一条 spec 登记两套靶场路径 ⇒ 两套都工作（解耦的核心断言）。

    老口径下 path 只能是单个字符串，/api/order 与 /logic/vuln/charge 二者只能活一个；
    现在 `logic.path` 是列表，runner 按当前 URL 选中命中的那条。
    """
    decl = _biz_decl("biz_multi_lab", "violation",
                     paths=["/api/order", "/logic/vuln/charge"],
                     params=["price", "amt"],
                     patterns=[r"balance=-\d", r'"total"\s*:\s*-\d'])
    req = _req_for({
        "/api/order?price=-100": (200, '{"total": -100}', {}),
        "/logic/vuln/charge?amt=-100": (200, "<pre>balance=-100</pre>", {}),
    })
    for url, needle in (
        ("http://lab.a/api/order?price=1", "total"),
        ("http://lab.b/logic/vuln/charge?amt=1", "balance"),
    ):
        out = await SpecRunner(specs=[decl], requester=req).run(
            spec_from_url(url, "GET"), specs=[decl])
        assert out, f"{url} 未命中：多路径锚点必须两套靶场都工作"
        assert needle in out[0]["evidence"]


@pytest.mark.asyncio
async def test_biz_anchor_param_list_is_tried_not_only_the_first():
    """param 为列表时逐个尝试：第二个参数名（amt）才是当前靶场真正接受的参数。

    老口径 `param = str(lg.get("param") or "q")` 会把列表 str() 成一个怪字符串
    （"['price', 'amt']"），请求永远打不到靶场参数 ⇒ 恒 FN。
    """
    decl = _biz_decl("biz_param_list", "violation",
                     paths="/logic/vuln/charge", params=["price", "amt"],
                     patterns=[r"balance=-\d"])
    seen = []

    async def _req(spec):
        seen.append(spec.url)
        # 只有 amt 有回显；price 服务端忽略（返回 0）
        if "amt=-100" in spec.url:
            return (200, "<pre>balance=-100</pre>", {})
        return (200, "<pre>balance=0</pre>", {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("http://lab.b/logic/vuln/charge?amt=1"), specs=[decl])
    assert out, "第二个参数名（amt）未被尝试 ⇒ 多参数锚点失效"
    assert any("amt=-100" in u for u in seen), "必须真的用 amt 发过请求"


@pytest.mark.asyncio
async def test_biz_anchor_is_fail_closed_on_unregistered_path():
    """解耦不等于兜底：当前 URL 不在锚点列表里 ⇒ 静默（return None）。

    这条守卫是"候选表不做推断"原则的运行时镜像——锚点加再多值，没登记的端点也不许报。
    """
    decl = _biz_decl("biz_unregistered", "violation",
                     paths=["/api/order", "/logic/vuln/charge"],
                     params=["price", "amt"],
                     patterns=[r"balance=-\d"])
    req = _req_for({}, default=(200, "<pre>balance=-100</pre>", {}))
    for url in ("http://lab.b/logic/reset", "http://lab.b/safe", "http://lab.b/"):
        out = await SpecRunner(specs=[decl], requester=req).run(
            spec_from_url(url, "GET"), specs=[decl])
        assert not out, f"{url} 不在锚点列表里却报了 ⇒ 兜底/恒真"


@pytest.mark.asyncio
async def test_biz_repeatable_needs_two_successes():
    """repeatable 判据：同一一次性操作连发两次**都**成功才报（单次成功不出）。"""
    decl = _biz_decl("biz_rep", "repeatable",
                     paths=["/api/coupon", "/logic/vuln/coupon"],
                     params=["code"], values=["SAVE10", "PROBE"],
                     success=[r"coupon\s+\S+\s+ok", r'"status"\s*:\s*"applied"'])

    calls = {"n": 0}

    async def _once(spec):
        calls["n"] += 1
        return (200, "<pre>coupon SAVE10 ok</pre>", {})

    out = await SpecRunner(specs=[decl], requester=_once).run(
        spec_from_url("http://lab.b/logic/vuln/coupon?code=X"), specs=[decl])
    assert out, "两次都成功 ⇒ 可重复使用（不变量被破坏）"
    assert calls["n"] >= 2, "repeatable 必须真的连发两次"

    calls["n"] = 0
    seq = {"i": 0}

    async def _half(spec):
        seq["i"] += 1
        return (200, "<pre>coupon SAVE10 ok</pre>", {}) if seq["i"] == 1 else (403, "already redeemed", {})

    assert not await SpecRunner(specs=[decl], requester=_half).run(
        spec_from_url("http://lab.b/logic/vuln/coupon?code=X"), specs=[decl]), (
        "只成功一次不许报（第二次被拒 ⇒ 一次性不变量成立）")


# ============================================================ 2) idor 新判据（匿名差分）
def _idor_anon_decl(extra=None):
    ex = {"anon_probe": {
        "path_template": "/idor/profile/{uid}",
        "baseline_uid": "1001",
        "probe_uids": ["2", "1002"],
        "anon_marker": r"(?i)secret@|other-user",
    }}
    ex.update(extra or {})
    return from_dict({
        "id": "idor_anchor_test", "name": "idor anchor", "category": "access_control",
        "payloads": ["probe"], "severity": "high", "cvss": 8.1, "confidence": "medium",
        "detect": {"type": "idor_multisession", "extra": ex},
    })


@pytest.mark.asyncio
async def test_idor_anon_probe_needs_no_identity_headers():
    """新判据的立身之本：**不需要** owner/attacker 两套 header 也能工作。

    老判据要求 extra 里必须有 owner_headers/attacker_headers/owner_marker，而
    idor_unauthorized_access 从未进锚点表 ⇒ extra 恒空 ⇒ _probe_idor 恒 return None。
    """
    decl = _idor_anon_decl()
    req = _req_for({
        "/idor/profile/1001": (200, '{"name": "Alice"}', {}),
        "/idor/profile/2": (200, '{"name": "other-user", "email": "secret@x"}', {}),
    })
    out = await SpecRunner(specs=[decl], requester=req).run(
        spec_from_url("http://127.0.0.1:8091/idor/profile/1", "GET"), specs=[decl])
    assert out, "无凭据匿名差分应证实越权（baseline 干净 + 探测 uid 读到他人隐私）"
    assert out[0]["type"] == "idor_anchor_test"


@pytest.mark.asyncio
async def test_idor_anon_probe_stays_silent_when_nothing_is_proven():
    """fail-closed 三连：公开数据 / baseline 自身泄露 / 字段不全 —— 一律不出。"""
    decl = _idor_anon_decl()

    # a) 两端都无隐私 marker（公开资料）
    req = _req_for({}, default=(200, '{"name": "Bob"}', {}))
    assert not await SpecRunner(specs=[decl], requester=req).run(
        spec_from_url("http://lab.test/idor/profile/1"), specs=[decl])

    # b) baseline 自己就含 marker ⇒ 人人可读，差分不成立
    req2 = _req_for({}, default=(200, '{"name": "other-user", "email": "secret@x"}', {}))
    assert not await SpecRunner(specs=[decl], requester=req2).run(
        spec_from_url("http://lab.test/idor/profile/1"), specs=[decl])

    # c) 四键缺一 ⇒ fail-closed
    for missing in ("path_template", "baseline_uid", "probe_uids", "anon_marker"):
        ex = {"anon_probe": {
            "path_template": "/idor/profile/{uid}",
            "baseline_uid": "1001",
            "probe_uids": ["2"],
            "anon_marker": r"(?i)secret@",
        }}
        ex["anon_probe"].pop(missing)
        d = from_dict({"id": "idor_partial", "name": "p", "category": "access_control",
                       "payloads": ["probe"],
                       "detect": {"type": "idor_multisession", "extra": ex}})
        assert not await SpecRunner(specs=[d], requester=_req_for(
            {}, default=(200, '{"email": "secret@x"}', {}))).run(
            spec_from_url("http://lab.test/idor/profile/1"), specs=[d]), (
            f"缺 {missing} 时必须 fail-closed")


@pytest.mark.asyncio
async def test_idor_legacy_marker_is_not_bypassed_by_anon_probe():
    """anon_probe 是**新增**判据，不得削弱原多会话判据：marker 存在时仍走原路径。"""
    decl = _idor_anon_decl({"owner_headers": {"Cookie": "session=owner"},
                            "attacker_headers": {"Cookie": "session=attacker"},
                            "owner_marker": r"(?i)admin@corp\.local"})
    req = _req_for({}, default=(200, "admin@corp.local / role=owner", {}))
    out = await SpecRunner(specs=[decl], requester=req).run(
        spec_from_url("http://lab.test/idor?id=1"), specs=[decl])
    assert out and "多会话比对" in out[0]["evidence"], (
        "owner_marker 命中时应报多会话判据，而不是被匿名差分抢走")


# ============================================== 3) 内置声明侧的静态对账（防"锚点又退化成单值"）
@pytest.mark.parametrize("spec_id", ["biz_negative_amount", "biz_coupon_reuse",
                                     "biz_state_bypass", "biz_reset_token_bypass"])
def test_builtin_biz_anchors_are_declared_in_the_candidate_table(spec_id):
    """锚点必须在候选表里（唯一允许出现靶场路径的地方），且 kind 与 detect.type 一致。"""
    cand = B._ORACLE_ANCHOR_CANDIDATES.get(spec_id)
    assert cand, f"{spec_id} 未登记锚点 ⇒ runner 侧拿不到 path ⇒ 恒 None"
    assert cand.get("kind") == get_spec(spec_id).detect.type
    assert "logic.path" in cand["anchors"]


def test_builtin_idor_carries_an_anonymous_probe():
    """idor_unauthorized_access 必须自带可用的匿名差分锚点（否则该 spec 恒 None）。"""
    ex = get_spec("idor_unauthorized_access").detect.extra or {}
    anon = ex.get("anon_probe") or {}
    for key in ("path_template", "baseline_uid", "probe_uids", "anon_marker"):
        assert anon.get(key), f"anon_probe 缺 {key} ⇒ _probe_idor 会 fail-closed ⇒ 恒 None"


@pytest.mark.parametrize("spec_id", ["biz_negative_amount", "biz_coupon_reuse",
                                     "biz_state_bypass", "biz_reset_token_bypass",
                                     "idor_unauthorized_access"])
def test_no_spec_judges_on_its_own_payload_text(spec_id):
    """**禁止恒真判据**：判据模式里不得出现该 spec 自己的 payload 原文。

    历史事故：把 payload 本身当"错误特征"写进 patterns ⇒ 打什么中什么 ⇒ 全站误报。
    """
    spec = get_spec(spec_id)
    pats = list(getattr(spec.detect, "patterns", None) or [])
    ex = spec.detect.extra or {}
    lg = ex.get("logic") or {}
    pats += list(lg.get("success_patterns") or [])
    pats += list((lg.get("violation") or {}).get("patterns") or [])
    anon = ex.get("anon_probe") or {}
    if anon.get("anon_marker"):
        pats.append(anon["anon_marker"])
    if ex.get("owner_marker"):
        pats.append(ex["owner_marker"])

    for payload in spec.payloads:
        p = payload.strip()
        if len(p) < 4:          # 过短的占位符（如 "0"/"1"）不构成"特征"，跳过
            continue
        for pat in pats:
            assert p not in pat, (
                f"{spec_id}: 判据 {pat!r} 含自身 payload 原文 {p!r} ⇒ 恒真风险")
