# -*- coding: utf-8 -*-
"""2026-10-30 守卫：`sqli_time_blind` 的时间阈值 + `open_redirect` 的 Location 头 oracle。

两条声明都是**实测靶场行为**后才改的判据，本文件把"为什么是这个值"钉成机械断言，
防止后来者凭直觉把阈值调回 2.5（FN 复活）或把判据改回 reflect（恒不命中）。

靶场实证（scripts/hard_lab.py，8091 hard_lab 与 8092 mega_lab 一致，mega 委托 hard_lab.HA）：

* `/time_blind?id=1`           → 200 `<pre>ok</pre>`，≈0.0s
* `/time_blind?id=1' AND SLEEP(3)-- ` → 200 `<pre>query done in 2.0s</pre>`，**2.00s**
  （`hard_lab.py:103-113`：`if 'sleep' in v.lower() or 'benchmark' in v.lower(): time.sleep(2.0)`
  —— 声明里写 SLEEP(3)，靶场只睡 2.0s ⇒ 旧阈值 2.5s 恒不命中）
* `/open_redirect?next=/`      → **302 Location=`/`**
* `/open_redirect?next=//evil.test` → **302 Location=`/evil.test`**
  （`hard_lab.py:174-186`：`'/' + v.lstrip('/')`，http(s):// 开头直接 400 拒绝）
* `/static` → 200 `<p>safe</p>`，**无 Location 头**

两条铁律：

1. **不恒真**：阈值不得低到"正常抖动即命中"；header 判据不得匹配基线/安全页的
   Location（`/`、`/home`、`https://example.com`…），也不得匹配"没有 Location"的响应。
2. **真能命中**：阈值必须低于靶场真实 sleep；header 判据必须匹配靶场真实 Location 值。
"""
from __future__ import annotations

import asyncio

import pytest

from vulnclaw.core.attack_surface import spec_from_url
from vulnclaw.core.vulnspec import SpecRunner, get_spec, validate

TIME_SPEC_ID = "sqli_time_blind"
OR_SPEC_ID = "open_redirect"

#: 靶场真实睡的秒数（hard_lab.py:103-113 硬编码 2.0）。
LAB_SLEEP_SECONDS = 2.0

#: 靶场真实回的 Location（/open_redirect?next=//evil.test）。
LAB_EVIL_LOCATIONS = ("/evil.test", "//evil.test", "https://evil.test", "http://evil.test")

#: 基线/安全页的 Location —— 判据若匹配这些就是恒真。
BASELINE_LOCATIONS = ("/", "/home", "/index.html", "/login?next=/home",
                      "https://example.com/", "http://lab.test/dashboard", "")


# ==========================================================================
# 一、声明形态
# ==========================================================================
def test_both_specs_exist_and_validate():
    for sid in (TIME_SPEC_ID, OR_SPEC_ID):
        spec = get_spec(sid)
        assert spec is not None, f"{sid} 声明不存在"
        assert validate(spec) == [], f"{sid} 声明不合法: {validate(spec)}"


def test_time_spec_is_time_oracle():
    assert get_spec(TIME_SPEC_ID).detect.type == "time"


def test_time_threshold_is_below_lab_sleep():
    """阈值必须低于靶场真实 sleep —— 否则时间盲注恒 FN（2.5s > 实测 2.0s 的历史事故）。"""
    th = get_spec(TIME_SPEC_ID).detect.threshold
    assert th is not None and th > 0, "time 型必须有正阈值"
    assert th <= LAB_SLEEP_SECONDS - 0.3, (
        f"阈值 {th}s 高于/贴近靶场真实 sleep {LAB_SLEEP_SECONDS}s "
        f"（实测端到端 delta≈1.95s）⇒ /time_blind 恒 FN"
    )


def test_time_threshold_is_not_trivially_small():
    """反向锁：阈值不得低到把正常网络抖动判成盲注（恒真方向）。"""
    th = get_spec(TIME_SPEC_ID).detect.threshold
    assert th >= 1.0, (
        f"阈值 {th}s 过低：一次普通抖动/慢响应就能凑出来 ⇒ 时间 oracle 恒真误报"
    )


def test_time_payloads_carry_real_sleep_primitive():
    """时间 oracle 靠 payload 触发延时：至少一条要含靶场认的 sleep/benchmark 原语。

    （`WAITFOR DELAY` 是 MSSQL 语法，hard_lab 不认，单靠它在本靶场上是空转。）
    """
    payloads = list(get_spec(TIME_SPEC_ID).payloads)
    assert payloads, "payloads 不得为空"
    assert any(("sleep" in p.lower() or "benchmark" in p.lower()) for p in payloads), (
        f"payloads {payloads!r} 里没有 sleep/benchmark 原语 ⇒ 靶场不会真的延时 ⇒ 恒 FN"
    )


def test_open_redirect_uses_location_header_oracle():
    """判据必须是 header/Location —— reflect 永远看不到 3xx 的 Location（跟随后 body 是落地页/404）。"""
    rule = get_spec(OR_SPEC_ID).detect
    assert rule.type == "header", (
        f"open_redirect 判据退化成 {rule.type!r}：开放重定向的证据只在 3xx 的 Location 头里，"
        "reflect（看响应体）在真实靶场上恒不命中"
    )
    assert (rule.header_name or "").lower() == "location", (
        f"header_name={rule.header_name!r}：必须锁 Location 头"
    )
    assert list(rule.patterns or []), "patterns 不得为空"


def test_open_redirect_pattern_is_not_tautology():
    for pat in get_spec(OR_SPEC_ID).detect.patterns:
        assert pat.strip() not in (".*", ".+", "^.*$", ""), (
            f"pattern {pat!r} 是恒真式：任何带 Location 的响应都会命中 ⇒ 全站误报"
        )


# ==========================================================================
# 二、非恒真（负样本）
# ==========================================================================
@pytest.mark.parametrize("loc", BASELINE_LOCATIONS)
def test_open_redirect_pattern_rejects_baseline_location(loc):
    """基线/站内跳转的 Location 不得命中（header oracle 无基线排除，靠 pattern 自己挡）。"""
    import re
    for pat in get_spec(OR_SPEC_ID).detect.patterns:
        assert re.search(pat, loc, re.IGNORECASE) is None, (
            f"pattern {pat!r} 命中了基线/站内 Location {loc!r} ⇒ 开放重定向恒真"
        )


@pytest.mark.parametrize("loc", LAB_EVIL_LOCATIONS)
def test_open_redirect_pattern_matches_lab_location(loc):
    """靶场真实的恶意 Location 必须命中（防守卫空转：判据紧到一条都抓不到）。"""
    import re
    pats = get_spec(OR_SPEC_ID).detect.patterns
    assert any(re.search(p, loc, re.IGNORECASE) for p in pats), (
        f"全部 pattern {list(pats)!r} 都匹配不上靶场真实 Location {loc!r} ⇒ 恒 FN"
    )


# ==========================================================================
# 三、端到端（注入 requester，不打真实靶场）
# ==========================================================================
def _echo_requester(mapping, default=(200, "ok", {})):
    async def _req(spec):
        for needle, resp in mapping.items():
            if needle in spec.url:
                return resp
        return default
    return _req


@pytest.mark.asyncio
async def test_open_redirect_hits_on_evil_location():
    """302 + Location=/evil.test（靶场实证）必须命中。"""
    decl = get_spec(OR_SPEC_ID)
    req = _echo_requester({"evil.test": (302, "", {"Location": "/evil.test"})},
                          default=(302, "", {"Location": "/"}))
    out = await SpecRunner(specs=[decl], requester=req).run(
        spec_from_url("http://lab.test/open_redirect?next=/"))
    assert out and out[0]["type"] == OR_SPEC_ID, "靶场真实 Location 竟然没命中 ⇒ 恒 FN"


@pytest.mark.asyncio
async def test_open_redirect_no_hit_on_same_site_redirect():
    """站内跳转（Location 恒为 `/`）不得命中——基线就是这种响应。"""
    decl = get_spec(OR_SPEC_ID)
    req = _echo_requester({}, default=(302, "", {"Location": "/"}))
    out = await SpecRunner(specs=[decl], requester=req).run(
        spec_from_url("http://lab.test/open_redirect?next=/"))
    assert not out, f"站内跳转被误判为开放重定向: {out}"


@pytest.mark.asyncio
async def test_open_redirect_no_hit_without_location_header():
    """安全页（200 无 Location，如 /static）不得命中。"""
    decl = get_spec(OR_SPEC_ID)
    req = _echo_requester({}, default=(200, "<p>safe</p>", {}))
    out = await SpecRunner(specs=[decl], requester=req).run(
        spec_from_url("http://lab.test/static"))
    assert not out, f"无 Location 的安全页被误判: {out}"


@pytest.mark.asyncio
async def test_time_blind_hits_when_request_really_sleeps():
    """注入真延时（复刻靶场 sleep 2.0s）必须命中，且 time oracle 复测仍达阈值。"""
    decl = get_spec(TIME_SPEC_ID)

    async def _req(spec):
        if "SLEEP" in spec.url:
            await asyncio.sleep(LAB_SLEEP_SECONDS)
            return (200, "query done in 2.0s", {})
        return (200, "ok", {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("http://lab.test/time_blind?id=1"))
    assert out and out[0]["type"] == TIME_SPEC_ID, (
        "真实延时 2.0s 竟然没命中 ⇒ 阈值高于靶场 sleep，恒 FN"
    )


@pytest.mark.asyncio
async def test_time_blind_no_hit_on_fast_responses():
    """全程瞬时响应（干净端点）不得命中——时间 oracle 不得恒真。"""
    decl = get_spec(TIME_SPEC_ID)
    req = _echo_requester({}, default=(200, "ok", {}))
    out = await SpecRunner(specs=[decl], requester=req).run(
        spec_from_url("http://lab.test/time_blind?id=1"))
    assert not out, f"无延时的响应被判成时间盲注: {out}"


@pytest.mark.asyncio
async def test_time_blind_single_jitter_is_not_a_finding():
    """单次抖动不算命中：阈值降到 1.5s 后，必须靠 runner 的复测挡住偶发慢响应。

    （这条同时证明"降阈值"没有牺牲抗误报能力——复测那一次是快的，整体不认。）
    """
    decl = get_spec(TIME_SPEC_ID)
    seen = {"n": 0}

    async def _req(spec):
        if "SLEEP" in spec.url:
            seen["n"] += 1
            if seen["n"] == 1:          # 只有第一次慢（模拟网络抖动）
                await asyncio.sleep(LAB_SLEEP_SECONDS)
            return (200, "ok", {})
        return (200, "ok", {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("http://lab.test/time_blind?id=1"))
    assert not out, f"单次网络抖动被判成时间盲注（复测未生效）: {out}"


@pytest.mark.asyncio
async def test_send_get_does_not_follow_redirects():
    """传输层前提：GET 必须 allow_redirects=False，否则 302 的 Location 被跟随吃掉。

    这是 open_redirect 判据成立的地基——判据再对，跟随了也看不到证据。
    """
    import vulnclaw.core.vulnspec.runner as runner_mod

    captured: dict = {}

    async def _fake_get(url, session=None, headers=None, timeout=None,
                        no_retry=False, **kwargs):
        captured.update(kwargs)
        return (302, "", {"Location": "/evil.test"})

    original = runner_mod.async_get
    runner_mod.async_get = _fake_get
    try:
        await SpecRunner(specs=[get_spec(OR_SPEC_ID)]).run(
            spec_from_url("http://lab.test/open_redirect?next=/"))
    finally:
        runner_mod.async_get = original

    assert captured.get("allow_redirects") is False, (
        "GET 分支缺少 allow_redirects=False ⇒ 302 Location 被 aiohttp 跟随成落地页，"
        "open_redirect 的 header oracle 恒看不到证据"
    )
