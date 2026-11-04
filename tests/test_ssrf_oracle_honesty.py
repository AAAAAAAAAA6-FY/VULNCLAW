# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""SSRF 声明判据的"诚实性"守卫（2026-10-30 hard/mega 靶场 3 条 SSRF FN 事故）。

事故
----
`scripts/eval_prf.py` 对 hard_lab(8091) / mega_lab(8092) 跑出三条 SSRF 系 FN：

    /ssrf?url=http://x   @ hard_lab_8091   ← ssrf_internal, blind_ssrf
    /ssrf?url=http://x   @ mega_lab_8092   ← ssrf_internal, blind_ssrf
    /ssrf?url=           @ mega_lab_8092   ← ssrf_internal, blind_ssrf

靶场真源（`scripts/hard_lab.py:129-142`，mega 的 `/ssrf` 委托给它）实测行为：

    url 为空                       -> `<p>usage: ?url=http://host[:port]</p>`
    含 127.0.0.1 / localhost       -> `<pre>[blocked] 内网地址被过滤</pre>`
    含 2130706433 / 0x7f / 127.1
      / adr / [::1]                -> `<pre>[fetch] <b>INTERNAL_SECRET_7f000001</b> len=18</pre>`
    其它（含 169.254.169.254）      -> `<pre>[fetch] ok ({len}ch)</pre>`

旧判据为什么打不中
------------------
1. 旧 payload 是 `169.254.169.254/latest/meta-data/`、`127.0.0.1:8080/`、`[::1]/`：
   前两条分别撞上"只回 ok(Nch)"与"被黑名单拦回 blocked"两条**无判别力**分支，
   第三条 `[::1]/` 虽然真能撞出内网回显，但——
2. 旧 patterns 是 `ami-id / instance-id / 169.254.169.254 / meta-data`：
   靶场对元数据地址**只回长度、不回显任何元数据**，而这四个特征里
   `169.254.169.254` 与 `meta-data` **正是 payload 原文**——即便目标只是把 URL
   原样回显（echo），也会被判成"命中"。
   ⇒ 一边是"真漏洞撞不出特征"，一边是"假信号会恒真"，两端同时失效。

修法（本守卫锁死的三条铁律）
----------------------------
R1 **判据不得匹配自己的 payload**（防 NOSQL_ERROR_INDICATORS 同型事故：
    历史上错误特征表直接含 `'$ne','$gt','$regex'`，payload 原文被当错误特征）。
R2 **不得用"响应与基线不同 / 长度变化"这类弱判据**（`has_diff(0.3) and len>100`
    这种已被证明恒真；本文件用"只回 `[fetch] ok (40ch)`"的响应做反向对照）。
R3 **不得把拦截提示当命中**：`[blocked] 内网地址被过滤` 恰恰证明防护生效。

为什么用 `_judge()` 直接测而不是起靶场
--------------------------------------
`SpecRunner._judge` 是整个 regex oracle 的**唯一判定入口**（`runner.py:398-406`），
它不看 payload、不看状态码，只做 `pattern.search(text)`。
⇒ 把"判据是否诚实"表达成"喂文本给 _judge，看它 True/False"，既覆盖真实判定路径，
又不需要真起靶场（不与并行 agent 的靶场端口改动打架）。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core.vulnspec import get_spec  # noqa: E402
from vulnclaw.core.vulnspec.model import DETECT_OOB, DETECT_REGEX  # noqa: E402
from vulnclaw.core.vulnspec.runner import SpecRunner  # noqa: E402

SPEC_ID = "ssrf_internal"
BLIND_ID = "blind_ssrf"

# ---------------------------------------------------------------------------
# 靶场真实响应样本（逐字取自 scripts/hard_lab.py:129-142 的实测回显）
# ---------------------------------------------------------------------------
#: 内网回显（真漏洞信号）：服务端**真的把内网内容取回来**了。
INTERNAL_REPLY = '<pre>[fetch] <b>INTERNAL_SECRET_7f000001</b> len=18</pre>'

#: 三类**非**漏洞信号。判据对它们必须全部 False。
USAGE_REPLY = '<p>usage: ?url=http://host[:port]</p>'          # 参数为空
BLOCKED_REPLY = '<pre>[blocked] 内网地址被过滤</pre>'            # 防护生效
BLIND_OK_REPLY = '<pre>[fetch] ok (40ch)</pre>'                 # 只回长度（无判别力）

#: 纯 echo 型页面：把用户输入的 URL 原样回显，但**没有**真的取回内网内容。
#: 这是 R1 的核心对照——任何"payload 原文即特征"的判据都会在这里恒真。
ECHO_REPLIES = (
    '<html><body><p>echo: http://169.254.169.254/latest/meta-data/</p></body></html>',
    '<html><body><p>echo: http://[::1]/</p></body></html>',
    '<html><body><p>echo: http://2130706433/</p></body></html>',
    '<html><body><p>echo: http://0x7f000001/</p></body></html>',
    '<html><body><p>echo: http://127.1/</p></body></html>',
)

#: 干净页面（eval 真值表里的负样本实测体），不得命中。
CLEAN_PAGES = (
    '<html><body><h1>Safe Page</h1><p>no vulnerability here</p></body></html>',
    '<!doctype html><html><body><div id="out"></div></body></html>',
    '<pre>1 row: id=1</pre>',
    '<p>safe</p>',
    '<pre>cmd=echo</pre>',
    '<pre>xml ok</pre>',
    '<pre>balance=-5</pre>',
    '<pre>note saved</pre>',
    '<html><body><h1>SSTI</h1><div>input=; result=</div></body></html>',
    '<p>Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30.</p>',
)

#: payload 里允许出现的"地址片段"——判据若直接包含它们就是恒真。
FORBIDDEN_PATTERN_FRAGMENTS = (
    "169.254.169.254",
    "meta-data",
    "2130706433",
    "0x7f000001",
    "127.1",
    "[::1]",
)


@pytest.fixture(scope="module")
def spec():
    s = get_spec(SPEC_ID)
    assert s is not None, f"{SPEC_ID} 声明丢失（tests/test_vulnspec.py 依赖它）"
    return s


@pytest.fixture(scope="module")
def blind_spec():
    s = get_spec(BLIND_ID)
    assert s is not None, f"{BLIND_ID} 声明丢失"
    return s


def _judge_text(decl, text: str, payload: str = "") -> bool:
    """走**真实判定入口**判一段响应文本（不发包）。"""
    hit, _evidence = SpecRunner()._judge(
        decl, payload, (200, text), (200, text), 0.0, {})
    return bool(hit)


# ==========================================================================
# 一、R1：判据不得匹配自己的 payload（防恒真）
# ==========================================================================
def test_detect_is_regex_and_has_patterns(spec):
    assert spec.detect.type == DETECT_REGEX
    assert spec.detect.patterns, "regex 型却没有 patterns（validate() 会拒绝，命中恒为 0）"
    assert spec.detect.negative is False, (
        "negative=True 语义是'未命中才判漏洞'，会让任何不含内网特征的页面（含 /safe）"
        "全部命中 ⇒ 全局 FP 爆炸。本判据必须是正向特征。"
    )


def test_no_payload_literal_leaks_into_patterns(spec):
    """R1 主守卫：任何 pattern 都不得匹配本 spec 自己的任何 payload。

    `runner._judge` 的 regex 分支**只看响应文本、不看 payload**
    （`runner.py:398-406`）。因此只要 pattern 能匹配 payload 原文，
    一个"把输入原样回显"的 echo 接口就会被当成内网回显 ⇒ 恒真。
    这正是历史缺陷 `NOSQL_ERROR_INDICATORS` 直接含 `'$ne','$gt','$regex'`
    的同型事故，不允许重演。
    """
    leaks = []
    for pat in spec.detect.compiled():
        for payload in spec.payloads:
            if pat.search(payload):
                leaks.append(f"pattern {pat.pattern!r} 匹配 payload {payload!r}")
    assert not leaks, (
        "判据匹配了自己的 payload ⇒ 恒真（echo 接口即误报）：\n  " + "\n  ".join(leaks))


def test_patterns_do_not_contain_banned_fragments(spec):
    """R1 静态兜底：地址片段本身不得作为特征（即使换了正则写法也不行）。"""
    bad = [f for p in spec.detect.patterns for f in FORBIDDEN_PATTERN_FRAGMENTS
           if f.replace("[", r"\[").replace("]", r"\]") in p or f in p]
    assert not bad, f"patterns 含 payload 地址片段 {sorted(set(bad))} ⇒ 恒真风险"


@pytest.mark.parametrize("text", ECHO_REPLIES)
def test_echo_of_the_url_is_not_a_hit(spec, text):
    """R1 端到端：原样回显 URL（未取回内容）⇒ 不得命中。"""
    payload = text.split("echo: ", 1)[1].split("<")[0]
    assert _judge_text(spec, text, payload) is False, (
        f"echo 页面被判成 SSRF（判据里藏着 payload 原文）：{text!r}")


# ==========================================================================
# 二、真漏洞信号必须命中（否则守卫空转）
# ==========================================================================
def test_internal_reflection_is_a_hit(spec):
    """靶场对环回别名写法真实回显内网标记 ⇒ 必须命中。"""
    assert _judge_text(spec, INTERNAL_REPLY, "http://[::1]/") is True, (
        f"内网回显未被判命中，判据失效（FN 回归）：{INTERNAL_REPLY!r}")


def test_payloads_really_reach_the_reflecting_branch(spec):
    """payload 必须能撞到"回显"分支：旧 payload 全落在 blocked / ok(Nch) 上，
    撞不出任何可判别响应 —— 那是 FN 的另一半原因。"""
    hitting = [p for p in spec.payloads
               if any("2130706433" in p or "0x7f" in p or "127.1" in p or "[::1]" in p
                      for _ in (0,))]
    assert hitting, (
        "payloads 里没有任何环回别名写法（十进制/十六进制/短写/IPv6）⇒ "
        "对做了 127.0.0.1 黑名单但仍解析别名的目标会整条漏报")


def test_guard_is_not_a_tautology(spec):
    """自检：守卫本身有牙齿——既要能命中真信号，也要能放过假信号。

    没有这条，"把 patterns 改成空/改成永不匹配"也能让上面所有用例变绿。
    """
    assert any(_judge_text(spec, INTERNAL_REPLY) for _ in (0,)), "真信号判不出 ⇒ 守卫失效"
    assert any(not _judge_text(spec, t) for t in CLEAN_PAGES), "所有文本都命中 ⇒ 恒真"


# ==========================================================================
# 三、R2 / R3：弱判据与"拦截提示"都不得当命中
# ==========================================================================
def test_length_only_reply_is_not_a_hit(spec):
    """R2：`[fetch] ok (40ch)` 只回长度——长度/差异类判据在这里必然恒真。"""
    assert _judge_text(spec, BLIND_OK_REPLY, "http://169.254.169.254/latest/meta-data/") is False, (
        "只回长度的响应被判成 SSRF ⇒ 判据退化为长度/差异比较（历史恒真缺陷同型）")


def test_usage_page_is_not_a_hit(spec):
    """参数为空时的 usage 页不是漏洞信号。"""
    assert _judge_text(spec, USAGE_REPLY, "") is False


def test_blocked_prompt_is_not_a_hit(spec):
    """R3：`[blocked] 内网地址被过滤` 是**防护生效**的证据，不是漏洞证据。"""
    assert _judge_text(spec, BLOCKED_REPLY, "http://127.0.0.1:8080/") is False, (
        "把'已拦截'提示当命中 ⇒ 防护到位的目标反被报洞（方向性错误）")


@pytest.mark.parametrize("text", CLEAN_PAGES)
def test_clean_pages_are_not_hits(spec, text):
    """eval 负样本实测体（/safe、/static、/cmdi、/xxe…）一律不得命中。"""
    assert _judge_text(spec, text) is False, f"干净页面被误报：{text!r}"


def test_empty_response_is_not_a_hit(spec):
    """空响应（请求失败/空体）不得命中——否则网络故障会被美化成漏洞。"""
    assert _judge_text(spec, "") is False


# ==========================================================================
# 四、blind_ssrf：OOB 的 fail-closed 语义不得被"降级"
# ==========================================================================
def test_blind_ssrf_stays_oob(blind_spec):
    """盲 SSRF 只能靠带外回连证实。

    本机默认 `OOB_BASE_URL` 为空 ⇒ `_probe_oob()` 直接 return None（fail-closed），
    盲 SSRF 无法证实。**这是设计不是 bug**：为了让数字好看而改成 regex/弱判据，
    等于把一个"证实型"oracle 降级成"猜测型"，会打开恒真通道。
    """
    assert blind_spec.detect.type == DETECT_OOB, (
        f"blind_ssrf 的判据被改成 {blind_spec.detect.type!r} —— 盲漏洞不可能靠"
        "单请求响应证实，这等于把证实降级为猜测")
    assert not blind_spec.detect.patterns, (
        "blind_ssrf 携带 regex patterns ⇒ 单请求即可命中，盲 SSRF 会被恒真化")


def test_blind_ssrf_fails_closed_without_oob_channel(monkeypatch, blind_spec):
    """未配置 OOB 通道时 `_probe_oob` 必须返回 None（不猜、不降级）。"""
    from vulnclaw.core.settings import settings

    monkeypatch.setattr(settings, "oob_base_url", "", raising=False)
    monkeypatch.setattr(settings, "oob_hits_file", "", raising=False)

    import asyncio

    from vulnclaw.core.attack_surface import spec_from_url

    got = asyncio.run(SpecRunner()._probe_oob(
        spec_from_url("http://example.internal/ssrf-blind?url=x", "GET"), blind_spec))
    assert got is None, "OOB 通道未配置却产出了结论 ⇒ fail-closed 被绕过"
