# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

'''T1 基线对照证据契约守卫（8 个用例）—— 2026-10-17。

被测：src/vulnclaw/core/exploit_verify.py 的 BASELINE_COMPARISON_FIELDS /
build_baseline_comparison / three_variant_differential / _attach_differential。

WHY（实测口径）：归档 12 次扫描 / 436 条 finding 里 baseline_comparison **0 条**
（逐条查过 baseline / baseline_status / baseline_len / delta / normal_response 等
10 个候选名全为 0），而它正是 core/adjudication.RECONSTRUCTABILITY_FIELDS 的一项
⇒ 复核者能重建「我们宣称了什么」，却无法仅凭记录否证一个误报。三变体差分本来就
已经取了 A/B/C 三个响应，只是没有落盘；这些用例守住「把已经算出来的东西写下来」。

全部用例**不发任何网络请求**：ev.async_get 换成鸭子类型替身（按变体值返回预置响应）。
'''
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio
from urllib.parse import parse_qsl, urlsplit

from vulnclaw.core import exploit_verify as ev
from vulnclaw.core.adjudication import RECONSTRUCTABILITY_FIELDS

SQ = chr(39)          # 单引号字符本身（注入用的单引号变体，避免引号嵌套写法）


def _canned_get(mapping):
    '''构造 async_get 替身：按 URL 查询串中被测参数(q)的值返回预置 (status, body)。'''
    calls = []

    async def _fake(url, session=None, timeout=None):  # noqa: ARG001 - 与 async_get 同形
        calls.append(str(url))
        vals = dict(parse_qsl(urlsplit(str(url)).query, keep_blank_values=True))
        return mapping.get(vals.get('q', ''), (200, '<default/>'))

    return _fake, calls

# --------------------------------------------------------------- 用例 1
def test_contract_fields_present():
    '''产出 dict 必须含 BASELINE_COMPARISON_FIELDS 全部键，且键名就是 adjudication 要的那项。'''
    bc = ev.build_baseline_comparison((200, '<p>a</p>'), (200, '<p>b</p>'))
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert set(bc) == {'baseline', 'payload', 'invalid', 'normalized_diff',
                       'diff_from_invalid', 'signals', 'note'}
    # 这一项正是「436/436 全缺 ⇒ 复核者无法独立否证误报」的那个字段名
    assert 'baseline_comparison' in RECONSTRUCTABILITY_FIELDS


# --------------------------------------------------------------- 用例 2
def test_three_variants_status_and_len():
    '''三变体齐全 ⇒ status/len 原样落盘（len 是**原始**响应体长度，不是归一化后长度）。'''
    base_body = 'baseline page'
    pay_body = 'baseline page ' + 'X' * 60
    inv_body = 'invalid page'
    bc = ev.build_baseline_comparison((200, base_body), (500, pay_body), (200, inv_body))
    assert bc['baseline'] == {'status': 200, 'len': len(base_body), 'snippet': 'baseline page'}
    assert bc['payload']['status'] == 500
    assert bc['payload']['len'] == len(pay_body)
    assert bc['invalid']['status'] == 200 and bc['invalid']['len'] == len(inv_body)
    assert bc['normalized_diff'] is True
    assert bc['signals'] == [] and bc['note'] == ''


# --------------------------------------------------------------- 用例 3
def test_missing_invalid_is_empty_dict():
    '''拿不到的变体填 {}：不抛异常、也不伪造成「一条空响应」观测。'''
    bc = ev.build_baseline_comparison((200, 'a' * 40), (200, 'a' * 10), None)
    assert bc['invalid'] == {}
    assert bc['baseline']['status'] == 200 and bc['payload']['len'] == 10
    assert bc['diff_from_invalid'] is False    # 缺 C 控制组 ⇒ 绝不默认成「已偏离无效变体」
    # 其它「拿不到」形态同样填 {}（None / 空 dict / 非法类型）
    assert ev.build_baseline_comparison(None, None)['baseline'] == {}
    assert ev.build_baseline_comparison({}, {})['payload'] == {}
    assert ev.build_baseline_comparison(object(), object())['invalid'] == {}

# --------------------------------------------------------------- 用例 4
def test_snippet_is_normalized_then_truncated():
    '''snippet = 归一化后的前 200 字符：回显形态被剥离、长度被截断；len 仍是原始长度。'''
    payload = '<vulnclawB>'
    echoed = 'prefix ' + payload + ' &lt;vulnclawB&gt; ' + 'Z' * 400
    bc = ev.build_baseline_comparison({'status': 200, 'body': 'clean', 'value': ''},
                                      {'status': 200, 'body': echoed, 'value': payload})
    snip = bc['payload']['snippet']
    assert 'vulnclawB' not in snip        # 原文与 HTML 实体两种回显形态都被剥离
    assert snip.startswith('prefix')
    assert len(snip) == ev._BASELINE_SNIPPET_CHARS == 200
    assert bc['payload']['len'] == len(echoed)
    # 不给该变体的注入值就剥不掉 —— 证明剥离来自 value 入参（而不是碰巧）
    no_value = ev.build_baseline_comparison((200, echoed), (200, 'clean'))
    assert 'vulnclawB' in no_value['baseline']['snippet']


# --------------------------------------------------------------- 用例 5
def test_three_variant_differential_carries_baseline_comparison(monkeypatch):
    '''真跑三变体差分（网络层替身）⇒ 返回 dict 带 baseline_comparison，既有键语义不变。'''
    ev.reset_differential_cache()
    base_body = '<html>hello baseline page</html>'
    pay_body = base_body + ' sql syntax!!! ' + 'Q' * 60
    mapping = {'1': (200, base_body), SQ: (200, pay_body), SQ + SQ: (200, base_body)}
    fake, calls = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)

    res = asyncio.run(ev.three_variant_differential(
        'http://t.local/item?id=1&q=1', 'q', object(), SQ,
        baseline='1', invalid=SQ + SQ, signals=ev._SQL_ERROR_PHRASES, vuln_type='sql'))

    bc = res['baseline_comparison']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert bc['baseline'] == {'status': 200, 'len': len(base_body), 'snippet': base_body}
    assert bc['payload']['status'] == 200 and bc['payload']['len'] == len(pay_body)
    assert bc['invalid']['len'] == len(base_body)
    assert bc['normalized_diff'] is True
    assert bc['diff_from_invalid'] is True
    assert bc['signals'] == res['signals_hit'] == ['sql syntax']
    assert bc['note'].startswith('vs A(基线):')     # 判据原因随证据一起落盘
    # 既有键语义不变：信号通道照旧确认（不是靠新键才成立）
    assert res['confirmed'] is True and res['method'] == 'three_variant_signal'
    assert res['baseline_len'] == len(base_body) and res['payload_len'] == len(pay_body)
    assert len(calls) == 3


# --------------------------------------------------------------- 用例 6
def test_attach_differential_mounts_baseline_comparison(monkeypatch):
    '''_attach_differential 挂载差分结论 ⇒ 顶层 baseline_comparison 与 differential 内同源。'''
    ev.reset_differential_cache()
    long_pay = '<p>' + 'X' * 80 + '</p>'
    mapping = {
        'vulnclawAA': (200, '<p>AA</p>'),
        '<vulnclawB>': (200, long_pay),
        '[vulnclawC]': (200, '<p>CC</p>'),
    }
    fake, _ = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)

    result = {'exploitable': True, 'method': 'reflection', 'evidence': 'marker echoed'}
    asyncio.run(ev._attach_differential(
        result, 'http://t.local/x?q=v', 'q', object(), 'xss'))

    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(result['baseline_comparison'])
    assert result['baseline_comparison'] == result['differential']['baseline_comparison']
    assert result['baseline_comparison']['baseline']['len'] == len('<p>AA</p>')
    assert result['baseline_comparison']['payload']['len'] == len(long_pay)
    assert result['baseline_comparison']['normalized_diff'] is True
    assert result['differential_confirmed'] is True
    # 既有键原样保留（只加新键，不改判定语义）
    assert result['exploitable'] is True
    assert result['method'] == 'reflection'
    # P2-7 差分锚点会往 evidence 尾部追加锚点行（评测器按 evidence 键读文本）
    # 断言原文前缀保留（只增不改语义）而非恒等
    assert result['evidence'].startswith('marker echoed')


# --------------------------------------------------------------- 用例 7
def test_waf_quirk_path_still_records_baseline_comparison(monkeypatch):
    '''WAF 怪癖提前返回路径同样带证据（否则这条分支的 finding 又会缺这一项）。'''
    ev.reset_differential_cache()
    waf_body = ('<html><body>Access Denied - request blocked by web application firewall</body>'
                '</html>')
    mapping = {'1': (200, 'ok page'), SQ: (403, waf_body), SQ + SQ: (200, 'ok page')}
    fake, _ = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)

    res = asyncio.run(ev.three_variant_differential(
        'http://t.local/x?q=1', 'q', object(), SQ,
        baseline='1', invalid=SQ + SQ, signals=(), vuln_type='sql'))

    assert res['method'] == 'waf_quirk' and res['confirmed'] is False
    bc = res['baseline_comparison']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert bc['payload']['status'] == 403 and bc['payload']['len'] == len(waf_body)
    assert bc['baseline']['status'] == 200 and bc['baseline']['len'] == len('ok page')
    assert 'WAF' in bc['note']


# --------------------------------------------------------------- 用例 8
def test_fetch_failure_keeps_partial_observations(monkeypatch):
    '''变体请求失败 ⇒ 仍带 baseline_comparison：拿到的变体照写，拿不到的填 {}。'''
    ev.reset_differential_cache()

    async def _fake(url, session=None, timeout=None):  # noqa: ARG001 - 与 async_get 同形
        vals = dict(parse_qsl(urlsplit(str(url)).query, keep_blank_values=True))
        if vals.get('q', '') == SQ:
            return (0, 'connection reset by peer')     # status 0 = 无可信观测
        return (200, 'ok page')

    monkeypatch.setattr(ev, 'async_get', _fake)
    res = asyncio.run(ev.three_variant_differential(
        'http://t.local/x?q=1', 'q', object(), SQ,
        baseline='1', invalid=SQ + SQ, signals=(), vuln_type='sql'))

    assert res['method'] == 'fetch_failed' and res['confirmed'] is False
    bc = res['baseline_comparison']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert bc['baseline']['status'] == 200 and bc['baseline']['len'] == len('ok page')
    assert bc['payload'] == {} and bc['invalid'] == {}   # C 未被取到 ⇒ {}，绝不伪造
    assert bc['normalized_diff'] is False and bc['diff_from_invalid'] is False
    assert '变体请求失败' in bc['note']


# ================================================================ 方案 B（2026-10-18）
# 统一收尾 + specs 扩到 cmdi/ssti/lfi 的守卫用例（全部离线：门卫替身 + 网络层替身）。
def _guard_allow(monkeypatch):
    """放行门卫（只替身 require_approval，不触碰 danger_guard.py 本体）。"""
    from vulnclaw.core import danger_guard as dg
    monkeypatch.setattr(dg.guard, "require_approval", lambda op, detail="": True)


def _guard_deny(monkeypatch):
    from vulnclaw.core import danger_guard as dg
    monkeypatch.setattr(dg.guard, "require_approval", lambda op, detail="": False)


def test_specs_for_new_types_cover_cmdi_ssti_lfi():
    '''方案 B 规格：cmdi/ssti/lfi 不再 return []，且复用既有 spec 四键结构。'''
    # 2026-10-25：cmdi 期望值补上 cmdi_id（`;id`）。
    # 2026-10-19「命令注入检不出根因3收尾」在 cmdi 分支前置了 cmdi_id 规格：
    # echo/calc 两条对"原样回显参数值"的目标天然失效（marker/49 被照抄回显，
    # B 归一化后与 A/C 等长 ⇒ no_divergence ⇒ 已验证 finding 被误降级），
    # 故补 ;id 输出规格（信号 `uid=`，纯回显给不出来）。本用例未同步该变更，
    # 连续报 "At index 0 diff: ';id' != ';echo vulnclawB'" —— 是**期望值滞后**，
    # 不是 cmdi 分支回退。断言仍逐条锁定实际派发顺序（id → echo → calc）。
    for vt, want_payloads in (
            ("cmdi", (";id", ";echo vulnclawB", ";echo $((7*7))")),
            ("命令执行", (";id", ";echo vulnclawB", ";echo $((7*7))")),
            ("ssti", ("{{7*7}}",)), ("模板渲染", ("{{7*7}}",)),
            ("lfi", ("../../../../etc/hostname",)), ("文件包含", ("../../../../etc/hostname",))):
        specs = ev._differential_specs_for(vt)
        assert [s["payload"] for s in specs] == list(want_payloads), vt
        for s in specs:
            assert set(s) == {"baseline", "payload", "invalid", "signals"}
            assert s["invalid"] != s["payload"]
    # 既有语义不变：sql/xss 照旧
    assert [s["payload"] for s in ev._differential_specs_for("sql")] == [
        ev._DIFFERENTIAL_SPECS["sqli_error"]["payload"],
        ev._DIFFERENTIAL_SPECS["sqli_bool"]["payload"]]
    assert [s["payload"] for s in ev._differential_specs_for("xss")] == [
        ev._DIFFERENTIAL_SPECS["reflected"]["payload"]]
    # 其余类型回落通用复核（方案 B：不再 return []，差分观测照样如实落盘）
    assert [s["payload"] for s in ev._differential_specs_for("ssrf")] == [
        ev._DIFFERENTIAL_SPECS["reflected"]["payload"]]


def test_attach_differential_cmdi_positive_confirms_via_signal(monkeypatch):
    '''cmdi 正向：calc 规格信号通道确认（49 只在 B）⇒ baseline_comparison 挂顶层。'''
    ev.reset_differential_cache()
    base_body = 'shell page'
    pay_body = base_body + ' 49 ' + 'C' * 60
    inv_body = base_body + " $((7*7)) " + 'C' * 20
    mapping = {'vulnclawAA': (200, base_body),
               ';echo $((7*7))': (200, pay_body),
               ";echo '$((7*7))'": (200, inv_body)}
    fake, _ = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)
    result = {'exploitable': True, 'method': 'calc_proof', 'evidence': '49 printed'}
    asyncio.run(ev._attach_differential(
        result, LAB_BASE + "/x?q=vulnclawAA", 'q', object(), 'cmdi'))
    assert result['differential_confirmed'] is True
    assert result['differential']['method'] == 'three_variant_signal'
    assert result['differential']['signals_hit'] == ['49']
    bc = result['baseline_comparison']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert bc['baseline']['len'] == len(base_body)
    assert bc['payload']['len'] == len(pay_body)
    assert bc['invalid']['len'] == len(inv_body)
    assert bc['diff_from_invalid'] is True
    # echo 规格先行且未确认（attempts 按序短路记录）
    assert result['differential_attempts'][0]['method'] == 'no_divergence'


def test_attach_differential_ssti_positive_confirms_via_signal(monkeypatch):
    '''ssti 正向：{{7*7}} 求值 49 而 C({{7*8}}) 求值 56 ⇒ 信号 49 只在 B 命中。'''
    ev.reset_differential_cache()
    base_body = 'render page'
    pay_body = base_body + ' 49 ' + 'W' * 60
    inv_body = base_body + ' 56 ' + 'W' * 60
    mapping = {'vulnclawAA': (200, base_body), '{{7*7}}': (200, pay_body), '{{7*8}}': (200, inv_body)}
    fake, _ = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)
    result = {'exploitable': True, 'method': 'calc_proof', 'evidence': 'SSTI 49'}
    asyncio.run(ev._attach_differential(
        result, LAB_BASE + "/x?q=vulnclawAA", 'q', object(), 'ssti'))
    assert result['differential_confirmed'] is True
    assert result['differential']['signals_hit'] == ['49']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(result['baseline_comparison'])
    assert result['baseline_comparison']['payload']['len'] == len(pay_body)
    assert result['baseline_comparison']['invalid']['len'] == len(inv_body)


def test_attach_differential_lfi_positive_confirms_via_length(monkeypatch):
    '''lfi 正向：B 触达真实文件 ⇒ 与 A、C 双发散（纯长度通道，无信号）。'''
    ev.reset_differential_cache()
    mapping = {'vulnclawAA': (200, 'index page'),
               '../../../../etc/hostname': (200, 'HOSTNAME-CONTENT ' + 'F' * 80),
               './././././vulnclawC': (200, 'not found page')}
    fake, _ = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)
    result = {'exploitable': True, 'method': 'length_diff', 'evidence': 'len +80'}
    asyncio.run(ev._attach_differential(
        result, LAB_BASE + "/x?q=vulnclawAA", 'q', object(), 'lfi'))
    assert result['differential_confirmed'] is True
    assert result['differential']['method'] == 'three_variant_length'
    assert result['differential']['diverges_from_baseline'] is True
    assert result['differential']['diverges_from_invalid'] is True
    bc = result['baseline_comparison']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert bc['signals'] == [] and bc['diff_from_invalid'] is True


def test_no_divergence_mounted_honestly_with_method(monkeypatch):
    '''无发散 ⇒ method=no_divergence 照实挂载：不伪造 confirmed，也不丢 baseline_comparison。'''
    ev.reset_differential_cache()
    same = 'identical page body'
    mapping = {'vulnclawAA': (200, same), '{{7*7}}': (200, same), '{{7*8}}': (200, same)}
    fake, _ = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)
    result = {'exploitable': False, 'method': 'none', 'evidence': ''}
    asyncio.run(ev._attach_differential(
        result, LAB_BASE + "/x?q=vulnclawAA", 'q', object(), 'ssti'))
    assert result['differential']['method'] == 'no_divergence'
    assert result['differential']['confirmed'] is False
    assert result['differential_confirmed'] is False
    bc = result['baseline_comparison']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert bc['payload']['len'] == len(same) and bc['baseline']['len'] == len(same)
    assert bc['normalized_diff'] is False and bc['diff_from_invalid'] is False


def test_auto_exploit_unified_epilogue_mounts_for_all_types(monkeypatch):
    '''统一收尾：ssti 经 auto_exploit 全链路 ⇒ 顶层带 baseline_comparison（此前该类是死路径）。'''
    ev.reset_differential_cache()
    _guard_allow(monkeypatch)
    same = 'identical page body'
    mapping = {'vulnclawAA': (200, same), '{{7*7}}': (200, same), '{{7*8}}': (200, same)}
    fake, _ = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)
    vuln = {'type': 'ssti', 'url': LAB_BASE + "/x?q=vulnclawAA", 'parameter': 'q'}
    res = asyncio.run(ev.SafeExploit.auto_exploit(vuln, object()))
    assert res['exploitable'] is False                     # 验证器判定语义未变
    assert res['differential']['method'] == 'no_divergence'
    assert res['differential_confirmed'] is False
    bc = res['baseline_comparison']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert bc['baseline']['len'] == len(same) == bc['payload']['len']
    assert bc['normalized_diff'] is False and bc['diff_from_invalid'] is False


def test_auto_exploit_empty_shell_records_method_honestly(monkeypatch):
    '''空壳如实挂载：三变体全部请求失败 ⇒ method=fetch_failed、三变体全 {}，绝不伪造。'''
    ev.reset_differential_cache()
    _guard_allow(monkeypatch)

    async def _fail_get(url, session=None, timeout=None, **kw):  # noqa: ARG001
        return (0, 'connection reset by peer')

    monkeypatch.setattr(ev, 'async_get', _fail_get)
    vuln = {'type': 'ssti', 'url': LAB_BASE + "/x?q=vulnclawAA", 'parameter': 'q'}
    res = asyncio.run(ev.SafeExploit.auto_exploit(vuln, object()))
    assert res['exploitable'] is False
    assert res['differential']['method'] == 'fetch_failed'
    assert res['differential']['confirmed'] is False
    bc = res['baseline_comparison']
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(bc)
    assert bc['baseline'] == {} and bc['payload'] == {} and bc['invalid'] == {}
    assert bc['normalized_diff'] is False and bc['diff_from_invalid'] is False
    assert '变体请求失败' in bc['note']


def test_danger_denied_produces_zero_differential_requests(monkeypatch):
    '''门卫拒绝 ⇒ 原样 danger_denied；统一收尾不补差分、零网络请求（硬约束 1）。'''
    ev.reset_differential_cache()
    _guard_deny(monkeypatch)
    calls = []

    async def _spy_get(url, session=None, timeout=None, **kw):  # noqa: ARG001
        calls.append(str(url))
        return (200, 'must never be fetched')

    monkeypatch.setattr(ev, 'async_get', _spy_get)
    vuln = {'type': 'sqli', 'url': 'https://example.com/x?q=1', 'parameter': 'q'}
    res = asyncio.run(ev.SafeExploit.auto_exploit(vuln, object()))
    assert str(res.get('reason', '')).startswith('danger_denied')
    assert 'differential' not in res and 'baseline_comparison' not in res
    assert calls == []


def test_unified_epilogue_reuses_differential_cache(monkeypatch):
    '''并发压力评估实证：同一 finding 重跑 ⇒ 差分三变体全命中 _DIFFERENTIAL_CACHE。'''
    ev.reset_differential_cache()
    _guard_allow(monkeypatch)
    same = 'order page body'
    mapping = {'vulnclawAA': (200, same), '{{7*7}}': (200, same), '{{7*8}}': (200, same)}
    fake, calls = _canned_get(mapping)
    monkeypatch.setattr(ev, 'async_get', fake)
    vuln = {'type': 'ssti', 'url': LAB_BASE + "/x?q=vulnclawAA", 'parameter': 'q'}
    first = asyncio.run(ev.SafeExploit.auto_exploit(vuln, object()))
    n_first = len(calls)
    assert len(ev._DIFFERENTIAL_CACHE) == 3                # 单规格三变体各缓存一条
    second = asyncio.run(ev.SafeExploit.auto_exploit(vuln, object()))
    # 第二次：验证器自身 4 个探测直连 async_get（不归差分缓存管），差分三变体 0 新请求
    assert len(calls) == n_first + 4
    assert second['differential']['cached'] == 3 and second['differential']['requests'] == 0
    assert second['differential']['cache_hit'] is True
    assert second['baseline_comparison'] == first['baseline_comparison']

# ================================================================ 双身份对照（2026-10-18）
# WHY：归档 n=564 里 cross_identity_evidence 缺失 50/50 条（适用数 50）—— builder
# 早就写好了，但全仓 0 调用点。本节钉住"有人真的去取两个身份的两份响应"，
# 以及**只有单身份时如实标缺、绝不伪造**这条诚实性底线。
# 全部离线：身份用鸭子类型替身，网络层用 ev.async_get 替身。

_OWNER_EMAIL = "owner-a@example.test"
_IDOR_TYPE = "IDOR/BOLA-水平越权（双会话差分证实）"


class _FakeResp:
    """session.request 的异步上下文管理器形态（POST 建资源用）。"""

    def __init__(self, status, text, headers=None):
        self.status = status
        self._text = text
        self.headers = headers or {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def text(self):
        return self._text


class _FakeSession:
    """鸭子类型会话：_looks_like_aiohttp 为 False ⇒ 走 session.get / session.request。"""

    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    async def get(self, url, headers=None, **kw):  # noqa: ARG002
        self.calls.append(("GET", str(url)))
        return self.mapping.get(str(url), (404, "not found", {}))

    def request(self, method, url, **kw):  # noqa: ARG002
        self.calls.append((str(method).upper(), str(url)))
        status, text, hdrs = self.mapping.get((str(method).upper(), str(url)),
                                              (404, "not found", {}))
        return _FakeResp(status, text, hdrs)


def _stub_identities(monkeypatch, identities):
    """把身份解析替身成**async**（被测点是 await 调用，同步 lambda 会蒙住真实路径）。"""
    async def _fake(url, session=None):  # noqa: ARG001
        return {"identities": list(identities), "why": "", "source": "test",
                "identity_b_kind": "second_account" if len(identities) > 1 else "",
                "identities_available": len(identities)}
    monkeypatch.setattr(ev, "resolve_dual_identities", _fake)


def _forbid_identity_resolution(monkeypatch):
    """硬约束用例：一旦真去解析身份/发请求就立刻炸（证明零请求）。"""
    async def _boom(*_a, **_k):
        raise AssertionError("不该解析身份：该路径必须零请求")
    monkeypatch.setattr(ev, "resolve_dual_identities", _boom)


def _identity(label, mapping):
    return {"label": label, "role": label, "session": _FakeSession(mapping), "headers": {}}


def _pkg_for(host_finding):
    """走 adjudication 的真实取值路径（missing 的权威口径）。"""
    from vulnclaw.core.adjudication import build_evidence_package
    return build_evidence_package(host_finding)


# --------------------------------------------------------------- 正向（A 建 → B 访）
def test_cross_identity_positive_a_creates_b_reads():
    '''A 建资源 → B 读到 A 的私有数据 ⇒ 证据齐备且过 build_evidence_package。'''
    url = "http://fixture.local/api/orders/7"
    owner = _identity("owner", {
        ("POST", "http://fixture.local/api/orders"): (201, '{"id":"7"}',
                                                      {"Location": "/api/orders/7"}),
        url: (200, '{"id":7,"email":"%s","total":99}' % _OWNER_EMAIL, {}),
    })
    other = _identity("other", {
        url: (200, '{"id":7,"email":"%s","total":99}' % _OWNER_EMAIL, {}),
    })
    got = asyncio.run(ev.collect_cross_identity_evidence(
        url, param="id", identities=[owner, other],
        create={"url": "http://fixture.local/api/orders", "method": "POST",
                "json": {"total": 99}}))
    assert got["ok"] is True, got
    e = got["evidence"]
    # builder 契约字段一个不少
    for k in ("url_a", "url_b", "role_a", "role_b", "resource_identifier",
              "response_a", "response_b", "note"):
        assert k in e, "缺少 builder 契约字段 %s" % k
    assert e["role_a"] == "owner" and e["role_b"] == "other"
    assert e["response_a"]["status"] == 200 and e["response_b"]["status"] == 200
    # A 建资源这一步真的发生了，且资源引用来自 Location
    assert e["comparison"] == "A-create/B-read"
    assert e["url_b"].endswith("/api/orders/7")
    # 判据：B 拿到 A 视角下的私有标记 ⇒ exposed
    assert e["verdict"] == "exposed", e
    assert e["leaked_markers"] and _OWNER_EMAIL in e["leaked_markers"][0]

    # 关键：证据挂到 finding 顶层后，adjudication 不再把该字段算 missing
    finding = {"url": url, "type": _IDOR_TYPE, "parameter": "id",
               "observed_evidence": "B 读到 owner 的 email",
               "baseline_comparison": {"note": "x"},
               "payload_or_poc": "GET /api/orders/7",
               "reproduce_command": "curl -b other.txt http://fixture.local/api/orders/7",
               "cross_identity_evidence": e}
    pkg = _pkg_for(finding)
    assert "cross_identity_evidence" in pkg["applicable_fields"]
    assert "cross_identity_evidence" not in pkg["missing"], pkg["missing"]
    # 反证：摘掉证据 ⇒ 立刻回到 missing（证明上面的"不在 missing"不是恒真）
    del finding["cross_identity_evidence"]
    assert "cross_identity_evidence" in _pkg_for(finding)["missing"]


def test_cross_identity_attach_writes_both_result_and_finding(monkeypatch):
    '''_attach_cross_identity 同时写 result 与 vuln（adjudication 只读 finding 顶层）。'''
    url = "http://fixture.local/api/orders/7"
    owner = _identity("owner", {url: (200, '{"email":"%s"}' % _OWNER_EMAIL, {})})
    other = _identity("other", {url: (200, '{"email":"%s"}' % _OWNER_EMAIL, {})})
    _stub_identities(monkeypatch, [owner, other])
    result = {"exploitable": False, "method": "none", "evidence": ""}
    vuln = {"url": url, "type": _IDOR_TYPE, "parameter": "id", "value": "7"}
    asyncio.run(ev._attach_cross_identity(result, vuln, object()))
    assert result["cross_identity_evidence"]["verdict"] == "exposed"
    assert vuln["cross_identity_evidence"] is result["cross_identity_evidence"]
    assert result["cross_identity_verdict"] == "exposed"
    assert "cross_identity_evidence_missing" not in result
    pkg = _pkg_for({**vuln, "observed_evidence": "x", "baseline_comparison": {"note": "x"},
                    "payload_or_poc": "p", "reproduce_command": "c"})
    assert "cross_identity_evidence" not in pkg["missing"], pkg["missing"]


# --------------------------------------------------------------- 反向（只有单身份）
def test_cross_identity_single_identity_degrades_honestly():
    '''只有 1 个身份 ⇒ 不产出该字段（连空 dict 都不写），why 说明缺失原因。'''
    url = "http://fixture.local/api/orders/7"
    only = _identity("owner", {url: (200, '{"email":"%s"}' % _OWNER_EMAIL, {})})
    got = asyncio.run(ev.collect_cross_identity_evidence(
        url, param="id", identities=[only]))
    assert got["ok"] is False, got
    m = got["missing"]
    assert m["reason_code"] == "no_second_identity"
    assert "无第二身份凭证" in m["why"], m
    assert m["identities_available"] == 1
    assert "evidence" not in got


def test_cross_identity_single_identity_attach_does_not_fabricate(monkeypatch):
    '''单身份走 _attach：result/vuln 上**没有** cross_identity_evidence，但有 why 留痕。'''
    url = "http://fixture.local/api/orders/7"
    only = _identity("owner", {url: (200, '{"email":"%s"}' % _OWNER_EMAIL, {})})
    _stub_identities(monkeypatch, [only])
    result = {"exploitable": False, "method": "none", "evidence": ""}
    vuln = {"url": url, "type": _IDOR_TYPE, "parameter": "id", "value": "7"}
    asyncio.run(ev._attach_cross_identity(result, vuln, object()))
    assert "cross_identity_evidence" not in result
    assert "cross_identity_evidence" not in vuln
    # 诚实性：缺失原因必须公开可见，且不得是"{}"这种会被当成证据的空壳
    m = result["cross_identity_evidence_missing"]
    assert m["reason_code"] == "no_second_identity"
    assert "无第二身份" in m["why"], m
    assert "无第二身份" in vuln["cross_identity_evidence_missing"]["why"]
    # 反证：空 dict 会被 adjudication 当成"证据存在"——这正是必须不写它的原因
    from vulnclaw.core.adjudication import _as_text
    assert _as_text({}) == "{}"
    # adjudication 侧如实把该字段算作缺失（缺口不被掩盖）
    pkg = _pkg_for({**vuln, "observed_evidence": "x", "baseline_comparison": {"note": "x"},
                    "payload_or_poc": "p", "reproduce_command": "c"})
    assert "cross_identity_evidence" in pkg["missing"]


def test_cross_identity_one_side_unreachable_is_not_evidence():
    '''B 侧无响应 ⇒ 不产出证据（单侧观测不构成越权），原因是"取不到"而非"没越权"。'''
    url = "http://fixture.local/api/orders/7"
    owner = _identity("owner", {url: (200, '{"email":"%s"}' % _OWNER_EMAIL, {})})
    other = _identity("other", {url: (0, "", {})})
    got = asyncio.run(ev.collect_cross_identity_evidence(
        url, param="id", identities=[owner, other]))
    assert got["ok"] is False
    assert got["missing"]["reason_code"] == "cross_identity_unobserved"
    assert "身份 B 未取得可信响应" in got["missing"]["why"], got["missing"]
    assert "evidence" not in got


def test_cross_identity_not_exposed_when_b_blocked():
    '''B 被 403 ⇒ 有证据（可复核）但 verdict=not_exposed，绝不判成越权。'''
    url = "http://fixture.local/api/orders/7"
    owner = _identity("owner", {url: (200, '{"email":"%s"}' % _OWNER_EMAIL, {})})
    other = _identity("other", {url: (403, "forbidden", {})})
    got = asyncio.run(ev.collect_cross_identity_evidence(
        url, param="id", identities=[owner, other]))
    assert got["ok"] is True
    assert got["evidence"]["verdict"] == "not_exposed"
    assert got["evidence"]["response_b"]["status"] == 403


# --------------------------------------------------------------- 触发面 & 硬约束
def test_non_authz_type_never_gets_cross_identity(monkeypatch):
    '''SQLi 等单身份缺陷不跑双身份对照（没有第二个身份可给，硬塞等于伪造）。'''
    _forbid_identity_resolution(monkeypatch)
    result = {"exploitable": False, "method": "none", "evidence": ""}
    vuln = {"url": "http://fixture.local/x?q=1", "type": "SQL注入", "parameter": "q"}
    asyncio.run(ev._attach_cross_identity(result, vuln, object()))
    assert "cross_identity_evidence" not in result
    assert "cross_identity_evidence_missing" not in result
    assert ev.is_cross_identity_candidate("SQL注入") is False
    assert ev.is_cross_identity_candidate(_IDOR_TYPE) is True


def test_auto_exploit_epilogue_mounts_cross_identity(monkeypatch):
    '''统一收尾：idor 经 auto_exploit 全链路 ⇒ result 带双身份证据。'''
    ev.reset_differential_cache()
    _guard_allow(monkeypatch)
    url = LAB_BASE + "/api/orders/7?id=7"
    owner = _identity("owner", {url: (200, '{"email":"%s"}' % _OWNER_EMAIL, {})})
    other = _identity("other", {url: (200, '{"email":"%s"}' % _OWNER_EMAIL, {})})
    _stub_identities(monkeypatch, [owner, other])
    # idor 验证器自身只做长度对比；这里让它拿不到差异（结果不 confirmed 也不影响证据采集）
    async def _canned(url_, session=None, timeout=None, **kw):  # noqa: ARG001
        return (200, "same body", {})
    monkeypatch.setattr(ev, "async_get", _canned)
    vuln = {"type": _IDOR_TYPE, "url": url, "parameter": "id", "value": "7"}
    res = asyncio.run(ev.SafeExploit.auto_exploit(vuln, object()))
    assert res["cross_identity_evidence"]["verdict"] == "exposed", res
    assert vuln["cross_identity_evidence"]["verdict"] == "exposed"


def test_cross_identity_skipped_on_danger_denied(monkeypatch):
    '''门卫拒绝 ⇒ 零请求、不补双身份证据（与差分同一条硬约束）。'''
    ev.reset_differential_cache()
    _guard_deny(monkeypatch)
    _forbid_identity_resolution(monkeypatch)
    calls = []

    async def _spy(url_, session=None, timeout=None, **kw):  # noqa: ARG001
        calls.append(str(url_))
        return (200, "must never be fetched", {})
    monkeypatch.setattr(ev, "async_get", _spy)
    vuln = {"type": _IDOR_TYPE, "url": "https://example.com/api/o/1?id=1", "parameter": "id"}
    res = asyncio.run(ev.SafeExploit.auto_exploit(vuln, object()))
    assert str(res.get("reason", "")).startswith("danger_denied")
    assert "cross_identity_evidence" not in res and "baseline_comparison" not in res
    assert calls == []
