# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""持久化 case↔callback 索引守卫（T1–T4，纯离线、零网络、零外部通道）。

背景：36 条 SSRF 盲打「零确认」的头号嫌疑是**确认窗口太短**——扫描内等待只有
settings.oob_confirm_wait_s（60s），而真实 DNS/HTTP 回连可能几分钟才到，窗口一关
这条 finding 就永久停在 oob_pending，之后再没有任何东西把回调接上。本文件守的是
core/oob_channel.py 里新增的「跨任务存活 + 落盘 + 重启不丢」的 callback_token →
case 索引，以及它的**三终态**判定。

覆盖（与交付契约一一对应）：
  1. register ⇒ lookup 可回；**进程重启**（内存索引清空后从磁盘重建）仍可回；
  2. 窗口内匹配 ⇒ confirmed；
  3. 窗口内无回调 + 通道健康 ⇒ inconclusive（**不是 refuted**）；
  4. 窗口内无回调 + 熔断/未注册 ⇒ blocked: channel_unavailable；
  5. 过期 ⇒ inconclusive: window_expired；
  6. token 不匹配 ⇒ **不产生 confirmed**；
  7. 同 token 多次回调 ⇒ 计数 +1、多来源可见，但**只有一条 case**；
  8. start/stop watch ⇒ 可取消、不阻塞退出、默认不自动启动；
  9. 索引 append-only（旧行永不被改写/截断）；
  10. 「区分目标发起 vs 扫描器/中继自身产物」：我们自己查 webhook 记录接口产生的请求
      不得匹配到任何 case。

运行：python -m pytest tests/test_oob_persistent.py -q --tb=short -p no:randomly
"""
from __future__ import annotations

import asyncio
import json
import os

import aiohttp
import pytest
import pytest_asyncio

import vulnclaw.core.oob_channel as oob_mod
from vulnclaw.core.oob_channel import (
    OOBChannel,
    OOBInteraction,
    OOBCaseOutcome,
)

# 通道/回调全部由本文件内的替身提供：不触碰任何真实第三方服务。
WEBHOOK_UUID = "3f8a1c22-1111-4444-8888-abcdefabcdef"
TOKEN_A = "aaaaaaaaaaaa1111"
TOKEN_B = "bbbbbbbbbbbb2222"


# ============================================================
# 替身：webhook.site 记录查询接口（真 HTTP 形态，零网络）
# ============================================================
class _FakeResp:
    def __init__(self, data, status: int = 200):
        self._data = data
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def json(self, content_type=None):
        return self._data


class _FakeWebhookSession:
    """替身 aiohttp.ClientSession：GET /token/<uuid>/requests 返回可控记录集。"""

    def __init__(self, records):
        self.records = records
        self.calls: list = []

    def get(self, url, **kw):
        self.calls.append(url)
        return _FakeResp({"data": list(self.records)})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


def _webhook_record(path: str, *, ip: str = "203.0.113.9", at: str = "2026-10-16T22:00:00Z",
                    ua: str = "curl/8.0"):
    """webhook.site 记录形态（url/created_at/ip/method/headers）。"""
    return {"url": path, "created_at": at, "ip": ip, "method": "GET",
            "headers": {"user-agent": ua}}


# ============================================================
# 隔离：索引落盘改到临时目录、熔断器与后台监听逐用例复位
# ============================================================
@pytest.fixture(autouse=True)
def _isolate_persistent_index(tmp_path, monkeypatch):
    """索引文件重定向到 tmp_path；进程级状态（索引/熔断/监听）逐用例复位。

    为什么必须重定向：真实索引落在 <repo>/_runtime_cache/oob/index.jsonl，
    用例之间会串台（也会污染开发者本地状态）。这里只换路径，不改语义。
    """
    idx = tmp_path / "oob_index.jsonl"
    monkeypatch.setattr(oob_mod, "_oob_index_path", lambda: str(idx))
    oob_mod.reset_oob_persistent_index(remove_file=True)
    oob_mod._OOB_WATCH_TASK = None
    oob_mod._OOB_WATCH_STOP_EVENT = None
    oob_mod._OOB_WATCH_STATS = {"rounds": 0}
    oob_mod._oob_watch_tasks.clear()
    # 熔断器（通道级 + interactsh 短期）是进程级全局，必须复位，否则某个用例触发
    # 熔断后后续用例的判定全变成 blocked，看起来像"功能坏了"。
    oob_mod._OOB_CHANNEL_DOWN_UNTIL = 0.0
    oob_mod._ITSH_DOWN_UNTIL = 0.0
    oob_mod._ITSH_FAIL_STREAK = 0
    oob_mod.reset_oob_breaker()
    oob_mod._DOMAIN_CACHE.clear()
    # 回调审计链（_OOB_AUDIT/_OOB_AUDIT_SEEN）同属进程级全局：本文件刻意复用
    # TOKEN_A/TOKEN_B，若不清空，上一个用例的回调会被下一个用例的同一 token 认走
    # （实测：case-001 在后续用例里直接变 confirmed）。生产端 token 每次注入随机
    # 生成，不存在这一情形；这里纯粹是测试隔离。
    oob_mod._OOB_AUDIT.clear()
    oob_mod._OOB_AUDIT_SEEN.clear()
    yield
    oob_mod.reset_oob_persistent_index(remove_file=True)
    oob_mod._OOB_WATCH_TASK = None
    oob_mod._OOB_WATCH_STOP_EVENT = None
    oob_mod._oob_watch_tasks.clear()
    oob_mod._OOB_CHANNEL_DOWN_UNTIL = 0.0
    oob_mod.reset_oob_breaker()
    oob_mod._DOMAIN_CACHE.clear()
    oob_mod._OOB_AUDIT.clear()
    oob_mod._OOB_AUDIT_SEEN.clear()


def _index_lines() -> list:
    path = oob_mod._oob_index_path()
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as fh:
        return [ln for ln in fh.read().splitlines() if ln.strip()]


def _webhook_channel(records):
    """构造一个已注册的 webhook.site 通道（domain/uuid 由替身提供）。"""
    ch = OOBChannel(provider="webhook")
    ch._domain = f"webhook.site/{WEBHOOK_UUID}"
    ch._wh_uuid = WEBHOOK_UUID
    ch._resolved_provider = "webhook"
    session = _FakeWebhookSession(records)
    return ch, session


# ============================================================
# 1) register / lookup，以及「重启后仍可回」
# ============================================================
def test_register_then_lookup_returns_case():
    rec = oob_mod.register_case(TOKEN_A, "case-001", "finding-001",
                                channel="webhook", channel_ref=f"webhook.site/{WEBHOOK_UUID}")
    assert rec is not None and rec.token == TOKEN_A
    got = oob_mod.lookup(TOKEN_A)
    assert got is not None
    assert (got.case_id, got.finding_id) == ("case-001", "finding-001")
    assert got.deadline > got.emitted_at > 0
    # 默认窗口取自 settings.oob_persistent_window_s（900s）
    from vulnclaw.config.settings import settings
    assert int(settings.oob_persistent_window_s) == 900
    assert abs((got.deadline - got.emitted_at) - 900) < 5


def test_lookup_survives_process_restart():
    """进程重启（内存索引清空 → 首次访问自动从磁盘重建）后仍能取回 case。"""
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001", channel="webhook")
    oob_mod.register_case(TOKEN_B, "case-002", "finding-002", channel="webhook")
    # 持久化证明：磁盘上确实有两组记录
    assert len(_index_lines()) >= 4

    # 模拟新进程：清空内存索引并把"已加载"降到 False（首次访问会重建）
    oob_mod._OOB_INDEX.clear()
    oob_mod._OOB_INDEX_LOADED = False

    got = oob_mod.lookup(TOKEN_A)
    assert got is not None and got.case_id == "case-001"
    assert oob_mod.lookup(TOKEN_B).case_id == "case-002"
    assert oob_mod.oob_index_size() == 2
    assert sorted(r.case_id for r in oob_mod.pending_cases()) == ["case-001", "case-002"]


def test_register_without_token_is_none():
    """fail-closed：没有 token 就没有索引键，不凭空造 case。"""
    assert oob_mod.register_case("", "case-x", "finding-x") is None
    assert oob_mod.lookup("") is None
    assert oob_mod.oob_index_size() == 0


# ============================================================
# 2) 窗口内匹配回调 ⇒ confirmed（走既有 OOBChannel.poll，不新造通道）
# ============================================================
@pytest.mark.asyncio
async def test_window_match_confirms_case(monkeypatch):
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001",
                          channel="webhook", channel_ref=f"webhook.site/{WEBHOOK_UUID}")
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.INCONCLUSIVE

    ch, session = _webhook_channel([_webhook_record(f"/{WEBHOOK_UUID}/{TOKEN_A}")])
    monkeypatch.setattr(aiohttp, "ClientSession", lambda *a, **k: session)

    hits = await ch.poll(timeout=6)
    assert [h.token for h in hits] == [TOKEN_A], "回调必须精确绑定到本次 token"

    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.CONFIRMED
    rec = oob_mod.lookup(TOKEN_A)
    assert rec.case_state == OOBCaseOutcome.CONFIRMED
    assert rec.callback_count == 1
    # 来源 IP / UA 原样保留（区分目标发起 vs 中继/扫描器自身产物的依据）
    assert rec.callbacks[0].from_addr == "203.0.113.9"
    assert rec.callbacks[0].user_agent == "curl/8.0"
    assert rec.callbacks[0].channel == "webhook"
    # 目标常在 token 之后追加路径/文件名，仍必须匹配上
    ch2, session2 = _webhook_channel(
        [_webhook_record(f"/{WEBHOOK_UUID}/{TOKEN_B}/shell.txt")])
    monkeypatch.setattr(aiohttp, "ClientSession", lambda *a, **k: session2)
    oob_mod.register_case(TOKEN_B, "case-002", "finding-002", channel="webhook")
    await ch2.poll(timeout=6)
    assert oob_mod.case_outcome("case-002") == OOBCaseOutcome.CONFIRMED


# ============================================================
# 3) 窗口内无回调 + 通道健康 ⇒ inconclusive（不是 refuted）
# ============================================================
def test_no_callback_but_healthy_is_inconclusive():
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001",
                          channel="webhook", registered=True)
    outcome = oob_mod.case_outcome("case-001")
    assert outcome == OOBCaseOutcome.INCONCLUSIVE
    assert "refuted" not in outcome
    # 未过期 ⇒ 不能被标成 expired
    assert oob_mod.lookup(TOKEN_A).case_state == "pending"


# ============================================================
# 4) 窗口内无回调 + 通道不健康 ⇒ blocked: channel_unavailable
# ============================================================
def test_no_callback_with_breaker_is_blocked_not_inconclusive():
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001",
                          channel="webhook", registered=True)
    oob_mod.mark_channel_down("用例：通道申请失败")
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.BLOCKED_CHANNEL_UNAVAILABLE
    assert oob_mod.lookup(TOKEN_A).case_id == "case-001", "blocked 不得吞掉 case 本身"


def test_no_callback_without_registered_channel_is_blocked():
    """注册时根本没拿到域名/token ⇒ 「没测」而不是「测了没有」。"""
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001",
                          channel="", registered=False)
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.BLOCKED_CHANNEL_UNAVAILABLE


# ============================================================
# 5) 过期 ⇒ inconclusive: window_expired
# ============================================================
def test_expired_window_is_inconclusive_expired():
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001", window_s=0.05)
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.INCONCLUSIVE
    oob_mod.lookup(TOKEN_A).deadline = 1.0        # 人为把窗口推到过去
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.INCONCLUSIVE_EXPIRED
    assert oob_mod.expire_stale() == [TOKEN_A]
    assert oob_mod.lookup(TOKEN_A).case_state == "expired"
    # 过期后仍是"未确认"，绝不是 refuted / verified
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.INCONCLUSIVE_EXPIRED
    # 已确认的 case 永不被过期覆盖
    oob_mod.register_case(TOKEN_B, "case-002", "finding-002", window_s=0.05)
    oob_mod.ingest_interactions([OOBInteraction(token=TOKEN_B, protocol="http")])
    oob_mod.lookup(TOKEN_B).deadline = 1.0
    assert oob_mod.expire_stale() == []
    assert oob_mod.case_outcome("case-002") == OOBCaseOutcome.CONFIRMED


# ============================================================
# 6) token 不匹配 ⇒ 不产生 confirmed
# ============================================================
@pytest.mark.asyncio
async def test_token_mismatch_never_confirms(monkeypatch):
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001", channel="webhook")
    # 别人的 token / 未登记的 token 回连
    ch, session = _webhook_channel([
        _webhook_record(f"/{WEBHOOK_UUID}/{TOKEN_B}"),
        _webhook_record(f"/{WEBHOOK_UUID}/deadbeefdeadbeef"),
    ])
    monkeypatch.setattr(aiohttp, "ClientSession", lambda *a, **k: session)
    await ch.poll(timeout=6)

    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.INCONCLUSIVE
    assert oob_mod.lookup(TOKEN_A).callback_count == 0
    # 未登记的 token 不得被"猜"进任何 case
    assert oob_mod.lookup(TOKEN_B) is None
    assert oob_mod.match_callback(f"/{WEBHOOK_UUID}/deadbeefdeadbeef") is None
    assert oob_mod.match_callback(TOKEN_B) is None
    # 响应体文本/任意字符串（非通道回调对象）永不构成证据
    assert oob_mod.match_callback({"body": f"echo {TOKEN_A}"}) is None
    assert "refuted" not in oob_mod.case_outcome("case-001")


# ============================================================
# 7) 同 token 多次回调 ⇒ 计数 +1，但只有一条 case
# ============================================================
@pytest.mark.asyncio
async def test_multiple_callbacks_same_token_counted_one_case(monkeypatch):
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001", channel="webhook")
    ch, session = _webhook_channel([_webhook_record(f"/{WEBHOOK_UUID}/{TOKEN_A}")])
    monkeypatch.setattr(aiohttp, "ClientSession", lambda *a, **k: session)
    await ch.poll(timeout=6)
    assert oob_mod.lookup(TOKEN_A).callback_count == 1

    # 第二轮：同一记录（完全重复）→ 去重，不重复计数
    await ch.poll(timeout=6)
    assert oob_mod.lookup(TOKEN_A).callback_count == 1

    # 第三轮：同时刻但不同来源（另一个源 IP / UA）→ 计数 +1 且多来源可见
    session.records = [_webhook_record(
        f"/{WEBHOOK_UUID}/{TOKEN_A}", ip="198.51.100.7", ua="python-requests/2.31",
        at="2026-10-16T22:00:05Z")]
    await ch.poll(timeout=6)
    rec = oob_mod.lookup(TOKEN_A)
    assert rec.callback_count == 2
    assert rec.distinct_sources == 2, "多来源是更强证据，必须可见"
    assert oob_mod.oob_index_size() == 1, "同 token ⇒ 仍然只有一条 case"
    assert rec.case_state == OOBCaseOutcome.CONFIRMED


def test_ingest_dedups_and_only_touches_registered_tokens():
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001")
    it = OOBInteraction(token=TOKEN_A, protocol="dns", raw_protocol="AAAA")
    assert oob_mod.ingest_interactions([it]) == 1
    assert oob_mod.ingest_interactions([it]) == 0, "同一条回调重复喂入不得重复计数"
    assert oob_mod.ingest_interactions(
        [OOBInteraction(token="cccccccccccc3333", protocol="dns")]) == 0
    assert oob_mod.oob_index_size() == 1


# ============================================================
# 8) start / stop watch：可取消、不阻塞退出、默认不自动启动
# ============================================================
def test_watch_defaults_to_not_running():
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001", channel="webhook")
    status = oob_mod.oob_watch_status()
    assert status["running"] is False, "持久监听默认不得自动启动"
    assert status["index_size"] == 1 and status["pending"] == 1


@pytest.mark.asyncio
async def test_watch_starts_and_is_cancelable(monkeypatch):
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001",
                          channel="webhook", channel_ref=f"webhook.site/{WEBHOOK_UUID}")
    task = oob_mod.start_persistent_watch(poll_interval_s=15, max_rounds=3)
    assert task is not None and not task.done()
    assert oob_mod.oob_watch_status()["running"] is True
    assert oob_mod.start_persistent_watch() is task, "重复启动必须复用同一 task"

    assert await oob_mod.stop_persistent_watch() is True
    assert task.cancelled() or task.done()
    assert oob_mod.oob_watch_status()["running"] is False
    assert await oob_mod.stop_persistent_watch() is False, "重复停止是幂等的"


@pytest.mark.asyncio
async def test_watch_polls_via_existing_channel_and_confirms(monkeypatch):
    """后台监听必须复用既有 OOBChannel.poll，并靠持久化的 channel_ref 跨重启续查。"""
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001",
                          channel="webhook", channel_ref=f"webhook.site/{WEBHOOK_UUID}")
    session = _FakeWebhookSession([_webhook_record(f"/{WEBHOOK_UUID}/{TOKEN_A}")])
    monkeypatch.setattr(aiohttp, "ClientSession", lambda *a, **k: session)

    # 模拟重启：内存索引清空，只留磁盘（channel_ref 也来自磁盘）
    oob_mod._OOB_INDEX.clear()
    oob_mod._OOB_INDEX_LOADED = False

    task = oob_mod.start_persistent_watch(poll_interval_s=15, max_rounds=5)
    await asyncio.wait_for(task, timeout=10)      # 命中后 pending 为空 ⇒ 自行收敛退出
    assert session.calls and WEBHOOK_UUID in session.calls[0]
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.CONFIRMED
    assert oob_mod.oob_watch_status()["running"] is False


@pytest.mark.asyncio
async def test_watch_loop_exits_immediately_without_pending_cases():
    """没有待闭环 case ⇒ 一轮都不空转，任务立即结束（不阻止事件循环退出）。"""
    task = oob_mod.start_persistent_watch(poll_interval_s=30, max_rounds=0)
    await asyncio.wait_for(task, timeout=5)
    assert task.done() and not task.cancelled()


# ============================================================
# 9) 索引 append-only
# ============================================================
def test_index_is_append_only():
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001", channel="webhook")
    first = _index_lines()
    assert len(first) == 2, "一次登记写两行（applied=False 半写行 + applied=True 真源行）"
    assert [json.loads(x)["applied"] for x in _index_lines()] == [False, True]

    oob_mod.ingest_interactions([OOBInteraction(token=TOKEN_A, protocol="http",
                                                from_addr="203.0.113.9")])
    second = _index_lines()
    assert len(second) > len(first)
    assert second[:len(first)] == first, "旧行必须逐字节保持（append-only，绝不改写）"

    oob_mod.register_case(TOKEN_B, "case-002", "finding-002")
    oob_mod.expire_stale()
    third = _index_lines()
    assert len(third) > len(second)
    assert third[:len(second)] == second
    assert all(json.loads(x).get("at", 0) > 0 for x in third)
    # 每一行都是合法 JSON，且 token 字段恒在（重建索引的最低契约）
    assert all(json.loads(x).get("token") for x in third)


def test_rebuild_ignores_torn_tail_rows():
    """半写行（applied=False 之后没跟上 applied=True）不得把旧状态带回内存。"""
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001")
    oob_mod.ingest_interactions([OOBInteraction(token=TOKEN_A, protocol="http")])
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.CONFIRMED

    path = oob_mod._oob_index_path()
    with open(path, "a", encoding="utf-8") as fh:          # 人为制造一次崩溃留下的半写行
        fh.write(json.dumps({"event": "register", "applied": False, "token": TOKEN_A,
                             "case_id": "case-001", "finding_id": "finding-001",
                             "emitted_at": 1.0, "deadline": 2.0, "case_state": "pending",
                             "registered": True, "channel": "webhook",
                             "channel_ref": "", "callback_count": 0,
                             "distinct_sources": 0, "first_callback_at": 0.0,
                             "callbacks": []}, ensure_ascii=False) + "\n")

    assert oob_mod.reload_oob_index() == 1
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.CONFIRMED, (
        "半写行不得把已确认的 case 拉回 pending")


# ============================================================
# 10) 区分「目标发起」 vs 「扫描器/中继自身产物」
# ============================================================
@pytest.mark.asyncio
async def test_self_query_traffic_never_matches_a_case(monkeypatch):
    """我们自己查 webhook 记录接口产生的请求不得匹配到任何 case。"""
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001", channel="webhook")
    ch, session = _webhook_channel([
        _webhook_record(f"/token/{WEBHOOK_UUID}/requests?sorting=newest&per_page=100",
                        ip="127.0.0.1", ua="aiohttp/3.12"),
    ])
    monkeypatch.setattr(aiohttp, "ClientSession", lambda *a, **k: session)
    await ch.poll(timeout=6)

    assert oob_mod.lookup(TOKEN_A).callback_count == 0
    assert oob_mod.case_outcome("case-001") == OOBCaseOutcome.INCONCLUSIVE
    assert oob_mod.match_callback(
        f"/token/{WEBHOOK_UUID}/requests?sorting=newest") is None
    # 裸查询接口路径（无 uuid 结构）同样不猜
    assert oob_mod.match_callback("/token/requests") is None


def test_match_callback_only_matches_registered_exact_token():
    oob_mod.register_case(TOKEN_A, "case-001", "finding-001")
    assert oob_mod.match_callback(TOKEN_A) == "case-001"
    assert oob_mod.match_callback(TOKEN_A.upper()) == "case-001", "大小写归一后精确相等"
    assert oob_mod.match_callback(f"/{WEBHOOK_UUID}/{TOKEN_A}") == "case-001"
    assert oob_mod.match_callback(f"/{WEBHOOK_UUID}/{TOKEN_A}/x.txt") == "case-001"
    # 前缀/子串匹配一律不得命中（防串台）
    assert oob_mod.match_callback(TOKEN_A[:10]) is None
    assert oob_mod.match_callback(TOKEN_A + "ffff") is None
    assert oob_mod.match_callback("zzzzzzzzzzzz9999") is None


# ============================================================
# 三终态枚举守卫：**绝不存在 refuted**
# ============================================================
def test_terminal_states_never_include_refuted():
    states = {OOBCaseOutcome.CONFIRMED, OOBCaseOutcome.INCONCLUSIVE,
              OOBCaseOutcome.BLOCKED_CHANNEL_UNAVAILABLE,
              OOBCaseOutcome.INCONCLUSIVE_EXPIRED}
    assert states == {
        "confirmed", "inconclusive",
        "blocked: channel_unavailable", "inconclusive: window_expired",
    }
    assert not any("refuted" in s for s in states)
    # 未登记的 case 只能得到 inconclusive（既不确认也不证伪）
    assert oob_mod.case_outcome("") == OOBCaseOutcome.INCONCLUSIVE
    assert oob_mod.case_outcome("case-unknown") == OOBCaseOutcome.INCONCLUSIVE
