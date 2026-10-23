# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""执行面控制（T2 请求量预算执行点）的守卫测试 —— 2026-10-16。

存在理由（AGENTS.md 第二节：新增能力必须自带守卫）：
  `settings.http_max_requests_per_target` 此前**只在 aiohttp 主链路**有执行点
  （`core/utils.py:2221 http_budget_exhausted`），httpx/HTTP-2 出站收口没有 ⇒
  两条通道预算口径不一致。本文件把 `core/http_client.py::check_request_budget`
  钉在**真跑**上（不是 mock）：超预算必须拒绝 + 台账必须有一行 `kind="budget"`。

覆盖两块执行面控制（外部评审缺口 ①②）：
  · T1 全局急停（kill switch）：`core/http_client.py::check_kill_switch`，文件哨兵 +
    TTL 缓存；核心用例是**运行中创建哨兵文件 ⇒ 后续请求被拦**。
  · T2 请求量预算执行点：`core/http_client.py::check_request_budget`。

两块都落在 httpx/HTTP-2 出站收口（`_http2_request`）上，且都"先落台账再抛异常"。
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core import http_client as HC  # noqa: E402
from vulnclaw.core import policy_ledger as PL  # noqa: E402
from vulnclaw.core import utils as U  # noqa: E402
from vulnclaw.core.settings import settings as _settings  # noqa: E402


@pytest.fixture()
def ledger(tmp_path):
    """隔离台账路径（绝不碰默认的 _runtime_cache/audit/）。"""
    return tmp_path / "policy_ledger.jsonl"


@pytest.fixture(autouse=True)
def _isolate_default_ledger(tmp_path, monkeypatch):
    """2026-10-16（主代理修正）：**整文件**隔离默认台账。

    为什么必须 autouse：`check_kill_switch` 与 `check_request_budget` 命中时都**先落台账
    再抛**，而本文件多数用例只隔离了配置与计数器，没 patch `PL.ledger_path` ⇒ 每跑一次就
    往**默认** `_runtime_cache/audit/policy_ledger.jsonl` 追加若干行。
    实测：整文件跑一次 +11 行；只补 `test_kill_switch_does_not_consume_request_budget`
    后仍 +8 行 —— 逐条补属于"改一处漏一处"，故在**文件级**兜住。
    显式 patch 了 `PL.ledger_path` 的用例仍以它们自己的隔离路径为准（后设覆盖先设）。
    """
    monkeypatch.setattr(PL, "ledger_path", lambda path=None: tmp_path / "policy_ledger.jsonl")


@pytest.fixture()
def budget(monkeypatch):
    """预算配置 + 计数器双隔离。

    `_HTTP_REQ_COUNT` 是 core/utils 的**模块级进程全局**（conftest 也在用例边界重置），
    这里再显式清一次，保证用例之间零顺序依赖。
    """
    def _set(value):
        monkeypatch.setattr(_settings, "http_max_requests_per_target", value)
        monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
        U.reset_http_budget()
    yield _set
    U.reset_http_budget()


def _budget_rows(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


# ------------------------------------------------------- 默认零行为变化

def test_default_budget_zero_never_blocks(budget):
    """预算=0（默认）⇒ 恒放行，且**连计数都不做**（零行为变化的强口径）。"""
    budget(0)
    for i in range(50):
        HC.check_request_budget(f"http://t.test/p{i}")   # 不抛即通过
    assert U.http_budget_stats() == {}, "默认配置下不得产生任何计数副作用"


def test_negative_budget_is_unlimited(budget):
    budget(-5)
    HC.check_request_budget("http://t.test/a")
    assert U.http_budget_stats() == {}


# ------------------------------------------------------- 预算执行点（真跑）

def test_budget_two_allows_two_then_blocks_third(budget):
    """预算=2 ⇒ 第 3 个请求被拒（核心用例）。"""
    budget(2)
    HC.check_request_budget("http://t.test/a")   # 1
    HC.check_request_budget("http://t.test/b")   # 2
    with pytest.raises(HC.BudgetExceededError) as ei:
        HC.check_request_budget("http://t.test/c")   # 3 -> 拒
    assert "预算" in str(ei.value)
    assert isinstance(ei.value, HC.EgressBlockError), "必须与既有 EgressBlockError 同型"
    assert U.http_budget_stats().get("t.test") == 2, "被拒的请求不得计入"


def test_budget_exceeded_writes_ledger_row(budget, monkeypatch):
    """超预算必须**先落台账再抛**，且 kind=budget / verdict=denied。"""
    budget(1)
    ledger = Path("_runtime_cache/tmp/agentD/_budget_ledger.jsonl").resolve()
    if ledger.exists():
        ledger.unlink()
    monkeypatch.setattr(PL, "ledger_path", lambda path=None: ledger)
    HC.check_request_budget("http://t.test/a")   # 1 -> 放行
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget("http://t.test/b")   # 2 -> 拒 + 落账
    rows = _budget_rows(ledger)
    assert len(rows) == 1, f"超预算必须落一行台账，实为 {len(rows)}"
    assert rows[0]["kind"] == "budget"
    assert rows[0]["verdict"] == "denied"
    assert "预算" in rows[0]["reason"]
    ledger.unlink()


def test_blocked_request_writes_ledger_before_raise(budget, monkeypatch):
    """**先落账、后抛**的顺序契约：抛异常时台账行必须已经存在。"""
    budget(0)
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 1)
    ledger = Path("_runtime_cache/tmp/agentD/_order_ledger.jsonl").resolve()
    if ledger.exists():
        ledger.unlink()
    monkeypatch.setattr(PL, "ledger_path", lambda path=None: ledger)
    HC.check_request_budget("http://t.test/a")
    try:
        HC.check_request_budget("http://t.test/b")
        raise AssertionError("第 2 个请求本应被拒")
    except HC.BudgetExceededError:
        assert ledger.exists() and _budget_rows(ledger), "抛异常时台账行必须已落盘"
    ledger.unlink()


def test_ledger_failure_does_not_block_the_verdict(budget, monkeypatch):
    """台账自身异常不得阻断判定（沿用 record_decision 吞异常契约）。"""
    budget(1)
    def _boom(*a, **k):
        raise RuntimeError("ledger broken")
    monkeypatch.setattr(PL, "record_decision", _boom)
    HC.check_request_budget("http://t.test/a")
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget("http://t.test/b")


# ------------------------------------------------------- 计数口径

def test_hosts_count_independently(budget):
    """不同 host 各自独立计数（键 = hostname，与既有 _target_host 同口径）。"""
    budget(2)
    HC.check_request_budget("http://a.test/1")
    HC.check_request_budget("http://a.test/2")
    HC.check_request_budget("http://b.test/1")   # 另一 host 不受 a 的预算影响
    HC.check_request_budget("http://b.test/2")
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget("http://a.test/3")
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget("http://b.test/3")
    stats = U.http_budget_stats()
    assert stats["a.test"] == 2 and stats["b.test"] == 2


def test_budget_key_is_host_only_not_scheme_or_port(budget):
    """计数键**只有 hostname**：不同 scheme/端口共享同一预算（与既有口径一致）。"""
    budget(2)
    HC.check_request_budget("http://t.test:8080/a")
    HC.check_request_budget("https://t.test/b")
    assert U.http_budget_stats() == {"t.test": 2}
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget("https://t.test:9999/c")


def test_no_second_counter_is_created(budget):
    """绝不新建第二套预算状态：计数只落进 core/utils 的既有 _HTTP_REQ_COUNT。"""
    budget(3)
    HC.check_request_budget("http://t.test/a")
    assert U.http_budget_stats() == {"t.test": 1}
    assert not hasattr(HC, "_HTTP_REQ_COUNT"), "预算状态必须只有一份（core/utils）"


def test_budget_respects_auto_tier_effective_budget(budget, monkeypatch):
    """生效预算走 effective_http_budget（自动分档可低于静态值，静态值为硬上限）。"""
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 2)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    U.reset_http_budget()
    assert U.effective_http_budget("http://t.test/a") == 2
    HC.check_request_budget("http://t.test/a")
    HC.check_request_budget("http://t.test/b")
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget("http://t.test/c")


# ------------------------------------------------- 自动分档模式下的计数口径（2026-10-20）
# 缺陷：旧实现在 http_max_requests_per_target <= 0 时直接 return，可该值 <= 0 在
# HTTP_BUDGET_AUTO_ENABLED=true 时**不表示"不限"**，而是"交给自动分档"
# （effective_http_budget 给出 300~80000 的真实上限）⇒ httpx 通道零计数，
# 自动分档看到的用量偏小 ⇒ 预算判定滞后、饥饿判定失真。两条通道必须同一本账。

def test_auto_tier_mode_still_counts_httpx_requests(budget, monkeypatch):
    """自动分档模式（静态预算=0 + 分档开启）下 httpx 通道必须**照常计数**。"""
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 0)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", True)
    monkeypatch.setattr(_settings, "http_budget_tiers", '[{"max_assets": -1, "budget": 5}]')
    monkeypatch.setattr(U, "_TIERS_CACHE", None)
    U.reset_http_budget()
    assert U.effective_http_budget("http://t.test/a") == 5, "前提：分档开启时生效预算必须 > 0"
    HC.check_request_budget("http://t.test/a")
    HC.check_request_budget("http://t.test/b")
    assert U.http_budget_stats() == {"t.test": 2}, "自动分档模式下 httpx 通道必须计数"


def test_auto_tier_blocked_request_is_not_counted(budget, monkeypatch):
    """自动分档下被拦下的请求**不计数**（与 aiohttp 先查预算后计数同口径）。"""
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 0)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", True)
    monkeypatch.setattr(_settings, "http_budget_tiers", '[{"max_assets": -1, "budget": 2}]')
    monkeypatch.setattr(U, "_TIERS_CACHE", None)
    U.reset_http_budget()
    HC.check_request_budget("http://t.test/a")
    HC.check_request_budget("http://t.test/b")
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget("http://t.test/c")
    assert U.http_budget_stats() == {"t.test": 2}, "被拦下的请求不得计入"


# ------------------------------------------------------- T1 全局急停（kill switch）

@pytest.fixture()
def kill(tmp_path, monkeypatch):
    """急停配置 + 缓存隔离；返回 (哨兵路径, 设值函数)。

    TTL 置 0 ⇒ 每次真 stat，去掉"最多等 1 秒"的测试等待（缓存行为另有用例专门覆盖）。
    """
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(HC, "_KILL_SWITCH_TTL_S", 0)
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()
    yield sentinel
    HC.reset_kill_switch_cache()


def test_kill_switch_absent_allows_requests(kill):
    """哨兵文件不存在 ⇒ 放行（不抛）。"""
    assert not kill.exists()
    HC.check_kill_switch("http://t.test/a")
    assert HC.kill_switch_active() is False


def test_kill_switch_present_blocks_requests(kill):
    """哨兵文件存在 ⇒ 请求被拦 + 异常名可一眼看出是"操作员急停"。"""
    kill.write_text("stop", encoding="utf-8")
    with pytest.raises(HC.KillSwitchError) as ei:
        HC.check_kill_switch("http://t.test/a")
    msg = str(ei.value)
    assert "操作员急停" in msg
    assert "KILL_SWITCH_FILE" in msg, "文案必须点明是急停配置，不是目标侧错误"
    assert isinstance(ei.value, HC.EgressBlockError), "必须与既有 EgressBlockError 同型"


def test_kill_switch_created_during_run_blocks_subsequent_requests(kill):
    """**核心用例**：运行中创建哨兵文件 ⇒ 后续请求被拦（无需重启进程）。"""
    HC.check_kill_switch("http://t.test/a")          # 运行中：此刻放行
    assert HC.kill_switch_active() is False
    kill.write_text("operator hit the switch", encoding="utf-8")   # 操作员中途 touch
    with pytest.raises(HC.KillSwitchError):
        HC.check_kill_switch("http://t.test/b")      # 后续请求必须被拦
    assert HC.kill_switch_active() is True


def test_kill_switch_removed_during_run_resumes(kill):
    """哨兵被删除 ⇒ 恢复放行（急停是可逆的，不是一次性熔断）。"""
    kill.write_text("stop", encoding="utf-8")
    with pytest.raises(HC.KillSwitchError):
        HC.check_kill_switch("http://t.test/a")
    kill.unlink()
    HC.reset_kill_switch_cache()
    HC.check_kill_switch("http://t.test/b")          # 不抛即通过
    assert HC.kill_switch_active() is False


def test_kill_switch_writes_ledger_row(kill, monkeypatch):
    """急停命中必须**先落台账再抛**，kind=kill / verdict=denied。"""
    ledger = Path("_runtime_cache/tmp/agentD/_kill_ledger.jsonl").resolve()
    if ledger.exists():
        ledger.unlink()
    monkeypatch.setattr(PL, "ledger_path", lambda path=None: ledger)
    kill.write_text("stop", encoding="utf-8")
    with pytest.raises(HC.KillSwitchError):
        HC.check_kill_switch("http://t.test/a")
    rows = _budget_rows(ledger)
    assert len(rows) == 1, f"急停命中必须落一行台账，实为 {len(rows)}"
    assert rows[0]["kind"] == "kill"
    assert rows[0]["verdict"] == "denied"
    assert "急停" in rows[0]["reason"]
    assert PL.verify_ledger(path=ledger)[0] is True, "落账后链必须自洽"
    ledger.unlink()


def test_kill_switch_ledger_failure_does_not_block_the_verdict(kill, monkeypatch):
    """台账自身异常不得阻断判定（沿用 record_decision 吞异常契约）。"""
    def _boom(*a, **k):
        raise RuntimeError("ledger broken")
    monkeypatch.setattr(PL, "record_decision", _boom)
    kill.write_text("stop", encoding="utf-8")
    with pytest.raises(HC.KillSwitchError):
        HC.check_kill_switch("http://t.test/a")


def test_kill_switch_does_not_consume_request_budget(kill, budget, ledger, monkeypatch):
    """急停拦下的请求**不消耗**请求预算（急停优先于预算，且被拦不算"要发出去的请求"）。

    2026-10-16（主代理修正）：本用例原先漏了台账隔离 —— `check_kill_switch` 命中时会
    **先落台账再抛**，而 `kill` fixture 只隔离了配置与缓存，没 patch `PL.ledger_path`
    ⇒ 跑一次往**默认** `_runtime_cache/audit/policy_ledger.jsonl` 写 3 行（实测复现：
    整文件 +11 行）。与同文件 `test_kill_switch_writes_ledger_row` 的写法对齐。"""
    monkeypatch.setattr(PL, "ledger_path", lambda path=None: ledger)
    budget(5)
    kill.write_text("stop", encoding="utf-8")
    for i in range(3):
        with pytest.raises(HC.KillSwitchError):
            HC.check_kill_switch(f"http://t.test/{i}")
    assert U.http_budget_stats() == {}, "被急停拦下的请求不得计入预算"


def test_kill_switch_default_config_is_zero_cost(monkeypatch):
    """默认（配置为空串）⇒ 恒 False 且**完全不碰磁盘**。"""
    monkeypatch.setattr(_settings, "kill_switch_file", "")
    calls = []
    real_exists = HC.os.path.exists
    monkeypatch.setattr(HC.os.path, "exists", lambda p: (calls.append(p), real_exists(p))[1])
    assert HC.kill_switch_active() is False
    HC.check_kill_switch("http://t.test/a")
    assert calls == [], "默认配置下不得有任何 stat 磁盘副作用"


def test_kill_switch_ttl_caches_the_stat(kill, monkeypatch):
    """TTL 缓存：同一 TTL 窗口内重复查询**只 stat 一次**（低开销的依据）。"""
    monkeypatch.setattr(HC, "_KILL_SWITCH_TTL_S", 60.0)
    HC.reset_kill_switch_cache()
    calls = []
    real_exists = HC.os.path.exists
    monkeypatch.setattr(HC.os.path, "exists", lambda p: (calls.append(p), real_exists(p))[1])
    for _ in range(20):
        HC.kill_switch_active()
    assert len(calls) == 1, f"TTL 窗口内应只 stat 一次，实为 {len(calls)} 次"


def test_kill_switch_error_is_subclass_of_egress_block_error():
    assert issubclass(HC.KillSwitchError, HC.EgressBlockError)
    assert "KillSwitchError" in HC.__all__
    assert "check_kill_switch" in HC.__all__
    assert "kill_switch_active" in HC.__all__


# ------------------------------------------------- 接线守卫（防"声明了没接"）

def test_budget_check_is_wired_into_http2_egress_chokepoint():
    """静态守卫：check_request_budget 必须真的挂在 httpx 出站收口上。

    本仓头号缺陷族是"测试全绿但功能从未生效"（能力声明了、没接线）⇒
    仅测函数本身不够，必须证明调用点存在。
    """
    src = (ROOT / "src" / "vulnclaw" / "core" / "http_client.py").read_text(encoding="utf-8")
    body = "\n".join(x for x in src.splitlines() if not x.strip().startswith("#"))
    assert "check_request_budget(url)" in body, "预算检查必须被调用（不是只定义）"
    assert "check_kill_switch(url)" in body, "急停检查必须被调用（不是只定义）"
    idx_kill = body.index("check_kill_switch(url)")
    idx_ssrf = body.index("check_ssrf(url)")
    idx_budget = body.index("check_request_budget(url)")
    idx_send = body.index("await client.request(")
    assert idx_kill < idx_ssrf < idx_budget < idx_send, \
        "顺序必须是 kill -> egress/ssrf -> budget -> 发送"


def test_budget_error_is_subclass_of_egress_block_error():
    """同型契约：既有 except EgressBlockError 的调用方无需改动即可拦住。"""
    assert issubclass(HC.BudgetExceededError, HC.EgressBlockError)
    assert "BudgetExceededError" in HC.__all__
    assert "check_request_budget" in HC.__all__
