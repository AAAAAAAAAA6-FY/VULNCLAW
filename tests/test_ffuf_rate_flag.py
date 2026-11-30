# -*- coding: utf-8 -*-
"""ffuf argv 契约：`-t` 才是并发、`-rate` 必须真正生效、进程预算不得靠抬 rate 换速度。

2026-10-20（F1）实测（thirdparty/ffuf.exe 2.2.1）：
  · `-c` 在 ffuf 里是「彩色输出」开关，**不是并发数**；并发是 `-t`。
  · `-c <值>` 会让随后的 `-rate` 被**静默忽略** ⇒ 生产形态实为「40 线程 + 无限速」，
    平台侧速率治理（docs/records/incidents/2026-09-19-ffuf-unthrottled.md）全程空转。
  · `-timeout` 是单请求 HTTP 超时，进程总时长只由 run_tool(..., timeout=...) 控制；
    进程被 kill 时 `-o json` 恒 0B。

本文件把这三条钉死，防止再次退化。
"""
import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnclaw.core.settings import settings  # noqa: E402
from vulnclaw.modules.vuln_scanner import directory_ffuf as D  # noqa: E402

TARGET = "http://127.0.0.1:8099"          # 回环：走本地自适应分支
PUBLIC = "http://example.test"            # 公网：任何情况下都不得提速


@pytest.fixture()
def capture(monkeypatch):
    """把 run_tool / 配置全部打桩，只观察 argv 与 run_tool 的 timeout。"""
    calls = []

    async def _fake_run_tool(tool, args=None, timeout=None):
        calls.append({"tool": tool, "args": list(args or []), "timeout": timeout})
        return {"success": True, "returncode": 0, "stdout": "", "stderr": "", "cmd": "ffuf"}

    monkeypatch.setattr(D, "load_tool_config", lambda _n: True)
    monkeypatch.setattr(D, "run_tool", _fake_run_tool)
    monkeypatch.setattr(settings, "common_dirs", ["admin", "api", "backup", "dev", "test"])
    # 2026-11-25 SecLists 接入：隔离仓库本机 thirdparty 字典，钉死 dict_len=5 的预算口径
    monkeypatch.setattr(settings, "seclists_dir", "", raising=False)
    monkeypatch.setattr(settings, "directory_dict_path", None)
    monkeypatch.setattr(settings, "ffuf_concurrency", 10)
    monkeypatch.setattr(settings, "ffuf_rate", 2)
    monkeypatch.setattr(settings, "rps", 2)
    monkeypatch.setenv("VULNCLAW_FFUF_CACHE", "0")   # 旁路缓存，纯看 argv
    return calls


def _probe(concurrency=10, timeout=600):
    return asyncio.run(D.run_ffuf_async(TARGET, concurrency=concurrency, timeout=timeout))


# ---------------------------------------------------------------- argv 契约
def test_argv_uses_dash_t_not_dash_c(capture):
    """核心回归：并发必须走 `-t`；出现 `-c` 即意味着并发失效 + rate 被静默忽略。"""
    _probe()
    args = capture[0]["args"]
    assert "-c" not in args, f"argv 仍含 -c（彩色开关），实际 {args}"
    assert "-t" in args, f"argv 缺 -t（并发），实际 {args}"
    assert args[args.index("-t") + 1] == "10"


def test_rate_flag_emitted_with_positive_value(capture):
    _probe()
    args = capture[0]["args"]
    assert "-rate" in args, f"rate>0 时必须下发 -rate，实际 {args}"
    assert args[args.index("-rate") + 1] == "2"


def test_rate_flag_absent_when_unlimited(capture, monkeypatch):
    """rate=0 表示不限速，此时**不得**下发 `-rate 0`（ffuf 会当成 0 rps 死锁）。"""
    monkeypatch.setattr(settings, "ffuf_rate", 0)
    monkeypatch.setattr(settings, "rps", 0)
    _probe()
    args = capture[0]["args"]
    assert "-rate" not in args, f"不限速时不该有 -rate，实际 {args}"


def test_http_timeout_is_per_request_not_process_budget(capture):
    """`-timeout` 是单请求超时，必须被压到 _FFUF_HTTP_TIMEOUT_MAX，不能跟着进程预算涨。"""
    _probe(timeout=600)
    args = capture[0]["args"]
    assert args[args.index("-timeout") + 1] == str(D._FFUF_HTTP_TIMEOUT_MAX)


# ------------------------------------------------- 容量矛盾：延长进程预算，不抬 rate
def test_process_timeout_covers_dict_len_over_rate():
    """563 条 @2rps ≈ 282s ⇒ 进程预算必须 >= 282s，否则 ffuf 被杀、-o 0B。"""
    pto, est = D._plan_process_timeout(2, 563, 570)
    assert est == pytest.approx(281.5)
    assert pto >= 282, f"进程预算 {pto}s 装不下 {est:.0f}s 的字典"
    assert pto <= 570, f"进程预算 {pto}s 越过了调用方硬顶（会与外层 wait_for 抢跑）"


def test_process_timeout_never_exceeds_caller_budget():
    pto, _est = D._plan_process_timeout(2, 563, 120)
    assert pto == 120


def test_run_tool_gets_process_budget(capture):
    """5 条 @2rps=2.5s ⇒ 预算收紧到 2.5*1.25+30=34s（早退，不必空耗 600s）。"""
    _probe(timeout=600)
    assert capture[0]["timeout"] == 34


def test_unlimited_rate_keeps_budget():
    assert D._plan_process_timeout(0, 563, 570) == (570, 0.0)


# ------------------------------------------------------------ 速率治理铁律
def test_public_target_never_escalated():
    """对公网目标抬 rate = 放大爆破流量；必须原值返回。"""
    assert D._adapt_rate_to_timeout(2, 100000, 60, PUBLIC) == 2


def test_local_escalation_has_hard_ceiling():
    """本地自适应也必须有硬顶，不能凭字典长度算出几千 rps。"""
    assert D._adapt_rate_to_timeout(2, 100000, 60, TARGET) == D._FFUF_LOCAL_RATE_CEILING


def test_local_escalation_never_lowers_rate():
    """自适应只允许**抬高**（缓解容量），绝不能把调用方的 rate 压低。"""
    assert D._adapt_rate_to_timeout(500, 10, 60, TARGET) == 500
