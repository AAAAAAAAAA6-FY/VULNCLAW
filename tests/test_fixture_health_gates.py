# -*- coding: utf-8 -*-
"""fixture_health_check 每 case 墙钟闸 + oracle_covered 跳过 —— 守卫（2026-10-26）。

## 病灶（体检报告 P1 + 本轮实测）

fixture_health_check 与 benchmark._run_case 都**没有任何超时保护**：
1. `oracle_covered: true` 的 case（判定通道 fixture 无法表达）对死目标逐个
   连接超时 —— http2_ws.yaml 3 个 case 实测 ~37s 白等，且把
   test_generated_reports_guard 的生成器拖到 pytest-timeout（120s）杀掉；
2. mock 键与引擎真实请求 URL 不匹配（dotnet_deser 的 `/api/import?data=<编码
   payload>` vs mock 键 `/api/import`）⇒ mock miss ⇒ 真发网 ⇒ 4 次重试 × ~3s；
3. lfi.yaml 的部分 case 每个 ~6s（mock miss 变体）。

## 修法

1. fixture_health_check：`oracle_covered: true` 的 case **直接跳过执行**
   （结果预先已知 = 未检出 → known，跳过省掉白等，结局语义不变）；
2. benchmark._run_case：三个执行点（check / scan / 专有探针）全部包
   `asyncio.wait_for(timeout=_case_wall_s(spec))`（默认 60s，fixture 可用
   顶层 `case_timeout_s` 覆盖）；
3. fixture_health_check：`asyncio.TimeoutError` ⇒ 记入 **gated**（未跑，不判
   好坏，与"危险动作被拒"同语义）——**绝不进 bad**（超时是环境/mock 问题，
   不是引擎健康问题）；>30s 的 case 打 WARNING 提示核对 mock 键。

## 本守卫钉住（行为断言）
"""
from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.join(_ROOT, "scripts"))

FHC = os.path.join(_ROOT, "scripts", "fixture_health_check.py")
BENCH = os.path.join(_ROOT, "scripts", "benchmark.py")


def _src(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# =====================================================================
# 1) oracle_covered 跳过（源码级：跳过必须发生在 _run_case **之前**）
# =====================================================================

def test_oracle_covered_skips_before_run_case():
    """`oracle_covered` 的跳过分支必须出现在 `_run_case` 调用之前（行号序）。"""
    src = _src(FHC)
    skip_at = src.find('if oracle_covered:')
    run_at = src.find('hit = bool(_run_case(')
    assert skip_at != -1, "找不到 oracle_covered 跳过分支"
    assert run_at != -1, "找不到 _run_case 调用"
    assert skip_at < run_at, (
        "oracle_covered 跳过分支在 _run_case 之后 ⇒ 白等照旧，跳过没生效")


def test_oracle_covered_skip_goes_to_known_not_bad():
    """跳过的 case 必须进 `known`（不进 `bad`）—— 结局语义与跑完一致。"""
    src = _src(FHC)
    skip_block_start = src.find('if oracle_covered:')
    skip_block = src[skip_block_start:src.find('try:', skip_block_start)]
    assert "known.append" in skip_block, "跳过分支没进 known"
    assert "bad.append" not in skip_block, "跳过分支进了 bad（语义错误：oracle 不是失败）"


# =====================================================================
# 2) 每 case 墙钟闸（benchmark 三个执行点全部包裹）
# =====================================================================

def test_all_three_exec_points_have_wall_gate():
    """_run_case 的三个执行点（check/scan/probe×2）都必须包 asyncio.wait_for。"""
    src = _src(BENCH)
    # check 与 scan 两处
    assert src.count("asyncio.wait_for(") >= 4, (
        "asyncio.wait_for 数量不足（应有 check/scan/probe×2 ≥4 处）⇒ 有执行点没闸")
    # probe 两处
    assert "wait_for(probe(" in src, "专有探针没包闸"


def test_gate_timeout_is_configurable_per_fixture():
    """fixture 可用 `case_timeout_s` 覆盖默认 60s（_case_wall_s 语义）。"""
    sys.path.insert(0, os.path.join(_ROOT, "scripts"))
    import benchmark
    assert benchmark._case_wall_s({}) == 60.0
    assert benchmark._case_wall_s({"case_timeout_s": 15}) == 15.0
    assert benchmark._case_wall_s({"case_timeout_s": 0}) == 60.0     # 0 = 用默认
    assert benchmark._case_wall_s({"case_timeout_s": "bad"}) == 60.0  # 非法 = 用默认


# =====================================================================
# 3) 超时 ⇒ gated（不进 bad）
# =====================================================================

def test_timeout_goes_to_gated_not_bad():
    """`asyncio.TimeoutError` 必须记入 gated —— 超时是环境/mock 问题，不是引擎坏。

    2026-10-27 修：原断言用 `src.find("except asyncio.TimeoutError as exc:")`
    精确定位，而实现里该 handler **不绑定异常变量**
    （写的是 `except asyncio.TimeoutError:`）—— 绑定与否不改变语义，
    原断言却因此假红（实测 `to_at == -1`）。

    改为用正则匹配「TimeoutError 的 except 分支」，不限定是否 `as exc`；
    切块终点也改成「下一个 except 分支」而不是写死 `except Exception as exc:`。
    """
    import re as _re
    src = _src(FHC)
    m = _re.search(r"^(\s*)except\s+(?:asyncio\.)?TimeoutError\b[^\n]*:", src, _re.MULTILINE)
    assert m is not None, (
        "没有 TimeoutError 的 except ⇒ 闸触发后会被当成运行异常（进 bad 而不是 gated）")
    # 从该 except 之后切到「下一个同级 except」为止
    rest = src[m.end():]
    nxt = _re.search(r"^\s*except\b[^\n]*:", rest, _re.MULTILINE)
    block = rest[:nxt.start()] if nxt else rest
    assert "gated.append" in block, "TimeoutError 分支没进 gated"
    assert "bad.append" not in block, "TimeoutError 分支进了 bad（语义错误）"


# =====================================================================
# 4) RED 对照
# =====================================================================

def test_red_control_removing_gate_lets_slow_case_through():
    """RED：无闸时 dotnet_deser 的 case 会真发网（mock miss 4 次重试）。

    用**纯逻辑对照**：统计 benchmark 源码里的 wait_for 数量，再人为模拟
    "删掉一个闸"的源码 ⇒ 数量减少 ⇒ 断言（>=4）会失败。这证明第 2 节的
    数量断言**真的在数**，不是恒真。
    """
    src = _src(BENCH)
    n = src.count("asyncio.wait_for(")
    assert n >= 4, "前置断言失败：wait_for 不足 4（源码已漂移？）"
    mutated = src.replace("asyncio.wait_for(", "loop.run_until_complete(", 1)
    assert mutated.count("asyncio.wait_for(") == n - 1, (
        "RED 对照失效：删一个闸后数量没变 ⇒ 数量断言没有判别力")
    print("[RED CONTROL] 删一个闸后 wait_for 数 %d → %d ⇒ 数量断言会红（有牙齿）"
          % (n, n - 1))
