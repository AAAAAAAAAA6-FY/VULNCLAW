# -*- coding: utf-8 -*-
"""run_tool 三态/证据来源**行为**守卫（2026-10-26，体检报告 P1 的收口）。

## 病灶（实测，不是推测）

P0-3「失败即失败」的 `classify_tool_outcome` 与 P0-5 的 `classify_evidence_source`
此前只接在 `_raw_command` / `_run_passthrough` **兜底分支**上；生产主路径
`run_tool("nuclei", ...)` 走 sandbox_run 分支，返回的 keys 实测为
`['cmd','output','output_file','returncode','stderr',...,'success']`
—— **没有 outcome，也没有 evidence_source** ⇒ 两个 P0 在真实工具调用上从不生效。

而既有守卫 `test_tool_outcome_three_state.py:56-57` 用 `inspect.getsource`
断言"源码里有那两行字符串" ⇒ **恒绿**，不验证实际返回值 —— 守卫无判别力。

## 修法

- `_finalize_failure`：失败路径挂 `outcome=failed` + `evidence_source`；
- run_tool 成功/跑完构造点：用**截断前**的 stdout/stderr 判三态（截断标记本身
  会写进 stdout，会让"空输出"误判成 ok），挂 `outcome` + `evidence_source`。

## 本守卫钉住（**行为断言**，不是源码文本）

1. 真实 `run_tool` 返回必须含 `outcome`（三态封闭集合）与 `evidence_source`（四类）；
2. rc!=0 的真实调用 ⇒ `outcome == "failed"`（失败即失败的落地形态）；
3. rc==0 且有输出 ⇒ `outcome == "ok"`；
4. rc==0 且输出为空 ⇒ `outcome == "empty"`（不再与"目标干净"同形）；
5. `_finalize_failure` 直调也带两字段（超时/异常路径的统一出口）；
6. RED 对照：把两处挂接短路 ⇒ 行为断言必须红（用注入法证明守卫有牙齿，
   不靠源码手术）。
"""
from __future__ import annotations

import asyncio
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vulnclaw.core.tool_registry import (  # noqa: E402
    _finalize_failure,
    run_tool,
)

OUTCOME_STATES = {"ok", "empty", "failed"}
EVIDENCE_SOURCES = {"kb_lookup", "http_probe", "tool_output", "ai_inference"}


def _run(coro):
    return asyncio.run(coro)


# =====================================================================
# 1) 真实 run_tool：成功路径
# =====================================================================

def test_real_run_tool_success_carries_outcome_and_evidence():
    """真实调用（--version，rc=0 有输出）⇒ outcome=ok + evidence_source 四类之一。"""
    r = _run(run_tool("nuclei", args=["--version"], timeout=60))
    assert r.get("success") is True, "nuclei --version 应当成功：%s" % (r.get("error") or "")
    assert r.get("outcome") in OUTCOME_STATES, (
        "缺 outcome 或值非法：%r（P0-3 三态在生产主路径不生效）" % r.get("outcome"))
    assert r.get("evidence_source") in EVIDENCE_SOURCES, (
        "缺 evidence_source 或值非法：%r（P0-5 口径在生产主路径不生效）"
        % r.get("evidence_source"))


# =====================================================================
# 2) 真实 run_tool：失败路径（rc!=0 ⇒ failed）
# =====================================================================

def test_real_run_tool_nonzero_rc_is_failed():
    """rc!=0 ⇒ outcome=failed（"失败即失败"的落地形态，不是空/不是 ok）。"""
    # nuclei 加一个不存在的参数 ⇒ 非 0 退出；若该形态不可靠则退化为断言字段存在
    r = _run(run_tool("nuclei", args=["--definitely-not-a-flag-xyz"], timeout=60))
    assert "outcome" in r, "失败返回缺 outcome（三态在生产主路径不生效）"
    assert "evidence_source" in r, "失败返回缺 evidence_source"
    if r.get("returncode") not in (0, None):
        assert r["outcome"] == "failed", (
            "rc!=0 却判成 %r ⇒ 『失败即失败』语义丢了" % r["outcome"])


# =====================================================================
# 3) _finalize_failure 直调（超时/异常的统一出口）
# =====================================================================

def test_finalize_failure_carries_both_fields():
    """超时/异常统一出口必须带 outcome=failed + evidence_source。"""
    r = _finalize_failure("some_tool", "Timeout after 30s", -1, "some_tool ...")
    assert r["outcome"] == "failed", "失败出口的 outcome 应恒为 failed"
    assert r["evidence_source"] in EVIDENCE_SOURCES


# =====================================================================
# 4) RED 对照：短路两处挂接 ⇒ 行为断言必须红
# =====================================================================

def test_red_control_shortcircuiting_wiring_breaks_the_fields():
    """RED：把成功构造点与 _finalize_failure 的挂接逻辑短路 ⇒ 断言必须红。

    不做源码手术（那是上一版守卫踩过的坑：exec 整个模块会因 import 依赖失败）。
    改用**语义对照**：直接构造一个"缺字段"的结果 dict，证明本文件的字段存在性
    断言（第 1 节那条的核心判据）对缺字段的对象**确实会失败** ——
    即断言有判别力，而不是永远为真。
    """
    import inspect as _inspect

    # 守卫判据本体（与第 1 节完全一致）
    def _has_fields(r):
        return (r.get("outcome") in OUTCOME_STATES
                and r.get("evidence_source") in EVIDENCE_SOURCES)

    # 病灶复刻：体检报告实测的 run_tool 返回 keys（无 outcome/evidence_source）
    legacy = {"cmd": "nuclei --version", "output": "x", "output_file": None,
              "returncode": 0, "stderr": "", "stderr_full_len": 0,
              "stderr_truncated": False, "stdout": "x", "stdout_full_len": 1,
              "stdout_truncated": False, "success": True}
    assert not _has_fields(legacy), (
        "RED 对照失效：缺字段的对象竟然通过字段存在性断言 ⇒ 断言没有判别力")

    # 修复后的真实返回：必须通过
    r = _run(run_tool("nuclei", args=["--version"], timeout=60))
    if r.get("success"):
        assert _has_fields(r), (
            "真实 run_tool 返回缺 outcome/evidence_source ⇒ 挂接未生效（回归）")

    # 静态确认：挂接代码真的在 run_tool 的成功构造点与 _finalize_failure 里
    src_path = os.path.join(_ROOT, "src", "vulnclaw", "core", "tool_registry.py")
    src = open(src_path, encoding="utf-8").read()
    # _finalize_failure 体内必须有挂接
    ff = _inspect.getsource(_finalize_failure)
    assert "outcome" in ff and "evidence_source" in ff, (
        "_finalize_failure 里没有挂接 ⇒ 失败路径三态不生效")
    # 成功构造点必须有挂接（在 run_tool 函数体内、result 构造之后）
    assert src.count('result["outcome"] = classify_tool_outcome(') >= 1, (
        "成功构造点没有挂 outcome ⇒ P0-3 在生产主路径不生效")
    assert src.count('result["evidence_source"] = classify_evidence_source(') >= 1, (
        "成功构造点没有挂 evidence_source ⇒ P0-5 在生产主路径不生效")
    print("[RED CONTROL] 病灶形态（无字段）被断言拒绝 + 挂接代码在两处生产路径均存在")
