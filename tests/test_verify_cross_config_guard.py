# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：交叉验证超时/Token 预算必须放宽到 60s/2048，且兜底必须标 insufficient_evidence。

## 事故（2026-11-05，glm 思考耗尽三连根因）

- `verify_cross_timeout_s` 原 20s：单票含 400 截断调用 + 2048 重试两次串行
  HTTP 需 35-70s ⇒ 闸先掐死 ⇒ 交叉验证整体超时。
- `verify_cross_max_tokens` 原缺失（上游 core.py 默认 400）：对推理模型必截断
  ⇒ 思考耗尽、票全废。2048 是 `_reasoning_retry_cap` 实测稳定档。
- 总闸超时兜底返回值若缺 `"insufficient_evidence": True` ⇒ 上游
  （phases_verify.py:2725 读 `ai_result.get("insufficient_evidence")`）
  会把"总闸超时没验成"读成"AI 判定为误报"——infra 抖动变成误报结论。

## 判据分层

- **①配置值**：真读 Settings 单例的数值（`float>=60` / `int>=2048`）——
  字段被回滚成 20/400 时直接红，比 grep 注释强。
- **②接线**：静态断言 phases_verify.py 真读这两个配置 + 总闸 `max(60.0, …)`
  结构 + 兜底返回值含 insufficient_evidence 键。
  静态层只防"配置改了但消费点没接"这一形态；数值回滚由①拦截。

零外网依赖：本地 Settings 实例 + 源码静态断言。
"""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SETTINGS_PY = REPO_ROOT / "src" / "vulnclaw" / "config" / "settings.py"
VERIFY_PY = REPO_ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_verify.py"


# ---------------------------------------------------------------------------
# ① 配置值：真读 Settings（照抄 test_chain_planner.py 的口径）
# ---------------------------------------------------------------------------
def test_verify_cross_timeout_at_least_60s():
    """`verify_cross_timeout_s` 必须 >= 60。

    事故：20s 闸掐死 400 截断调用 + 2048 重试的串行 HTTP（35-70s）⇒ 交叉验证
    整体超时。回滚成 20 ⇒ 本条红。
    """
    from vulnclaw.config.settings import Settings

    val = float(Settings().verify_cross_timeout_s)
    assert val >= 60.0, (
        f"verify_cross_timeout_s={val} < 60 ⇒ 20s 闸掐死 400 截断 + 2048 重试"
        " 的串行 HTTP（35-70s），交叉验证整体超时事故复发"
    )


def test_verify_cross_max_tokens_at_least_2048():
    """`verify_cross_max_tokens` 必须 >= 2048。

    事故：默认 400 对推理模型必截断 ⇒ 思考耗尽票全废。2048 是实测稳定档。
    """
    from vulnclaw.config.settings import Settings

    val = int(Settings().verify_cross_max_tokens)
    assert val >= 2048, (
        f"verify_cross_max_tokens={val} < 2048 ⇒ 推理模型思考被截断、票全废"
        "（glm 思考耗尽事故复发）"
    )


def test_settings_source_declares_both_fields_with_aliases():
    """字段声明本身必须在源码里（含 alias）——防「字段被删、getattr 静默炸」。"""
    src = SETTINGS_PY.read_text(encoding="utf-8")
    assert 'verify_cross_timeout_s' in src and 'VERIFY_CROSS_TIMEOUT_S' in src, (
        "verify_cross_timeout_s 字段/别名丢了 ⇒ 消费点 getattr 会静默失败"
    )
    assert 'verify_cross_max_tokens' in src and 'VERIFY_CROSS_MAX_TOKENS' in src, (
        "verify_cross_max_tokens 字段/别名丢了 ⇒ max_tokens 回落默认 400 截断"
    )


# ---------------------------------------------------------------------------
# ② 接线：phases_verify.py 消费点 + 总闸 + 兜底
# ---------------------------------------------------------------------------
def test_phases_verify_reads_max_tokens_from_settings():
    """`max_tokens=settings.verify_cross_max_tokens` 必须在消费点（core.py 调用处）。"""
    src = VERIFY_PY.read_text(encoding="utf-8")
    assert "settings.verify_cross_max_tokens" in src, (
        "交叉验证票调用没接 verify_cross_max_tokens ⇒ 回落默认 400 ⇒ 思考截断复发"
    )


def test_phases_verify_total_gate_floors_at_60s():
    """总闸 `timeout=max(60.0, float(_VERIFY_CROSS_TIMEOUT) + 15.0)` 结构必须在。"""
    src = VERIFY_PY.read_text(encoding="utf-8")
    assert "max(60.0, float(" in src, (
        "总闸 max(60.0, …) 地板丢了 ⇒ 单票时限被改成低于总闸的值时总闸先掐死"
    )
    assert "_VERIFY_CROSS_TIMEOUT = settings.verify_cross_timeout_s" in src, (
        "总闸没从 settings 读 verify_cross_timeout_s ⇒ 放宽配置对总闸不生效"
    )


def test_timeout_fallback_marks_insufficient_evidence():
    """总闸超时/异常兜底返回值必须带 `"insufficient_evidence": True`。

    事故：缺键 ⇒ 上游 :2725 把"没验成"读成"AI 判定为误报"——infra 抖动变结论。
    """
    src = VERIFY_PY.read_text(encoding="utf-8")
    assert '"insufficient_evidence": True' in src, (
        "兜底返回值缺 insufficient_evidence 键 ⇒ 上游把 infra 抖动读成"
        "「AI 判定为误报」，误报被坐实"
    )
