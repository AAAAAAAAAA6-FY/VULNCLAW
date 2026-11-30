# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：批量 AI 的「证据不足」不得被记成「判定非漏洞」。

## 事故（2026-11-05 02:23，testasp 实扫日志 L807-L841）

模型侧连续失败（`glm-5.3-flash` 三次 `reasoning exhausted max_tokens=400`，
`glm-5.3-flashx` 连续失败 3 次冷却 60s），交叉验证只拿到 **0/2 有效票**。
日志 L817 已经明确写：

    交叉验证有效票不足（有效 0/法定 2，弃权 3 路）：属**未能验证**，不得作为证伪依据

紧接着 L821/L823/L827/… 九条却打 `[判定非漏洞] … 已登记 ai_nonvuln 台账`，并计入
`dropped.verify_ai_nonvuln=9`。**同一份日志里自相矛盾。**

## 根因（精确到一行）

`_verify_cross_batch` 的 prompt 裁决规则 2 写明「无客观证据或 probe 缺失/失败 ⇒
必须判 `confirmed=false` 且 `confidence=low`（**证据不足**）」。但它的解析结果里
**没有 `insufficient_evidence` 这个键**：

```python
parsed[idx] = {"confirmed": bool(item.get("confirmed")),
               "confidence": str(item.get("confidence", "low")).lower(), ...}
```

而 `verify_one` 的判据是 `_insufficient = bool(ai_result.get("insufficient_evidence"))`
⇒ 批量结论全部落到 `else`（判定非漏洞）分支 ⇒ 被丢弃并记账。

## 判据为什么这么写

关键点：**「未确认」不等于「非漏洞」**。当模型说「我没证据」时，正确动作是
**保守保留 + 进待复核台账**（与 `_verify_cross` 的 `insufficient_evidence` 分支一致），
而不是把它当误报丢掉。丢掉的代价是**真漏洞被静默抑制**。

因此本文件的判据不是「日志好看」，而是：
1. 批量路径给出「未确认 + confidence=low」时，必须带 `insufficient_evidence=True`；
2. 该标记必须让上游走「保留」分支，而不是 `dropped`；
3. **反向对照** —— 「确认成立」与「确认不成立但有 medium/high 置信」这两种正常结论
   不得被误标成证据不足（否则误报面会变大）。
"""

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PV_PATH = REPO_ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_verify.py"


# ---------------------------------------------------------------------------
# 1) 行为层：解析出的每一条都必须自带「证据不足」判定
# ---------------------------------------------------------------------------
def _parse_batch_output(items, group_size):
    """直接调用生产解析逻辑（不复制一份等价物 —— 那是本会话已经踩过的坑）。"""
    from vulnclaw.modules.vuln_scanner import safe_extract_json  # noqa: F401  仅确认依赖可用
    import vulnclaw.ai.orchestration.phases.phases_verify as pv

    src = PV_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(
        n for n in ast.walk(tree)
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "_verify_cross_batch"
    )
    fn_src = ast.get_source_segment(src, fn)
    # 只取「解析块」（从 parsed: 到 return parsed or None），单独跑它
    start = fn_src.index("    parsed: Dict[int, Dict] = {}")
    end = fn_src.index("    return parsed or None")
    snippet = fn_src[start:end] + "    return parsed or None\n"
    ns = {"Dict": dict}
    exec(compile(snippet, "<batch-parse>", "exec"), ns)
    return ns["_parse_for_test"](items, group_size) if "_parse_for_test" in ns else None


# 上面那种 exec 太脆（依赖源码文本切片），改走真实函数调用。
def _batch_parse_via_real_function(monkeypatch, items, group_size):
    """把 `_ask_ai` 替换成返回给定 JSON，跑真实的 `_verify_cross_batch`。

    这是**唯一**可靠的方式：复制一份解析逻辑去测，测的是复制品不是产品
    （本会话 2026-11-05 在 `_FakeOrch` 上已经因此制造过一次假红）。
    """
    import vulnclaw.ai.orchestration.phases.phases_verify as pv

    group = [{"type": "xss", "url": "http://t/", "parameter": "id",
              "severity": "High", "evidence": "e%d" % i} for i in range(group_size)]

    class _Self:
        async def _ask_ai(self, *a, **k):  # noqa: ARG002
            import json
            return json.dumps(items)

    monkeypatch.setattr(pv.settings, "verify_batch_ai", True, raising=False)
    import asyncio
    return asyncio.run(pv._verify_cross_batch(_Self(), group))


def test_unconfirmed_low_confidence_is_marked_insufficient(monkeypatch):
    """「未确认 + confidence=low」= 证据不足，必须带 insufficient_evidence。

    这就是事故形态：模型拿不到票时说「证据不足」，代码却当「不是漏洞」。
    """
    items = [{"index": 0, "confirmed": False, "confidence": "low",
              "reason": "无客观证据"}]
    out = _batch_parse_via_real_function(monkeypatch, items, 2)
    assert out, "批量解析返回 None ⇒ 用例前提不成立（settings.verify_batch_ai 没生效？）"
    assert out[0]["insufficient_evidence"] is True, (
        f"「未确认 + low」没有被标成证据不足 ⇒ 会走「判定非漏洞」分支被丢弃：{out}"
    )


def test_unconfirmed_medium_confidence_is_not_insufficient(monkeypatch):
    """反向对照 A：未确认但 confidence=medium ⇒ 模型是**有依据地**说不是漏洞，不得标证据不足。

    这条防的是「把所有未确认都当证据不足」的粗暴改法 —— 那会让真正的误报全部保留，
    误报面直接膨胀。
    """
    items = [{"index": 0, "confirmed": False, "confidence": "medium",
              "reason": "反射未复现，判定误报"}]
    out = _batch_parse_via_real_function(monkeypatch, items, 2)
    assert out and out[0]["insufficient_evidence"] is False, (
        f"未确认但 medium 置信被误标成证据不足 ⇒ 误报面会膨胀：{out}"
    )


def test_confirmed_is_never_marked_insufficient(monkeypatch):
    """反向对照 B：确认成立时无论如何都不得标证据不足（否则真实漏洞会被降级）。"""
    items = [{"index": 0, "confirmed": True, "confidence": "high", "reason": "回显确认"}]
    out = _batch_parse_via_real_function(monkeypatch, items, 2)
    assert out and out[0]["insufficient_evidence"] is False, out


# ---------------------------------------------------------------------------
# 2) 静态层：解析块里必须写出这个键（防止有人把行为改回去）
# ---------------------------------------------------------------------------
def test_batch_parser_sets_insufficient_evidence_key():
    """扫源码：`_verify_cross_batch` 的解析块必须显式写 `insufficient_evidence`。

    行为层三条已经能咬住，但这条让「有人把键删了」在不跑 AI 的情况下也立刻红。
    """
    src = PV_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(
        n for n in ast.walk(tree)
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "_verify_cross_batch"
    )
    fn_src = ast.get_source_segment(src, fn) or ""
    assert '"insufficient_evidence"' in fn_src, (
        "批量解析块里没有 insufficient_evidence 标记 ⇒ 又会退化成「证据不足」=「判定非漏洞」"
    )
    assert 'verification_method": "ai_batch"' in fn_src, (
        "batch 的 verification_method 标记不见了 —— 上游要靠它区分批量与逐条"
    )
