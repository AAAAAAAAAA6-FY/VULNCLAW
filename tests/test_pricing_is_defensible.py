# -*- coding: utf-8 -*-
"""定价表守卫 —— 价格必须「算得过来」，且权益表不得卖不存在的能力。

## 病灶（2026-10-27 实测）

README 原来的定价是：

    轻量版 ¥30/年 · 专业版 ¥99/年 · 商业版 ¥199/年（不限人数）

三个问题，一个比一个硬：

1. **数学不成立**：¥199/年要做到 ¥100 万收入需要 5,024 个付费客户；
2. **负毛利**：¥199 连一封技术支持邮件的成本都覆盖不了；
3. **信号错**：同一页自己写着「Burp Pro ≈ $449/人/年」当锚点，
   然后定 ¥199 **不限人数** —— 这是在告诉市场"这东西不值钱"。

另外权益表里还挂着 **Burp Montoya Bridge**，而 Burp 集成已**整体移除**
（`ai/burp.py` 已删除，recon/extras/orchestrator 的 Burp 调用点全部清除）
⇒ 权益表在卖一个跑不起来的能力。

## 本守卫钉住

1. 价格档位**不得**回落到「两位数/年 + 不限人数」这种负毛利组合；
2. 权益表里出现的每个「产品能力」，在代码里必须有对应实现（黑名单式检查）；
3. 定价必须给出**可核对的锚点**（对标产品的真实价位），不能只写数字。

## RED 对照

把定价改回 `¥ 199 / 年   不限人数` ⇒ 第 1 条红。
"""
from __future__ import annotations

import os
import re

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_README = os.path.join(_ROOT, "README.md")

#: 已知跑不起来 / 已移除的能力 —— 不得出现在权益表里当卖点。
#: 每条都要有"为什么"：不是"看起来没用"，而是"代码里没有实现或已降级"。
_REMOVED_CAPABILITIES = {
    "Burp Montoya Bridge": (
        "Burp 融合已移除：recon 的 _fetch_from_burp / _get_collaborator_domain / "
        "orchestrator 的 _check_collaborator_callback 三个函数在整仓**不存在**，"
        "调用点已如实降级为 debug 跳过（见 phases_recon.py 文件末说明）"
    ),
}

#: 价格下限：任何「按年、不限席位」的档位都不得低于这个数（元）。
#: 依据：一次技术支持工单的人力成本量级。低于它 = 卖一单亏一单。
_MIN_UNLIMITED_SEAT_PRICE_CNY = 10000


def _read():
    with open(_README, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def test_no_negative_margin_pricing():
    """不得出现「低价 + 不限人数」的负毛利组合。

    RED 控制：写回 `¥ 199 / 年   不限人数` ⇒ 本测试红。
    """
    text = _read()
    # 找形如 `¥ <数字> / 年 ... 不限` 的同一行
    offenders = []
    for ln in text.splitlines():
        if "不限" not in ln:
            continue
        m = re.search(r"¥\s*([\d,]+)", ln)
        if not m:
            continue
        price = int(m.group(1).replace(",", ""))
        if price < _MIN_UNLIMITED_SEAT_PRICE_CNY:
            offenders.append((price, ln.strip()))
    assert not offenders, (
        f"出现「低价 + 不限人数」档位（下限 {_MIN_UNLIMITED_SEAT_PRICE_CNY} 元/年）：\n"
        + "\n".join(f"  ¥{p}  {ln}" for p, ln in offenders)
        + "\n低价不限席位 = 负毛利：卖得越多亏得越多，且向市场发出'不值钱'的信号。")


def test_removed_capabilities_not_sold_in_pricing_table():
    """已移除的能力不得出现在权益表里当卖点。

    RED 控制：在权益表里加回 `Burp Montoya Bridge` 一行 ⇒ 本测试红。
    """
    text = _read()
    # 只看「授权包含权益」那一节，避免误伤正文里的历史说明
    marker = "### 授权包含权益"
    if marker not in text:
        return
    section = text.split(marker, 1)[1]
    # 权益表到下一个 `###` 或 `##` 为止
    section = re.split(r"\n#{2,3}\s", section, maxsplit=1)[0]
    for cap, why in _REMOVED_CAPABILITIES.items():
        assert cap not in section, (
            f"权益表仍在卖已移除的能力 `{cap}`。\n原因：{why}\n"
            f"要么把它从权益表删掉，要么先把能力真的实现出来。")


def test_pricing_has_a_verifiable_anchor():
    """定价必须给出可核对的对标锚点（不能只写数字）。"""
    text = _read()
    marker = "### 授权包含权益"
    if marker not in text:
        return
    tail = text.split(marker, 1)[1]
    # 锚点通常写在定价节末尾的引用块里
    has_anchor = ("参考锚点" in tail or "对标" in tail) and (
        "Burp" in tail or "Snyk" in tail or "Semgrep" in tail)
    assert has_anchor, (
        "定价节缺少可核对的对标锚点（如 Burp Pro / Snyk / Semgrep 的真实价位）。"
        "没有锚点的定价无法判断贵还是便宜，也无法对外解释。")
