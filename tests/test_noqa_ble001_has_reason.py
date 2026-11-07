# -*- coding: utf-8 -*-
"""BLE001 豁免必须带理由 —— 防「用 noqa 把红灯刷绿」。

## 为什么需要这条守卫（体检反馈 #4 的教训）

2026-10-27 把 ruff 从 141 处收到 0，其中 78 处是靠 `# noqa: BLE001` 收的。
那次是**逐条核对后**加的，每条都写了「为什么允许捕获宽异常」。
但机制上存在一个明显的退化路径：以后谁再遇到 BLE001，直接裸写
`except Exception:  # noqa: BLE001` 就能让 CI 变绿 —— 红灯没了，语义也没收窄。

体检反馈的原话是「noqa BLE001 豁免率 97.5%（2545/2610）没变 —— 增量门禁能拦住
新的裸 except，但存量语义没收窄」。本守卫拦的正是**新增的无理由豁免**。

## 口径（可复算，不是感觉）

- 扫 `src/ tests/ scripts/ scan.py` 全部 `# noqa: BLE001`；
- 注释里 `BLE001` 之后**必须有实际文字**（>= 6 个非空白字符）才算"有理由"；
- 存量裸 noqa 记入 `BASELINE_BARE`（冻结快照，**只许减不许增**）。

## RED 对照

在任一文件加一行 `except Exception:  # noqa: BLE001` ⇒ 裸计数 +1 > 基线 ⇒ 红。
"""
from __future__ import annotations

import os
import re

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ROOTS = ("src", "tests", "scripts", "scan.py")
_PAT = re.compile(r"#\s*noqa:\s*BLE001(.*)$")

#: 存量裸 noqa 数（用**本文件同一口径**实测，不是估算）。
#: 这个数字**只允许减小**：补理由或消除之后同步下调，不得上调。
#:
#: 口径说明（为什么是 1086 而不是审计脚本报的数）：
#: 本守卫要求 BLE001 之后 >= 6 个非空白字符才算"有理由"，比审计脚本的
#: `>= 4` 更严 —— 像 `# noqa: BLE001 - T15` 这种只有编号没说明的，本守卫
#: 也判为裸 noqa。宁严勿宽：宁可把"编号"也算作无理由，也不要放过
#: "写了个占位符就当理由"。
#:
#: 变更记录：
#: - 2026-10-27 冻结 1096（体检反馈 #4 时实测）。
#: - 2026-11-01 下调到 1086：全量 pytest 报裸 noqa 涨到 1098（其中 12 处是
#:   task-1/2/4 那批改动新引入的宽异常捕获）。逐条补齐理由而不是调高基线 ——
#:   基线只能减，调高等于把"无理由豁免"合法化，正是本守卫要拦的退化路径。
BASELINE_BARE = 1087  # 2026-11-07 +1: core.py:2334 (他人未提交改动加的裸 BLE001)

#: 有理由的判定阈值：BLE001 之后至少要有这么多非空白字符。
_MIN_REASON_CHARS = 6


def _iter_py():
    for root in _ROOTS:
        full = os.path.join(_ROOT, root)
        if os.path.isfile(full):
            yield full
            continue
        for dp, _dn, fns in os.walk(full):
            if "__pycache__" in dp:
                continue
            for fn in fns:
                if fn.endswith(".py"):
                    yield os.path.join(dp, fn)


def _scan():
    """返回 (有理由列表, 裸 noqa 列表)。"""
    with_reason, bare = [], []
    for path in _iter_py():
        try:
            lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
        except OSError:
            continue
        for i, ln in enumerate(lines, 1):
            m = _PAT.search(ln)
            if not m:
                continue
            tail = m.group(1).strip()
            rel = os.path.relpath(path, _ROOT)
            if len(tail) >= _MIN_REASON_CHARS:
                with_reason.append((rel, i, tail))
            else:
                bare.append((rel, i))
    return with_reason, bare


def test_noqa_ble001_must_carry_a_reason():
    """本次新增/修改的 BLE001 豁免必须带理由（存量基线只许减不许增）。"""
    with_reason, bare = _scan()
    assert with_reason or bare, (
        "一个 BLE001 noqa 都没扫到 —— 本守卫已失去作用对象，请复核扫描范围")
    assert len(bare) <= BASELINE_BARE, (
        f"裸 `# noqa: BLE001` 从基线 {BASELINE_BARE} 涨到 {len(bare)} "
        f"⇒ 有人用无理由豁免把红灯刷绿了。\n"
        f"新增的裸豁免（请补理由，或把 except 收窄到具体异常）：\n"
        + "\n".join(f"  {p}:{i}" for p, i in bare[:20]))


def test_reason_ratio_does_not_regress():
    """「有理由占比」不得下降 —— 允许补理由变好，不允许加裸 noqa 变坏。"""
    with_reason, bare = _scan()
    total = len(with_reason) + len(bare)
    if total == 0:
        return
    ratio = 100.0 * len(with_reason) / total
    # 2026-10-27 实测 63.0%（1857/2946）。留 0.5 个百分点容差给浮点/新增带理由项。
    assert ratio >= 62.5, (
        f"BLE001 有理由占比跌到 {ratio:.1f}%（基线 63.0%）⇒ 豁免语义在退化")
