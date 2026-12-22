# -*- coding: utf-8 -*-
"""ownership 行号防漂移守卫（P2-2，2026-12-01）。

背景（audit-code ④-2 / ④-3）：
`capability_ownership.yaml` 与 `handoff.py` 的注释/docstring 里内嵌了
「文件.py:行号」格式的证据锚点，但一直没有机制防止行号漂移 ——
recon.py 的 handler 注册点实际已从 :782 / :2109 漂到 :685 / :2040，
两张表仍引用旧行号，读者按图索骥会拿到完全无关的代码。

本守卫把锚点变成**机械可验证**的东西：

1. ownership 表内引用的 `文件.py:行号` 锚点（抽 3+ 个）——
   验证目标文件「当前行 ±5 行」窗口内仍含原语义关键词；
2. handoff.py docstring 内引用的锚点同验；
3. 兜底网：两个文件里出现的**所有** file:line 引用都必须登记进本文件
   （新引用不登记即红；登记表锚点从源文件消失也红 —— 守卫网不可绕过）；
4. tool_directory.yaml 的 amass entry 必须保留显式 declared_not_wired 标注
   （P2-2：实测本机跑不出可解析结果，保留 entry 作历史记录，显式声明不接线），
   且 tool_directory.yaml 全文 yaml.safe_load 必须通过。

漂移即红，且失败信息打印**实际行号**作修复指引 —— 不是笼统 fail。

维护约定：源码行号变动后，跑本测试拿指引，更新 _OWNERSHIP_ANCHORS /
_HANDOFF_ANCHORS 里的行号即可；关键词选**该行特有**的语义词，别选泛词。
"""
from __future__ import annotations

import os
import re

import yaml

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")

_OWNERSHIP = os.path.join(_SRC, "vulnclaw", "core", "data", "capability_ownership.yaml")
_HANDOFF = os.path.join(_SRC, "vulnclaw", "ai", "orchestration", "handoff.py")
_TOOLDIR = os.path.join(_SRC, "vulnclaw", "core", "data", "tool_directory.yaml")

_WINDOW = 5  # ±5 行容差：行号小漂移放行，语义漂移必红

# 被引用文件名 -> 真实路径（引用写法可能是 `recon.py:NNN` 或 `ai/core.py:NNN`）
_FILE_MAP = {
    "recon.py": os.path.join(_SRC, "vulnclaw", "modules", "recon.py"),
    "core.py": os.path.join(_SRC, "vulnclaw", "ai", "core.py"),
    "phases_report.py": os.path.join(
        _SRC, "vulnclaw", "ai", "orchestration", "phases", "phases_report.py"
    ),
}

_REF_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*\.py):(\d+)")

# 登记表：锚点 = (引用文件名, 期望行号, 语义关键词, 出处说明)
_OWNERSHIP_ANCHORS = [
    ("recon.py", 685, "httpx", "ownership.yaml 注释表 liveness 注册点"),
    ("recon.py", 2107, "register_handler", "ownership.yaml 注释表 port_scan 注册点"),
    ("recon.py", 685, "httpx", "ownership.yaml liveness.reason"),
    ("recon.py", 2107, "register_handler", "ownership.yaml port_scan.reason"),
]
_HANDOFF_ANCHORS = [
    ("phases_report.py", 458, "_gate_build_entry",
     "handoff.py docstring _pending_review 台账落盘点"),
    ("core.py", 3056, "add_review_clue",
     "handoff.py docstring review_clues 采集点"),
]


def _read_lines(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()


def _check_anchor(anchor, out):
    """校验单个锚点；失败原因（含修复指引）追加进 out。"""
    fname, line_no, keyword, origin = anchor
    target = _FILE_MAP.get(fname)
    if target is None or not os.path.exists(target):
        out.append(
            f"[锚点 {origin}] 被引用文件 {fname} 不在 _FILE_MAP 或磁盘缺失"
            " → 请补登记映射"
        )
        return
    lines = _read_lines(target)
    lo, hi = max(1, line_no - _WINDOW), min(len(lines), line_no + _WINDOW)
    window_text = "\n".join(lines[lo - 1:hi])
    if keyword in window_text:
        return
    hits = [i + 1 for i, t in enumerate(lines) if keyword in t]
    nearest = min(hits, key=lambda n: abs(n - line_no)) if hits else None
    out.append(
        f"[锚点 {origin}] {fname}:{line_no} ±{_WINDOW} 行窗口内找不到"
        f"关键词「{keyword}」→ 行号已漂移。\n"
        f"    修复指引：关键词现在位于 {fname}:{nearest}"
        f"（把引用行号改为 {nearest}），"
        "并同步更新 tests/test_ownership_freshness.py 登记表。"
    )


def test_ownership_yaml_anchors_fresh():
    """① capability_ownership.yaml 引用的 file:line 锚点 ±5 行内仍含原语义关键词。"""
    assert os.path.exists(_OWNERSHIP)
    out = []
    for anchor in _OWNERSHIP_ANCHORS:
        _check_anchor(anchor, out)
    assert not out, "ownership 表行号锚点漂移（修复指引如下）:\n" + "\n".join(out)


def test_handoff_docstring_anchors_fresh():
    """② handoff.py docstring 引用的 file:line 锚点同验。"""
    assert os.path.exists(_HANDOFF)
    out = []
    for anchor in _HANDOFF_ANCHORS:
        _check_anchor(anchor, out)
    assert not out, "handoff.py 行号锚点漂移（修复指引如下）:\n" + "\n".join(out)


def test_no_untracked_or_stale_refs():
    """③ 兜底网：源文件里所有 file:line 引用必须已登记，登记表条目必须仍被引用。"""
    plans = [
        ("capability_ownership.yaml", _OWNERSHIP,
         {(f, n) for f, n, _, _ in _OWNERSHIP_ANCHORS}),
        ("handoff.py", _HANDOFF,
         {(f, n) for f, n, _, _ in _HANDOFF_ANCHORS}),
    ]
    problems = []
    for label, path, known in plans:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        found = {(m.group(1), int(m.group(2))) for m in _REF_RE.finditer(text)}
        for ref in sorted(found - known):
            problems.append(
                f"{label}: 出现未登记的 file:line 引用 {ref[0]}:{ref[1]}"
                " → 请在 tests/test_ownership_freshness.py 登记后重跑"
            )
        for ref in sorted(known - found):
            problems.append(
                f"{label}: 登记表锚点 {ref[0]}:{ref[1]} 已从源文件消失"
                " → 若为有意删除请同步移除登记条目，否则恢复引用"
            )
    assert not problems, "锚点登记表与源文件不一致:\n" + "\n".join(problems)


def test_tool_directory_amass_declared_not_wired_and_yaml_loads():
    """④ amass entry 保留显式 declared_not_wired 标注；tool_directory.yaml 可 safe_load。"""
    with open(_TOOLDIR, encoding="utf-8") as fh:
        raw = fh.read()
    data = yaml.safe_load(raw)  # 结构坏了这里直接炸
    assert isinstance(data, dict)
    m = re.search(r"(?m)^  amass:.*?(?=^  \S|\Z)", raw, re.S)
    assert m, "tool_directory.yaml 里找不到 amass entry"
    block = m.group(0)
    assert "declared_not_wired" in block, (
        "amass entry 缺少显式 declared_not_wired 标注（P2-2 标注被回退？）"
    )
    assert "历史记录" in block and "不接线" in block, (
        "amass entry 标注缺「保留 entry 作历史记录 / 显式声明不接线」语义"
    )
