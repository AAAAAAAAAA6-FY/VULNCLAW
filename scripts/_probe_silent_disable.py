#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""普查「能力不可用 ⇒ 静默返回」形态（2026-10-06 家族收尾）。

SAST 那个「✅ 型静默失能」家族查了四层（配置/工具/路径/流水线），
本脚本回答：**这个形态在项目里还有多少实例**。

判定口径（全部 AST，不用文本匹配）
--------------------------------
目标形态：
    if <与「不可用」相关的条件>:
        return []        # 或 return None / pass，且**块内无任何日志**
条件关键词：available / enabled / install / import / path / binary /
          exist / support / found
「有日志」的判据：if 块（含嵌套）里出现 logger / print / warn / warning

⚠️ 本脚本**只读**，不改任何文件。输出供人判断，**不是自动修复清单** ——
「有意降级」与「真缺口」必须分开（MEMORY 铁律）。
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "vulnclaw"

#: 与「能力/依赖不可用」相关的条件关键词
COND_KEYS = (
    "available", "enabled", "install", "import", "path", "binary",
    "exist", "support", "found", "enable",
)
#: 「块内有告警」的判据关键词
LOG_KEYS = ("logger", "print(", "warn", "warning", "log.")


def has_log(seg: str) -> bool:
    low = seg.lower()
    return any(k in low for k in LOG_KEYS)


def scan_file(path: Path, rel: str) -> list[tuple[str, int, str]]:
    hits: list[tuple[str, int, str]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(text)
    except SyntaxError:
        return hits

    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        cond = ast.get_source_segment(text, node.test) or ""
        if not any(k in cond.lower() for k in COND_KEYS):
            continue
        for stmt in node.body:
            silent = (
                isinstance(stmt, (ast.Return, ast.Pass))
                or (
                    isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Constant)
                    and stmt.value.value is Ellipsis
                )
            )
            if not silent:
                continue
            seg = ast.get_source_segment(text, node) or ""
            if has_log(seg):
                continue
            hits.append((rel, node.lineno, " ".join(cond.split())[:70]))
    return hits


def main() -> int:
    all_hits: list[tuple[str, int, str]] = []
    scanned = 0
    for f in sorted(SRC.rglob("*.py")):
        scanned += 1
        all_hits.extend(scan_file(f, str(f.relative_to(SRC))))

    print("=" * 78)
    print(f"扫描 {scanned} 个 Python 文件")
    print(f"「不可用 ⇒ 静默返回（块内无任何日志）」：**{len(all_hits)} 处**")
    print("=" * 78)

    # 按文件聚合，突出"同一文件多处"的高风险区
    by_file: dict[str, list[tuple[int, str]]] = {}
    for rel, line, cond in all_hits:
        by_file.setdefault(rel, []).append((line, cond))

    for rel in sorted(by_file, key=lambda r: -len(by_file[r])):
        items = sorted(by_file[rel])
        flag = "🔴" if len(items) >= 3 else ("🟡" if len(items) == 2 else "⚪")
        print(f"\n{flag} {rel}  （{len(items)} 处）")
        for line, cond in items[:8]:
            print(f"      {rel}:{line}   if {cond}")
        if len(items) > 8:
            print(f"      … 另有 {len(items) - 8} 处")

    print("\n" + "=" * 78)
    print("解读须知（重要）")
    print("=" * 78)
    print("""
本清单**不是修复清单**。每一处都必须先判定：
  ① 真缺口  —— 能力凭空消失且无人知晓（应修）
  ② 有意降级 —— 已在别处说明为何降级（不动）
  ③ 正常控制流 —— 该分支本就是「无事可做」（不动）

判定方法（别凭直觉）：
  · 看这个能力被谁调用、调用方能否感知「返回空」
  · 看项目里是否已有对该降级的说明（如 TOOL_DENYLIST + 注释）
  · 跑一次端到端，看报告里有没有出现「未执行」字样
""")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())