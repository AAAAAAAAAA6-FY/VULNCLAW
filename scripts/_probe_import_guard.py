#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""判定 import 是否被 `try/except ImportError` 保护（AST 父节点回溯）。

**为什么不用简单探针**（2026-10-06 实测翻车）：
先前用「Import 节点自身是否带 handler」判断，得到全部"裸 import"，
但那只在Import 本身就是 Try 节点时才成立 —— 实为**口径错误**，
会把「被 try 包住的惰性 import」全判成裸 import ⇒ 结论完全反向。

正确口径：沿 AST 父链上溯，判断该 import 是否落在某个
`try` 语句的 `body` 内，且该 try 有 `except ImportError`（或裸 except）。
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "vulnclaw"


def imported_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [a.name.split(".")[0].lower() for a in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        return [node.module.split(".")[0].lower()]
    return []


def main() -> int:
    parents: dict[int, ast.AST] = {}
    trees: list[tuple[Path, ast.AST]] = []
    for f in SRC.rglob("*.py"):
        try:
            t = ast.parse(f.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        trees.append((f, t))
        for p in ast.walk(t):
            for c in ast.iter_child_nodes(p):
                parents[id(c)] = p

    def guarded_by_import_error(node: ast.AST) -> bool:
        """沿父链上溯：是否在有 except ImportError 的 try 的 body 内。"""
        cur = parents.get(id(node))
        while cur is not None:
            if isinstance(cur, ast.Try):
                in_body = any(node is d or node in ast.walk(d) for d in cur.body)
                if in_body:
                    for h in cur.handlers:
                        t = h.type
                        if t is None:
                            return True  # 裸 except
                        if isinstance(t, ast.Name) and t.id in ("ImportError", "ModuleNotFoundError"):
                            return True
                        if isinstance(t, ast.Tuple) and any(
                            isinstance(e, ast.Name)
                            and e.id in ("ImportError", "ModuleNotFoundError")
                            for e in t.elts
                        ):
                            return True
            cur = parents.get(id(cur))
        return False

    # 收集每个模块的判定
    verdict: dict[str, list[tuple[str, bool]]] = {}
    for f, t in trees:
        for n in ast.walk(t):
            for m in imported_names(n):
                verdict.setdefault(m, []).append(
                    (f"{f.relative_to(SRC)}:{n.lineno}", guarded_by_import_error(n))
                )

    bare: dict[str, list[str]] = {}
    soft: dict[str, list[str]] = {}
    for m, sites in verdict.items():
        b = [s for s, g in sites if not g]
        if not b:
            continue
        # 全部站点都无保护 => 裸 import（会直接崩）
        if len(b) == len(sites):
            bare[m] = b
        else:
            soft[m] = b

    def is_third_party(m: str) -> bool:
        return m not in sys.stdlib_module_names and m != "vulnclaw"

    print("=" * 74)
    print("完全无保护（该模块所有 import 站点都不在 try/except ImportError 内）")
    print("=" * 74)
    n = 0
    for m in sorted(bare):
        if not is_third_party(m):
            continue
        n += 1
        print(f"  {m:<18} {len(bare[m])} 处，例：{bare[m][0]}")
    if not n:
        print("  （无）")

    print()
    print("=" * 74)
    print("部分无保护（同模块内有的站点被 guard、有的没有）")
    print("=" * 74)
    n2 = 0
    for m in sorted(soft):
        if not is_third_party(m):
            continue
        n2 += 1
        print(f"  {m:<18} {len(soft[m])} 处裸，例：{soft[m][0]}")
    if not n2:
        print("  （无）")
    print()
    print("注：已过滤标准库与本项目包（vulnclaw）。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())