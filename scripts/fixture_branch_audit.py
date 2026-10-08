#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""fixture 判定分支覆盖审计：引擎能产出的 finding 类型数 vs fixture 正例数。

为什么需要它
------------
"每个引擎 2~3 个 case"是虚荣指标 —— fixture 的标准结构本就是**正反对照**
（1 正 + 1 负），"2 cases"里已含反例。真正该衡量的是：
**引擎的每个判定分支，是否都有正例证明它可达**。

例：`TlsSecurityEngine` 有 3 个独立判定分支（legacy 协议 / 弱套件 / 证书无效），
但 fixture 只有 2 个正例 → 证书分支**从未被任何正例证明可达** = 真实能力缺口。

本工具静态提取引擎源码里的 finding `type` 字面量（字典 `"type": "xxx"` 与
`self._finding(.., "xxx", ..)` 第 2 位置参数），与该引擎 fixture 的**正例数**比较，
报出 `types > positives` 的引擎（可能存在未被正例覆盖的分支）。

局限（已知，避免误读）
----------------------
- 仅统计**字符串字面量** type；f-string 动态拼出的 type 不计（会在备注中标出）；
- types > positives 只是**线索**，不等于缺口（一个正例可能触发多个分支）；
  需人工结合引擎判据确认。反之 types <= positives 也不代表分支全覆盖。
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Dict, List, Set, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "vulnclaw"
FIXTURES = ROOT / "tests" / "fixtures" / "engines"
OUT = ROOT / "docs" / "reports" / "FIXTURE_BRANCH_GAP.md"


def _type_literals(path: Path, class_name: str) -> Tuple[Set[str], bool]:
    """提取**指定类**子树内 finding type 字符串字面量。

    必须限定到类节点：一个文件常含多个引擎类（如 http_engines.py 有
    SecurityHeaders/HostHeader/OpenRedirect/RaceCondition/CachePoison 五个），
    按整文件提取会把同文件其它类的 type 算到本引擎头上（曾导致 58 个误报）。
    第二个返回值表示"存在动态拼出的 type"。
    """
    found: Set[str] = set()
    dynamic = False
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:  # noqa: BLE001 - 解析失败按无分支处理
        return found, dynamic
    scope = None
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            scope = node
            break
    if scope is None:
        return found, dynamic
    for node in ast.walk(scope):
        # 形式 1：字典 {"type": "xxx"}
        if isinstance(node, ast.Dict):
            for key, val in zip(node.keys, node.values):
                if not (isinstance(key, ast.Constant) and key.value in ("type", "ftype")):
                    continue
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    found.add(val.value)
                elif isinstance(val, ast.JoinedStr):
                    dynamic = True
        # 形式 2：self._finding(url, "xxx", ...) / make_finding(..., "xxx", ...)
        if isinstance(node, ast.Call):
            fn = node.func
            name = getattr(fn, "attr", None) or getattr(fn, "id", None)
            if name in ("_finding", "_mk_finding"):
                if len(node.args) >= 2:
                    arg = node.args[1]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        found.add(arg.value)
                    elif isinstance(arg, (ast.JoinedStr, ast.Name)):
                        dynamic = True
            elif name in ("_make_finding", "make_finding") and len(node.args) >= 3:
                arg = node.args[2]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    found.add(arg.value)
                elif isinstance(arg, (ast.JoinedStr, ast.Name)):
                    dynamic = True
    return found, dynamic


def _fixture_index() -> Dict[str, Dict]:
    """engine 名 → {file, positives, negatives}。"""
    out: Dict[str, Dict] = {}
    for p in sorted(FIXTURES.glob("*.yaml")):
        spec = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not spec.get("class"):
            continue
        cases = spec.get("cases") or []
        pos = sum(1 for c in case_iter(cases) if str(c.get("expect") or "positive").lower() == "positive")
        neg = sum(1 for c in case_iter(cases) if str(c.get("expect") or "").lower() == "negative")
        out[str(spec.get("engine") or p.stem)] = {
            "file": p.name,
            "module": str(spec.get("module") or ""),
            "class": str(spec.get("class") or ""),
            "positives": pos,
            "negatives": neg,
            "oracle_covered": bool(spec.get("oracle_covered")),
        }
    return out


def case_iter(cases):
    for c in cases or []:
        if isinstance(c, dict) and c.get("id"):
            yield c


def main() -> int:
    fixtures = _fixture_index()
    # 引擎类 → 源码文件（AST 扫描 engines/*.py）
    class_files: Dict[str, Path] = {}
    for f in sorted((SRC / "engines").glob("*.py")):
        if f.name.startswith("_"):
            continue
        try:
            tree = ast.parse(f.read_text(encoding="utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                class_files[node.name] = f

    # ⚠️ 2026-10-09 修缺陷 G：元组**增加第 7 位 dynamic**。
    #   原先算出了 `dynamic` 却没存进 rows ⇒ 下面 `:163` 根本拿不到它
    #   （所以 `if False` 不只是"算了不用"，是"算了就丢了"）。
    rows: List[Tuple[str, int, int, bool, str, List[str], bool]] = []
    for engine, meta in sorted(fixtures.items()):
        cls = meta["class"]
        src = class_files.get(cls)
        types: Set[str] = set()
        dynamic = False
        if src is not None:
            types, dynamic = _type_literals(src, cls)
        rows.append((
            engine, meta["positives"], meta["negatives"], meta["oracle_covered"],
            meta["file"], sorted(types), dynamic,
        ))

    # 只报"可能缺分支"：types > positives，且非 oracle_covered（后者已由单测覆盖）
    gap_rows = [
        r for r in rows
        if len(r[5]) > r[1] and not r[3]
    ]

    lines = [
        "# fixture 判定分支覆盖审计",
        "",
        "口径：引擎源码里的 finding `type` 字面量数 vs 该引擎 fixture 正例数。",
        "`types > positives` 表示**可能存在未被正例证明可达的判定分支**（线索，需人工确认）。",
        "`oracle_covered: true` 的 fixture 已由单元测试覆盖，不在本表计缺口。",
        "",
        f"统计：引擎 {len(rows)} ｜ 疑似缺分支 {len(gap_rows)}",
        "",
        "| 引擎 | 正例 | 反例 | type 分支数 | fixture | 分支列表 |",
        "|---|---|---|---|---|---|",
    ]
    for engine, pos, neg, oc, fname, types, dynamic in gap_rows:
        # ⚠️ 2026-10-09 修缺陷 G：原为 `if False` ⇒ mark **恒为空串**。
        #   而本文件 docstring（:20）明确承诺
        #   "f-string 动态拼出的 type 不计（**会在备注中标出**）"
        #   ⇒ 这是**文档写了一个不存在的行为**，方向是**假绿**：
        #   读报告的人看到没有标记，会以为"这些引擎没有动态 type"，实际是漏报。
        #   审计工具的漏报比不报更坏 ⇒ 改为兑现文档承诺。
        mark = "（含动态 type，未计全）" if dynamic else ""
        lines.append(
            f"| `{engine}` | {pos} | {neg} | {len(types)} | {fname} | "
            f"{', '.join(f'`{t}`' for t in types[:6])}{mark} |"
        )
    lines.append("")
    lines.append("## 全部引擎（对照表）")
    lines.append("")
    lines.append("| 引擎 | 正例 | type 分支数 | 判定 |")
    lines.append("|---|---|---|---|")
    for engine, pos, neg, oc, fname, types, _dynamic in rows:
        verdict = "ORACLE(单测覆盖)" if oc else ("疑似缺分支" if len(types) > pos else "OK")
        lines.append(f"| `{engine}` | {pos} | {len(types)} | {verdict} |")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"REPORT={OUT}")
    print(f"ENGINES={len(rows)} GAP_SUSPECT={len(gap_rows)}")
    for engine, pos, neg, oc, fname, types, dynamic in gap_rows:
        _dm = " [含动态type]" if dynamic else ""
        print(f"  GAP? {engine}: positives={pos} types={len(types)} -> {types[:6]}{_dm}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
