# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""astra 阶段①-1：引擎验证状态登记（engine verification registry）。

路线图要求（docs/design/ASTRA_NEXT_PHASE_ROADMAP.md「第一阶段」）：
    给现有 98 个引擎登记适用条件、输入依赖、观测结果、裁决条件和当前
    测试资产。未映射的明确标为"未验证"，不放进有效覆盖率分母冒充已覆盖。

本脚本对 src/vulnclaw/engines/ 下全部 ``*Engine`` 类做静态普查，并以
``vulnclaw.core.scanner.get_engine_inventory()`` 的运行时口径为权威加载面，
对每个运行时引擎给出四态验证状态：

* ``confirmed``       —— 有 fixture（tests/fixtures/engines/*.yaml 的 engine 键，
    或 *.json 的 engine 字段 / kwargs.engine_name）**且**被 tests/*.py 引用
    （引擎类名出现在测试源码中）。
* ``tested_no_fixture`` —— 无 fixture 但被测试引用（专项单测兜底）。
* ``mapped_only``     —— 仅 tests/fixtures/benchmark_baseline.json summary 声明，
    无 fixture 也无测试引用（"仅 benchmark 声明"）。
* ``untested``        —— 三者皆无。

覆盖率分母 = 运行时引擎总数 − unmapped（unmapped 单列，不冒充已覆盖）。

用法：
    venv\\Scripts\\python.exe -X utf8 scripts/engine_verification_registry.py            # 摘要
    ... scripts/engine_verification_registry.py --md                                    # 生成/覆盖 docs/reports/ENGINE_VERIFICATION.md
    ... scripts/engine_verification_registry.py --json out.json                         # 机器可读

幂等可重跑：输出只由仓库当前状态决定，重跑结果一致。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "engines"
BASELINE = ROOT / "tests" / "fixtures" / "benchmark_baseline.json"
MD_PATH = ROOT / "docs" / "reports" / "ENGINE_VERIFICATION.md"

# 统计口径常量（与类普查 regex 一起构成"98 引擎"口径：99 个 *Engine 类 − BaseEngine 抽象基类）
ENGINE_CLASS_RE = re.compile(r"^class\s+(\w*Engine)\b", re.M)
EXCLUDED_CLASSES = {"BaseEngine"}

STATE_ORDER = ("confirmed", "tested_no_fixture", "mapped_only", "untested")
STATE_LABEL = {
    "confirmed": "已验证（fixture+测试引用）",
    "tested_no_fixture": "已测试（专项单测，无 fixture）",
    "mapped_only": "仅 benchmark 声明",
    "untested": "未验证",
}


# ---------------------------------------------------------------- 静态普查

def census_engine_classes() -> List[Dict[str, str]]:
    """静态普查 engines/（含子目录）全部 *Engine 类，返回 [{class, module}]。"""
    engines_pkg = SRC / "vulnclaw" / "engines"
    found: Dict[str, str] = {}
    for py in sorted(engines_pkg.rglob("*.py")):
        if py.name == "__init__.py":
            continue
        text = py.read_text(encoding="utf-8", errors="replace")
        for m in ENGINE_CLASS_RE.finditer(text):
            name = m.group(1)
            if name in EXCLUDED_CLASSES:
                continue
            rel = py.relative_to(ROOT).as_posix()
            # 同名双定义：保留首个（运行时加载面以后注册/实际实例化为准，见 runtime 面）
            found.setdefault(name, rel)
    return [{"class": k, "module": v} for k, v in sorted(found.items())]


# ---------------------------------------------------------------- fixture 面

def load_yaml_engine_keys() -> Dict[str, List[str]]:
    """tests/fixtures/engines/*.yaml 顶层 engine: 键 → 文件名列表。"""
    out: Dict[str, List[str]] = {}
    if not FIXTURE_DIR.is_dir():
        return out
    pat = re.compile(r"^engine:\s*(\S+)", re.M)
    for y in sorted(FIXTURE_DIR.glob("*.yaml")):
        m = pat.search(y.read_text(encoding="utf-8", errors="replace"))
        if m:
            out.setdefault(m.group(1), []).append(y.name)
    return out


def load_json_engine_keys() -> Tuple[Dict[str, List[str]], Dict[str, List[str]]]:
    """json fixture 两种 engine 归属：
    (a) engine 字段直接是引擎名（middleware 型）；
    (b) engine 字段是 'framework_zero_day_engines._run_oob_scan'（OOB 函数级），
        真实引擎在 kwargs.engine_name。
    返回 (direct, oob) 两个映射。
    """
    direct: Dict[str, List[str]] = {}
    oob: Dict[str, List[str]] = {}
    if not FIXTURE_DIR.is_dir():
        return direct, oob
    for j in sorted(FIXTURE_DIR.glob("*.json")):
        try:
            data = json.loads(j.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 — 损坏 fixture 不阻塞登记
            continue
        if not isinstance(data, dict):
            continue
        eng = str(data.get("engine") or "").strip()
        if eng and eng != "framework_zero_day_engines._run_oob_scan":
            direct.setdefault(eng, []).append(j.name)
            continue
        en = str((data.get("kwargs") or {}).get("engine_name") or "").strip()
        if en:
            oob.setdefault(en, []).append(j.name)
    return direct, oob


def load_baseline_engines() -> set:
    """benchmark_baseline.json summary 段声明的引擎名集合（"仅 benchmark 声明"面）。"""
    try:
        data = json.loads(BASELINE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - 基线缺失/损坏时降级为空集合，登记报告如实显示
        return set()
    summary = data.get("summary") or []
    return {str(e.get("engine") or "").strip() for e in summary if isinstance(e, dict)}


# ---------------------------------------------------------------- 运行时面

def load_runtime_inventory() -> Tuple[List[str], Dict[str, str]]:
    """get_engine_inventory() 权威加载面：返回 (engine names, name→capability)。"""
    sys.path.insert(0, str(SRC))
    from vulnclaw.core.scanner import (  # noqa: PLC0415 — 延迟导入保持 --help 轻量
        engine_capability,
        get_engine_by_name,
        get_engine_inventory,
    )

    inv = get_engine_inventory()
    names = sorted(inv.get("names") or [])
    caps: Dict[str, str] = {}
    for n in names:
        eng = get_engine_by_name(n)
        try:
            has_scan, has_check = engine_capability(eng)
        except Exception:  # noqa: BLE001 - 单引擎能力解析失败只影响该引擎，不得中断全量登记
            has_scan = has_check = False
        caps[n] = "scan+check" if (has_scan and has_check) else ("scan" if has_scan else "check")
    return names, caps


# ---------------------------------------------------------------- 测试引用面

_TEST_CLASS_CACHE: Optional[Dict[str, set]] = None
_TEST_NAME_CACHE: Optional[Dict[str, set]] = None


def test_class_references() -> Dict[str, set]:
    """扫描 tests/test_*.py 源码中出现的 ``\\w+Engine`` 类名 → 引用它的测试文件集合。"""
    global _TEST_CLASS_CACHE
    if _TEST_CLASS_CACHE is not None:
        return _TEST_CLASS_CACHE
    pat = re.compile(r"\b(\w+Engine)\b")
    refs: Dict[str, set] = {}
    for p in sorted((ROOT / "tests").glob("test_*.py")):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in pat.finditer(text):
            refs.setdefault(m.group(1), set()).add(p.name)
    _TEST_CLASS_CACHE = refs
    return refs


def test_engine_name_references() -> Dict[str, set]:
    """第二引用口径：引擎 name 字符串（如 "csrf" / "race_condition"）出现在
    tests/test_*.py 引号字符串中 → 引用它的测试文件集合。

    存在理由：部分引擎（csrf / race_condition / rate_limit / ssi_injection /
    graphql_introspection / dotnet_deserialization 等）没有类名级单测，但被
    档位快照（test_core_imports.py）、优先级登记（test_engine_priority_*.py）、
    调度覆盖（test_fast_profile_coverage.py）等测试以 name 字符串钉住 ——
    这些同样是"被测试引用"，不是仅 benchmark 声明。
    """
    global _TEST_NAME_CACHE
    if _TEST_NAME_CACHE is not None:
        return _TEST_NAME_CACHE
    q = "\"'"
    refs: Dict[str, set] = {}
    for p in sorted((ROOT / "tests").glob("test_*.py")):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in re.finditer(rf"[{q}]([a-z0-9_]+)[{q}]", text):
            refs.setdefault(m.group(1), set()).add(p.name)
    _TEST_NAME_CACHE = refs
    return refs


def class_to_engine_names(classes: List[Dict[str, str]], runtime_names: Sequence[str]) -> Dict[str, str]:
    """类名 → 引擎 name 的静态映射：读类定义所在模块里的 ``name = "..."``。"""
    mapping: Dict[str, str] = {}
    for c in classes:
        mod_rel = c["module"]
        py = ROOT / mod_rel
        try:
            text = py.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = re.search(
            rf"^class\s+{re.escape(c['class'])}\b.*?^\s+name\s*=\s*[\"']([^\"']+)[\"']",
            text,
            re.M | re.S,
        )
        if m:
            mapping[c["class"]] = m.group(1)
    return mapping


# ---------------------------------------------------------------- 汇总

def build_registry() -> Dict[str, Any]:
    classes = census_engine_classes()
    yaml_map = load_yaml_engine_keys()
    json_direct, json_oob = load_json_engine_keys()
    baseline = load_baseline_engines()
    runtime_names, caps = load_runtime_inventory()
    test_refs = test_class_references()
    name_refs = test_engine_name_references()

    # 引擎名 → fixture 文件（yaml engine 键 / json engine / json kwargs.engine_name）
    fixture_files: Dict[str, List[str]] = {}
    for src_map in (yaml_map, json_direct, json_oob):
        for eng, files in src_map.items():
            fixture_files.setdefault(eng, []).extend(files)

    # 运行时引擎名 → 类名 → 测试引用（类名直接匹配；engine name 与类名可能不同名）
    name_to_class: Dict[str, str] = {}
    for c in classes:
        # 类普查与运行时面对齐：运行时 96 个 name 由 scanner 的 engine.name 决定
        # 这里不再静态读模块（BusinessLogicEngine 双定义等歧义），改用运行时实例类名反查。
        pass  # 占位：真实映射在 _registry_rows 里用 runtime instance class name
    rows: List[Dict[str, Any]] = []

    sys.path.insert(0, str(SRC))
    from vulnclaw.core.scanner import get_engine_by_name  # noqa: PLC0415

    unmapped_runtime: List[str] = []
    for name in runtime_names:
        eng = get_engine_by_name(name)
        cls_name = type(eng).__name__ if eng is not None else ""
        refs = set(test_refs.get(cls_name, set())) | set(name_refs.get(name, set()))
        fixtures = sorted(set(fixture_files.get(name, [])))
        # OOB json 的 kwargs.engine_name 用非标准名（Fastjson/Log4Shell/ssrf_engine），
        # 属于 _run_oob_scan 函数级 fixture；它们同时也出现在 yaml engine 键里
        # （fastjson_deserialization/log4shell/struts2_ognl/ssrf），不重复计数。
        in_baseline = name in baseline
        has_fixture = bool(fixtures)
        has_tests = bool(refs)
        if has_fixture and has_tests:
            state = "confirmed"
        elif has_tests and not has_fixture:
            state = "tested_no_fixture"
        elif has_fixture and not has_tests:
            # 有 fixture 无测试引用：仅 benchmark 声明面消费 → mapped_only
            state = "mapped_only" if in_baseline else "untested"
        else:
            state = "mapped_only" if in_baseline else "untested"
        rows.append({
            "engine": name,
            "class": cls_name,
            "capability": caps.get(name, "?"),
            "state": state,
            "fixtures": fixtures,
            "tests": sorted(refs),
            "in_baseline": in_baseline,
        })

    # 静态普查里有、运行时面没有的类（抽象基类/双定义旧类）→ unmapped 单列
    runtime_cls = {r["class"] for r in rows}
    static_only = [c for c in classes if c["class"] not in runtime_cls]

    counted = [r for r in rows if r["state"] in ("confirmed", "tested_no_fixture", "mapped_only")]
    covered = [r for r in rows if r["state"] in ("confirmed", "tested_no_fixture")]
    return {
        "static_classes": len(classes),
        "runtime_engines": len(runtime_names),
        "runtime_minus_fixture": sorted(n for n, r in zip(runtime_names, rows) if not r["fixtures"]),
        "static_only_classes": static_only,
        "rows": rows,
        "counts": {s: sum(1 for r in rows if r["state"] == s) for s in STATE_ORDER},
        "coverage_denominator": len(counted) or len(runtime_names),
        "covered": len(covered),
    }


# ---------------------------------------------------------------- 输出

def render_md(reg: Dict[str, Any]) -> str:
    counts = reg["counts"]
    total = reg["runtime_engines"]
    lines: List[str] = []
    lines.append("# ENGINE_VERIFICATION.md — 引擎验证状态登记（astra 阶段①-1）")
    lines.append("")
    lines.append("> 本文件由 `scripts/engine_verification_registry.py` 生成，勿手改；重跑幂等。")
    lines.append(">")
    lines.append("> 口径：运行时加载面 = `core/scanner.get_engine_inventory()`；"
                 "静态普查 = engines/ 全部 `*Engine` 类（排除 BaseEngine）。")
    lines.append("")
    lines.append("| 指标 | 值 |")
    lines.append("|---|---|")
    lines.append(f"| 静态 *Engine 类数（含子目录） | {reg['static_classes']} |")
    lines.append(f"| 运行时引擎数（加载面） | {total} |")
    for s in STATE_ORDER:
        lines.append(f"| {STATE_LABEL[s]}（{s}） | {counts[s]} |")
    denom = reg["coverage_denominator"]
    cov = reg["covered"]
    pct = (cov / denom * 100.0) if denom else 0.0
    lines.append(f"| 覆盖率（confirmed+tested_no_fixture）/（{total}−unmapped） | "
                 f"{cov}/{denom} = {pct:.1f}% |")
    lines.append("")
    lines.append("## 引擎逐条状态")
    lines.append("")
    lines.append("| 引擎 | 类 | 能力 | 状态 | fixture | 测试引用 |")
    lines.append("|---|---|---|---|---|---|")
    for r in sorted(reg["rows"], key=lambda x: (STATE_ORDER.index(x["state"]), x["engine"])):
        fx = ", ".join(r["fixtures"]) if r["fixtures"] else "—"
        ts = ", ".join(r["tests"][:3]) + (" 等" if len(r["tests"]) > 3 else "") if r["tests"] else "—"
        lines.append(f"| {r['engine']} | {r['class']} | {r['capability']} | "
                     f"{STATE_LABEL[r['state']]} | {fx} | {ts} |")
    lines.append("")
    if reg["static_only_classes"]:
        lines.append("## 静态普查有、运行时面未加载（单列，不计入分母）")
        lines.append("")
        for c in reg["static_only_classes"]:
            lines.append(f"- `{c['class']}` @ {c['module']}")
        lines.append("")
    missing_fixture = reg["runtime_minus_fixture"]
    if missing_fixture:
        lines.append("## 无 yaml/json fixture 的运行时引擎（专项单测兜底）")
        lines.append("")
        for n in missing_fixture:
            lines.append(f"- {n}")
        lines.append("")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="引擎验证状态登记（astra ①-1）")
    ap.add_argument("--md", action="store_true", help="生成/覆盖 docs/reports/ENGINE_VERIFICATION.md")
    ap.add_argument("--json", metavar="PATH", help="输出机器可读 JSON 到指定文件")
    args = ap.parse_args(argv)

    reg = build_registry()
    counts = reg["counts"]
    denom = reg["coverage_denominator"]
    cov = reg["covered"]
    pct = (cov / denom * 100.0) if denom else 0.0

    print(f"STATIC_ENGINE_CLASSES={reg['static_classes']}")
    print(f"RUNTIME_ENGINES={reg['runtime_engines']}")
    for s in STATE_ORDER:
        print(f"{s.upper()}={counts[s]}")
    print(f"COVERAGE={cov}/{denom} ({pct:.1f}%)")
    print("UNMAPPED=" + (",".join(sorted(r['engine'] for r in reg['rows'] if r['state'] == 'untested')) or "-"))
    print("STATIC_ONLY_CLASSES=" + (",".join(c['class'] for c in reg['static_only_classes']) or "-"))

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(reg, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"JSON_WRITTEN={out}")
    if args.md:
        MD_PATH.parent.mkdir(parents=True, exist_ok=True)
        MD_PATH.write_text(render_md(reg), encoding="utf-8", newline="\n")
        print(f"MD_WRITTEN={MD_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
