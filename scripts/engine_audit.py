#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""G.2 边缘引擎盘点（只出报告，不改代码）。

依据任务清单 v2 组 G "先测后砍"：DeepSeek 建议砍掉 70% 引擎，但直接删违反
质量红线（no benchmark degradation）。故先做静态盘点，输出每个引擎的：
  - 引用次数（src 全量代码中该引擎名出现次数）
  - 近 N 次扫描命中数（从最近报告 json 的 finding 反查）
  - 维护复杂度（引擎类代码行数评级）
  - 处置建议（可下线候选 / 需补样本 / 保留）
由人决定是否下线，脚本绝不自动删除任何引擎。

用法：
    python scripts/engine_audit.py [--top N] [--reports 3]
输出：
    docs/reports/engine_disposition_report.md
"""
from __future__ import annotations

import argparse
import ast
import glob
import json
import os
import re
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "vulnclaw"
ENG = SRC / "engines"
DOCS = ROOT / "docs"
REPORT_PATH = DOCS / "reports" / "engine_disposition_report.md"

# 引擎名在 yaml/配置里也可能出现，一并统计
EXTRA_SCAN_DIRS = [SRC / "core" / "data"]

# 【重要修正】local_lab 靶场真值实际覆盖的漏洞类别关键词。
# 当前唯一可用靶场只覆盖这些类别；**不在此列的引擎在该靶场上永远不可能命中**，
# 其"零命中"属于靶场覆盖偏差，**绝不能据此判定引擎无用**。
LAB_COVERED_KEYWORDS = (
    "xss", "sqli", "sql", "ssti", "nosql", "ldap", "deser", "upload",
    "env", "cors", "redirect", "cmdi", "lfi", "rfi", "crlf", "leak",
    "serial", "template", "inject",
)


def lab_covered(name: str) -> bool:
    """该引擎的漏洞类别是否落在 local_lab 靶场真值覆盖范围内。

    返回 False 表示该引擎在现有靶场上**无法被评估**（不是它无用），
    必须补对应场景的 fixture 才能判定（对应任务卡 G.1）。
    """
    n = (name or "").lower()
    return any(k in n for k in LAB_COVERED_KEYWORDS)


def iter_engine_classes() -> list[dict]:
    """解析 engines/*.py 中所有类，提取 name 属性（引擎注册名）与代码行数。"""
    out: list[dict] = []
    if not ENG.is_dir():
        return out
    for f in sorted(ENG.glob("*.py")):
        if f.name.startswith("_"):
            continue
        try:
            tree = ast.parse(f.read_text(encoding="utf-8", errors="replace"))
        except Exception:  # noqa: BLE001 - 单文件解析失败不阻断盘点
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            nm = None
            for st in node.body:
                if isinstance(st, ast.Assign):
                    for t in st.targets:
                        if isinstance(t, ast.Name) and t.id == "name" and isinstance(st.value, ast.Constant):
                            nm = st.value.value
            bases = [b.id for b in node.bases if isinstance(b, ast.Name)]
            lines = (node.end_lineno or node.lineno or 0) - (node.lineno or 0) + 1
            out.append({
                "file": f.name,
                "class": node.name,
                "name": nm or node.name,
                "bases": bases,
                "lines": lines,
            })
    return out


def build_ref_index() -> dict[str, int]:
    """统计每个引擎名在 src（含 data 配置）中的出现次数。"""
    texts: list[str] = []
    for p in list(SRC.rglob("*.py")) + [q for d in EXTRA_SCAN_DIRS for q in d.rglob("*.yaml")]:
        try:
            texts.append(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            continue
    blob = "\n".join(texts)
    return blob


def count_refs(blob: str, name: str) -> int:
    if not name:
        return 0
    return len(re.findall(rf"\b{re.escape(name)}\b", blob))


def _archive_paths() -> list[Path]:
    """所有 reports 归档 zip —— **含滚动归档**。

    `core/utils.py::_roll_if_oversize` 在归档超过上限时会把 `reports_archive.zip`
    轮转成带编号的文件（`utils.py:1693` 用 `glob("%s.*.zip" % stem)` 收拾它们）。
    只读第一个文件会漏掉更早的那批报告。
    """
    reports_dir = ROOT / "_runtime_cache" / "reports"
    return sorted(p for p in reports_dir.glob("reports_archive*.zip") if p.is_file())


def _stamp_to_mtime(name: str) -> float:
    """从 `report_<target>_<YYYYMMDD_HHMMSS>_<uniq>.json` 解析时间戳 → epoch。

    归档条目内部没有可信 mtime（zip 时间由写入方决定），故用**文件名里的时间戳**
    排序——这也正是扫描侧命名保证唯一的那个时间戳（见 runners/scan_runner.py）。
    """
    m = re.search(r"_(\d{8}_\d{6})_", os.path.basename(name))
    if not m:
        return 0.0
    try:
        return time.mktime(time.strptime(m.group(1), "%Y%m%d_%H%M%S"))
    except ValueError:
        return 0.0


def load_recent_hits(n: int) -> tuple[dict[str, int], list[str]]:
    """从最近 n 份报告统计引擎命中数（finding 的 engine/source/type 字段）。

    ⚠️ **归档也算数**（2026-10-05 修正）：`core/utils.py::_roll_runtime` 每次扫描启动
    时把冷 `report_*` **全量**收进 `reports/reports_archive.zip`（活文件保护窗口默认
    1h），而本函数原先只 glob 活目录 ⇒ 归档后恒返回空、报告印 `(无报告)`、
    "近扫描命中"列全为 0、"保留"分类恒为 0。
    实测：`live_report_json = 0` / `archived_report_json = 13`（数据在，只是没人读）。

    后续两处补正（2026-10-05 外部交叉验证提出，均已核实）：
      1. 滚动归档 `reports_archive.<n>.zip` 也要读（`_roll_if_oversize` 会产生）；
      2. 归档**读不出来必须可见**，不得 `except: pass` —— 否则"归档损坏"与
         "归档里没有报告"不可区分，与本项目静默失败家族同型。
    """
    reports_dir = ROOT / "_runtime_cache" / "reports"
    entries: list[tuple[float, str, str]] = []  # (排序键, 引用, "live"|"archived")
    warnings: list[str] = []

    for p in glob.glob(str(reports_dir / "report_*.json")):
        entries.append((os.path.getmtime(p), p, "live"))

    for zpath in _archive_paths():
        try:
            with zipfile.ZipFile(zpath) as z:
                for name in z.namelist():
                    if name.endswith(".json") and "report_" in os.path.basename(name):
                        entries.append((_stamp_to_mtime(name), name, "archived"))
        except Exception as exc:  # noqa: BLE001 - 但不静默：见下 warnings
            warnings.append(f"ARCHIVE_UNREADABLE {zpath.name}: {type(exc).__name__}")

    # 先按时间倒序，再按"去掉数字前缀"的规范名去重：
    # `_zip_into` 对**重复归档**的同一文件会加 `<epoch>_` 前缀再写一份
    # （实测同一份 report_http___127_0_0_1_18080_20261004_123436_*.json 在 zip 里
    # 以 `report_...` / `1791088476_report_...` 两种名字共出现 3 次），
    # 不去重会让 `--reports 3` 实际只分析 1 份不同报告。
    entries.sort(key=lambda t: t[0], reverse=True)
    seen_names: set[str] = set()
    deduped: list[tuple[float, str, str]] = []
    for ts, ref, kind in entries:
        canon = re.sub(r"^\d+_", "", os.path.basename(ref))
        if canon in seen_names:
            continue
        seen_names.add(canon)
        deduped.append((ts, ref, kind))
    chosen = deduped[:n]

    hits: dict[str, int] = {}
    for _ts, ref, kind in chosen:
        try:
            if kind == "live":
                with open(ref, encoding="utf-8") as fh:
                    d = json.load(fh)
            else:
                # 归档条目：到**所有**归档里找它 —— 滚动归档下条目未必在第一个 zip 里
                d = None
                for _zp in _archive_paths():
                    try:
                        with zipfile.ZipFile(_zp) as z:
                            if ref in z.namelist():
                                d = json.loads(z.read(ref).decode("utf-8", "replace"))
                                break
                    except Exception:  # noqa: BLE001
                        continue
                if d is None:
                    continue
        except Exception:  # noqa: BLE001
            continue
        vs = d.get("vulnerabilities") or d.get("findings") or []
        for v in vs or []:
            if not isinstance(v, dict):
                continue
            for key in ("engine", "source", "type", "rule_id", "ruleId"):
                val = str(v.get(key) or "").strip()
                if val:
                    hits[val] = hits.get(val, 0) + 1
                    break

    labels = [
        os.path.basename(r) + (" (archived)" if k == "archived" else "")
        for _t, r, k in chosen
    ]
    # 归档读不出来时把告警拼进来源列表 ⇒ 会显示在报告头部的"命中统计参考报告"一行，
    # 不静默（原实现 `except: pass` 会让"归档损坏"看起来像"归档里没有报告"）。
    return hits, labels + warnings


def select_engines(ast_engines: list[dict]) -> tuple[list[dict], list[str], list[str]]:
    """把 AST 口径的引擎列表**归一到注册表口径**。

    返回 `(engines, dropped_ast_names, registry_only_names)`。

    ⚠️ 为什么必须有（2026-10-05 实测）：`iter_engine_classes()` 只做"扫类 + 取 name"，
    会把**非引擎实体**一起算进来——实测多出 15 项，其中 `BaseEngine`（基类）、
    `CaseInsensitiveDict`（数据结构）、`Playbook` / `PlaybookAction`（IR 数据类）、
    `WAFBypass`、`AntiScanDetector`、`_ProbeEngine` 根本不是引擎；另外 6 个注册引擎
    被以**类名**计数（`api_version` ↔ `APIVersionEngine`、`deep_chimera`、
    `parsing_shadow`、`state_chain`、`symbolic_logic`、`websocket_security`），
    于是它们在 AST 口径里"消失"：87 − 6 + 15 = 96。

    危害是叠加的：`load_recent_hits()` 的命中数按 finding 的 `engine/source/type`
    字段（即**注册名**）统计，而本报告的行按类名建 ⇒ 那 6 个引擎**即使修好归档读取
    （F-001）也永远 join 不上命中数**，永远显示 0。

    MEMORY 铁律 13：引擎数一律 `len(ENGINE_REGISTRY)` 现取。
    """
    from vulnclaw.engines import ENGINE_REGISTRY  # noqa: PLC0415 - 脚本按需导入 src

    reg_names = sorted(ENGINE_REGISTRY.keys())
    reg_set = set(reg_names)
    ast_by_name = {str(e["name"]): e for e in ast_engines}
    dropped_ast = sorted(n for n in ast_by_name if n not in reg_set)
    engines = [
        ast_by_name.get(n)
        or {"name": n, "class": "", "file": "", "bases": [], "lines": 0}
        for n in reg_names
    ]
    registry_only = sorted(n for n in reg_names if n not in ast_by_name)
    return engines, dropped_ast, registry_only


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", type=int, default=3, help="参考最近几份扫描报告（默认 3）")
    args = ap.parse_args()

    engines, dropped_ast, registry_only = select_engines(iter_engine_classes())
    if not engines:
        print("NO_ENGINE_FOUND")
        return 2
    blob = build_ref_index()
    hits, report_files = load_recent_hits(max(1, args.reports))

    rows = []
    for e in engines:
        name = str(e["name"])
        refs = count_refs(blob, name)
        # 命中：报告里的 engine/source/type 值包含该引擎名（大小写不敏感）
        h = sum(c for k, c in hits.items() if name.lower() in k.lower())
        lines = int(e["lines"])
        cx = "高" if lines > 400 else ("中" if lines > 150 else "低")
        # 【修正后的判据】
        # 1) 有命中 → 保留（已验证有效）
        # 2) 零命中但该类别不在靶场覆盖范围 → 靶场未覆盖，禁止判死（需补 fixture）
        # 3) 零命中且类别被覆盖 → 需补样本/存疑（可能是真弱，也可能是靶场样例不够典型）
        # 说明：引用数不再作为"无用"证据——引擎靠 glob 自动发现 + ENGINE_REGISTRY
        #      注册，引用少属正常现象，不能反推没人用。
        covered = lab_covered(name)
        if h > 0:
            verdict = "保留"
        elif not covered:
            verdict = "靶场未覆盖·不可判死"
        else:
            verdict = "需补样本/存疑"
        rows.append({**e, "refs": refs, "hits": h, "complexity": cx,
                     "verdict": verdict, "covered": covered})

    rows.sort(key=lambda r: (r["hits"], r["refs"]))

    DOCS.mkdir(parents=True, exist_ok=True)
    total = len(rows)
    cand = [r for r in rows if r["verdict"] == "靶场未覆盖·不可判死"]
    nosample = [r for r in rows if r["verdict"] == "需补样本/存疑"]
    keep = [r for r in rows if r["verdict"] == "保留"]

    lines_md = [
        "# 边缘引擎处置建议（G.2 盘点报告）",
        "",
        f"生成时间：{__import__('datetime').datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"盘点引擎总数：**{total}** ｜ 靶场未覆盖·不可判死：**{len(cand)}** ｜ "
        f"需补样本/存疑：**{len(nosample)}** ｜ 保留：**{len(keep)}**  ",
        f"命中统计参考报告：{', '.join(report_files) if report_files else '(无报告)'}",
        f"引擎集合口径：`ENGINE_REGISTRY`（{len(engines)} 个）"
        + (f" ｜ AST 口径多出且已剔除：{len(dropped_ast)} 个" if dropped_ast else "")
        + (
            f" ｜ 仅有注册名、无 AST 信息：{', '.join(registry_only)}"
            if registry_only
            else ""
        ),
        "",
        "> 本报告由 `scripts/engine_audit.py` 生成，**只出报告不改代码**。",
        "",
        "> ## ⚠️ 方法局限（必读）",
        ">",
        "> 1. **零命中 ≠ 引擎无用**。当前唯一可用靶场是 local_lab，只覆盖 XSS/SQLi/SSTI/"
        "LFI/CMDI/NoSQL/LDAP/反序列化/.env/重定向/CORS/上传 等十余类；",
        ">    Fastjson、Struts2、Shiro、Solr、Nacos、Confluence、JSONP、XPath 等引擎在该靶场上"
        "**永远不可能命中**，属靶场覆盖偏差。",
        "> 2. **引用数少 ≠ 没人用**。引擎靠 glob 自动发现 + `ENGINE_REGISTRY` 按 name 注册，"
        "无需显式引用，引用数不再作为「无用」证据。",
        "> 3. 因此**本报告不产出任何「可下线」结论**。判定去留必须先有对应场景的 fixture"
        " 与检出率基线（任务卡 G.1），在此之前一律保留。",
        "",
        "## 汇总",
        "",
        "| 分类 | 数量 | 说明 |",
        "|---|---|---|",
        f"| 靶场未覆盖·不可判死 | {len(cand)} | 现有靶场无法评估，需先补场景 fixture（G.1） |",
        f"| 需补样本/存疑 | {len(nosample)} | 类别被靶场覆盖但零命中，可能是引擎弱或样例不典型 |",
        f"| 保留 | {len(keep)} | 近期有命中，确认有效 |",
        "| 可下线结论 | **0** | 无足够依据，**不建议下线任何引擎** |",
        "",
        "## 明细",
        "",
        "| 引擎名 | 类 | 文件 | 引用数 | 近扫描命中 | 代码行 | 复杂度 | 建议 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines_md.append(
            f"| `{r['name']}` | {r['class']} | {r['file']} | {r['refs']} | {r['hits']} | "
            f"{r['lines']} | {r['complexity']} | {r['verdict']} |"
        )
    lines_md += [
        "",
        "## 下一步",
        "",
        "1. '需补样本' 项先由 G.1 补正反例 fixture，跑出真实检出率再决定去留。",
        "2. 本报告**不产出任何「可下线」结论**：判定引擎去留必须先有对应场景的 fixture"
        " 与检出率基线（G.1），在此之前一律保留，脚本也不会自动删除。",
        "3. 任何下线动作后需重跑 8090/8091 靶场，确认检出基线不回退。",
        "",
    ]
    REPORT_PATH.write_text("\n".join(lines_md), encoding="utf-8")
    print(f"ENGINES={total} CANDIDATE={len(cand)} NOSAMPLE={len(nosample)} KEEP={len(keep)}")
    print(f"REPORT={REPORT_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
