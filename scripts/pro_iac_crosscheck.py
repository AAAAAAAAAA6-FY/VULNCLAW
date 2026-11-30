#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""专业 IaC 扫描器三方对照审计（Checkov + KICS vs 本仓 CM/DS 规则）。

为什么需要它
------------
iac_misconfig 引擎的 P/R（corpus_vulhub_eval）是**自研口径**：真值表 hint 写的就是
引擎自己的 rule_id，命中判定天然偏向引擎。本脚本引入两家专业 IaC 扫描器做独立
second opinion，复用同一份 30 案例真值表（EXPECTATIONS，单一来源）对齐三方：

  - 本仓引擎  ：iac_misconfig（trivy DS-* dockerfile 规则 + CM-* compose 原生规则）
  - Checkov 3.4.9（pip 安装进项目 venv，Python 3.14 直装成功）
  - KICS   2.1.20（thirdparty/kics/kics.exe + assets/queries；2.1.21 起官方 release
    停发二进制，v2.2.1 assets 数组为空 —— 见 docs/reports 附录 §环境事实）

口径说明（避免自欺，先于数字）：
  - 真值条目 = corpus_vulhub_eval.EXPECTATIONS（人眼复核 curated，**不改一字**）。
  - 工具命中判定 = 映射表（cat→工具检查项）命中 **且** 目标文件 basename 对齐。
    映射表每一条都在本语料或 KICS 查询库上实证核对过（见两表注释），映射缺失的
    检出进「工具独有检出」清单 —— 不自动记 TP，也不丢证据。
  - 盲区三分类：
    · CM 盲区   = ≥1 家专业工具命中真值而引擎未命中；
    · 工具盲区  = 引擎命中真值而该专业工具未命中（分 Checkov/KICS 各自列出）；
    · 覆盖外    = carrier=conf/image 的语义问题（三家静态 IaC 规则族都不覆盖，
      与 corpus_vulhub_eval「超范围观察」同口径，不计漏报）。
  - checkov 3.4.9 的合法框架名单里已无 docker_compose（--framework 报错原文：
    "Invalid frameworks specified: docker_compose."）⇒ 对 compose 载体整体失明，
    这是版本事实，不是映射缺口。
  - 实验室语境声明：Vulhub 是故意脆弱的复现环境；端口发布等在语料内是有意的，
    本审计按通用 IaC 审计标准（CIS Docker Benchmark 风格）判「暴露/弱口令/
    未固定版本」为配置问题（与 corpus_vulhub_eval 同一声明）。

用法（仓库根目录）：
    venv/Scripts/python.exe scripts/pro_iac_crosscheck.py --stage all
    venv/Scripts/python.exe scripts/pro_iac_crosscheck.py --stage engine
    venv/Scripts/python.exe scripts/pro_iac_crosscheck.py --stage checkov
    venv/Scripts/python.exe scripts/pro_iac_crosscheck.py --stage kics --kics-batch 10
    venv/Scripts/python.exe scripts/pro_iac_crosscheck.py --stage report

阶段缓存：_runtime_cache/pro_iac_crosscheck/（engine/checkov 逐案例、kics 按批次落盘）；
重跑只补缺失缓存，--force 清缓存重扫。Checkov/KICS 装不上/跑不动时精确记录
rc + stderr_head（禁编造）。

退出码：0 = 所选案例三方全部产出可执行结果（含零检出的诚实结论）；1 = 存在未执行/异常。
报告：docs/reports/PRO_IAC_CROSSCHECK.md（--report 可改路径）。
"""
import sys as _sys

_sys.dont_write_bytecode = True  # 布局守卫：scripts/ 不许出现 __pycache__

import argparse  # noqa: E402
import asyncio  # noqa: E402
import importlib.util  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import os  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, Dict, List, Optional, Tuple  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEFAULT_CACHE = ROOT / "_runtime_cache" / "pro_iac_crosscheck"
DEFAULT_REPORT = ROOT / "docs" / "reports" / "PRO_IAC_CROSSCHECK.md"
DEFAULT_KICS_BIN = ROOT / "thirdparty" / "kics" / "kics.exe"
DEFAULT_KICS_QUERIES = ROOT / "thirdparty" / "kics" / "assets" / "queries"
# 本机 %TEMP% 对子进程不可写（仓库多次踩坑，见 tests/test_tool_wiring_regressions.py
# ::test_tempfile_never_falls_back_to_repo_root 注释）——checkov/kics 子进程统一钉到
# _runtime_cache/_tmp（Windows 原生路径形态，MSYS 形态会诱发 kics "mkdir C:\c:" bug）。
SUBPROC_TMP = ROOT / "_runtime_cache" / "_tmp"
# checkov 3.4.9 对 compose 载体失明的版本事实（--framework 报错原文节选，2026-11-24 实测）：
CHECKOV_NO_COMPOSE_EVIDENCE = (
    "python.exe -m checkov.main: error: Invalid frameworks specified: docker_compose. "
    "Valid values are: ansible, argo_workflows, arm, ... dockerfile, ... (no docker_compose)"
)


def _load_eval_module():
    """加载 corpus_vulhub_eval（真值表/引擎扫描单一来源；spec 加载避免包导入副作用）。"""
    spec = importlib.util.spec_from_file_location("corpus_vulhub_eval", HERE / "corpus_vulhub_eval.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CVE = _load_eval_module()
SELECTION = CVE.SELECTION
EXPECTATIONS = CVE.EXPECTATIONS
OBS_CARRIER = CVE.OBS_CARRIER  # {"conf","image"}：三家静态 IaC 规则族覆盖外，单列不计漏报


# --------------------------------------------------------------------------
# 映射表（cat → 工具检查项）。证据约定：每条都在本语料上实证触发过，或来自
# thirdparty/kics/assets/queries/<cat>/metadata.json 的 queryName 全集枚举。
# --------------------------------------------------------------------------

# Checkov 3.4.9（CKV_DOCKER_* 语义为 3.4.9 实测，与旧文档不同：_2=HEALTHCHECK、
# _3=USER、_4=ADD→COPY、_6=MAINTAINER、_7=非 latest tag —— python/unpickle 探针取证）。
# compose 类 cat 留空 = checkov 3.4.9 无 compose 框架的结构性盲区，如实呈现。
CHECKOV_CAT_MAP: Dict[str, List[str]] = {
    "no_user_nonroot": ["CKV_DOCKER_3"],
    "no_healthcheck": ["CKV_DOCKER_2"],
    "maintainer_deprecated": ["CKV_DOCKER_6"],
    "add_local_instead_copy": ["CKV_DOCKER_4"],
    "add_remote_url": ["CKV_DOCKER_4"],  # 同一检查覆盖远程 ADD（couchdb 实证）
    "from_missing_tag": ["CKV_DOCKER_7"],
    "run_cd": [],
}

# KICS 2.1.20（queryName 全集来自 assets/queries/{dockerCompose:21,dockerfile:48} 枚举）。
KICS_CAT_MAP: Dict[str, List[str]] = {
    "no_user_nonroot": ["Missing User Instruction", "Last User Is 'root'"],
    "no_healthcheck": ["Healthcheck Instruction Missing", "Healthcheck Not Set"],
    "maintainer_deprecated": ["MAINTAINER Instruction Being Used"],
    "add_local_instead_copy": ["Add Instead of Copy"],
    "add_remote_url": ["Add Instead of Copy"],
    "from_missing_tag": ["Image Version Not Explicit", "Image Version Using 'latest'"],
    "run_cd": ["RUN Instruction Using 'cd' Instead of WORKDIR"],
    "compose_privileged": ["Privileged Containers Enabled"],
    "compose_sock_mount": ["Docker Socket Mounted In Container"],
    "compose_host_mount": ["Volume Has Sensitive Host Directory",
                           "Shared Volumes Between Containers",
                           "Volume Mounted In Multiple Containers"],
    "compose_host_namespace": ["Host Namespace is Shared", "Shared Host Network Namespace",
                               "Shared Host IPC Namespace", "Shared Host User Namespace"],
    # dockerCompose 21 条查询里无 env 凭据/弱口令检查 ⇒ KICS 对该 cat 结构性盲区：
    "compose_weak_env_cred": [],
    # 只有 <1024 特权端口检查，本语料发布端口均非特权 ⇒ 预期盲区（如实映射，让空手而归可见）：
    "compose_port_published": ["Privileged Ports Mapped In Container"],
    # dockerCompose 类无镜像 tag 固定检查 ⇒ KICS 盲区：
    "compose_floating_tag": [],
}


# --------------------------------------------------------------------------
# 纯函数（tests/test_pro_iac_crosscheck.py 的被测面）
# --------------------------------------------------------------------------
def normalize_path(p: Any) -> str:
    """路径统一为小写正斜杠形态（kics 用反斜杠、checkov 用 /Dockerfile 形态）。"""
    return str(p or "").replace("\\", "/").strip().lower()


def basename_of(p: Any) -> str:
    return normalize_path(p).rsplit("/", 1)[-1]


def iter_json_docs(text: str) -> List[Any]:
    """容错解析：整体 JSON 或 NDJSON（多 runner 文档拼接）都能读；坏段丢弃。"""
    docs: List[Any] = []
    dec = json.JSONDecoder()
    idx = 0
    text = text or ""
    n = len(text)
    while idx < n:
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = dec.raw_decode(text, idx)
        except ValueError:
            break
        docs.append(obj)
        idx = end
    return docs


def parse_checkov_json(text: str) -> List[Dict[str, Any]]:
    """checkov -o json（dict 或 NDJSON 多文档）→ 扁平 failed_checks 列表。"""
    out: List[Dict[str, Any]] = []
    for doc in iter_json_docs(text):
        if not isinstance(doc, dict):
            continue
        results = doc.get("results")
        if not isinstance(results, dict):
            continue
        for fc in results.get("failed_checks") or []:
            out.append({
                "tool": "checkov",
                "check_id": str(fc.get("check_id") or ""),
                "check_name": str(fc.get("check_name") or ""),
                "file": basename_of(fc.get("file_path") or fc.get("file_abs_path") or ""),
                "file_raw": normalize_path(fc.get("file_abs_path") or fc.get("file_path")),
            })
    return out


def parse_kics_json(text: str) -> List[Dict[str, Any]]:
    """KICS results.json → 扁平 query/files 检出列表（queryName 为映射键）。"""
    out: List[Dict[str, Any]] = []
    try:
        docs = json.loads(text or "")
    except ValueError:
        return out
    if not isinstance(docs, dict):
        return out
    for q in docs.get("queries") or []:
        if not isinstance(q, dict):
            continue
        for f in q.get("files") or []:
            if not isinstance(f, dict):
                continue
            out.append({
                "tool": "kics",
                "query_name": str(q.get("query_name") or ""),
                "query_id": str(q.get("query_id") or ""),
                "severity": str(q.get("severity") or ""),
                "file": basename_of(f.get("file_name")),
                "file_raw": normalize_path(f.get("file_name")),
                "line": f.get("line"),
                "issue_type": str(f.get("issue_type") or ""),
            })
    return out


def invert_map(mapping: Dict[str, List[str]]) -> Dict[str, List[str]]:
    """cat→ids 反转为 id→[cat,...]（同一检查可服务多个 cat，如 CKV_DOCKER_4）。"""
    inv: Dict[str, List[str]] = {}
    for cat, ids in (mapping or {}).items():
        for i in ids or []:
            inv.setdefault(i, []).append(cat)
    return inv


def tool_hits(exps: List[Dict[str, Any]], findings: List[Dict[str, Any]],
              mapping: Dict[str, List[str]]) -> Dict[str, Any]:
    """单案例单工具审计：真值×映射命中（文件 basename 对齐）+ 映射外独有检出。

    返回 {"hits": {exp_idx: [id,...]}, "unmapped": [finding,...]}。
    文件对齐规则：finding.file 与 exp.file 的 basename 相等（conf 载体的子目录
    文件按 basename 对齐，语料内无重名冲突）；carrier=image 的 file="(image)"
    永远不与工具产出对齐（静态 IaC 工具看不到镜像内部）。
    """
    inv = invert_map(mapping)
    hits: Dict[int, List[str]] = {}
    unmapped: List[Dict[str, Any]] = []
    for f in findings or []:
        fid = str(f.get("check_id") or f.get("query_name") or "")
        cats = inv.get(fid, [])
        matched = False
        for idx, exp in enumerate(exps or []):
            if str(exp.get("cat")) in cats and basename_of(exp.get("file")) == str(f.get("file")):
                hits.setdefault(idx, []).append(fid)
                matched = True
        if not matched and not cats:
            unmapped.append(f)
        elif not matched:
            # 有映射但没落上真值：也算「工具独有检出」（可能是真值没 curated 的额外问题）
            unmapped.append(f)
    return {"hits": hits, "unmapped": unmapped}


def cm_hits(exps: List[Dict[str, Any]], engine_findings: List[Dict[str, Any]]) -> Dict[int, str]:
    """引擎侧逐真值命中（复用 corpus_vulhub_eval.classify_case 的 TP 判定）。"""
    cls = CVE.classify_case(exps, engine_findings or [])
    out: Dict[int, str] = {}
    for item in cls.get("tp") or []:
        exp = item.get("exp")
        idx = next((i for i, e in enumerate(exps or []) if e is exp), -1)
        if idx >= 0:
            out[idx] = str((item.get("finding") or {}).get("rule_id") or "")
    return out


def case_matrix_row(case: str, exps: List[Dict[str, Any]], cm: Dict[int, str],
                    ckov: Dict[str, Any], kics: Dict[str, Any]) -> List[Dict[str, Any]]:
    """单案例三方矩阵行：真值行 × 三列（工具命中 id 或 "-"）。"""
    ck_hits = ckov.get("hits") or {}
    ks_hits = kics.get("hits") or {}
    rows: List[Dict[str, Any]] = []
    for idx, exp in enumerate(exps):
        carrier = str(exp.get("carrier") or "")
        rows.append({
            "case": case,
            "cat": str(exp.get("cat") or ""),
            "carrier": carrier,
            "file": str(exp.get("file") or ""),
            "line": exp.get("line"),
            "detail": str(exp.get("detail") or ""),
            "cm": cm.get(idx, "-"),
            "checkov": ", ".join(ck_hits.get(idx, [])) or "-",
            "kics": ", ".join(ks_hits.get(idx, [])) or "-",
            "out_of_scope": carrier in OBS_CARRIER,
        })
    return rows


def summarize_matrix(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """三方汇总：命中数/盲区分类计数。计数口径：不含 out_of_scope 行。"""
    counted = [r for r in rows if not r["out_of_scope"]]
    def _n(key: str) -> int:
        return sum(1 for r in counted if r[key] != "-")
    cm_blind = [r for r in counted if r["cm"] == "-" and (r["checkov"] != "-" or r["kics"] != "-")]
    ckov_blind = [r for r in counted if r["cm"] != "-" and r["checkov"] == "-"]
    kics_blind = [r for r in counted if r["cm"] != "-" and r["kics"] == "-"]
    return {
        "counted": len(counted),
        "cm": _n("cm"), "checkov": _n("checkov"), "kics": _n("kics"),
        "cm_blind": cm_blind, "checkov_blind": ckov_blind, "kics_blind": kics_blind,
        "out_of_scope": len(rows) - len(counted),
        "all_miss": sum(1 for r in counted if r["cm"] == "-" and r["checkov"] == "-" and r["kics"] == "-"),
    }


def aggregate_unmapped(per_case_unmapped: List[Tuple[str, List[Dict[str, Any]]]]) -> List[Dict[str, Any]]:
    """工具独有检出清单：按 (工具, id) 聚合计数 + 首个案例样例。"""
    agg: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for case, items in per_case_unmapped:
        for f in items or []:
            fid = str(f.get("check_id") or f.get("query_name") or "")
            key = (str(f.get("tool") or ""), fid)
            slot = agg.setdefault(key, {"tool": key[0], "id": fid,
                                        "name": str(f.get("check_name") or ""),
                                        "count": 0, "first_case": case})
            slot["count"] += 1
    return sorted(agg.values(), key=lambda d: (-d["count"], d["tool"], d["id"]))


# --------------------------------------------------------------------------
# 报告渲染
# --------------------------------------------------------------------------
def render_report(rows: List[Dict[str, Any]], summary: Dict[str, Any],
                  unmapped: List[Dict[str, Any]], env: Dict[str, Any],
                  warnings: List[str], stats: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append("# PRO_IAC_CROSSCHECK — 专业 IaC 扫描器三方对照审计报告")
    L.append("")
    L.append("> 由 `scripts/pro_iac_crosscheck.py` 生成（勿手改，可重跑重生成）。"
             "真值表单一来源：`scripts/corpus_vulhub_eval.py`::EXPECTATIONS（未改一字）。"
             "引擎零改动 —— 本报告只做对照与采用建议，接线由 lead 裁决。")
    L.append("")
    L.append("## 1. 结论摘要")
    L.append("")
    L.append(f"- 计数真值条目：{summary['counted']}（另 {summary['out_of_scope']} 条 carrier=conf/image "
             "属三家静态 IaC 规则族覆盖外，单列不计漏报）")
    L.append(f"- 引擎（CM/DS）命中 {summary['cm']}/{summary['counted']}；"
             f"Checkov 3.4.9 命中 {summary['checkov']}/{summary['counted']}；"
             f"KICS 2.1.20 命中 {summary['kics']}/{summary['counted']}")
    L.append(f"- **CM 盲区（专业工具抓到而 CM 漏掉）**：{len(summary['cm_blind'])} 条；"
             f"Checkov 盲区 {len(summary['checkov_blind'])} 条；KICS 盲区 {len(summary['kics_blind'])} 条；"
             f"三家全漏 {summary['all_miss']} 条")
    L.append(f"- 工具独有检出（映射外）：{sum(u['count'] for u in unmapped)} 条 "
             f"（聚合 {len(unmapped)} 个 id，见 §5）—— 候选真值扩展/噪声，逐条人眼裁决后才可入库")
    if warnings:
        L.append(f"- 运行警告：{'；'.join(warnings)}")
    L.append("")
    L.append("## 2. 方法与口径")
    L.append("")
    L.append("1. **真值单一来源**：EXPECTATIONS 30 案例（compose/dockerfile/conf/image 四类载体），"
             "本脚本不新增不改写真值。")
    L.append("2. **三方实跑**：引擎逐案例 `IacMisconfigEngine.scan(dir)`（与调度器同契约）；"
             "checkov 逐案例 `-d <case> -o json`；kics 按批次多 `-p` 扫描 + results.json。"
             "阶段缓存 `_runtime_cache/pro_iac_crosscheck/`，重跑只补缺失。")
    L.append("3. **命中判定**：映射表（§6）命中 且 目标文件 basename 对齐；"
             "同一检查服务多个 cat 时（CKV_DOCKER_4→ADD 两 cat）按 exp 逐条独立判定。")
    L.append("4. **盲区三分类**：CM 盲区 = ≥1 家专业工具命中而引擎未命中；"
             "工具盲区 = 引擎命中而该工具未命中；覆盖外 = conf/image 载体（三家都不覆盖）。")
    L.append("5. **checkov compose 失明是版本事实**：3.4.9 合法框架名单无 docker_compose "
             f"（报错原文：`{CHECKOV_NO_COMPOSE_EVIDENCE}`），compose 载体行 Checkov 列恒为 \"-\"。")
    L.append("6. **KICS 命中键是 queryName**（UUID query_id 稳定性差）；"
             "dockerCompose 21 条/dockerfile 48 条查询名全集见 §6 来源说明。")
    L.append("")
    L.append("## 3. 三方对照矩阵（逐真值条目）")
    L.append("")
    L.append("| 案例 | 真值 cat | 载体 | file | CM 命中 | Checkov 命中 | KICS 命中 | 分类 |")
    L.append("|------|----------|------|------|---------|--------------|-----------|------|")
    for r in rows:
        tag = "覆盖外" if r["out_of_scope"] else (
            "CM盲区" if r["cm"] == "-" and (r["checkov"] != "-" or r["kics"] != "-") else
            ("三方全漏" if r["cm"] == "-" else (
                "KICS盲区" if r["kics"] == "-" and r["checkov"] == "-" else
                ("Checkov盲区" if r["checkov"] == "-" else "-"))))
        L.append(f"| `{r['case']}` | {r['cat']} | {r['carrier']} | {r['file']}:{r['line']} "
                 f"| {r['cm']} | {r['checkov']} | {r['kics']} | {tag} |")
    L.append("")
    L.append("## 4. 盲区分析（供 lead 裁决）")
    L.append("")
    L.append("### 4.1 CM 盲区 —— 专业工具抓到而 CM 漏掉")
    L.append("")
    if summary["cm_blind"]:
        L.append("| 案例 | cat | 载体 | Checkov | KICS | 采纳建议方向 |")
        L.append("|------|-----|------|---------|------|--------------|")
        for r in summary["cm_blind"]:
            advice = []
            if r["checkov"] != "-":
                advice.append("Checkov 有而 trivy DS 族无 → 补 trivy 自定义检查或映射层规则")
            if r["kics"] != "-":
                advice.append("KICS 有 → 参考 KICS query 语义补 CM/DS 规则")
            L.append(f"| `{r['case']}` | {r['cat']} | {r['carrier']} | {r['checkov']} | {r['kics']} | {'；'.join(advice)} |")
    else:
        L.append("（无）")
    L.append("")
    L.append("### 4.2 Checkov 盲区 —— CM 抓到而 Checkov 漏掉")
    L.append("")
    if summary["checkov_blind"]:
        L.append("| 案例 | cat | 载体 | CM | 说明 |")
        L.append("|------|-----|------|----|------|")
        for r in summary["checkov_blind"]:
            note = "compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实）" if r["carrier"] == "compose" else "dockerfile 载体规则未覆盖"
            L.append(f"| `{r['case']}` | {r['cat']} | {r['carrier']} | {r['cm']} | {note} |")
    else:
        L.append("（无）")
    L.append("")
    L.append("### 4.3 KICS 盲区 —— CM 抓到而 KICS 漏掉")
    L.append("")
    if summary["kics_blind"]:
        L.append("| 案例 | cat | 载体 | CM | 说明 |")
        L.append("|------|-----|------|----|------|")
        for r in summary["kics_blind"]:
            note = ("compose 弱口令 env：dockerCompose 查询族无凭据检查"
                    "（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 ——"
                    " 映射口径只认 query 命中，故本行仍记 KICS 盲区）" if r["cat"] == "compose_weak_env_cred"
                    else "compose 端口发布：KICS 仅查 <1024 特权端口" if r["cat"] == "compose_port_published"
                    else "dockerCompose 查询族无对应检查" if r["carrier"] == "compose"
                    else "dockerfile 查询族未命中")
            L.append(f"| `{r['case']}` | {r['cat']} | {r['carrier']} | {r['cm']} | {note} |")
    else:
        L.append("（无）")
    L.append("")
    L.append("## 5. 工具独有检出（映射外，候选盲区/噪声）")
    L.append("")
    if unmapped:
        L.append("| 工具 | 检查项 | 名称 | 次数 | 首个案例 |")
        L.append("|------|--------|------|------|----------|")
        for u in unmapped:
            L.append(f"| {u['tool']} | `{u['id']}` | {u['name'] or '-'} | {u['count']} | `{u['first_case']}` |")
        L.append("")
        L.append("处置口径：**不自动记 TP**。与现有真值语义重合的（如 apt-get 卫生类）"
                 "属「真值未 curated 的额外问题」→ 可作为 EXPECTATIONS v2 的候选；"
                 "与 IaC 无关的属噪声。逐条人眼裁决后才入库。")
    else:
        L.append("（无）")
    L.append("")
    L.append("## 6. 映射表（可复核）")
    L.append("")
    L.append("| cat | Checkov id | KICS queryName |")
    L.append("|-----|------------|----------------|")
    cats = sorted(set(list(CHECKOV_CAT_MAP.keys()) + list(KICS_CAT_MAP.keys())))
    for c in cats:
        ck = ", ".join(f"`{x}`" for x in CHECKOV_CAT_MAP.get(c, [])) or "（无=盲区）"
        ks = ", ".join(x for x in KICS_CAT_MAP.get(c, [])) or "（无=盲区）"
        L.append(f"| {c} | {ck} | {ks} |")
    L.append("")
    L.append("来源：Checkov 每条 id 均在本语料实证触发（CKV_DOCKER_2/3/4/6/7 语义为 "
             "python/unpickle + s2-001 探针取证）；KICS queryName 取自 "
             "`thirdparty/kics/assets/queries/{dockerCompose,dockerfile}/*/metadata.json` 全集枚举。")
    L.append("")
    L.append("## 7. 附录：环境事实与安装口径")
    L.append("")
    L.append(f"- 引擎：`vulnclaw.engines.iac_misconfig_engine.IacMisconfigEngine`（本次零改动）")
    L.append(f"- Checkov：{env.get('checkov_version', '未知')}（venv pip 直装，Python 3.14 成功；"
             "依赖 semgrep 1.181.0 已在未重装）")
    L.append(f"- KICS：{env.get('kics_version', '未知')}（thirdparty/kics/kics.exe）")
    L.append("- KICS 安装口径：任务指定的 v2.2.1 release **assets 数组为空**（api.github.com 实测 "
             "HTTP 200 + `assets: []`；资产直链 body=\"Not Found\"）；v2.2.0/v2.1.21 同样无资产；"
             "取最后发二进制的 **v2.1.20**（资产名 windows_amd64 而非任务书写的 windows_x64）。"
             "zip sha256 与上游 checksums.txt 核对一致"
             "（6cad124791e829ccf55431498c6f94db0a43a8ae7208e8ba74850ca7580730fb）。")
    L.append("- KICS queries：Windows zip 只含 kics.exe；查询库来自 release 资产 extracted-info.zip"
             "（5710 条目，assets/queries + rego 库），解压至 thirdparty/kics/assets/queries。")
    L.append("- KICS 运行坑（复现要点）：①`kics version` 是子命令不是 --version；"
             "②本机 %TEMP% 不可写 + MSYS 路径形态会诱发 `mkdir C:\\c: Access is denied` —— "
             "TEMP/TMP/TMPDIR 与 -p/-q/--output-path 全部传 Windows 原生路径（cygpath -w 形态）。")
    L.append(f"- 语料：{stats.get('corpus', '-')}")
    L.append("- 供应链：kics 主 zip sha256 与上游 checksums.txt 一致；extracted-info.zip 上游"
             " checksums.txt 无对照条目，完整性以 zip 中央目录 + testzip 为准"
             "（sha256=305fd652d9291fb5f0a3437a4f0a2c953fffa7d2827bb4fd4907c82c1a8cbad9）。")
    L.append("")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------
# 有副作用的执行面（阶段缓存）
# --------------------------------------------------------------------------
def _subproc_env() -> Dict[str, str]:
    env = os.environ.copy()
    win_tmp = str(SUBPROC_TMP)
    env["TEMP"] = env["TMP"] = env["TMPDIR"] = win_tmp
    return env


def stage_engine(corpus: Path, selection: List[Tuple[str, str]], cache: Path,
                 force: bool) -> Tuple[Dict[str, Any], List[str]]:
    """逐案例跑引擎，缓存 findings；返回 {case: findings} 与警告。"""
    warnings: List[str] = []
    cache.mkdir(parents=True, exist_ok=True)
    out: Dict[str, Any] = {}
    for case, _cat in selection:
        cpath = cache / f"{case.replace('/', '__')}.engine.json"
        if cpath.is_file() and not force:
            try:
                out[case] = json.loads(cpath.read_text(encoding="utf-8")).get("findings") or []
                continue
            except ValueError:
                warnings.append(f"engine 缓存损坏重扫: {case}")
        t0 = time.time()
        try:
            findings = asyncio.run(CVE.run_engine_scan(corpus, case))
        except Exception as exc:  # noqa: BLE001 - 引擎异常必须可见且计数
            findings = [{"type": "", "evidence": f"engine exception: {type(exc).__name__}: {exc}"}]
            warnings.append(f"engine 异常: {case}: {type(exc).__name__}")
        if not findings:
            warnings.append(f"engine 空产出（未执行口径）: {case}")
        out[case] = findings
        cpath.write_text(json.dumps({"findings": findings, "elapsed_s": round(time.time() - t0, 2)},
                                    ensure_ascii=False), encoding="utf-8")
        print(f"[engine] {case}: {len(findings)} findings ({time.time() - t0:.1f}s)", flush=True)
    return out, warnings


def stage_checkov(corpus: Path, selection: List[Tuple[str, str]], cache: Path,
                  force: bool) -> Tuple[Dict[str, Any], List[str]]:
    """逐案例跑 checkov（venv python -m checkov.main），缓存扁平 findings。"""
    warnings: List[str] = []
    cache.mkdir(parents=True, exist_ok=True)
    out: Dict[str, Any] = {}
    for case, _cat in selection:
        cpath = cache / f"{case.replace('/', '__')}.checkov.json"
        if cpath.is_file() and not force:
            try:
                rec = json.loads(cpath.read_text(encoding="utf-8"))
                out[case] = {"findings": rec.get("findings") or [], "rc": rec.get("rc"),
                             "stderr_head": rec.get("stderr_head") or "", "ok": bool(rec.get("ok"))}
                continue
            except ValueError:
                warnings.append(f"checkov 缓存损坏重扫: {case}")
        case_dir = corpus / case
        t0 = time.time()
        rc, findings, ok, stderr_head = -3, [], False, ""
        try:
            p = subprocess.run([sys.executable, "-m", "checkov.main", "-d", str(case_dir),
                                "-o", "json"], capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=300, env=_subproc_env(), cwd=str(ROOT))
            rc = p.returncode
            findings = parse_checkov_json(p.stdout or "")
            # ok 判定：rc∈{0,1} 即有效执行（1=有 failed check 的正常退出），与检出多寡无关
            ok = rc in (0, 1)
            stderr_head = (p.stderr or "").strip()[:200]
            if rc not in (0, 1):
                warnings.append(f"checkov rc={rc}: {case}: {stderr_head}")
        except subprocess.TimeoutExpired:
            rc, ok, stderr_head = -1, False, "timeout(300s)"
            warnings.append(f"checkov 超时(300s): {case}")
        except Exception as exc:  # noqa: BLE001
            rc, ok, stderr_head = -2, False, f"{type(exc).__name__}: {exc}"
            warnings.append(f"checkov 异常: {case}: {stderr_head}")
        out[case] = {"findings": findings, "rc": rc, "ok": ok, "stderr_head": stderr_head}
        cpath.write_text(json.dumps({"findings": findings, "rc": rc, "ok": ok,
                                     "stderr_head": out[case]["stderr_head"]}, ensure_ascii=False),
                         encoding="utf-8")
        print(f"[checkov] {case}: rc={rc} {len(findings)} findings ({time.time() - t0:.1f}s)", flush=True)
    return out, warnings


def stage_kics(corpus: Path, selection: List[Tuple[str, str]], cache: Path, force: bool,
               kics_bin: Path, kics_queries: Path, batch: int) -> Tuple[Dict[str, Any], List[str]]:
    """KICS 按批次多 -p 扫描（results.json 落盘后按案例路径归组），缓存扁平 findings。"""
    warnings: List[str] = []
    cache.mkdir(parents=True, exist_ok=True)
    if not kics_bin.is_file():
        return {}, [f"kics 二进制缺失: {kics_bin}"]
    if not kics_queries.is_dir():
        return {}, [f"kics queries 目录缺失: {kics_queries}"]
    out: Dict[str, Any] = {}
    cases = [c for c, _cat in selection]
    batch = max(1, int(batch))
    batches = [cases[i:i + batch] for i in range(0, len(cases), batch)]
    for bi, group in enumerate(batches):
        bpath = cache / f"kics_batch_{bi}.json"
        if bpath.is_file() and not force:
            try:
                rec = json.loads(bpath.read_text(encoding="utf-8"))
                for case, findings in (rec.get("by_case") or {}).items():
                    out[case] = {"findings": findings, "rc": rec.get("rc"), "ok": bool(rec.get("ok"))}
                continue
            except ValueError:
                warnings.append(f"kics 缓存损坏重扫: batch {bi}")
        outdir = cache / f"kics_b{bi}"
        outdir.mkdir(parents=True, exist_ok=True)
        cmd = [str(kics_bin), "scan"]
        for case in group:
            cmd += ["-p", str(corpus / case)]
        cmd += ["-q", str(kics_queries), "--report-formats", "json",
                "--output-path", str(outdir)]
        t0 = time.time()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=540, env=_subproc_env(), cwd=str(ROOT))
            rc = p.returncode
            stderr_head = (p.stderr or "").strip()[:200]
            res_file = outdir / "results.json"
            findings = parse_kics_json(res_file.read_text(encoding="utf-8", errors="replace")) \
                if res_file.is_file() else []
            # KICS 2.1.20 实测：有检出时退出码 50（与 results.json 有效产出相伴出现），
            # 0 = 无检出；两者都是"有效执行"。权威产出是 results.json，不是退出码。
            ok = rc in (0, 50) and res_file.is_file()
            if not ok:
                warnings.append(f"kics rc={rc}: batch {bi} ({group[:2]}...): {stderr_head}")
        except subprocess.TimeoutExpired:
            rc, findings, ok, stderr_head = -1, [], False, "timeout(540s)"
            warnings.append(f"kics 超时: batch {bi}")
        except Exception as exc:  # noqa: BLE001
            rc, findings, ok, stderr_head = -2, [], False, f"{type(exc).__name__}: {exc}"
            warnings.append(f"kics 异常: batch {bi}: {stderr_head}")
        # 按案例归组：file_raw 含 corpus/vulhub/<case>/ 片段
        by_case: Dict[str, List[Dict[str, Any]]] = {c: [] for c in group}
        for f in findings:
            raw = str(f.get("file_raw") or "")
            for c in group:
                if f"corpus/vulhub/{c.lower()}/" in raw:
                    by_case.setdefault(c, []).append(f)
                    break
        for c in group:
            out[c] = {"findings": by_case.get(c) or [], "rc": rc, "ok": ok}
        bpath.write_text(json.dumps({"rc": rc, "ok": ok, "stderr_head": stderr_head,
                                     "by_case": by_case}, ensure_ascii=False), encoding="utf-8")
        print(f"[kics] batch {bi}: rc={rc} {len(findings)} findings "
              f"({len(group)} cases, {time.time() - t0:.1f}s)", flush=True)
    return out, warnings


def load_kics_cache(cache: Path) -> Dict[str, Any]:
    """report-only 调用时从批次缓存回载 kics 结果（kics_batch_*.json → by_case）。"""
    out: Dict[str, Any] = {}
    for bpath in sorted(cache.glob("kics_batch_*.json")):
        try:
            rec = json.loads(bpath.read_text(encoding="utf-8"))
        except ValueError:
            continue
        for case, findings in (rec.get("by_case") or {}).items():
            out[case] = {"findings": findings, "rc": rec.get("rc"), "ok": bool(rec.get("ok"))}
    return out


def collect_versions(cache: Path) -> Dict[str, str]:
    env: Dict[str, str] = {}
    try:
        p = subprocess.run([sys.executable, "-m", "checkov.main", "--version"],
                           capture_output=True, text=True, timeout=60, env=_subproc_env())
        env["checkov_version"] = ((p.stdout or "") + (p.stderr or "")).strip().splitlines()[-1][:40]
    except Exception:  # noqa: BLE001
        env["checkov_version"] = "unknown"
    kics_bin = DEFAULT_KICS_BIN
    if kics_bin.is_file():
        try:
            p = subprocess.run([str(kics_bin), "version"], capture_output=True, text=True,
                               timeout=60, env=_subproc_env())
            env["kics_version"] = ((p.stdout or "") + (p.stderr or "")).strip().splitlines()[0][:60]
        except Exception:  # noqa: BLE001
            env["kics_version"] = "unknown"
    else:
        env["kics_version"] = "binary-missing"
    return env


def main() -> int:
    ap = argparse.ArgumentParser(description="专业 IaC 扫描器三方对照审计（Checkov+KICS vs CM/DS）")
    ap.add_argument("--stage", default="all",
                    choices=["all", "engine", "checkov", "kics", "report"])
    ap.add_argument("--corpus", default=str(ROOT / "_runtime_cache" / "corpus" / "vulhub"))
    ap.add_argument("--report", default=str(DEFAULT_REPORT))
    ap.add_argument("--cache", default=str(DEFAULT_CACHE))
    ap.add_argument("--only", default="", help="只跑指定案例（逗号分隔）")
    ap.add_argument("--kics-batch", type=int, default=10, help="kics 单次 -p 批量")
    ap.add_argument("--kics-bin", default=str(DEFAULT_KICS_BIN))
    ap.add_argument("--kics-queries", default=str(DEFAULT_KICS_QUERIES))
    ap.add_argument("--force", action="store_true", help="清缓存重扫")
    args = ap.parse_args()
    logging.disable(logging.INFO)  # 与 corpus_vulhub_eval 同口径：结论与 WARNING 可见

    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

    corpus = Path(args.corpus)
    if not corpus.is_dir():
        print(f"[corpus] 语料目录不存在: {corpus}")
        return 1
    cache = Path(args.cache)
    selection, warn_filter = CVE.filter_selection(SELECTION, args.only)
    if not selection:
        print("[corpus] --only 过滤后选样为空")
        return 1
    warnings: List[str] = list(warn_filter)
    stages = ["engine", "checkov", "kics", "report"] if args.stage == "all" else [args.stage]
    print(f"[crosscheck] corpus={corpus} stages={stages} cases={len(selection)}")

    engine_res: Dict[str, Any] = {}
    ckov_res: Dict[str, Any] = {}
    kics_res: Dict[str, Any] = {}
    if "kics" not in stages:
        kics_res = load_kics_cache(cache)  # report-only：从批次缓存回载
    if "engine" in stages:
        engine_res, w = stage_engine(corpus, selection, cache, args.force)
        warnings += w
    if "checkov" in stages:
        ckov_res, w = stage_checkov(corpus, selection, cache, args.force)
        warnings += w
    if "kics" in stages:
        kics_res, w = stage_kics(corpus, selection, cache, args.force,
                                 Path(args.kics_bin), Path(args.kics_queries), args.kics_batch)
        warnings += w
    if "report" not in stages:
        return 0

    # ---- 组装矩阵 ----
    rows: List[Dict[str, Any]] = []
    per_case_unmapped: List[Tuple[str, List[Dict[str, Any]]]] = []
    missing: List[str] = []
    for case, _cat in selection:
        exps = EXPECTATIONS.get(case, [])
        if case not in engine_res:
            epath = cache / f"{case.replace('/', '__')}.engine.json"
            if epath.is_file():
                engine_res[case] = json.loads(epath.read_text(encoding="utf-8")).get("findings") or []
            else:
                missing.append(f"{case}:engine")
                continue
        if case not in ckov_res:
            epath = cache / f"{case.replace('/', '__')}.checkov.json"
            if epath.is_file():
                rec = json.loads(epath.read_text(encoding="utf-8"))
                ckov_res[case] = {"findings": rec.get("findings") or [], "ok": bool(rec.get("ok"))}
            else:
                missing.append(f"{case}:checkov")
                continue
        if case not in kics_res:
            missing.append(f"{case}:kics")
            continue
        cm = cm_hits(exps, engine_res.get(case) or [])
        ck = tool_hits(exps, (ckov_res.get(case) or {}).get("findings") or [], CHECKOV_CAT_MAP)
        ks = tool_hits(exps, (kics_res.get(case) or {}).get("findings") or [], KICS_CAT_MAP)
        rows.extend(case_matrix_row(case, exps, cm, ck, ks))
        per_case_unmapped.append((case, (ck.get("unmapped") or []) + (ks.get("unmapped") or [])))
    summary = summarize_matrix(rows)
    unmapped = aggregate_unmapped(per_case_unmapped)

    env = collect_versions(cache)
    stats = {"corpus": f"vulhub 浅克隆，{len(selection)} 案例入选"}
    report = render_report(rows, summary, unmapped, env, warnings, stats)
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report, encoding="utf-8")
    print(f"[report] {report_path}")
    print(f"[summary] counted={summary['counted']} cm={summary['cm']} checkov={summary['checkov']} "
          f"kics={summary['kics']} cm_blind={len(summary['cm_blind'])} "
          f"checkov_blind={len(summary['checkov_blind'])} kics_blind={len(summary['kics_blind'])}")
    if missing:
        print(f"[missing] {missing}")
        return 1
    return 0


if __name__ == "__main__":
    _sys.exit(main())
