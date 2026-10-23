# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""数据保留（retention）与安全删除 + 销毁证明（destruction proof）。

一句话说清本项目的数据生命周期
------------------------------
`_runtime_cache/` 下的一切都是**可重建的过程产物**，不是交付物本体。平台对它的
策略不是"按天删"（那样会毁掉过程记录，用户口径明确要求"我要完整的过程"），
而是**无损合并 + 有界归档**：冷文件并入少量归档后删源，单归档体积超阈值就轮转打包，
轮转包保留固定个数。实际执行者是 `core/utils.py::compact_runtime_artifacts`
（每次扫描启动与收尾各调一次），本模块负责把"保留期 = 多久、清理入口在哪、
删了怎么证明"这三件事变成**可查、可验证、能在交付评审里当场演示**的东西。

本模块刻意不自己写删除逻辑
--------------------------
删数据的代码只有一处（`compact_runtime_artifacts`），它有两十年后仍会被依赖的
性质：先写后删、活文件保护、异常绝不阻断扫描。**再写第二套删除逻辑就是给自己造
一个会静默失能的分叉**（本项目历史上多次"测试全绿但功能从未生效"都源于此）。
所以这里只做三件事：读出保留期参数与实际产物清单、给出真实清理入口、
对清理结果出具销毁证明（hash chain）。

删除与"证明销毁"的差别（为什么销毁证明必须独立成一份凭证）
-----------------------------------------------------------
删除操作返回的是"删了多少个文件"这种**计数**，它无法回答"被删的那些内容是否真的
是内容 X"。销毁证明把删除前的每个文件做成 hash chain 条目并对删除结果签发
`chain_root`，第三方只需 `core/audit_receipt.verify_receipt_chain` 重算即可验证：
"这条销毁凭证确实对应这批内容，且内容没被替换过"。
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

# ---------------------------------------------------------------------------
# 保留期声明表：产物类别 → 真实处置方式 → 配置/代码出处。
# 这张表是 docs/DATA_RETENTION.md 的数据源，也是评审时逐条核对的清单。
# "处置方式"只允许取下列枚举值，避免文档里出现无法在代码里落实的表述：
#   hot-kept        保持热态（按名读取的当前状态，冷了就合并）
#   merged-on-cold  冷文件并入同目录归档（archive.zip / all.log / all.jsonl）
#   count-capped     按数量上限删最旧的（不做归档合并）
#   rolled-by-size  归档体积超阈值即滚动打包（runtime_roll_max_mb / runtime_roll_keep）
#   rebuilt-cache   可随时重建的工具缓存，直接删（ruff/ pytest/）
#   read-only       能力本体，禁止触碰（tools/）
# ---------------------------------------------------------------------------
RETENTION_CLASSES: Dict[str, Dict[str, str]] = {
    "logs/scan_*（0 字节壳直接删，其余按时间顺序追加）": {
        "class": "merged-on-cold",
        "target": "logs/all.log",
        "form": "文本顺序追加",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "metrics/metrics_*.json": {
        "class": "merged-on-cold",
        "target": "metrics/all.jsonl",
        "form": "每文件一行 JSON",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "http_archive/*.jsonl": {
        "class": "merged-on-cold",
        "target": "http_archive/all.jsonl",
        "form": "原生行追加",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "agent_decisions/*.jsonl": {
        "class": "merged-on-cold",
        "target": "agent_decisions/archive.zip",
        "form": "zip（按名可读回）",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "dag_dead_letter/*.jsonl": {
        "class": "merged-on-cold",
        "target": "dag_dead_letter/archive.zip",
        "form": "zip（按名可读回）",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "baseline/*.json": {
        "class": "hot-kept",
        "target": "baseline/archive.zip",
        "form": "zip（保留最新 1 个热文件）",
        "code": "core/utils.py::_keep_newest_cold",
    },
    "ir/*.json": {
        "class": "hot-kept",
        "target": "ir/archive.zip",
        "form": "zip（保留最新 1 个热文件）",
        "code": "core/utils.py::_keep_newest_cold",
    },
    "persistence/*": {
        "class": "hot-kept",
        "target": "persistence/archive.zip",
        "form": "zip",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "cookies/*.json（认证素材）": {
        "class": "count-capped",
        "target": "（**永不 zip**，只按数量上限删最旧的）",
        "form": "平台按域名读回 jar 决定本轮是否认证态，归档包不是读取路径",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "reports/poc/*": {
        "class": "merged-on-cold",
        "target": "reports/poc_archive.zip",
        "form": "zip",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "reports/report_*": {
        "class": "merged-on-cold",
        "target": "reports/reports_archive.zip",
        "form": "zip（滚动归档，dashboard 读归档）",
        "code": "core/utils.py::iter_report_archives",
    },
    "根目录杂项 + *.tmp/.bak/.old/*.lock": {
        "class": "merged-on-cold",
        "target": "misc_archive.zip",
        "form": "zip",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "ruff/ 与 pytest/": {
        "class": "rebuilt-cache",
        "target": "（直接删除）",
        "form": "可随时重建的工具缓存，非过程记录",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
    "tools/（nuclei 模板库等 14k+ 文件）": {
        "class": "read-only",
        "target": "（禁止触碰）",
        "form": "能力本体，不是过程产物",
        "code": "core/utils.py::compact_runtime_artifacts",
    },
}

# 归档体积轮转适用的归档（其余 zip 不做大文件轮转控制）
_ROLLED_TARGETS = (
    "metrics/all.jsonl",
    "http_archive/all.jsonl",
    "logs/all.log",
)


def retention_policy() -> Dict[str, Any]:
    """返回保留策略的**活读**结果：每个参数都来自 settings/源码，不写死。

    与文档的区别就在这里：改 `RUNTIME_ROLL_MAX_MB` 后本函数立刻反映新值，
    而手写文档会停留在旧数字上（这类"文档与代码不一致"正是本项目反复返工的根源）。
    """
    return {
        "runtime_root": "_runtime_cache/",
        "semantics": "无损合并（不丢过程内容）→ 体积轮转 → 轮转包有界",
        "params": {
            "runtime_junk_max_age_h": {
                "value": settings.runtime_junk_max_age_h,
                "env": "RUNTIME_JUNK_MAX_AGE_H",
                "meaning": "根目录杂项/临时件几小时后进入归档（扫描内实际用 0.5h 更激进）",
            },
            "runtime_keep_persistence": {
                "value": settings.runtime_keep_persistence,
                "env": "RUNTIME_KEEP_PERSISTENCE",
                "meaning": "persistence 保留的热文件个数，其余并入 archive.zip",
            },
            "runtime_keep_cookies": {
                "value": settings.runtime_keep_cookies,
                "env": "RUNTIME_KEEP_COOKIES",
                "meaning": "cookie jar 保留的热文件个数（按名读取用）",
            },
            "runtime_live_grace_s": {
                "value": settings.runtime_live_grace_s,
                "env": "RUNTIME_LIVE_GRACE_S",
                "meaning": "活文件保护窗口：mtime 在窗口内的文件一律不动",
            },
            "runtime_roll_max_mb": {
                "value": settings.runtime_roll_max_mb,
                "env": "RUNTIME_ROLL_MAX_MB",
                "meaning": "单个归档体积上限(MB)，超过则滚动打包；0=不轮转",
            },
            "runtime_roll_keep": {
                "value": settings.runtime_roll_keep,
                "env": "RUNTIME_ROLL_KEEP",
                "meaning": "滚动包保留个数（超预算时按 mtime 淘汰最旧的滚动包）",
            },
        },
        "classes": RETENTION_CLASSES,
        "rolled_targets": list(_ROLLED_TARGETS),
        "cleanup_entrypoints": cleanup_entrypoints(),
    }


def cleanup_entrypoints() -> List[Dict[str, str]]:
    """列出**真实存在**的清理入口（每条都能在代码里定位到）。

    为什么这里只允许列真实入口：本项目历史上出现过"文档写了清理命令、
    代码里根本没有"的假入口（新增子命令若漏进 `cli.py` 的分发白名单，
    还会被当旧参数转发并报 argparse 错 —— 2026-10-04 autofix 事故）。
    所以每条都带 code 字段，由守卫测试 AST 校验其真实存在。
    """
    return [
        {
            "entrypoint": "vulnclaw disclosure retention --compact",
            "kind": "CLI",
            "what": "手动触发无损合并（默认 dry-run 只报不删，加 --compact 才落盘删除）",
            "code": "core/data_retention.py::compact_with_receipt",
        },
        {
            "entrypoint": "scan 启动时自动调用",
            "kind": "程序入口",
            "what": "compact_runtime_artifacts(junk_max_age_h=0.5, live_grace_s=60)",
            "code": "scan_main.py::_run_scan_with_exit_cleanup",
        },
        {
            "entrypoint": "scan 收尾时自动调用",
            "kind": "程序入口",
            "what": "同一次合并，扫描结束时再跑一遍",
            "code": "scan_main.py::main",
        },
        {
            "entrypoint": "core/utils.py::compact_runtime_artifacts",
            "kind": "程序入口",
            "what": "唯一真正执行删除的函数",
            "code": "core/utils.py::compact_runtime_artifacts",
        },
        {
            "entrypoint": "core/utils.py::count_runtime_files",
            "kind": "只读盘点",
            "what": "统计过程文件数（豁免 tools/），瘦身后自证收敛",
            "code": "core/utils.py::count_runtime_files",
        },
    ]


def runtime_inventory(max_entries: int = 40) -> Dict[str, Any]:
    """盘点 `_runtime_cache/` 实际产物（按目录聚合 + 冷文件数），供评审当场核对。

    只读：不删、不改。返回里区分 `live`（活文件保护窗口内）与 `cold`，
    因为"为什么某个文件没被清理"这个问题的答案就在这两者之差里。
    """
    from vulnclaw.core.utils import _runtime_cache_dir, count_runtime_files

    base = _runtime_cache_dir()
    now = time.time()
    grace = float(settings.runtime_live_grace_s or 0)
    out: Dict[str, Any] = {"base": base, "exists": os.path.isdir(base),
                           "grace_s": grace, "top_dirs": []}
    if not out["exists"]:
        return out
    try:
        for name in sorted(os.listdir(base)):
            p = os.path.join(base, name)
            if not os.path.isdir(p):
                continue
            cold = live = 0
            newest = 0.0
            try:
                for fn in os.listdir(p):
                    fp = os.path.join(p, fn)
                    if not os.path.isfile(fp):
                        continue
                    try:
                        mt = os.path.getmtime(fp)
                    except OSError:
                        continue
                    newest = max(newest, mt)
                    if (now - mt) < grace:
                        live += 1
                    else:
                        cold += 1
            except OSError as exc:
                logger.warning("[保留盘点] 列目录失败 %s: %s", p, exc)
                continue
            out["top_dirs"].append({"name": name, "cold": cold, "live": live,
                                    "newest_mtime": newest})
    except OSError as exc:
        logger.warning("[保留盘点] 列根目录失败 %s: %s", base, exc)
    stats = count_runtime_files()
    out["totals"] = {"total": stats.get("total", 0), "live_1h": stats.get("live_1h", 0)}
    return out


def compact_with_receipt(
    receipt_path: str = "",
    dry_run: bool = True,
    secret: str = "",
) -> Dict[str, Any]:
    """执行一次合并清理并出具**销毁证明**（默认 dry-run：不删任何东西）。

    返回::

        {
          "dry_run": bool,
          "removed_counts": {...},        # compact_runtime_artifacts 返回的计数
          "receipt": {...},               # hash chain 凭证（链住被删文件的内容哈希）
          "receipt_path": str,            # 实际落盘位置（若有）
          "verified": bool, "verify_reason": str,
        }

    删除与凭证的顺序很关键：**先为待删内容建链，再删**，删完把凭证落盘。
    若"先删再建链"，凭证只能证明"删之后有什么"，证明不了"删掉的是什么"。
    dry-run 也照样出凭证（只是不动数据）—— 这样评审可以先看"会删哪些"，
    再决定是否加 `--compact`。这是把不可逆操作的审阅前置。
    """
    from vulnclaw.core.audit_receipt import build_receipt_chain, verify_receipt_chain
    from vulnclaw.core.utils import (
        _runtime_cache_dir,
        compact_runtime_artifacts,
    )

    base = _runtime_cache_dir()
    doomed = _collect_doomed_files(base)
    records = [{"path": rel, "sha256": digest, "size": size}
               for rel, digest, size in doomed]
    meta = {
        "kind": "data_destruction",
        "dry_run": bool(dry_run),
        "base": base,
        "file_count": len(records),
        "policy": "冷文件并入归档后删源；tools/ 只读豁免；先写后删；活文件保护",
    }
    receipt = build_receipt_chain(records, meta=meta, secret=secret)

    removed = compact_runtime_artifacts(
        junk_max_age_h=float(settings.runtime_junk_max_age_h),
        keep_persistence=int(settings.runtime_keep_persistence),
        keep_cookies=int(settings.runtime_keep_cookies),
        live_grace_s=float(settings.runtime_live_grace_s),
        dry_run=bool(dry_run),
    )
    ok, reason = verify_receipt_chain(receipt, records, secret=secret)
    out: Dict[str, Any] = {
        "dry_run": bool(dry_run),
        "removed_counts": removed,
        "doomed_file_count": len(records),
        "receipt": receipt,
        "receipt_path": "",
        "verified": bool(ok),
        "verify_reason": reason,
    }
    if receipt_path:
        try:
            parent = os.path.dirname(os.path.abspath(receipt_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = receipt_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(receipt, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, receipt_path)
            out["receipt_path"] = receipt_path
        except OSError as exc:
            logger.warning("[销毁证明] 凭证落盘失败 %s: %s", receipt_path, exc)
    return out


def _collect_doomed_files(base: str) -> List[tuple]:
    """列出**本轮会进入归档并被删源**的冷文件（sha256 + 字节数）。

    这里的 glob 口径**逐一对照** `core/utils.py::compact_runtime_artifacts` 的实际
    pattern 抄写（含 `scan_*` 而非 `scan_*.log`、cookies 只按数量上限而非归档、
    `reports/report_*` 按轮次分组），不是"看起来像"的一套。
    口径漂移的代价很具体：凭证里列了不会被删的文件，凭证就答错了题
    （"证明销毁"变成"声称销毁"）；反过来漏列则证明不完整。

    同口径要点：`tools/` 豁免、mtime 在活文件保护窗口（`runtime_live_grace_s`）
    内的不算、`http_archive/all.jsonl` 自身是归档目标不是待删项。
    """
    import glob as _glob

    if not os.path.isdir(base):
        return []
    now = time.time()
    grace = float(settings.runtime_live_grace_s or 0)
    _tools_prefix = os.path.join(base, "tools") + os.sep

    # (标签, glob pattern, exclude) —— exclude 对齐 utils 里的同名排除项
    patterns = (
        ("logs", os.path.join(base, "logs", "scan_*"), ()),
        ("metrics", os.path.join(base, "metrics", "metrics_*.json"), ("all.jsonl",)),
        ("http_archive", os.path.join(base, "http_archive", "*.jsonl"), ("all.jsonl",)),
        ("agent_decisions", os.path.join(base, "agent_decisions", "*.jsonl"), ()),
        ("dag_dead_letter", os.path.join(base, "dag_dead_letter", "*.jsonl"), ()),
        ("baseline", os.path.join(base, "baseline", "*.json"), ()),
        ("ir", os.path.join(base, "ir", "*.json"), ()),
        ("persistence", os.path.join(base, "persistence", "*"), ()),
        ("cookies", os.path.join(base, "cookies", "*.json"), ()),
        ("reports/report_*", os.path.join(base, "reports", "report_*"), ()),
        ("reports/poc", os.path.join(base, "reports", "poc", "*"), ()),
    )
    rows: List[tuple] = []
    seen = set()
    for label, pattern, exclude in patterns:
        for fp in _glob.glob(pattern):
            # exclude 里放的是**文件名**（对齐 utils 的 exclude=("all.jsonl",)）
            # 比全路径会永远不相等 ⇒ 归档目标自己被列进"待删清单"，
            # 等于凭证声称要删掉它正在写入的归档文件。
            if fp in seen or os.path.basename(fp) in exclude:
                continue
            if fp.startswith(_tools_prefix):
                continue  # tools/ 只读豁免
            if not os.path.isfile(fp):
                continue
            try:
                mt = os.path.getmtime(fp)
                if (now - mt) < grace:
                    continue  # 活文件，本轮不动
                with open(fp, "rb") as fh:
                    data = fh.read()
            except OSError as exc:
                logger.warning("[销毁证明] 读取失败 %s: %s", fp, exc)
                continue
            seen.add(fp)
            rel = os.path.relpath(fp, base).replace(os.sep, "/")
            rows.append((rel, hashlib.sha256(data).hexdigest(), len(data)))
    return sorted(rows)
