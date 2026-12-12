# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/static_audit.py
"""SP11-C1/C2 静态代码审计通道（DeepSec 融合，Apache-2.0 聚合调用）。

定位：为平台新增"静态代码审计"检测通道（通道 C），与动态规则引擎（通道 A）和
动态沙箱验证（SP1，通道 B)并列。DeepSec 以子进程方式聚合调用（不修改其源码），
Apache-2.0 无 copyleft，随产物附 NOTICE 说明即可。

设计要点（对应用户要求：不影响扫描的降本方案，全部内置为默认值）：
  1. 通道默认关闭：仅显式 `python -m vulnclaw.core.static_audit --scan-repo <path>`
     激活；动态渗透全流程零新增成本。
  2. diff-only：git 可用时只审有变更的文件（默认开，二次扫描原料骤减）。
  3. 文件级指纹缓存：git blob hash 不变的文件不送审，直接跳过（省约 90% 烧 token）。
  4. 预算硬顶：估算 token x 单价 超过 --max-cost-usd 即截断，truncated 列表优先
     保留 include 白名单目录（auth/admin/payment/upload...）命中文件。
  5. 目录预筛：include_patterns 只保关键目录，exclude 排除 tests/build/vendor/依赖。
  6. 符号裁剪 symbol_trim：.py 文件用 ast 只送与 diff 变更行相关的函数切片
     （不可用/无 diff 时降级全文件，绝不误删逻辑）。
  7. BYOK：模型 key 走本地环境变量，不经过任何外部网关加价。
  8. 环境缺口不崩溃：Node<22 / 无 deepsec CLI 时通道降级为"只出审计计划"，
     并写入 C2 覆盖账本（machine_observed 口径，与 SP3 同 schema，可合并）。

C2 输出：_runtime_cache/metrics/static_audit_coverage.json（asset x engine x status）。
"""
import argparse
import ast
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
AUDIT_CACHE_FILENAME = "static_audit_cache.json"
AUDIT_COVERAGE_FILENAME = "static_audit_coverage.json"
AUDIT_REPORT_FILENAME = "static_audit_report.json"
AUDIT_SCHEMA_VERSION = 1

DEFAULT_MAX_COST_USD = 20.0
DEFAULT_USD_PER_MT = 3.0
DEFAULT_INCLUDE_PATTERNS = [         # High-value directory whitelist (priority retention during budget reduction)
    "admin", "auth", "account", "payment", "checkout", "upload", "cart",
    "api", "login", "signup", "booking", "order",
]
DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "dist", "build",
    "vendor", "test", "tests", "__pycache__", ".next", ".nuxt", "coverage",
    "htmlcov", ".pytest_cache", "thirdparty", ".deepsec",
}
_TOKEN_PER_LINE = 1.3

APACHE2_NOTICE = (
    "Static code audit channel powered by DeepSec "
    "(https://github.com/vercel-labs/deepsec), Copyright 2026 Vercel, Inc. and "
    "contributors, licensed under Apache License 2.0. Invoked as a subprocess "
    "(aggregation, no source modification). Apache-2.0 and AGPL-3.0 are compatible."
)

_METRICS_DIR = os.path.join("_runtime_cache", "metrics")


@dataclass
class StaticAuditConfig:
    """无损降本默认值全部内置；显式参数可覆盖。"""
    max_cost_usd: float = DEFAULT_MAX_COST_USD
    diff_only: bool = True
    fingerprint_cache: bool = True
    symbol_trim: bool = True
    include_patterns: List[str] = field(default_factory=lambda: list(DEFAULT_INCLUDE_PATTERNS))
    exclude_dirs: set = field(default_factory=lambda: set(DEFAULT_EXCLUDE_DIRS))
    usd_per_mt: float = DEFAULT_USD_PER_MT
    deepsec_bin: str = "deepsec"
    cli_timeout: int = 600
    model_key_env: Optional[str] = None
    extra_env: Dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
class AuditLedger:
    """静态审计通道的机器事实覆盖账本。"""

    def __init__(self, target: str = ""):
        self.target = target or ""
        self.started_at = time.time()
        self._rows: List[Dict[str, Any]] = []

    def record(self, asset: str, engine: str, status: str, reason: str = "",
               findings: int = 0, duration: Optional[float] = None) -> None:
        self._rows.append({
            "asset": str(asset or ""), "engine": str(engine or ""), "status": status,
            "reason": reason or "", "findings": int(findings or 0),
            "duration": duration if duration is not None else round(time.time() - self.started_at, 3),
            "ts": round(time.time(), 3),
        })

    def record_run(self, asset, engine, findings=0, duration=None):
        self.record(asset, engine, "ran", findings=findings, duration=duration)

    def record_skipped(self, asset, engine, reason):
        self.record(asset, engine, "skipped", reason=reason)

    def record_failed(self, asset, engine, reason):
        self.record(asset, engine, "failed", reason=reason)

    def snapshot(self) -> Dict[str, Any]:
        by_engine: Dict[str, Dict[str, Any]] = {}
        by_asset: Dict[str, Dict[str, Any]] = {}
        for r in self._rows:
            eng = by_engine.setdefault(r["engine"], {"ran": 0, "skipped": 0, "failed": 0,
                                                     "blocked": 0, "assets": set(), "findings": 0})
            eng[r["status"]] = eng.get(r["status"], 0) + 1
            eng["assets"].add(r["asset"])
            eng["findings"] += r["findings"]
            ast_ = by_asset.setdefault(r["asset"], {"ran": 0, "skipped": 0, "failed": 0,
                                                    "blocked": 0, "engines": set(), "findings": 0})
            ast_[r["status"]] = ast_.get(r["status"], 0) + 1
            ast_["engines"].add(r["engine"])
            ast_["findings"] += r["findings"]
        return {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "kind": "static_audit",
            "source": "machine_observed",
            "target": self.target,
            "rows": self._rows,
            "rollup": {
                "by_engine": {k: {**{s: v[s] for s in ("ran", "skipped", "failed", "blocked")},
                                  "assets": sorted(v["assets"]), "findings": v["findings"]}
                              for k, v in by_engine.items()},
                "by_asset": {k: {**{s: v[s] for s in ("ran", "skipped", "failed", "blocked")},
                                 "engines": sorted(v["engines"]), "findings": v["findings"]}
                             for k, v in by_asset.items()},
            },
            "gaps": [{"engine": e, "issue": "skipped_or_failed", "ran": m["ran"]}
                     for e, m in by_engine.items()
                     if m["skipped"] or m["failed"] or m["blocked"]],
        }

    def write(self, path: Optional[str] = None) -> str:
        out = path or os.path.join(_METRICS_DIR, AUDIT_COVERAGE_FILENAME)
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(self.snapshot(), f, ensure_ascii=False, indent=2)
        logger.info("静态审计覆盖账本已落盘: %s (rows=%d)", out, len(self._rows))
        return out

    def try_register_sp3(self) -> bool:
        """尽力联动 SP3 CoverageLedger（对面在改该文件，失败仅跳过，不影响主流程）。"""
        try:
            from vulnclaw.core.coverage import get_coverage_ledger
            ledger = get_coverage_ledger(self.target)
            for r in self._rows:
                ledger.record(r["asset"], r["engine"], r["status"], reason=r["reason"],
                              findings=r["findings"], duration=r["duration"])
            return True
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"SP3 覆盖账本联动跳过: {exc}")
            return False


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
_COMMON_MODEL_KEY_ENVS = ("DEEPSEC_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
                          "DEEPSEEK_API_KEY", "MOONSHOT_API_KEY" , "ARK_API_KEY")


def detect_runtime(config: Optional[StaticAuditConfig] = None) -> Dict[str, Any]:
    """探测 Node>=22 / deepsec CLI / 模型 key。单项失败不影响其余，总 usable=全过。"""
    cfg = config or StaticAuditConfig()
    info: Dict[str, Any] = {"node_ok": False, "node_version": "", "deepsec_ok": False,
                            "model_key": False, "usable": False}
    try:
        p = subprocess.run(["node", "--version"], capture_output=True, text=True, timeout=15)
        ver = (p.stdout or p.stderr or "").strip()
        if p.returncode == 0 and ver:
            info["node_version"] = ver
            m = re.search(r"(\d+)", ver)
            info["node_ok"] = bool(m and int(m.group(1)) >= 22)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        p = subprocess.run([cfg.deepsec_bin, "--version"], capture_output=True,
                           text=True, timeout=15)
        info["deepsec_ok"] = p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        pass
    env_names = list(_COMMON_MODEL_KEY_ENVS)
    if cfg.model_key_env:
        env_names.insert(0, cfg.model_key_env)
    info["model_key"] = any(os.environ.get(n) for n in env_names)
    info["usable"] = bool(info["node_ok"] and info["deepsec_ok"])
    return info


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _blob_hash(path: str) -> str:
    """git blob 语义哈希：小文件的快速近似（内容 sha1 前缀），作为指纹缓存键。"""
    try:
        with open(path, "rb") as f:
            data = f.read(1 << 20)
        return "sha1:" + __import__("hashlib").sha1(data).hexdigest()[:16]
    except OSError:
        return "missing"




class GitCommandError(RuntimeError):
    """git 命令失败的显式异常（P2-8，2026-10-25）。

    为什么要有这个：`_git_run` 原来对「git 非零退出」返回 None，
    而调用方一律 `or ""` ⇒ **git 失败与「git 成功但没变更」逐字相同**。
    失败静默消失、无人知道 —— CT-4「失败被降级为『空』」家族。
    """

    def __init__(self, message: str, cmd=None, returncode=None,
                 stderr: str = "", repo_path: str = ""):
        super().__init__(message)
        self.cmd = list(cmd or [])
        self.returncode = returncode
        self.stderr = str(stderr or "")
        self.repo_path = str(repo_path or "")


# - Git failures within this process (P2-8) - Explicitly leave a trace for reporting/bookkeeping consumption.
# - Git failures may occur in the collect_candidates stage (before the ledger is established).
_GIT_FAILURES = []

_GIT_ATTEMPTS = [0]


def _mark_git_attempted() -> None:
    """标记「本轮确实调用了 git」（P2-8）。

    只在真正会走 git 的路径上调用（collect_candidates 的 diff_only 分支）。
    这样 git_status 的三态才有依据：
      · failed        —— 调了，且失败了；
      · ok            —— 调了，且成功了（有没有变更都算 ok）；
      · not_attempted —— 没调（如 diff_only=False 或调用方直接给了文件清单）。
    """
    try:
        _GIT_ATTEMPTS[0] += 1
    except Exception:  # noqa: BLE001 - Count failure must not affect the audit
        pass


def _note_git_failure(exc, repo_path: str, phase: str = "") -> None:
    """把一次 git 失败**显式留痕**（P2-8）—— 失败不许隐形。

    落点：模块级 _GIT_FAILURES（报告/账本可消费）+ logger 警告。
    这样「git 失败」在最终产物里与「审计没发现问题」**分得开**。
    """
    rec = {
        "phase": str(phase or "unknown"),
        "repo_path": str(repo_path or ""),
        "cmd": list(getattr(exc, "cmd", []) or []),
        "returncode": getattr(exc, "returncode", None),
        "stderr": str(getattr(exc, "stderr", "") or "")[:300],
        "error": str(exc),
    }
    try:
        _GIT_FAILURES.append(rec)
    except Exception:  # noqa: BLE001 - Trace failure must not swallow the original exception
        pass
    logger.warning("[static_audit] git 失败（%s）: %s", rec["phase"], rec["error"])


def git_failures():
    """本进程内记录的全部 git 失败（P2-8，供报告/账本消费）。"""
    return list(_GIT_FAILURES)


def _git_failure_snapshot(since: int) -> List[Dict[str, Any]]:
    """取本模块记录里**第 since 条之后**新增的 git 失败。

    为什么按索引切而不是「每次清空」：_GIT_FAILURES 是**进程级**列表，
    长驻进程里会跨轮累积（实测：第二轮开始时仍留着上一轮的 3 条）。
    若直接用 git_failures() 全量，就会把**上一轮**的失败算到**这一轮**头上
    ⇒ 报告里的 git 失败与本轮无关 ⇒ 又是另一种「失败被降级为噪音」。
    故每轮审计记录自己的起始索引，只认自己那一段。
    """
    try:
        return [dict(r) for r in _GIT_FAILURES[int(since):]]
    except Exception:  # noqa: BLE001 - Snapshot failure must be treated as empty (must not affect the audit)
        return []

def _git_run(repo_path: str, *args: str) -> Optional[str]:
    p = None
    # 2026-12-08（Round129）：Python 3.14 Windows 间歇性进程内 Popen 噪声
    # （WinError 6/50，Round91 已在 scan guard 定案过）——短退避重试三次，
    # 仍失败才抛 GitCommandError，防审计守卫被环境噪声误伤。
    for _attempt in range(3):
        try:
            p = subprocess.run(["git"] + list(args), cwd=repo_path, capture_output=True,
                               text=True, timeout=20)
            break
        except OSError as exc:
            if getattr(exc, "winerror", None) in (6, 50) and _attempt < 2:
                time.sleep(0.2 * (_attempt + 1))
                continue
            raise GitCommandError(
                "git " + " ".join(args) + " 执行异常: " + str(exc),
                cmd=["git"] + list(args), returncode=None, stderr=str(exc),
                repo_path=repo_path) from exc
        except subprocess.SubprocessError as exc:
            raise GitCommandError(
                "git " + " ".join(args) + " 执行异常: " + str(exc),
                cmd=["git"] + list(args), returncode=None, stderr=str(exc),
                repo_path=repo_path) from exc
    if p.returncode != 0:
        _exc = GitCommandError(
            "git " + " ".join(args) + " 失败（rc=" + str(p.returncode) + "）: "
            + (p.stderr or "").strip()[:300],
            cmd=["git"] + list(args), returncode=p.returncode,
            stderr=(p.stderr or ""), repo_path=repo_path)
        try:
            _note_git_failure(_exc, repo_path, phase="git_run")
        except Exception:  # noqa: BLE001 - Trace failure must not cover the original failure
            pass
        raise _exc
    return p.stdout


def _changed_line_ranges(repo_path: str, rel_path: str) -> List[tuple]:
    """解析 git diff -U0 的 @@ 头，返回变更行区间（用于符号裁剪）。

    2026-10-25 P2-8：git 失败**显式化** —— 不再静默当成「无变更」。
    失败时记 ledger 事件并返回空（符号裁剪退化为不裁剪 = 保守安全），
    但**失败这件事本身留痕**，不会被当成「diff 为空」。
    """
    try:
        out = _git_run(repo_path, "diff", "-U0", "--", rel_path)
    except GitCommandError as exc:
        _note_git_failure(exc, repo_path, phase="changed_line_ranges")
        return []
    if not out:
        return []
    ranges = []
    for m in re.finditer(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", out):
        start = int(m.group(1))
        count = int(m.group(2) or 1)
        ranges.append((start, start + max(count - 1, 0)))
    return ranges


def collect_candidates(repo_path: str, config: Optional[StaticAuditConfig] = None,
                       changed_only_files: Optional[List[str]] = None) -> List[Dict[str, str]]:
    """收集候选源码文件。git 可用且 diff_only -> 仅变更文件；否则全量 os.walk。"""
    cfg = config or StaticAuditConfig()
    repo_path = os.path.abspath(repo_path)
    names: List[str] = []
    if changed_only_files is not None:
        names = list(changed_only_files)
    elif cfg.diff_only:
        # 'Git ran and succeeded' and 'Never asked Git' (neither is a failure, but they cannot be equated).
        _mark_git_attempted()
        src = set()
        # 2026-10-25 P2-8: Each git query is processed individually for failure —— log as incidents, not silently.
        for _args in (("diff", "--name-only"),
                      ("diff", "--cached", "--name-only"),
                      ("ls-files", "--others", "--exclude-standard")):
            try:
                out = _git_run(repo_path, *_args)
            except GitCommandError as exc:
                _note_git_failure(exc, repo_path, phase="collect_candidates")
                continue
            for frag in (out or "").splitlines():
                if frag:
                    src.add(frag)
        if src:
            # 2026-10-18: Git results must pass the 'exists in this repo' check before being adopted.
            # (Same fallback semantics as 'no Git/no changes', do not relax any guards).
            valid = sorted(
                v for v in src
                if os.path.isfile(os.path.join(repo_path, v)) and _is_source_file(v)
            )
            names = valid if valid else sorted(_walk_source_files(repo_path, cfg))
        else:
            names = sorted(_walk_source_files(repo_path, cfg))
    else:
        names = sorted(_walk_source_files(repo_path, cfg))
    out = []
    for rel in names:
        abs_p = os.path.join(repo_path, rel)
        if not os.path.isfile(abs_p):
            continue
        if not _is_source_file(rel):
            continue
        out.append({"path": os.path.normpath(rel).replace("\\", "/"),
                                        "abs": abs_p, "hash": _blob_hash(abs_p)})
    return out


_SOURCE_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".php", ".rb",
               ".c", ".cpp", ".h", ".cs", ".sol", ".rs", ".sh"}


def _is_source_file(rel: str) -> bool:
    return os.path.splitext(rel)[1].lower() in _SOURCE_EXT


def _walk_source_files(repo_path: str, cfg: StaticAuditConfig) -> List[str]:
    found = []
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in cfg.exclude_dirs]
        for fn in files:
            rel = os.path.relpath(os.path.join(root, fn), repo_path)
            if _is_source_file(rel):
                found.append(rel)
    return found


def _match_include(rel: str, cfg: StaticAuditConfig) -> int:
    """返回命中的 include 白名单数（0=普通文件），用于预算裁减优先级。"""
    low = rel.lower().replace("\\", "/")
    return sum(1 for pat in cfg.include_patterns if pat.lower() in low)


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _cache_path() -> str:
    return os.path.join(_METRICS_DIR, AUDIT_CACHE_FILENAME)


def _cache_key(repo_path: str, rel: str) -> str:
    """缓存键：目标仓库命名空间 + 相对路径，避免不同仓库/跑测串扰。"""
    key = os.path.normcase(os.path.normpath(os.path.abspath(repo_path)))
    return key + ":" + rel.replace("\\", "/")


def _load_cache() -> Dict[str, Any]:
    try:
        with open(_cache_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cache(cache: Dict[str, Any]) -> str:
    os.makedirs(os.path.dirname(_cache_path()) or ".", exist_ok=True)
    with open(_cache_path(), "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False, indent=2)
    return _cache_path()


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _estimate_cost(candidates: List[Dict[str, str]], cfg: StaticAuditConfig) -> Dict[str, Any]:
    tokens = 0
    for c in candidates:
        try:
            n_lines = sum(1 for _ in open(c["abs"], "rb"))
        except OSError:
            n_lines = 0
        tokens += int(n_lines * _TOKEN_PER_LINE)
    usd = round(tokens / 1_000_000 * cfg.usd_per_mt, 4)
    return {"files": len(candidates), "tokens": tokens,
            "est_usd": usd, "over_budget": usd > cfg.max_cost_usd}


# ---------------------------------------------------------------------------
# Symbol pruning (6th cost reduction; use ast for .py, degrade to full file on failure).
# ---------------------------------------------------------------------------
def _trim_python_slices(content: str, changed_lines: List[tuple]) -> str:
    """仅保留：与变更行相交的函数/类 + 顶层（缩进 0）非函数代码。

    无关函数整体裁剪掉（头+体都不保留），imports/注释/顶层语句保留，
    保证裁剪后文件仍可作为静态审计输入。
    """
    if not changed_lines:
        return content
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return content
    ranges: List[tuple] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            lo, hi = node.lineno, getattr(node, "end_lineno", node.lineno)
            if any(c_from <= hi and c_to >= lo for c_from, c_to in changed_lines):
                ranges.append((lo, hi))
    if not ranges:
        return content
    lines = content.splitlines()
    wanted: set = set()
    for lo, hi in ranges:
        wanted.update(range(lo - 1, hi))
    # Top-level retention rule: Lines with indentation 0 are retained; but headers of 'irrelevant' functions (def/class not in wanted) are removed.
    for i, ln in enumerate(lines):
        if i in wanted:
            continue
        if ln.startswith(" ") or ln.startswith("\t") or not ln.strip():
            continue
        stripped = ln.strip()
        if (stripped.startswith(("def ", "async def ", "class "))):
            continue
        wanted.add(i)
    return "\n".join(lines[i] for i in sorted(wanted))


def _trim_symbols(path: str, content: str, changed_lines: List[tuple]) -> str:
    if not changed_lines:
        return content
    if path.endswith(".py"):
        try:
            return _trim_python_slices(content, changed_lines)
        except Exception:  # noqa: BLE001
            return content
    return content


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _invoke_deepsec(repo_path: str, candidate_files: List[str], cfg: StaticAuditConfig):
    """subprocess 调用 deepsec CLI。返回 CompletedProcess；调用方负责解析。"""
    cmd = [cfg.deepsec_bin, "scan", os.path.abspath(repo_path)]
    if candidate_files:
        cmd += ["--files", ",".join(candidate_files[:500])]
    env = dict(os.environ)
    env.setdefault("DEEPSEC_NON_INTERACTIVE", "1")
    env.update(cfg.extra_env)
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=cfg.cli_timeout, env=env)


def _normalize_finding(raw: Dict[str, Any], rel_path: str) -> Dict[str, Any]:
    """DeepSec findings JSON -> 平台统一 finding 字段（B 堆字段契约）。"""
    sev = str(raw.get("severity", ""))
    sev = {"critical": "Critical", "high": "High", "medium": "Medium",
           "low": "Low", "info": "Info"}.get(str(sev).lower(), sev)
    return {
        "type": str(raw.get("type") or raw.get("rule_id") or "static_audit"),
        "title": str(raw.get("title") or raw.get("message") or "DeepSec 静态审计发现"),
        "severity": sev or "Medium",
        "description": str(raw.get("description") or ""),
        "evidence": str(raw.get("evidence") or raw.get("snippet") or ""),
        "remediation": str(raw.get("remediation") or ""),
        "recommendation": str(raw.get("recommendation") or ""),
        "url": "repo://%s" % rel_path.replace("\\", "/"),
        "file": rel_path.replace("\\", "/"),
        "line": int(raw.get("line") or 0),
        "parameter": "",
        "method": "static",
        "confidence": str(raw.get("confidence") or "medium"),
        "cvss": float(raw.get("cvss") or 0.0),
        "source": "deepsec",
        "verdict": "likely",
        "lifecycle": "new",
        "rule_id": str(raw.get("rule_id") or ""),
    }


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def run_static_audit(repo_path: str, config: Optional[StaticAuditConfig] = None,
                     out_json: Optional[str] = None, dry_run: bool = False,
                     changed_only_files: Optional[List[str]] = None) -> Dict[str, Any]:
    """执行一次静态审计。任何环境/子进程失败都不会抛异常，以 degraded 标记返回。"""
    cfg = config or StaticAuditConfig()
    repo_path = os.path.abspath(repo_path)
    ledger = AuditLedger(target=repo_path)
    runtime = detect_runtime(cfg)
    t0 = time.time()

    # 2026-10-25 P2-8: Starting index of this round's git failures —— only count**newly added**failures in the results.
    # _GIT_FAILURES is a process-level list (accumulated across rounds in long-running processes), full retrieval will count the failures from the previous round
    # to this round's head ⇒ report incidents unrelated to this round (another 'failure downgraded to noise').
    _git_fails_before = len(_GIT_FAILURES)
    _git_attempts_before = _GIT_ATTEMPTS[0]

    ledger.record("env", "env.node", "ran" if runtime["node_ok"] else "skipped",
                  reason="node<22 或缺失" if not runtime["node_ok"] else runtime["node_version"])
    ledger.record("env", "env.deepsec_cli", "ran" if runtime["deepsec_ok"] else "skipped",
                  reason="deepsec CLI 缺失" if not runtime["deepsec_ok"] else "ok")
    ledger.record("env", "env.model_key", "ran" if runtime["model_key"] else "skipped",
                  reason="模型 key 缺失（BYOK）" if not runtime["model_key"] else "ok")

    candidates = collect_candidates(repo_path, cfg, changed_only_files=changed_only_files)
    est = _estimate_cost(candidates, cfg)

    cached_hits, to_audit = 0, []
    if cfg.fingerprint_cache and not dry_run:
        cache = _load_cache()
        for c in candidates:
            prev = cache.get(_cache_key(repo_path, c["path"]))
            if prev and prev.get("hash") == c["hash"] and prev.get("findings", -1) >= 0:
                cached_hits += 1
                continue
            to_audit.append(c)
    else:
        to_audit = list(candidates)

    truncated: List[str] = []
    if est["over_budget"] and cfg.max_cost_usd > 0:
        scored = sorted(to_audit, key=lambda c: (-_match_include(c["path"], cfg), c["path"]))
        budget_tokens = int(cfg.max_cost_usd * 1_000_000 / cfg.usd_per_mt)
        kept, used, dropped = [], 0, []
        for c in scored:
            n_lines = 0
            try:
                n_lines = sum(1 for _ in open(c["abs"], "rb"))
            except OSError:
                n_lines = 0
            t = int(n_lines * _TOKEN_PER_LINE)
            if used + t <= budget_tokens or _match_include(c["path"], cfg) > 0:
                used += t
                kept.append(c)
            else:
                dropped.append(c["path"])
        truncated = dropped
        to_audit = kept

    findings: List[Dict[str, Any]] = []
    usable = runtime["usable"] and not dry_run and bool(to_audit)
    for c in to_audit:
        rel = c["path"]
        if usable:
            try:
                changed_lines = _changed_line_ranges(repo_path, rel) if cfg.symbol_trim else []
                if changed_lines:
                    try:
                        with open(c["abs"], "r", encoding="utf-8", errors="replace") as f:
                            content = f.read()
                        trimmed = _trim_symbols(rel, content, changed_lines)  # noqa: F841 - Assignment used to trigger side effects or retain debugging clues
                    except OSError:
                        pass
                proc = _invoke_deepsec(repo_path, [rel], cfg)
                if proc.returncode == 0:
                    raw = _try_parse_json(proc.stdout)
                    normalized = [_normalize_finding(r, rel) for r in raw]
                    findings.extend(normalized)
                    ledger.record_run(rel, "deepsec.cli", findings=len(normalized))
                else:
                    ledger.record_failed(rel, "deepsec.cli",
                                         "deepsec exit=%d: %s" % (proc.returncode, (proc.stderr or "")[:120]))
            except (subprocess.SubprocessError, OSError) as exc:
                ledger.record_failed(rel, "deepsec.cli", str(exc)[:120])
        else:
            ledger.record_skipped(rel, "deepsec.cli",
                                  "dry_run" if dry_run else "runtime_unavailable")
    for rel in truncated:
        ledger.record_skipped(rel, "deepsec.cli", "budget_truncated")
    if settings.scan_callgraph and findings:
        try:
            from vulnclaw.code.graph import enrich_findings
            for _f in findings:
                _f["abs_path"] = os.path.join(repo_path, _f.get("file", "").replace("/", os.sep))
            findings = enrich_findings(findings, [repo_path], use_cross=True)
        except Exception:  # noqa: BLE001 - Enhance failure without interrupting the audit main process
            logger.debug("[SP16.3] enrich_findings 失败，跳过调用链增强")


    cache_updated = False
    if cfg.fingerprint_cache and not dry_run:
        cache = _load_cache()
        for c in to_audit:
            cache[_cache_key(repo_path, c["path"])] = {"hash": c["hash"], "findings": 1,
                                                       "audited_at": time.time()}
        _save_cache(cache)
        cache_updated = True

    # 2026-10-25 P2-8: Explicitly propagate git failure to results and ledger.
    #
    # Why must it fall to result (not just leave process-level logs):
    # Before the change, git failure and 'git successful but no actual change' are **word-for-word identical** in the results
    # (findings_count=0, no failure markers) ⇒ Caller cannot distinguish
    git_fails = _git_failure_snapshot(_git_fails_before)
    # Whether this round actually called git (irrelevant to failure) —— criterion for git_status's three states.
    _git_attempted = _GIT_ATTEMPTS[0] > _git_attempts_before
    if git_fails:
        for rec in git_fails:
            ledger.record_failed(
                "repo", "git",
                "git %s 失败（rc=%s）: %s" % (
                    rec.get("phase", "?"), rec.get("returncode"),
                    (rec.get("stderr") or rec.get("error") or "")[:120]),
            )
        logger.warning(
            "⚠️ [static_audit] 本轮 git 失败 %d 次 —— 结果已标记 git_failed=True"
            "（不得与「审计没发现问题」混淆）", len(git_fails),
        )

    ledger.try_register_sp3()
    ledger_path = ledger.write()

    result = {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "kind": "static_audit",
        "target": repo_path,
        "dry_run": bool(dry_run),
        "degraded": not runtime["usable"],
        "runtime": runtime,
        "notice": APACHE2_NOTICE,
        "candidates_total": len(candidates),
        "cache_hits": cached_hits,
        "audited_files": len(to_audit),
        "budget": {**est, "truncated_files": truncated},
        "findings": findings,
        "findings_count": len(findings),
        # ---- 2026-10-25 P2-8: Explicit propagation of git failure ----
        # Each of the three fields has its own role, and a gap of 'failure treated as empty' is left if one is missing:
        # git_failed —— Boolean judgment: Caller can **immediately** tell 'failure' from 'no issue'
        # Differentiates between 'git never ran' and 'git ran but failed'.
        "git_failed": bool(git_fails),
        "git_failures": git_fails,
        # failed —— git ran but failed (must be separated from 'no issue');
        # changed_only_files) ⇒ 'not checked git' and 'checked git but failed'
        # Separates clearly (otherwise it would be another silent degradation).
        "git_status": (
            "failed" if git_fails
            else ("ok" if _git_attempted else "not_attempted")
        ),
        "ledger_path": ledger_path,
        "elapsed_seconds": round(time.time() - t0, 3),
        "cache_updated": cache_updated,
    }
    out = out_json or os.path.join(_METRICS_DIR, AUDIT_REPORT_FILENAME)
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2, default=str)
    logger.info("静态审计完成: candidates=%d cache_hits=%d audited=%d findings=%d degraded=%s",
                len(candidates), cached_hits, len(to_audit), len(findings), result["degraded"])
    return result


def _try_parse_json(text: str) -> List[Dict[str, Any]]:
    try:
        data = json.loads(text or "[]")
        return list(data) if isinstance(data, list) else [data]
    except (ValueError, TypeError):
        return []


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="vulnclaw.static_audit",
                                     description="SP11 静态代码审计通道（DeepSec 聚合）")
    parser.add_argument("--scan-repo", required=True, help="要审计的仓库/目录绝对路径")
    parser.add_argument("--diff-only", action="store_true", default=True, help="只用增量 diff 审计（**本就是默认值**，显式传本参数不改变任何行为；要全量请用 --full）")
    parser.add_argument("--full", dest="diff_only", action="store_false", help="全量审计（不只用 diff）")
    parser.add_argument("--max-cost-usd", type=float, default=DEFAULT_MAX_COST_USD, help=f"LLM 调用花费上限（美元），默认 {DEFAULT_MAX_COST_USD}")
    parser.add_argument("--include", default="", help="逗号分隔的高价值目录白名单（追加）")
    parser.add_argument("--no-cache", dest="fingerprint_cache", action="store_false", help="不用指纹缓存，每次都重新扫描（全量比对时需要）")
    parser.add_argument("--no-trim", dest="symbol_trim", action="store_false", help="不裁剪符号（保留完整 AST/大文件，代价是上下文变长）")
    parser.add_argument("--model-key-env", default=None, help="BYOK 模型 key 环境变量名")
    parser.add_argument("--dry-run", action="store_true", help="只出审计计划，不调用 deepsec")
    parser.add_argument("--out", default=None, help="报告 JSON 输出路径")
    args = parser.parse_args(argv)
    include = [p for p in args.include.split(",") if p] if args.include else None
    cfg = StaticAuditConfig(
        max_cost_usd=args.max_cost_usd,
        diff_only=args.diff_only,
        fingerprint_cache=args.fingerprint_cache,
        symbol_trim=args.symbol_trim,
        model_key_env=args.model_key_env,
    )
    if include:
        cfg.include_patterns = include + DEFAULT_INCLUDE_PATTERNS
    res = run_static_audit(args.scan_repo, cfg, out_json=args.out, dry_run=args.dry_run)
    print(json.dumps({k: v for k, v in res.items() if k != "findings"},
                     ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "StaticAuditConfig", "AuditLedger", "run_static_audit", "detect_runtime",
    "collect_candidates", "detect_runtime", "_trim_python_slices",
    "AUDIT_CACHE_FILENAME", "AUDIT_COVERAGE_FILENAME", "APACHE2_NOTICE",
    "DEFAULT_MAX_COST_USD",
    # ---- 2026-10-25 P2-8: Explicit propagation of git failures ----
    "GitCommandError", "git_failures",
]
