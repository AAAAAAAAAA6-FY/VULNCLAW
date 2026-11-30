#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""asset_monitor.py — 资产增量/监控闭环编排（最小可用 CLI）。

流程：读两份扫描报告 JSON → 同口径 diff（对齐
src/vulnclaw/core/report_generator.py::_scan_diff_vs_baseline，L1887 起：
crawled_endpoints+js_endpoints 抽端点、vulnerabilities 按 (url, type) 配对、
清单 sorted 后 [:200] 截断）→ diff 非空时生成复扫任务清单（每端点一行 URL）→
可选调用 --rescan-cmd 模板（{url} 占位替换；默认 dry-run 只打印不执行）→
告警写 --alert-file JSONL（追加，ts / kind=findings_delta / 计数 / 清单≤200）→
console 摘要。

用法：
  python scripts/asset_monitor.py --prev report1.json --curr report2.json \
      [--rescan-dir DIR] [--alert-file PATH] \
      [--rescan-cmd "vulnclaw scan -t {url} --profile fast --no-proxy"] [--exec]

退出码：
  0 = 成功（有差异 / 无差异都算成功）
  2 = 输入文件缺失 / 不可读 / 不可解析
  1 = 其他未预期异常

默认 dry-run：--rescan-cmd 只打印将执行的命令（[dry-run] 前缀），
不产生任何子进程；只有显式加 --exec 才真正执行（shlex 切分后直接 exec，
不走 shell）。
"""
import os
import sys

# ============================================================
# 1. Block bytecode cache (covers py_compile + child processes too)
#    Note: env vars alone don't cover "python -m py_compile %s"; launcher
#    (see .bat / .ps1 templates) MUST also set them.
# ============================================================
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("PYTHONPYCACHEPREFIX", "")
sys.dont_write_bytecode = True

# ============================================================
# 2. Redirect Nuclei / uncover HOME into _runtime_cache/tools/
#    Prevents project-root .config/ from reappearing.
# ============================================================
_HERE = os.path.dirname(os.path.abspath(__file__))
# Heuristic: if __file__ lives under scripts/ / tests/ / ... go up one level.
if os.path.basename(_HERE) in {"scripts", "tests", "dashboard", "thirdparty", "distributed", "_runtime_cache", "code", "deepsec", "dag", "engines", "ai", "core", "modules", "config"}:
    _PROJECT_ROOT = os.path.dirname(_HERE)
else:
    _PROJECT_ROOT = _HERE
_RT = os.path.join(_PROJECT_ROOT, "_runtime_cache", "tools")
for _sub in ("", "nuclei", "uncover"):
    try:
        os.makedirs(os.path.join(_RT, _sub), exist_ok=True)
    except Exception:
        pass
for _k, _v in (
    ("HOME",               _RT),
    ("USERPROFILE",        _RT),
    ("NUCLEI_CONFIG_DIR",  os.path.join(_RT, "nuclei")),
    ("UNCOVER_CONFIG_DIR", os.path.join(_RT, "uncover")),
):
    os.environ[_k] = _v

# ============================================================
# 3. Windows stdout/stderr UTF-8 + disable tqdm bars
# ============================================================
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("TQDM_DISABLE", "1")
if sys.platform.startswith("win"):
    import io as _io
    for _name in ("stdout", "stderr"):
        _stream = getattr(sys, _name)
        try:
            if hasattr(_stream, "reconfigure"):
                _stream.reconfigure(encoding="utf-8", errors="replace")
                continue
        except Exception:
            pass
        if hasattr(_stream, "buffer"):
            try:
                setattr(sys, _name, _io.TextIOWrapper(_stream.buffer, encoding="utf-8", errors="replace", line_buffering=True))
            except Exception:
                pass

import argparse
import json
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path

# 与 report_generator._scan_diff_vs_baseline 同口径：清单最多 200 条
DIFF_CAP = 200
DEFAULT_RESCAN_DIR = os.path.join(_PROJECT_ROOT, "_runtime_cache", "tmp")
ALERT_KIND = "findings_delta"


def _extract_endpoints(report):
    """同口径：crawled_endpoints（dict.url 或字符串）+ js_endpoints（字符串）。"""
    out = set()
    if not isinstance(report, dict):
        return out
    for x in (report.get("crawled_endpoints") or []):
        try:
            out.add(str(x.get("url") if isinstance(x, dict) else x))
        except Exception:
            pass
    for x in (report.get("js_endpoints") or []):
        if isinstance(x, str) and x:
            out.add(x)
    return out


def _extract_findings(report):
    """同口径：vulnerabilities 按 (url, type) 配对去重。"""
    out = {}
    if not isinstance(report, dict):
        return out
    for x in (report.get("vulnerabilities") or []):
        if not isinstance(x, dict):
            continue
        key = (str(x.get("url") or ""), str(x.get("type") or ""))
        out[key] = x
    return out


def _finding_row(v):
    return {
        "url": str(v.get("url") or ""),
        "type": str(v.get("type") or ""),
        "severity": str(v.get("severity") or ""),
    }


def diff_reports(prev, curr):
    """两版报告差异；字段口径与 report_generator._scan_diff_vs_baseline 一致。"""
    cur_eps, base_eps = _extract_endpoints(curr), _extract_endpoints(prev)
    cur_fs, base_fs = _extract_findings(curr), _extract_findings(prev)
    cur_ks, base_ks = set(cur_fs), set(base_fs)
    return {
        "available": True,
        "endpoints_new": len(cur_eps - base_eps),
        "endpoints_lost": len(base_eps - cur_eps),
        "findings_new": len(cur_ks - base_ks),
        "findings_lost": len(base_ks - cur_ks),
        "endpoints_new_list": sorted(cur_eps - base_eps)[:DIFF_CAP],
        "endpoints_lost_list": sorted(base_eps - cur_eps)[:DIFF_CAP],
        "findings_new_list": [_finding_row(cur_fs[k]) for k in sorted(cur_ks - base_ks)][:DIFF_CAP],
        "findings_lost_list": [_finding_row(base_fs[k]) for k in sorted(base_ks - cur_ks)][:DIFF_CAP],
        "baseline_scan_time": prev.get("scan_time") if isinstance(prev, dict) else None,
        "current_scan_time": curr.get("scan_time") if isinstance(curr, dict) else None,
    }


def write_rescan_list(endpoints_new_list, rescan_dir, ts_compact):
    """新增端点 → 复扫任务清单（每端点一行 URL）。无新端点返回 None（不落空文件）。"""
    if not endpoints_new_list:
        return None
    d = Path(rescan_dir)
    d.mkdir(parents=True, exist_ok=True)
    path = d / ("rescan_targets_" + ts_compact + ".txt")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for url in endpoints_new_list:
            f.write(str(url) + "\n")
    return str(path)


def build_rescan_commands(template, endpoints_new_list):
    """命令模板 {url} 占位替换（用 replace 而非 str.format，避免模板中其他花括号干扰）。"""
    if not template:
        return []
    return [template.replace("{url}", str(u)) for u in endpoints_new_list]


def run_rescan_commands(commands, do_exec):
    """默认 dry-run 只打印；--exec 才真正执行（shlex 切分、无 shell、每条独立容错）。"""
    results = []
    for cmd in commands:
        if not do_exec:
            print("[asset_monitor][dry-run] " + cmd)
            results.append({"cmd": cmd, "mode": "dry-run", "rc": None})
            continue
        try:
            argv = shlex.split(cmd)
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=600)
            print("[asset_monitor][rescan] rc=%s cmd=%s" % (proc.returncode, cmd))
            results.append({"cmd": cmd, "mode": "exec", "rc": proc.returncode})
        except Exception as exc:
            print("[asset_monitor][rescan] ERROR cmd=%s: %s" % (cmd, exc), file=sys.stderr)
            results.append({"cmd": cmd, "mode": "exec", "rc": None, "error": str(exc)})
    return results


def append_alert(alert_file, ts, diff, rescan_list_path):
    """告警 JSONL：追加一行。字段名与 scan_version_diff 口径一致；findings_new_list ≤200。"""
    record = {
        "ts": ts,
        "kind": ALERT_KIND,
        "endpoints_new": diff["endpoints_new"],
        "endpoints_lost": diff["endpoints_lost"],
        "findings_new": diff["findings_new"],
        "findings_lost": diff["findings_lost"],
        "endpoints_new_list": diff["endpoints_new_list"],
        "endpoints_lost_list": diff["endpoints_lost_list"],
        "findings_new_list": diff["findings_new_list"],
        "findings_lost_list": diff["findings_lost_list"],
        "baseline_scan_time": diff["baseline_scan_time"],
        "current_scan_time": diff["current_scan_time"],
        "rescan_list": rescan_list_path,
    }
    path = Path(alert_file)
    if path.parent and str(path.parent):
        path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    return str(path)


def build_parser():
    p = argparse.ArgumentParser(
        prog="asset_monitor",
        description="资产增量监控：两份扫描报告 diff → 新增面复扫任务 → 告警 JSONL（默认 dry-run）",
    )
    p.add_argument("--prev", required=True, help="上一轮（基线）扫描报告 JSON")
    p.add_argument("--curr", required=True, help="本轮扫描报告 JSON")
    p.add_argument("--rescan-dir", default=DEFAULT_RESCAN_DIR,
                   help="复扫任务清单输出目录（默认 _runtime_cache/tmp；文件名 rescan_targets_<ts>.txt）")
    p.add_argument("--alert-file", default=None, help="告警 JSONL 文件（追加写；仅 diff 非空时写入）")
    p.add_argument("--rescan-cmd", default=None,
                   help='复扫命令模板，含 {url} 占位，如 "vulnclaw scan -t {url} --profile fast --no-proxy"')
    p.add_argument("--exec", dest="do_exec", action="store_true",
                   help="真正执行 --rescan-cmd 生成的命令（默认 dry-run 只打印，零子进程副作用）")
    p.add_argument("--interval", type=float, default=None,
                   help="循环模式：每 N 秒执行一轮（缺省单次执行后退出）")
    p.add_argument("--max-rounds", type=int, default=None,
                   help="循环模式最大轮数（调试用）")
    return p


def _run_once(args):
    prev_path, curr_path = Path(args.prev), Path(args.curr)
    for label, p in (("--prev", prev_path), ("--curr", curr_path)):
        if not p.is_file():
            print("[asset_monitor] ERROR 输入文件缺失: %s -> %s" % (label, p), file=sys.stderr)
            return 2
    try:
        prev = json.loads(prev_path.read_text(encoding="utf-8"))
        curr = json.loads(curr_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("[asset_monitor] ERROR 输入不可读/不可解析: %s" % exc, file=sys.stderr)
        return 2
    if not isinstance(prev, dict) or not isinstance(curr, dict):
        print("[asset_monitor] ERROR 输入不是报告结构（非 dict），无法比较", file=sys.stderr)
        return 2

    diff = diff_reports(prev, curr)
    has_diff = any(diff[k] for k in ("endpoints_new", "endpoints_lost", "findings_new", "findings_lost"))
    now = datetime.now(timezone.utc)
    ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_compact = now.strftime("%Y%m%dT%H%M%SZ")

    rescan_list_path = None
    rescan_results = []
    alert_path = None
    if has_diff:
        rescan_list_path = write_rescan_list(diff["endpoints_new_list"], args.rescan_dir, ts_compact)
        rescan_results = run_rescan_commands(
            build_rescan_commands(args.rescan_cmd, diff["endpoints_new_list"]), args.do_exec)
        if args.alert_file:
            alert_path = append_alert(args.alert_file, ts, diff, rescan_list_path)

    print("[asset_monitor] prev=%s curr=%s" % (prev_path, curr_path))
    print("[asset_monitor] endpoints_new=%d endpoints_lost=%d findings_new=%d findings_lost=%d" % (
        diff["endpoints_new"], diff["endpoints_lost"], diff["findings_new"], diff["findings_lost"]))
    print("[asset_monitor] rescan_list=%s" % (rescan_list_path or "-"))
    if rescan_results:
        print("[asset_monitor] rescan_cmds=%d mode=%s" % (len(rescan_results), "exec" if args.do_exec else "dry-run"))
    print("[asset_monitor] alert=%s" % (alert_path or "-"))
    print("[asset_monitor] RESULT=%s" % ("DIFF" if has_diff else "NO_DIFF"))
    return 0




def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.interval and args.interval > 0:
        import time
        rounds = 0
        while True:
            _run_once(args)
            rounds += 1
            if args.max_rounds is not None and rounds >= args.max_rounds:
                break
            time.sleep(args.interval)
        return 0
    return _run_once(args)
if __name__ == "__main__":
    raise SystemExit(main())
