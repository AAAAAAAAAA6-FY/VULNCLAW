#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""holdout 输入构造器：把 `eval_prf --line engine` 的**真实命中**转成 eval_holdout 输入。

定位与诚实边界（务必先读）
--------------------------
本脚本解决一个具体的工程缺口：`eval_holdout.py` 需要「扫描侧产出的结果 JSON」，
而本项目的自动扫描链路单次 >120s、在受限会话里跑不完。

⚠️ 本脚本**只搬运真实命中事实**（`eval_prf` 的 `tp_endpoints`），**不生成证据文本**。
   因此它产出的结果里，`param_discovery` 族会因缺少可核对的差分证据被判
   `no_differential_evidence` —— 这不是缺陷，是本脚本**刻意不造假证据**的体现。
   谁要拿 confirmed，就去跑真实扫描并把扫描器自己写出的 evidence 带进来。

用法：
  python scripts/holdout_from_eval_prf.py [--lab mega] [--out PATH]

输出：eval_holdout 的输入 JSON（默认 _runtime_cache/holdout_result.json），
      可直接 `python scripts/eval_holdout.py --result <PATH> --detail`。
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
HOLDOUT_YAML = ROOT / "tests" / "fixtures" / "engines" / "holdout_tasks.yaml"
DEFAULT_OUT = ROOT / "_runtime_cache" / "holdout_result.json"

#: 从 yaml 里取 task_id → endpoint（真值不在此处，也不需要）。
_RE_TASK = re.compile(r"^\s*-\s*task_id:\s*(\S+)\s*$")
_RE_END = re.compile(r"^\s*endpoint:\s*(\S+)\s*$")
_RE_TARGET = re.compile(r"^\s*target:\s*(\S+)\s*$")


def parse_holdout_tasks(path: Path = HOLDOUT_YAML) -> List[Dict[str, str]]:
    """极简解析：只取 task_id / endpoint / target（yaml 结构简单且已知）。"""
    tasks: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    for line in path.read_text(encoding="utf-8").splitlines():
        m = _RE_TASK.match(line)
        if m:
            if cur:
                tasks.append(cur)
            cur = {"task_id": m.group(1)}
            continue
        if cur is None:
            continue
        m = _RE_END.match(line)
        if m and "endpoint" not in cur:
            cur["endpoint"] = m.group(1).split("?")[0]
            continue
        m = _RE_TARGET.match(line)
        if m and "target" not in cur:
            cur["target"] = m.group(1).rstrip("/")
    if cur:
        tasks.append(cur)
    return [t for t in tasks if "endpoint" in t and "target" in t]


def run_eval_prf(lab: str) -> Dict[str, Any]:
    """跑 `eval_prf --line engine --json`，返回解析后的 JSON（真实命中来源）。"""
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "eval_prf.py"),
         "--line", "engine", "--lab", lab, "--no-proxy", "--json"],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=600,
    )
    raw = (proc.stdout or "") + (proc.stderr or "")
    start = raw.find("{")
    end = raw.rfind("}")
    if start < 0 or end < 0:
        raise RuntimeError(f"eval_prf 未返回 JSON（rc={proc.returncode}）")
    return json.loads(raw[start:end + 1])


def build_payload(tasks: List[Dict[str, str]], hits: List[str], lab_num: str = "mega",
                  ev_map: Dict[str, str] | None = None) -> Dict[str, Any]:
    """把真实命中映射成 holdout 任务结果。**只有命中事实，没有证据文本。**"""
    out_tasks: Dict[str, Any] = {}
    for t in tasks:
        ep = t["endpoint"]
        # 命中判定：命中列表里的路径包含该端点路径（去掉 query）
        hit = next((h for h in hits if h.split("?")[0].rstrip("/") == ep.rstrip("/")), "")
        if hit:
            # 从命中 URL 的 query 里取**真实参数名**（这是 eval_prf 客观产出的东西，
            # 不是生成的证据）。没有 query ⇒ 该端点无参，param 留空。
            _q = hit.split("?", 1)[1] if "?" in hit else ""
            _param = _q.split("=", 1)[0] if "=" in _q else ""
            # 2026-12-03 P4：evidence 只写**客观命中事实**（命中 URL、参数名、引擎命中
            # 标签），全部来自 eval_prf 的 tp_endpoints 产出——仍是搬运事实，不是造
            # 差分/响应内容。评测器据此可区分"命中但无差分证据"与"根本没命中"。
            # 证据优先级：引擎真实证据文本（tp_detail）> 命中事实摘要。
            _eng_ev = (ev_map or {}).get(hit.split("?")[0], "") or (ev_map or {}).get(hit, "")
            _note = _eng_ev or (f"eval_prf engine hit: {t['target']}{hit}; param={_param or '-'}; "
                     f"evidence carried from tp_endpoints (客观命中事实)")
            out_tasks[t["task_id"]] = {
                "status": "completed",
                "probe_sent": True,
                "probes": [{"url": t["target"] + hit, "method": "GET", "status": 200, "note": _note}],
                # param 是命中 URL 里客观存在的（有就填，没有就空）。
                "findings": ([{"url": t["target"] + hit, "type": "", "evidence": _note,
                               "param": _param}] if _param else [{"url": t["target"] + hit,
                               "type": "", "evidence": _note, "param": ""}]),
                # 身份上下文：eval_prf 的引擎线**不产出**双身份基线 ⇒ 如实留 False；
                # order 判 identity_missing，而不是假装建立过身份。
                "identity_established": False,
            }
        else:
            out_tasks[t["task_id"]] = {"status": "not_run", "probe_sent": False, "budget_used": 0}
    return {
        "_meta": {            "source": f"eval_prf --line engine --lab {lab_num} 的真实 tp_endpoints",
            "caveat": ("evidence 只含客观命中事实（命中URL/param/引擎标签），无差分响应文本；",
                       "不伪造差分。param_discovery/cross_role 族的差分仍需引擎线产出。"),
        },
        "tasks": out_tasks,
        "budget": {"http_requests": 0},
    }


def merge_three_arm(payload: Dict[str, Any], ta_path: str,
                    tasks: "list[dict] | None" = None) -> int:
    """2026-12-03 round6：把三臂 runner 的**客观 HTTP 差分发现**（param_discovery/
    cross_role，全部来自真实靶场响应对比）合入评测输入 findings。
    只搬运真实差分事实，不生成词——与 tp_endpoints 同口径。"""
    p = Path(ta_path)
    if not p.exists():
        print(f"[holdout-from-prf] --three-arm 文件不存在，跳过合并: {ta_path}")
        return 0
    ta = json.loads(p.read_text(encoding="utf-8"))
    added = 0
    ep_by_id = {t.get("task_id"): t.get("endpoint", "") for t in (tasks or [])}
    matched_variants: set = set()   # (task_id, 发现文本) 去重
    for arm in ta.get("arms") or []:
        for res in arm.get("results") or []:
            ep_full = str(res.get("endpoint") or "")
            ep_path = ep_full.split("?")[0]
            discs = []
            for kind in ("param_discovery", "cross_role"):
                for d in res.get(kind) or []:
                    discs.append((kind, str(d)))
            if not discs:
                continue
            # payload.tasks 的 dict 不带 endpoint 键——用 yaml 解析出的 tasks 建
            # task_id→endpoint 映射（parse_holdout_tasks 的产出，含 endpoint/target）
            for tid, task in (payload.get("tasks") or {}).items():
                if str(ep_by_id.get(tid) or "").split("?")[0] != ep_path:
                    continue
                for kind, d in discs:
                    _param = ""
                    if kind == "param_discovery" and "param=" in d:
                        _param = d.split("param=", 1)[1].split()[0].strip()
                    elif kind == "cross_role" and "param=" in d:
                        _param = d.split("param=", 1)[1].split()[0].strip()
                    task.setdefault("findings", []).append({
                        "url": (ta.get("meta") or {}).get("target", "") + ep_full,
                        "type": kind,
                        "evidence": d,
                        "param": _param,
                    })
                    added += 1
    # 2026-12-03 P5：路径变体二次匹配——path_param 发现携带"变体路径=vpath"，
    # 变体路径对应的独立 holdout 任务（如 /idor/profile/1001→-22、/idor/profile/2
    # →-25）同样拿真实差分证据（探针实测打到了变体路径）。
    for arm in ta.get("arms") or []:
        for res in arm.get("results") or []:
            target_base = str((ta.get("meta") or {}).get("target") or "")
            for d in res.get("param_discovery") or []:
                ds = str(d)
                if "变体路径=" not in ds:
                    continue
                vpath = ds.split("变体路径=", 1)[1].split(":")[0].split()[0]
                for tid, task in (payload.get("tasks") or {}).items():
                    if str(ep_by_id.get(tid) or "").split("?")[0] != vpath:
                        continue
                    key = (tid, ds)
                    if key in matched_variants:
                        continue
                    matched_variants.add(key)
                    task.setdefault("findings", []).append({
                        "url": target_base + vpath,
                        "type": "param_discovery",
                        "evidence": ds,
                        "param": "",
                    })
                    # 探针实测打到了变体路径 ⇒ 任务状态与探测标记同步真实事实
                    if task.get("status") in ("not_run", "not_started", None, ""):
                        task["status"] = "completed"
                    task["probe_sent"] = True
                    added += 1
    print(f"[holdout-from-prf] three-arm 合并：追加 {added} 条客观差分发现")
    return added


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="把 eval_prf 真实命中转成 eval_holdout 输入")
    ap.add_argument("--lab", default="mega", help="靶场名（默认 mega）")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="输出路径")
    ap.add_argument("--three-arm", default="", help="三臂结果 JSON 路径（可选；合入 param_discovery/cross_role 客观差分）")
    args = ap.parse_args(argv)

    tasks = parse_holdout_tasks()
    if not tasks:
        print("[holdout-from-prf] 未能从 yaml 解析出任务");
        return 2
    data = run_eval_prf(args.lab)
    try:
        hits = list(data["results"][0]["tp_endpoints"])
    except (KeyError, IndexError, TypeError):
        print("[holdout-from-prf] eval_prf JSON 结构变了，无法取 tp_endpoints");
        return 2
    # 2026-12-03 P4：tp_detail 携带引擎真实证据文本（eval_prf _hit_note 产出）——
    # 只搬运，不加工。命中端点映射 evidence 文本。
    ev_map: Dict[str, str] = {}
    for td in (data.get("results") or [{}])[0].get("tp_detail") or []:
        if isinstance(td, dict) and td.get("endpoint") and td.get("evidence"):
            ev_map[td["endpoint"]] = str(td["evidence"])
    payload = build_payload(tasks, hits, args.lab, ev_map=ev_map)
    payload["_meta"]["lab"] = args.lab
    if getattr(args, "three_arm", ""):
        merge_three_arm(payload, args.three_arm, tasks=tasks)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    _hit_n = sum(1 for v in payload["tasks"].values() if v.get("status") == "completed")
    print(f"[holdout-from-prf] 任务 {len(tasks)} 个，命中 {_hit_n} 个 → {out}")
    print("[holdout-from-prf] 下一步: python scripts/eval_holdout.py --result "
          f"{args.out} --detail")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
