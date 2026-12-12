#!/usr/bin/env python3
"""bandit 状态审计：键空间构成 / 存量经验质量 / v2 迁移进度。

用法： python scripts/bandit_state_audit.py [--json]
输出： stdout 摘要；--json 时同时写 docs/reports/bandit_state_audit.json（可重建报表）。
2026-12-07 Round18 固化（探针 probe_bandit_audit.py 升级为持久工具）。
"""
import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STATE = ROOT / "_runtime_cache" / "rl_bandit_state.json"
REPORT_DIR = ROOT / "docs" / "reports"


def audit(state_path: Path) -> dict:
    if not state_path.exists():
        return {"error": f"state file missing: {state_path}", "total_keys": 0}
    data = json.loads(state_path.read_text(encoding="utf-8"))
    stats = data.get("stats") or {}
    engines: Counter = Counter()
    key_space: Counter = Counter()
    total_hits = total_fails = 0
    productive_keys = dead_keys = 0
    for k, st in stats.items():
        if not isinstance(st, dict):
            continue
        parts = str(k).split("|")
        space = parts[0] if parts and parts[0] in ("v1", "v2") else "v0-legacy"
        key_space[space] += 1
        if space == "v0-legacy" and len(parts) >= 3:
            eng = parts[2]
        elif space == "v2" and len(parts) >= 4:
            eng = parts[3]
        else:
            eng = "?"
        engines[eng] += 1
        total_hits += int(st.get("hits", 0) or 0)
        total_fails += int(st.get("fails", 0) or 0)
        if int(st.get("hits", 0) or 0) > 0:
            productive_keys += 1
        if int(st.get("hits", 0) or 0) == 0 and int(st.get("fails", 0) or 0) >= 3:
            dead_keys += 1
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "state_file": str(state_path),
        "total_keys": len(stats),
        "key_space": dict(key_space),
        "v2_migration_progress": f"{key_space.get('v2', 0)}/{len(stats)}",
        "total_hits": total_hits,
        "total_fails": total_fails,
        "productive_keys": productive_keys,
        "dead_keys": dead_keys,
        "top_engines": engines.most_common(15),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="同时写 docs/reports/bandit_state_audit.json")
    ap.add_argument("--state", default=str(DEFAULT_STATE))
    args = ap.parse_args()
    result = audit(Path(args.state))
    print(json.dumps(result, ensure_ascii=False, indent=1))
    if args.json:
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        out = REPORT_DIR / "bandit_state_audit.json"
        out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"report written: {out}")


if __name__ == "__main__":
    main()