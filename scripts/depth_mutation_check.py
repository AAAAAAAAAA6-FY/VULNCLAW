#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""DEPTH 覆盖的变异检查（mutation check）——验证「深度覆盖」是真能抓住回归。

要回答的问题
------------
`scripts/test_coverage_audit.py` 报告 DEPTH=N（N≈87），含义是"N 个引擎的
fixture 正例case 同时带 `evidence_contains` + `reproduction`"，且
"引擎类名出现在名含 `_deep_` 的测试函数正文里"。

**这个数字能不能证明「这些引擎的回归会被抓住」？** 文本存在性回答不了这个问题。
本脚本用变异测试（mutation testing）回答：故意改坏引擎，看守健康检查会不会红。

两类变异（都是真实事故形态）
------------------------------
M1 `silent_no_detect`  —— 引擎恒不检出（check/scan 返回空）。
   模拟：有人重构时把判定分支删了/ 正则写坏/ 早退条件写反。
   期望：正例 case变"假正例" ⇒ BAD 数上升 ⇒ **KILLED**（守卫生效）。

M2 `always_detect`     —— 引擎恒检出（check/scan 恒返回 finding）。
   模拟：有人把判定改成"宽松匹配"，或误删了所有否定条件。
   期望：反例 case 变"假负例" ⇒ BAD 数上升 ⇒ **KILLED**。
   ⚠️ 这一类最容易被漏：DEPTH 只数正例的 evidence/reproduction，
   **反例（低误报铁律）根本不在DEPTH 口径内**。

零源码改动
----------
不修改 `src/`任何文件。做法是在 `benchmark`/`fixture_health_check` 导入引擎
之后、跑 case 之前，把目标引擎类的 `check` / `scan` 替换为变异桩。
⇒ 天然可回退，不污染 git 工作区，多引擎可并行对比。

判定
----
    KILLED   = 变异后 BAD 相对基线上升 ⇒ 守卫生效（回归能被发现）
    SURVIVED = 变异后 BAD 无变化 ⇒ **假覆盖**（这个引擎坏了没人管）

用法
----
    python scripts/depth_mutation_check.py --list
    python scripts/depth_mutation_check.py --engines cmdi,sqli,ssrf
    python scripts/depth_mutation_check.py --mode always_detect --limit 10
    python scripts/depth_mutation_check.py --out docs/reports/DEPTH_MUTATION.md
"""
from __future__ import annotations

import argparse
import asyncio
import io
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path
from typing import Dict, List, Tuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "engines"
ORACLE_KNOWN = {
    # 与 fixture_health_check.py 相同的"已知不可检出"清单：这些 case 本身
    # 就不指望检出（需要真实外带/ 时序 / 二阶条件），不能计入变异结论。
    "dns_rebinding::ttl_toctou_ip_flip",
    "dns_rebinding::mixed_network_a_records",
    "dns_security::missing_spf_and_dmarc_none",
    "dns_security::dnssec_disabled",
    "http2_ws::http2_support_detected",
    "http2_ws::ws_endpoint_discovered",
    "idor_dual_session::cross_account_private_leak",
    "idor_dual_session::cross_account_write_to_owner",
    "idor_dual_session::cross_account_delete_doc",
    "metamorphic::metamorphic_amount_echo_reaccepted",
    "metamorphic::metamorphic_replay_dup_coupon",
    "metamorphic::metamorphic_idor_foreign_user_data",
    "request_smuggling::clte_smuggling_marker_echo",
    "sequence_chain::sequence_chain_skip_guard_bypass",
    "sequence_chain::sequence_chain_token_pwd_reset",
    "sequence_chain::sequence_chain_cart_checkout",
    "stored_tracker::stored_xss_unescaped_tag_echo",
    "stored_tracker::second_order_sqli_error_window",
    "symbolic_logic::quantity_overflow_solvable",
    "symbolic_logic::authz_idor_escalation",
    "symbolic_logic::amount_tamper_total_solvable",
    "symbolic_logic::quantity_negative_solvable",
    "tls_security::legacy_protocol_and_rc4",
    "tls_security::weak_cipher_3des_only",
    "xpath_injection::xpath_or_true_derived",
}

_SUMMARY_RE = re.compile(
    r"FIXTURE_CASES=(\d+)\s+POSITIVE=(\d+)\s+NEGATIVE=(\d+)\s+BAD=(\d+)\s+ORACLE_COVERED=(\d+)"
)
_BAD_RE = re.compile(r"^\s*BAD\s+(\S+)::(\S+)\s+->\s*(.+?)\s*$", re.M)


# ============================================================
# fixture 枚举
# ============================================================
def load_fixture_index() -> Dict[str, dict]:
    """engine 名 → {module, class, yaml 文件列表, pos/neg case 数}。"""
    out: Dict[str, dict] = {}
    if not FIXTURE_DIR.is_dir():
        return out
    for f in sorted(FIXTURE_DIR.glob("*.yaml")):
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(data, dict):
            continue
        eng = str(data.get("engine") or "").strip()
        if not eng:
            continue
        pos = neg = 0
        cases = data.get("cases") or []
        for c in cases:
            if not isinstance(c, dict):
                continue
            if str(c.get("expect") or "") == "positive":
                pos += 1
            elif str(c.get("expect") or "") == "negative":
                neg += 1
        rec = out.setdefault(
            eng,
            {"engine": eng, "module": "", "class": "", "files": [], "pos": 0, "neg": 0},
        )
        if not rec["module"]:
            rec["module"] = str(data.get("module") or "")
            rec["class"] = str(data.get("class") or "")
        rec["files"].append(f.name)
        rec["pos"] += pos
        rec["neg"] += neg
    return out


# ============================================================
# 变异桩
# ============================================================
def _make_no_detect_stub(is_scan: bool):
    async def _stub(self, *a, **k):
        return [] if is_scan else None

    return _stub


def _make_always_detect_stub(is_scan: bool, kind: str):
    async def _stub(self, *a, **k):
        if is_scan:
            return [{"type": kind, "evidence": "MUTATION_STUB", "url": "http://127.0.0.1:8080/"}]
        return {
            "type": kind,
            "evidence": "MUTATION_STUB",
            "url": "http://127.0.0.1:8080/",
            "payload": "MUTATION_STUB",
        }

    return _stub


def apply_mutation(engine_names: List[str], mode: str) -> Dict[str, List[str]]:
    """把目标引擎类的 check/scan 换成变异桩。返回 {引擎: 被改的方法名}。

    ⚠️ 2026-10-06 修正（第二个假 SURVIVED 的根因）：原实现只判断
    `if mode == "silent_no_detect" else 恒检出`，于是基线传的哨兵值
    `mode="__none__"` **掉进 else 分支** ⇒ 基线自己就被改成"恒检出"
    ⇒ 所有 negative case 在基线里已判BAD ⇒ 变异后差值为 0
    ⇒ 10/10 假 SURVIVED。
    教训同前两次：**"没差异"绝不能直接读成"没问题"，必须做阳性对照。**
    现在未知 mode 一律no-op，并在返回值里标明是否真的注入了变异。
    """
    import importlib  # noqa: F401

    from vulnclaw.core.scanner import get_engine_by_name

    touched: Dict[str, List[str]] = {}
    if mode not in ("silent_no_detect", "always_detect"):
        return touched  # 基线：绝不改任何方法
    for eng in engine_names:
        try:
            engine = get_engine_by_name(eng)
        except Exception:  # noqa: BLE001
            continue
        if engine is None:
            continue
        cls = type(engine)
        methods: List[str] = []
        for name in ("check", "scan"):
            # ⚠️ 只改**本类自己定义**的方法：`scan` 常常继承自 BaseEngine，
            # 若在基类上 setattr，会一次性污染所有引擎 ⇒ 结论串味。
            if name not in cls.__dict__:
                continue
            fn = cls.__dict__[name]
            if fn is None or not callable(fn):
                continue
            is_scan = name == "scan"
            if mode == "silent_no_detect":
                setattr(cls, name, _make_no_detect_stub(is_scan))
            else:
                kind = getattr(cls, "name", None)
                setattr(
                    cls,
                    name,
                    _make_always_detect_stub(is_scan, kind if isinstance(kind, str) else eng),
                )
            methods.append(name)
        if methods:
            touched[eng] = methods
    return touched


# ============================================================
# 单引擎实跑
# ============================================================
def run_health(engine_names: List[str], mode: str) -> dict:
    """跑 fixture_health_check 的核心逻辑，限定到指定引擎，返回 BAD 明细。

    ⚠️ 2026-10-06 修正（首版把 `engine` 传成 None → `_run_case` 第 410 行
    `setattr(engine, "_benchmark_fake", fake)` 直接 AttributeError，所有 case
    都被记成 EXC；因为基线与变异同样EXC，差值为 0 ⇒ **10/10 假 SURVIVED**）。
    教训与 sqlmap 那次同源：**工具自己出错时不能把"没差异"读成"没问题"**。
    现在传入真实 engine 实例，且 EXC 单独计数并在报告里显式暴露。
    """
    from benchmark import _run_case  # 与健康检查同一入口，避免口径漂移
    from vulnclaw.core.scanner import get_engine_by_name

    index = load_fixture_index()
    targets = [(index[e], get_engine_by_name(e)) for e in engine_names if e in index]
    targets = [(rec, eng) for rec, eng in targets if eng is not None]
    if not targets:
        return {"cases": 0, "bad": [], "exc": 0, "ok": True}

    apply_mutation(engine_names, mode)

    loop = asyncio.new_event_loop()
    bad: List[str] = []
    total = 0
    exc_n = 0
    try:
        for rec, engine in targets:
            for fname in rec["files"]:
                spec = yaml.safe_load((FIXTURE_DIR / fname).read_text(encoding="utf-8")) or {}
                for case in spec.get("cases") or []:
                    if not isinstance(case, dict):
                        continue
                    cid = str(case.get("id") or "?")
                    key = f"{rec['engine']}::{cid}"
                    if key in ORACLE_KNOWN:
                        continue
                    expect = str(case.get("expect") or "")
                    if expect not in ("positive", "negative"):
                        continue
                    total += 1
                    # case 字段覆盖到 spec 之上（与 fixture_health_check 同口径）
                    one = dict(spec)
                    one.update(case)
                    try:
                        findings = _run_case(one, engine, loop)
                    except Exception as exc:  # noqa: BLE001
                        exc_n += 1
                        bad.append(f"{key}  -> EXC {type(exc).__name__}: {exc}")
                        continue
                    detected = bool(findings)
                    if expect == "positive" and not detected:
                        bad.append(f"{key}  -> 假正例（positive 但未检出）")
                    elif expect == "negative" and detected:
                        bad.append(f"{key}  -> 假负例（negative 但检出）")
    finally:
        loop.close()

    return {"cases": total, "bad": bad, "exc": exc_n, "ok": not bad}


def run_baseline(engine_names: List[str]) -> dict:
    """同口径基线：不注入变异。"""
    saved = _snapshot_engines(engine_names)
    try:
        return run_health(engine_names, mode="__none__")
    finally:
        _restore(saved)


def _snapshot_engines(engine_names: List[str]) -> Dict[str, dict]:
    from vulnclaw.core.scanner import get_engine_by_name

    snap: Dict[str, dict] = {}
    for eng in engine_names:
        e = get_engine_by_name(eng)
        if e is None:
            continue
        cls = type(e)
        snap[eng] = {
            "cls": cls,
            "check": cls.__dict__.get("check"),
            "scan": cls.__dict__.get("scan"),
        }
    return snap


def _restore(snap: Dict[str, dict]) -> None:
    for eng, rec in snap.items():
        cls = rec["cls"]
        for name in ("check", "scan"):
            if name in cls.__dict__ or rec[name] is not None:
                if rec[name] is None:
                    try:
                        delattr(cls, name)
                    except AttributeError:
                        pass
                else:
                    setattr(cls, name, rec[name])


# ============================================================
# CLI
# ============================================================
def main() -> int:
    ap = argparse.ArgumentParser(description="DEPTH 覆盖的变异检查")
    ap.add_argument("--engines", default="", help="逗号分隔的引擎名；缺省按 --limit 自动挑")
    ap.add_argument("--mode", choices=("silent_no_detect", "always_detect"), default="silent_no_detect")
    ap.add_argument("--limit", type=int, default=10, help="自动挑选的引擎数（默认 10）")
    ap.add_argument("--list", action="store_true", help="列出候选引擎后退出")
    ap.add_argument("--out", default="", help="把 markdown 报告写到该路径")
    args = ap.parse_args()

    index = load_fixture_index()
    if not index:
        print("NO_FIXTURES: tests/fixtures/engines/ 下没有可解析的 yaml")
        return 2

    # 候选：同时有正例和反例的引擎 —— 只有这类才能测出 M2（低误报铁律）
    cands = [
        rec for rec in index.values()
        if rec["pos"] > 0 and rec["neg"] > 0
    ]
    cands.sort(key=lambda r: (-(r["pos"] + r["neg"]), r["engine"]))

    if args.list:
        print(f"TOTAL_ENGINES={len(index)} CANDIDATES(pos&neg)={len(cands)}")
        for r in cands[: args.limit * 3]:
            print(f"  {r['engine']:<34} pos={r['pos']:<3} neg={r['neg']:<3} {r['class']}")
        return 0

    if args.engines:
        picked = [e.strip() for e in args.engines.split(",") if e.strip()]
    else:
        picked = [r["engine"] for r in cands[: args.limit]]

    print(f"MODE={args.mode} ENGINES={','.join(picked)}")
    results = []
    for eng in picked:
        base = run_baseline([eng])
        snap = _snapshot_engines([eng])
        mut = run_health([eng], args.mode)
        _restore(snap)
        # 熔断：基线或变异侧出现 EXC ⇒ 结论不可信，明确标记而非输出 SURVIVED。
        # （首版正是栽在这里：全EXC 但差值为 0，被读成 "10/10 守卫生效"）
        if base["exc"] or mut["exc"]:
            results.append(
                {
                    "engine": eng,
                    "cases": mut["cases"],
                    "baseline_bad": len(base["bad"]),
                    "mutant_bad": len(mut["bad"]),
                    "new_bad": [],
                    "verdict": "INVALID(EXC)",
                    "exc": base["exc"] + mut["exc"],
                    "exc_sample": (mut["bad"] or base["bad"])[:2],
                }
            )
            r = results[-1]
            print(f"  [INVALID] {eng:<32} exc={r['exc']}（结论不可信，需修工具）")
            for line in r["exc_sample"]:
                print(f"            ! {line}")
            continue
        base_bad = set(base["bad"])
        mut_bad = set(mut["bad"])
        new = mut_bad - base_bad
        killed = bool(new)
        results.append(
            {
                "engine": eng,
                "cases": mut["cases"],
                "baseline_bad": len(base_bad),
                "mutant_bad": len(mut_bad),
                "new_bad": sorted(new),
                "verdict": "KILLED" if killed else "SURVIVED",
                "exc": 0,
            }
        )
        flag = "KILLED  " if killed else "SURVIVED"
        print(f"  [{flag}] {eng:<32} cases={mut['cases']:<3} 新增BAD={len(new)}")
        for line in sorted(new)[:3]:
            print(f"            + {line}")

    killed_n = sum(1 for r in results if r["verdict"] == "KILLED")
    surv_n = sum(1 for r in results if r["verdict"] == "SURVIVED")
    inval_n = sum(1 for r in results if r["verdict"].startswith("INVALID"))
    print(
        f"SUMMARY: KILLED={killed_n} SURVIVED={surv_n} INVALID={inval_n} TOTAL={len(results)}"
    )

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# DEPTH 覆盖变异检查报告",
            "",
            f"- 变异模式：`{args.mode}`",
            f"- 引擎数：**{len(results)}** ｜ KILLED=**{killed_n}** ｜ SURVIVED=**{len(results) - killed_n}**",
            f"- 判定口径：注入变异后，`scripts/fixture_health_check.py` 同口径实跑，",
            f"  BAD 相对**同引擎基线**新增 > 0 ⇒ KILLED（守卫生效）；新增 = 0 ⇒ SURVIVED（**假覆盖**）。",
            "- 零源码改动：变异通过 import 后替换引擎 `check`/`scan` 实现，不改`src/`任何文件。",
            "",
            "| 引擎 | 实跑 case | 基线 BAD | 变异 BAD | 新增 BAD | 结论 |",
            "|---|---:|---:|---:|---:|---|",
        ]
        for r in results:
            lines.append(
                f"| `{r['engine']}` | {r['cases']} | {r['baseline_bad']} | {r['mutant_bad']} "
                f"| {len(r['new_bad'])} | **{r['verdict']}** |"
            )
        lines += ["", "## 新增 BAD 明细（变异引入了哪些本该被拦住的失败）", ""]
        any_detail = False
        for r in results:
            if r["new_bad"]:
                any_detail = True
                lines.append(f"### {r['engine']} — {r['verdict']}")
                lines += [f"- `{x}`" for x in r["new_bad"]]
                lines.append("")
        if not any_detail:
            lines.append("（无：所有变异都未被拦下 ⇒ 覆盖为假）")
            lines.append("")
        out.write_text("\n".join(lines), encoding="utf-8")
        print(f"REPORT={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())