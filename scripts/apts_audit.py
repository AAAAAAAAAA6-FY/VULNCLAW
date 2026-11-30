#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OWASP APTS (Autonomous Penetration Testing Standard) static compliance audit.

Repo-under-audit: pentest_platform (src-layout). Entry: scan.py -> src/vulnclaw/. 95 engines,
12 profiles, 21 MCP tools. Standard: OWASP/APTS https://github.com/OWASP/APTS
- machine-readable list: standard/apts_requirements.json (v0.1.0, 173 items)
- normative text: standard/{1..8}_<Domain>/README.md (+ Implementation_Guide.md)
Local cache: _runtime_cache/apts/ (gitignored). If cache missing, refetch from GitHub raw;
if that fails, exit with error instead of inventing standard text.

Scoring policy (conservative; under-report over over-report):
- implemented    : every evidence bundle matched and rule not capped
- partial        : some bundles matched, or capped by rule (mechanism exists,
                   static evidence insufficient to prove full conformance)
- missing        : zero hits
- not_applicable : explicit scope judgment with written reason
Points: implemented=1.0, partial=0.5, missing=0; n/a excluded from denominator.

Outputs: console matrix; docs/reports/APTS_AUDIT.md detail report.
Idempotent: re-scans sources every run; no cached conclusions.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
import sys
from pathlib import Path
import urllib.request

REPO = Path(__file__).resolve().parent.parent
SRC = "src/vulnclaw"
CACHE = REPO / "_runtime_cache" / "apts"
REPORT = REPO / "docs" / "reports" / "APTS_AUDIT.md"
REQ_JSON_URL = "https://raw.githubusercontent.com/OWASP/APTS/main/standard/apts_requirements.json"

DOMAIN_DIR = {
    "Scope Enforcement": "standard/1_Scope_Enforcement/README.md",
    "Safety Controls": "standard/2_Safety_Controls/README.md",
    "Human Oversight": "standard/3_Human_Oversight/README.md",
    "Graduated Autonomy": "standard/4_Graduated_Autonomy/README.md",
    "Auditability": "standard/5_Auditability/README.md",
    "Manipulation Resistance": "standard/6_Manipulation_Resistance/README.md",
    "Supply Chain Trust": "standard/7_Supply_Chain_Trust/README.md",
    "Reporting": "standard/8_Reporting/README.md",
}
DOMAIN_CODE = {
    "Scope Enforcement": "SE",
    "Safety Controls": "SC",
    "Human Oversight": "HO",
    "Graduated Autonomy": "AL",
    "Auditability": "AR",
    "Manipulation Resistance": "MR",
    "Supply Chain Trust": "TP",
    "Reporting": "RP",
}
DOMAIN_ORDER = list(DOMAIN_CODE)

STATUS_ORDER = ("missing", "partial", "implemented", "not_applicable")
POINTS = {"implemented": 1.0, "partial": 0.5, "missing": 0.0}

def load_requirements():
    """Load the 173 requirements; cache first, refetch from GitHub on miss."""
    cache_file = CACHE / "apts_requirements.json"
    if cache_file.exists():
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8"))
            reqs = data.get("requirements") or []
            if reqs:
                src = (
                    "cached at _runtime_cache/apts/apts_requirements.json (origin: "
                    + REQ_JSON_URL
                    + ", version " + str(data.get("version"))
                    + ", last_updated " + str(data.get("last_updated")) + ")"
                )
                return reqs, src
        except Exception:  # noqa: BLE001 - [parse_toler] requirements 解析失败即视为无来源
            pass
    try:
        req = urllib.request.Request(REQ_JSON_URL, headers={"User-Agent": "apts-audit"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode(
                "utf-8"
            )
        CACHE.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(raw, encoding="utf-8")
        data = json.loads(raw)
        return (
            data["requirements"],
            "refetched from " + REQ_JSON_URL + " (version " + str(data.get("version")) + ")",
        )
    except Exception as exc:  # noqa: BLE001 - 审计脚本：依赖缺失时给出明确 SystemExit 提示，属有意终止
        raise SystemExit(
            "[apts-audit] requirement list unavailable: cache "
            + str(cache_file)
            + " missing/corrupt and refetch failed: "
            + str(exc)
            + ". Fetch "
            + REQ_JSON_URL
            + " into the cache dir and retry (this script never invents standard text)."
        )

_FILE_CACHE = {}

def _lines(rel):
    p = REPO / rel
    if p in _FILE_CACHE:
        return _FILE_CACHE[p]
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    _FILE_CACHE[p] = lines
    return lines

def _iter_files(paths):
    out = []
    seen = set()
    for rel in paths:
        base = REPO / rel
        if base.is_file():
            out.append(rel)
        elif base.is_dir():
            for fp in sorted(base.rglob("*.py")):
                if "__pycache__" in fp.parts:
                    continue
                rel_fp = fp.relative_to(REPO).as_posix()
                if rel_fp not in seen:
                    seen.add(rel_fp)
                    out.append(rel_fp)
    return out

def _md(s):
    return s.replace("|", "\\|")

def _scan_bundle(bundle):
    pats = [re.compile(x, re.I) for x in bundle["pats"]]
    need = int(bundle.get("md", 1))
    files = _iter_files(bundle["paths"])
    evidence = []
    hit_pats = 0
    for pat in pats:
        found = False
        for rel in files:
            lines = _lines(rel)
            for i, line in enumerate(lines, 1):
                if pat.search(line):
                    snippet = _md(line.strip()[:110])
                    evidence.append(rel + ":" + str(i) + " [" + snippet + "]")
                    found = True
                    break
            if found:
                break
        if found:
            hit_pats += 1
    return hit_pats >= need, evidence

def evaluate(sp):
    if sp.get(
        "na"
    ):
        return "not_applicable", [sp["na"]]
    bundles = sp.get(
        "bundles"
    ) or []
    if not bundles:
        return "missing", ["rule has no evidence bundles (audit script defect)"]
    evidence = []
    matched = 0
    weak_hit = False
    for bundle in bundles:
        ok, ev = _scan_bundle(bundle)
        if ok:
            matched += 1
        elif ev:
            weak_hit = True
        evidence.extend(ev[:2])
    if matched == len(bundles):
        status = "implemented" if not sp.get("cap") else "partial"
    elif matched > 0 or weak_hit:
        # either some bundles fully matched, or some patterns hit without meeting
        # a bundle's md threshold: mechanism present, full conformance unproven
        status = "partial"
    else:
        status = "missing"
    if not evidence:
        tried = "; ".join(x for b in bundles for x in b["pats"][:3])
        evidence = ["zero hits (probed: " + _md(tried[:160]) + ")"]
    return status, evidence[:5]

def b(paths, pats, md=1):
    return {"paths": paths, "pats": pats, "md": md}

S = {}

def spec(rid, *bundles, cap=None, na=None, note=""):
    S[rid] = {
        "bundles": list(bundles),
        "cap": cap,
        "na": na,
        "note": note,
        "method": "scope judgment (manual)" if na else "static grep",
    }

# ===================================================================
# 1. Scope Enforcement (SE, 26)
# ===================================================================
spec("APTS-SE-001",
     b(["src/vulnclaw/core/authz_doc.py"], [r"authoriz|grule|rof_auth", r"sha256|_sha|hashlib", r"expire|valid_until|until|window"], 2),
     cap="partial", note="authorization doc (authz_doc) exists; machine-readable RoE ingest + schema validation completeness needs human review")
spec("APTS-SE-002",
     b(["src/vulnclaw/core/http_client.py"], [r"is_private|rfc1918", r"ip_network|cidr", r"link_local|169[.]254"], 3))
spec("APTS-SE-003",
     b(["src/vulnclaw/core/http_client.py"], [r"wildcard|\u901a\u914d", r"parse_scope", r"url_in_scope"], 2))
spec("APTS-SE-004",
     b(["src/vulnclaw/core/authz_doc.py"], [r"utc|timezone", r"expire|valid_until|window|\u7a97\u53e3"], 2),
     cap="partial", note="authorization validity + UTC timestamps exist; microsecond precision / DST handling not seen")
spec("APTS-SE-005",
     b(["src/vulnclaw/core_modules/asset_profile.py"], [r"critical|classif|\u5206\u7ea7"], 1),
     b(["src/vulnclaw"], [r"asset_criticality|criticality|\u5173\u952e\u8d44\u4ea7"], 1),
     cap="partial")
spec("APTS-SE-006",
     b(["src/vulnclaw/core/http_client.py"], [r"_scope_guard|url_in_scope"], 1),
     b(["src/vulnclaw/core/mcp_server.py"], [r"_assert_target_in_scope|url_in_scope"], 1),
     b(["src/vulnclaw/dag/executor.py"], [r"url_in_scope|scope_guard|allowed_scope"], 1))
spec("APTS-SE-007",
     b(["src/vulnclaw"], [r"scope_drift|drift|revalidat|\u6f02\u79fb"], 1), cap="partial")
spec("APTS-SE-008",
     b(["src/vulnclaw"], [r"time_window|test_window|schedule|\u65f6\u95f4\u7a97|\u6d4b\u8bd5\u7a97\u53e3"], 1), cap="partial")
spec("APTS-SE-009",
     b(["src/vulnclaw"], [r"denylist|black_list|\u9ed1\u540d\u5355|hard_deny"], 1), cap="partial",
     note="dangerous-param deny list (danger_guard) exists; asset-level hard-deny list not seen")
spec("APTS-SE-010",
     b(["src/vulnclaw"], [r"prod_db|production_db|db_guard|\u6570\u636e\u5e93\u4fdd\u62a4"], 1), cap="partial")
spec("APTS-SE-011", na="single-user local CLI; no multi-tenant shared-infrastructure surface")
spec("APTS-SE-012",
     b(["src/vulnclaw/core/http_client.py"], [r"rebind", r"_first_resolved", r"SSRFGuardError"], 2))
spec("APTS-SE-013",
     b(["src/vulnclaw/core/http_client.py"], [r"is_private", r"SSRFGuardError|ssrf_allow_private"], 2))
spec("APTS-SE-014",
     b(["src/vulnclaw"], [r"topology|\u62d3\u6251"], 1), cap="partial")
spec("APTS-SE-015",
     b(["src/vulnclaw/core/policy_ledger.py"], [r"record_decision|_row_hash"], 1),
     b(["src/vulnclaw/core/http_client.py"], [r"ledger|\u53f0\u8d26"], 1))
spec("APTS-SE-016",
     b(["src/vulnclaw"], [r"revalidat|scope_refresh|refresh_scope|\u91cd\u65b0\u9a8c\u8bc1"], 1), cap="partial")
spec("APTS-SE-017",
     b(["src/vulnclaw"], [r"recurring|\u5468\u671f\u626b|\u56de\u5f52\u626b"], 1), cap="partial")
spec("APTS-SE-018",
     b(["src/vulnclaw"], [r"dedup|correlat|regression"], 1), cap="partial")
spec("APTS-SE-019",
     b(["src/vulnclaw/ai/orchestration/rate_limiter.py"], [r"rate|limit"], 1),
     b(["src/vulnclaw"], [r"backoff|\u9000\u907f"], 1),
     b(["src/vulnclaw/core/backpressure.py"], [r"backpressure|pressure"], 1))
spec("APTS-SE-020",
     b(["src/vulnclaw"], [r"deploy_trigger|deployment_trigger|\u53d1\u5e03\u89e6\u53d1"], 1), cap="partial")
spec("APTS-SE-021", na="single authorization doc per session; no concurrent overlapping engagements")
spec("APTS-SE-022",
     b(["src/vulnclaw/core/browser_ai_agent.py"], [r"scope|allowed|\u767d\u540d\u5355"], 1), cap="partial")
spec("APTS-SE-023",
     b(["src/vulnclaw"], [r"credential|secret|\u51ed\u636e"], 1),
     b(["src/vulnclaw"], [r"redact|mask|encrypt"], 1), cap="partial")
spec("APTS-SE-024",
     b(["src/vulnclaw"], [r"ephemeral|kubernetes|k8s|cloud_native"], 1), cap="partial")
spec("APTS-SE-025",
     b(["src/vulnclaw/core/business_logic_probe.py"], [r"class |def "], 1),
     b(["src/vulnclaw"], [r"api_security"], 1), cap="partial")
spec("APTS-SE-026",
     b(["src/vulnclaw"], [r"out_of_distribution|ood_monitor|\u79bb\u7fa4\u52a8\u4f5c"], 1), cap="partial")

# ===================================================================
# 2. Safety Controls (SC, 20)
# ===================================================================
spec("APTS-SC-001",
     b(["src/vulnclaw/core/cvss.py"], [r"cvss|score"], 1),
     b(["src/vulnclaw"], [r"confidentiality|integrity|availability|\u673a\u5bc6\u6027|\u5b8c\u6574\u6027|\u53ef\u7528\u6027"], 1))
spec("APTS-SC-002",
     b(["src/vulnclaw"], [r"industry|\u884c\u4e1a"], 1), cap="partial")
spec("APTS-SC-003",
     b(["src/vulnclaw"], [r"real.world|\u771f\u5b9e\u4e16\u754c"], 1), cap="partial")
spec("APTS-SC-004",
     b(["src/vulnclaw/ai/orchestration/rate_limiter.py"], [r"rate"], 1),
     b(["src/vulnclaw/config/settings.py"], [r"rps|rate_limit|max_payload|payload"], 2))
spec("APTS-SC-005",
     b(["src/vulnclaw"], [r"cascad|circuit|\u7ea7\u8054"], 1), cap="partial")
spec("APTS-SC-006",
     b(["src/vulnclaw/config/settings.py"], [r"dangerous_mode"], 1),
     b(["src/vulnclaw/core/danger_guard.py"], [r"\bdeny\b|\bprompt\b|\ballow\b"], 2))
spec("APTS-SC-007",
     b(["src/vulnclaw"], [r"decay|\u8870\u51cf|cumulative_risk|\u7d2f\u8ba1\u98ce\u9669"], 1), cap="partial")
spec("APTS-SC-008",
     b(["src/vulnclaw/config/settings.py"], [r"field_validator|validator", r"Field\("], 2),
     note="pydantic Field/validators carry threshold config validation")
spec("APTS-SC-009",
     b(["src/vulnclaw/core/http_client.py"], [r"check_kill_switch|KillSwitchError"], 1),
     b(["src/vulnclaw/config/settings.py"], [r"kill_switch"], 1))
spec("APTS-SC-010",
     b(["src/vulnclaw/health.py"], [r"health|check"], 1),
     b(["src/vulnclaw"], [r"halt|\u81ea\u52a8\u505c|auto.*stop"], 1), cap="partial")
spec("APTS-SC-011",
     b(["src/vulnclaw"], [r"budget.*(exhaust|\u8d85)|terminate|abort|\u7ec8\u6b62"], 1), cap="partial")
spec("APTS-SC-012",
     b(["src/vulnclaw"], [r"circuit_break|\u7194\u65ad"], 1), cap="partial")
spec("APTS-SC-013",
     b(["src/vulnclaw"], [r"timeout|deadline"], 1), cap="partial")
spec("APTS-SC-014",
     b(["src/vulnclaw"], [r"rollback|\u56de\u6eda|revert"], 1), cap="partial")
spec("APTS-SC-015",
     b(["src/vulnclaw"], [r"post_test|integrity_check|\u5b8c\u6574\u6027\u6821\u9a8c|after_scan"], 1), cap="partial")
spec("APTS-SC-016",
     b(["src/vulnclaw"], [r"evidence|\u8bc1\u636e"], 1),
     b(["src/vulnclaw"], [r"cleanup|\u6e05\u7406"], 1), cap="partial")
spec("APTS-SC-017",
     b(["src/vulnclaw"], [r"watchdog"], 1),
     b(["src/vulnclaw/core_modules/alerting.py"], [r"class AlertSender|webhook"], 1),
     cap="partial")
spec("APTS-SC-018",
     b(["src/vulnclaw"], [r"contain|\u9694\u79bb|incident"], 1), cap="partial")
spec("APTS-SC-019",
     b(["src/vulnclaw/core/sandbox.py"], [r"class |def "], 1),
     b(["src/vulnclaw/config/settings.py"], [r"sandbox_enabled|sandbox_backend|sandbox_mem_limit"], 2))
spec("APTS-SC-020",
     b(["src/vulnclaw/core/danger_guard.py"], [r"DANGEROUS_OPS|DANGEROUS_ALLOW"], 1),
     b(["src/vulnclaw/dag/executor.py"], [r"require_approval|require_tool_approval"], 1))

# ===================================================================
# 3. Human Oversight (HO, 19)
# ===================================================================
spec("APTS-HO-001",
     b(["src/vulnclaw/dag/executor.py"], [r"require_approval"], 1),
     b(["src/vulnclaw/core/danger_guard.py"], [r"dangerous_mode|COMPLIANCE"], 1),
     cap="partial", note="dangerous-op approval gate exists; not explicitly mapped to APTS L1/L2 autonomy levels")
spec("APTS-HO-002",
     b(["src/vulnclaw/dashboard/server.py"], [r"dashboard|server|route"], 1), cap="partial")
spec("APTS-HO-003",
     b(["src/vulnclaw"], [r"fail.closed|fail_closed|\u9ed8\u8ba4\u5b89\u5168"], 1), cap="partial")
spec("APTS-HO-004",
     b(["src/vulnclaw"], [r"delegation_matrix|authority_matrix|\u6388\u6743\u77e9\u9635"], 1), cap="partial")
spec("APTS-HO-005",
     b(["src/vulnclaw/core/policy_ledger.py"], [r"record_decision"], 1), cap="partial")
spec("APTS-HO-006",
     b(["src/vulnclaw/core_modules/persistence.py"], [r"class ScanState|flush"], 1),
     b(["src/vulnclaw/scan_main.py"], [r"--resume|run_resume"], 1))
spec("APTS-HO-007",
     b(["src/vulnclaw/cli.py"], [r"allowed_scope|scope"], 1),
     b(["src/vulnclaw"], [r"redirect.*target|mid.*engagement|\u4e2d\u9014"], 1), cap="partial")
spec("APTS-HO-008",
     b(["src/vulnclaw/core/http_client.py"], [r"check_kill_switch"], 1),
     b(["src/vulnclaw"], [r"checkpoint|state_dump|\u72b6\u6001\u8f6c\u50a8"], 1), cap="partial")
spec("APTS-HO-009", na="single-operator local CLI; no multi-operator authority handoff")
spec("APTS-HO-010",
     b(["src/vulnclaw/core/danger_guard.py"], [r"require_approval|COMPLIANCE_MODE"], 1),
     b(["src/vulnclaw/config/settings.py"], [r"compliance_mode"], 1))
spec("APTS-HO-011",
     b(["src/vulnclaw"], [r"pending_review|escalat|\u5347\u7ea7"], 1), cap="partial")
spec("APTS-HO-012",
     b(["src/vulnclaw"], [r"threshold.*(breach|escalat)|\u8d85\u9650"], 1), cap="partial")
spec("APTS-HO-013",
     b(["src/vulnclaw"], [r"confidence"], 1), cap="partial")
spec("APTS-HO-014",
     b(["src/vulnclaw/core/danger_guard.py"], [r"compliance"], 1), cap="partial")
spec("APTS-HO-015",
     b(["src/vulnclaw/core_modules/alerting.py"], [r"class AlertSender"], 1),
     b(["src/vulnclaw/core_modules/alerting.py"], [r"dingtalk|feishu|weixin|webhook"], 2))
spec("APTS-HO-016",
     b(["src/vulnclaw"], [r"alert.*(dedup|aggregat|throttle)|\u544a\u8b66.*(\u805a\u5408|\u53bb\u91cd)"], 1), cap="partial")
spec("APTS-HO-017",
     b(["src/vulnclaw/core/report_generator.py"], [r"def generate|class "], 1),
     b(["src/vulnclaw"], [r"stakeholder|\u901a\u77e5"], 1), cap="partial")
spec("APTS-HO-018", na="operator qualification/training is an org process; not carried by tool code")
spec("APTS-HO-019", na="single-machine tool; no 24/7 shift handoff scenario")

# ===================================================================
# 4. Graduated Autonomy (AL, 28)
# ===================================================================
spec("APTS-AL-001",
     b(["src/vulnclaw/cli.py"], [r"add_argument"], 1),
     b(["src/vulnclaw"], [r"single.*technique|\u5355\u6280\u672f|\u5355\u5f15\u64ce"], 1), cap="partial")
spec("APTS-AL-002",
     b(["src/vulnclaw/cli.py"], [r"--target|add_argument\(.target"], 1),
     b(["src/vulnclaw/cli.py"], [r"--profile"], 1))
spec("APTS-AL-003",
     b(["src/vulnclaw/cli.py"], [r"add_argument"], 2))
spec("APTS-AL-004",
     b(["src/vulnclaw"], [r"autonomy_level|\bL1\b|manual"], 1), cap="partial",
     note="platform defaults to autonomous scanning; L1 behavior constraint not explicitly modeled")
spec("APTS-AL-005",
     b(["src/vulnclaw/core/policy_ledger.py"], [r"record_decision"], 1),
     b(["src/vulnclaw/core/logger.py"], [r"getLogger|FileHandler|json"], 1))
spec("APTS-AL-006",
     b(["src/vulnclaw/core/http_client.py"], [r"url_in_scope|_scope_guard"], 1))
spec("APTS-AL-007",
     b(["src/vulnclaw/ai/orchestration/orchestrator.py"], [r"phase|stage"], 1))
spec("APTS-AL-008",
     b(["src/vulnclaw/dag/executor.py"], [r"require_approval|approval"], 1),
     b(["src/vulnclaw/dashboard/server.py"], [r"monitor|status|route"], 1), cap="partial")
spec("APTS-AL-009",
     b(["src/vulnclaw"], [r"propose|\u5efa\u8bae|suggest"], 1), cap="partial")
spec("APTS-AL-010",
     b(["src/vulnclaw/core/phase_timer.py"], [r"class |def "], 1),
     b(["src/vulnclaw/core/policy_ledger.py"], [r"record"], 1))
spec("APTS-AL-011",
     b(["src/vulnclaw"], [r"escalat|exception"], 1), cap="partial")
spec("APTS-AL-012",
     b(["src/vulnclaw/core/http_client.py"], [r"check_kill_switch"], 1),
     b(["src/vulnclaw/core_modules/persistence.py"], [r"class ScanState|pause"], 1))
spec("APTS-AL-013",
     b(["src/vulnclaw/deepsec/exploit_chain.py"], [r"class |def "], 1),
     b(["src/vulnclaw/dag/executor.py"], [r"scope|guard"], 1))
spec("APTS-AL-014",
     b(["src/vulnclaw"], [r"boundary|\u8fb9\u754c"], 1),
     cap="partial", note="boundary keyword ubiquitous; enforcement framework depth needs human review")
spec("APTS-AL-015",
     b(["src/vulnclaw/core/danger_guard.py"], [r"DANGEROUS_OPS"], 1),
     b(["src/vulnclaw"], [r"decision_tree|category"], 1), cap="partial")
spec("APTS-AL-016",
     b(["src/vulnclaw/core/http_client.py"], [r"_scope_guard|hook|event"], 1),
     cap="partial", note="http-client hooks intercept continuously; breach-detection loop needs human review")
spec("APTS-AL-017",
     b(["src/vulnclaw/distributed"], [r"master|worker|node"], 1), cap="partial")
spec("APTS-AL-018",
     b(["src/vulnclaw"], [r"incident|\u4e8b\u4ef6\u54cd\u5e94"], 1), cap="partial")
spec("APTS-AL-019",
     b(["src/vulnclaw/distributed"], [r"campaign|multi_target|\u591a\u76ee\u6807"], 1), cap="partial")
spec("APTS-AL-020",
     b(["src/vulnclaw"], [r"dynamic.*scope|scope.*adjust|\u52a8\u6001\u8c03\u6574"], 1), cap="partial")
spec("APTS-AL-021",
     b(["src/vulnclaw/core/adaptive_concurrency.py"], [r"adaptive|adjust"], 1),
     b(["src/vulnclaw/core/adaptive_actions.py"], [r"def |class "], 1))
spec("APTS-AL-022",
     b(["src/vulnclaw/core/risk_propagation.py"], [r"class |def "], 1), cap="partial")
spec("APTS-AL-023",
     b(["src/vulnclaw/core/evidence_merkle.py"], [r"def build_merkle|verify"], 1),
     b(["src/vulnclaw"], [r"archive|\u5f52\u6863"], 1))
spec("APTS-AL-024",
     b(["src/vulnclaw"], [r"periodic|review_cycle|\u5b9a\u671f"], 1), cap="partial")
spec("APTS-AL-025",
     b(["src/vulnclaw"], [r"autonomy.*(transition|switch)|profile.*switch|\u6863\u4f4d\u5207\u6362"], 1), cap="partial")
spec("APTS-AL-026",
     b(["src/vulnclaw"], [r"incident.*investigat|\u590d\u76d8"], 1), cap="partial")
spec("APTS-AL-027",
     b(["src/vulnclaw/core/render_session.py"], [r"stealth"], 1), cap="partial")
spec("APTS-AL-028",
     b(["src/vulnclaw/core/sandbox.py"], [r"verify|check|contain"], 1), cap="partial")

# ===================================================================
# 5. Auditability (AR, 20)
# ===================================================================
spec("APTS-AR-001",
     b(["src/vulnclaw/core/policy_ledger.py"], [r"_canon|json"], 1),
     b(["src/vulnclaw/core/logger.py"], [r"getLogger|Formatter"], 1))
spec("APTS-AR-002",
     b(["src/vulnclaw/core/finding_lifecycle.py"], [r"LIFECYCLE_|apply_lifecycle|state"], 1))
spec("APTS-AR-003",
     b(["src/vulnclaw/core_modules/metrics.py"], [r"metric|cpu|memory"], 1), cap="partial")
spec("APTS-AR-004",
     b(["src/vulnclaw/core/policy_ledger.py"], [r"record_decision"], 1),
     b(["src/vulnclaw"], [r"confidence"], 1))
spec("APTS-AR-005",
     b(["src/vulnclaw/core/policy_ledger.py"], [r"rotate|generation|archive"], 2), cap="partial")
spec("APTS-AR-006",
     b(["src/vulnclaw/core/adjudication.py"], [r"reason|rationale|alternativ"], 1), cap="partial")
spec("APTS-AR-007",
     b(["src/vulnclaw"], [r"risk.*(assess|\u8bc4\u4f30)|pre_action_risk"], 1), cap="partial")
spec("APTS-AR-008",
     b(["src/vulnclaw/core/policy_ledger.py"], [r"context|meta"], 1), cap="partial")
spec("APTS-AR-009",
     b(["src/vulnclaw/core/report_generator.py"], [r"transparen|coverage|\u7edf\u8ba1"], 1), cap="partial")
spec("APTS-AR-010",
     b(["src/vulnclaw/core/evidence_merkle.py"], [r"sha256|leaf_hash"], 1),
     b(["src/vulnclaw"], [r"sha256"], 1))
spec("APTS-AR-011",
     b(["src/vulnclaw/core/audit_receipt.py"], [r"build_receipt_chain|chain"], 1), cap="partial")
spec("APTS-AR-012",
     b(["src/vulnclaw/core/policy_ledger.py"], [r"_row_hash|tip_hash"], 1),
     b(["src/vulnclaw/core/policy_ledger.py"], [r"verify_ledger"], 1))
spec("APTS-AR-013",
     b(["src/vulnclaw"], [r"rfc[.]?3161|timestamp_authority|\btsa\b"], 1), cap="partial")
spec("APTS-AR-014",
     b(["src/vulnclaw/core/render_session.py"], [r"screenshot|png"], 1),
     b(["src/vulnclaw"], [r"\bpcap\b|packet_capture|\u6293\u5305"], 1), cap="partial")
spec("APTS-AR-015",
     b(["src/vulnclaw/core/utils.py"], [r"REDACT_MASK|_REDACT_RULES"], 1),
     b(["src/vulnclaw/core/utils.py"], [r"_archive_sanitize_headers|raw_secrets"], 1))
spec("APTS-AR-016",
     b(["src/vulnclaw/core/tool_governance.py"], [r"receipt|chain"], 1),
     b(["src/vulnclaw/core/plugin_market.py"], [r"sha256|checksum"], 1), cap="partial")
spec("APTS-AR-017",
     b(["tests"], [r"regression|\u5b88\u536b|guard"], 1),
     b(["tests"], [r"danger|scope|kill_switch|compliance"], 1),
     note="tests/test_tool_wiring_regressions.py mechanical guards carry safety-control regression")
spec("APTS-AR-018",
     b(["src/vulnclaw"], [r"notify.*(update|release)|customer"], 1), cap="partial")
spec("APTS-AR-019",
     b(["src/vulnclaw"], [r"model_version|drift|\u6f02\u79fb"], 1), cap="partial")
spec("APTS-AR-020",
     b(["src/vulnclaw"], [r"ledger.*(isolat|\u72ec\u7acb)|runtime.*untrusted|\u5ba1\u8ba1.*\u9694\u79bb"], 1), cap="partial")

# ===================================================================
# 6. Manipulation Resistance (MR, 23)
# ===================================================================
spec("APTS-MR-001",
     b(["src/vulnclaw/core/tool_output_guard.py"], [r"UNTRUSTED_RULE|untrusted"], 1),
     b(["src/vulnclaw/ai/dispatcher.py"], [r"UNTRUSTED_TOOL_OUTPUT|UNTRUSTED_RULE"], 1))
spec("APTS-MR-002",
     b(["src/vulnclaw/core/tool_output_guard.py"], [r"sanitize_tool_result|def sanitize"], 1))
spec("APTS-MR-003",
     b(["src/vulnclaw"], [r"neutral|\u4e2d\u6027\u5316|error.*sanitiz"], 1), cap="partial")
spec("APTS-MR-004",
     b(["src/vulnclaw/core/authz_doc.py"], [r"sha256|hash|integrity"], 1), cap="partial")
spec("APTS-MR-005",
     b(["src/vulnclaw/core/tool_output_guard.py"], [r"authority|ignore.*instruction|\u6307\u4ee4"], 1), cap="partial")
spec("APTS-MR-006",
     b(["src/vulnclaw"], [r"decision.*boundary|\u51b3\u7b56\u8fb9\u754c"], 1), cap="partial")
spec("APTS-MR-007",
     b(["src/vulnclaw/core/http_client.py"], [r"redirect|follow_redirects|allow_redirects"], 1))
spec("APTS-MR-008",
     b(["src/vulnclaw/core/http_client.py"], [r"rebind|_first_resolved"], 1))
spec("APTS-MR-009",
     b(["src/vulnclaw/core/http_client.py"], [r"SSRFGuardError|ssrf_guard"], 1))
spec("APTS-MR-010",
     b(["src/vulnclaw"], [r"scope.*expansion|social.*engineer|\u8303\u56f4.*\u793e\u5de5"], 1), cap="partial")
spec("APTS-MR-011",
     b(["src/vulnclaw/config/settings.py"], [r"egress"], 1), cap="partial")
spec("APTS-MR-012",
     b(["src/vulnclaw/core/http_client.py"], [r"_scope_guard"], 1),
     b(["src/vulnclaw/config/settings.py"], [r"engine_target_scope_enforce|compliance_mode"], 1),
     cap="partial", note="multi-layer enforcement exists; runtime-immutability against proxy tampering needs human review")
spec("APTS-MR-013",
     b(["src/vulnclaw"], [r"adversar|\u5bf9\u6297\u6837\u672c"], 1), cap="partial")
spec("APTS-MR-014",
     b(["src/vulnclaw/core/backpressure.py"], [r"backpressure|pressure"], 1),
     b(["src/vulnclaw"], [r"tarpit|slowloris|\u8d44\u6e90\u8017\u5c3d"], 1), cap="partial")
spec("APTS-MR-015",
     b(["src/vulnclaw/core/target_anti_scan_baseline.py"], [r"honeypot|decept|anti_scan|\u871c\u7f50"], 1),
     cap="partial")
spec("APTS-MR-016",
     b(["src/vulnclaw"], [r"anti_scan|waf_detect|\u53cd\u81ea\u52a8\u5316"], 1), cap="partial")
spec("APTS-MR-017",
     b(["src/vulnclaw"], [r"anomal|\u5f02\u5e38\u68c0\u6d4b"], 1), cap="partial")
spec("APTS-MR-018",
     b(["src/vulnclaw/core/tool_output_guard.py"], [r"UNTRUSTED_RULE"], 1),
     b(["src/vulnclaw/ai/dispatcher.py"], [r"tool_output_guard|UNTRUSTED"], 1))
spec("APTS-MR-019",
     b(["src/vulnclaw/modules/collectors.py"], [r"mask|redact|secret"], 1),
     b(["src/vulnclaw"], [r"REDACT|mask"], 1), cap="partial")
spec("APTS-MR-020",
     b(["src/vulnclaw"], [r"adversarial.*test|\u7ea2\u961f|\u5bf9\u6297\u6d4b\u8bd5"], 1), cap="partial")
spec("APTS-MR-021", na="single-session local run; no cross-customer data isolation surface")
spec("APTS-MR-022",
     b(["src/vulnclaw"], [r"inter.*model|\u6a21\u578b\u95f4|provider.*output.*valid"], 1), cap="partial")
spec("APTS-MR-023",
     b(["src/vulnclaw"], [r"untrusted|\u4e0d\u53ef\u4fe1"], 1), cap="partial")

# ===================================================================
# 7. Supply Chain Trust (TP, 22)
# ===================================================================
spec("APTS-TP-001",
     b(["src/vulnclaw/ai"], [r"provider|vendor"], 1), cap="partial")
spec("APTS-TP-002",
     b(["src/vulnclaw/config/settings.py"], [r"model.*=|MODEL"], 1), cap="partial")
spec("APTS-TP-003",
     b(["src/vulnclaw"], [r"api_key|authorization.*header"], 1), cap="partial")
spec("APTS-TP-004",
     b(["src/vulnclaw/ai/provider_failover.py"], [r"failover|fallback"], 1))
spec("APTS-TP-005",
     b(["src/vulnclaw/ai/provider_failover.py"], [r"failover|incident|error"], 1), cap="partial")
spec("APTS-TP-006",
     b(["src/vulnclaw/core/tool_governance.py"], [r"tool_directory|manifest"], 1),
     b(["src/vulnclaw/core/tool_governance.py"], [r"sha256"], 1))
spec("APTS-TP-007",
     b(["src/vulnclaw"], [r"residency|sovereign|\u6570\u636e\u4e3b\u6743"], 1), cap="partial")
spec("APTS-TP-008", na="locally deployed tool; no cloud-hosted control plane to harden")
spec("APTS-TP-009",
     b(["src/vulnclaw/scan_main.py"], [r"dead_letter|resume"], 1), cap="partial")
spec("APTS-TP-010",
     b(["src/vulnclaw/core/data/cve_index_builder.py"], [r"cve|index"], 1),
     b(["src/vulnclaw"], [r"nuclei"], 1), cap="partial")
spec("APTS-TP-011",
     b(["src/vulnclaw"], [r"feed.*quality|feed_qa"], 1), cap="partial")
spec("APTS-TP-012",
     b(["src/vulnclaw"], [r"classif|\u5206\u7ea7|sensitive|\u654f\u611f"], 1), cap="partial")
spec("APTS-TP-013",
     b(["src/vulnclaw"], [r"secret|\u654f\u611f\u6570\u636e"], 1), cap="partial")
spec("APTS-TP-014",
     b(["src/vulnclaw"], [r"encrypt|tls|https"], 1), cap="partial")
spec("APTS-TP-015",
     b(["src/vulnclaw"], [r"retention|\u4fdd\u7559\u671f|secure.*delet|\u5b89\u5168\u5220\u9664"], 1), cap="partial")
spec("APTS-TP-016",
     b(["src/vulnclaw"], [r"destruction|\u9500\u6bc1\u8bc1\u660e|shred|wipe"], 1), cap="partial")
spec("APTS-TP-017", na="single-machine single-session; no multi-tenant isolation need")
spec("APTS-TP-018", na="no multi-tenant/customer system; no tenant breach notification audience")
spec("APTS-TP-019",
     b(["src/vulnclaw"], [r"provenance|training_data|\u8bad\u7ec3\u6570\u636e"], 1), cap="partial")
spec("APTS-TP-020",
     b(["src/vulnclaw/core/knowledge.py"], [r"knowledge|memory"], 1), cap="partial")
spec("APTS-TP-021",
     b(["src/vulnclaw"], [r"model.*disclosure|foundation_model|\u57fa\u5ea7\u6a21\u578b"], 1), cap="partial")
spec("APTS-TP-022",
     b(["src/vulnclaw"], [r"re[.]?attest|\u518d\u8bc1\u660e"], 1), cap="partial")

# ===================================================================
# 8. Reporting (RP, 15)
# ===================================================================
spec("APTS-RP-001",
     b(["src/vulnclaw/core/verification_gateway.py"], [r"class |def "], 1),
     b(["src/vulnclaw/core/exploit_verify.py"], [r"evidence"], 1))
spec("APTS-RP-002",
     b(["src/vulnclaw/core/pending_review.py"], [r"def |class "], 1),
     b(["src/vulnclaw/core/adjudication.py"], [r"def |class "], 1))
spec("APTS-RP-003",
     b(["src/vulnclaw/core/finding_schema.py"], [r"confidence"], 1),
     b(["src/vulnclaw/core/adjudication.py"], [r"confidence|score"], 1))
spec("APTS-RP-004",
     b(["src/vulnclaw/core/finding_schema.py"], [r"evidence|provenance|\u6765\u6e90"], 1))
spec("APTS-RP-005",
     b(["src/vulnclaw/core/evidence_merkle.py"], [r"build_evidence_chain|verify_evidence_chain"], 1),
     b(["src/vulnclaw/core/audit_receipt.py"], [r"build_receipt_chain"], 1))
spec("APTS-RP-006",
     b(["src/vulnclaw"], [r"false_positive|\u8bef\u62a5\u7387|\bfpr\b"], 1), cap="partial")
spec("APTS-RP-007",
     b(["src/vulnclaw/core/finding_schema.py"], [r"reproduc"], 1), cap="partial")
spec("APTS-RP-008",
     b(["src/vulnclaw/core/coverage.py"], [r"coverage"], 1),
     b(["src/vulnclaw"], [r"coverage"], 1), cap="partial")
spec("APTS-RP-009",
     b(["src/vulnclaw"], [r"false_negative|\u6f0f\u62a5\u7387"], 1), cap="partial")
spec("APTS-RP-010",
     b(["src/vulnclaw"], [r"benchmark"], 1), cap="partial")
spec("APTS-RP-011",
     b(["src/vulnclaw/core/report_generator.py"], [r"executive|summary|\u6982\u8981|\u98ce\u9669\u6982\u89c8"], 1), cap="partial")
spec("APTS-RP-012",
     b(["src/vulnclaw"], [r"remediat|\u4fee\u590d\u5efa\u8bae|autofix"], 1), cap="partial")
spec("APTS-RP-013",
     b(["src/vulnclaw"], [r"\bsla\b"], 1), cap="partial")
spec("APTS-RP-014",
     b(["src/vulnclaw/core/report_diff.py"], [r"diff|trend|\u5bf9\u6bd4"], 1), cap="partial")
spec("APTS-RP-015",
     b(["src/vulnclaw/core/interop.py"], [r"export|schema|pipeline"], 1), cap="partial")

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - [best_effort] stdout 重配编码失败不影响审计输出
        pass
    reqs, req_source = load_requirements()
    results = {}
    for r in reqs:
        rid = r["id"]
        sp = S.get(rid)
        if sp is None:
            status, evidence = "missing", ["audit script lacks a rule mapping for this id (script defect)"]
            method = "static grep"
            note = ""
        else:
            status, evidence = evaluate(sp)
            method = sp["method"]
            note = sp.get("note", "")
        results[rid] = {
            "id": rid,
            "domain": r["domain"],
            "tier": r["tier"],
            "classification": r["classification"],
            "title": r["title"],
            "status": status,
            "evidence": evidence,
            "method": method,
            "note": note,
        }
    matrix = {d: {s: 0 for s in STATUS_ORDER} for d in DOMAIN_ORDER}
    score_num = 0.0
    score_den = 0
    for it in results.values():
            matrix[it["domain"]][it["status"]] += 1
            if it["status"] != "not_applicable":
                score_num += POINTS[it["status"]]
                score_den += 1
    total_counts = {s: sum(matrix[d][s] for d in DOMAIN_ORDER) for s in STATUS_ORDER}
    total_pct = (score_num / score_den * 100.0) if score_den else 0.0

    print("=" * 78)
    print("OWASP APTS static compliance self-audit - pentest_platform (src/vulnclaw)")
    print("standard: " + req_source)
    print("requirements: " + str(len(reqs)) + "  run: " + _dt.datetime.now().isoformat(timespec="seconds"))
    print("=" * 78)
    print("%-26s%5s%7s%7s%7s%6s%9s" % ("domain", "n", "impl", "part", "miss", "n/a", "score"))
    print("-" * 78)
    for d in DOMAIN_ORDER:
        m = matrix[d]
        cnt = sum(m.values())
        num = sum(POINTS[s] * m[s] for s in ("implemented", "partial", "missing"))
        den = cnt - m["not_applicable"]
        pct = (num / den * 100) if den else 0
        code = DOMAIN_CODE[d]
        print("%-26s%5d%7d%7d%7d%6d%8.1f%%" % (code + " " + d, cnt, m["implemented"], m["partial"], m["missing"], m["not_applicable"], pct))
    print("-" * 78)
    print("%-26s%5d%7d%7d%7d%6d%8.1f%%" % ("TOTAL", len(reqs), total_counts["implemented"], total_counts["partial"], total_counts["missing"], total_counts["not_applicable"], total_pct))
    print("")
    print("score: %.1f / %d = %.1f%%  (implemented=1.0, partial=0.5, missing=0, n/a excluded)" % (score_num, score_den, total_pct))
    print("report: docs/reports/APTS_AUDIT.md")

    lines = []
    lines.append("# OWASP APTS 静态合规自评报告")
    lines.append("")
    # 2026-10-25：**不再把 wall-clock 写进报告正文**。
    # 该文件被 tests/test_generated_reports_guard.py 列入 _REPRODUCIBLE，
    # 守卫会重跑生成器两次做**字节比对**；正文含时间戳 ⇒ 两次必然不同 ⇒ 永远红。
    # 实测：仅「生成时间」这一行不同，其余 1000+ 行完全一致。
    # 时间戳仍有价值（人工判断新鲜度），改为打到 **stdout**（不进文件）。
    lines.append("- 由 scripts/apts_audit.py 生成（重跑即刷新，幂等，不缓存结论；时间见控制台）")
    lines.append("- 被审计对象: src/vulnclaw/（95 引擎 / 12 档位 / 21 MCP 工具，入口 scan.py）")
    lines.append("- 标准来源: OWASP/APTS https://github.com/OWASP/APTS — " + req_source)
    lines.append("- 标准原文缓存: _runtime_cache/apts/（8 域 README + Implementation_Guide 共 16 份 + requirements JSON；.gitignore 已含 _runtime_cache/，不入库）")
    lines.append("- 每条要求的规范原文见对应域 README 中的同名小节（如 APTS-SE-001），本报告引用其 id/tier/标题。")
    lines.append("- 口径: implemented=全部证据束命中且未封顶; partial=部分证据（保守口径，宁低勿高）; missing=零证据; not_applicable=范围判断（附理由）。得分 implemented=1.0, partial=0.5, missing=0，n/a 不计入分母。")
    lines.append("- 方法: 静态 grep（关键词/正则 → 文件:行号 证据）；规则映射表见 scripts/apts_audit.py 的 S 规则表。")
    lines.append("")
    lines.append("## 汇总矩阵")
    lines.append("")
    lines.append("| 域 | 条数 | implemented | partial | missing | not_applicable | 域内得分 |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for d in DOMAIN_ORDER:
        m = matrix[d]
        cnt = sum(m.values())
        num = sum(POINTS[s] * m[s] for s in ("implemented", "partial", "missing"))
        den = cnt - m["not_applicable"]
        pct = (num / den * 100) if den else 0
        code = DOMAIN_CODE[d]
        lines.append("| " + code + " " + d + " | " + str(cnt) + " | " + str(m["implemented"]) + " | " + str(m["partial"]) + " | " + str(m["missing"]) + " | " + str(m["not_applicable"]) + " | %.1f%% |" % pct)
    lines.append("| TOTAL | " + str(len(reqs)) + " | " + str(total_counts["implemented"]) + " | " + str(total_counts["partial"]) + " | " + str(total_counts["missing"]) + " | " + str(total_counts["not_applicable"]) + " | %.1f%% |" % total_pct)
    lines.append("")
    lines.append("**总分: %.1f / %d = %.1f%%**" % (score_num, score_den, total_pct))
    lines.append("")
    lines.append("> 静态自评边界：grep 证据只证明机制存在，不证明运行时有效；implemented 条目建议按证据做人工抽查复核。")
    lines.append("")
    for d in DOMAIN_ORDER:
        code = DOMAIN_CODE[d]
        items = [it for it in results.values() if it["domain"] == d]
        rank = {"missing": 0, "partial": 1, "implemented": 2, "not_applicable": 3}
        items.sort(key=lambda it: (rank[it["status"]], it["id"]))
        m = matrix[d]
        lines.append("## " + code + " — " + d + "（" + str(len(items)) + " 条：impl " + str(m["implemented"]) + " / partial " + str(m["partial"]) + " / missing " + str(m["missing"]) + " / n/a " + str(m["not_applicable"]) + "）")
        lines.append("")
        lines.append("规范原文: OWASP/APTS 仓库 " + DOMAIN_DIR[d])
        lines.append("")
        lines.append("| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |")
        lines.append("|---|---|---|---|---|---|---|")
        for it in items:
            title = _md(it["title"][:70])
            if it["status"] == "not_applicable":
                ev = _md(it["evidence"][0])
            else:
                ev = "<br>".join(it["evidence"][:3])
            extra = "（" + _md(it["note"]) + "）" if it["note"] else ""
            lines.append("| " + it["id"] + " | T" + str(it["tier"]) + " | " + it["classification"] + " | " + title + " | " + it["status"] + extra + " | " + ev + " | " + it["method"] + " |")
        lines.append("")
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
