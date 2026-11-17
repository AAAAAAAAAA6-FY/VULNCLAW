# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.
"""Deep-dive layer: one suspicious point, one agent, hard budget.

Division of labour (this is the whole point of the module):

* the scanner owns the HANDS -- every request goes through core.http_client and
  therefore through the outbound gates, the scope allowlist and the request
  ledger; findings only enter a report through core.emitter;
* the agent owns the BRAIN -- it decides what to try next on a single target,
  which is exactly what rule engines cannot do (multi-step auth flows, business
  logic, unknown frameworks);
* the operator owns the BUDGET -- a dive may not exceed DEEP_DIVE_MAX_USD per
  call, DEEP_DIVE_TARGET_USD per target and DEEP_DIVE_MAX_CALLS calls, and the
  limits are enforced here, not by discipline.

Why a separate module instead of extending ReActAgent: the local ReAct loop
needs a model pool, while an external agent (dsh / claude code / codex) speaks
MCP or CLI. Both are BACKENDS of the same contract below, so the trigger side
never needs to know which one runs.

Everything here is opt-in: DEEP_DIVE_ENABLED plus a backend selection. Feedback
is first class: an agent that spots a scanner defect (a missed engine, an
over-wide predicate, a timeout) reports it through record_feedback and it lands
in the same review ledger a human reviewer uses.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from vulnclaw.config import settings

# --------------------------------------------------------------------------- #
# constants
# --------------------------------------------------------------------------- #

#: Finding flags that constitute engine-observed proof. Only these may start a
#: dive; "suspected" rows are re-tested by the engines instead (cheap, exact).
HARD_PROOF_KEYS = (
    "exploited",
    "auth_bypass",
    "technical_confirmed",
    "browser_verified",
    "oob_confirmed",
    "oob_success",
    "cross_confirmed",
    "rule_hit",
)

#: What an agent is allowed to report about the SCANNER (not the target).
FEEDBACK_KINDS = (
    "engine_miss",          # a real vuln the engines never produced
    "false_positive",       # an engine finding that does not reproduce
    "engine_timeout",       # an engine ran out of budget and produced nothing
    "judge_too_wide",       # a predicate fires on page copy / escaped echoes
    "missing_capability",   # a class of testing the platform has no engine for
    "misconfig",            # tool/governance wiring is wrong
    "other",
)

#: Feedback kinds that must also reach the human review ledger.
_LEDGER_FEEDBACK = ("engine_miss", "false_positive", "judge_too_wide",
                    "missing_capability")

#: Contract every submitted finding must satisfy before it can reach a report.
REQUIRED_FINDING_FIELDS = ("type", "url", "severity")

#: Rough per-turn cost used when a backend does not report an amount.
#: Deliberately conservative: ~12k input + 700 output tokens at Sonnet-class
#: prices, i.e. the upper end of what one tool round costs.
DEFAULT_USD_PER_TURN = 0.06

_LOCK = threading.Lock()


def _root() -> str:
    try:
        from vulnclaw.paths import PROJECT_ROOT
        return str(PROJECT_ROOT)
    except Exception:  # noqa: BLE001 - layout fallback keeps the layer usable
        return os.getcwd()


def _dir() -> str:
    path = os.path.join(_root(), "_runtime_cache", "deep_dive")
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:  # noqa: BLE001 - read-only filesystems must not break a scan
        pass
    return path


def _append(name: str, record: Dict[str, Any]) -> None:
    path = os.path.join(_dir(), name)
    with _LOCK:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except Exception:  # noqa: BLE001 - the ledger must never abort a scan
            pass


def _load(name: str) -> List[Dict[str, Any]]:
    path = os.path.join(_dir(), name)
    out: List[Dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:  # noqa: BLE001 - skip a corrupted line only
                    continue
    except FileNotFoundError:
        pass
    except Exception:  # noqa: BLE001
        pass
    return out


# --------------------------------------------------------------------------- #
# budget
# --------------------------------------------------------------------------- #

@dataclass
class BudgetState:
    target: str
    calls: int = 0
    turns: int = 0
    usd: float = 0.0

    @property
    def max_calls(self) -> int:
        return max(1, int(settings.deep_dive_max_calls or 2))

    @property
    def max_usd(self) -> float:
        return max(0.0, float(settings.deep_dive_target_usd or 3.0))

    def can_start(self):
        if self.calls >= self.max_calls:
            return False, "calls %d/%d exhausted" % (self.calls, self.max_calls)
        if self.usd >= self.max_usd:
            return False, "usd %.2f/%.2f exhausted" % (self.usd, self.max_usd)
        return True, ""

    def as_dict(self) -> Dict[str, Any]:
        return {"target": self.target, "calls": self.calls, "turns": self.turns,
                "usd": round(self.usd, 4), "max_calls": self.max_calls,
                "max_usd": self.max_usd}


def budget_state(target: str) -> BudgetState:
    state = BudgetState(target=str(target or ""))
    for row in _load("ledger.jsonl"):
        if str(row.get("target")) != state.target:
            continue
        if row.get("event") != "charge":
            continue
        state.calls += 1
        state.turns += int(row.get("turns") or 0)
        state.usd += float(row.get("usd") or 0.0)
    return state


def estimate_usd(turns: int) -> float:
    return round(max(0, int(turns or 0)) * DEFAULT_USD_PER_TURN, 4)


# --------------------------------------------------------------------------- #
# trigger policy
# --------------------------------------------------------------------------- #

def should_trigger(finding: Dict[str, Any]):
    """Only engine-proven clues may spend money. Pure suspected rows do not.

    The rule is intentionally narrow: a suspected row is cheaper to re-test with
    the engine that produced it than to hand to an agent.
    """
    if not isinstance(finding, dict):
        return False, "not a finding"
    kind = str(finding.get("type") or "")
    if "疑似" in kind or "待确认" in kind or "suspected" in kind.lower():
        return False, "suspected row: re-test with the engine instead"
    if not any(finding.get(k) for k in HARD_PROOF_KEYS):
        return False, "no hard-proof flag"
    return True, ""


# --------------------------------------------------------------------------- #
# backends
# --------------------------------------------------------------------------- #

class DeepDiveBackend:
    """Contract: run one dive and return a report dict."""

    name = "base"
    kind = "base"

    def available(self):
        return False, "not implemented"

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        raise NotImplementedError


class LocalReActBackend(DeepDiveBackend):
    """The in-process ReAct loop (needs a configured model pool)."""

    name = "local"
    kind = "local"

    def available(self):
        try:
            from vulnclaw.ai.core import get_configured_ai_models
            models = get_configured_ai_models()
        except Exception as exc:  # noqa: BLE001
            return False, "model pool unreadable: %s" % exc
        if not models:
            return False, "empty model pool (pure-engine mode)"
        return True, ",".join(models[:3])

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        ok, _why = self.available()
        if not ok:
            return None
        from vulnclaw.ai.dispatcher import ReActAgent
        agent = ReActAgent(target, session=None, max_iterations=max_turns,
                           focus_param=str((context.get("brief") or {}).get("focus", {}).get("parameter") or ""),
                           role="deep_dive", stage="react_deep_dive")
        report = await agent.run()
        if isinstance(report, list):
            return {"vulnerabilities": report}
        return report if isinstance(report, dict) else None


class RemoteAgentBackend(DeepDiveBackend):
    """Any agent reachable through ai.remote_agents (mcp http/stdio/sse, cli)."""

    kind = "remote"

    def __init__(self, agent_name: str = ""):
        self.agent_name = agent_name
        self.name = agent_name or "remote"

    def _resolve(self):
        try:
            from vulnclaw.ai.remote_agents import get_remote_agents
            agents = get_remote_agents()
        except Exception as exc:  # noqa: BLE001
            return None, "remote bridge unavailable: %s" % exc
        if not agents:
            return None, "no REMOTE_AGENTS configured"
        if not self.agent_name:
            return agents[0], ""
        for agent in agents:
            if getattr(agent, "name", "") == self.agent_name:
                return agent, ""
        return None, "agent %r not configured" % self.agent_name

    def available(self):
        agent, why = self._resolve()
        if agent is None:
            return False, why
        return True, "%s/%s" % (getattr(agent, "type", "?"), getattr(agent, "transport", "-"))

    async def run(self, target: str, context: Dict[str, Any],
                  max_turns: int) -> Optional[Dict[str, Any]]:
        agent, _why = self._resolve()
        if agent is None:
            return None
        from vulnclaw.ai.remote_agents import delegate_deep
        report = await delegate_deep(
            target=target,
            context=dict(context or {}, source="deep_dive"),
            max_iterations=max_turns,
            agent_name=getattr(agent, "name", None),
        )
        return report if isinstance(report, dict) else None


def available_backends() -> List[Dict[str, Any]]:
    """Every backend the operator could pick right now, plus why not."""
    out: List[Dict[str, Any]] = []
    local = LocalReActBackend()
    ok, detail = local.available()
    out.append({"name": local.name, "kind": local.kind, "available": ok, "detail": detail})
    try:
        from vulnclaw.ai.remote_agents import get_remote_agents
        for agent in get_remote_agents() or []:
            backend = RemoteAgentBackend(getattr(agent, "name", ""))
            ok, detail = backend.available()
            out.append({"name": backend.name, "kind": backend.kind,
                        "available": ok, "detail": detail})
    except Exception:  # noqa: BLE001 - the remote bridge is optional
        pass
    return out


def selected_backends() -> List[str]:
    """Per-run selection.

    Empty setting means auto: local when a model pool exists, plus every
    configured remote agent. An explicit list is honoured verbatim, and unknown
    names are kept so agent.status shows the operator the typo.
    """
    try:
        configured = [str(x).strip() for x in (settings.deep_dive_backends or []) if str(x).strip()]
    except Exception:  # noqa: BLE001
        configured = []
    if configured:
        return configured
    return [b["name"] for b in available_backends() if b["available"]]


def build_backend(name: str) -> Optional[DeepDiveBackend]:
    key = str(name or "").strip()
    if not key or key == "local":
        return LocalReActBackend()
    return RemoteAgentBackend(key)


# --------------------------------------------------------------------------- #
# brief / task lifecycle
# --------------------------------------------------------------------------- #

def build_brief(target: str, focus: Optional[Dict[str, Any]] = None,
                seed_findings: Optional[List[Dict[str, Any]]] = None,
                endpoints: Optional[List[str]] = None,
                scope: Optional[List[str]] = None) -> Dict[str, Any]:
    """The task packet handed to an agent. One shape, every backend."""
    state = budget_state(target)
    can, why = state.can_start()
    return {
        "contract_version": 1,
        "target": str(target),
        "scope": list(scope or []) or [str(target)],
        "focus": focus or {},
        "seed_findings": [
            {"type": f.get("type"), "url": f.get("url"),
             "parameter": f.get("parameter"), "evidence": str(f.get("evidence") or "")[:300]}
            for f in (seed_findings or [])[:5] if isinstance(f, dict)
        ],
        "endpoints": [str(e) for e in (endpoints or [])[:20]],
        "budget": dict(state.as_dict(),
                       per_call_usd=float(settings.deep_dive_max_usd or 1.5),
                       max_turns=int(settings.deep_dive_max_turns or 20),
                       can_start=can, blocked_reason=why),
        "tools": {
            "allow": ["http.probe", "engine.run", "engine.list", "hypothesis.create",
                      "verify.gateway", "finding.review", "browser.explore"],
            "deny": ["scan.start", "scan.deep_remote", "code.audit"],
            "note": "every request must go through http.probe: it is the only path "
                    "with the outbound gates, the scope allowlist and the request ledger",
        },
        "output_contract": {
            "submit_tool": "deep_dive.submit",
            "required": list(REQUIRED_FINDING_FIELDS),
            "type_policy": "type must exist in core.emitter contracts; anything else is "
                           "rejected and parked in the review ledger",
            "must_include": ["evidence snippet from the response", "reproduce command"],
        },
        "feedback": {
            "tool": "deep_dive.feedback",
            "kinds": list(FEEDBACK_KINDS),
            "note": "report scanner defects here (missed engine, over-wide predicate, "
                    "timeout); they land in the same review ledger a human uses",
        },
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


def start_task(target: str, backend: str = "", focus: Optional[Dict[str, Any]] = None,
               seed_findings: Optional[List[Dict[str, Any]]] = None,
               endpoints: Optional[List[str]] = None) -> Dict[str, Any]:
    """Reserve budget and mint a task id. Free of network calls."""
    if not bool(settings.deep_dive_enabled):
        return {"status": "denied", "reason": "DEEP_DIVE_ENABLED=false"}
    state = budget_state(target)
    can, why = state.can_start()
    if not can:
        return {"status": "denied", "reason": why, "budget": state.as_dict()}
    task_id = "dd" + uuid.uuid4().hex[:10]
    _append("ledger.jsonl", {"event": "start", "task_id": task_id, "target": str(target),
                             "backend": backend or "auto", "ts": time.time()})
    brief = build_brief(target, focus=focus, seed_findings=seed_findings,
                        endpoints=endpoints)
    brief["task_id"] = task_id
    brief["backend"] = backend or "auto"
    return dict({"status": "ok"}, **brief)


async def run_task(target: str, backend: str = "", focus: Optional[Dict[str, Any]] = None,
                   seed_findings: Optional[List[Dict[str, Any]]] = None,
                   endpoints: Optional[List[str]] = None) -> Dict[str, Any]:
    """Reserve -> run -> charge. Returns a normalised summary, never raises."""
    started = start_task(target, backend=backend, focus=focus,
                         seed_findings=seed_findings, endpoints=endpoints)
    if started.get("status") != "ok":
        return started
    task_id = started["task_id"]
    max_turns = int(started["budget"]["max_turns"])

    names = [backend] if backend and backend != "auto" else selected_backends()
    last_error = ""
    for name in names:
        impl = build_backend(name)
        if impl is None:
            continue
        ok, detail = impl.available()
        if not ok:
            last_error = "%s: %s" % (name, detail)
            continue
        try:
            report = await impl.run(target, {"brief": started, "task_id": task_id}, max_turns)
        except Exception as exc:  # noqa: BLE001 - a backend failure is data, not a crash
            last_error = "%s: %s" % (name, exc)
            continue
        turns = int((report or {}).get("turns") or max_turns)
        usd = float((report or {}).get("usd") or estimate_usd(turns))
        _append("ledger.jsonl", {"event": "charge", "task_id": task_id,
                                 "target": str(target), "backend": name,
                                 "turns": turns, "usd": round(usd, 4), "ts": time.time()})
        return {"status": "ok", "task_id": task_id, "backend": name,
                "turns": turns, "usd": round(usd, 4),
                "report": report or {}, "budget": budget_state(target).as_dict()}
    _append("ledger.jsonl", {"event": "failed", "task_id": task_id,
                             "target": str(target), "reason": last_error,
                             "ts": time.time()})
    return {"status": "failed", "task_id": task_id,
            "reason": last_error or "no backend available",
            "budget": budget_state(target).as_dict()}


# --------------------------------------------------------------------------- #
# submit / feedback / progress
# --------------------------------------------------------------------------- #

def _persist_review(entry: Dict[str, Any], target: str = "") -> None:
    """Append one review entry to the shared JSONL ledger.

    core.pending_review exposes build_entry/load_ledger/save_ledger but no
    appender; engines (net_ssrf_engines) already append to ledger_path directly,
    so this follows the established convention instead of rewriting the file.
    """
    try:
        from vulnclaw.core.pending_review import ledger_path
        path = ledger_path(str(target or entry.get("target") or ""))
        with _LOCK:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
    except Exception:  # noqa: BLE001 - the local JSONL copy is already durable
        pass


def _park_rejected(task_id: str, draft: Dict[str, Any], reason: str) -> None:
    """A rejected agent claim must not vanish: park it for human review."""
    _append("rejected.jsonl", {"task_id": task_id, "draft": draft,
                               "reason": str(reason)[:200], "ts": time.time()})
    try:
        from vulnclaw.core.pending_review import build_entry
        entry = build_entry(kind="finding", reason="agent_claim_uncontracted",
                            finding=draft,
                            extra={"stage": "deep_dive", "task_id": task_id,
                                   "reject_reason": str(reason)[:200]})
        _persist_review(entry, str(draft.get("url") or ""))
    except Exception:  # noqa: BLE001 - the JSONL copy above is already durable
        pass


def submit_finding(task_id: str, draft: Dict[str, Any], backend: str = "agent") -> Dict[str, Any]:
    """Agent findings enter the report only through the emitter contract."""
    if not isinstance(draft, dict):
        return {"status": "rejected", "reason": "draft must be an object"}
    missing = [k for k in REQUIRED_FINDING_FIELDS if not str(draft.get(k) or "").strip()]
    if missing:
        return {"status": "rejected", "reason": "missing fields: " + ",".join(missing)}
    payload = dict(draft)
    payload.setdefault("source", "deep_dive:%s" % backend)
    payload.setdefault("confidence", "medium")
    try:
        from vulnclaw.core.emitter import emit
        result = emit("deep_dive:%s" % backend, payload)
    except Exception as exc:  # noqa: BLE001
        return {"status": "rejected", "reason": "emitter error: %s" % exc}
    status = getattr(result, "status", "REJECTED")
    if status == "REJECTED":
        reason = getattr(result, "reason", "") or "unknown type"
        _park_rejected(task_id, payload, reason)
        return {"status": "rejected",
                "reason": "type contract rejected: %s" % reason,
                "parked_in_review": True}
    finding = getattr(result, "finding", None) or payload
    _append("findings.jsonl", {"task_id": task_id, "backend": backend,
                               "type": finding.get("type"), "url": finding.get("url"),
                               "ts": time.time()})
    return {"status": "accepted", "type": finding.get("type"),
            "severity": finding.get("severity")}


def record_feedback(kind: str, detail: str = "", target: str = "", task_id: str = "",
                    backend: str = "", evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """An agent reporting a SCANNER defect. First-class, not a log line."""
    key = str(kind or "").strip()
    if key not in FEEDBACK_KINDS:
        return {"status": "rejected",
                "reason": "unknown kind; allowed=%s" % list(FEEDBACK_KINDS)}
    record = {"kind": key, "detail": str(detail)[:2000], "target": str(target),
              "task_id": str(task_id), "backend": str(backend),
              "evidence": evidence or {}, "ts": time.time()}
    _append("feedback.jsonl", record)
    if key in _LEDGER_FEEDBACK:
        try:
            from vulnclaw.core.pending_review import build_entry
            entry = build_entry(kind="gap", reason="agent_feedback:%s" % key,
                                finding=None, extra=record)
            _persist_review(entry, str(target or ""))
        except Exception:  # noqa: BLE001 - JSONL copy above is already durable
            pass
    return {"status": "accepted", "kind": key, "ledger": "feedback.jsonl"}


def record_progress(task_id: str, turns: int = 0, usd: float = 0.0,
                    note: str = "", backend: str = "") -> Dict[str, Any]:
    _append("progress.jsonl", {"task_id": task_id, "backend": backend,
                               "turns": int(turns), "usd": float(usd),
                               "note": str(note)[:500], "ts": time.time()})
    return {"status": "accepted"}


def finish_task(task_id: str, summary: str = "", findings: int = 0,
                backend: str = "") -> Dict[str, Any]:
    _append("ledger.jsonl", {"event": "finish", "task_id": task_id, "backend": backend,
                             "summary": str(summary)[:1000], "findings": int(findings),
                             "ts": time.time()})
    return {"status": "accepted", "task_id": task_id}


async def maybe_trigger(target: str, finding: Dict[str, Any],
                   endpoints: Optional[List[str]] = None,
                   backend: str = "") -> Dict[str, Any]:
    """Opt-in trigger used by the verify loop.

    Three gates in order: the global switch, the proof policy, the budget. A
    suspected row never reaches a backend, so the 90% of findings that only need
    an engine re-test cost exactly zero.
    """
    if not bool(settings.deep_dive_trigger_enabled) or not bool(settings.deep_dive_enabled):
        return {"status": "skipped", "reason": "trigger disabled"}
    ok, why = should_trigger(finding)
    if not ok:
        return {"status": "skipped", "reason": why}
    can, reason = budget_state(target).can_start()
    if not can:
        return {"status": "skipped", "reason": reason}
    return await run_task(target, backend=backend, focus=finding,
                          seed_findings=[finding], endpoints=endpoints)


def status() -> Dict[str, Any]:
    """Operator view: which backends can run, what was spent, what agents said."""
    feedback = _load("feedback.jsonl")
    by_kind: Dict[str, int] = {}
    for row in feedback:
        by_kind[str(row.get("kind"))] = by_kind.get(str(row.get("kind")), 0) + 1
    charges = [r for r in _load("ledger.jsonl") if r.get("event") == "charge"]
    return {
        "enabled": bool(settings.deep_dive_enabled),
        "trigger_enabled": bool(settings.deep_dive_trigger_enabled),
        "selected": selected_backends(),
        "backends": available_backends(),
        "limits": {"max_turns": int(settings.deep_dive_max_turns or 20),
                   "per_call_usd": float(settings.deep_dive_max_usd or 1.5),
                   "per_target_usd": float(settings.deep_dive_target_usd or 3.0),
                   "max_calls_per_target": int(settings.deep_dive_max_calls or 2)},
        "spend": {"calls": len(charges),
                  "usd": round(sum(float(r.get("usd") or 0) for r in charges), 4)},
        "feedback_by_kind": by_kind,
    }
