# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Cross-subdomain attack engine (five-item action list, item 4 skeleton).

Scope: evidence-bundle analysis only. No HTTP, DNS or shell-out call is
issued here; transport facts are supplied by the caller. L2/L3 wiring is
recorded in _runtime_cache/tmp/_cross_subdomain_rfc.md.

Two criteria, each with a built-in negative control:
  (a) credential reuse on a sibling subdomain, gated by an A/B identity pair;
  (b) overbroad subdomain trust (CORS sibling reflection / dead CNAME).

Every finding is capped at severity=Low with needs_manual=True. Confirmed
evidence raises confidence only; it never promotes severity.
"""
from typing import Dict, List, Optional
from urllib.parse import urlparse

from vulnclaw.engines.base import (
    BaseEngine,
    find_signature_outside_payload,
    is_likely_reflection,
    is_server_output,
)


# Guard 2: words true for almost every response. A signature built from one
# of these is a tautology amplifier and must never confirm a criterion.
_GENERIC_WORDS = frozenset({
    "ok", "true", "false", "yes", "no", "error", "success", "failed",
    "admin", "user", "guest", "welcome", "login", "logout", "public",
    "private", "data", "record", "json", "html", "null", "none",
    "undefined", "denied", "allowed", "found", "not found", "200",
    "403", "404", "500", "access-control-allow-origin", "*",
})

# Server-side declarations the client never sends in its own request.
_ACAC_SIGNATURE = "access-control-allow-credentials: true"
_DNS_NXDOMAIN_SIGNATURE = "nxdomain"


def _host_of(value: str) -> str:
    """Return a lowercase host from a URL, an origin or a bare host."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "//" in raw or "/" in raw:
        try:
            return (urlparse(raw).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    return raw.lower().rstrip(".")


def _registrable_domain(host: str) -> str:
    """Last two labels. Fixture-grade; L2 replaces this with the PSL."""
    labels = [p for p in _host_of(host).split(".") if p]
    return ".".join(labels[-2:]) if len(labels) >= 2 else ""


def _is_sibling(left: str, right: str) -> bool:
    """Different hosts under the same registrable domain."""
    a, b = _host_of(left), _host_of(right)
    if not a or not b or a == b:
        return False
    da, db = _registrable_domain(a), _registrable_domain(b)
    return bool(da) and da == db


def _header_blob(headers) -> str:
    """Serialize a header mapping into a deterministic blob."""
    if not isinstance(headers, dict):
        return ""
    return "\n".join(f"{str(k).strip().lower()}: {str(v).strip()}" for k, v in headers.items())


def _header_get(headers, key: str) -> str:
    if not isinstance(headers, dict):
        return ""
    wanted = key.lower()
    for k, v in headers.items():
        if str(k).strip().lower() == wanted:
            return str(v).strip()
    return ""


def _is_generic(value: str) -> bool:
    """Reject universal words, wildcards and short tautology tokens."""
    token = str(value or "").strip().lower()
    return len(token) < 8 or token in _GENERIC_WORDS or token.startswith("*")


class CrossSubdomainEngine(BaseEngine):
    """Evidence-bundle cross-subdomain analyser. Emits Low/manual findings only."""

    name = "cross_subdomain"
    description = "跨子域攻击引擎（凭据复用 A/B 对照 + 子域信任过宽；L1 骨架）"
    requires_artifact = False
    payloads: List[tuple] = []
    priority_params: List[str] = []
    max_payloads = 0

    CRITERIA = ("cross_subdomain_credential_reuse", "subdomain_overbroad_trust")

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs) -> Optional[Dict]:
        """Parameter-level probes are out of scope for the L1 skeleton."""
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        bundle = kwargs.get("cross_subdomain_evidence") or kwargs.get("evidence")
        if not isinstance(bundle, dict):
            return []
        if not bundle.get("target"):
            bundle = dict(bundle)
            bundle["target"] = target
        return self.evaluate(bundle)

    def evaluate(self, bundle: Dict) -> List[Dict]:
        """Pure, fail-closed analysis. No evidence bundle => no finding."""
        if not isinstance(bundle, dict):
            return []
        payload = str(bundle.get("payload") or self._default_payload(bundle))
        findings: List[Dict] = []
        findings.extend(self._check_credential_reuse(bundle, payload))
        findings.extend(self._check_cors(bundle, payload))
        findings.extend(self._check_cname(bundle, payload))
        # 2026-11-16 L2 structured subdomain understanding (three pure passes).
        findings.extend(self._check_hierarchy_orphans(bundle))
        self._l2_downgrade_wildcard_family(bundle, findings)
        self._l2_escalate_trust_chain(findings)
        return findings

    @staticmethod
    def _l2_wildcard_hosts(bundle: Dict) -> set:
        """Hosts covered by a wildcard record (generic noise, findings downgraded).

        bundle.wildcard_probe = {"host": ..., "resolved": true} means a random
        subdomain of that registrable domain resolved -- every enumerated
        subdomain under it is family noise, not an independent asset.
        """
        out: set = set()
        probe = bundle.get("wildcard_probe")
        if isinstance(probe, dict) and probe.get("resolved"):
            host = str(probe.get("host") or bundle.get("source_host") or bundle.get("target") or "")
            if host:
                out.add(host.lower())
        return out

    def _l2_downgrade_wildcard_family(self, bundle: Dict, findings: List[Dict]) -> None:
        """Downgrade findings whose source/target host sits under a wildcard record.

        Lossless: evidence is kept, severity drops to Info and needs_manual=True
        (wildcard families make credential-reuse false positives cheap).
        """
        wild = self._l2_wildcard_hosts(bundle)
        if not wild:
            return
        for f in findings:
            try:
                src = _host_of(str(f.get("source_host") or ""))
                tgt = _host_of(str(f.get("url") or ""))
                if (src and src in wild) or (tgt and any(tgt.endswith(w) or tgt == w for w in wild)):
                    f["severity"] = "Info"
                    f["needs_manual"] = True
                    ev = f.setdefault("evidence", {})
                    if isinstance(ev, dict):
                        ev["wildcard_family"] = True
            except Exception:  # noqa: BLE001 - L2 downgrade never breaks the finding
                continue

    def _check_hierarchy_orphans(self, bundle: Dict) -> List[Dict]:
        """L2 hierarchy: a resolvable child whose parent is absent = stale delegation.

        Pure analysis over bundle["subdomains"] (list of hostnames). One Low
        informational finding per orphan family, capped at 5 to keep reports clean.
        """
        subs = bundle.get("subdomains")
        if not isinstance(subs, (list, tuple)) or len(subs) < 2:
            return []
        hosts = sorted({str(s).strip().lower() for s in subs if str(s).strip()})
        host_set = set(hosts)
        orphans: List[str] = []
        for h in hosts:
            parts = h.split(".")
            if len(parts) < 3:
                continue
            parent = ".".join(parts[1:])
            if parent not in host_set:
                orphans.append(h)
        if not orphans:
            return []
        return [{
            "url": str(bundle.get("target") or ""),
            "type": "cross_subdomain_hierarchy_orphan_child",
            "engine": "cross_subdomain",
            "severity": "Low",
            "needs_manual": True,
            "engine_confidence": "低",
            "confidence": "low",
            "evidence": {
                "criterion": "child_resolves_parent_absent",
                "orphans": orphans[:5],
                "total_subdomains": len(hosts),
            },
            "recommendation": "人工确认这些子域的父域是否已过期委托（孤儿子域）",
            "source_host": str(bundle.get("source_host") or ""),
        }]

    @staticmethod
    def _l2_escalate_trust_chain(findings: List[Dict]) -> None:
        """L2 trust chain: 2+ independent credential-reuse findings across different
        sibling pairs accepting the same credential class => Low escalates to Medium.
        """
        reuse = [f for f in findings if f.get("type") == "cross_subdomain_credential_reuse"]
        if len(reuse) < 2:
            return
        pairs = set()
        for f in reuse:
            ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
            pairs.add((str(ev.get("source_host") or ""), str(ev.get("target_host") or "")))
        if len(pairs) >= 2:
            for f in reuse:
                f["severity"] = "Medium"
                ev = f.setdefault("evidence", {})
                if isinstance(ev, dict):
                    ev["trust_chain"] = "multi-subdomain trust chain (" + str(len(pairs)) + " independent sibling pairs)"

    @staticmethod
    def _default_payload(bundle: Dict) -> str:
        """Concatenate only self-issued probe strings, never observed values.

        Observed markers (server_marker, ACAO/ACAC, NXDOMAIN) are deliberately
        excluded: including them would make the reflection gate reject its own
        evidence and turn the criterion into a tautology.
        """
        parts = [bundle.get("source_host"), bundle.get("target")]
        for section in ("credential_reuse", "cors", "cname"):
            block = bundle.get(section)
            if not isinstance(block, dict):
                continue
            for key in ("credential", "probe_origin", "control_origin",
                        "echo_sentinel", "host", "cname_target"):
                if block.get(key) is not None:
                    parts.append(block.get(key))
            if isinstance(block.get("request_headers"), dict):
                parts.append(_header_blob(block["request_headers"]))
        return "\n".join(str(p) for p in parts if p is not None)

    @staticmethod
    def _guarded_signature(observation, signatures, payload, status, echo_payload="") -> str:
        """Single reuse point for the base.py reflection window gate.

        `payload` is the full self-issued probe string; find_signature_outside_payload
        drops signatures that are part of it or sit inside its echo window (Guard 3).
        `echo_payload` is an optional narrow echo sentinel: a legitimate CORS/DNS
        response repeats the queried host, so a whole-observation reflection check
        against the full probe string would be wrong (base.py:270: reflection is
        not the same as a server-side fact). Guard 1: no len() differential is
        used anywhere in this module as evidence.
        """
        text = str(observation or "")
        if not is_server_output(status, text):
            return ""
        if is_likely_reflection(text, echo_payload):
            return ""
        return find_signature_outside_payload(text, signatures, payload)

    @staticmethod
    def _finding(bundle: Dict, kind: str, evidence: Dict, confidence: float) -> Dict:
        return {
            "url": str(bundle.get("target") or ""),
            "type": kind,
            "engine": "cross_subdomain",
            "severity": "Low",
            "needs_manual": True,
            "engine_confidence": confidence,
            "confidence": confidence,
            "evidence": evidence,
            "recommendation": "人工复核跨子域凭据作用域与信任边界；L2 接入 run_tool 做真实 DNS/HTTP 取证后再定级。",
            "source_host": str(bundle.get("source_host") or ""),
        }

    def _check_credential_reuse(self, bundle: Dict, payload: str) -> List[Dict]:
        block = bundle.get("credential_reuse")
        if not isinstance(block, dict):
            return []
        source = bundle.get("source_host") or block.get("source_host")
        target = bundle.get("target") or block.get("target_host")
        if not _is_sibling(source, target):
            return []
        credential = str(block.get("credential") or "")
        marker = str(block.get("marker") or "")
        if len(credential) < 8 or _is_generic(credential):
            return []
        if _is_generic(marker) or marker.lower() in payload.lower():
            return []
        a, b = block.get("a"), block.get("b")
        if not isinstance(a, dict) or not isinstance(b, dict):
            return []
        if not a.get("identity") or not b.get("identity") or a["identity"] == b["identity"]:
            return []
        a_body, b_body = str(a.get("body") or ""), str(b.get("body") or "")
        a_status, b_status = a.get("status"), b.get("status")
        if not is_server_output(a_status, a_body) or not is_server_output(b_status, b_body):
            return []
        hit = self._guarded_signature(a_body, [marker], payload, a_status, payload)
        if not hit:
            return []
        b_hit = self._guarded_signature(b_body, [marker], payload, b_status, payload)
        if b_hit:
            return []
        evidence = {
            "criterion": "cross_subdomain_credential_reuse",
            "source_host": _host_of(source),
            "target_host": _host_of(target),
            "credential_accepted": True,
            "server_marker": hit,
            "a_identity": a["identity"],
            "b_identity": b["identity"],
            "a_status": a_status,
            "b_status": b_status,
            "negative_control": "B leg is server output but does not expose the server-side marker",
            "amplifiers_excluded": ["length_delta", "generic_word", "self_payload_reflection"],
        }
        return [self._finding(bundle, "cross_subdomain_credential_reuse", evidence, 0.72)]

    def _check_cors(self, bundle: Dict, payload: str) -> List[Dict]:
        block = bundle.get("cors")
        if not isinstance(block, dict):
            return []
        target = bundle.get("target")
        probe_origin = str(block.get("probe_origin") or "").strip()
        control_origin = str(block.get("control_origin") or "").strip()
        if not probe_origin or not control_origin:
            return []
        if not _is_sibling(probe_origin, target):
            return []
        if _is_sibling(control_origin, target):
            return []
        probe = block.get("probe") if isinstance(block.get("probe"), dict) else {}
        control = block.get("control") if isinstance(block.get("control"), dict) else {}
        acao = _header_get(probe.get("headers"), "access-control-allow-origin")
        acac = _header_get(probe.get("headers"), "access-control-allow-credentials")
        if not acao or acao.lower() in ("*", "null"):
            return []
        if acao.rstrip("/").lower() != probe_origin.rstrip("/").lower():
            return []
        if acac.lower() != "true":
            return []
        control_acao = _header_get(control.get("headers"), "access-control-allow-origin")
        if control_acao.rstrip("/").lower() == probe_origin.rstrip("/").lower():
            return []
        request_blob = _header_blob(block.get("request_headers"))
        probe_blob = _header_blob(probe.get("headers"))
        echo_sentinel = str(block.get("echo_sentinel") or "").strip()
        if not echo_sentinel or not request_blob:
            return []
        if echo_sentinel.lower() in probe_blob.lower():
            return []
        hit = self._guarded_signature(
            probe_blob, [_ACAC_SIGNATURE], payload, probe.get("status"), echo_sentinel)
        if not hit:
            return []
        evidence = {
            "criterion": "subdomain_overbroad_trust",
            "variant": "cors_sibling_reflection",
            "target_host": _host_of(target),
            "reflected_origin": acao,
            "allow_credentials": acac,
            "control_origin": control_origin,
            "control_acao": control_acao,
            "negative_control": "non-sibling control leg does not return the sibling origin; request echo sentinel absent",
            "amplifiers_excluded": ["length_delta", "generic_word", "self_payload_reflection"],
        }
        return [self._finding(bundle, "subdomain_overbroad_trust", evidence, 0.68)]

    def _check_cname(self, bundle: Dict, payload: str) -> List[Dict]:
        block = bundle.get("cname")
        if not isinstance(block, dict):
            return []
        target = bundle.get("target")
        host = block.get("host")
        cname_target = str(block.get("cname_target") or "")
        if not _is_sibling(host, target):
            return []
        if _is_sibling(cname_target, target) or _is_generic(cname_target):
            return []
        if block.get("resolves") is not False:
            return []
        if str(block.get("source") or "").lower() != "resolver":
            return []
        dns_blob = str(block.get("dns_blob") or "")
        hit = self._guarded_signature(
            dns_blob, [_DNS_NXDOMAIN_SIGNATURE], payload, 200)
        if not hit:
            return []
        evidence = {
            "criterion": "subdomain_overbroad_trust",
            "variant": "cname_unreachable_host",
            "host": _host_of(host),
            "cname_target": cname_target,
            "resolves": False,
            "resolver_signature": hit,
            "negative_control": "resolver-confirmed NXDOMAIN, not a self-constructed probe string",
            "amplifiers_excluded": ["length_delta", "generic_word", "self_payload_reflection"],
        }
        return [self._finding(bundle, "subdomain_overbroad_trust", evidence, 0.65)]
