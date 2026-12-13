# -*- coding: utf-8 -*-
# engines/second_order_injection_engines.py
# construction-15: second-order injection (write payload, readback oracle).
"""Second-order injection via stored payload + delayed oracle.

Target shape (local_lab /notes): write GET ?note=<payload> stored raw;
readback GET /notes/search concatenates stored values into a query string
-- quote in stored value breaks it (500 + SQLite error signature).
Verdict: write a quote-carrying marker, readback returns the error oracle.
"""
import secrets
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.emitter import emit
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.engines.base import BaseEngine


def _emit_finding(engine: str, draft: Dict) -> List[Dict]:
    """R10: findings发射走 emitter 契约闸门（PASS/DOWNGRADED -> [finding]; REJECTED -> []）。"""
    result = emit(engine, draft)
    if result.status == "REJECTED":
        logger.debug("[emitter] REJECTED engine=%s type=%r reason=%s", engine, draft.get("type"), result.reason)
        return []
    return [result.finding]


class SecondOrderInjectionEngine(BaseEngine):
    name = "second_order_injection"
    description = "Second-order injection (write now, oracle fires on readback path)"
    requires_artifact = False

    READBACK_SUFFIXES = ("/search", "/list", "/view", "/query")
    PARAM_CANDIDATES = ("note", "msg", "comment", "body", "value", "entry")
    ORACLE_SIGNATURES = ("sqlite error", "sql syntax", "mysql error",
                         "ORA-", "pg_query", "unclosed quotation")

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        endpoints = list(kwargs.get("endpoints") or [])
        deadline = kwargs.get("deadline")
        import time as _time

        base = str(target or "").rstrip("/")
        write_cands: List[Tuple[str, str]] = []
        seen = set()
        from urllib.parse import urlsplit
        for u in endpoints:
            if not isinstance(u, str):
                continue
            try:
                sp = urlsplit(u)
            except Exception:
                continue
            path = sp.path.rstrip("/")
            if not path or path in seen:
                continue
            low = (sp.query or "") + " " + str(u)
            for pn in self.PARAM_CANDIDATES:
                if pn in low:
                    write_cands.append((path, pn))
                    seen.add(path)
                    break
        logger.info("[SecondOrder] write candidates: %d", len(write_cands))

        # 2026-12-13 (R14-Batch I deadline determinism): mirror the EL three-layer
        # budget (ELInjectionEngine.check): deterministic attempt cap
        # (settings.el_max_payload_attempts, shared with EL) decides how many
        # write candidates are probed; the wall-clock deadline stays only as a
        # fallback and is quantized to 100ms buckets. The criterion actually
        # used is recorded via the second_order_budget_criterion field.
        _attempt_cap = max(0, int(settings.el_max_payload_attempts or 0))
        _deadline_quant = (
            None if deadline is None else (float(deadline) // 0.1 + 1.0) * 0.1
        )
        _budget_criterion = (
            f"attempt_cap[{_attempt_cap}]"
            if _attempt_cap > 0 else "deadline_quantized_100ms"
        )
        for _so_idx, (path, pn) in enumerate(write_cands):
            if _attempt_cap > 0 and _so_idx >= _attempt_cap:
                logger.debug(
                    "SecondOrder budget exhausted deterministically: %d/%d candidates attempted"
                    % (_so_idx, _attempt_cap)
                )
                break
            if (_attempt_cap <= 0 and _deadline_quant is not None
                    and _time.monotonic() >= _deadline_quant):
                logger.debug("SecondOrder wall-clock budget exhausted (100ms-quantized)")
                break
            marker = "som" + secrets.token_hex(5)
            write_clean = base + path + "?" + pn + "=" + marker
            write_quote = base + path + "?" + pn + "=" + marker + "qxy"
            try:
                async with session.get(write_clean, timeout=15) as w1:
                    if w1.status not in (200, 201, 204):
                        continue
                async with session.get(write_quote, timeout=15) as w2:
                    if w2.status not in (200, 201, 204):
                        continue
            except Exception:
                continue
            for suffix in self.READBACK_SUFFIXES:
                read_url = base + path + suffix
                try:
                    async with session.get(read_url, timeout=15) as rresp:
                        if rresp.status not in (200, 500):
                            continue
                        text = (await rresp.text()).lower()
                except Exception:
                    continue
                if rresp.status == 500 and any(sig in text for sig in self.ORACLE_SIGNATURES):
                    findings.extend(_emit_finding(self.name, {
                        "url": base + path,
                        "parameter": pn,
                        "second_order_budget_criterion": _budget_criterion,
                        "type": "Second-order injection (stored quote breaks readback query)",
                        "severity": "High",
                        "engine_confidence": "high",
                        "confidence": "high",
                        "evidence": ("wrote quote-carrying marker via %s?%s; readback %s"
                                     " returned 500 with SQL error signature -- stored value"
                                     " concatenated into a query without parameterization"
                                     % (path, pn, path + suffix)),
                        "recommendation": "parameterize the readback query",
                        "remediation": "prepared statements on second use of stored data",
                    }))
                    logger.info("second_order_injection hit: %s (param=%s)", path, pn)
                    break
        return findings