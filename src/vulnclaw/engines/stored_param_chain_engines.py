# -*- coding: utf-8 -*-
# engines/stored_param_chain_engines.py
# construction-14 (R161 retrospective): GET param store->read-back chain.
"""Stored XSS via GET-param storage pairs (write endpoint + readback path).

Target shape (local_lab /guestbook /notes):
  write: GET /endpoint?param=<payload> -> stored
  readback: GET /endpoint/list or /search -> stored value echoed unescaped
form_stored_xss only covers <textarea> POST chains; GET-param stores were
a total blind spot. Verdict: randomized marker reflected unescaped.
"""
import re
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


class StoredParamChainEngine(BaseEngine):
    name = "stored_param_chain"
    description = "GET-param stored->readback chain (write+readback pairing, marker reflection)"
    requires_artifact = False

    READBACK_SUFFIXES = ("/list", "/search", "/view", "/show", "/read")
    PARAM_CANDIDATES = ("msg", "note", "comment", "body", "content", "text", "data", "q")

    def __init__(self):
        self._marker = "spm" + secrets.token_hex(6)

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
        logger.info("[StoredParamChain] write candidates: %d", len(write_cands))
        # 2026-12-13 (R14-Batch I deadline determinism): mirror the EL three-layer
        # budget (ELInjectionEngine.check): deterministic attempt cap
        # (settings.el_max_payload_attempts, shared with EL) decides how many
        # write candidates are probed per pass; the wall-clock deadline stays
        # only as a fallback and is quantized to 100ms buckets. The criterion
        # actually used is recorded via the stored_param_budget_criterion field.
        _attempt_cap = max(0, int(settings.el_max_payload_attempts or 0))
        _deadline_quant = (
            None if deadline is None else (float(deadline) // 0.1 + 1.0) * 0.1
        )
        _budget_criterion = (
            f"attempt_cap[{_attempt_cap}]"
            if _attempt_cap > 0 else "deadline_quantized_100ms"
        )
        for _sp_idx, (path, pn) in enumerate(write_cands):
            if _attempt_cap > 0 and _sp_idx >= _attempt_cap:
                logger.debug(
                    "StoredParamChain budget exhausted deterministically: %d/%d candidates attempted"
                    % (_sp_idx, _attempt_cap)
                )
                break
            if (_attempt_cap <= 0 and _deadline_quant is not None
                    and _time.monotonic() >= _deadline_quant):
                logger.debug("StoredParamChain wall-clock budget exhausted (100ms-quantized)")
                break
            marker = self._marker + secrets.token_hex(4)
            payload = "<b>" + marker + "</b>"
            write_url = base + path + "?" + pn + "=" + payload
            try:
                async with session.get(write_url, timeout=15) as wresp:
                    if wresp.status not in (200, 201, 204):
                        continue
            except Exception:
                continue
            for suffix in self.READBACK_SUFFIXES:
                read_url = base + path + suffix
                try:
                    async with session.get(read_url, timeout=15) as rresp:
                        if rresp.status != 200:
                            continue
                        text = await rresp.text()
                except Exception:
                    continue
                if marker in text and ("<b>" + marker) in text:
                    findings.extend(_emit_finding(self.name, {
                        "url": base + path,
                        "parameter": pn,
                        "stored_param_budget_criterion": _budget_criterion,
                        "type": "StoredXSS(GET-param chain)",
                        "severity": "High",
                        "engine_confidence": "high",
                        "confidence": "high",
                        "evidence": ("wrote %s?%s=%s then %s echoed <b>%s</b> unescaped"
                                     % (path, pn, marker, path + suffix, marker)),
                        "recommendation": "HTML-escape stored content on readback",
                        "remediation": "output encoding + stored payload validation",
                    }))
                    logger.info("stored_param_chain hit: %s (param=%s)", path, pn)
                    break
        # -- SQL 二次注入通道（存储值进后端 SQL 拼接）: 写 marker+单引号, 读回看 500/SQL 签名 --
        for _sp_sql_idx, (path, pn) in enumerate(write_cands):
            if _attempt_cap > 0 and _sp_sql_idx >= _attempt_cap:
                logger.debug(
                    "StoredParamChain(SQL) budget exhausted deterministically: %d/%d candidates attempted"
                    % (_sp_sql_idx, _attempt_cap)
                )
                break
            if (_attempt_cap <= 0 and _deadline_quant is not None
                    and _time.monotonic() >= _deadline_quant):
                logger.debug("StoredParamChain(SQL) wall-clock budget exhausted (100ms-quantized)")
                break
            marker_sql = self._marker + secrets.token_hex(4)
            payload_sql = marker_sql + chr(39)  # marker + single quote
            write_url = base + path + "?" + pn + "=" + payload_sql
            try:
                async with session.get(write_url, timeout=15) as wresp:
                    if wresp.status not in (200, 201, 204):
                        continue
            except Exception:
                continue
            for suffix in self.READBACK_SUFFIXES:
                read_url = base + path + suffix
                try:
                    async with session.get(read_url, timeout=15) as rresp:
                        if rresp.status != 500:
                            continue
                        text = await rresp.text()
                except Exception:
                    continue
                if marker_sql in text and re.search(
                    r'(sqlite|sql\s*(error|syntax)|near |unclosed|unrecognized)', text, re.I
                ):
                    findings.extend(_emit_finding(self.name, {
                        "url": base + path,
                        "parameter": pn,
                        "stored_param_budget_criterion": _budget_criterion,
                        "type": "SQL二次注入(存储型)",
                        "severity": "High",
                        "engine_confidence": "high",
                        "confidence": "high",
                        "evidence": ("wrote %s?%s=%s then %s -> 500 with SQL error signature "
                                     % (path, pn, payload_sql, path + suffix)
                                     + "(stored quote breaks backend SQL concatenation)"),
                        "recommendation": "参数化 SQL；存储值入库前不参与拼接，读取时同样参数化",
                        "remediation": "parameterized queries end-to-end",
                    }))
                    logger.info("stored_param_chain sql-hit: %s (param=%s)", path, pn)
                    break
        return findings
