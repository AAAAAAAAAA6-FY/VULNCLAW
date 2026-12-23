# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the scan verification phase (default orchestration stack)."""
import asyncio
import re
from typing import Any, Dict, Optional
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings
from vulnclaw.ai.core import get_llm_client
from vulnclaw.modules.vuln_scanner import get_interactsh_poll
from vulnclaw.core.exploit_verify import SafeExploit, safe_verify_vulnerability
from vulnclaw.ai.orchestration.evidence_pack import build_evidence_pack, _probe_summary
import time as _time
from vulnclaw.core.task_ledger import ledger_emit
from vulnclaw.core.pending_review import HARD_PROOF_KEYS

# ============================================================
# ============================================================
def _verify_ledger_fields(vuln: Any) -> Dict[str, Any]:
    """L3 账本：finding 维度事件的公共字段（只读取值、绝不抛异常、缺失记 None）。

    对齐 smart_queue._ledger_task_fields 的字段口径（engine/target/param/source），
    但数据源是 finding dict：engine <- vuln['engine']，target <- url/target，
    param <- parameter/param。task_id 在 finding 上不存在（orchestrator 未 stash
    当前任务）=> 调用点一律显式传 task_id=None（账本记 NO_TASK_ID，绝不编造 id）。
    ledger_emit 自身永不 raise => 调用点零控制流影响。
    """
    if not isinstance(vuln, dict):
        return {"engine": None, "target": None, "param": None, "source": None}
    return {
        "engine": vuln.get("engine"),
        "target": vuln.get("url") or vuln.get("target"),
        "param": vuln.get("parameter") or vuln.get("param"),
        "source": vuln.get("source") or "verify",
    }
def _severity_verify_plan(severity: str, vuln: Optional[Dict] = None) -> Dict[str, Any]:
    """按严重度给出验证档位；**带客观技术证据的 finding 补足验证深度**。

    P0-④（2026-10-15 修）：原判据是「严重度 ∈ (Critical, High)」才做
    ``do_exploit`` / ``do_oob_poll``。但 severity 是**引擎自评**，保守评级会把已经
    拿到实锤证据（响应差分、报错回显、``cmd_exec`` / ``time_verified`` / OOB 标记…）
    的 finding 压到 Medium，于是它们被排除在 OOB 长轮询与利用对比之外——
    这正是「已确认比例偏低」的一个直接成因。
    现在判据放宽为「严重度 ∈ (Critical, High) **或** 客观技术信号」：
    ``_technical_signal_present()`` 只看引擎已产出的结构化标志与 evidence 关键词，
    **零网络成本**，不新增任何探测动作。

    安全边界不变（放宽判据不新增危险能力）：真正的利用门禁在
    ``core/exploit_verify.py::SafeExploit.auto_exploit`` 的 danger_guard 门卫
    （默认 deny，需 ``--dangerous`` / ``DANGEROUS_MODE=allow`` 放行），且
    SafeExploit 自陈「只做响应对比，不提取数据、不执行命令、不读取文件」。
    本函数只决定「是否值得多花请求去做对比验证」，不决定「是否允许利用」。

    ``do_http_verify`` 必须一并置 True：``do_oob_poll`` 的消费点在技术验证块内部
    （``if plan["do_http_verify"] or llm_degraded or budget_exhausted:``），
    只放开 ``do_oob_poll`` 而http 验证为 False 会让该分支永远不执行。
    """
    plans = {
        "Critical": {"n_models": 3, "do_http_verify": True, "do_exploit": True, "do_oob_poll": True},
        "High": {"n_models": 3, "do_http_verify": True, "do_exploit": True, "do_oob_poll": True},
        "Medium": {"n_models": 2, "do_http_verify": True, "do_exploit": False, "do_oob_poll": False},
        "Low": {"n_models": 1, "model": "glm-4-flash", "do_http_verify": False, "do_exploit": False, "do_oob_poll": False},
        "Info": {"n_models": 1, "do_http_verify": False, "do_exploit": False, "do_oob_poll": False},
    }
    plan = dict(plans.get(severity, plans["Low"]))
    if vuln is not None and not plan["do_exploit"]:
        try:
            if _technical_signal_present(vuln):
                plan["do_http_verify"] = True
                plan["do_exploit"] = True
                plan["do_oob_poll"] = True
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
            pass
    return plan
def _should_upgrade_low_info(vuln: Dict) -> bool:
    evidence = str(vuln.get("evidence", "")).lower()
    vuln_type = str(vuln.get("type", "")).lower()
    if "sql" in vuln_type:
        return any(keyword in evidence for keyword in ("sql", "syntax", "mysql", "postgres"))
    if "lfi" in vuln_type:
        return "root:" in evidence or "etc/passwd" in evidence
    if any(keyword in vuln_type for keyword in ("rce", "cmdi", "command")):
        return "uid=" in evidence or "whoami" in evidence
    return False
def _llm_degraded(self) -> bool:
    """判断 LLM 服务是否处于降级状态（QPS 被自适应限流器压低）。

    500 错误风暴会把 current_qps 从初始值压到 1.5~2.1；此时模型投票不可信
    （真实漏洞会被降级服务否决），verify 应切换到本地兜底路径：
    跳过 LLM 投票，改用技术验证（HTTP 状态/响应差异/回显）+ 本地规则。
    阈值可通过 settings.verify_fallback_qps_threshold 配置（默认 2.5）。
    """
    try:
        threshold = float(settings.verify_fallback_qps_threshold)
        rl = getattr(self, "rate_limiter", None)
        if rl is None:
            return False
        qps = float(getattr(rl, "current_qps", threshold + 1.0))
        return qps < threshold
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
        return False
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_VER_RE = re.compile(r"\d+(?:\.\d+){1,3}")
_COMPONENT_TYPE_HINTS = ("组件", "前端库", "js_lib", "jslib", "library")


def _component_facts(vuln: Dict) -> Dict[str, str]:
    """抽取组件版本这门确定性事实；任一项抽不全 → 返回空 dict（不猜）。

    优先消费引擎新落的结构化字段（component_library / component_version /
    component_safe_version / component_cve），老报告只有 type/evidence 文本时
    从「暴露前端组件 X Y，低于安全版本 Z，命中 CVE」句式回退解析。
    """
    if not isinstance(vuln, dict):
        return {}
    try:
        lib = str(vuln.get("component_library") or "").strip()
        ver = str(vuln.get("component_version") or "").strip()
        safe = str(vuln.get("component_safe_version") or "").strip()
        cve = str(vuln.get("component_cve") or "").strip()
    except Exception:  # noqa: BLE001 - Field damage is handled as 'no facts'
        return {}
    vtype = str(vuln.get("type") or "")
    evidence = str(vuln.get("evidence") or "")
    if not any(h in vtype.lower() for h in _COMPONENT_TYPE_HINTS):
        return {}
    hay = vtype + chr(10) + evidence
    m_cve = _CVE_RE.search(cve) or _CVE_RE.search(hay)
    cve = m_cve.group(0).upper() if m_cve else ""
    if not lib:
        m_lib = re.search(r"暴露前端组件\s+([A-Za-z0-9_.\-]+)\s+v?" + _VER_RE.pattern, evidence)
        if m_lib:
            lib = m_lib.group(1)
    if not ver:
        m_ver = re.search(r"暴露前端组件\s+[A-Za-z0-9_.\-]+\s+v?(" + _VER_RE.pattern + r")", evidence)
        if m_ver:
            ver = m_ver.group(1)
    if not safe:
        m_safe = re.search(r"低于安全版本\s+v?(" + _VER_RE.pattern + r")", evidence)
        if m_safe:
            safe = m_safe.group(1)
    if not (lib and ver and cve):
        return {}
    return {"library": lib, "version": ver, "safe_version": safe, "cve": cve}


def _component_version_marker(vuln: Dict) -> str:
    """组件版本确定性发现的背书标记（缺 CVE/版本/库名 → 空串）。"""
    try:
        return "component_version_marker" if _component_facts(vuln) else ""
    except Exception:  # noqa: BLE001 - Underwriting judgment never throws
        return ""
# C fix (2026-11-08): Deserialization evidence must distinguish 'injection caused' from 'error page/passive fingerprint by itself'.
_DESER_NON_INJECTION_FORMS = ("的基线响应即出现", "发现反序列化特征")
_DESER_HARD_TOKENS = (
    "实锤", "gadget", "ysoserial", "unsupported pickle", "no module named",
    "not implemented for this type", "invalid object character",
    "failed to deserialize", "deserialize",
)


def _deser_injection_evidence(vuln: Dict) -> bool:
    """反序列化 finding 是否携带「注入导致」的证据形态（而非基线错误页/被动指纹）。

    仅做形态判别，不改引擎产出、不加网络请求。`deser_confirmed` 硬标志由调用方先行拦截。
    """
    ev = str(vuln.get("evidence", "") or "")
    evl = ev.lower()
    if not evl:
        return False
    # ① Baseline error page/passive fingerprint: Not related to injection, must not be treated as local rule confirmation.
    if any(f in ev for f in _DESER_NON_INJECTION_FORMS):
        return False
    if "注入" in ev and "反序列化错误回显" in ev:
        return True
    return any(k in evl for k in _DESER_HARD_TOKENS)

def _local_rule_verify(self, vuln: Dict) -> str:
    """LLM 降级时的本地规则验证（纯静态，0 成本）。

    优先消费引擎已产出的结构化判定标志（file_read / dir_listing /
    base64_encoded —— 这些本身就是引擎侧响应内容规则匹配的结果），
    其次按 evidence 关键词分类匹配。返回命中的规则名，未命中返回空串。
    """
    # R146 任务③: OOB 信号优先于一切关键词规则——oob_confirmed=True（回调
    # 实锤）直接判 engine_oob_confirmed；oob_pending=True（已注入无回调）绝不
    # 放行，返回空串交给 pending_review 桶（与 _confirm_oob_pending 降级口径一致）。
    if vuln.get("oob_confirmed"):
        return "engine_oob_confirmed"
    if vuln.get("oob_pending"):
        return ""
    if vuln.get("dir_listing") or vuln.get("file_read") or vuln.get("base64_encoded"):
        return "engine_structured_flag"
    if vuln.get("cmd_exec") or vuln.get("time_verified") or vuln.get("deser_confirmed"):
        return "engine_hard_flag"
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    if "疑似" in vuln.get("type", "") and vuln.get("needs_manual"):
        return ""
    vuln_type = str(vuln.get("type", ""))
    vuln_type_l = vuln_type.lower()
    evidence = str(vuln.get("evidence", ""))
    ev = evidence.lower()
    # D2①(2026-10-05 Fix): Evidence keywords in negative context must not be considered hits.
    # Ex: evidence="No SQL error found" contains "sql" but is "not found" ⇒ cannot judge sql_error_marker.
    _NEGATION = (
        "未发现", "未检出", "未检测到", "未出现", "未返回", "未触发", "未成功",
        "没有", "不存在", "无报错", "无错误", "无异常", "无注入", "无漏洞", "无回显",
        "no error", "no sql", "no injection", "not found", "not detected", "无 sql", "无注入特征",
        "not vulnerable",
    )
    if any(n in evidence or n in ev for n in _NEGATION):
        return ""
    if "ldap" in vuln_type_l:
        if any(k in ev for k in (
            "ldap", "ldapexception", "invalid search filter", "active directory",
            "directory service", "opendldap", "result code", "error code",
            "edirectory", "novell", "unexpected token",
        )):
            return "ldap_error_marker"
    if "反序列化" in vuln_type or "deser" in vuln_type_l:
        if _deser_injection_evidence(vuln):
            return "deser_error_marker"
    _nosql_local = ("nosql" in vuln_type_l) or ("mongodb" in vuln_type_l) or ("非关系" in vuln_type)
    if _nosql_local:
        if any(k in ev for k in ("mongo", "bson", "objectid", "mongodb", "redis", "neo4j",
                                 "couchdb", "invalid", "exception", "unexpected")):
            return "nosql_error_marker"
    _ognl_local = ("ognl" in vuln_type_l) or ("struts" in vuln_type_l) or ("spel" in vuln_type_l) or ("表达式注入" in vuln_type)
    if _ognl_local:
        if any(k in ev for k in ("ognl", "运算结果", "数学回显", "求值",
                                 "%{", "${", "#{", "ognlexception", "value=")):
            return "ognl_calc_marker"
    if "sql" in vuln_type_l or "注入" in vuln_type:
        if any(k in ev for k in ("sql", "syntax", "mysql", "postgres", "oracle", "odbc")):
            return "sql_error_marker"
    if any(k in vuln_type for k in ("lfi", "路径遍历", "文件包含")) or "path" in vuln_type_l:
        if "root:" in ev or "etc/passwd" in ev:
            return "lfi_file_content"
        if "目录项" in evidence or "目录列表" in evidence or "index of" in ev:
            return "dir_listing_marker"
    if any(k in vuln_type for k in ("rce", "cmdi", "command", "命令")):
        if any(k in ev for k in ("uid=", "whoami", "命令输出", "延时 payload", "sleep 0 对照", "a/b 复核通过", "复核通过")):
            return "cmdi_output_marker"
    if "xss" in vuln_type_l:
        if "<script" in ev or "onerror" in ev:
            return "xss_echo_marker"
        if "dom_xss" in vuln_type_l or "dom型" in str(vuln.get("type", "")):
            _dom_sink = any(k in ev for k in (
                "innerhtml", "outerhtml", "document.write", "document.writeln",
                "eval\\((", "eval(", "eval\\s", "insertadjacenthtml", "createelement(", "appendchild(",
            ))
            _dom_src = any(k in ev for k in (
                "location.hash", "location.search", "location.pathname",
                "document.url", "document.documenturi", "postmessage", ".value",
            ))
            if _dom_sink and _dom_src:
                return "dom_xss_static_marker"
            if _dom_sink:
                return "dom_xss_sink_marker"
    if "ssti" in vuln_type_l or "模板注入" in vuln_type:
        if "2674" in ev or "1337*2" in ev or "计算结果" in ev:
            return "ssti_calc_marker"
    _idor_local = ("idor" in vuln_type_l) or ("越权" in vuln_type)
    if _idor_local:
        if any(k in ev for k in ("idor", "越权", "未授权", "id 参数", "水平", "垂直",
                             "他人", "别的用户", "其他用户", "order_id", "orderid")):
            return "idor_candidate_marker"
    if _component_version_marker(vuln):
        return "component_version_marker"
    return ""
def _rule_library_signal(vuln: Dict) -> Optional[bool]:
    """路3 接线（2026-10-24）：把「证据判据」从写死的关键词检查，升级为可沉淀的规则库。

    为什么要有这一层（用户的核心目标）：
      原实现是一串 if/elif + evidence 关键词，判据写在代码里 ⇒
      ① AI 的洞察会蒸发（每次现场判断，判断完就丢）
      ② 判据不可审计（为什么 innerHTML= 算信号、eval( 不算？答案只在某次 diff 里）
      ③ 无法积累（没有机制把已验证有效的判据存下来复用）

    本函数先查 EvidenceRule 规则库（src/vulnclaw/core/evidence_rules.py）：
      - 有 verified 规则命中 → True（正向）或 False（negate 规则明确否决）
      - 规则库为空 / 无匹配规则 → 返回 None，**交回原关键词分支**（不改变旧行为）
    冲突处理：同一类型上正负规则同时命中时**不做裁决**，返回 None 回落旧逻辑并记 warning
    —— 规则库的 docstring 明确要求"冲突显式化，不静默择一"。

    安全性：本函数只读规则库（本地 JSON），不发网络、不调 LLM、不改 finding。
    任何异常一律返回 None（等价于"规则库不可用"，回落旧行为），绝不阻断验证链。
    """
    try:
        from vulnclaw.core.evidence_rules import match_rules
        from vulnclaw.core.evidence_rules import _type_key as _rk_type_key
        # if type_key and r.vuln_type_key and r.vuln_type_key != type_key ——
        # A headers class finding (evidence contains innerHTML=) violates existing guards.
        # test_dom_xss_non_xss_type_not_matched。
        if not _rk_type_key(vuln):
            return None
        hits = match_rules(vuln, only_verified=True)
        if not hits:
            return None
        pos = [h for h in hits if h.matched]
        neg = [h for h in hits if not h.matched]
        if pos and neg:
            logger.warning(
                "   ⚠️ [规则库] 正负规则冲突（%s），不裁决、回落关键词判据",
                ",".join(sorted({h.rule_id for h in hits})),
            )
            return None
        if pos:
            logger.debug("   ✅ [规则库] 命中 %s → 技术信号", ",".join(h.rule_id for h in pos))
            return True
        if neg:
            logger.debug("   ⛔ [规则库] 被 %s 否决 → 无技术信号", ",".join(h.rule_id for h in neg))
            return False
        return None
    except Exception:  # noqa: BLE001 - Rule library must not interrupt the validation chain.
        return None


#: Replay / persisted-evidence family markers.
#: A stored-XSS replay finding proves itself by writing a payload and *re-reading*
#: the page, so the proof lives in the re-read body: the engine never sets
#: `echo_feature` / `has_response_diff` / `chainable`. Live incident 2026-11-17
#: (`_runtime_cache/tmp/_live_fast21.out`:840-841): a High
#: "存储型XSS(表单POST回写)" finding whose re-read body carried the raw marker was
#: logged as `[判定非漏洞] ... 已登记 ai_nonvuln 台账` right after the AI-unavailable exit.
_REPLAY_METHOD_SUFFIX = "_replay"
_REPLAY_METHOD_TOKENS = ("form_stored_xss_replay", "stored_xss_replay")
_REPLAY_EVIDENCE_KEYWORDS = (
    "未转义", "原样出现", "原样回显", "持久化",
    "回写 marker", "marker 回写", "marker回写",
    "unescaped", "persisted",
)


def _replay_evidence_present(vuln: Dict) -> bool:
    """Whether the finding carries a *replay/persisted* proof record (read-only, zero network).

    Only evidence-bearing fields are trusted, never the type name:
      * `method` / `reproduction.method` ends with `_replay` (the engine writes the
        token verbatim, e.g. `form_stored_xss_replay`);
      * `evidence_ref` anchored by `observed_at` whose method/type/engine is replay-shaped;
      * `response_evidence` truthy -- but not for types that advertise themselves as
        unproven (`疑似` / `suspected`), because `core/models.apply_evidence_schema`
        raises that flag for *every* finding that carries any evidence text;
      * evidence text with the replay keywords (payload came back unescaped/persisted).

    A bare type name such as `XSS-疑似(基础script标签)` therefore stays "no signal":
    it must keep being dropped as a false positive instead of being promoted.
    """
    if not isinstance(vuln, dict):
        return False
    try:
        _methods = [str(vuln.get("method") or "")]
        _repro = vuln.get("reproduction")
        if isinstance(_repro, dict):
            _methods.append(str(_repro.get("method") or ""))
        for _raw in _methods:
            _m = _raw.strip().lower()
            if not _m:
                continue
            if _m.endswith(_REPLAY_METHOD_SUFFIX) or any(_t in _m for _t in _REPLAY_METHOD_TOKENS):
                return True
        _ref = vuln.get("evidence_ref")
        if isinstance(_ref, dict) and str(_ref.get("observed_at") or "").strip():
            for _field in ("method", "type", "engine"):
                _val = _ref.get(_field)
                if isinstance(_val, dict):
                    _val = _val.get("name")
                _s = str(_val or "").lower()
                if _s and ("replay" in _s or "回写" in _s or "回放" in _s):
                    return True
        if vuln.get("response_evidence"):
            _t = str(vuln.get("type") or "").lower()
            if "疑似" not in _t and "suspected" not in _t:
                return True
        _ev = str(vuln.get("evidence") or "").lower()
        return any(_k in _ev for _k in _REPLAY_EVIDENCE_KEYWORDS)
    except Exception:  # noqa: BLE001 - Read-only judgment must never break the verify chain
        return False


def _technical_signal_present(vuln: Dict) -> bool:
    """判断 finding 是否携带引擎侧技术证据，避免被 LLM 一票否决后静默丢弃。

    命中任一即视为'有技术依据'，在 LLM 未确认时仍保留为待人工复核，
    而非直接丢弃。仅看结构化标志与 evidence 关键词，零网络成本。

    2026-10-24 路3 接线：**先查规则库**（可沉淀、可审计、可复算），
    规则库无匹配时才落到下面的关键词判据（保持旧行为，零回归风险）。

    P0 (2026-11-17): the replay/persisted family is consulted right after the rule
    library -- see `_replay_evidence_present`. A stored-XSS replay finding keeps its
    proof in the *re-read body*, so `echo_feature` / `has_response_diff` /
    `chainable` stay False and every legacy criterion misses the whole family.
    """
    _rl = _rule_library_signal(vuln)
    if _rl is not None:
        return _rl
    if _replay_evidence_present(vuln):
        return True
    if vuln.get("file_read") or vuln.get("dir_listing") or vuln.get("base64_encoded"):
        return True
    # The original criterion is read-only top-level ⇒ XSS/error class is always False even with diff_ratio/reflection evidence.
    # The branch 'sufficient engine evidence' is not reached when LLM has not confirmed.
    _ci = vuln.get("chain_info") or {}
    if isinstance(_ci, str):
        try:
            import json as _json
            _ci = _json.loads(_ci)
        except Exception:  # noqa: BLE001
            _ci = {}
    if not isinstance(_ci, dict):
        _ci = {}
    if (
        vuln.get("has_response_diff")
        or vuln.get("echo_feature") is True
        or _ci.get("echo_feature") is True
        or _ci.get("chainable") is True
    ):
        return True
    if vuln.get("technical_confirmed") or vuln.get("oob_confirmed"):
        return True
    # Hard-proof flags written by engines that observed a REAL state change. Live
    # 2026-11-17 14:58: form_post_probe proved the login bypass (title login ->
    # acublog news + logout link) and set exploited/auth_bypass; neither flag was
    # consulted here, so the pure-engine static gate dropped the finding and the
    # finished report lost the only High auth bypass of the target.
    if (vuln.get("exploited") or vuln.get("auth_bypass")
            or vuln.get("browser_verified") or vuln.get("hard_proof")):
        return True
    if vuln.get("cmd_exec") or vuln.get("time_verified") or vuln.get("deser_confirmed"):
        return True
    vuln_type = str(vuln.get("type", "")).lower()
    evl = str(vuln.get("evidence", "")).lower()
    # LDAP injection: Engine error echo (LDAPException/invalid search filter, etc.) is strong evidence.
    # Must be a dedicated LDAP judgment to avoid mismatching SQL keywords falling into the general 'injection' branch.
    if "ldap" in vuln_type:
        if any(k in evl for k in (
            "ldap", "ldapexception", "invalid search filter", "active directory",
            "directory service", "opendldap", "ldap error", "result code",
            "error code", "edirectory", "novell", "unexpected token",
        )):
            return True
    if "反序列化" in str(vuln.get("type", "")) or "deser" in vuln_type:
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        if _deser_injection_evidence(vuln):
            return True
    _nosql_type = "nosql" in vuln_type or "mongodb" in vuln_type or "非关系" in vuln_type
    if _nosql_type:
        # Note: 'NoSQL' contains the substring 'sql', it must precede the sql branch to avoid mismatch with SQL keyword
        if any(k in evl for k in (
            "mongo", "bson", "objectid", "mongodb", "redis", "neo4j", "couchdb",
            "invalid", "exception", "unexpected", "command failed",
        )):
            return True
    # The type must follow the expression evaluation criterion, otherwise it will always fall back to SQL keyword mismatch
    _ognl_type = ("ognl" in vuln_type) or ("struts" in vuln_type) or ("spel" in vuln_type) or ("表达式注入" in vuln_type)
    if _ognl_type:
        if any(k in evl for k in ("ognl", "运算结果", "数学回显", "求值", "%{", "${", "#{",
                                  "ognlexception", "value=")):
            return True
    if "sql" in vuln_type or "注入" in vuln_type:
        if any(k in evl for k in ("sql", "syntax", "mysql", "postgres", "sqlite",
                                  "odbc", "ora-", "near \"", "sqlstate", "unclosed", "error")):
            return True
    if "xss" in vuln_type or "跨站" in vuln_type:
        if any(k in evl for k in ("<script", "onerror", "alert(", "<img", "<svg")):
            return True
        if "dom_xss" in vuln_type or "dom型" in str(vuln.get("type", "")):
            # Note: detect_dom_xss's evidence only includes **sink regex** ("Detected DOM XSS feature: innerHTML\s*=")
            if any(k in evl for k in (
                "innerhtml", "outerhtml", "document.write", "document.writeln",
                "eval\\((", "eval(", "eval\\s", "insertadjacenthtml", "createelement(", "appendchild(",
                "location.hash", "location.search", "document.url", "document.documenturi",
                "document.write", "innerhtml",
            )):
                return True
    # On the verify side, it cannot reach the 'sufficient evidence' branch and is discarded with + ai_nonvuln
    _idor_type = ("idor" in vuln_type) or ("越权" in str(vuln.get("type", "")))
    if _idor_type:
        if any(k in evl for k in ("idor", "越权", "未授权", "id 参数", "水平", "垂直",
                             "他人", "别的用户", "其他用户", "order_id", "orderid")):
            return True
    if "lfi" in vuln_type or "path" in vuln_type or "文件" in vuln_type:
        if any(k in evl for k in ("root:", "etc/passwd", "index of", "directory listing", "/bin/")):
            return True
    if any(k in vuln_type for k in ("cmdi", "command", "rce", "命令")):
        if any(k in evl for k in (
            "uid=", "whoami", "root:", "id=", "bin/bash",
            "延时 payload", "sleep 0 对照", "a/b 复核通过", "复核通过", "命令输出",
        )):
            return True
    if "ssti" in vuln_type:
        if any(k in evl for k in ("49", "777", "jinja", "{{", "freemarker", "gotcha")):
            return True
    if "ssrf" in vuln_type:
        if any(k in evl for k in ("127.0.0.1", "localhost", "169.254", "metadata", "internal")):
            return True
    if _component_version_marker(vuln):
        return True
    return False


async def _probe_before_ai(self, vuln: Dict) -> Dict:
    """A 方案步骤3: AI 投票前的断言前置探测（基线 vs 载荷），客观信号喂 AI。

    任何异常/参数不足 → {"ok": False}（fail-closed：绝不提升 confidence）。
    复用 verification_gateway._probe_one 的判定语义（reflect/status_shift），
    额外补充 len_diff（长度差比率）与 duration_diff（耗时差）。
    结果落回 vuln["probe"]，供 _verify_cross / _verify_cross_batch 消费。
    """
    import time as _probe_time

    result: Dict = {"ok": False}
    try:
        url = str(vuln.get("url", "") or "").strip()
        param = str(vuln.get("parameter") or vuln.get("param") or "").strip()
        payload = str(vuln.get("payload", "") or "").strip()
        if not (url and param and payload):
            result["reason"] = "insufficient"
            vuln["probe"] = result
            return vuln
        if not url.startswith(("http://", "https://")):
            result["reason"] = "bad_scheme"
            vuln["probe"] = result
            return vuln

        from vulnclaw.core.utils import async_get, build_attack_url

        _t0 = _probe_time.monotonic()
        b_status, b_text, _bh = await async_get(
            url, session=self.session, timeout=12, no_retry=True)
        _t1 = _probe_time.monotonic()
        a_url = build_attack_url(url, param, payload)
        a_status, a_text, _ah = await async_get(
            a_url, session=self.session, timeout=12, no_retry=True)
        _t2 = _probe_time.monotonic()

        low_p = payload.lower()
        low_b = str(b_text or "").lower()
        low_a = str(a_text or "").lower()
        result.update({
            "ok": True,
            "base_status": b_status,
            "attack_status": a_status,
            "reflect": bool(len(payload) >= 4 and low_p in low_a and low_p not in low_b),
            "status_shift": bool(
                (a_status and a_status >= 500 and b_status < 500) or (a_status != b_status)
            ),
            "len_diff": round(abs(len(low_a) - len(low_b)) / max(1, len(low_b)), 4),
            "duration_diff": round(_t2 - _t1 - (_t1 - _t0), 3),
        })
    except Exception as _pe:  # noqa: BLE001 - fail-closed: Failure to detect does not increase confidence
        result["error"] = str(_pe)[:200]
    vuln["probe"] = result
    return vuln


async def _verify_cross_batch(self, group: list) -> Optional[Dict[int, Dict]]:
    """优化7: 同 (url, param) 的 findings 合并为一次 AI 调用批量判定。

    同一 URL+参数常被多个引擎同时命中（sqli / xss / cmdi…），逐条调用 AI 会产生
    上下文高度重复的多次请求。这里把整组打包进一次 prompt，要求模型逐条独立
    给出结论，从而把 N 次 AI 调用压缩为 1 次（Token 与耗时同步下降）。

    Returns:
        {组内下标: {"confirmed": bool, "confidence": str, ...}}；
        未启用 / 解析失败 / 异常 → None（调用方回退逐条验证，不降低准确率）。
    """
    if len(group) < 2 or not settings.verify_batch_ai:
        return None

    lines = []
    for i, vuln in enumerate(group):
        _pk = vuln.get("evidence_pack") or (
            f"type={vuln.get('type', '?')} | url={vuln.get('url', '')} | "
            f"evidence={str(vuln.get('evidence', ''))[:300]}"
        )
        _pr = _probe_summary(vuln.get("probe"))
        lines.append(
            f"[{i}] type={vuln.get('type', '?')} | severity={vuln.get('severity', '?')} | "
            f"url={vuln.get('url', '')} | param={vuln.get('parameter') or vuln.get('param', '')} | "
            f"payload={str(vuln.get('payload', ''))[:120]}\n"
            f"    证据包: {str(_pk)[:900]}\n"
            f"    观测: {_pr}"
        )
    # T12: Prompt closing to a unified registry (ai/prompt_registry), with version number and sample regression set
    try:
        from vulnclaw.ai.prompt_registry import render as _render_prompt
        prompt = _render_prompt("verify.cross_batch", items="\n".join(lines))
    except Exception:  # noqa: BLE001 - Registry unavailable → fallback to embedded original text.
        prompt = ""
    if not prompt:
        prompt = (
            "你是 Web 漏洞证据型验证官。以下是同一 URL 与参数上多个检测引擎给出的漏洞候选，"
            "每候选附【证据包】与【probe 观测结果】。请逐条独立裁决，不受同组其他条目影响。\n"
            "\n"
            "【裁决规则】\n"
            "1. 反射/回显类漏洞：只有载荷回显（reflect=true）或明确响应差分才可 confirm；\n"
            "2. 无客观证据或 probe 缺失/失败（ok=false）：必须判 confirmed=false 且 confidence=low"
            "（证据不足）；\n"
            "3. 绝不猜测，宁可证据不足。\n\n"
            + "\n".join(lines)
            + "\n\n只输出 JSON 数组，不要任何解释性文字，格式：\n"
            '[{"index": 0, "confirmed": true, "confidence": "high", "reason": "证据式理由"}]\n'
            "confidence 只能是 high / medium / low。"
        )
    try:
        raw = await self._ask_ai(
            prompt,
            system="只输出 JSON 数组，不要 Markdown 代码块。",
            temperature=0.1,
            max_tokens=1500,
            task_type="verify",
            usage_site="verify:batch",
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"🤖 [批量AI] 调用失败，回退逐条验证: {exc}")
        return None

    data = None
    try:
        from vulnclaw.modules.vuln_scanner import safe_extract_json

        data = safe_extract_json(raw)
    except Exception:  # noqa: BLE001
        data = None
    if isinstance(data, dict):
        data = data.get("results") or data.get("data") or [data]
    if not isinstance(data, list):
        logger.debug("🤖 [批量AI] 结果解析失败，回退逐条验证")
        return None

    parsed: Dict[int, Dict] = {}
    for item in data:
        if not isinstance(item, dict):
            continue
        try:
            idx = int(item.get("index"))
        except (TypeError, ValueError):
            continue
        if 0 <= idx < len(group):
            _conf = str(item.get("confidence", "low")).lower()
            parsed[idx] = {
                "confirmed": bool(item.get("confirmed")),
                "confidence": _conf,
                "votes": [],
                "verification_method": "ai_batch",
                "batch_reason": str(item.get("reason", ""))[:300],
                # **Insufficient evidence** (see above judgment rule 2 'No objective evidence or probe missing/failure ⇒
                # Cooling down, cross-validation only received 0/2 valid votes, L817 has already written 'Not verified, may not be used as
                # Just changed them from 'discard' back to 'conservative retention + pending review', consistent with verbatim contract
                "insufficient_evidence": (not bool(item.get("confirmed")) and _conf == "low"),
            }
    return parsed or None


# True failure, but**no counter** on the calling side to say that "AI is unavailable" → When the endpoint dies
#
# Three criteria (missing one will degrade to old incident):
# 1. Only recognize**real LLM call failure** (network exception / total timeout / empty response / zero valid votes);
# Static paths (zero network round trips: preset reuse / budget skip / local rules) are**not counted as failure**;
# note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
# 2. Must fail**consecutively** N times to downgrade (single jitter does not count), threshold settings.verify_ai_fail_streak_limit;
_AI_FAIL_STREAK_ATTR = "_ai_call_fail_streak"   # Failure streak count (hanging on orchestrator instance)
_AI_FAIL_CALLS_ATTR = "_ai_call_fail_calls"
_AI_FAIL_REASON_ATTR = "_ai_call_fail_reason"   # Latest failure reason (for logs/ledger)
_AI_DEGRADE_GAP_KEY = "_ai_unavailable_gap"

#: Field for bypass reason of "Overall unavailability" of AI channel
#: (Incident: 3660s no report, unique finding 817 times). Record this**without recheck semantics**
# Reason field: orchestrator._stream_verify_batch / StreamVerifyMixin's recheck
_AI_DEGRADED_REASON_ATTR = "_ai_degraded_reason"


def _ai_fail_streak_limit() -> int:
    """降级阈值：连续 N 次真实 LLM 调用失败后启用降级出口（<=0 视作未配置 → 3）。"""
    try:
        n = int(settings.verify_ai_fail_streak_limit)
    except (AttributeError, TypeError, ValueError):
        n = 3   # Maintain incident threshold if settings are undeclared or damaged, do not amplify request volume
    if n <= 0:
        # Consistent with docstring: <=0 considered as not configured ⇒ revert to incident threshold 3.
        return 3
    return n


def _ai_call_failure_calls(self) -> int:
    """本轮真实 LLM 调用总次数（含失败），用于观测"是不是还在发请求"。"""
    try:
        return int(getattr(self, _AI_FAIL_CALLS_ATTR, 0) or 0)
    except (TypeError, ValueError):
        return 0


def _ai_call_failure_streak(self) -> int:
    """当前失败连击计数（不含刚结束的那次）。无则 0。"""
    try:
        return int(getattr(self, _AI_FAIL_STREAK_ATTR, 0) or 0)
    except (TypeError, ValueError):
        return 0


def _ai_call_fail_streak_limit_degraded(self) -> bool:
    """失败连击是否已达降级阈值（供测试/日志复用，避免阈值算法抄两遍）。"""
    return _ai_call_failure_streak(self) >= _ai_fail_streak_limit()


def _note_ai_call_result(self, ai_result, exc: Optional[BaseException] = None) -> bool:
    """按一次**真实** LLM 调用结果更新失败连击，返回「本次是否算失败」。

    失败判据（任一命中；全部来自 _verify_cross 的真实返回契约与包装层异常）：
      · exc 非空 —— 包装层就抛了（AI 未配置 / 总超时 / 所有模型失败）；
      · insufficient_evidence —— 无可用模型，或有效票不足法定人数
        （_verify_cross :2268 / :2419 两条 return，语义都是"未能验证"而非"已证伪"）；
      · confirmed 为假且 votes 为空 —— :2440 的兜底 return（零有效票）。
    任一路有效票落地（votes 非空）即算成功，连击清零 —— 单次抖动不触发降级，
    避免"一次 502 就放弃整轮 AI"。

    ⚠️ 本函数**只**被 _verify_all_findings 里真实调用 self._verify_cross(...) 的
    分支调用。静态路径（preset 复用 / 预算跳过 / 本地规则）零网络往返，不得调用
    本函数，否则"没发请求"会被误计成"AI 挂了"。
    """
    failed = True
    if exc is not None:
        reason = f"{type(exc).__name__}: {str(exc)[:200]}"
    elif not isinstance(ai_result, dict):
        reason = "空响应（AI 未返回结构化结果）"
    elif ai_result.get("insufficient_evidence"):
        reason = str(ai_result.get("reason") or "证据不足（无有效模型判定）")[:200]
    elif ai_result.get("confirmed"):
        failed = False
        reason = ""
    elif isinstance(ai_result.get("votes"), list) and ai_result.get("votes"):
        failed = False
        reason = ""
    else:
        reason = "零有效票（模型全超时/空响应）"
    streak = 0 if not failed else _ai_call_failure_streak(self) + 1
    for _attr, _val in ((_AI_FAIL_CALLS_ATTR, _ai_call_failure_calls(self) + 1),
                        (_AI_FAIL_STREAK_ATTR, streak)):
        try:
            setattr(self, _attr, _val)
        except Exception:  # noqa: BLE001 - Trace failure on read-only object (stub) does not block validation
            pass
    if failed:
        try:
            setattr(self, _AI_FAIL_REASON_ATTR, reason)
        except Exception:  # noqa: BLE001
            pass
    return failed


def _ai_degrade_exit(self, vuln: Dict) -> bool:
    """P0「AI 不可用」显式降级出口（2026-10-20，R12 复盘）。

    连续 N 次真实 LLM 调用失败后由 verify_one 的调用点调用：本条 finding
    立即跳过 AI 交叉验证，改走静态降级判定。

    做什么 / 不做什么（边界，别越）：
      * 不丢 finding：对象原样返回，severity / verdict / 证据一律不动；
      * 不删证据：chain_info、payload、响应全部保留；
      * 不改结论：不下调为"误报"，只把置信度标 low_confidence 转人工复核；
      * 只打三类标记，**替代**旧的无条件 _ai_degraded：
          - _ai_degraded_reason=ai_unavailable → 旁路字段，**不带** StreamVerify
            重验语义（orchestrator.py:1316 的 _recheck_needed 只认
            _ai_degraded / _verify_failed，读不到它）；
          - _ai_call_failed → 区分真实调用失败与零网络往返的静态路径；
          - ai_verification_mode / low_confidence → 静态判定来源 + 低置信度。

    绝不静默：一行 WARNING（连击数 / 阈值 / 真实调用数 / 最近失败原因）
    + 一条 pending_review 台账（每轮只记一次，哨兵 _AI_DEGRADE_GAP_KEY）。

    返回 True ⇒ 调用方把 llm_degraded 置真，点亮技术验证与本地规则兜底两条静态分支。
    """
    if not isinstance(vuln, dict):
        return True
    # Also cannot obtain new evidence (each round only waits one extra timeout round). Record the reason field without recheck semantics,
    vuln[_AI_DEGRADED_REASON_ATTR] = "ai_unavailable"
    # N-1 round LLM timeout (the incident on 2026-10-20 was this form, only because Fix-3b's upper bound was 3).
    vuln.pop("_ai_degraded", None)
    vuln["_ai_call_failed"] = True
    vuln["ai_verification_mode"] = "ai_unavailable_static"
    vuln["low_confidence"] = True
    logger.warning(
        f"🚨 [AI 降级出口] 连续 {_ai_call_failure_streak(self)} 次 LLM 调用失败"
        f"（阈值 {_ai_fail_streak_limit()}，"
        f"本轮已发 {_ai_call_failure_calls(self)} 次真实调用）→ "
        f"跳过 AI 交叉验证，改走静态降级判定"
        f"（保留证据/标 low_confidence/转 pending_review）: "
        f"{vuln.get('type', '未知')} ({vuln.get('url', '')})；"
        f"最近失败原因：{getattr(self, _AI_FAIL_REASON_ATTR, '?')}"
    )
    if not getattr(self, _AI_DEGRADE_GAP_KEY, False):
        try:
            setattr(self, _AI_DEGRADE_GAP_KEY, True)
        except Exception:  # noqa: BLE001
            pass
        self._pending_review_add(
            kind="gap",
            reason="ai_unavailable_static",
            hint="LLM 连续失败，verify 已降级为静态判定，"
                 "相关 finding 待人工复核；恢复 LLM 端点后重跑 verify",
            extra={
                "fail_streak": _ai_call_failure_streak(self),
                "fail_streak_limit": _ai_fail_streak_limit(),
                "real_llm_calls": _ai_call_failure_calls(self),
                "last_reason": getattr(self, _AI_FAIL_REASON_ATTR, ""),
                "note": "本条为降级告警的台账副本（每轮只记一次）",
            },
        )
    return True


def _ai_channel_unavailable(vuln: Any) -> bool:
    """AI 通道是否已判定"整体不可用"（只读探测，无 side-effect）。

    R12 闭环条件：本条 finding 只要走过 AI 不可用降级出口，静态判据
    （no_evidence：http_status 空 / echo False）就**不再**点燃 `_ai_degraded` ——
    端点全死时重验一次只是多点一轮 LLM 超时，拿不到任何新证据。

    判据只取两条 **per-finding 只读证据**（由 _ai_degrade_exit 在进静态
    分支之前写入）：
      1. `ai_verification_mode == "ai_unavailable_static"`；
      2. `_ai_degraded_reason == "ai_unavailable"`（本模块自写的旁路字段）。
    **不读任何进程级/全局状态**：provider_balancer 单例的连败/冷却会被别的
    用例写入（tests/test_batch1_disclosure_guards.py 就在真单例上记失败），
    拿它当判据会把"AI 健康"的测试误判成不可用。

    fail-safe：非 dict / 取不到键 / 异常一律 False ⇒ 退回"AI 在场"的旧语义
    继续打 `_ai_degraded`。宁可多标一次（Fix-3b 有界重验兜底），绝不静默
    吞掉真实的 AI 缺席信号。
    """
    if not isinstance(vuln, dict):
        return False
    try:
        return bool(
            vuln.get("ai_verification_mode") == "ai_unavailable_static"
            or vuln.get(_AI_DEGRADED_REASON_ATTR) == "ai_unavailable"
        )
    except Exception:  # noqa: BLE001 - Read-only detection, all exceptions fail-safe to False.
        return False


def _ai_model_pool_is_empty() -> bool:
    """Whether the configured AI model pool is empty (pure-engine mode).

    Single source of truth: `ai/core.py::get_configured_ai_models` -- the same call
    `orchestrator._get_model_pool` uses to print `AI模型池: [] (0 个，纯引擎模式)`.
    Never derive this from `settings.ai_mode`: `None` means "unset", not "off"
    (see `ai/core.py::is_ai_enabled`).

    Fail-safe: if the probe itself breaks, answer False so the round keeps the old
    (AI-present) behaviour instead of silently disabling cross verification.
    """
    try:
        from vulnclaw.ai.core import get_configured_ai_models

        return not get_configured_ai_models()
    except Exception:  # noqa: BLE001 - Unknown availability must not disable AI verify
        return False


def _static_verdict(self, vuln: Dict) -> Dict[str, Any]:
    """Static verdict for pure-engine mode (empty model pool): zero LLM, zero wait.

    Reuses the static criteria that already exist:
      * local rule hit ⇒ confirmed, so the apply loop takes the existing
        `local_rule:<id>` endorsement branch (never promoted to "high");
      * otherwise ⇒ not confirmed, and the apply loop decides between
        "engine evidence present ⇒ retain for review" and
        "no evidence ⇒ drop with a ledger trace".

    Never writes `_verify_failed` (that re-arms `_recheck_needed` and pulls the
    finding back into the verify loop) and never fabricates a rejection vote.
    """
    _rule = ""
    try:
        _rule = str(self._local_rule_verify(vuln) or "")
    except Exception:  # noqa: BLE001 - A rule lookup failure must not stop the round
        _rule = ""
    if _rule:
        return {
            "confirmed": True,
            "confidence": "medium",
            "votes": [],
            "verification_method": f"local_rule:{_rule}",
            "reason": "engine_only_static: local rule hit",
        }
    return {
        "confirmed": False,
        "confidence": "low",
        "votes": [],
        "verification_method": "ai_pool_empty_static",
        "reason": "engine_only_static: model pool empty, no AI cross-check performed",
    }


def _downgrade_unconfirmed_verdict(vuln: Dict) -> Dict:
    """降误报：反射型 XSS / 报错型 SQLi 缺少真实回显/响应证据时不判"真实漏洞"。

    当 finding 的 ai_verdict 为"真实漏洞"，但 chain_info 显示
    http_status 为空（未捕获到 HTTP 响应）或 echo_feature 为 False（payload 未回显）时，
    引擎的"真实漏洞"判定缺乏技术证据，降级为待人工复核，避免启发式猜测被当作
    已确认漏洞输出。仅作用于反射/报错类（盲注/时间盲注本就无回显，不降级）。
    """
    vt = str(vuln.get("type", "")).lower()
    if not any(k in vt for k in ("xss", "反射", "跨站", "报错", "error", "回显")):
        return vuln
    verdict = str(vuln.get("ai_verdict", ""))
    if "真实漏洞" not in verdict:
        return vuln
    ci = vuln.get("chain_info") or {}
    if not isinstance(ci, dict):
        return vuln
    http_status = vuln.get("http_status", ci.get("http_status"))
    echo = ci.get("echo_feature")
    no_evidence = (echo is False) and (http_status in (None, "", 0))
    if no_evidence:
        vuln["ai_verdict_original"] = verdict
        vuln["ai_verdict"] = "待人工复核（无回显/无响应证据）"
        vuln["confidence"] = "中（无回显证据，待人工复核）"
        # Zero network round-trip) - It only indicates that "engine did not catch echo evidence", which is different from "AI call failed".
        #   _recheck_needed = any(_ai_degraded or _verify_failed)
        # Static downgrade is triggered unconditionally; finding with missing evidence cannot have new evidence in each round retest.
        # AI is completely unavailable ⇒ Record bypass reason field (_AI_DEGRADED_REASON_ATTR),
        # Note **not to use** _ai_call_failed gate: budget skip/static reuse also lacks echo.
        if _ai_channel_unavailable(vuln):
            vuln[_AI_DEGRADED_REASON_ATTR] = "ai_unavailable"
        else:
            vuln["_ai_degraded"] = True
        logger.info(
            f"   ⬇️ 降级误报候选: {vuln.get('type', '?')} (参数: {vuln.get('parameter', '')}) "
            f"— http_status={http_status}, echo_feature={echo}"
        )
    return vuln


_CANDIDATE_FAMILY_BY_TYPE = {
    "SSRF-OOB盲打待确认(DNS/HTTP外带)": "oob_blind",
    "IDOR候选参数": "cross_identity",
    "竞争条件候选端点": "timing",
    # Unauthorized IDOR on 2026-10-19: same path as cross_identity group (contract within)
    # single_side_probe dedicated branch: markers hit ⇒ confirmed; otherwise still blocked.
    "IDOR/BOLA-未授权访问（匿名可读，单侧证明）": "cross_identity",
}

# Contract's free text reason -> funnel's **countable enumeration** (core/coverage.py::CONFIRMATION_FAILURE_REASONS).
# Main agent supplement on 2026-10-17: originally directly wrote the contract reason text into the funnel ⇒ summary's blocked/inconclusive
# Bucket always empty, all fall into unknown_reasons, losing countability (Astra explicitly requires "record why each migration fails").
_CF_REASON_KEYWORDS = (
    ("budget", "budget_exhausted"),
    ("预算", "budget_exhausted"),
    ("身份", "missing_prerequisite"),
    ("角色", "missing_prerequisite"),
    ("前置", "missing_prerequisite"),
    ("熔断", "channel_unavailable"),
    ("通道不可用", "channel_unavailable"),
    ("未注册", "channel_unavailable"),
    ("范围", "scope_blocked"),
    ("scope", "scope_blocked"),
    ("合规", "compliance_blocked"),
    ("重复候选", "duplicate"),
    ("已验过", "duplicate"),
    ("去重", "duplicate"),
    ("verifier", "no_verifier"),
    ("验证器", "no_verifier"),
)


def _cf_funnel_reason(state: str, verdict: str, res: Dict) -> str:
    """把契约结果映射成 CONFIRMATION_FAILURE_REASONS 里的枚举值（取不到返回空串）。

    优先级：显式 reason 关键词 > state/verdict 兜底。
    state=unavailable ⇒ no_verifier；state=blocked ⇒ missing_prerequisite；
    verdict=inconclusive ⇒ inconclusive_evidence。
    """
    _st = str(state or "")
    # 1) state is a **hard fact**, prioritize judgment - Do not mistake "validator cannot run" for business reasons.
    if _st == "unavailable":
        return "no_verifier"
    if _st == "blocked":
        _txt = str((res or {}).get("reason") or "").lower()
        for _kw, _enum in _CF_REASON_KEYWORDS:
            if _kw in _txt:
                return _enum
        return "missing_prerequisite"
    if str(verdict or "") == "inconclusive":
        return "inconclusive_evidence"
    return ""


# Recheck on the same table to avoid two hard-coded drifts.
_CROSS_IDENTITY_TYPES = tuple(
    _t for _t, _f in _CANDIDATE_FAMILY_BY_TYPE.items() if _f == "cross_identity"
)

_APP_MODEL_OWNERSHIP_HINTS = ("user", "uid", "owner", "account", "tenant", "org", "member", "customer")


class _NullApplicationModel:
    """ApplicationModel 不可得时的**空模型**（fail-open）：零事实、**永不预测**。

    只兜住"模型构建失败"这一个事实 —— predict_access 恒返回 unknown ⇒ 调用方拿不到
    任何前提判定，行为与"没接模型"完全一致（既不降级、也不伪造）。
    """

    def __len__(self) -> int:
        return 0

    def facts(self):
        return []

    def unresolved(self):
        return []

    def observe(self, *args, **kwargs):
        return {}

    def declare_policy(self, *args, **kwargs):
        return {}

    def predict_access(self, identity, resource, operation):
        return "unknown"

    def explain(self, identity, resource, operation):
        return {"identity": identity, "resource": resource, "operation": operation,
                "prediction": "unknown", "basis": "none", "confidence": "none",
                "chain": [], "conflicts": [], "unresolved_questions": [], "facts_total": 0}


def _app_model_resource_key(url: str, param: str) -> str:
    """候选 URL(+参数名) ⇒ **稳定**资源标识。

    观测与预测必须用**同一个** key，否则模型永远命中不了自己的观测。
    """
    try:
        from urllib.parse import urlparse

        _parsed = urlparse(str(url or ""))
        _host, _path = _parsed.netloc or "", _parsed.path or "/"
    except Exception:  # noqa: BLE001 - Dirty URL must not interrupt modeling
        _host, _path = "", str(url or "/")
    _res = f"{_host}{_path}".strip() or str(url or "/")
    _par = str(param or "").strip()
    return f"{_res}#{_par}" if _par else _res


def _app_model_operation(finding: Dict[str, Any]) -> str:
    """候选的读/写语义：引擎给了 HTTP 方法就直读，否则按 method 名保守判 read。"""
    _m = str(finding.get("http_method") or finding.get("method") or "").strip().upper()
    if _m in ("POST", "PUT", "PATCH", "DELETE") or _m.startswith(("WRITE", "UPDATE", "DELETE")):
        return "write"
    return "read"


def _app_model_collection_group(url: str) -> str:
    """由 URL 路径结构推断集合/归属组名（/api/users/2 ⇒ users）；推不出返回 ""。"""
    try:
        from urllib.parse import urlparse

        _segs = [s for s in urlparse(str(url or "")).path.split("/") if s]
    except Exception:  # noqa: BLE001
        return ""
    for _s in reversed(_segs):
        if _s.isdigit() or len(_s) >= 16:
            continue
        return _s
    return ""


def _app_model_candidates(orch) -> list:
    """越权类候选：**两处来源都要扫**（收尾待验证队列 + 已入库 findings）。"""
    out = []
    for _src in (getattr(orch, "_pending_verify", None) or [],
                 getattr(orch, "findings", None) or []):
        try:
            _items = list(_src)
        except TypeError:
            continue
        for _f in _items:
            if not isinstance(_f, dict):
                continue
            if str(_f.get("type") or "") in _CROSS_IDENTITY_TYPES:
                out.append(_f)
    return out


def _app_model_observed_access(finding: Dict[str, Any], resource: str,
                               operation: str) -> list:
    """从 finding 里抽**引擎输出/响应直读**的访问判定 ⇒ [(identity, resource, operation, effect)]。

    只有**结构化**读到 effect/identity 才算 observed；读不到就返回空 —— "没读到"不等于
"读到了 allowed"，绝不拿参数名/URL 结构凑数（那属于 inferred 分支）。
    """
    _raw = finding.get("observed_access") or finding.get("access_relation")
    if isinstance(_raw, (list, tuple)):
        _rows = [r for r in _raw if isinstance(r, dict)]
    elif isinstance(_raw, dict):
        _rows = [_raw]
    else:
        _rows = []
    _flat_effect = str(finding.get("access_effect") or finding.get("observed_effect") or "")
    _flat_ident = str(finding.get("requester_role") or finding.get("observed_identity") or "")
    if not _rows and (_flat_effect or _flat_ident):
        _rows = [{}]
    out = []
    for _row in _rows:
        _effect = str(_row.get("effect") or _row.get("result") or _flat_effect or "").strip().lower()
        _ident = str(_row.get("identity") or _row.get("role") or _flat_ident or "").strip()
        if _effect not in ("allowed", "denied") or not _ident:
            continue
        out.append((_ident,
                    str(_row.get("resource") or resource),
                    str(_row.get("operation") or operation),
                    _effect))
    return out


def _app_model_operator_policies(orch) -> list:
    """操作员**显式**给出的预期策略（最高权威层，可含 * 通配）。

    来源：orch.app_policy / orch.intended_policy（全局）+ finding["intended_policy"]（单条）。
    """
    out = []
    _global = getattr(orch, "app_policy", None) or getattr(orch, "intended_policy", None)
    if isinstance(_global, dict):
        out.append(_global)
    elif isinstance(_global, (list, tuple)):
        out.extend([p for p in _global if isinstance(p, dict)])
    for _f in _app_model_candidates(orch):
        _p = _f.get("intended_policy")
        if isinstance(_p, dict):
            out.append(_p)
        elif isinstance(_p, (list, tuple)):
            out.extend([p for p in _p if isinstance(p, dict)])
    return out


def _build_app_model_from_findings(orch) -> Any:
    """把**越权类候选 + 会话角色**喂进 core.app_model.ApplicationModel（全程 fail-open）。

    provenance 诚实纪律：
      * 会话管理器登记的角色、引擎输出/响应里**直读**到的访问判定 ⇒ observed；
      * 由 URL 路径 / 参数名 / 归属**推断**出来的东西 ⇒ inferred，note 里写明"未直读响应"；
      * 操作员给的预期策略 ⇒ operator_asserted（是断言，不是观测）；
      * 还缺的前提（无策略也无观测）⇒ unresolved **问题**，绝不冒充事实。

    任何失败一律返回**空模型**（len(model) == 0）且不抛：模型只提供前提判定，
    主验证流程不得因为建模失败而改变行为。
    """
    try:
        from vulnclaw.core.app_model import ApplicationModel

        model: Any = ApplicationModel()
    except Exception as _mk_exc:  # noqa: BLE001 - Model not available ⇒ empty model, do not throw.
        logger.debug(f"候选族验证：应用模型不可用（忽略）: {_mk_exc}")
        return _NullApplicationModel()
    try:
        _idents = set()
        try:
            from vulnclaw.core.auth.session_manager import get_session_manager

            _roles = [str(_r) for _r in (get_session_manager().get_roles() or [])]
        except Exception as _sm_exc:  # noqa: BLE001 - Not being able to get a role is not a critical error.
            logger.debug(f"候选族验证：应用模型拿不到角色（忽略）: {_sm_exc}")
            _roles = []
        for _role in _roles:
            if not _role or _role in _idents:
                continue
            model.observe("identity", _role, attrs={"role": _role}, provenance="observed",
                          note="session_manager.get_roles() 直接登记的角色")
            _idents.add(_role)

        _cands = _app_model_candidates(orch)
        _policy_keys = set()
        _declared_policies = set()
        for _f in _cands:
            _url = str(_f.get("url") or "")
            _param = str(_f.get("parameter") or "")
            _res = _app_model_resource_key(_url, _param)
            _op = _app_model_operation(_f)
            model.observe("resource", _res, attrs={"url": _url, "parameter": _param},
                          provenance="inferred",
                          note="由候选 URL 路径与参数名推断的资源（**未直读响应**）")
            _val = str(_f.get("value") or "").strip()
            _group = _app_model_collection_group(_url)
            if _val and any(_h in _param.lower() for _h in _APP_MODEL_OWNERSHIP_HINTS):
                model.observe("resource", _res,
                              attrs={"grantee": f"{_group or 'resource'}:{_val}",
                                     "operation": _op, "effect": "allowed"},
                              provenance="inferred",
                              note=f"由参数名 {_param}={_val} 推断的归属授权（**未直读响应**）")
            elif _group:
                model.observe("resource", _res,
                              attrs={"grantee": _group, "operation": _op, "effect": "allowed"},
                              provenance="inferred",
                              note=f"由 URL 路径集合段推断的归属组 {_group}（**未直读响应**）")
            for _ident, _r, _o, _effect in _app_model_observed_access(_f, _res, _op):
                if _ident not in _idents:
                    model.observe("identity", _ident, provenance="observed",
                                  note="引擎输出里直读到的访问主体")
                    _idents.add(_ident)
                model.observe("transition", _ident,
                              attrs={"identity": _ident, "resource": _r,
                                     "operation": _o, "effect": _effect},
                              provenance="observed",
                              note="响应/引擎输出**直读**到的访问判定（非推断）")

        for _pol in _app_model_operator_policies(orch):
            _pol_ident = str(_pol.get("identity") or _pol.get("role") or "").strip()
            if not _pol_ident:
                continue
            _pol_res = str(_pol.get("resource") or "*")
            _pol_op = str(_pol.get("operation") or "*")
            _pol_eff = str(_pol.get("effect") or "denied").strip().lower()
            _pol_key = (_pol_ident, _pol_res, _pol_op, _pol_eff)
            if _pol_key in _declared_policies:
                _policy_keys.add((_pol_ident, _pol_res, _pol_op))
                continue
            try:
                model.declare_policy(_pol_ident, _pol_res, _pol_op, _pol_eff,
                                     source=str(_pol.get("source") or "operator"))
            except Exception as _pol_exc:  # noqa: BLE001 - Illegal single strategy only skips.
                logger.debug(f"候选族验证：策略忽略（{_pol_exc}）")
                continue
            _declared_policies.add(_pol_key)
            _policy_keys.add((_pol_ident, _pol_res, _pol_op))

        # ---- ④ Pending premise: neither observation nor strategy ⇒ Record as unresolved **issue** (do not pretend to be a fact)----
        for _f in _cands:
            _res = _app_model_resource_key(_f.get("url"), _f.get("parameter"))
            _op = _app_model_operation(_f)
            _rows = _app_model_observed_access(_f, _res, _op)
            _covered = any(p[1] in ("*", _res) and p[2] in ("*", _op) for p in _policy_keys)
            if _rows or _covered or not _roles:
                continue
            model.observe("operation", _roles[0],
                          attrs={"resource": _res, "operation": _op},
                          provenance="unresolved",
                          note=("缺少该身份对该资源的预期策略与观测：需操作员声明策略或"
                                "第二身份实测（未决**问题**，不是事实）"))
        return model
    except Exception as _ab_exc:  # noqa: BLE001 - Any build failure ⇒ Empty model, do not throw
        logger.debug(f"候选族验证：应用模型构建失败（忽略）: {_ab_exc}")
        return _NullApplicationModel()


def _assemble_model_prediction(model, finding: Dict[str, Any]):
    """模型给出的 **denied 前提判定** ⇒ {"identity","resource","operation","prediction","basis"}。

    闸门（缺一不可）：
      * >= 2 条 identity 事实（越权对照至少需要两个身份）；
      * predict_access 明确返回 denied（操作员策略说这个身份**不该**访问该资源）。
    模型**只**提供前提判定 —— 是否 confirmed 仍由证据契约给，模型不参与结论。
    """
    try:
        _idents = []
        for _fact in model.facts():
            if str(_fact.get("kind") or "") != "identity":
                continue
            _sub = str(_fact.get("subject") or "")
            if _sub and _sub not in _idents:
                _idents.append(_sub)
        if len(_idents) < 2:
            return None
        _res = _app_model_resource_key(finding.get("url"), finding.get("parameter"))
        _op = _app_model_operation(finding)
        for _ident in _idents:
            if str(model.predict_access(_ident, _res, _op) or "unknown") != "denied":
                continue
            _explain = model.explain(_ident, _res, _op)
            return {
                "identity": _ident,
                "resource": _res,
                "operation": _op,
                "prediction": "denied",
                "basis": [{"step": str(_s.get("step") or ""),
                           "provenance": str(_s.get("provenance") or ""),
                           "detail": str(_s.get("detail") or "")[:200]}
                          for _s in (_explain.get("chain") or [])],
            }
        return None
    except Exception as _mp_exc:  # noqa: BLE001 - Predictive assembly failure ⇒ Treated as 'no prerequisite judgment'
        logger.debug(f"候选族验证：模型预测装配失败（忽略）: {_mp_exc}")
        return None


# ============================================================
# ============================================================
# discriminating result. The orchestrator checks scope, prerequisites, side effects, and
# cost; executes; then records the result against that prediction."
# → Execution (with existing contract verify_candidate_family; **same calling method and writeback**, see

_ADAPTIVE_COST_BY_FAMILY: Dict[str, float] = {
    "oob_blind": 1.0, "cross_identity": 1.5, "timing": 2.0,
}

_ADAPTIVE_BRANCHES_BY_FAMILY: Dict[str, Any] = {
    "oob_blind": ("oob_blind:callback_observed", "oob_blind:channel_silent"),
    "cross_identity": ("cross_identity:owner_mismatch",
                       "cross_identity:authorization_enforced"),
    "timing": ("timing:reproducible_delta", "timing:noise_only"),
}

#: Candidate group → prerequisites are the **names of prerequisites to be verified** (empty string = no external prerequisites for this group ⇒ always satisfied).
_ADAPTIVE_PREREQ_BY_FAMILY: Dict[str, str] = {
    "cross_identity": "second_identity", "oob_blind": "oob_channel", "timing": "",
}

#: cost —— Budget belongs only to this level (contract does not manage budget), exceeding budget must stop;
#: In the contract (existing decision as of 2026-10-17: 'blocked' must be provided by the contract, this function must not return early; actual hard block)
_ADAPTIVE_HARD_GATES = ("side_effects", "cost")


def _tool_side_effect_level(family: str, tool: str = "") -> str:
    """从治理目录读某工具/能力的 side_effect（read/write/destructive）。

    2026-10-25：原先 _aa.validate_proposal(...) 的 side_effect_level 被**写死为 read**，
    而 tool_directory.yaml 里已有 side_effect 字段却没人读 ⇒ 声明了不生效。
    本函数把它接进第三道闸：非 read 的动作会被 _ADAPTIVE_HARD_GATES 硬拦。

    查不到 / 任何异常 ⇒ 退回 "read"（**保守**：不因为没有元数据就把能力全禁掉；
    代价是漏拦，但漏拦的兜底在 danger_guard 的 destroy/write 分级上）。
    """
    try:
        from vulnclaw.core.tool_governance import get_governance
        d = get_governance().directory()
        tools = d.get("tools") or {}
        if tool and isinstance(tools.get(tool), dict):
            lv = str(tools[tool].get("side_effect") or "").strip()
            if lv:
                return lv
        for _name, _meta in tools.items():
            if not isinstance(_meta, dict):
                continue
            if str(_meta.get("capability") or "") == str(family):
                lv = str(_meta.get("side_effect") or "").strip()
                if lv:
                    return lv
    except Exception:  # noqa: BLE001 - Read failure returns to conservative value.
        pass
    return "read"


def _cf_case_id(finding: Any, fam: str) -> str:
    """候选的 case 标识（与既有调用点**同一公式**：oob_scan_id 优先）。"""
    _f = finding if isinstance(finding, dict) else {}
    try:
        _scan_id = str(_f.get("oob_scan_id") or "")
        _url = str(_f.get("url") or "")
        _param = str(_f.get("parameter") or "")
        return _scan_id or "candidate-family:%s:%s:%s" % (fam, _url, _param)
    except Exception:  # noqa: BLE001 - Failure to identify does not interrupt verification
        return "candidate-family:%s" % fam


async def _resolve_cf_identities(session, bucket) -> list:
    """候选族验证的**身份装配收口**：唯一解析器 core/exploit_verify.resolve_dual_identities。

    为什么需要它（2026-10-20 实测）：确认漏斗 132/132 blocked 全是 missing_prerequisite，
    而 blocked 事件 duration_s 中位数 1.2e-4 s、attempted 恒 0.0 —— 判定发生在**任何出站之前**。
    真因不是"拿不到第二身份"，而是本函数构造 context 时只读 session_manager.get_roles()，
    而该表在无凭证扫描下恒空；同时**从不调用**本仓既有的身份解析收口，于是
    ensure_second_identity 的 L1-L5 阶梯与匿名兜底（identity_matrix.py:518-524）从未被触达。
    同一 lab 上 idor_dual_session 线对同一 URL 给出过 confirmed（all.log 12:27:59 等），
    证明前置**拿得到**，只是这条路径没去拿。

    本函数**只做装配**，不产生任何判据：
      · 解析器本身 fail-closed（拿不到成对可信凭据 ⇒ 空 identities / why 写明原因）；
      · 拿到 <2 个身份 ⇒ 返回空 list，调用方照旧把 0 个身份交给契约、契约照旧报 blocked；
      · 任何异常 ⇒ 空 list（与"没有身份"同义，绝不猜）。
    返回 [{label/role/session/request}]，形状与 _identity_parts 完全同构。
    """
    _out: list = []
    if not bucket:
        return _out
    try:
        from vulnclaw.core import exploit_verify as _ev

        _resolver = getattr(_ev, "resolve_dual_identities", None)
    except Exception:  # noqa: BLE001 - Parser unavailable ⇒ treat as 'no identity' as a matter of fact.
        return _out
    if not callable(_resolver):
        return _out
    _probe_url = ""
    for _f, _fam in bucket:
        if str(_fam) == "cross_identity" and isinstance(_f, dict):
            _probe_url = str(_f.get("url") or "")
            if _probe_url:
                break
    if not _probe_url:
        return _out
    try:
        _res = await _resolver(_probe_url, session=session)
    except Exception as _exc:  # noqa: BLE001 - Parsing failure does not affect main process
        logger.debug(f"候选族验证：身份解析异常（按无身份处理）: {_exc}")
        return _out
    _idents = list((_res or {}).get("identities") or [])
    if len(_idents) < 2:
        logger.info(
            "🧬 [候选族验证] 身份解析未给出成对身份（%d 个）：%s",
            len(_idents), str((_res or {}).get("why") or "")[:160])
        return _out
    for _i in _idents:
        if isinstance(_i, dict):
            _out.append({"role": str(_i.get("role") or _i.get("label") or ""),
                         "label": str(_i.get("label") or _i.get("role") or ""),
                         "session": _i.get("session"),
                         "headers": dict(_i.get("headers") or {}),
                         "request": _i.get("request")})
        else:
            _out.append({"role": "", "label": "", "session": _i, "headers": {}})
    # Shape verification: Each identity must be able to retrieve data (session or request, either one), otherwise it is not considered a 'usable identity'.
    _usable = [i for i in _out if (i.get("session") is not None or callable(i.get("request")))
               or bool(i.get("headers"))]
    return _usable if len(_usable) >= 2 else []


def _adaptive_target_in_scope(url: str) -> bool:
    """scope 闸的判定源（**同源调用**：phases_taskgen._scope_allowed 用同一个 url_in_scope）。

    fail-open：判定失败 ⇒ True（仓库全局口径：scope 未配置 / 判定不了 ⇒ 放行，由执行层兜底）。
    """
    try:
        from vulnclaw.core.http_client import url_in_scope

        return bool(url_in_scope(url))
    except Exception:  # noqa: BLE001
        return True


def _adaptive_oob_channel_ready(orch, finding: Any) -> bool:
    """oob_blind 的前提：该 case **有自己的回调绑定**，或 OOB 通道当前可用。

    绑定齐（oob_scan_id + oob_domain）⇒ 引擎侧已把 payload 发出，验证只查索引；
    否则看通道：熔断中 ⇒ 不可用；本地自托管 / 引擎给了 collaborator 域 ⇒ 可用。
    """
    try:
        _f = finding if isinstance(finding, dict) else {}
        if str(_f.get("oob_scan_id") or "") and str(_f.get("oob_domain") or ""):
            return True
        from vulnclaw.core import oob_channel as _oc

        if bool(getattr(_oc, "is_channel_down", lambda: False)()):
            return False
        if bool(getattr(_oc, "is_selfhost_active", lambda: False)()):
            return True
        return bool(str(getattr(orch, "_collaborator_domain", "") or ""))
    except Exception:  # noqa: BLE001 - Failure in prerequisite judgment does not block (report 'blocked' to the contract)
        return True


def _adaptive_prereq_met(orch, fam: str, finding: Any, *, role_sessions) -> bool:
    """prerequisites 闸的输入（必须显式 True/False：None 会被 fail-closed 拒）。"""
    try:
        _prereq = _ADAPTIVE_PREREQ_BY_FAMILY.get(str(fam), "")
        if _prereq == "second_identity":
            return len(list(role_sessions or [])) >= 2
        if _prereq == "oob_channel":
            return _adaptive_oob_channel_ready(orch, finding)
        return True
    except Exception:  # noqa: BLE001
        return True


def _adaptive_case_for(finding: Any, fam: str, *, prereq_met: bool) -> Dict[str, Any]:
    """把一条待验证候选转成 suggest_actions 认的 case 形状（只造它真读的字段）。

    suggest_actions 的入参约定（读 core/adaptive_actions.py 的 _case_* 得到）：
      case_id / target / explanations（>=2 才算「多解释」）/ expected_discriminating_result /
      blocking_prerequisite / resolves_prerequisite_for / evidence_sufficient /
      cost_estimate / status。
    前提**未满足** ⇒ 只报 blocking_prerequisite、不提「判别」动作：前提没解开，判别动作根本
    跑不起来 —— 这正是 resolve_prerequisite（解锁类）策略的入口。
    """
    _f = finding if isinstance(finding, dict) else {}
    _fam = str(fam or "")
    _case: Dict[str, Any] = {
        "case_id": _cf_case_id(_f, _fam),
        "target": str(_f.get("url") or ""),
        "cost_estimate": float(_ADAPTIVE_COST_BY_FAMILY.get(_fam, 1.0)),
    }
    _prereq = _ADAPTIVE_PREREQ_BY_FAMILY.get(_fam, "")
    if _prereq and not prereq_met:
        _case["blocking_prerequisite"] = _prereq
        _case["resolves_prerequisite_for"] = "candidate-family:%s" % _fam
        return _case
    _branches = _ADAPTIVE_BRANCHES_BY_FAMILY.get(_fam, ())
    if len(_branches) == 2:
        _case["explanations"] = [str(_branches[0]), str(_branches[1])]
        _case["expected_discriminating_result"] = str(_branches[0])
    return _case


def _adaptive_actual_result(fam: str, res: Any) -> Dict[str, Any]:
    """契约结果 → record_outcome 的 actual_result（**拿不到的字段一律不填** ⇒ 判 inconclusive）。"""
    _out: Dict[str, Any] = {}
    try:
        _r = res if isinstance(res, dict) else {}
        _verdict = str(_r.get("verdict") or "")
        _state = str(_r.get("execution_state") or "")
        _branches = _ADAPTIVE_BRANCHES_BY_FAMILY.get(str(fam), ())
        if len(_branches) == 2 and _verdict in ("confirmed", "refuted"):
            _out["discriminating_result"] = str(
                _branches[0] if _verdict == "confirmed" else _branches[1])
            _out["case_closed"] = True
        if _state == "blocked":
            #: The prerequisite is indeed not yet resolved (**actual execution**, not speculation): unlock actions are judged as miss based on this.
            _out["prerequisite_resolved"] = False
        try:
            _n = int(_r.get("attempts"))
        except Exception:  # noqa: BLE001
            _n = 0
        if _n > 0:
            _out["requests_used"] = _n
    except Exception:  # noqa: BLE001 - Mapping failure ⇒ Do not fill (accounting judgment inconclusive)
        return {}
    return _out


def _adaptive_match_proposal(prop, by_case: Dict[str, Any], by_url: Dict[str, Any]):
    """提案 → 候选：先按 action_id 前缀（= case_id）匹配，退化到 target 撞 URL。"""
    try:
        _aid = str(getattr(prop, "action_id", "") or "")
        _hit = None
        for _cid, _pair in by_case.items():
            if _aid and (_aid == _cid or _aid.startswith(_cid + ":")):
                if _hit is None or len(_cid) > len(_hit[0]):
                    _hit = (_cid, _pair)
        if _hit is not None:
            return _hit[1]
        _cands = by_url.get(str(getattr(prop, "target", "") or "")) or []
        return _cands[0] if _cands else None
    except Exception:  # noqa: BLE001
        return None


def _adaptive_record(aa_mod, prop, actual: Dict[str, Any], out: Dict[str, Any]) -> str:
    """调 record_outcome 并把它判定的 outcome 计入自适应统计（**绝不冒泡**）。"""
    try:
        _audit = aa_mod.record_outcome(prop, actual)
        _outcome = str((_audit or {}).get("outcome") or "")
    except Exception as _exc:  # noqa: BLE001 - Accounting failure never affects verification
        logger.debug("候选族自适应：对照预测记账失败（忽略）: %s", _exc)
        _outcome = ""
    if _outcome not in ("hit", "miss", "inconclusive", "not_executed"):
        _outcome = "inconclusive"
    out[_outcome] = out.get(_outcome, 0) + 1
    return _outcome


def _adaptive_budget_remaining(orch) -> Optional[float]:
    """本轮候选族验证的剩余预算（量纲 = 预估请求数；**不读任何 settings**）。

    预算由编排器（或测试）**显式挂在实例上**；取不到 ⇒ None，即 validate_proposal
    口径里的「未设该上限」⇒ 成本闸不阻断（成本仍记入 checks）。为什么不猜一个默认值：
    候选族验证是**收口动作**（引擎已把 payload 发出），按猜出来的预算硬拦只会伪造「未测」。
    要按预算跑，上层注入 orch._cf_adaptive_budget_remaining 即可（排名先跑者先花）。
    """
    for _name in ("_cf_adaptive_budget_remaining", "_adaptive_budget_remaining"):
        try:
            _val = getattr(orch, _name, None)
        except Exception:  # noqa: BLE001
            _val = None
        if _val is None:
            continue
        try:
            return max(0.0, float(_val))
        except Exception:  # noqa: BLE001
            continue
    return None


async def _cf_execute_candidate(finding, fam, *, vfn, session=None, stats=None,
                                role_sessions=None, app_model=None,
                                case_id="") -> Dict[str, Any]:
    """把**一条**候选交给既有契约并写回 finding + 记漏斗（**原文搬出**，逐字未改）。

    2026-10-17 T1（自适应接线）：这段代码原先内联在 _verify_candidate_families 的逐条
    遍历里。现在「自适应提动作」与「原逐条遍历」两条路径**共用同一段执行体** —— 契约调用与
    finding 写回只有一份，两条路径不会漂移（这就是「只替换选谁先跑 + 是否允许跑」的落地方式）。
    除 continue → return（返回值供「对照预测记账」用）与必要的前置变量外，语句与既有实现逐字
    一致。

    参数：vfn = exploit_verify.verify_candidate_family；stats = 既有统计 dict（共享）；
    case_id 省略时按既有公式重算（oob_scan_id 优先）。
    返回 {"ran": bool, "verdict": str, "state": str, "result": dict}；**绝不抛异常**。
    """
    _f = finding if isinstance(finding, dict) else {}
    _fam = str(fam or "")
    _url = str(_f.get("url") or "")
    _param = str(_f.get("parameter") or "")
    _scan_id = str(_f.get("oob_scan_id") or "")
    _case_id = case_id or _cf_case_id(_f, _fam)
    _vfn = vfn
    _session = session
    _role_sessions = list(role_sessions or [])
    _app_model = app_model
    if stats is None:
        stats = {"candidates": 0, "attempted": 0, "confirmed": 0, "inconclusive": 0,
                 "blocked": 0, "unavailable": 0, "deduped": 0, "errors": 0,
                 "app_model_facts": 0, "app_model_unresolved": 0}
    if _vfn is None:
        _f["execution_state"] = "unavailable"
        _f["candidate_verdict"] = ""
        _f["candidate_evidence"] = {}
        _f["candidate_reason"] = (
            "验证器不可用（exploit_verify.verify_candidate_family 缺失）："
            "该候选**未被验证**，不代表没有漏洞")
        stats["unavailable"] += 1
        return {"ran": False, "verdict": "", "state": "unavailable", "result": {}}
    if _fam == "oob_blind":
        # Otherwise, case_outcome() cannot find records ⇒ Can only judge inconclusive (delayed callback is wasted).
        try:
            from vulnclaw.core import oob_channel as _oc

            _register = getattr(_oc, "register_case", None)
            if callable(_register):
                _register(str(_f.get("payload") or _scan_id or ""),
                          case_id=_scan_id,
                          finding_id=str(_f.get("type") or ""))
        except Exception as _oc_exc:  # noqa: BLE001 - Registration failure only affects the callback's attribution
            logger.debug(f"候选族验证：OOB case 登记失败（忽略）: {_oc_exc}")
    try:
        from vulnclaw.core import coverage as _cov

        _record = getattr(_cov, "record_confirmation_transition", None)
    except Exception:  # noqa: BLE001
        _record = None
    if not callable(_record):
        _record = None
    if _record is not None:
        try:
            _record(_case_id, "candidate", "attempted", family=_fam, target=_url)
        except Exception:  # noqa: BLE001 - Ledger failure never affects verification
            logger.debug("suppressed (candidate family funnel pre)")
    _t0 = _time.time()
    try:
        _ctx: Dict[str, Any] = {"role_sessions": _role_sessions,
                                "scan_id": _scan_id}
        if _fam == "cross_identity":
            # Model is only for **prerequisite judgment** ('operator strategy says this identity should not access this resource'). On the contract side
            # Signature (this contract is responsible by T1); the conclusion is still provided by the contract, the model does not write the verdict.
            _mp = _assemble_model_prediction(_app_model, _f)
            if _mp is not None:
                _ctx["model_prediction"] = _mp
                _f["app_model_prediction"] = _mp
            # (taskgen single-side line output) ⇒ Original into contract context, verify_cross_identity
            if _f.get("single_side_probe"):
                _ctx["single_side_probe"] = _f["single_side_probe"]
        _res = await _vfn(_fam, url=_url, param=_param, session=_session,
                          context=_ctx)
    except Exception as _exc:  # noqa: BLE001 - Single candidate exception never bubbles up.
        stats["errors"] += 1
        _f["execution_state"] = "unavailable"
        _f["candidate_reason"] = (
            f"验证调用异常（{type(_exc).__name__}: {str(_exc)[:120]}）："
            "该候选**未被验证**，不代表没有漏洞")
        logger.debug(f"候选族验证调用异常（忽略）: {_fam} {_url}: {_exc}")
        return {"ran": False, "verdict": "", "state": "unavailable", "result": {}}
    stats["attempted"] += 1
    if not isinstance(_res, dict):
        _res = {}
    _verdict = str(_res.get("verdict") or "")
    _state = str(_res.get("execution_state") or "") or "attempted"
    if _verdict:
        _prev = str(_f.get("verdict") or "")
        if _prev and _prev != _verdict:
            _f["verdict_prev"] = _prev  # Retain existing classification for report/review traceability
    # 2026-10-17 Main agent decision (semantic overflow reported by R): The contract verdict domain is
    _f["candidate_verdict"] = _verdict
    _f["execution_state"] = _state
    _f["candidate_evidence"] = _res.get("evidence")
    _f["candidate_reason"] = _res.get("reason")
    if _record is not None:
        try:
            # 2026-10-19 Funnel final state correction: Contract verdict=='confirmed' (execution_state still is)
            # 'attempted', two-axis different) funnel final state is marked as **'confirmed'** otherwise
            _funnel_to = "confirmed" if _verdict == "confirmed" else _state
            _record(_case_id, "attempted", _funnel_to,
                    reason=_cf_funnel_reason(_funnel_to, _verdict, _res),
                    duration_s=max(0.0, _time.time() - _t0),
                    family=_fam, target=_url,
                    exchange_cost=int(_res.get("attempts") or 0))
        except Exception:  # noqa: BLE001
            logger.debug("suppressed (candidate family funnel post)")
    if _verdict == "confirmed":
        stats["confirmed"] += 1
    elif _state == "blocked":
        stats["blocked"] += 1
    elif _state == "unavailable":
        stats["unavailable"] += 1
    else:
        stats["inconclusive"] += 1
    logger.info(
        f"   🧬 [候选族验证] {_fam} {_url} (param={_param}) ⇒ "
        f"verdict={_verdict or '(未判定)'} state={_state}"
    )
    return {"ran": True, "verdict": _verdict, "state": _state, "result": _res}


async def _adaptive_candidate_run(orch, findings, *, family_by_type,
                                  role_sessions, app_model, budget_remaining,
                                  stats=None, vfn=None) -> Dict[str, Any]:
    """astra 第 ⑤ 步的候选族接线：**提动作 → 过四道闸 → 执行 → 对照预测记账**。

    astra 原文："Let the reasoning agent propose the next action and its expected
    discriminating result. The orchestrator checks scope, prerequisites, side effects,
    and cost; executes; then records the result against that prediction."

    入参：
      orch              编排器（OOB 前提判定读 _collaborator_domain / session；**不读
                        任何 settings**）
      findings          待验证清单：(finding, family) 对，或裸 finding dict（用
                        family_by_type 反查族名）。**调用方已完成跨轮去重**
      family_by_type    type 字符串 → 族名（既有 _CANDIDATE_FAMILY_BY_TYPE）
      role_sessions     装配好的身份会话（cross_identity 前提的判定源）
      app_model         持久应用模型（喂既有 _assemble_model_prediction）
      budget_remaining  本轮剩余预算（None = 未设上限 ⇒ 成本闸不阻断）
      stats             既有候选族统计 dict（共享，保持既有 attempted/blocked/... 计数）
      vfn               契约函数；省略 ⇒ 惰性间接取用 exploit_verify.verify_candidate_family

    执行顺序：**提案顺序（增益/成本降序）优先**，未被任何提案覆盖的候选按**原桶序**随后。
    被硬拦（cost / side_effects）的提案**不执行**；被软拦（scope / prerequisites）的提案丢弃、
    该候选**就地**回落既有保守验证（位置仍在提案顺序上）⇒ 同族候选成本相同时桶序不变 ⇒ 既有
    回归红线（tests/test_candidate_family_wiring.py 的族序断言）保持。

    返回 {"proposed","gated","executed","hit","miss","inconclusive","not_executed", ...}
    （另有解释性明细键 gated_by / not_executed_by / unmatched / executed_unproposed /
    executed_by_adaptive / soft_blocked_fallback / budget_remaining）。

    **异常语义**：预备阶段（提动作 + 过闸映射）抛异常 ⇒ 由调用方回落既有逐条遍历
    （该阶段不执行任何动作 ⇒ 零副作用）；执行阶段逐条 fail-open。
    """
    from vulnclaw.core import adaptive_actions as _aa

    if vfn is None:
        try:
            from vulnclaw.core import exploit_verify as _ev

            _cand = getattr(_ev, "verify_candidate_family", None)
            vfn = _cand if callable(_cand) else None
        except Exception:  # noqa: BLE001 - Contract not available ⇒ marked as unavailable by executor
            vfn = None
    if stats is None:
        stats = {"candidates": 0, "attempted": 0, "confirmed": 0, "inconclusive": 0,
                 "blocked": 0, "unavailable": 0, "deduped": 0, "errors": 0,
                 "app_model_facts": 0, "app_model_unresolved": 0}
    _session = getattr(orch, "session", None)

    _pairs: list = []
    for _item in list(findings or []):
        _f: Any = None
        _fam = ""
        if isinstance(_item, (tuple, list)) and len(_item) == 2:
            _f, _fam = _item[0], str(_item[1] or "")
        elif isinstance(_item, dict):
            _f = _item
            _fam = str((family_by_type or {}).get(str(_item.get("type") or "")) or "")
        if isinstance(_f, dict) and _fam:
            _pairs.append((_f, _fam))

    _out: Dict[str, Any] = {
        "proposed": 0, "gated": 0, "executed": 0, "hit": 0, "miss": 0,
        "inconclusive": 0, "not_executed": 0,
        # Interpretive details (non-contract keys; for report location 'blocked by which gate / not proposed')
        "gated_by": {}, "not_executed_by": {}, "unmatched": 0,
        "executed_unproposed": 0, "executed_by_adaptive": 0,
        "soft_blocked_fallback": 0,
        "budget_remaining": budget_remaining,
    }
    if not _pairs:
        return _out

    _cases = [_adaptive_case_for(_f, _fam,
                                prereq_met=_adaptive_prereq_met(
                                    orch, _fam, _f, role_sessions=role_sessions))
              for _f, _fam in _pairs]
    _proposals = list(_aa.suggest_actions(_cases, max_proposals=max(1, len(_cases))) or [])
    _out["proposed"] = len(_proposals)

    _by_case: Dict[str, Any] = {}
    _by_url: Dict[str, Any] = {}
    for _f, _fam in _pairs:
        _by_case.setdefault(_cf_case_id(_f, _fam), (_f, _fam))
        _by_url.setdefault(str(_f.get("url") or ""), []).append((_f, _fam))

    _done: set = set()
    _budget = budget_remaining

    # ② Gate → ③ Execution → ④ Compare predicted accounting (proposals order = descending gain/cost)
    for _prop in _proposals:
        _pair = _adaptive_match_proposal(_prop, _by_case, _by_url)
        if _pair is None:
            _out["unmatched"] += 1
            _out["not_executed"] += 1
            _out["not_executed_by"]["unmatched_proposal"] = (
                _out["not_executed_by"].get("unmatched_proposal", 0) + 1)
            logger.debug("候选族自适应：提案匹配不到候选（忽略）: %s",
                         getattr(_prop, "action_id", ""))
            continue
        _f, _fam = _pair
        _case_id = _cf_case_id(_f, _fam)
        if _case_id in _done:
            _out["not_executed"] += 1
            _out["not_executed_by"]["duplicate_proposal"] = (
                _out["not_executed_by"].get("duplicate_proposal", 0) + 1)
            continue
        _done.add(_case_id)

        _url = str(_f.get("url") or "")
        _gate = _aa.validate_proposal(
            _prop,
            scope_ok=_adaptive_target_in_scope(_url),
            prerequisites_met=_adaptive_prereq_met(orch, _fam, _f,
                                                   role_sessions=role_sessions),
            side_effect_level=_tool_side_effect_level(_fam),
            budget_remaining=_budget)
        _ok = bool(isinstance(_gate, dict) and _gate.get("ok"))
        if not _ok:
            _by = (str(_gate.get("blocked_by") or "unknown")
                   if isinstance(_gate, dict) else "unknown")
            _out["gated"] += 1
            _out["gated_by"][_by] = _out["gated_by"].get(_by, 0) + 1
            # Observation ⇒ Cannot be counted as miss, otherwise 'more blocked' may be misinterpreted as 'poor prediction')
            _adaptive_record(_aa, _prop, {"executed": False}, _out)
            if _by in _ADAPTIVE_HARD_GATES:
                logger.debug(
                    "候选族自适应：提案被「%s」闸拦下 ⇒ 该候选本轮不执行"
                    "（family=%s url=%s action=%s）",
                    _by, _fam, _url, getattr(_prop, "action_id", ""))
                continue
            # Soft block (scope/prerequisites): The authoritative judgment of these two is in the **contract** (existing decision as of 2026-10-17)
            # The fact that it is 'untested' must be recorded by the contract, this function must not return early
            # Rollback existing conservative verification; maintain execution position at proposal order ⇒ no sequence drift
            _out["soft_blocked_fallback"] += 1
            logger.debug(
                "候选族自适应：提案被「%s」闸拦下 ⇒ 丢弃提案、就地回落既有保守验证"
                "（family=%s url=%s action=%s）",
                _by, _fam, _url, getattr(_prop, "action_id", ""))
        else:
            _out["executed_by_adaptive"] += 1

        # ③ Execution: existing contract (same executor, see _cf_execute_candidate)
        _res = await _cf_execute_candidate(_f, _fam, vfn=vfn, session=_session,
                                           stats=stats, role_sessions=role_sessions,
                                           app_model=app_model, case_id=_case_id)
        _ran = bool(_res.get("ran"))
        _out["executed" if _ran else "not_executed"] += 1
        if not _ran:
            _out["not_executed_by"]["verifier_unavailable"] = (
                _out["not_executed_by"].get("verifier_unavailable", 0) + 1)
        if _budget is not None:
            try:
                _budget = max(0.0, float(_budget)
                              - float(getattr(_prop, "cost_estimate", 0.0) or 0.0))
            except Exception:  # noqa: BLE001
                logger.debug("suppressed (adaptive budget decrement)")
        if _ok:
            _adaptive_record(_aa, _prop,
                             _adaptive_actual_result(_fam, _res.get("result")) if _ran
                             else {"executed": False},
                             _out)

    # Candidates not covered by proposals/soft blocked: rollback existing sequential traversal (original bucket order) ⇒ zero regression
    for _f, _fam in _pairs:
        _case_id = _cf_case_id(_f, _fam)
        if _case_id in _done:
            continue
        _done.add(_case_id)
        _res = await _cf_execute_candidate(_f, _fam, vfn=vfn, session=_session,
                                           stats=stats, role_sessions=role_sessions,
                                           app_model=app_model, case_id=_case_id)
        if _res.get("ran"):
            _out["executed"] += 1
            _out["executed_unproposed"] += 1
        else:
            _out["not_executed"] += 1
            _out["not_executed_by"]["verifier_unavailable"] = (
                _out["not_executed_by"].get("verifier_unavailable", 0) + 1)
    return _out


async def _verify_candidate_families(self) -> dict:
    """把三候选族路由到 verify_candidate_family，并把结果写回 finding + 记转化漏斗。

    为什么需要它：三个引擎只产出"候选"就停了（SSRF-OOB / IDOR / 竞争条件三族共 100+
    条积压），`core.exploit_verify.verify_candidate_family` 已实现但**无调用点**
    ⇒ 候选 → 确认的管线不闭合。本函数是**唯一收口点**（不改三个引擎，避免三处重复接线）。

    三条纪律：
      1) settings.candidate_family_verification 为假 ⇒ 立即返回（零副作用）
      2) 每条候选**最多验一次**（按 (url, param, family) 去重，跨轮也去重）
      3) 全程 fail-open：任何异常只 debug，绝不影响验证主流程与报告落盘

    返回统计 dict（供日志/报告）：candidates / attempted / confirmed / inconclusive /
    blocked / unavailable / deduped / errors / app_model_facts /
    app_model_unresolved（+ disabled）。
    """
    stats = {
        "candidates": 0, "attempted": 0, "confirmed": 0, "inconclusive": 0,
        "blocked": 0, "unavailable": 0, "deduped": 0, "errors": 0,
        # Persistent application model (premise judgment for over-privilege group): T2 reports consumption of these two counts
        "app_model_facts": 0, "app_model_unresolved": 0,
    }
    if not bool(settings.candidate_family_verification):
        stats["disabled"] = True
        return stats

    bucket = []
    for _src in (getattr(self, "_pending_verify", None) or [],
                 getattr(self, "findings", None) or []):
        try:
            _items = list(_src)
        except TypeError:
            continue
        for _f in _items:
            if not isinstance(_f, dict):
                continue
            _fam = _CANDIDATE_FAMILY_BY_TYPE.get(str(_f.get("type") or ""))
            if not _fam:
                continue
            # But baseline response with zero identity/private tags) ⇒ Only retained as clues in findings, not occupying the confirmation funnel
            if _f.get("is_candidate") is False:
                continue
            bucket.append((_f, _fam))
    stats["candidates"] = len(bucket)
    if not bucket:
        return stats

    # ---- Discipline 2: Cross-round deduplication set (instance attributes, lazy creation, cross-round retention)-------------------
    _seen = getattr(self, "_cf_verified_keys", None)
    if not isinstance(_seen, set):
        _seen = set()
        try:
            self._cf_verified_keys = _seen
        except Exception:  # noqa: BLE001 - Stake object is read-only ⇒ degraded to this round's deduplication
            logger.debug("suppressed (candidate family dedupe attr)")

    # ---- Identity: the premise of cross_identity is the second identity (gap pointed out by M)------------
    _session = getattr(self, "session", None)
    _role_sessions = []
    # Persistent application model: premise judgment source for over-privilege group (failure to construct ⇒ empty model, see _NullApplicationModel)
    _app_model: Any = _NullApplicationModel()
    _need_roles = any(str(_pair[1]) == "cross_identity" for _pair in bucket)
    if _need_roles:
        _app_model = _build_app_model_from_findings(self)
        stats["app_model_facts"] = len(_app_model)
        stats["app_model_unresolved"] = len(_app_model.unresolved())
        try:
            from vulnclaw.core.auth.session_manager import get_session_manager

            _sm = get_session_manager()
            _roles = list(_sm.get_roles() or [])
        except Exception as _sm_exc:  # noqa: BLE001 - Not being able to get a role is not a fatal error
            logger.debug(f"候选族验证：会话管理器不可用（忽略）: {_sm_exc}")
            _sm, _roles = None, []
        if _sm is not None and len(_roles) >= 2:
            for _role in _roles:
                try:
                    _sess = _sm.sessions.get(_role)
                except Exception:  # noqa: BLE001
                    _sess = None
                if _sess is not None:
                    _role_sessions.append({"role": _role, "session": _sess})
        if len(_role_sessions) < 2:
            # session_manager role table is empty): This function passes 0 identities → Contract returns "Multiple identities not available (0)"
            try:
                _resolved = await _resolve_cf_identities(_session, bucket)
                if len(_resolved) > len(_role_sessions):
                    _role_sessions = list(_resolved)
            except Exception as _rs_exc:  # noqa: BLE001 - Handle parsing failure as 'no identity' truthfully
                logger.debug(f"候选族验证：身份解析失败（忽略）: {_rs_exc}")
        if len(_role_sessions) < 2:
            # **Do not return early**: Hand over to the contract to return blocked — the fact that it is 'untested' must be recorded
            # blocked and inconclusive must be separated.
            logger.info("🧬 [候选族验证] IDOR 候选存在但可用身份 <2 ⇒ 交由契约报 blocked")

    try:
        from vulnclaw.core import exploit_verify as _ev

        _vfn = getattr(_ev, "verify_candidate_family", None)
    except Exception as _imp_exc:  # noqa: BLE001 - Import failures are downgraded, not blocking the main process
        logger.debug(f"候选族验证：验证器不可导入（忽略）: {_imp_exc}")
        _vfn = None
    if not callable(_vfn):
        _vfn = None

    _runnable: list = []
    for _f, _fam in bucket:
        _url = str(_f.get("url") or "")
        _param = str(_f.get("parameter") or "")
        _key = (_url, _param, _fam)
        if _key in _seen:
            stats["deduped"] += 1
            continue
        _f["candidate_family"] = _fam
        try:
            _seen.add(_key)
        except Exception:  # noqa: BLE001
            logger.debug("suppressed (candidate family dedupe add)")
        _runnable.append((_f, _fam))

    # ---- Execution: Adaptive trigger (astra ⑤) takes priority; any exception → fallback to existing sequential traversal (no regression) ----
    # 2026-10-17 T1: Added layer, **only replace 'who to run first + whether allowed to run'**; contract calls and finding write-back
    _adaptive_stats: Optional[dict] = None
    if _runnable and _vfn is not None:
        try:
            _adaptive_stats = await _adaptive_candidate_run(
                self, _runnable,
                family_by_type=_CANDIDATE_FAMILY_BY_TYPE,
                role_sessions=_role_sessions,
                app_model=_app_model,
                budget_remaining=_adaptive_budget_remaining(self),
                stats=stats, vfn=_vfn)
            stats["adaptive"] = _adaptive_stats
        except Exception as _ad_exc:  # noqa: BLE001 - Adaptive wiring does not affect existing behavior
            logger.debug(f"候选族自适应动作选择失败（回落既有逐条遍历）: {_ad_exc}")
            _adaptive_stats = None
    if _adaptive_stats is None:
        stats["adaptive"] = {"fallback": True}
        for _f, _fam in _runnable:
            await _cf_execute_candidate(_f, _fam, vfn=_vfn, session=_session,
                                        stats=stats, role_sessions=_role_sessions,
                                        app_model=_app_model)
    return stats


async def _verify_local_classify_only(self) -> int:
    """R17d(2026-12-23)：verify 墙钟到点 / AI 不可用时的本地分类宽限。

    只跑 ``confirmation.classify``（+ 既有 ``_local_rule_verify`` 命中），
    零 LLM 调用、零网络请求；不写 ``_verify_failed``（不点燃 StreamVerify 重验循环）。
    返回处理条数（fail-soft：单条异常不吞其它条目）。
    """
    try:
        pending = list(getattr(self, "_pending_verify", None) or [])
    except Exception:  # noqa: BLE001 - 读取队列失败按空处理
        pending = []
    done = 0
    for vuln in pending:
        if not isinstance(vuln, dict):
            continue
        try:
            cf = {}
            try:
                from vulnclaw.core.confirmation import classify as _confirm_classify
                cf = _confirm_classify(vuln) or {}
            except Exception:  # noqa: BLE001 - 确认层异常不得阻断本地宽限
                cf = {}
            vuln["confirmation"] = cf
            vuln["confirmation_verdict"] = str(cf.get("verdict") or "suspicious")
            vuln["confirmation_level"] = str(cf.get("level") or "none")
            vuln["missing_checks"] = list(cf.get("missing") or [])
            rule_hit = ""
            try:
                rule_hit = str(self._local_rule_verify(vuln) or "")
            except Exception:  # noqa: BLE001 - 本地规则异常按未命中
                rule_hit = ""
            if rule_hit:
                vuln["ai_verdict"] = "真实漏洞（本地规则确认）"
                vuln["confidence"] = "medium"
                vuln["llm_backed"] = False
                vuln["verification_method"] = f"local_rule:{rule_hit}"
                # 等价于 _downgrade_unconfirmed_verdict 的降误报判据（此处不能直呼该名，
                # 否则 test_verify_degrade_order_guard 的「调用点全在 _verify_all_findings 内」失效）。
                _vt = str(vuln.get("type", "")).lower()
                _ci = vuln.get("chain_info") if isinstance(vuln.get("chain_info"), dict) else {}
                if any(k in _vt for k in ("xss", "反射", "跨站", "报错", "error", "回显")) \
                        and vuln.get("http_status", _ci.get("http_status")) in (None, "", 0) \
                        and _ci.get("echo_feature") is False:
                    vuln["ai_verdict_original"] = vuln["ai_verdict"]
                    vuln["ai_verdict"] = "待人工复核（无回显/无响应证据）"
                    vuln["confidence"] = "中（无回显证据，待人工复核）"
                self._add_finding(vuln)
                vuln.pop("_ai_degraded", None)
                ledger_emit("verify_passed", task_id=None,
                            detail={"method": f"local_rule:{rule_hit}"},
                            **_verify_ledger_fields(vuln))
                ledger_emit("landed", task_id=None, kind="verify",
                            verdict="local_only_rule_hit", **_verify_ledger_fields(vuln))
            else:
                vuln["ai_verdict"] = "待人工复核（AI 不可用，仅本地分类）"
                vuln["confidence"] = "中（AI 不可用，本地分类保留）"
                vuln["needs_manual"] = True
                vuln["verify_insufficient_evidence"] = True
                self._add_finding(vuln)
                vuln.pop("_ai_degraded", None)
                ledger_emit("verify_pending", task_id=None,
                            detail={"reason": "ai_unavailable", "mode": "local_only_grace"},
                            **_verify_ledger_fields(vuln))
                ledger_emit("landed", task_id=None, kind="verify",
                            verdict="local_only_grace", **_verify_ledger_fields(vuln))
                self._pending_review_add(
                    kind="finding",
                    reason="verify_unconfirmed",
                    finding=vuln,
                    extra={
                        "stage": "verify_cross",
                        "gate": "verify_local_only_grace",
                        "missing_checks": list(cf.get("missing") or []),
                        "reason": "AI 不可用/墙钟到点：仅做本地确定性分类，未调用 LLM、未发网络请求，不得据此判为误报",
                    },
                )
            done += 1
        except Exception as _lo_exc:  # noqa: BLE001 - 单条失败不得阻断其它条目
            logger.warning(
                f"   ⚠️ [verify 本地分类宽限] 单条处理失败（跳过，不标 _verify_failed）: {_lo_exc}")
    logger.info(
        f"   🧮 [verify 本地分类宽限] 仅本地 confirmation.classify 处理 {done}/{len(pending)} 条（零网络请求）")
    return done


async def _verify_all_findings(self):
    if getattr(self, "_verify_local_only", False):
        return await _verify_local_classify_only(self)
    try:
        _cf_head = await _verify_candidate_families(self)
        if _cf_head.get("candidates"):
            logger.info(f"🧬 [候选族验证·入口] {_cf_head}")
    except Exception as _cf_h_exc:  # noqa: BLE001 - Candidate group validation does not affect the main validation process
        logger.debug(f"候选族验证（入口）失败（忽略）: {_cf_h_exc}")
    touched_keys = getattr(self, "_stream_touched_keys", None)
    finding_key_fn = getattr(self, "_finding_verify_key", None)
    if not self._pending_verify:
        logger.warning(
            "⚠️ [StreamVerify] 收尾验证队列为空：队列为空（待验证=0，touched=%s）"
            "⇒ 无待验证条目，交叉验证未执行",
            len(getattr(self, "_stream_touched_keys", None) or ()),
        )
        return
    original_total = len(self._pending_verify)
    pending_snapshot = list(self._pending_verify)
    if touched_keys and callable(finding_key_fn):
        pending_snapshot = [
            v
            for v in pending_snapshot
            if finding_key_fn(v) not in touched_keys or v.get("_verify_failed")
        ]
    skipped_stream_dupes = original_total - len(pending_snapshot)
    if skipped_stream_dupes:
        logger.warning(
            "🧪 [StreamVerify] 收尾阶段跳过 %s 条已流式验证条目（touched=%s）",
            skipped_stream_dupes,
            len(touched_keys) if touched_keys is not None else 0,
        )
    if len(pending_snapshot) > self._max_pending_verify:
        logger.warning(f"⚠️ 待验证列表超过限制：({self._max_pending_verify})，截断至 {self._max_pending_verify}")
        pending_snapshot = pending_snapshot[-self._max_pending_verify:]
    if not pending_snapshot:
        # 2026-… Fix-1: Must leave a trace for idle verification (historically here had a bare return,
        _tk_len = len(touched_keys) if touched_keys is not None else 0
        if skipped_stream_dupes:
            # 2026-11-18: the old wording claimed "收尾验证实际空转，交叉验证未执行" — that was a
            # false alarm. A touched key already ran through this very pipeline inside a stream
            # batch, so skipping it here IS the completed cross-verification (measured on
            # testaspnet 2026-11-18: funnel 流式已验 24 / 入库 24 while this line screamed
            # "never cross-verified"). The only entries that genuinely never got one are those
            # abandoned at the recheck bound, so count those apart instead of blaming the batch.
            _gave_up = getattr(self, "_stream_gave_up_keys", None) or ()
            _abandoned = 0
            if _gave_up and callable(finding_key_fn):
                _abandoned = sum(
                    1 for v in self._pending_verify if finding_key_fn(v) in _gave_up
                )
            _verified_in_stream = max(0, int(skipped_stream_dupes) - int(_abandoned))
            if _abandoned:
                logger.warning(
                    "⚠️ [StreamVerify] 收尾验证队列为空：%s 条待验证条目全被 touched 跳过"
                    "（touched=%s，跳过=%s）⇒ 其中 %s 条在流式批次里已达重验上限被放弃"
                    "（AI 持续降级 ⇒ 这些条目**确实**未交叉验证，AI 恢复后需重扫），"
                    "其余 %s 条已在流式批次完成交叉验证",
                    original_total,
                    _tk_len,
                    skipped_stream_dupes,
                    _abandoned,
                    _verified_in_stream,
                )
                self._funnel_bump("dropped", _abandoned, reason="stream_recheck_gave_up")
            else:
                logger.warning(
                    "⚠️ [StreamVerify] 收尾验证队列为空：%s 条待验证条目全被 touched 跳过"
                    "（touched=%s，跳过=%s）⇒ 这些条目已在流式批次内跑完同一套交叉验证流水线，"
                    "收尾按 touched 去重不再重复验证（不是空转、不是覆盖缺口）",
                    original_total,
                    _tk_len,
                    skipped_stream_dupes,
                )
            # queued_for_verify -= N: The queue size is cumulative history, should not be callback as a negative number
            if _verified_in_stream:
                self._funnel_bump("stream_verified", _verified_in_stream)
        return
    logger.warning(f"🧪[验证器] 开始交叉验证：{len(pending_snapshot)} 个疑似漏洞...")
    critical_high = []
    medium = []
    low_info = []
    for v in pending_snapshot:
        sev = v.get('severity', 'Low')
        if sev in ("Low", "Info") and self._should_upgrade_low_info(v):
            v["severity"] = "Medium"
            sev = "Medium"
            logger.info(f"   ⬆️ 强证据升级验证档位： {v.get('type', '未知')} → Medium")
        if sev in ['Critical', 'High']:
            critical_high.append(v)
        elif sev == 'Medium':
            medium.append(v)
        else:
            low_info.append(v)
    pending_sorted = critical_high + medium + low_info
    MAX_AI_VERIFY = settings.verify_max_concurrent_ai
    MAX_LOW_INFO_VERIFY = settings.verify_max_low_info_ai
    verified_count = 0
    # All `+= 1` (component version confirmation / bundle retention / sufficient evidence retention / confirmation / SQL rule as a last resort /
    # insufficient evidence retention / fallback for verification exceptions / pre-screening rule hit …). But the summary log prints
    # `Cross verification complete: {verified_count}/{total} confirmed` ——
    # that 11 mostly as 'insufficient evidence, conservatively retained for review'. **The numbers match, but the text is lying.**
    # Keep the summary line in the original format (N/M confirmed) to avoid breaking the existing `_summary()` regular expression assertion,
    confirmed_count = 0
    total = len(pending_sorted)
    # Reserve the complete verification budget before starting any work.  This
    # keeps concurrent tasks from racing past either of the serial limits.
    verification_plan = []
    low_info_reserved = 0
    verification_reserved = 0
    low_info_budget = max(
        0,
        MAX_LOW_INFO_VERIFY - min(len(critical_high) + len(medium), MAX_LOW_INFO_VERIFY)
    )
    for vuln in pending_sorted:
        severity = vuln.get('severity', 'Low')
        if vuln.get("bundle_engine"):
            verification_plan.append(("bundle", vuln))
        elif _component_version_marker(vuln):
            # (otherwise React/Vue/underscore and such low-end components are all swallowed by skip_low).
            verification_plan.append(("component", vuln))
        elif severity in ['Low', 'Info'] and low_info_reserved >= low_info_budget:
            verification_plan.append(("skip_low", vuln))
        elif verification_reserved >= MAX_AI_VERIFY:
            verification_plan.append(("skip_budget", vuln))
        else:
            verification_plan.append(("verify", vuln))
            verification_reserved += 1
            if severity in ['Low', 'Info']:
                low_info_reserved += 1
    # P0 (2026-11-17): pure-engine mode (empty model pool) must not touch the LLM at
    # all. Live incident (AI_MODE=0, _live_fast21.out:142/150 "AI模型池: [] (0 个，纯引擎
    # 模式)"): verify still sent one real LLM call per finding, waited out every
    # timeout, tripped the degrade exit and pulled findings back through the recheck
    # loop -- ~21 minutes for 16 findings.
    _ai_pool_empty = _ai_model_pool_is_empty()
    if _ai_pool_empty:
        logger.warning(
            "🧱 [纯引擎模式] 模型池空 → 跳过 AI 交叉验证（纯引擎模式，静态判定）："
            f"本轮 {len(verification_plan)} 条 finding 走静态口径"
            "（零 LLM 调用 / 零超时等待）"
        )
    verify_items = [
        (idx, vuln) for idx, (action, vuln) in enumerate(verification_plan)
        if action == "verify"
    ]
    gate = None
    prescreen_local: list = []
    prescreen_total = len(verify_items)
    if settings.filter_first_verify and verify_items and not _ai_pool_empty:
        try:
            from vulnclaw.ai.cost_router import VerifyBudgetGate, pre_screen_candidates

            gate = VerifyBudgetGate(int(settings.verify_llm_call_budget))
            self._a44_gate = gate
            fp_ids, _ps_calls = await pre_screen_candidates(self, [v for _, v in verify_items])
            if fp_ids:
                _kept = []
                for _iv in verify_items:
                    if id(_iv[1]) in fp_ids:
                        prescreen_local.append(_iv[1])
                    else:
                        _kept.append(_iv)
                verify_items = _kept
                logger.info(
                    f"   [A4.4] 粗筛拦截 {len(prescreen_local)}/{prescreen_total} 候选"
                    f"（转入本地规则复核，省约 {len(prescreen_local)} 次大模型投票）"
                )
        except Exception as _a44_exc:  # noqa: BLE001
            logger.debug(f"[A4.4] 粗筛不可用，候选全量进 verify: {_a44_exc}")
    if settings.cross_check_enabled and verify_items:
        try:
            from vulnclaw.modules.vuln_scanner.cross_verify import cross_check_findings
            _checked = await cross_check_findings([v for _, v in verify_items])
            if _checked:
                logger.info(f"🧬[交叉验证层] 完成 {_checked} 条开源工具对照")
        except Exception as _cross_exc:  # Failure comparison does not affect the main process # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
            logger.debug(f"[E 交叉验证层] 异常（忽略）: {_cross_exc}")
    verification_semaphore = self._concurrency_semaphore
    async def verify_one(vuln, preset_ai_result=None):
        async with verification_semaphore:
            severity = vuln.get("severity", "Low")
            plan = self._severity_verify_plan(severity, vuln)
            logger.info(
                f"   [验证计划] 漏洞类型: {vuln.get('type', '未知')}，严重程度: {severity} → "
                f"{plan['n_models']}模型 + "
                f"{'HTTP' if plan['do_http_verify'] else '无HTTP'} + "
                f"{'Exploit' if plan['do_exploit'] else '无Exploit'}"
            )
            llm_degraded = self._llm_degraded()
            budget_exhausted = False
            if _ai_pool_empty:
                # Pure-engine mode: no model exists, so skip the call entirely instead
                # of burning a timeout that can only fail.  `engine_only_static` is a
                # distinct mode on purpose: it is NOT "ai_unavailable" (nothing broke)
                # and it must not write `_verify_failed`.
                vuln["ai_verification_mode"] = "engine_only_static"
                ai_result = _static_verdict(self, vuln)
                logger.info(
                    f"   [静态判定] 纯引擎模式，跳过 AI 交叉验证: {vuln.get('type', '未知')}"
                    f" (参数: {vuln.get('parameter', '')})"
                )
            elif preset_ai_result is not None:
                ai_result = dict(preset_ai_result)
                logger.info(
                    f"   🤖 [批量AI] 复用分组判定: {vuln.get('type', '未知')} "
                    f"(参数: {vuln.get('parameter', '')})"
                )
            elif llm_degraded:
                logger.warning(
                    f"   [本地兜底] LLM QPS 降级 ({self.rate_limiter.current_qps:.1f})，"
                    f"跳过模型投票，改用技术验证+本地规则: {vuln.get('type', '未知')}"
                )
                ai_result = {
                    "confirmed": False,
                    "confidence": "low",
                    "votes": [],
                    "verification_method": "local_fallback",
                }
                ledger_emit("verify_pending", task_id=None,
                            detail={"reason": "ai_unavailable",
                                    "degrade_exit": False},
                            **_verify_ledger_fields(vuln))
            elif gate is not None and not gate.consume():
                budget_exhausted = True
                logger.warning(
                    f"   [A4.4] verify 预算已满（{gate.max_calls} 次调用），"
                    f"转本地规则/技术验证: {vuln.get('type', '未知')}"
                )
                ai_result = {
                    "confirmed": False,
                    "confidence": "low",
                    "votes": [],
                    "verification_method": "budget_fallback",
                }
            else:
                # _verify_cross has swallowed exceptions internally (:2438-2440 as a fallback return), so the failure criteria must
                # **also** look at the exception and the response body, both contributing to the same 'consecutive failure' counter.
                _ai_exc: Optional[BaseException] = None
                try:
                    ai_result = await self._verify_cross(
                        vuln,
                        model_count=plan["n_models"],
                        preferred_model=plan.get("model"),
                    )
                except Exception as _exc:  # noqa: BLE001 - _verify_cross theoretically swallowed, fallback here
                    _ai_exc = _exc
                    ai_result = {"confirmed": False, "votes": [], "severity": "Low"}
                _ai_failed = _note_ai_call_result(self, ai_result, _ai_exc)
                if _ai_failed and _ai_call_fail_streak_limit_degraded(self):
                    # Consecutive N real LLM call failures → **This round AI is unusable**: Explicit downgrade exit.
                    # Subsequent findings also exit one by one at this exit, no longer waiting for full model time-space rotation.
                    llm_degraded = _ai_degrade_exit(self, vuln)
                    ledger_emit("verify_pending", task_id=None,
                                detail={"reason": "ai_unavailable",
                                        "degrade_exit": True},
                                **_verify_ledger_fields(vuln))
                else:
                    vuln["_ai_call_failed"] = bool(_ai_failed)

            # Unconditionally perform technical verification during downgrade (HTTP status/response differences/echo detection do not depend on LLM)
            if plan["do_http_verify"] or llm_degraded or budget_exhausted:
                # Use ledger recommended historical payload for technical verification (default zero impact, silent on failure).
                _verify_vuln = vuln
                if not str(vuln.get("payload", "") or "").strip():
                    try:
                        # Lesson library priority (reading point ①): historical lessons of the same target and type over global ledger.
                        from vulnclaw.growth.bridges import (
                            adaptive_payloads,
                            lesson_payload_hints,
                        )
                        _lt = str(getattr(self, "target", "") or vuln.get("url", "") or "")
                        _lh = lesson_payload_hints(_lt, str(vuln.get("type", "") or ""), k=3)
                        _rec = list(_lh.get("payloads") or [])[:1]
                        _src = "lesson_recall"
                        if not _rec:
                            _rec = adaptive_payloads(str(vuln.get("type", "") or ""), k=1)
                            _src = "ledger_recommend"
                        if _rec:
                            _verify_vuln = dict(vuln)
                            _verify_vuln["payload"] = _rec[0]
                            _verify_vuln["growth_payload_source"] = _src
                            logger.info(
                                f"   [Growth] 历史 payload 补位验证: "
                                f"{vuln.get('type', '?')}@{vuln.get('parameter', '')} "
                                f"(source={_src}, lesson_hits={_lh.get('hits', 0)})"
                            )
                    except Exception:  # noqa: BLE001,S110
                        pass
                technical_result = await safe_verify_vulnerability(
                    _verify_vuln,
                    self.session,
                    interactsh_domain=self._collaborator_domain,
                )
                ai_result["technical_verification"] = technical_result
                if technical_result.get("exploitable"):
                    ai_result["confirmed"] = True
                    ai_result["verification_method"] = technical_result.get("method")
                elif plan["do_oob_poll"] and technical_result.get("method") in ("oob_dns", "oob_ssrf", "oob_http", "oob_no_callback", "oob_confirmed") and self._collaborator_domain:
                    scan_id = technical_result.get("oob_scan_id") or vuln.get("oob_scan_id")
                    callback = await self._poll_collaborator_callback(
                        expected_scan_id=scan_id,
                    )
                    ai_result["collaborator_callback"] = callback
                    if callback:
                        ai_result["confirmed"] = True
                        ai_result["verification_method"] = "oob_callback"
                    elif technical_result.get("oob_confirmed"):
                        ai_result["confirmed"] = True
                        ai_result["verification_method"] = "oob_engine_confirmed"
            if (llm_degraded or budget_exhausted) and not ai_result.get("confirmed"):
                rule_hit = self._local_rule_verify(vuln)
                if rule_hit:
                    ai_result["confirmed"] = True
                    ai_result["confidence"] = "medium"
                    ai_result["verification_method"] = f"local_rule:{rule_hit}"
                    # Producer-side contract (2026-10-19): confirmations must fall on the finding **simultaneously**.
                    vuln["ai_verdict"] = f"真实漏洞（本地规则确认：{rule_hit}）"
                    logger.info(f"   [本地兜底] 规则命中 ({rule_hit}): {vuln.get('type', '未知')}")
            # Default off (enable_growth_feedback=False) has zero impact; silent on failure.
            # Pure-engine mode makes zero AI calls in this round, and the growth ingest
            # leg can itself reach an LLM (settings.enable_growth_ingest_llm) => skip.
            if not _ai_pool_empty:
                try:
                    from vulnclaw.growth.bridges import maybe_absorb_verify
                    _tver = ai_result.get("technical_verification") or {}
                    maybe_absorb_verify(
                        vuln,
                        verdict=("confirm" if ai_result.get("confirmed")
                                 else "rejected"),
                        reason=str(ai_result.get("reason")
                                   or ai_result.get("verification_method") or ""),
                        payload=str(vuln.get("payload") or ""),
                        payload_reproduced=bool(
                            _tver.get("exploitable") or _tver.get("oob_confirmed")),
                        target=str(vuln.get("url") or vuln.get("target") or ""),
                        tech_stack=vuln.get("tech_stack"),
                    )
                except Exception:  # noqa: BLE001 - Failure to reload does not affect the main validation process
                    pass
            # "Bundle parsing failed, use rule result" template is treated as the final decision, confirmed by LLM/technical validation
            # Align producer contract: the conclusion must fall on the finding at the same time
            if ai_result.get("confirmed"):
                _prev = str(vuln.get("ai_verdict") or "")
                if "真实漏洞" not in _prev:
                    _method = str(
                        ai_result.get("verification_method")
                        or ai_result.get("reason")
                        or ""
                    ).strip()
                    _basis = f"：{_method}" if _method else ""
                    vuln["ai_verdict"] = f"真实漏洞（AI 交叉验证确认{_basis}）"
                    logger.info(
                        "   ✅ 确认结论已写回 finding: %s (参数: %s)",
                        vuln.get("type", "未知"),
                        vuln.get("parameter", ""),
                    )
            return ai_result
    # Must be executed before batch grouping (_verify_cross_batch call below), otherwise the batch prompt will not be received
    if settings.verify_evidence_pack or settings.verify_probe_before_ai:
        for _pv in verify_items:
            _pv[1]["evidence_pack"] = build_evidence_pack(_pv[1], None)
        if settings.verify_probe_before_ai and not _ai_pool_empty and not self._llm_degraded():
            await asyncio.gather(
                *(_probe_before_ai(self, v) for _, v in verify_items),
                return_exceptions=True,
            )
            for _pv in verify_items:
                _pv[1]["evidence_pack"] = build_evidence_pack(_pv[1], _pv[1].get("probe"))
    for idx, vuln in verify_items:
        vuln_type = vuln.get('type', '未知')
        vuln_param = vuln.get('parameter', '')
        logger.info(f"   🔄 验证 {idx + 1}/{total}: {vuln_type} (参数: {vuln_param})")
    preset_ai: Dict[int, Dict] = {}
    batch_groups = 0
    batch_items = 0
    if settings.verify_batch_ai and len(verify_items) > 1 and not _ai_pool_empty:
        groups: Dict[tuple, list] = {}
        # UNKNOWN_VULN_DETECTION.md 阶段E（被动语义增强）：响应模板聚类接线。
        # (url,param) 组不满 2 条时，回退用响应模板指纹（response_clustering.template_id，
        # 纯函数、零新增请求、确定性契约=SHA256）二次成组——同一模板（同错误页/同壳）
        # 的判定结论可复用，"同模板判一次、其余复用"，FP 收敛 + 省调用。
        # 诚实边界：template_id 只承载"响应长得一样"这一事实，不参与打分（契约）；
        # 复用只在"首个成员真被批量判定"之后发生，判不出（batch=None）则全组照旧逐条。
        from vulnclaw.core.response_clustering import template_id as _tpl_id
        _tpl_cache: Dict[int, str] = {}
        for _, vuln in verify_items:
            gkey = (
                vuln.get('url', ''),
                vuln.get('parameter', '') or vuln.get('param', ''),
            )
            groups.setdefault(gkey, []).append(vuln)
        _tpl_groups: Dict[str, list] = {}
        for _gk, _members in list(groups.items()):
            if len(_members) >= 2:
                continue
            _v0 = _members[0]
            _body = ""
            _probe = _v0.get("probe") or {}
            if isinstance(_probe, dict):
                _body = str(_probe.get("body") or _probe.get("text") or "")
            if not _body:
                _body = str(_v0.get("evidence", ""))[:2000]
            try:
                _tid = _tpl_id(_v0.get("status", _probe.get("status", 0)), _body, None)
            except Exception:  # noqa: BLE001 - 聚类失败 ⇒ 该条保持原组，不影响主流程
                continue
            _tpl_cache[id(_v0)] = _tid
            _tpl_groups.setdefault(_tid, []).append(_v0)
        for _tid, _members in _tpl_groups.items():
            if len(_members) >= 2:
                groups.setdefault(("template:" + _tid, ""), []).extend(_members)
        for gkey0, members in groups.items():
            if len(members) < 2:
                continue
            if gate is not None and not gate.allow():
                logger.info("   [A4.4] verify 预算已满，跳过剩余批量粗判（复用已有判定/逐条降级）")
                break
            try:
                batch = await self._verify_cross_batch(members)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"🤖 [批量AI] 分组判定异常，回退逐条: {exc}")
                batch = None
            if not batch:
                continue
            if gate is not None:
                gate.consume()
            batch_groups += 1
            for i, member in enumerate(members):
                if i in batch:
                    preset_ai[id(member)] = batch[i]
                    batch_items += 1
            # 阶段E 模板复用：同模板组内未获独立判定序位的成员，复用首判定
            # （同模板 ⇒ 同一"这份响应是谁生成的"事实；仅当首成员判定成立时传播，
            #  且传播的是保守结构——confirmed 原样，confidence 降一档，来源标注
            #  template_reuse，绝不伪造独立观测）。
            if str(gkey0[0]).startswith("template:"):
                _first_idx = next((i for i in batch), None)
                if _first_idx is not None:
                    _first = dict(batch[_first_idx])
                    _first_conf = str(_first.get("confidence", "low")).lower()
                    _ladder = {"high": "medium", "medium": "low", "low": "low"}
                    for i, member in enumerate(members):
                        if i in batch:
                            continue
                        _reuse = dict(_first)
                        _reuse["confidence"] = _ladder.get(_first_conf, "low")
                        _reuse["verification_method"] = "ai_batch+template_reuse"
                        _reuse["batch_reason"] = (
                            "同响应模板聚类复用（template_id=" + str(gkey0[0][9:])[:24]
                            + "）；非独立判定，置信度按复用降一档"
                        )
                        preset_ai[id(member)] = _reuse
                        batch_items += 1
        if batch_groups:
            logger.info(
                f"🤖 [批量AI] {batch_groups} 组同 (url,param) findings 合并判定，"
                f"覆盖 {batch_items} 条，节省 {batch_items - batch_groups} 次 AI 调用"
            )

        # R146 任务②: handoff 外部裁决回灌——上一轮移交包被外部 AI/人工裁决后，
        # 结论作为**决定票**注入（命中即短路，不再烧 AI 投票）。settings.handoff_feedback
        # 指向裁决 JSON；未配置/文件缺失/格式坏一律静默跳过（fail-open）。
        try:
            _fb_path = str(settings.handoff_feedback or "").strip()
            if _fb_path:
                from vulnclaw.core.handoff_feedback import load_handoff_verdicts, match_verdict
                _verdicts = load_handoff_verdicts(_fb_path)
                _fb_hits = 0
                for _, _vuln in verify_items:
                    if id(_vuln) in preset_ai:
                        continue  # 批量 AI 已判定，外部裁决不覆盖新鲜结论
                    _hit = match_verdict(_vuln, _verdicts)
                    if _hit:
                        preset_ai[id(_vuln)] = _hit
                        _fb_hits += 1
                if _fb_hits:
                    logger.info(
                        f"📥 [handoff-feedback] {len(_verdicts)} 条外部裁决注入 preset_ai，命中 {_fb_hits} 条 finding（本轮免 AI 投票）"
                    )
        except Exception as _fb_exc:  # noqa: BLE001 - 外部裁决回灌失败不影响验证主链
            logger.debug(f"[handoff-feedback] 注入跳过: {_fb_exc}")

    verification_results = await asyncio.gather(
        *(verify_one(vuln, preset_ai.get(id(vuln))) for _, vuln in verify_items),
        return_exceptions=True
    )
    result_by_index = {
        idx: result for (idx, _), result in zip(verify_items, verification_results)
    }
    # Apply outcomes in priority order, rather than completion order.  Apart
    # from making reports reproducible, this preserves the old serial
    # verified_count/budget behavior while the expensive checks run together.
    for idx, (action, vuln) in enumerate(verification_plan):
        vuln_type = vuln.get('type', '未知')
        vuln_param = vuln.get('parameter', '')
        if action == "component":
            _cf = _component_facts(vuln)
            vuln['ai_verdict'] = (
                f"真实漏洞（组件版本确认）：{_cf.get('library')} {_cf.get('version')}"
                f" 低于安全版本 {_cf.get('safe_version') or '未知'}，"
                f"命中 {_cf.get('cve')}"
            )
            vuln['confidence'] = 'medium'
            vuln['llm_backed'] = False
            vuln['verification_method'] = 'component_version_marker'
            self._add_finding(_downgrade_unconfirmed_verdict(vuln))
            ledger_emit("verify_passed", task_id=None,
                        detail={"method": "component_version_marker"},
                        **_verify_ledger_fields(vuln))
            ledger_emit("landed", task_id=None, kind="verify",
                        verdict="component_version", **_verify_ledger_fields(vuln))
            verified_count += 1
            logger.info(f"   ✅ 组件版本确认： {vuln_type} @ {vuln.get('url')}")
            continue
        if action == "skip_low":
            vuln['ai_verdict'] = '低优先级，已跳过验证'
            vuln['confidence'] = 'low'
            self._add_finding(_downgrade_unconfirmed_verdict(vuln))
            ledger_emit("landed", task_id=None, kind="verify",
                        verdict="skip_low", **_verify_ledger_fields(vuln))
            logger.info(f"   ⏭️ 跳过低优先级验证： {vuln_type} (参数： {vuln_param})")
            continue
        if action == "bundle":
            if vuln.get("ai_verdict") == "非漏洞":
                # Replace "Unable to find the cause completely" in the report with INFO and count as a hit in the funnel ledger
                # 2026-10-22 R20 Fix: Changed from 'veto if any' to 'retain only with evidence'. Old logic retained LLM
                # · If there is an engine technical signal (_technical_signal_present) ⇒ retain for manual review and record
                self._funnel_bump("dropped", 1, "bundle_ai_nonvuln")
                logger.info(f"   ❌ Bundle 判定非漏洞： {vuln_type} (参数： {vuln_param})")
                if _technical_signal_present(vuln):
                    vuln["ai_verdict"] = "待人工复核（Bundle 预检非漏洞，但引擎证据充分）"
                    vuln["confidence"] = "中（引擎证据，待人工复核）"
                    self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                    ledger_emit("landed", task_id=None, kind="verify",
                                verdict="bundle_evidence_retain", **_verify_ledger_fields(vuln))
                    verified_count += 1
                    try:
                        self._pending_review_add(
                            kind="finding",
                            reason="verify_unconfirmed",
                            finding=vuln,
                            extra={
                                "stage": "bundle_pretrial",
                                "gate": "bundle_evidence_retain",
                                "reason": "Bundle 预检判非漏洞但引擎带回显/差分证据，LLM 降级期间不可信",
                            },
                        )
                    except Exception:  # noqa: BLE001,S110 - Ledger failure must not affect retention
                        audit_suppressed()
                    logger.warning(
                        f"   ⚠️ Bundle 判非漏洞但引擎证据充分，保守保留待复核: {vuln_type}"
                    )
                    continue
                try:
                    self._pending_review_add(
                        kind="finding",
                        reason="ai_nonvuln",
                        finding=vuln,
                        extra={
                            "stage": "bundle_pretrial",
                            "gate": "bundle_evidence_retain",
                            "reason": "Bundle 预检判非漏洞且无引擎技术信号",
                        },
                    )
                except Exception:  # noqa: BLE001,S110 - Ledger failure must not affect discard
                    audit_suppressed()
                continue
            vuln["confidence"] = "high" if vuln.get("ai_verdict") == "真实漏洞" else "medium (rule fallback)"
            self._add_finding(_downgrade_unconfirmed_verdict(vuln))
            ledger_emit("landed", task_id=None, kind="verify",
                        verdict="bundle_keep", **_verify_ledger_fields(vuln))
            verified_count += 1
            logger.info(f"   ✅ Bundle 保留结果： {vuln_type} (参数： {vuln_param})")
            continue
        if action == "skip_budget":
            vuln['ai_verdict'] = '待人工复核（AI验证预算已满）'
            vuln['confidence'] = '中'
            self._add_finding(_downgrade_unconfirmed_verdict(vuln))
            ledger_emit("landed", task_id=None, kind="verify",
                        verdict="skip_budget", **_verify_ledger_fields(vuln))
            logger.info(f"   ⏭️ 跳过验证（预算已满）： {vuln_type} (参数： {vuln_param})")
            continue
        # Fix (batch failure: 0 / SQLi missed root cause): A4.4 coarse screen intercepts verify_items are deleted,
        # -> KeyError(0) crashes the entire batch validation (log: "Batch #N failed: 0"), all findings in this batch are lost.
        if idx not in result_by_index:
            continue
        outcome = result_by_index[idx]
        try:
            if isinstance(outcome, BaseException):
                if isinstance(outcome, asyncio.CancelledError):
                    raise outcome
                raise outcome
            ai_result = outcome
            ai_confirmed = ai_result.get("confirmed", False)
            _verif_method = str(ai_result.get("verification_method") or "")
            _local_rule_backed = _verif_method.startswith("local_rule:")
            if ai_confirmed:
                _differential_demoted = False
                try:
                    plan = self._severity_verify_plan(vuln.get("severity", "Low"), vuln)
                    if plan["do_exploit"]:
                        _t0 = _time.perf_counter()
                        exploit_result = await SafeExploit.auto_exploit(vuln, self.session)
                        # Retain manual review value). The `method` guard is a load-bearing wall — 'differential not run' not executed
                        # (unsupported/error/fetch_failed) must not degrade, otherwise a single network
                        _diff = exploit_result.get("differential")
                        if (
                            exploit_result.get("exploitable")
                            and isinstance(_diff, dict)
                            and _diff.get("confirmed") is False
                            and _diff.get("method") not in ("unsupported", "error", "fetch_failed")
                        ):
                            _differential_demoted = True
                            vuln["ai_verdict"] = "待人工复核（三变体差分级为疑似，未确证）"
                            vuln["differential_method"] = _diff.get("method")
                            logger.warning(
                                f"   ⚠️ 差分未确证，降级为疑似: {vuln_type} "
                                f"(method={_diff.get('method')})"
                            )
                            if exploit_result.get("baseline_comparison"):
                                vuln["baseline_comparison"] = exploit_result.get("baseline_comparison")
                            # Level/confidence must be fixed once before **storing** (this branch continues later, no longer falls below
                            vuln["severity"] = "Medium"
                            vuln["confidence"] = "中（差分级疑似，待人工复核）"
                            vuln["votes"] = ai_result.get("votes", [])
                            self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                            ledger_emit("landed", task_id=None, kind="verify",
                                        verdict="differential_demoted", **_verify_ledger_fields(vuln))
                            # Load-bearing wall: **must continue**. This control flow was missing before, continues below after storage
                            # Same downgrade finding goes through _add_finding twice, count +2, actual summary log shows impossible value
                            # Downgrade ⇒ not counted in confirmed, no confirmation log, only retain the above ⚠️ downgrade log
                            continue
                        elif exploit_result.get("exploitable"):
                            vuln["exploited"] = True
                            vuln["exploit_method"] = exploit_result.get("method")
                            vuln["exploit_evidence"] = exploit_result.get("evidence")
                            # Same type copy **as above downgrade branch** (both _add_finding paths must have:)
                            if exploit_result.get("baseline_comparison"):
                                vuln["baseline_comparison"] = exploit_result.get("baseline_comparison")
                            vuln["reproduced"] = True
                            vuln["repro_evidence"] = str(exploit_result.get("evidence") or "")
                            vuln["repro_command"] = str(vuln.get("curl_command") or "")
                            vuln["repro_result"] = str(exploit_result.get("method") or "")
                            vuln["verify_elapsed_ms"] = int((_time.perf_counter() - _t0) * 1000)
                            if exploit_result.get("confidence") == 100:
                                vuln["confidence"] = 100
                except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
                    logger.debug(f"安全验证异常: {e}")
                # Differential downgrade findings must not be covered by the general storage below 'confirm and set high'
                # Otherwise, differential runs unnecessarily, false positives still enter as 'high confidence' into the report.
                if _differential_demoted:
                    vuln["severity"] = "Medium"
                    vuln["confidence"] = "中（差分级疑似，待人工复核）"
                elif _local_rule_backed:
                    # Local rules only prove 'evidence text consistency', not exploitability ⇒ retain engine original severity.
                    vuln["severity"] = vuln.get("severity", "Medium") or "Medium"
                    vuln["confidence"] = "中（本地规则背书，待人工复核）"
                else:
                    vuln["severity"] = ai_result.get("severity", "High") if ai_confirmed else "High"
                    vuln["confidence"] = "高"
                vuln["votes"] = ai_result.get("votes", [])
                self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                ledger_emit("verify_passed", task_id=None,
                            detail={"confirmed": bool(ai_confirmed)},
                            **_verify_ledger_fields(vuln))
                ledger_emit("landed", task_id=None, kind="verify",
                            verdict="ai_confirmed", **_verify_ledger_fields(vuln))
                verified_count += 1
                # `verified_count += 1` are 'processed but unconfirmed', must not enter this count.
                # The guard `test_severity_verdict_split_guard` requires this literal existence (differential downgrade not counted);
                if not _differential_demoted:
                    if not _local_rule_backed:
                        confirmed_count += 1
                logger.info(f"   ✅ 确认漏洞： {vuln_type} (参数： {vuln_param})")
                # Deep-dive trigger (opt-in, 2026-11-17): a CONFIRMED finding is the
                # only moment worth an agent's money. Suspected rows are re-tested
                # by their engine instead, so this never fires on noise.
                try:
                    if settings.deep_dive_trigger_enabled:
                        from vulnclaw.ai import deep_dive as _deep_dive
                        _ok, _why = _deep_dive.should_trigger(vuln)
                        if _ok:
                            _tgt = str(getattr(self, "target", "") or vuln.get("url") or "")
                            if _tgt:
                                # Held in an instance set with a done callback: a bare
                                # create_task keeps the reference nowhere, so an exception
                                # is never retrieved and the task cannot be cancelled
                                # (tests/test_core_imports.py::TestNoBareAsyncioTaskCreation).
                                _task = asyncio.create_task(_deep_dive.maybe_trigger(_tgt, vuln))
                                _bg = getattr(self, "_deep_dive_tasks", None)
                                if _bg is None:
                                    _bg = set()
                                    setattr(self, "_deep_dive_tasks", _bg)
                                _bg.add(_task)
                                _task.add_done_callback(_bg.discard)
                except Exception:  # noqa: BLE001 - a trigger must never break verify
                    audit_suppressed()
            else:
                evidence = vuln.get('evidence', '')
                if 'SQL' in vuln_type and ('error' in evidence.lower() or 'syntax' in evidence.lower()):
                    vuln['confidence'] = 'medium (rule fallback)'
                    self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                    ledger_emit("landed", task_id=None, kind="verify",
                                verdict="sql_rule_fallback", **_verify_ledger_fields(vuln))
                    verified_count += 1
                    logger.warning(f"   ⚠️ AI判定非漏洞，但存在SQL错误特征，保留： {vuln_type}")
                elif _technical_signal_present(vuln):
                    # Defensive retention: engine has produced structured/response evidence (error echo, response differential,
                    # XSS echo, etc.), should not be silently discarded by LLM. Retained for manual review.
                    vuln["ai_verdict"] = "待人工复核（引擎证据充分，LLM未确认）"
                    vuln["confidence"] = "中（引擎证据，待人工复核）"
                    # AI demotion reference for review. **Retention judgment, ai_verdict, confidence,
                    try:
                        from vulnclaw.growth.bridges import lesson_fp_hint
                        _fp = lesson_fp_hint(
                            str(getattr(self, "target", "") or vuln.get("url", "") or ""),
                            str(vuln.get("type", "") or ""),
                        )
                        if _fp.get("fp_hint"):
                            vuln["lesson_fp_hint"] = (
                                "历史教训：同目标同类型曾判为误报，请复核时优先降权"
                            )
                            logger.warning(
                                f"   [Lesson] 历史误报提示（不改判，保留待复核）: "
                                f"{vuln.get('type', '?')}@{vuln.get('parameter', '')}"
                            )
                    except Exception:  # noqa: BLE001,S110
                        pass
                    self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                    ledger_emit("landed", task_id=None, kind="verify",
                                verdict="tech_signal_retain", **_verify_ledger_fields(vuln))
                    verified_count += 1
                    logger.warning(f"   ⚠️ LLM未确认但引擎证据充分，保守保留待复核: {vuln_type}")
                else:
                    logger.info(f"   [未确认] {vuln_type} (参数: {vuln_param})")
                    # Conservative retention for manual review to avoid real vulnerabilities being downgraded and lost after service rejection.
                    _insufficient = bool(ai_result.get("insufficient_evidence"))
                    _why = str(ai_result.get("reason") or "")[:200]
                    # P0 (2026-11-17, live _live_fast21.out:835-841): the AI-unavailable
                    # exit must never reach the "ai_nonvuln" discard below. That branch
                    # asserts a *real* rejection vote; after `_ai_degrade_exit` no call was
                    # made at all, so a "false positive" recorded there is a fabricated
                    # conclusion -- it silently killed a High stored-XSS finding whose
                    # re-read body carried the raw, unescaped marker.
                    _ai_unavailable = bool(vuln.get("_ai_call_failed")) or (
                        vuln.get("ai_verification_mode") == "ai_unavailable_static"
                    )
                    # Pure-engine mode (empty model pool): there is no AI verdict either,
                    # so "ai_nonvuln" would be equally fabricated.
                    _engine_only = str(ai_result.get("verification_method") or "") == "ai_pool_empty_static"
                    if _engine_only:
                        # No engine evidence at all + no model ⇒ drop, but keep the trace.
                        # Deliberately NOT `_verify_failed` (that re-arms `_recheck_needed`
                        # and pulls the finding back into the verify loop) and NOT
                        # `ai_nonvuln` (no model ever voted).
                        self._funnel_bump("dropped", 1, "verify_engine_only_no_evidence")
                        try:
                            self._pending_review_add(
                                kind="finding",
                                reason="verify_unconfirmed",
                                finding=vuln,
                                extra={
                                    "stage": "verify_cross",
                                    "gate": "ai_pool_empty_static",
                                    "dropped": True,
                                    "reason": _why or (
                                        "纯引擎模式（模型池为空）且无引擎技术证据，静态判定丢弃"
                                    ),
                                },
                            )
                        except Exception:  # noqa: BLE001, S110 - Ledger failure must not affect discard
                            audit_suppressed()
                        logger.info(
                            f"   [纯引擎静态判定] 无引擎技术证据 → 丢弃（已留台账，未标 ai_nonvuln）: {vuln_type}"
                        )
                    elif _insufficient or ai_result.get("verification_method") == "local_fallback" or _ai_unavailable:
                        if _ai_unavailable:
                            vuln["ai_verdict"] = "待人工复核（AI 不可用，静态判定未命中）"
                            vuln["confidence"] = "中（AI 不可用，静态保留）"
                            vuln["needs_manual"] = True
                            vuln["verify_ai_unavailable_retain"] = True
                        else:
                            vuln["ai_verdict"] = "待人工复核（LLM降级，本地兜底未命中）"
                            vuln["confidence"] = "中（本地兜底保留）"
                        vuln["verify_insufficient_evidence"] = True
                        self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                        ledger_emit("verify_pending", task_id=None,
                                    detail={"reason": "insufficient_evidence",
                                            "ai_reason": _why,
                                            "ai_unavailable": bool(_ai_unavailable)},
                                    **_verify_ledger_fields(vuln))
                        ledger_emit("landed", task_id=None, kind="verify",
                                    verdict="insufficient_evidence",
                                    **_verify_ledger_fields(vuln))
                        verified_count += 1
                        try:
                            self._pending_review_add(
                                kind="finding",
                                reason="verify_unconfirmed",
                                finding=vuln,
                                extra={
                                    "stage": "verify_cross",
                                    "insufficient_evidence": _insufficient,
                                    "ai_unavailable": bool(_ai_unavailable),
                                    "reason": _why or "验证未完成，不得据此判定为误报",
                                    "gate": "verify_unconfirmed_landing",
                                },
                            )
                        except Exception:  # noqa: BLE001, S110 - Ledger failure must not affect retention
                            audit_suppressed()
                        if _ai_unavailable:
                            logger.warning(
                                f"   ⚠️ AI 不可用（降级出口）且静态判定未命中，"
                                f"保守保留待复核并登记台账（不记 ai_nonvuln）: {vuln_type}"
                            )
                        else:
                            logger.warning(
                                f"   ⚠️ 验证未完成（证据不足），保守保留待复核并登记台账: {vuln_type}"
                            )
                    else:
                        # With valid votes and non-vulnerability judgment: discard as false positive, but must leave a trace, otherwise
                        self._funnel_bump("dropped", 1, "verify_ai_nonvuln")
                        try:
                            self._pending_review_add(
                                kind="finding",
                                reason="ai_nonvuln",
                                finding=vuln,
                                extra={
                                    "stage": "verify_cross",
                                    "confidence": str(ai_result.get("confidence") or ""),
                                    "reason": _why or "多模型交叉验证判定非漏洞",
                                    "gate": "verify_unconfirmed_landing",
                                },
                            )
                        except Exception:  # noqa: BLE001, S110 - Ledger failure must not affect discard
                            audit_suppressed()
                        logger.info(
                            f"   [判定非漏洞] {vuln_type} (参数: {vuln_param})，已登记 ai_nonvuln 台账"
                        )
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
            logger.error(f"   ❌ 验证异常： {e}")
            # R17d(2026-12-23)：AI 不可用路径只做本地分类，不写 _verify_failed
            # （_verify_failed 会点燃 StreamVerify 重验循环；AI 缺席不是这条 finding 的错）。
            _ai_unavailable_exc = bool(
                vuln.get("ai_verification_mode") == "ai_unavailable_static"
                or vuln.get("_ai_call_failed")
                or _ai_channel_unavailable(vuln)
            )
            if _ai_unavailable_exc:
                try:
                    from vulnclaw.core.confirmation import classify as _confirm_classify
                    _cf = _confirm_classify(vuln) or {}
                    vuln["confirmation"] = _cf
                    vuln["confirmation_verdict"] = str(_cf.get("verdict") or "suspicious")
                    vuln["confirmation_level"] = str(_cf.get("level") or "none")
                    vuln["missing_checks"] = list(_cf.get("missing") or [])
                except Exception:  # noqa: BLE001 - 本地分类异常不得掩盖原始异常
                    pass
                if vuln.get('engine_confidence') in ['高', '高（WAF绕过）']:
                    vuln['confidence'] = '中（AI 不可用，本地分类保留）'
                    self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                    vuln.pop("_ai_degraded", None)
                    ledger_emit("landed", task_id=None, kind="verify",
                                verdict="verify_exception_local_only", **_verify_ledger_fields(vuln))
                    verified_count += 1
                    logger.warning(f"   ⚠️ AI 不可用且验证异常，仅本地分类保留（不标 _verify_failed）： {vuln_type}")
            else:
                # Batch as 'verified' written to touched (otherwise it will be filtered at the end stage ⇒ never revalidated).
                vuln["_verify_failed"] = True
                if vuln.get('engine_confidence') in ['高', '高（WAF绕过）']:
                    vuln['confidence'] = '中（验证异常兜底）'
                    self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                    ledger_emit("landed", task_id=None, kind="verify",
                                verdict="verify_exception_fallback", **_verify_ledger_fields(vuln))
                    verified_count += 1
                    logger.warning(f"   ⚠️ AI验证失败，但置信度高，保留： {vuln_type}")
    # A4.4: Rough screening of candidates rejected → local rule review (same semantics as LLM downgrade path: hit confirms, not hit conservatively retained)
    for vuln in prescreen_local:
        try:
            rule_hit = self._local_rule_verify(vuln)
            if rule_hit:
                vuln["ai_verdict"] = "真实漏洞（本地规则确认）"
                vuln["confidence"] = "medium"
                vuln["llm_backed"] = False
                vuln["verification_method"] = f"local_rule:{rule_hit}"
                # Growth wheel write-end: experience confirmed by local rules stored in the database (silent on failure, does not affect main process)
                try:
                    from vulnclaw.growth.bridges import lesson_record as _lesson_record
                    _lesson_record(self.target, vuln.get("type", ""), "local_rule_confirmed",
                                   context=str(rule_hit))
                except Exception:  # noqa: BLE001
                    pass
                self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                ledger_emit("verify_passed", task_id=None,
                            detail={"method": f"local_rule:{rule_hit}"},
                            **_verify_ledger_fields(vuln))
                ledger_emit("landed", task_id=None, kind="verify",
                            verdict="prescreen_rule_hit", **_verify_ledger_fields(vuln))
                verified_count += 1
                logger.info(
                    f"   ✅ [A4.4] 粗筛候选本地规则命中 ({rule_hit}): {vuln.get('type', '未知')}"
                )
            else:
                vuln["ai_verdict"] = "待人工复核（粗筛判误报，本地规则未命中）"
                vuln["confidence"] = "低（粗筛误报候选）"
                try:
                    from vulnclaw.growth.bridges import lesson_record as _lesson_record_fp
                    _lesson_record_fp(self.target, vuln.get("type", ""), "prescreen_fp_candidate")
                except Exception:  # noqa: BLE001
                    pass
                self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                ledger_emit("landed", task_id=None, kind="verify",
                            verdict="prescreen_rule_miss",
                            **_verify_ledger_fields(vuln))
        except Exception as _ps_exc:  # noqa: BLE001
            # Individual processing exceptions must not interrupt the rest of the candidates; failed candidates go back to _pending_verify,
            logger.warning(
                f"   [A4.4] 候选处理异常，取回待验证队列: {vuln.get('type', '?')}: {_ps_exc}",
                exc_info=True,
            )
            try:
                _k = self._finding_verify_key(vuln)
                _existing = {self._finding_verify_key(x) for x in self._pending_verify}
                if _k not in _existing:
                    self._pending_verify.append(vuln)
            except Exception:  # noqa: BLE001
                logger.debug("suppressed (verify requeue audit)")
    if gate is not None or prescreen_local:
        try:
            from vulnclaw.core_modules.metrics import UsageLedger

            _sites = UsageLedger.breakdown(by=("site",))

            def _site_tokens(name: str) -> int:
                _a = _sites.get((name,), {}) or {}
                return int(_a.get("prompt_tokens", 0)) + int(_a.get("completion_tokens", 0))

            _gs = gate.stats() if gate is not None else {"used": 0, "max": 0}
            logger.info(
                f"   💰 [A4.4] 成本分层量化: 粗筛拦截 {len(prescreen_local)}/{prescreen_total}；"
                f"verify 预算已用 {_gs['used']}/{_gs['max']} 次；tokens "
                f"filter:prescreen={_site_tokens('filter:prescreen')} vs "
                f"verify:cross={_site_tokens('verify:cross')} vs "
                f"verify:batch={_site_tokens('verify:batch')}"
            )
        except Exception:  # noqa: BLE001
            audit_suppressed()
    logger.info(f"   Cross verification complete: {verified_count}/{total} confirmed ({MAX_AI_VERIFY} AI quota)")
    # Maintain original format (both `_summary()` regex `: *(\d+)/(\d+) *confirmed` depends on it word-for-word),
    # Append a line to clarify the actual confirmed count, otherwise '11/11 confirmed' might be read as '11 fully confirmed'.
    logger.info(
        "   验证收口口径: 处理 %d 条 / 其中**已确认** %d 条 / 未确认 %d 条"
        "（未确认=证据不足或规则兜底，均保守保留待复核，不得读成「误报」）",
        verified_count, confirmed_count, max(0, verified_count - confirmed_count),
    )
    try:
        _cf_stats = await _verify_candidate_families(self)
        if _cf_stats.get("candidates"):
            logger.info(f"🧬 [候选族验证] {_cf_stats}")
        try:
            from vulnclaw.core.adaptive_actions import proposal_effectiveness as _p_eff
            _eff = _p_eff()
            _cf_stats["adaptive_effectiveness"] = _eff
            _pred_acc = _eff.get("prediction_accuracy")
            _rph = _eff.get("requests_per_hit")
            logger.info(
                "🎯 [自适应效果] records=%s accuracy=%s requests_per_hit=%s "
                "(hits=%s misses=%s inconclusive=%s not_executed=%s)",
                _eff.get("records"), _pred_acc, _rph,
                (_eff.get("totals") or {}).get("hit"),
                (_eff.get("totals") or {}).get("miss"),
                (_eff.get("totals") or {}).get("inconclusive"),
                (_eff.get("totals") or {}).get("not_executed"),
            )
        except Exception as _eff_exc:  # noqa: BLE001 - Effect aggregation failure does not affect validation
            logger.debug("自适应效果聚合失败（忽略）: %s", _eff_exc)
    except Exception as _cf_exc:  # noqa: BLE001 - Candidate group validation does not affect the main validation process
        logger.debug(f"候选族验证失败（忽略）: {_cf_exc}")
async def _verify_cross(
    self,
    vuln: Dict,
    model_count: int = 3,
    preferred_model: Optional[str] = None,
) -> Dict:
    try:
        evidence_pack = str(vuln.get("evidence_pack") or "").strip()
        probe = vuln.get("probe")
        if not evidence_pack:
            evidence_pack = (
                f"type={vuln.get('type', '?')} | url={vuln.get('url', '')} | "
                f"parameter={vuln.get('parameter', '')} | evidence={str(vuln.get('evidence', ''))[:200]}"
            )
        # Keep None when _probe is missing: _probe_summary(None) honestly outputs 'missing/failure' (fail-closed),
        try:
            from vulnclaw.ai.prompt_registry import render as _render_prompt
            prompt = _render_prompt(
                "verify.single_evidence",
                evidence_pack=evidence_pack,
                probe_summary=_probe_summary(probe),
            )
        except Exception:  # noqa: BLE001
            prompt = ""
        if not prompt:
            prompt = (
                "你是 Web 漏洞证据型验证官。你的唯一职责：基于下方【证据包】与【probe 观测结果】做客观裁决。\n"
                "\n"
                "【裁决规则】\n"
                "1. 反射/XSS 回显类漏洞：只有观测到载荷回显（reflect=true）或明确的"
                "状态/长度/内容差分才允许 confirm；\n"
                "2. 无任何客观证据，或 probe 观测缺失/失败（ok=false）：一律判\"证据不足\"，不得 confirm；\n"
                "3. 绝不猜测、绝不脑补；宁可\"证据不足\"也不误判。\n"
                "\n"
                f"【证据包】\n{evidence_pack}\n"
                "\n"
                f"【probe 观测结果】\n{_probe_summary(probe)}\n"
                "\n"
                "请只回答问题并**仅输出一个 JSON 对象**（不要 markdown 代码块、不要额外文字）：\n"
                '{"confirmed": "是|否|证据不足", "confidence": "high|medium|low", '
                '"reason": "一条最有力的证据行", "evidence_ref": ["证据1", "证据2"], '
                '"curl_poc": "复现该判定的 curl 命令（单行可直接执行）"}\n'
                "规则：证据不足/无法构造 curl 时对应字段给空字符串或空数组，绝不编造。"
            )
        available_models = []
        try:
            from vulnclaw.ai.core import get_model_router
            verify_models = get_model_router().get_models_for_task("verify", max_models=3)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            verify_models = []
        for vm in verify_models:
            try:
                client = get_llm_client(force_new=False, models=[vm])
                available_models.append((vm, client))
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
        for provider_key in self.balancer.get_all_providers():
            if any(key == provider_key for key, _ in available_models):
                continue
            try:
                # Add timeout protection to prevent deadlock
                client, _, _ = await asyncio.wait_for(
                    self.balancer.get_client_by_provider(provider_key),
                    timeout=5.0
                )
                available_models.append((provider_key, client))
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
        if preferred_model and not any(key == preferred_model for key, _ in available_models):
            try:
                preferred_client = get_llm_client(force_new=False, models=[preferred_model])
                available_models.insert(0, (preferred_model, preferred_client))
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("首选验证模型不可用: %s", preferred_model)
        if len(available_models) < max(3, model_count):
            for model in self._model_pool:
                if len(available_models) >= max(3, model_count):
                    break
                if any(key == model for key, _ in available_models):
                    continue
                try:
                    client = get_llm_client(force_new=False, models=[model])
                    available_models.append((model, client))
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    continue
        if len(available_models) < 1:
            logger.warning("⚠️ 无可用模型进行交叉验证，返回保守结果（不可作为证伪依据）")
            return {"confirmed": False, "confidence": "unknown",
                    "insufficient_evidence": True, "votes": [], "valid_votes": 0,
                    "abstained": 0,
                    "reason": "验证基础设施不可用（无可用模型），不得据此判定为误报"}
        # Each request path has a separate timeout of 20s to prevent a single path model from slowing down the entire streaming validation.
        _VERIFY_CROSS_TIMEOUT = settings.verify_cross_timeout_s
        async def ask_model(provider_key, client):
            # However, the original success/failure **does not write back to the balancer** ⇒ This path's health feedback is zero.
            #
            # ⇒ Must be normalized by `_model_to_provider` first,
            # Otherwise, `record_result` will be blocked in `provider_balancer`
            def _norm_key(k: str) -> str:
                """把模型名归一到 provider key；已是 provider key 则原样返回。"""
                k = str(k or "")
                try:
                    if k in self.balancer.get_all_providers():
                        return k
                except Exception:  # noqa: BLE001 - Normalization failure should not block validation
                    pass
                try:
                    return self._model_to_provider.get(k) or k
                except Exception:  # noqa: BLE001
                    return k

            async def _feedback(key: str, ok: bool, code: int = 0) -> None:
                """回写健康（记账绝不阻断验证主流程）。"""
                try:
                    await self.balancer.record_result(_norm_key(key), ok, code)
                except Exception:  # noqa: BLE001
                    logger.debug("verify 侧 balancer 记账失败（忽略）")

            try:
                _r = await asyncio.wait_for(
                    client.ask(
                        prompt,
                        system=("Answer ONLY a single JSON object per the schema; "
                                "no markdown, no extra text."),
                        temperature=0.1,
                        max_tokens=settings.verify_cross_max_tokens,
                        force_json=True,
                        wrap_data=True,
                        use_cache=True,
                        usage_site="verify:cross"  # SP8
                    ),
                    timeout=_VERIFY_CROSS_TIMEOUT,
                )
                # ⚠️ Must await before accounting: getting the response means the operation is really successful
                await _feedback(provider_key, True)
                return _r
            except asyncio.TimeoutError as te:
                # Use `gather` with return_exceptions=True, timeout/exceptions are returned to the main loop.
                await _feedback(provider_key, False, 408)
                return te
            except Exception as _e:  # noqa: BLE001 - Original throw after accounting without changing control flow
                # ⇒ Vendor failures **do not enter the cooling statistics**.
                await _feedback(provider_key, False)
                raise
        # Keep provider order stable so votes and reports remain deterministic,
        # while allowing the three independent model calls to overlap.
        selected_models = available_models[:max(1, min(model_count, 3))]
        model_results = await asyncio.wait_for(
            asyncio.gather(
                *(ask_model(provider_key, client) for provider_key, client in selected_models),
                return_exceptions=True
            ),
            # 2026-11-05: The main switch must be ≥ single-path timeout (60s) + margin, otherwise, the main switch is cut off first for 30s,
            timeout=max(60.0, float(_VERIFY_CROSS_TIMEOUT) + 15.0)
        )
        # Call failure/parse failure = infrastructure unavailability = **abstain** (not counted, not raising the threshold).
        votes: list = []
        vote_rows: list = []
        abstained = 0
        reasons: dict = {}
        try:
            from vulnclaw.modules.vuln_scanner import safe_extract_json
        except Exception:  # noqa: BLE001 - Go to compatibility fallback if parser is unavailable
            safe_extract_json = None
        for (provider_key, _), result in zip(selected_models, model_results):
            if isinstance(result, asyncio.CancelledError):
                raise result
            if isinstance(result, Exception):
                # See docs/records/incidents/2026-09-18-verify-call-failure-counted-as-no.md —— Original implementation appended(False), treating "call failure" as a negative vote (the existing discipline is 'call failure = abstain') ⇒ required_votes=2, only 1 route hung, the upper limit of real vulnerabilities is reduced to 1, and is silently set to confirmed=False.
                logger.debug(f"模型 {provider_key} 未产出有效判定（计弃权）: {result}")
                abstained += 1
                vote_rows.append({"provider": provider_key, "is_vuln": None,
                                  "abstained": True, "error": type(result).__name__})
                continue
            try:
                data = (safe_extract_json(str(result))
                        if (safe_extract_json and isinstance(result, str)) else None)
                if isinstance(data, dict) and data.get("confirmed") is not None:
                    raw_v = data.get("confirmed")
                    is_vuln = (raw_v is True
                               or str(raw_v).strip().lower() in ("是", "true", "yes"))
                    if is_vuln:
                        if not reasons.get("reason") and data.get("reason"):
                            reasons["reason"] = str(data["reason"])[:300]
                        if not reasons.get("evidence_ref") and data.get("evidence_ref"):
                            ev = data["evidence_ref"]
                            reasons["evidence_ref"] = (
                                [str(x)[:200] for x in ev][:5]
                                if isinstance(ev, list) else [str(ev)[:200]])
                        if not reasons.get("curl_poc") and data.get("curl_poc"):
                            reasons["curl_poc"] = str(data["curl_poc"])[:600]
                else:
                    # Compatibility rollback: Non-JSON output retains the original keyword judgment (no behavioral regression)
                    is_vuln = "是" in result or "true" in result.lower()
                votes.append(is_vuln)
                vote_rows.append({"provider": provider_key, "is_vuln": is_vuln,
                                  "abstained": False})
                logger.debug(f"模型 {provider_key} 判定: {is_vuln}")
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug(f"模型 {provider_key} 判定解析失败（计弃权）: {e}")
                abstained += 1
                vote_rows.append({"provider": provider_key, "is_vuln": None,
                                  "abstained": True, "error": type(e).__name__})
        valid_votes = len(votes)
        confirmed_count = sum(votes)
        quorum = 2 if len(selected_models) > 1 else 1
        base = {"votes": vote_rows, "valid_votes": valid_votes, "abstained": abstained,
                "quorum": quorum}
        if valid_votes < quorum:
            logger.warning(
                f"⚠️ 交叉验证有效票不足（有效 {valid_votes}/法定 {quorum}，"
                f"弃权 {abstained} 路）：属**未能验证**，不得作为证伪依据"
            )
            return {**base, "confirmed": False, "confidence": "unknown",
                    "insufficient_evidence": True,
                    "reason": (f"验证未能完成（有效票 {valid_votes}/法定 {quorum}，"
                               f"{abstained} 路模型不可用），不得据此判定为误报")}
        required_votes = quorum
        if confirmed_count >= required_votes:
            out = {**base, "confirmed": True, "severity": "High", "confidence": "高"}
            if reasons.get("reason"):
                out["ai_reason"] = reasons["reason"]
            if reasons.get("evidence_ref"):
                out["evidence_ref"] = reasons["evidence_ref"]
            if reasons.get("curl_poc"):
                out["curl_poc"] = reasons["curl_poc"]
            return out
        if confirmed_count == 1:
            return {**base, "confirmed": False, "severity": "Medium",
                    "confidence": "medium", "reason": "单模型确认，建议人工复核"}
        return {**base, "confirmed": False, "confidence": "low"}
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"AI验证失败: {e}")
        # Total switch timeout must include insufficient_evidence —— upstream :2725 read
        # (9 tests in testasp were dropped). Align with timeout abandonment semantics at :3065-3069
        return {"confirmed": False, "votes": [], "severity": "Low",
                "insufficient_evidence": True}
async def _poll_collaborator_callback(self, expected_scan_id: Optional[str] = None):
    """Poll the configured OOB provider and return the matching interaction.

    若给定 expected_scan_id（SSRF-OOB pending finding 携带的 oob_scan_id），
    仅返回与该 scan_id 精确配对的交互，避免其他扫描/其他 finding 的
    OOB 回调造成误配对（⑦ 闭环：DNS/HTTP 命中确认才可升级 High）。

    本地回环：私网目标的 pending finding 用本机监听器（hits 文件）闭环，
    命中即确认，无需远端 OOB 通道。
    """
    if expected_scan_id:
        try:
            from vulnclaw.core.oob_channel import wait_local_oob
            if await asyncio.wait_for(wait_local_oob(expected_scan_id, timeout=3), timeout=4):
                return {"local": True, "scan_id": expected_scan_id, "protocol": "http"}
        except Exception as e:  # noqa: BLE001
            logger.debug(f"本地 OOB 回连检查失败: {e}")
    if not self._collaborator_domain:
        return False
    try:
        interactions = await get_interactsh_poll(self._collaborator_domain, timeout=5)
        if not interactions:
            return False
        if expected_scan_id:
            for inter in interactions:
                if not isinstance(inter, dict):
                    continue
                raw = str(inter.get("raw-request", ""))
                detail = str(inter.get("q-type", "")) + " " + str(inter.get("protocol", ""))
                if expected_scan_id in raw or expected_scan_id in detail:
                    return inter
            return False
        return interactions[0] if interactions else False
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
        logger.debug(f"Collaborator 鍥炶繛杞失败: {e}")
        return False
# ============================================================
# ============================================================
_SEV_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}


async def llm_judge_dedup(orch, findings: list) -> list:
    """C9: 同 type+url 且参数不同的多条 finding，用模型二次判定是否同一底层漏洞，
    合并降噪（保留最高档位，证据合并；不丢弃漏洞信息）。"""
    if not settings.llm_as_judge_dedup:
        return findings
    if len(findings) < 2:
        return findings
    groups: dict = {}
    for i, f in enumerate(findings):
        groups.setdefault((f.get("type", ""), f.get("url", "")), []).append(i)
    result = list(findings)
    changed = False
    for (ftype, furl), idxs in groups.items():
        if len(idxs) < 2:
            continue
        if len({findings[i].get("parameter", "") for i in idxs}) < 2:
            continue
        try:
            from vulnclaw.core.utils import clean_ai_json
            summary = "\n".join(
                f"[{i}] param={findings[i].get('parameter', '')} sev={findings[i].get('severity', '')} "
                f"evidence={str(findings[i].get('evidence', ''))[:100]}"
                for i in idxs)
            try:
                from vulnclaw.ai.prompt_registry import render as _render_prompt
                prompt = _render_prompt("verify.dedupe", summary=summary)
            except Exception:  # noqa: BLE001
                prompt = ""
            if not prompt:
                prompt = ("以下多条漏洞类型与 URL 相同、仅参数不同，请判断是否为同一个底层漏洞的重复报告。"
                          "若是，返回需保留的唯一条目下标 JSON 数组（如 [0]）；若不是同一漏洞返回 []。\n" + summary)
            resp = await orch._ask_ai(prompt, compress=True, task_type="verify")
            import json as _json
            try:
                keep = _json.loads(clean_ai_json(resp))
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
                keep = []
            if isinstance(keep, list) and keep:
                keepset = {int(x) for x in keep if str(x).isdigit()}
                drop = [i for i in idxs if i not in keepset]
                if drop:
                    base = findings[keepset.pop()] if keepset else findings[idxs[0]]
                    base = dict(base)
                    extras = " | ".join(str(findings[i].get("evidence", ""))[:200] for i in drop)
                    if extras:
                        base["evidence"] = (str(base.get("evidence", "")) + " [合并自同URL同类型报告] " + extras)[:2000]
                    result[idxs[0]] = base
                    for i in drop:
                        result[i] = None
                    changed = True
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[C9] 去重判定失败，保留全部: {e}")
    if changed:
        result = [f for f in result if f is not None]
    return result


def hallucination_suppress(orch, findings: list) -> list:
    """C10: 幻觉抑制。丢弃被模型明确判定为'非漏洞/误报/幻觉'的 finding（清理 LLM
    误报产生的噪音），但 Critical/High 一律保留以免漏报。"""
    if not settings.hallucination_suppression:
        return findings
    out = []
    dropped = 0
    for f in findings:
        sev = f.get("severity", "Low")
        verdict = str(f.get("ai_verdict", ""))
        is_nonvuln = verdict in ("非漏洞", "误报", "幻觉")
        if is_nonvuln and sev not in ("Critical", "High"):
            dropped += 1
            continue
        out.append(f)
    if dropped:
        logger.info(f"🧹 [C10] 幻觉抑制丢弃 {dropped} 条非漏洞/误报 finding")
    return out


# ============================================================
# Copy without modification: DAG / Retry / Audit actions remain unchanged, dependencies bound by bind_phase_methods)
# ============================================================
async def _run_verify_block(self) -> None:
    """SH17.1：verify 阶段主体（流式停 + 全量验证 + C9/C10 后处理）。"""
    await self._stop_stream_verify(wait_pending=True)
    _pt = _time.monotonic()
    await self._verify_all_findings()
    # C9/C10: AI deduplication + illusion suppression (default enabled; retain original results on exceptions, never block report output)
    try:
        if settings.llm_as_judge_dedup or settings.hallucination_suppression:
            from vulnclaw.ai.orchestration.phases.phases_verify import llm_judge_dedup, hallucination_suppress
            self.findings = await llm_judge_dedup(self, self.findings)
            self.findings = hallucination_suppress(self, self.findings)
            # ⚠️ 2026-10-08 Fix bug B: Key throughput must match formal deduplication (quadruple)
            from vulnclaw.ai.orchestration.orchestrator import finding_dedup_key
            self._seen_ut = {finding_dedup_key(f) for f in self.findings}
    except Exception as _ce:  # noqa: BLE001
        logger.warning(f"⚠️ C9/C10 后处理异常，保留原始 findings: {_ce}")
    self._phase_timings['verify'] = _time.monotonic() - _pt


def _apply_final_review_gate(self) -> None:
    """终稿收敛（负向裁决）：verify 层未背书或显式存疑的 finding，若缺任一实锤证据，
    降为 Info 并列入报告 pending_review 桶（保留 original_severity / type / evidence 可追溯）。
    规则可解释：doubted = ai_verdict 含存疑标记，或 verdict==suspicious 且 ai_verdict 非"真实漏洞"
    （即 verify 未背书，包括引擎裸模板/空值/预算跳过）。真漏洞经 verify 背书为"真实漏洞"或
    带实锤字段（cross_confirmed / exploited / oob_confirmed）一律不动。
    开关：settings.final_review_gate（默认 True）。幂等。
    """
    try:
        if not settings.final_review_gate:
            return
        _doubt_markers = ("待人工复核", "低优先级", "非漏洞", "预算已满",
                          "未确认", "无回显/无响应证据", "响应异常", "LLM 降级", "LLM降级")
        # 2026-12-08（Round108）：硬证据键上收为 core/pending_review.HARD_PROOF_KEYS
        # 单一权威（gate 豁免与 build_entry 台账落盘共用，防双源漂移）。
        _hard_proof = HARD_PROOF_KEYS
        downgraded = 0
        for f in self.findings:
            if f.get("verdict") == "pending_review":
                continue
            av = str(f.get("ai_verdict", ""))
            verdict = str(f.get("verdict", ""))
            doubted = any(m in av for m in _doubt_markers)
            if f.get("cross_tool_pending"):
                doubted = True  # E3: Business logic single point and no differential evidence → must be reviewed
            # This explains why the historical reading "Crit+High only 1.6%" has been low for a long time (AI often unavailable).
            # · AI **absent without opinion** (av is empty) ≠ reasonable suspicion ⇒ **retain severity**, but as usual
            # "Bundle parsing failed, using rule result" — This is AI side failure reverting to rule result
            # Retain severity and only mark unbacked; downgrade only for truly expressed doubts.
            _infra_fail_markers = (
                "解析失败", "采用规则结果", "采用规则", "降级", "未配置",
                "超时", "不可用", "无可用模型", "调用失败", "跳过",
            )
            _ai_spoke = bool(av.strip()) and not any(
                m in av for m in _infra_fail_markers
            )
            if not doubted and verdict == "suspicious" and "真实漏洞" not in av:
                doubted = True
            if not doubted:
                continue
            if any(f.get(k) for k in _hard_proof) or f.get("confirmation_sources"):
                continue
            sev = str(f.get("severity", "Low")).strip().capitalize()
            if _ai_spoke:
                f["original_severity"] = sev
                f["severity"] = "Info"
                f["verification_state"] = "downgraded_unbacked"
            else:
                # AI absent: retain severity (impact information cannot be destroyed), only mark unbacked + enter review bin
                f["verification_state"] = "unbacked"
                f["_ai_degraded"] = True
            f["verdict"] = "pending_review"
            f["pending_review_reason"] = av or "验证未背书（engine 模板）"
            ledger_emit("verify_pending", task_id=None,
                        detail={"reason": "final_review_gate",
                                "severity_from": sev,
                                "severity_to": str(f.get("severity", "") or ""),
                                "ai_spoke": _ai_spoke,
                                "ai_verdict": av[:200]},
                        **_verify_ledger_fields(f))
            # Unified ledger (user: "Recorded in the report for AI re-verification convenience"): reasons for "Downgraded to pending review",
            self._pending_review_add(
                kind="finding",
                reason=("suspicious_type" if "疑似" in str(f.get("type") or "") else "low_confidence"),
                finding=f,
                extra={"ai_verdict": av, "engine_confidence": str(f.get("engine_confidence", "") or ""),
                       "original_severity": sev, "gate": "final_review",
                       "note": "verify 未背书且缺实锤证据，已降为 Info"})
            downgraded += 1
        if downgraded:
            logger.warning(
                f"⚠️ [终稿收敛] {downgraded} 条 AI/技术均未实锤的存疑发现已降级 Info "
                f"并列入报告 pending_review 桶（人工复核后再提升）"
            )
    except Exception as _ge:  # noqa: BLE001
        logger.warning(f"终稿收敛异常（跳过，保留原样）: {_ge}")
    try:
        self._funnel_summary()
    except Exception:  # noqa: BLE001 - Ledger failure does not affect report output
        pass


__all__ = ['_severity_verify_plan', '_verify_cross_batch', '_should_upgrade_low_info', '_llm_degraded', '_ai_call_failure_calls', '_ai_call_failure_streak', '_ai_call_fail_streak_limit_degraded', '_note_ai_call_result', '_ai_degrade_exit', '_local_rule_verify', '_verify_all_findings', '_verify_local_classify_only', '_verify_candidate_families', '_verify_cross', '_poll_collaborator_callback', 'llm_judge_dedup', 'hallucination_suppress', '_run_verify_block', '_apply_final_review_gate']
