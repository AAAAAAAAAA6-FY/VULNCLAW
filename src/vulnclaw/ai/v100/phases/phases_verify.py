# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the v100 verify phase."""
import asyncio
import re
from typing import Any, Dict, Optional
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings
from vulnclaw.ai.core import get_llm_client
from vulnclaw.modules.vuln_scanner import get_interactsh_poll
from vulnclaw.core.exploit_verify import SafeExploit, safe_verify_vulnerability
from vulnclaw.ai.v100.evidence_pack import build_evidence_pack, _probe_summary
import time as _time
from vulnclaw.core.task_ledger import ledger_emit  # L3 账本：verify/落地边界逐事件对账（emit 永不 raise）

# ============================================================
# L3 账本辅助：finding 维度公共字段（对齐 smart_queue._ledger_task_fields 口径）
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return False
# ===== 前端组件版本 = 确定性事实（2026-10-21，jslib 修复）=====
# R16 实测：js_library_cve 引擎识别出 27 个 /static/*.js 组件（jQuery 1.7.1 /
# lodash 3.10.1 / moment 2.18.1 …），报告里 **0 条**落地。根因不在引擎（离线复现
# 20/20 命中），而在 verify 侧：组件 type 不含 sql/xss/cmdi 等关键词 ⇒
# `_technical_signal_present` 全 miss、`_local_rule_verify` 全 miss ⇒ LLM 一票
# 否决后落成「待人工复核（引擎证据充分，LLM未确认）」⇒ 终稿门压进 pending_review，
# 与 vulnerabilities 无缘。而「某 URL 上跑着 jQuery 1.7.1」是**响应体里的字符串**
# （外加文件名），属可复算的确定性事实，本就不该由 LLM 投票决定。
# 口径：库名 + 版本号 + CVE 编号三者齐备才认（缺一即视为「疑似使用」而非事实）。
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
    except Exception:  # noqa: BLE001 - 字段损坏按「没有事实」处理
        return {}
    vtype = str(vuln.get("type") or "")
    evidence = str(vuln.get("evidence") or "")
    # 类型闸门：只认组件/前端库类 finding，避免把信息泄露等泛化放行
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
    except Exception:  # noqa: BLE001 - 背书判定绝不抛
        return ""
# C 修复（2026-11-08）：反序列化证据必须能区分「注入导致」与「本来就是错误页/被动指纹」。
# WHY（真实扫描 70 条取证）：引擎 evidence 模板里 `反序列化错误` 是必然词，
# 旧关键词表对它恒命中 ⇒ 所有反序列化 finding 在 LLM 降级时都被「本地规则确认」，
# 其中包含两类与注入完全无关的形态：
#   · `参数 X 的基线响应即出现 … 反序列化错误回显`（基线本来就是错误页，注入前后一致）；
#   · `在响应/头中发现反序列化特征: …`（被动指纹，根本没发过 payload）。
# 反过来「注入 + 后出现错误回显」与盲验证实锤才是真信号。三张形态互斥，按形态判别。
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
    # ① 基线错误页 / 被动指纹：与注入无关，不得当作本地规则确认
    if any(f in ev for f in _DESER_NON_INJECTION_FORMS):
        return False
    # ② 注入后出现错误回显：真信号
    if "注入" in ev and "反序列化错误回显" in ev:
        return True
    # ③ 引擎侧硬词（盲验证实锤 / gadget 链 / 序列化异常类名）
    return any(k in evl for k in _DESER_HARD_TOKENS)

def _local_rule_verify(self, vuln: Dict) -> str:
    """LLM 降级时的本地规则验证（纯静态，0 成本）。

    优先消费引擎已产出的结构化判定标志（file_read / dir_listing /
    base64_encoded —— 这些本身就是引擎侧响应内容规则匹配的结果），
    其次按 evidence 关键词分类匹配。返回命中的规则名，未命中返回空串。
    """
    # 1) 引擎结构化标志：响应内容已在引擎侧被规则确认
    if vuln.get("dir_listing") or vuln.get("file_read") or vuln.get("base64_encoded"):
        return "engine_structured_flag"
    # 1b) 引擎实锤标志：CMD 回显 / 时间盲注 A/B 复核 / 反序列化 gadget 确认
    if vuln.get("cmd_exec") or vuln.get("time_verified") or vuln.get("deser_confirmed"):
        return "engine_hard_flag"
    vuln_type = str(vuln.get("type", ""))
    vuln_type_l = vuln_type.lower()
    evidence = str(vuln.get("evidence", ""))
    ev = evidence.lower()
    # D2①（2026-10-05 修）：否定语境下的证据关键词不得当作命中。
    # 例：evidence="未发现 sql 报错" 含 "sql" 却是"未发现"⇒ 不能判 sql_error_marker。
    # 仅作用于下方"关键词文本匹配"分支；上方引擎结构化标志（file_read/cmd_exec…）不受影响。
    _NEGATION = (
        "未发现", "未检出", "未检测到", "未出现", "未返回", "未触发", "未成功",
        "没有", "不存在", "无报错", "无错误", "无异常", "无注入", "无漏洞", "无回显",
        "no error", "no sql", "no injection", "not found", "not detected",
        "not vulnerable",
    )
    if any(n in evidence or n in ev for n in _NEGATION):
        return ""
    # 2) evidence 关键词分类匹配
    if "ldap" in vuln_type_l:
        if any(k in ev for k in (
            "ldap", "ldapexception", "invalid search filter", "active directory",
            "directory service", "opendldap", "result code", "error code",
            "edirectory", "novell", "unexpected token",
        )):
            return "ldap_error_marker"
    if "反序列化" in vuln_type or "deser" in vuln_type_l:
        # 2026-11-08 C 修复：原关键词表含 `反序列化错误`（引擎 evidence 模板必然词）
        # ⇒ 对任意反序列化 finding 恒命中，族内零区分度。改为形态判别。
        if _deser_injection_evidence(vuln):
            return "deser_error_marker"
    _nosql_local = ("nosql" in vuln_type_l) or ("mongodb" in vuln_type_l) or ("非关系" in vuln_type)
    if _nosql_local:
        if any(k in ev for k in ("mongo", "bson", "objectid", "mongodb", "redis", "neo4j",
                                 "couchdb", "invalid", "exception", "unexpected")):
            return "nosql_error_marker"
    # 2026-10-21 R19 修复：OGNL/SpEL/Struts2 表达式注入的 type 含「注入」，
    # 此前被下方通用 "注入" 分支截胡进 SQL 关键词匹配；而它的 evidence 是数学
    # 回显（不含任何 SQL 词）⇒ 规则恒不命中，LLM 降级时 finding 连带丢失。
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
        # 2026-10-23 R28：DOM 型（type 含 dom_xss）的引擎证据是「危险 sink 正则命中」，
        # evidence 形如 "检测到 DOM XSS 特征: innerHTML\s*="，不含 <script/onerror 等回显词 ⇒
        # LLM 降级时本地规则恒不命中、finding 被 bundle 预检丢弃（R28 /dom-xss 记 FN）。
        # sink 名 + 用户输入源（location.hash/search/URL/documentURI）同时出现才是可靠静态特征。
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
    # SSTI：A4 二次复核（1337*2→2674）是强甄别特征；仅单次算式时用
    # "计算结果" 语境词兜底（避免裸 "49" 数字误伤页面天然含 49 的端点）。
    if "ssti" in vuln_type_l or "模板注入" in vuln_type:
        if "2674" in ev or "1337*2" in ev or "计算结果" in ev:
            return "ssti_calc_marker"
    # 2026-10-22 R21：IDOR/越权候选（type='IDOR候选参数'，evidence=
    # '发现 ID 参数 x=y，建议进行越权测试'）无 SQL/XSS 关键词 ⇒ 本地规则恒不命中，
    # LLM 降级时连带丢失。与 _technical_signal_present 同源同因。
    _idor_local = ("idor" in vuln_type_l) or ("越权" in vuln_type)
    if _idor_local:
        if any(k in ev for k in ("idor", "越权", "未授权", "id 参数", "水平", "垂直",
                             "他人", "别的用户", "其他用户", "order_id", "orderid")):
            return "idor_candidate_marker"
    # 组件版本：证据全在响应体/文件名里，与 LLM 判断无关 ⇒ 确定性背书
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
        # 2026-10-24 实测缺陷（本接线发现，需回报路3）：match_rules 过滤条件是
        # if type_key and r.vuln_type_key and r.vuln_type_key != type_key ——
        # 当 finding 类型无法归一（_type_key 返回空串，如 missing_security_headers）时
        # **跳过类型过滤**，所有规则都参与匹配。实测 xss.dom_sink_static.v1 会误命中
        # 一个 headers 类 finding（evidence 里恰好含 innerHTML=），违反既有守卫
        # test_dom_xss_non_xss_type_not_matched。
        # 保护：类型不可归一 => 规则库不参与判定，回落原关键词分支（行为零变化）。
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
    except Exception:  # noqa: BLE001 - 规则库不得阻断验证链
        return None


def _technical_signal_present(vuln: Dict) -> bool:
    """判断 finding 是否携带引擎侧技术证据，避免被 LLM 一票否决后静默丢弃。

    命中任一即视为'有技术依据'，在 LLM 未确认时仍保留为待人工复核，
    而非直接丢弃。仅看结构化标志与 evidence 关键词，零网络成本。

    2026-10-24 路3 接线：**先查规则库**（可沉淀、可审计、可复算），
    规则库无匹配时才落到下面的关键词判据（保持旧行为，零回归风险）。
    """
    _rl = _rule_library_signal(vuln)
    if _rl is not None:
        return _rl
    if vuln.get("file_read") or vuln.get("dir_listing") or vuln.get("base64_encoded"):
        return True
    # 2026-10-21 R20：兼容 engines/base.py:355-381 annotate_chain_info 的真实写入位置 ——
    # 回显证据只写 chain_info.echo_feature / chain_info.chainable，**顶层不写**。
    # 原判据只读顶层 ⇒ XSS/报错类即使有 diff_ratio/反射证据也恒 False，
    # 在 LLM 未确认时走不到「引擎证据充分」保留分支。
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
    # 引擎侧实锤标志：CMD 回显、时间盲注 A/B 复核通过、反序列化无害 gadget/OOB 确认
    if vuln.get("cmd_exec") or vuln.get("time_verified") or vuln.get("deser_confirmed"):
        return True
    vuln_type = str(vuln.get("type", "")).lower()
    evl = str(vuln.get("evidence", "")).lower()
    # LDAP 注入：引擎报错回显（LDAPException / invalid search filter 等）即强证据，
    # 必须是 LDAP 专用判定，避免误落入下方通用"注入"分支的 SQL 关键词失配。
    if "ldap" in vuln_type:
        if any(k in evl for k in (
            "ldap", "ldapexception", "invalid search filter", "active directory",
            "directory service", "opendldap", "ldap error", "result code",
            "error code", "edirectory", "novell", "unexpected token",
        )):
            return True
    if "反序列化" in str(vuln.get("type", "")) or "deser" in vuln_type:
        # 2026-11-08 C 修复：与 _local_rule_verify 共用同一形态判据（两张表口径不得分裂）
        if _deser_injection_evidence(vuln):
            return True
    _nosql_type = "nosql" in vuln_type or "mongodb" in vuln_type or "非关系" in vuln_type
    if _nosql_type:
        # 注意：'NoSQL' 含子串 'sql'，必须优先于下方 sql 分支判定，避免落回 SQL 关键词失配
        if any(k in evl for k in (
            "mongo", "bson", "objectid", "mongodb", "redis", "neo4j", "couchdb",
            "invalid", "exception", "unexpected", "command failed",
        )):
            return True
    # 2026-10-21 R19 修复：与 _local_rule_verify 同因 —— 含「注入」的 OGNL
    # 类型必须走表达式求值判据，否则永远落回 SQL 关键词失配。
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
        # 2026-10-23 R28：DOM 型静态特征（sink 正则命中）同样属于引擎侧技术证据，
        # 见上方 _local_rule_verify 同源注释。无此分支时 /dom-xss 的
        # "XSS-DOM型(dom_xss)" 恒被判无信号 ⇒ bundle 预检丢弃 ⇒ FN。
        if "dom_xss" in vuln_type or "dom型" in str(vuln.get("type", "")):
            # 注意：detect_dom_xss 的 evidence 只带 **sink 正则**（"检测到 DOM XSS 特征: innerHTML\\s*="），
            # source（location.hash 等）在页面 JS 里而不在 evidence 里 ⇒ 单 sink 即视为技术信号。
            if any(k in evl for k in (
                "innerhtml", "outerhtml", "document.write", "document.writeln",
                "eval\\((", "eval(", "eval\\s", "insertadjacenthtml", "createelement(", "appendchild(",
                "location.hash", "location.search", "document.url", "document.documenturi",
                "document.write", "innerhtml",
            )):
                return True
    # 2026-10-22 R21：IDOR/越权候选在引擎侧只产"发现 ID 参数"的客观观察
    # （auth_idor_engines.py:126-138：type='IDOR候选参数' / is_candidate=True），
    # 其 evidence 不含任何 SQL/XSS 关键词 ⇒ 全表无分支 ⇒ 恒 False，
    # 在 verify 侧走不到「引擎证据充分」保留分支而被丢 + ai_nonvuln。
    # GT 期望 /idor 为 hard 档 ⇒ 该丢点是 FN。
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
    # 组件版本（库名+版本+CVE 均来自响应体/文件名）同样是客观技术证据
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
    except Exception as _pe:  # noqa: BLE001 - fail-closed：探测失败不升 confidence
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
    # T12：prompt 收口到统一注册表（ai/prompt_registry），带版本号与样例回归集。
    # 模板文本与内嵌原字面量逐字一致，只换引用不换内容；注册表缺失时回退兜底，
    # 绝不因注册表问题打断验证链路。
    try:
        from vulnclaw.ai.prompt_registry import render as _render_prompt
        prompt = _render_prompt("verify.cross_batch", items="\n".join(lines))
    except Exception:  # noqa: BLE001 - 注册表不可用 → 回退内嵌原文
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
            usage_site="verify:batch",  # A4.4/SP8: 成本台账按调用点记账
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
                # 2026-11-05：批量路径的 `confirmed=False + confidence=low` 表示
                # **证据不足**（见上面的裁决规则 2「无客观证据或 probe 缺失/失败 ⇒
                # confirmed=false 且 confidence=low（证据不足）」），**不是**「判定非漏洞」。
                # 原先没这个标记 ⇒ verify_one 的 `_insufficient` 判据只看
                # `insufficient_evidence` / `local_fallback` 两个键 ⇒ 批量结论全部落到
                # 「判定非漏洞」分支，被记成 dropped/verify_ai_nonvuln 并扣掉。
                # 实测（testasp 2026-11-05 02:23）：模型连续 reasoning 耗尽 + provider
                # 冷却，交叉验证只拿到 0/2 有效票，L817 已经写明「属未能验证，不得作为
                # 证伪依据」，紧接着却把 9 条记成「判定非漏洞」——同一份日志里自相矛盾。
                # 误报面不变（confirmed 仍为 False、severity/confidence 不变），
                # 只是把它们从「丢弃」改回「保守保留 + 待复核」，与 verbatim 契约一致。
                "insufficient_evidence": (not bool(item.get("confirmed")) and _conf == "low"),
            }
    return parsed or None


# ===== P0「AI 不可用」显式降级出口（2026-10-20，R12 复盘）=====
# 背景：外部 LLM 端点死透（curl 000 / Recv failure）时，verify 每次都真发请求、
# 真失败，但**调用侧没有任何计数器**把"AI 已经不可用"这件事说出来 → 端点点死时
# 5 个 finding 被验 817 次、空转 36 分钟（R12 实测读数）。本组 helper 就是补这个
# 调用侧判据。
#
# 三条口径（缺一条都会退化成旧事故）：
#   1. 只认**真实 LLM 调用失败**（网络异常 / 总超时 / 空响应 / 零有效票）；
#      静态路径（零网络往返：preset 复用 / 预算跳过 / 本地规则）**不计失败**，
#      否则"没发请求"会被误读成"AI 挂了"，把 recheck 判据带歪（见下方降级条注释）。
#   2. 必须**连续** N 次才降级（单次抖动不算），阈值 settings.verify_ai_fail_streak_limit；
#      任一路有效票落地即清零连击。
#   3. 降级时**一行明确告警 + 一条 pending_review 台账**，绝不静默；finding 一个不丢、
#      证据一条不删，只把置信度标为 low_confidence 交人工复核。
_AI_FAIL_STREAK_ATTR = "_ai_call_fail_streak"   # 失败连击计数（挂在 orchestrator 实例上）
_AI_FAIL_CALLS_ATTR = "_ai_call_fail_calls"     # 本轮真实 LLM 调用总次数（观测/测试用）
_AI_FAIL_REASON_ATTR = "_ai_call_fail_reason"   # 最近一次失败原因（日志/台账用）
_AI_DEGRADE_GAP_KEY = "_ai_unavailable_gap"     # 台账 gap 只记一次的哨兵

#: AI 通道"整体不可用"的旁路原因字段。
#: ⚠️ 2026-10-20（P0 / R12 复盘）：端点全死时 AI 从不表态，静态判据
#: （_downgrade_unconfirmed_verdict 的 no_evidence）恒真 ⇒ 若照旧写 _ai_degraded
#: ⇒ orchestrator.py:1316 `_recheck_needed` 恒真 ⇒ 同一批 finding 被反复重验
#: （事故：3660s 无报告、唯一 finding 817 次）。改记这一**不带 recheck 语义**的
#: 原因字段：orchestrator._stream_verify_batch / StreamVerifyMixin 的 recheck
#: 判据只认 `_ai_degraded` / `_verify_failed`。降级/证据/pending_review 行为不变。
_AI_DEGRADED_REASON_ATTR = "_ai_degraded_reason"


def _ai_fail_streak_limit() -> int:
    """降级阈值：连续 N 次真实 LLM 调用失败后启用降级出口（<=0 视作未配置 → 3）。"""
    try:
        n = int(settings.verify_ai_fail_streak_limit)
    except (AttributeError, TypeError, ValueError):
        n = 3   # settings 未声明/损坏时守住事故阈值，不放大请求量
    if n <= 0:
        # 与 docstring 口径一致：<=0 视作未配置 ⇒ 回事故阈值 3。
        # ⚠️ 原实现为 max(1, n)：配 0/-1（本意"关掉"）会被压成 1 ⇒ **单次抖动**
        # 就整轮降级，正是本组 helper 要防的过敏行为（2026-10-20 R12 复盘）。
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
        failed = False   # AI 明确表态（哪怕判定为"否"，链路也是通的）
        reason = ""
    elif isinstance(ai_result.get("votes"), list) and ai_result.get("votes"):
        failed = False   # 至少一路模型给出有效票 → 链路通，判定结果照常消费
        reason = ""
    else:
        reason = "零有效票（模型全超时/空响应）"
    streak = 0 if not failed else _ai_call_failure_streak(self) + 1
    for _attr, _val in ((_AI_FAIL_CALLS_ATTR, _ai_call_failure_calls(self) + 1),
                        (_AI_FAIL_STREAK_ATTR, streak)):
        try:
            setattr(self, _attr, _val)
        except Exception:  # noqa: BLE001 - 只读对象（测试桩）上留痕失败不阻断验证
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
    # ⚠️ 2026-10-20（P0 / R12 复盘）：AI 已整体不可用 ⇒ 不再写 _ai_degraded。
    # 该标记的语义是"AI 该表态却缺席，值得重验"，而端点全死时重验一万次
    # 也拿不到新证据（每轮只多等一轮超时）。改记不带 recheck 语义的原因字段，
    # 且永远写在该 finding 进静态分支之前 ⇒ 下方所有
    # _downgrade_unconfirmed_verdict 调用点据此绕过静态降级的恒真判据。
    vuln[_AI_DEGRADED_REASON_ATTR] = "ai_unavailable"
    # 第 5 处补丁（粘性 _ai_degraded）：同一 finding dict 会被批次跨轮复用，
    # 连击 1..N-1 的早期轮次里 :604-607 的健康态分支已打下 _ai_degraded，
    # 而本仓没有任何清理点（grep 不到 pop/clear）⇒ 攒到 N 轮触发本出口时该
    # 标记仍在，仍会被 orchestrator.py:1316 的 _recheck_needed 点燃，白耗
    # N-1 轮 LLM 超时（2026-10-20 事故正是这个形态，只因 Fix-3b 上界 3 兜住）。
    # AI 既已判死，重验语义作废 ⇒ 一次性摘除；_verify_failed 与终稿门
    # （phases_verify.py:2972）不经过本函数，照旧生效。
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
    # 台账每轮只记一次：finding 级条目由 finding 自己带，这里只留"本轮 AI 整体缺席"这一条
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
    except Exception:  # noqa: BLE001 - 只读探测，异常一律 fail-safe 到 False
        return False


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
    # 2026-10-22 R20 修：判据把"状态码缺失"与"无回显"并列成同权证据。
    # 但引擎几乎不写 status/http_status/status_code/http_code（_CHAIN_STATUS_KEYS
    # 四键全空，见 engines/base.py:276），而 R20 实测 4 条 finding
    # （/xss-attr、/sqli-db2）chain_info.http_status=None **但** echo_feature=True
    # 且引擎 evidence 里贴着服务端响应片段（[context=attr] ... <pre> ...）
    # ⇒ 被本判据判成"无回显/无响应证据"降级成 Info，直接造成 6 条 FN。
    # 语义修正：echo_feature 为 True 即引擎已带回显信号（强证据），
    # 状态码缺失只是引擎没顺手记账，不影响证据有效性 ⇒ 不再降级。
    # 仅当 echo_feature 明确 False 且状态码缺失时才判无证据。
    http_status = vuln.get("http_status", ci.get("http_status"))
    echo = ci.get("echo_feature")
    no_evidence = (echo is False) and (http_status in (None, "", 0))
    if no_evidence:
        vuln["ai_verdict_original"] = verdict
        vuln["ai_verdict"] = "待人工复核（无回显/无响应证据）"
        vuln["confidence"] = "中（无回显证据，待人工复核）"
        # Fix-3b：降级条 = AI 判定未被技术证据背书 ⇒ 打标记，供 StreamVerify
        # 批次判据（orchestrator._stream_verify_batch）决定是否回写 touched。
        # ⚠️ 2026-10-20（P0 / R12 复盘）：旧实现在此处**无条件**打 _ai_degraded，
        # 而本函数的判据是**纯静态**的（http_status 空 / echo_feature False →
        # 零网络往返）——它只说明"引擎没抓到回显证据"，与"AI 调用失败"是两件事。
        # 后果：orchestrator.py:1282 的
        #   _recheck_needed = any(_ai_degraded or _verify_failed)
        # 被静态降级无条件点燃；证据缺失的 finding 每轮重验都不可能有新证据
        # ⇒ 死循环（R12 实测：5 个 finding / 817 次 / 36 min 空转）。
        # 现在只在 **AI 通道仍可用** 时打 _ai_degraded（值得再验一次）；
        # AI 已整体不可用 ⇒ 改记旁路原因字段（_AI_DEGRADED_REASON_ATTR），
        # 让 orchestrator.py:1316 的 _recheck_needed 不被静态判据恒真点燃。
        # 注意**不用** _ai_call_failed 门控：预算跳过/静态复用同样没有回显
        # 证据，但那不构成"AI 缺席"，照旧打标（Fix-3b 有界重验兜底）。
        if _ai_channel_unavailable(vuln):
            vuln[_AI_DEGRADED_REASON_ATTR] = "ai_unavailable"
        else:
            vuln["_ai_degraded"] = True
        logger.info(
            f"   ⬇️ 降级误报候选: {vuln.get('type', '?')} (参数: {vuln.get('parameter', '')}) "
            f"— http_status={http_status}, echo_feature={echo}"
        )
    return vuln


#: 三候选族 → `verify_candidate_family` 的 family 取值（type 字符串**精确**匹配）。
#: 三个引擎只产"候选"就停（积压在 `_pending_verify` / `findings`），而
#: `core.exploit_verify.verify_candidate_family` 需要 family 名 ⇒ 本表是**唯一**映射源。
_CANDIDATE_FAMILY_BY_TYPE = {
    "SSRF-OOB盲打待确认(DNS/HTTP外带)": "oob_blind",
    "IDOR候选参数": "cross_identity",
    "竞争条件候选端点": "timing",
    # 2026-10-19 未授权型 IDOR 单侧证明：同走 cross_identity 族（契约内有
    # single_side_probe 专用分支：markers 命中 ⇒ confirmed；否则照旧 blocked）。
    "IDOR/BOLA-未授权访问（匿名可读，单侧证明）": "cross_identity",
}

#: 契约的自由文本 reason -> 漏斗的**可计数枚举**（core/coverage.py::CONFIRMATION_FAILURE_REASONS）。
#: 2026-10-17 主代理补：原先直接把契约 reason 文本写进漏斗 ⇒ summary 的 blocked/inconclusive
#: 桶恒空、全部落进 unknown_reasons，失去可计数性（astra 明确要求"记录每次迁移为何失败"）。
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
    # 收紧：裸"重复"会命中"未做任何重复试验" ⇒ 用具体片段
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
    # 1) state 是**硬事实**，优先判定 —— 不要把"验证器跑不起来"错记成业务原因。
    if _st == "unavailable":
        return "no_verifier"
    # 2) 仅当 state 真的落进 blocked（说明验证器跑起来了、但被前置挡住）才按关键词细分。
    #    2026-10-17 主代理修正：原先关键词先判 ⇒ "未做任何**重复**试验" 被误判成 duplicate；
    #    故关键词只在 blocked 分支内使用，且用较长的具体片段而非裸词。
    if _st == "blocked":
        _txt = str((res or {}).get("reason") or "").lower()
        for _kw, _enum in _CF_REASON_KEYWORDS:
            if _kw in _txt:
                return _enum
        return "missing_prerequisite"
    if str(verdict or "") == "inconclusive":
        return "inconclusive_evidence"
    return ""


#: 越权类候选的 type 字符串（喂 ApplicationModel 的入口口径）：与 _CANDIDATE_FAMILY_BY_TYPE
#: 同一张表反查，避免两处硬编码漂移。
_CROSS_IDENTITY_TYPES = tuple(
    _t for _t, _f in _CANDIDATE_FAMILY_BY_TYPE.items() if _f == "cross_identity"
)

#: 参数名里出现这些词根 ⇒ 该资源"归属某个身份"（归属关系**由参数名推断**，非直读）。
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
    except Exception:  # noqa: BLE001 - 脏 URL 不得中断建模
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
        if _s.isdigit() or len(_s) >= 16:  # 末段是 ID（数字/UUID/长哈希）⇒ 往上找集合段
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
        except TypeError:  # 桩对象给了非可迭代值 ⇒ 跳过该来源，不中断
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
    except Exception as _mk_exc:  # noqa: BLE001 - 模型不可得 ⇒ 空模型，不抛
        logger.debug(f"候选族验证：应用模型不可用（忽略）: {_mk_exc}")
        return _NullApplicationModel()
    try:
        # ---- ① 身份：会话管理器登记的角色（**直读** ⇒ observed）----------------
        _idents = set()
        try:
            from vulnclaw.core.auth.session_manager import get_session_manager

            _roles = [str(_r) for _r in (get_session_manager().get_roles() or [])]
        except Exception as _sm_exc:  # noqa: BLE001 - 拿不到角色不是致命错误
            logger.debug(f"候选族验证：应用模型拿不到角色（忽略）: {_sm_exc}")
            _roles = []
        for _role in _roles:
            if not _role or _role in _idents:
                continue
            model.observe("identity", _role, attrs={"role": _role}, provenance="observed",
                          note="session_manager.get_roles() 直接登记的角色")
            _idents.add(_role)

        # ---- ② 候选：URL/参数结构 ⇒ inferred；引擎直读的判定 ⇒ observed ---------
        _cands = _app_model_candidates(orch)
        _policy_keys = set()  # 已被操作员策略覆盖的 (identity, resource, operation)
        _declared_policies = set()  # 同一策略可能挂在多条候选上 ⇒ 只声明一次（依据链不重复）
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
                # 归属：user_id=2 ⇒ 资源归属 users:2 —— **由参数名推断**，故 inferred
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

        # ---- ③ 操作员策略（operator_asserted，最高权威；通配可断言"任何资源都不该访问"）----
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
            except Exception as _pol_exc:  # noqa: BLE001 - 单条策略非法只跳过
                logger.debug(f"候选族验证：策略忽略（{_pol_exc}）")
                continue
            _declared_policies.add(_pol_key)
            _policy_keys.add((_pol_ident, _pol_res, _pol_op))

        # ---- ④ 未决前提：既无观测也无策略 ⇒ 记成 unresolved **问题**（不冒充事实）----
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
    except Exception as _ab_exc:  # noqa: BLE001 - 任何构建失败 ⇒ 空模型，不抛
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
    except Exception as _mp_exc:  # noqa: BLE001 - 预测装配失败 ⇒ 当作"没有前提判定"
        logger.debug(f"候选族验证：模型预测装配失败（忽略）: {_mp_exc}")
        return None


# ============================================================
# 候选族 × 自适应动作选择（astra 第 ⑤ 步）
# ============================================================
# astra 原文："Let the reasoning agent propose the next action and its expected
# discriminating result. The orchestrator checks scope, prerequisites, side effects, and
# cost; executes; then records the result against that prediction."
# 接线口径：提动作（core.adaptive_actions.suggest_actions）→ 四道闸（validate_proposal）
# → 执行（既有契约 verify_candidate_family；**调用方式与写回一字未改**，见
# _cf_execute_candidate）→ 对照预测记账（record_outcome）。
# 本块**只替换「选谁先跑 + 是否允许跑」这一层**；不新增任何 settings。

#: 候选族 → 验证动作的预估成本（量纲 = 预估请求数，与 adaptive_actions 的默认成本同量纲）。
#: 依据各族验证形态的**相对**工作量（不是精确计数；case 可用 cost_estimate 覆盖）：
#:   oob_blind      1.0 —— 回调轮询型：payload 在引擎侧已发出，验证主要是查通道/索引
#:   cross_identity 1.5 —— 需要第二个身份的会话 + 一次对照请求
#:   timing         2.0 —— 需要多轮配对计时采样，最贵
_ADAPTIVE_COST_BY_FAMILY: Dict[str, float] = {
    "oob_blind": 1.0, "cross_identity": 1.5, "timing": 2.0,
}

#: 候选族 → 两个**互斥**分支标签（判别类动作的预测基准，可被响应/回调直接否证）。
#: 第 0 个 = 「候选成立」这一支（引擎正是据此报的候选）⇒ 它是提案的
#: expected_discriminating_result；观测到第 1 个标签 ⇒ 记账判 miss。
_ADAPTIVE_BRANCHES_BY_FAMILY: Dict[str, Any] = {
    "oob_blind": ("oob_blind:callback_observed", "oob_blind:channel_silent"),
    "cross_identity": ("cross_identity:owner_mismatch",
                       "cross_identity:authorization_enforced"),
    "timing": ("timing:reproducible_delta", "timing:noise_only"),
}

#: 候选族 → prerequisites 闸要核验的**前提名**（空串 = 该族无外部前提 ⇒ 恒满足）。
_ADAPTIVE_PREREQ_BY_FAMILY: Dict[str, str] = {
    "cross_identity": "second_identity", "oob_blind": "oob_channel", "timing": "",
}

#: 四道闸里**本层硬拦**的两道（被拦 ⇒ 该候选整体不执行）：
#:   cost          —— 预算只属于本层（契约不管预算），超支就必须停；
#:   side_effects  —— 候选族验证恒为 read，非 read 一律不执行。
#: scope / prerequisites 被拦 ⇒ 只丢弃**提案**，候选仍回落既有逐条遍历：这两项的权威判定
#: 在契约（2026-10-17 既有裁决：blocked 必须由契约给出，本函数不得提前 return；实测硬拦
#: prerequisites 会打掉 test_single_role_still_calls_verifier 的正向分支）。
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
        # 回退：按能力找第一个声明了 side_effect 的工具
        for _name, _meta in tools.items():
            if not isinstance(_meta, dict):
                continue
            if str(_meta.get("capability") or "") == str(family):
                lv = str(_meta.get("side_effect") or "").strip()
                if lv:
                    return lv
    except Exception:  # noqa: BLE001 - 读不到就退回保守值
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
    except Exception:  # noqa: BLE001 - 标识失败不能打断验证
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
    except Exception:  # noqa: BLE001 - 解析器不可用 ⇒ 如实按"无身份"处理
        return _out
    if not callable(_resolver):
        return _out
    # 用**第一条 cross_identity 候选的真实 URL** 作解析基准（含端口，阶梯要靠它拼出站地址；
    # 只给 hostname 会打到 443/80，见 identity_matrix._lad_base 的注释）。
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
    except Exception as _exc:  # noqa: BLE001 - 解析失败不得影响主流程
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
    # 形状校验：每个身份至少要能取数（session 或 request 二选一），否则不算"可用身份"。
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
    except Exception:  # noqa: BLE001 - 前提判定失败不阻断（交契约报 blocked）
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
            # 判别结果：confirmed ⇒ 领先分支（= 提案预测的那一支）；refuted ⇒ 另一支。
            _out["discriminating_result"] = str(
                _branches[0] if _verdict == "confirmed" else _branches[1])
            _out["case_closed"] = True
        if _state == "blocked":
            # 前提确实还没解开（**执行事实**，不是猜测）：解锁类动作据此判 miss。
            _out["prerequisite_resolved"] = False
        try:
            _n = int(_r.get("attempts"))
        except Exception:  # noqa: BLE001
            _n = 0
        if _n > 0:
            _out["requests_used"] = _n
    except Exception:  # noqa: BLE001 - 映射失败 ⇒ 不填（记账判 inconclusive）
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
    except Exception as _exc:  # noqa: BLE001 - 记账失败绝不影响验证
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
        # 验证器不可用是**执行事实**，不是"没有漏洞" ⇒ 绝不写 verdict。
        _f["execution_state"] = "unavailable"
        _f["candidate_verdict"] = ""
        _f["candidate_evidence"] = {}
        _f["candidate_reason"] = (
            "验证器不可用（exploit_verify.verify_candidate_family 缺失）："
            "该候选**未被验证**，不代表没有漏洞")
        stats["unavailable"] += 1
        return {"ran": False, "verdict": "", "state": "unavailable", "result": {}}
    if _fam == "oob_blind":
        # 回调来了要能归属到 case：调用前先把引擎给的 token / scan_id 登记进通道索引，
        # 否则 case_outcome() 查不到记录 ⇒ 只能判 inconclusive（延迟回调白丢）。
        try:
            from vulnclaw.core import oob_channel as _oc

            _register = getattr(_oc, "register_case", None)
            if callable(_register):
                _register(str(_f.get("payload") or _scan_id or ""),
                          case_id=_scan_id,
                          finding_id=str(_f.get("type") or ""))
        except Exception as _oc_exc:  # noqa: BLE001 - 登记失败只影响该条回调归属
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
        except Exception:  # noqa: BLE001 - 台账失败绝不影响验证
            logger.debug("suppressed (candidate family funnel pre)")
    _t0 = _time.time()
    try:
        _ctx: Dict[str, Any] = {"role_sessions": _role_sessions,
                                "scan_id": _scan_id}
        if _fam == "cross_identity":
            # 模型只供**前提判定**（"操作员策略说这个身份不该访问该资源"）。契约侧
            # 忽略未知键是安全的 ⇒ 用 context 扩展传递，**不改** verify_candidate_family
            # 的签名（该契约由 T1 负责）；结论仍由契约给，模型不写 verdict。
            _mp = _assemble_model_prediction(_app_model, _f)
            if _mp is not None:
                _ctx["model_prediction"] = _mp
                _f["app_model_prediction"] = _mp
            # 2026-10-19 单侧证明透传：finding 自带 single_side_probe 观测
            # （taskgen 单侧线产出）⇒ 原样进契约 context，verify_cross_identity
            # 据此走「匿名可读=直接证据」的 confirmed 分支；无观测则行为不变。
            if _f.get("single_side_probe"):
                _ctx["single_side_probe"] = _f["single_side_probe"]
        _res = await _vfn(_fam, url=_url, param=_param, session=_session,
                          context=_ctx)
    except Exception as _exc:  # noqa: BLE001 - 单条候选异常绝不冒泡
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
    # 写回 finding：**绝不伪造结论** —— verdict 非空才写；execution_state 独立记录
    # （blocked / unavailable 是**执行事实**，不等于"验过了但判不了"）。
    if _verdict:
        _prev = str(_f.get("verdict") or "")
        if _prev and _prev != _verdict:
            _f["verdict_prev"] = _prev  # 保留既有分级，便于报告/复核回溯
    # 2026-10-17 主代理裁决（R 上报的语义溢出）：契约 verdict 域是
    # {confirmed,refuted,inconclusive}，而 finding["verdict"] 是 orchestrator 的
    # {confirm,likely,suspicious} 域 —— **两者不同轴**。且 _classify_finding_verdict
    # 首行是粘性的（finding.get("verdict") 直接返回），dedupe._VERDICT_RANK
    # 也认不出 "confirmed"（≠ "confirm"，会掉到最低档）。
    # ⇒ 候选族结论只写 candidate_verdict，主 verdict 域由既有分级逻辑独占。
    _f["candidate_verdict"] = _verdict
    _f["execution_state"] = _state
    _f["candidate_evidence"] = _res.get("evidence")
    _f["candidate_reason"] = _res.get("reason")
    if _record is not None:
        try:
            # 2026-10-19 漏斗终态修正：契约 verdict=='confirmed'（execution_state 仍为
            # 'attempted'，两轴不同）时，漏斗终态记 **'confirmed'** —— 否则 confirmed
            # 判决永远到不了 CONFIRMATION_TERMINAL_STATES，conversion 恒 0（单侧证明
            # 线暴露的死结）。refuted/blocked/inconclusive 记账语义不变。
            _funnel_to = "confirmed" if _verdict == "confirmed" else _state
            _record(_case_id, "attempted", _funnel_to,
                    # 2026-10-17 主代理修正：传**可计数枚举**（见 _cf_funnel_reason），
                    # 自由文本仍留在 finding["candidate_reason"] 供人读。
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
        except Exception:  # noqa: BLE001 - 契约不可得 ⇒ 由执行体记 unavailable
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
        # 解释性明细（非契约键；供报告定位「被哪道闸拦 / 哪条没提案」）
        "gated_by": {}, "not_executed_by": {}, "unmatched": 0,
        "executed_unproposed": 0, "executed_by_adaptive": 0,
        "soft_blocked_fallback": 0,
        "budget_remaining": budget_remaining,
    }
    if not _pairs:
        return _out

    # ① 提动作：三类简单策略（无 ML），按 **增益/成本降序**（suggest_actions 内部排序）。
    #    这一段**不执行任何东西** ⇒ 抛异常时调用方回落零副作用。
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

    # ② 过闸 → ③ 执行 → ④ 对照预测记账（**按提案顺序** = 增益/成本降序）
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
            # 候选族验证恒为只读动作：**不允许破坏性**（第三道闸的输入写死 read）
            # 2026-10-25：从治理目录读（原写死 read ⇒ side_effect 字段成死配置）。
            side_effect_level=_tool_side_effect_level(_fam),
            budget_remaining=_budget)
        _ok = bool(isinstance(_gate, dict) and _gate.get("ok"))
        if not _ok:
            _by = (str(_gate.get("blocked_by") or "unknown")
                   if isinstance(_gate, dict) else "unknown")
            _out["gated"] += 1
            _out["gated_by"][_by] = _out["gated_by"].get(_by, 0) + 1
            # 被拦的**提案**如实记 not_executed（adaptive_actions 的显式一档：闸拦下没有
            # 观测 ⇒ 不能算 miss，否则「闸拦得多」会被误读成「预测得差」）。
            _adaptive_record(_aa, _prop, {"executed": False}, _out)
            if _by in _ADAPTIVE_HARD_GATES:
                logger.debug(
                    "候选族自适应：提案被「%s」闸拦下 ⇒ 该候选本轮不执行"
                    "（family=%s url=%s action=%s）",
                    _by, _fam, _url, getattr(_prop, "action_id", ""))
                continue
            # 软拦（scope / prerequisites）：这两项的权威判定在**契约**（2026-10-17 既有裁决：
            # 「未测」这个事实必须由契约记 blocked，本函数不得提前 return）⇒ 丢弃提案、**就地
            # 回落既有保守验证**；执行位置仍保持在提案顺序上 ⇒ 既有桶序不漂移。
            _out["soft_blocked_fallback"] += 1
            logger.debug(
                "候选族自适应：提案被「%s」闸拦下 ⇒ 丢弃提案、就地回落既有保守验证"
                "（family=%s url=%s action=%s）",
                _by, _fam, _url, getattr(_prop, "action_id", ""))
        else:
            _out["executed_by_adaptive"] += 1

        # ③ 执行：既有契约（**同一段执行体**，见 _cf_execute_candidate）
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
            # ④ 对照预测记账：**拿不到的字段一律不填** ⇒ record_outcome 判 inconclusive
            _adaptive_record(_aa, _prop,
                             _adaptive_actual_result(_fam, _res.get("result")) if _ran
                             else {"executed": False},
                             _out)

    # 未被提案覆盖 / 被软拦的候选：回落既有逐条遍历（**原桶序**）⇒ 零回归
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
        # 持久应用模型（越权族前提判定）：T2 报告消费这两个计数
        "app_model_facts": 0, "app_model_unresolved": 0,
    }
    # 纪律 1：总开关为假 ⇒ **零副作用**（不建去重集合、不碰 session / OOB 通道 / 台账）。
    if not bool(settings.candidate_family_verification):
        stats["disabled"] = True
        return stats

    # ---- 候选收集：两处来源都要扫（收尾待验证队列 + 已入库 findings）------------
    bucket = []
    for _src in (getattr(self, "_pending_verify", None) or [],
                 getattr(self, "findings", None) or []):
        try:
            _items = list(_src)
        except TypeError:  # 桩对象给了非可迭代值 ⇒ 跳过该来源，不中断
            continue
        for _f in _items:
            if not isinstance(_f, dict):
                continue
            _fam = _CANDIDATE_FAMILY_BY_TYPE.get(str(_f.get("type") or ""))
            if not _fam:
                continue
            # 显式 is_candidate=False ⇒ 引擎已判定"本族判据不可达"（如 IDOR 参数存在
            # 但基线响应零身份/隐私标记）⇒ 只保留在 findings 里作线索，不占确认漏斗
            # 的 candidates/attempted 分母（2026-10-20：8090 实测 25/25 幻影候选
            # 匿名读零标记，175/182 attempt 恒 blocked）。
            if _f.get("is_candidate") is False:
                continue
            bucket.append((_f, _fam))
    stats["candidates"] = len(bucket)
    if not bucket:
        return stats

    # ---- 纪律 2：跨轮去重集合（实例属性，惰性创建，跨轮保留）-------------------
    _seen = getattr(self, "_cf_verified_keys", None)
    if not isinstance(_seen, set):
        _seen = set()
        try:
            self._cf_verified_keys = _seen
        except Exception:  # noqa: BLE001 - 桩对象只读 ⇒ 退化为本轮去重
            logger.debug("suppressed (candidate family dedupe attr)")

    # ---- 身份：cross_identity 的**前提是第二个身份**（M 指出的缺口）------------
    _session = getattr(self, "session", None)
    _role_sessions = []
    # 持久应用模型：越权族的**前提判定**来源（构建失败 ⇒ 空模型，见 _NullApplicationModel）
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
        except Exception as _sm_exc:  # noqa: BLE001 - 拿不到角色不是致命错误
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
            # 2026-10-20 接线修正（确认漏斗 93-96% 卡 missing_prerequisite 的主因）：
            # 原实现只读 get_roles()，**从不调用** core/exploit_verify.resolve_dual_identities
            # —— 那是本仓唯一的身份解析收口（内含 IdentityMatrix.ensure_second_identity 的
            # L1-L5 阶梯与匿名兜底，并把 role 绑成 {label, session|request}）。实测（8090，
            # session_manager 角色表为空）：本函数传 0 个身份 → 契约回"多身份不可得（0 个）"，
            # 耗时 1e-4 s（零出站）⇒ 175/182 attempt 全 blocked，而同一时刻 idor_dual_session
            # 线对同一 URL 能给 confirmed。边界：解析器自身 fail-closed（拿不到成对可信凭据
            # 就返回空 identities），此处只把既有解析结果接进来 —— 不改判据、不猜身份。
            try:
                _resolved = await _resolve_cf_identities(_session, bucket)
                if len(_resolved) > len(_role_sessions):
                    _role_sessions = list(_resolved)
            except Exception as _rs_exc:  # noqa: BLE001 - 解析失败按"无身份"如实处理
                logger.debug(f"候选族验证：身份解析失败（忽略）: {_rs_exc}")
        if len(_role_sessions) < 2:
            # **不提前 return**：交给契约自己返回 blocked —— "未测"这个事实必须被记录，
            # blocked（执行前提缺失）与 inconclusive（验过但判不了）必须分开。
            logger.info("🧬 [候选族验证] IDOR 候选存在但可用身份 <2 ⇒ 交由契约报 blocked")

    # ---- 验证器：间接取用 + 优雅降级（缺失 ⇒ execution_state=unavailable）------
    try:
        from vulnclaw.core import exploit_verify as _ev

        _vfn = getattr(_ev, "verify_candidate_family", None)
    except Exception as _imp_exc:  # noqa: BLE001 - 导入失败一律降级，不拦主流程
        logger.debug(f"候选族验证：验证器不可导入（忽略）: {_imp_exc}")
        _vfn = None
    if not callable(_vfn):
        _vfn = None

    # ---- 待验证清单（去重预扫）：与既有逐条遍历**同序**，只是把执行挪到后面 ----
    _runnable: list = []
    for _f, _fam in bucket:
        _url = str(_f.get("url") or "")
        _param = str(_f.get("parameter") or "")
        _key = (_url, _param, _fam)
        if _key in _seen:
            stats["deduped"] += 1
            continue
        _f["candidate_family"] = _fam
        # 去重键**在调用前**登记：无论成功 / 异常，同一 (url, param, family) 只验一次。
        try:
            _seen.add(_key)
        except Exception:  # noqa: BLE001
            logger.debug("suppressed (candidate family dedupe add)")
        _runnable.append((_f, _fam))

    # ---- 执行：自适应提动作（astra ⑤）优先；任何异常 ⇒ 回落既有逐条遍历（零回归）----
    # 2026-10-17 T1：新增层，**只替换「选谁先跑 + 是否允许跑」**；契约调用与 finding 写回
    # 全是既有代码（_cf_execute_candidate = 原文搬出的同一段）。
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
        except Exception as _ad_exc:  # noqa: BLE001 - 自适应接线绝不影响既有行为
            logger.debug(f"候选族自适应动作选择失败（回落既有逐条遍历）: {_ad_exc}")
            _adaptive_stats = None
    if _adaptive_stats is None:
        stats["adaptive"] = {"fallback": True}
        for _f, _fam in _runnable:
            await _cf_execute_candidate(_f, _fam, vfn=_vfn, session=_session,
                                        stats=stats, role_sessions=_role_sessions,
                                        app_model=_app_model)
    return stats


async def _verify_all_findings(self):
    # 2026-10-17 主代理裁决（R 上报的早退盲区）：本函数有**两处提前 return**
    # （无待验证漏洞 / pending 全被 stream-verify 吃掉），而候选族收口点在函数**尾部**
    # ⇒ 候选只存在于 self.findings 时尾部走不到。故在开头镜像一次；
    # self._cf_verified_keys 去重集合保证二次调用零重复劳动。
    try:
        _cf_head = await _verify_candidate_families(self)
        if _cf_head.get("candidates"):
            logger.info(f"🧬 [候选族验证·入口] {_cf_head}")
    except Exception as _cf_h_exc:  # noqa: BLE001 - 候选族验证绝不影响主验证流程
        logger.debug(f"候选族验证（入口）失败（忽略）: {_cf_h_exc}")
    # 流水线验证去重：stream-verify 已处理过的条目不再重复跑 cross-validation。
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
    # 限制待验证列表大小
    if len(pending_snapshot) > self._max_pending_verify:
        logger.warning(f"⚠️ 待验证列表超过限制：({self._max_pending_verify})，截断至 {self._max_pending_verify}")
        pending_snapshot = pending_snapshot[-self._max_pending_verify:]
    if not pending_snapshot:
        # 2026-… Fix-1: 收尾验证空转必须留痕（历史上这里裸 return，
        # 导致 verify 阶段恒 0.00Xs 却毫无日志）。
        _tk_len = len(touched_keys) if touched_keys is not None else 0
        if skipped_stream_dupes:
            logger.warning(
                "⚠️ [StreamVerify] 收尾验证队列为空：%s 条待验证条目全被 touched 跳过"
                "（touched=%s，跳过=%s）⇒ 收尾验证实际空转，交叉验证未执行",
                original_total,
                _tk_len,
                skipped_stream_dupes,
            )
            # 2026-11-05 FIX_2：这里原来记三笔**全是错方向**的账 ——
            #   engine_hits += N        ：引擎命中哪会因为"收尾不必重验"而变多（虚增）
            #   queued_for_verify -= N  ：入队量是历史累计，不该被回调成负数
            #   dropped/stream_pre_verified_wasted += N：这些条目**已经验证过了**，
            #                             不是丢弃；记成 dropped 会让"命中 - 入库"的
            #                             缺口凭空变大，排查时误判为又丢了 N 条。
            # 真实语义只是一件事：流式阶段已经验过、收尾跳过 N 条。给独立计数，
            # 不再动 engine_hits / queued_for_verify / dropped 任何一个。
            self._funnel_bump("stream_verified", skipped_stream_dupes)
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
    # 2026-11-05：`verified_count` 的真实语义是「**处理完**了几条」—— 它在 9 个分支里
    # 都 `+= 1`（组件版本确认 / bundle 保留 / 证据足够保留 / 实锤确认 / SQL 规则兜底 /
    # 证据不足保留 / 验证异常兜底 / 预筛规则命中 …）。但总结日志打的是
    # `Cross verification complete: {verified_count}/{total} confirmed` ——
    # 读起来像「确认了 N 条」。实测 testasp 2026-11-05 03:42：
    # `11/11 confirmed` 而终稿 `High: 4`、报告里 `verdict=confirm` 只有几条，
    # 那 11 里大部分是「证据不足，保守保留待复核」。**数字对得上，文案在说谎。**
    # 所以另起一个只统计**真确认**的计数器（打 `verify_passed` 的那三处），
    # 总结行保留原格式（N/M confirmed）以免打断既有的 `_summary()` 正则断言，
    # 另外追加一行把两个数都说清。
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
            # 组件版本 = 确定性事实：不花 LLM 预算，也不受低优先级预算截断
            # （否则 React/Vue/underscore 这类 Low 档组件全被 skip_low 吞掉）。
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
    verify_items = [
        (idx, vuln) for idx, (action, vuln) in enumerate(verification_plan)
        if action == "verify"
    ]
    # A4.4: 成本分层路由——便宜 filter 模型先批量粗筛，verify 大模型只验证放行候选；
    # 同时挂 verify 档调用次数预算门，超门后剩余候选全部走本地规则/技术验证（0 LLM 成本）。
    gate = None
    prescreen_local: list = []
    prescreen_total = len(verify_items)
    if settings.filter_first_verify and verify_items:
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
    # ===== E 方案: 交叉验证层（开源工具对照）=====
    if settings.cross_check_enabled and verify_items:
        try:
            from vulnclaw.modules.vuln_scanner.cross_verify import cross_check_findings
            _checked = await cross_check_findings([v for _, v in verify_items])
            if _checked:
                logger.info(f"🧬[交叉验证层] 完成 {_checked} 条开源工具对照")
        except Exception as _cross_exc:  # 对照失败绝不影响主流程  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"[E 交叉验证层] 异常（忽略）: {_cross_exc}")
    verification_semaphore = self._concurrency_semaphore
    async def verify_one(vuln, preset_ai_result=None):
        async with verification_semaphore:
            severity = vuln.get("severity", "Low")
            # P0-④: 传入 vuln，让带客观技术证据的 finding 也拿到完整验证深度。
            plan = self._severity_verify_plan(severity, vuln)
            logger.info(
                f"   [验证计划] 漏洞类型: {vuln.get('type', '未知')}，严重程度: {severity} → "
                f"{plan['n_models']}模型 + "
                f"{'HTTP' if plan['do_http_verify'] else '无HTTP'} + "
                f"{'Exploit' if plan['do_exploit'] else '无Exploit'}"
            )
            llm_degraded = self._llm_degraded()
            budget_exhausted = False  # A4.4: verify 档预算门状态（仅预算分支置 True）
            if preset_ai_result is not None:
                # 优化7: 复用同 (url, param) 组的批量 AI 判定，省去一次独立调用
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
                # L3 账本：QPS 静态降级 ⇒ 模型投票未执行，验证未完成（emit 永不 raise，零控制流影响）
                ledger_emit("verify_pending", task_id=None,
                            detail={"reason": "ai_unavailable",
                                    "degrade_exit": False},
                            **_verify_ledger_fields(vuln))
            elif gate is not None and not gate.consume():
                # A4.4: verify 档调用次数超预算 → 本地规则/技术验证兜底（0 LLM 成本）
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
                # P0（2026-10-20，R12 复盘）：唯一真实 LLM 调用点。
                # _verify_cross 内部已吞异常（:2438-2440 兜底 return），所以失败判据必须
                # **同时**看异常和返回体，二者都汇进同一个"连续失败"计数器。
                _ai_exc: Optional[BaseException] = None
                try:
                    ai_result = await self._verify_cross(
                        vuln,
                        model_count=plan["n_models"],
                        preferred_model=plan.get("model"),
                    )
                except Exception as _exc:  # noqa: BLE001 - _verify_cross 理论已吞，此处兜底
                    _ai_exc = _exc
                    ai_result = {"confirmed": False, "votes": [], "severity": "Low"}
                _ai_failed = _note_ai_call_result(self, ai_result, _ai_exc)
                if _ai_failed and _ai_call_fail_streak_limit_degraded(self):
                    # 连续 N 次真实 LLM 调用失败 → **本轮 AI 整体不可用**：显式降级出口。
                    # 出口返回 True ⇒ 点亮下方技术验证块与本地规则兜底（静态降级判定）；
                    # 后续 finding 也逐条在此出口退出，不再等满模型超时空转。
                    llm_degraded = _ai_degrade_exit(self, vuln)
                    ledger_emit("verify_pending", task_id=None,
                                detail={"reason": "ai_unavailable",
                                        "degrade_exit": True},
                                **_verify_ledger_fields(vuln))
                else:
                    vuln["_ai_call_failed"] = bool(_ai_failed)

            # 降级时无条件做技术验证（HTTP 状态/响应差异/回显检测不依赖 LLM），
            # 正常路径仍按 severity 计划决定。
            if plan["do_http_verify"] or llm_degraded or budget_exhausted:
                # 自动成长-供给端消费（2026-09-15）：finding 无 payload 时，
                # 用账本推荐的历史有效载荷补位再技术验证（默认关零影响，失败静默）。
                # 仅补复制出的验证用 payload，不改 finding 原始字段。
                _verify_vuln = vuln
                if not str(vuln.get("payload", "") or "").strip():
                    try:
                        # 教训库优先（读取点①）：同目标同类型的历史教训比全局账本
                        # 更贴近本次误报形态；命中不到再回落账本推荐。
                        # 只写复制出的 _verify_vuln，不改 finding 原始字段，
                        # 更不碰 verdict / severity / confidence。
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
                    # ⑦ 闭环：用 pending finding 携带的 oob_scan_id 精确配对 Interactsh 回调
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
            # 技术验证未确认 → 本地规则兜底（引擎结构化标志 / evidence 关键词）
            if (llm_degraded or budget_exhausted) and not ai_result.get("confirmed"):
                rule_hit = self._local_rule_verify(vuln)
                if rule_hit:
                    ai_result["confirmed"] = True
                    ai_result["confidence"] = "medium"
                    ai_result["verification_method"] = f"local_rule:{rule_hit}"
                    # 生产者侧契约（2026-10-19）：确认结论必须**同时**落到 finding 上。
                    # 只写 ai_result["verification_method"] 时，路由链后面的终稿闸门
                    # (_apply_final_review_gate, :2605) 与 _classify_finding_verdict
                    # (orchestrator.py:1300) 只看 finding["ai_verdict"] 里的"真实漏洞"
                    # 字面量，看不见 ai_result 这个局部返回值 ⇒ 同一个"引擎证据自洽"
                    # 判定在主链被判"未背书"压回 pending_review，而在 A4.4 粗筛路径
                    # (:1959 写了同一字面量) 算背书：两条路径对同一事实两种记账。
                    # 此处对齐 :1959，不改任何判据/阈值，只补齐缺失的记账。
                    vuln["ai_verdict"] = f"真实漏洞（本地规则确认：{rule_hit}）"
                    logger.info(f"   [本地兜底] 规则命中 ({rule_hit}): {vuln.get('type', '未知')}")
            # T11 回流写端（2026-09-16）：把单条 AI 验证裁决结构化落回经验账本。
            # 默认关（enable_growth_feedback=False）零影响；失败静默。
            # 覆盖"单条裁决 + 批量复用（preset_ai_result）"两条路径——二者都会在此收敛。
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
            except Exception:  # noqa: BLE001 - 回流失败绝不影响验证主流程
                pass
            # 确认结论写回 finding（2026-10-21 修复：verify 阶段真正的系统性断点）。
            # 在此之前，confirm 分支只改 ai_result / severity / confidence 并调用
            # self._add_finding(...)，从未写 finding["ai_verdict"]。而路由链下游的
            # _apply_final_review_gate 与 orchestrator._classify_finding_verdict 只读
            # finding["ai_verdict"]：scan 阶段 Bundle 预检写给 finding 的"非漏洞"/
            # "Bundle解析失败，采用规则结果"模板因此被当成最终裁决，LLM/技术验证已确认的
            # finding 也照旧命中 _doubt_markers ⇒ 全部降级进 pending_review（实测恒 100%，
            # 主因 reason 恒为 low_confidence）。此处与 phases_verify.py:2037 / :2323 同一
            # 生产者契约对齐：确认结论必须同时落在 finding 上。
            # 只补记账、不改判据：不确认时不写（降级/跳过/预算分支各有自己的 verdict）。
            # 已有更强结论（本地规则命中 / 技术验证已写"真实漏洞"）时不覆盖。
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
    # A 方案步骤2/3: 断言前置——组装证据包、并发 probe，客观信号落回 finding。
    # 必须在 batch 分组（下方 _verify_cross_batch 调用）之前执行，否则 batch prompt 吃不到。
    if settings.verify_evidence_pack or settings.verify_probe_before_ai:
        for _pv in verify_items:
            _pv[1]["evidence_pack"] = build_evidence_pack(_pv[1], None)
        if settings.verify_probe_before_ai and not self._llm_degraded():
            await asyncio.gather(
                # 调度审计L：显式以模块函数形态调用并传入 self/vuln。
                # 经 bind_phase_methods 绑定后 self._probe_before_ai(v) 偶发把 v 当作
                # self（vuln 缺失）→ "missing 1 required positional argument: 'vuln'"
                # → 整批验证丢失（真扫实证：StreamVerify 批次 #19）。
                *(_probe_before_ai(self, v) for _, v in verify_items),
                return_exceptions=True,
            )
            for _pv in verify_items:
                _pv[1]["evidence_pack"] = build_evidence_pack(_pv[1], _pv[1].get("probe"))
    for idx, vuln in verify_items:
        vuln_type = vuln.get('type', '未知')
        vuln_param = vuln.get('parameter', '')
        logger.info(f"   🔄 验证 {idx + 1}/{total}: {vuln_type} (参数: {vuln_param})")
    # 优化7: 同 (url, param) 的 findings 先做一次批量 AI 判定，其余条目复用结果
    preset_ai: Dict[int, Dict] = {}
    batch_groups = 0
    batch_items = 0
    if settings.verify_batch_ai and len(verify_items) > 1:
        groups: Dict[tuple, list] = {}
        for _, vuln in verify_items:
            gkey = (
                vuln.get('url', ''),
                vuln.get('parameter', '') or vuln.get('param', ''),
            )
            groups.setdefault(gkey, []).append(vuln)
        for members in groups.values():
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
                gate.consume()  # A4.4: 批量粗判消耗 1 次 verify 档调用额度
            batch_groups += 1
            for i, member in enumerate(members):
                if i in batch:
                    preset_ai[id(member)] = batch[i]
                    batch_items += 1
        if batch_groups:
            logger.info(
                f"🤖 [批量AI] {batch_groups} 组同 (url,param) findings 合并判定，"
                f"覆盖 {batch_items} 条，节省 {batch_items - batch_groups} 次 AI 调用"
            )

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
            # L3 账本：组件版本 = 确定性事实验证通过（emit 永不 raise，零控制流影响）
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
                # 2026-09-21：此处原为 `logger.debug`（默认不可见）⇒ 真扫里"引擎命中了、
                # 报告里没有"完全查不到原因。改为 INFO + 计入命中漏斗账本。
                # 2026-10-22 R20 修：一票否决改成"带证据才保留"。旧逻辑只要 LLM
                # 判非漏洞就 continue 丢弃；R20 实测 LLM 全程熔断（glm-5.3-flash
                # finish_reason=length 返空、zhipu/阿里云交替冷却），bundle 预检判据
                # 在这种状态下不可信 ⇒ 4 条"反序列化注入-基线错误回显"+8 条"文件上传端点发现"
                # 被丢（直接对应 R20 的 12 条 FN 中 4 条 /deser*）。现在：
                # · 有引擎技术信号（_technical_signal_present）⇒ 保留待人工复核并登记
                #   verify_unconfirmed 台账（与下方 verify 分支同口径）；
                # · 无任何技术信号 ⇒ 才按误报丢弃，并登记 ai_nonvuln 台账。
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
                    except Exception:  # noqa: BLE001,S110 - 台账失败不得影响保留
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
                except Exception:  # noqa: BLE001,S110 - 台账失败不得影响丢弃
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
        # 修复（批次失败: 0 / SQLi 漏检根因）：A4.4 粗筛拦截后 verify_items 被删减，
        # 此循环基于完整 verification_plan 遍历，被拦截 idx 在 result_by_index 中缺失
        # -> KeyError(0) 击穿整批验证（日志: "批次 #N 失败: 0"），该批 finding 全部丢失。
        # 被拦截条目已在下方 prescreen_local 循环复核，这里跳过即可。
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
            # B 修复（2026-11-08）：区分「AI/技术验证确认」与「LLM 降级时的本地关键词兜底」。
            # WHY：本地兜底（:2336-2351）把 ai_result["confirmed"] 置 True，随后 confirm 分支
            # 无差别写 severity=High / confidence=高 并计 confirmed_count ⇒ 纯文本关键词命中
            # 被记账成「AI 交叉验证确认的真漏洞」。真实扫描 70 条里这一类是假阳性放大器之一。
            _verif_method = str(ai_result.get("verification_method") or "")
            _local_rule_backed = _verif_method.startswith("local_rule:")
            if ai_confirmed:
                # 安全验证（仅对比响应，不提取数据）
                _differential_demoted = False
                try:
                    plan = self._severity_verify_plan(vuln.get("severity", "Low"), vuln)
                    if plan["do_exploit"]:
                        _t0 = _time.perf_counter()
                        exploit_result = await SafeExploit.auto_exploit(vuln, self.session)
                        # 三变体差分压制假阳：差分**明确否证**时降级为 suspected（不删除，
                        # 保留人工复核价值）。`method` 守卫是承重墙——「差分没跑成」
                        # （unsupported/error/fetch_failed）绝不许降级，否则一次网络
                        # 抖动就把真发现降级。差分通过则照常记为已利用。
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
                            # 2026-10-17 桥1（T1 留的下一跳）：差分证据随 finding 落库，
                            # 与实锤分支**同型拷贝**。**两条 _add_finding 路径都要覆盖**：
                            # 差分**降级**的 finding 才是最需要「为何降级」证据的那些
                            # （只有结论、没有基线/载荷/无效三变体对照 ⇒ 复核者无法独立否证）。
                            # 键缺失 ⇒ 不写空 dict，保持「没有证据就不留字段」的诚实语义。
                            if exploit_result.get("baseline_comparison"):
                                vuln["baseline_comparison"] = exploit_result.get("baseline_comparison")
                            # 2026-10-17 修（T5，报告计数/日志可信度）：差分降级 = **未确证** ⇒
                            # 等级/置信度必须在**落库前**一次定死（本分支随后 continue，不再落到下方
                            # 通用「确认即置高」块，那个 _differential_demoted 分支自此只剩异常兜底
                            # 可达）；votes 同口径带全 ⇒ 落库内容与修复前**逐字一致**
                            # （修复前两次 _add_finding 用的是同一个 dict，最终状态相同），差别只在
                            # 落库次数 / verified_count / 日志（这次要修的就是后者）。
                            vuln["severity"] = "Medium"
                            vuln["confidence"] = "中（差分级疑似，待人工复核）"
                            vuln["votes"] = ai_result.get("votes", [])
                            self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                            ledger_emit("landed", task_id=None, kind="verify",
                                        verdict="differential_demoted", **_verify_ledger_fields(vuln))
                            # 承重墙：**必须 continue**。此前缺这段控制流 ⇒ 落库后继续落到下方通用
                            # 「已确认」块（self._add_finding + verified_count += 1 + 「✅ 确认漏洞」日志）：
                            # 同一条降级 finding 二次走 _add_finding、计数 +2，实测总结日志出现不可能值
                            # "Cross verification complete: 2/1 confirmed"，且降级 finding 被打上「已确认」。
                            # 降级 ⇒ 不计入 confirmed 计数、不打确认日志，只保留上面那条 ⚠️ 降级日志
                            # （真人复核入口）即止。
                            continue
                        elif exploit_result.get("exploitable"):
                            vuln["exploited"] = True
                            vuln["exploit_method"] = exploit_result.get("method")
                            vuln["exploit_evidence"] = exploit_result.get("evidence")
                            # 2026-10-17 桥1（T1 留的下一跳）：三变体差分证据随 finding 落库。
                            # 与上方降级分支**同型拷贝**（两条 _add_finding 路径都必须带：
                            # 差分降级的 finding 才是最需要证据的那些）。键缺失 ⇒ 不写空 dict，
                            # 保持「没有证据就不留字段」的诚实语义。
                            if exploit_result.get("baseline_comparison"):
                                vuln["baseline_comparison"] = exploit_result.get("baseline_comparison")
                            # G 组: 标准 reproduction/verification 字段落回（与
                            # apply_evidence_schema 五档同口径——exploited 信号已使
                            # reproduced/verified=True）。仅实锤时写入，绝不填假数据。
                            vuln["reproduced"] = True
                            vuln["repro_evidence"] = str(exploit_result.get("evidence") or "")
                            vuln["repro_command"] = str(vuln.get("curl_command") or "")
                            vuln["repro_result"] = str(exploit_result.get("method") or "")
                            vuln["verify_elapsed_ms"] = int((_time.perf_counter() - _t0) * 1000)
                            # P2-2: OOB 回调确认是强证据，confidence 置 100
                            if exploit_result.get("confidence") == 100:
                                vuln["confidence"] = 100
                except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.debug(f"安全验证异常: {e}")
                # 差分降级的 finding 不得被下面「确认即置高」的通用落库覆盖
                # （否则差分白跑，假阳照样以「高置信」进报告）。
                # 2026-10-17（T5）：正常路径已在上面降级分支 continue ⇒ 这里只剩「降级分支落库抛异常」的兜底可达。
                if _differential_demoted:
                    vuln["severity"] = "Medium"
                    vuln["confidence"] = "中（差分级疑似，待人工复核）"
                elif _local_rule_backed:
                    # 本地规则只证明「证据文本自洽」，不证明可利用 ⇒ 保留引擎原 severity
                    # （不在此处凭关键词抬档），置信度标待人工复核，且不计入 confirmed_count。
                    vuln["severity"] = vuln.get("severity", "Medium") or "Medium"
                    vuln["confidence"] = "中（本地规则背书，待人工复核）"
                else:
                    vuln["severity"] = ai_result.get("severity", "High") if ai_confirmed else "High"
                    vuln["confidence"] = "高"
                vuln["votes"] = ai_result.get("votes", [])
                self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                # L3 账本：模型投票/技术验证任一背书 ⇒ 验证通过
                # （emit 永不 raise，零控制流影响）
                ledger_emit("verify_passed", task_id=None,
                            detail={"confirmed": bool(ai_confirmed)},
                            **_verify_ledger_fields(vuln))
                ledger_emit("landed", task_id=None, kind="verify",
                            verdict="ai_confirmed", **_verify_ledger_fields(vuln))
                verified_count += 1
                # 只有这一支是真确认（`verify_passed` 账本同源）。其余 8 处
                # `verified_count += 1` 都是「处理完但未确认」，不得进这个计数。
                # 守卫 test_severity_verdict_split_guard 要求这行字面量存在（差分降级不得计数）；
                # 本地规则背书同样不计入真确认，故在其内部再判一层，不动外层字面量。
                if not _differential_demoted:
                    if not _local_rule_backed:
                        confirmed_count += 1
                logger.info(f"   ✅ 确认漏洞： {vuln_type} (参数： {vuln_param})")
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
                    # 防御性保留：引擎已产出结构化/响应证据（报错回显、响应差分、
                    # XSS 回显等），不应被 LLM 一票否决而静默丢弃。保留为待人工复核。
                    vuln["ai_verdict"] = "待人工复核（引擎证据充分，LLM未确认）"
                    vuln["confidence"] = "中（引擎证据，待人工复核）"
                    # 教训库误报提示（读取点②）：只追加提示键 + 日志，供报告与
                    # 复核 AI 降权参考。**保留判定、ai_verdict、confidence、
                    # verified_count 一律不变** —— 教训是提示，不是判据。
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
                    # 本地兜底：未确认 != 非漏洞（LLM 投票不可信 / 验证基础设施不可用），
                    # 保守保留待人工复核，避免真实漏洞被降级服务否决后丢失。
                    # 2026-10-21 R19 修复：_verify_cross 的真实返回**恒不带**
                    # verification_method 键（只有 llm_degraded / 预算兜底才带），
                    # 旧实现只认 local_fallback ⇒ 有效票不足（insufficient_evidence）
                    # 的 finding 既不落库也不进台账，在 verify 阶段静默蒸发
                    # （R19 实测：/struts2/action 的 "Struts2 OGNL注入(数学回显)" 即此例）。
                    _insufficient = bool(ai_result.get("insufficient_evidence"))
                    _why = str(ai_result.get("reason") or "")[:200]
                    if _insufficient or ai_result.get("verification_method") == "local_fallback":
                        vuln["ai_verdict"] = "待人工复核（LLM降级，本地兜底未命中）"
                        vuln["confidence"] = "中（本地兜底保留）"
                        vuln["verify_insufficient_evidence"] = True
                        self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                        ledger_emit("verify_pending", task_id=None,
                                    detail={"reason": "insufficient_evidence",
                                            "ai_reason": _why},
                                    **_verify_ledger_fields(vuln))
                        ledger_emit("landed", task_id=None, kind="verify",
                                    verdict="insufficient_evidence",
                                    **_verify_ledger_fields(vuln))
                        verified_count += 1
                        # 台账留痕（reason 取 pending_review.REASONS 既有枚举），
                        # 替身缺该方法时静默 —— finding 已落 findings，不受影响。
                        try:
                            self._pending_review_add(
                                kind="finding",
                                reason="verify_unconfirmed",
                                finding=vuln,
                                extra={
                                    "stage": "verify_cross",
                                    "insufficient_evidence": _insufficient,
                                    "reason": _why or "验证未完成，不得据此判定为误报",
                                    "gate": "verify_unconfirmed_landing",
                                },
                            )
                        except Exception:  # noqa: BLE001,S110 - 台账失败不得影响保留
                            audit_suppressed()
                        logger.warning(
                            f"   ⚠️ 验证未完成（证据不足），保守保留待复核并登记台账: {vuln_type}"
                        )
                    else:
                        # 有有效票且判定非漏洞：按误报丢弃，但必须留痕，否则
                        # confirmation_funnel 查不到记录，对账无法解释该 finding 去向。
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
                        except Exception:  # noqa: BLE001,S110 - 台账失败不得影响丢弃
                            audit_suppressed()
                        logger.info(
                            f"   [判定非漏洞] {vuln_type} (参数: {vuln_param})，已登记 ai_nonvuln 台账"
                        )
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"   ❌ 验证异常： {e}")
            # Fix-3b：验证异常 ⇒ 该条并未真正完成验证，打标记避免被 StreamVerify
            # 批次当作「已验证过」写入 touched（否则收尾阶段会被过滤 ⇒ 永不重验）。
            vuln["_verify_failed"] = True
            if vuln.get('engine_confidence') in ['高', '高（WAF绕过）']:
                vuln['confidence'] = '中（验证异常兜底）'
                self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                ledger_emit("landed", task_id=None, kind="verify",
                            verdict="verify_exception_fallback", **_verify_ledger_fields(vuln))
                verified_count += 1
                logger.warning(f"   ⚠️ AI验证失败，但置信度高，保留： {vuln_type}")
    # A4.4: 粗筛否决候选 → 本地规则复核（与 LLM 降级路径同语义：命中即确认，未命中保守保留）
    for vuln in prescreen_local:
        try:
            rule_hit = self._local_rule_verify(vuln)
            if rule_hit:
                vuln["ai_verdict"] = "真实漏洞（本地规则确认）"
                vuln["confidence"] = "medium"
                # 审计K1: 规则兜底 = 本地规则单源证据（无 LLM 实调背书），标记供报告
                # 人工复核排序（AI 背书项优先），评分侧已按文本区分不重复计权。
                vuln["llm_backed"] = False
                vuln["verification_method"] = f"local_rule:{rule_hit}"
                # 成长飞轮写端：本地规则确认的经验入库（失败静默，不影响主流程）
                try:
                    from vulnclaw.growth.bridges import lesson_record as _lesson_record
                    _lesson_record(self.target, vuln.get("type", ""), "local_rule_confirmed",
                                   context=str(rule_hit))
                except Exception:  # noqa: BLE001
                    pass
                self._add_finding(_downgrade_unconfirmed_verdict(vuln))
                # L3 账本：本地规则命中 = 验证通过（emit 永不 raise，零控制流影响）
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
                # 成长飞轮写端：粗筛误报候选的经验入库（只记经验，不改判）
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
            # 单项处理异常不得中断其余候选；失败候选取回 _pending_verify，
            # 交收尾/后续批次重试，避免静默丢失（SSTI-L1 / SSRF-OOB 教训）。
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
    # A4.4: 成本量化——UsageLedger site 维度对比（粗筛 vs 大模型投票），验收要求可量化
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
    # 2026-11-05：上面那行的 N 是「处理完的条数」，**不是**「确认的条数」（见 :2123 的注释）。
    # 保留原格式（既有测试 `_summary()` 正则 `: *(\d+)/(\d+) *confirmed` 逐字依赖它），
    # 追加一行把真正的确认数说清，否则「11/11 confirmed」会被读成「11 条全确认」。
    logger.info(
        "   验证收口口径: 处理 %d 条 / 其中**已确认** %d 条 / 未确认 %d 条"
        "（未确认=证据不足或规则兜底，均保守保留待复核，不得读成「误报」）",
        verified_count, confirmed_count, max(0, verified_count - confirmed_count),
    )
    # 2026-10-17 候选族收口（**唯一收口点**，不改三个引擎）：三族引擎只产"候选"就停 ⇒
    # 100+ 条积压永不流动；verify_candidate_family 早已实现却无调用点 ⇒ 管线不闭合。
    try:
        _cf_stats = await _verify_candidate_families(self)
        if _cf_stats.get("candidates"):
            logger.info(f"🧬 [候选族验证] {_cf_stats}")
        # 2026-10-17（自适应效果度量消费端打通）：adaptive_actions.record_outcome 全程
        # 在记账（action_outcomes.jsonl），但 proposal_effectiveness 此前**零生产消费者**
        # ⇒ "自适应是否真的更好"（prediction_accuracy / requests_per_hit 控制变量对照）
        # 有数没人读。这里在候选族收口后聚合一次，作为本轮自适应效果快照：
        # 只进 stats 与日志（不改 finding、不落新文件、绝不影响主验证流程）。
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
        except Exception as _eff_exc:  # noqa: BLE001 - 效果聚合失败绝不影响验证
            logger.debug("自适应效果聚合失败（忽略）: %s", _eff_exc)
    except Exception as _cf_exc:  # noqa: BLE001 - 候选族验证绝不影响主验证流程
        logger.debug(f"候选族验证失败（忽略）: {_cf_exc}")
async def _verify_cross(
    self,
    vuln: Dict,
    model_count: int = 3,
    preferred_model: Optional[str] = None,
) -> Dict:
    try:
        # A 方案: 证据型验证官——让模型基于【证据包】与【probe 观测】裁决，而非猜测。
        evidence_pack = str(vuln.get("evidence_pack") or "").strip()
        probe = vuln.get("probe")
        if not evidence_pack:
            evidence_pack = (
                f"type={vuln.get('type', '?')} | url={vuln.get('url', '')} | "
                f"parameter={vuln.get('parameter', '')} | evidence={str(vuln.get('evidence', ''))[:200]}"
            )
        # probe 缺失时保持 None：_probe_summary(None) 诚实输出「缺失/失败」（fail-closed），
        # 避免伪造 ok=True 让 AI 误以为「已探测且无信号」。
        # T12：prompt 收口到统一注册表（逐字一致，只换引用）；异常 → 回退内嵌原文。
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
        # P2-1: verify 复杂推理优先使用大模型（glm-4.7），提高判定质量
        available_models = []
        try:
            from vulnclaw.ai.core import get_model_router
            verify_models = get_model_router().get_models_for_task("verify", max_models=3)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            verify_models = []
        for vm in verify_models:
            try:
                client = get_llm_client(force_new=False, models=[vm])
                available_models.append((vm, client))
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
        for provider_key in self.balancer.get_all_providers():
            if any(key == provider_key for key, _ in available_models):
                continue
            try:
                # 增加超时保护，避免卡死：
                client, _, _ = await asyncio.wait_for(
                    self.balancer.get_client_by_provider(provider_key),
                    timeout=5.0
                )
                available_models.append((provider_key, client))
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
        if preferred_model and not any(key == preferred_model for key, _ in available_models):
            try:
                preferred_client = get_llm_client(force_new=False, models=[preferred_model])
                available_models.insert(0, (preferred_model, preferred_client))
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    continue
        if len(available_models) < 1:
            # 无可用模型 = 验证基础设施不可用，属"**未能验证**"而非"**已证伪**"。
            # 显式标注 insufficient_evidence，避免上游把 infra 抖动读成"AI 判定为误报"
            # 而把真漏洞当误报抑制掉（与 multi_agent_verify_batch 的弃权纪律一致）。
            logger.warning("⚠️ 无可用模型进行交叉验证，返回保守结果（不可作为证伪依据）")
            return {"confirmed": False, "confidence": "unknown",
                    "insufficient_evidence": True, "votes": [], "valid_votes": 0,
                    "abstained": 0,
                    "reason": "验证基础设施不可用（无可用模型），不得据此判定为误报"}
        # --- 第一层并发：多模型投票并行化 ---
        # 串行版本会等待每个 provider 的 ask() 返回后再发起下一个，
        # 这里改为同时发起最多 3 路 ask()，再等全部完成后做 majority 统计。
        # 每路请求单独超时 20s，防止单路模型卡死拖慢整条流式验证。
        _VERIFY_CROSS_TIMEOUT = settings.verify_cross_timeout_s
        async def ask_model(provider_key, client):
            # ⚠️ 2026-10-07（T2-3）：verify 是**最大的 LLM 消费者**，
            # 但原先成功/失败**都不回写 balancer** ⇒ 这条路径的健康反馈是零。
            # 实测：全仓 `balancer.record_result` 的调用点全在 `phases_executor`
            #（6 处），`phases_verify` 一处都没有。
            # ⇒ 后果：verify 侧厂商**永远进不了冷却统计**。
            #
            # ⚠️⚠️ **关键陷阱**：`available_models` 里**既有 provider key
            #   也有模型名**（见上方组装：模型名来自模型路由器，
            #   provider key 来自 `get_all_providers()`）。
            #   ⇒ 必须先经 `_model_to_provider` 归一，
            #   否则 `record_result` 会在 `provider_balancer` 的
            #   `if provider_key not in self.providers: return` 处
            #   **静默丢弃 = 记了个空气**（看起来改了，实际零效果）。
            def _norm_key(k: str) -> str:
                """把模型名归一到 provider key；已是 provider key 则原样返回。"""
                k = str(k or "")
                try:
                    if k in self.balancer.get_all_providers():
                        return k
                except Exception:  # noqa: BLE001 - 归一失败不该阻断验证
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
                        wrap_data=True,  # 安全加固
                        use_cache=True,  # P1-2: 语义缓存（1h TTL，重复验证命中直接返回）
                        usage_site="verify:cross"  # SP8
                    ),
                    timeout=_VERIFY_CROSS_TIMEOUT,
                )
                # ⚠️ 必须 await 后才记账：拿到响应才代表这次真的成功
                await _feedback(provider_key, True)
                return _r
            except asyncio.TimeoutError as te:
                # gather 用 return_exceptions=True，超时/异常统一交回主循环。
                # ⚠️ 返回异常 = **弃权**（不计票）—— 见 docs/records/incidents/2026-09-18-verify-call-failure-counted-as-no.md：按 False 计成反对票会让 required_votes 永远凑不够，真洞被压成 confirmed=False。
                await _feedback(provider_key, False, 408)
                return te
            except Exception as _e:  # noqa: BLE001 - 记账后才原样抛出，不改控制流
                # ⚠️ 原先这里没有 except（异常交给 gather 收拢）
                #   ⇒ 厂商失败**完全进不了冷却统计**。
                #   这里只补记账，异常照常向上抛（**控制流不变**）。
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
            # 2026-11-05：总闸必须 ≥ 单路超时（60s）+ 余量，否则 30s 先掐总闸，
            # 单路 wait_for 放宽就是白改（glm 思考耗尽三连的共犯）。
            timeout=max(60.0, float(_VERIFY_CROSS_TIMEOUT) + 15.0)
        )
        # 投票明细：只有"**成功返回并给出判定**"的路由才计入 votes。
        # 调用失败 / 解析失败 = 验证基础设施不可用 = **弃权**（不计票、不拉高门槛）。
        votes: list = []
        vote_rows: list = []
        abstained = 0
        # 结构化语义确认产物收集器（成立理由/证据引用/curl PoC，首个非空胜出）
        reasons: dict = {}
        try:
            from vulnclaw.modules.vuln_scanner import safe_extract_json
        except Exception:  # noqa: BLE001 - 解析器不可用则走兼容回退
            safe_extract_json = None
        for (provider_key, _), result in zip(selected_models, model_results):
            if isinstance(result, asyncio.CancelledError):
                raise result
            if isinstance(result, Exception):
                # 见 docs/records/incidents/2026-09-18-verify-call-failure-counted-as-no.md —— 原实现 append(False)，把"调用失败"当成反对票（既有纪律是「调用失败=弃权」）⇒ required_votes=2 时只要挂 1 路，真漏洞得票上限只剩 1，被静默压成 confirmed=False。
                logger.debug(f"模型 {provider_key} 未产出有效判定（计弃权）: {result}")
                abstained += 1
                vote_rows.append({"provider": provider_key, "is_vuln": None,
                                  "abstained": True, "error": type(result).__name__})
                continue
            try:
                data = (safe_extract_json(str(result))
                        if (safe_extract_json and isinstance(result, str)) else None)
                if isinstance(data, dict) and data.get("confirmed") is not None:
                    # 结构化输出优先：只看 confirmed 字段，避免 reason 文本中的
                    # "是"字造成误判（原实现全文关键词匹配的隐患）。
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
                    # 兼容回退：非 JSON 输出沿用原关键词判定（零行为回归）
                    is_vuln = "是" in result or "true" in result.lower()
                votes.append(is_vuln)
                vote_rows.append({"provider": provider_key, "is_vuln": is_vuln,
                                  "abstained": False})
                logger.debug(f"模型 {provider_key} 判定: {is_vuln}")
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug(f"模型 {provider_key} 判定解析失败（计弃权）: {e}")
                abstained += 1
                vote_rows.append({"provider": provider_key, "is_vuln": None,
                                  "abstained": True, "error": type(e).__name__})
        valid_votes = len(votes)
        confirmed_count = sum(votes)
        # 法定人数按**原本选中的模型数**计算（多模型 = 要求达成一致）；弃权只影响
        # "能否达成法定人数"，**绝不**计成反对票（见上方修正说明）。
        quorum = 2 if len(selected_models) > 1 else 1
        base = {"votes": vote_rows, "valid_votes": valid_votes, "abstained": abstained,
                "quorum": quorum}
        if valid_votes < quorum:
            # ⚠️ 有效票不足法定人数 = 验证**未能完成**，而非"验证后判定为否"。
            # 保持 confirmed=False（与旧行为一致，**不新增误报面** —— 不能因为只剩
            # 1 个模型说"是"，就在缺票的情况下自动升级为 High），但显式标注
            # insufficient_evidence，让上游/报告把"没验成"与"验完是误报"分开，
            # 避免 infra 抖动被读成"AI 判定为误报"而把真漏洞抑制掉（漏报）。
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
            # 结构化语义确认产物（供报告/复现消费）：成立理由 + 证据引用 + curl PoC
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"AI验证失败: {e}")
        # 2026-11-05：总闸超时兜底必须带 insufficient_evidence —— 上游 :2725 读
        # `ai_result.get("insufficient_evidence")` 判「未能验证」，缺键会走
        # verify_ai_nonvuln 分支把「基础设施弃权」误判成「判定非漏洞」丢真发现
        # （testasp 实测 9 条被丢）。与 :3065-3069 单路超时弃权语义对齐。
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"Collaborator 鍥炶繛杞失败: {e}")
        return False
# ============================================================
# C9 / C10: AI 后处理 —— LLM-as-Judge 去重 + 幻觉抑制
# 这两个能力此前只有 settings 开关（llm_as_judge_dedup /
# hallucination_suppression），从未被消费。此处接入验证后、出报告前的
# 收尾链路（orchestrator 在 _verify_all_findings 之后调用）。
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
            continue  # 参数相同已被 _add_finding 去重，跳过
        try:
            from vulnclaw.core.utils import clean_ai_json
            summary = "\n".join(
                f"[{i}] param={findings[i].get('parameter', '')} sev={findings[i].get('severity', '')} "
                f"evidence={str(findings[i].get('evidence', ''))[:100]}"
                for i in idxs)
            # T12：prompt 收口到统一注册表（逐字一致，只换引用）；异常 → 回退内嵌原文。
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        # 仅精确命中模型裁决词才视为明确否定；复合 verdict（含上下文说明）绝不丢弃（C10 子串匹配误杀 8091 布尔盲注 fix）
        is_nonvuln = verdict in ("非漏洞", "误报", "幻觉")
        if is_nonvuln and sev not in ("Critical", "High"):
            dropped += 1
            continue
        out.append(f)
    if dropped:
        logger.info(f"🧹 [C10] 幻觉抑制丢弃 {dropped} 条非漏洞/误报 finding")
    return out


# ============================================================
# H 组: orchestrator 拆分 —— verify 阶段编排（自 orchestrator 迁入，
# 只搬不改：DAG / 重试 / 审计行为保持原样，依赖经 bind_phase_methods 绑定）
# ============================================================
async def _run_verify_block(self) -> None:
    """SH17.1：verify 阶段主体（流式停 + 全量验证 + C9/C10 后处理）。"""
    # 等所有流式 verify 把存量 pending 跑完；再收尾剩余未被流式 pick 的。
    await self._stop_stream_verify(wait_pending=True)
    _pt = _time.monotonic()
    await self._verify_all_findings()
    # C9/C10: AI 去重 + 幻觉抑制（配置默认开启；异常则保留原始结果，绝不阻断出报告）
    try:
        if settings.llm_as_judge_dedup or settings.hallucination_suppression:
            from vulnclaw.ai.v100.phases.phases_verify import llm_judge_dedup, hallucination_suppress
            self.findings = await llm_judge_dedup(self, self.findings)
            self.findings = hallucination_suppress(self, self.findings)
            # 后处理可能重排/裁剪 findings，重建去重索引保持一致
            # ⚠️ 2026-10-08 修缺陷 B：键口径必须与正规去重一致（四元组），
            #   统一走 `finding_dedup_key` 唯一真源，勿在此另写 (url,type)。
            from vulnclaw.ai.v100.orchestrator import finding_dedup_key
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
        _hard_proof = ("cross_confirmed", "cross_tool_confirmed",
                       "exploited", "oob_confirmed", "oob_callback")
        downgraded = 0
        for f in self.findings:
            if f.get("verdict") == "pending_review":
                continue
            av = str(f.get("ai_verdict", ""))
            verdict = str(f.get("verdict", ""))
            doubted = any(m in av for m in _doubt_markers)
            if f.get("cross_tool_pending"):
                doubted = True  # E3: 业务逻辑单点且无差分证据 → 必须复核
            # 2026-10-18 P0 修复：把「复核归属」与「严重度」两件事分开。
            # WHY（真实扫描实证）：AI_MODE=0 / 模型全不可达时 ai_verdict 为空，旧逻辑
            # 把 verdict=suspicious 一律判为"未背书"⇒ 除 severity 改成 Info 外别无标记。
            # 实测 http://127.0.0.1:8090/.env（status=200、evidence 明确、原判 Critical）
            # 被压成 Info ⇒ 报告 summary 出 critical=0/high=0 ⇒ 整份报告严重度分布失真。
            # 这也解释了历史读数"Crit+High 仅 1.6%"为何长期偏低（AI 常不可用）。
            # 口径（两类存疑严格区分）：
            #   · AI **明确表态存疑**（av 非空且命中 doubt_markers）⇒ 旧行为不变：降 Info；
            #   · AI **缺席未表态**（av 为空）≠ 有理由怀疑 ⇒ **保留原 severity**，但照旧
            #     进 pending_review 桶并打 verification_state="unbacked"（门的原意不丢：
            #     这类 finding 仍需人工复核，绝不当成已确认），只是不再销毁影响面信息。
            # 2026-10-18 P0-b：**AI 基础设施故障 ≠ AI 表态存疑**。
            # 实测（standard 档 62 条）：49 条 ai_verdict 全是
            # "Bundle解析失败，采用规则结果" —— 这是 AI 侧崩了退回规则结果，
            # 不是 AI 看过并怀疑。若按"非空即表态"处理，条条被判存疑降 Info，
            # 其中包含原判 Critical 的 Struts2 OGNL 注入 ⇒ 严重度再次被抹平。
            # 判定：命中任一基础设施故障标记 ⇒ 视为 AI 缺席（未表态），
            # 保留 severity 并只打 unbacked 标；真正表态的存疑才降级。
            _infra_fail_markers = (
                "解析失败", "采用规则结果", "采用规则", "降级", "未配置",
                "超时", "不可用", "无可用模型", "调用失败", "跳过",
            )
            _ai_spoke = bool(av.strip()) and not any(
                m in av for m in _infra_fail_markers
            )
            if not doubted and verdict == "suspicious" and "真实漏洞" not in av:
                doubted = True  # verify 未背书（裸模板/空/跳过），宁缺毋滥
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
                # AI 缺席：保留 severity（影响面信息不可销毁），仅标记未背书 + 入复核桶
                f["verification_state"] = "unbacked"
                # Fix-3b：AI 未表态/降级 ⇒ 本条验证实际未完成，打标记让
                # orchestrator._stream_verify_batch 不回写 touched，收尾阶段仍会重验。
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
            # 统一台账（用户："统一记录在报告里方便 AI 再次验证"）：把"降级为待复核"的原因、
            # 原判严重性与 AI 裁决一起留给复核 AI（原实现只留 6 个裸字段，看不出为什么降级）。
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
    # 2026-09-21 命中漏斗账本（报告前最后一站）：把"引擎原始命中 → 进验证 → 入库 → 报告"
    # 的每一步计数落盘并打一行摘要，使"为什么什么结果都没有"永远可回答（详见 _funnel_bump 注释）。
    # 放在终稿门**之后**：此处 `self.findings` 已是最终待出报告集合 ⇒ published/report 计数才有意义。
    try:
        self._funnel_summary()
    except Exception:  # noqa: BLE001 - 账本失败绝不影响出报告
        pass


__all__ = ['_severity_verify_plan', '_verify_cross_batch', '_should_upgrade_low_info', '_llm_degraded', '_ai_call_failure_calls', '_ai_call_failure_streak', '_ai_call_fail_streak_limit_degraded', '_note_ai_call_result', '_ai_degrade_exit', '_local_rule_verify', '_verify_all_findings', '_verify_candidate_families', '_verify_cross', '_poll_collaborator_callback', 'llm_judge_dedup', 'hallucination_suppress', '_run_verify_block', '_apply_final_review_gate']
