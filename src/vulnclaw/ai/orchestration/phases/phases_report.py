# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the scan report phase (default orchestration stack)."""
import time
from typing import Dict, List, Tuple
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

# ============================================================
# ============================================================
VULN_TYPE_CWE_MAP: Dict[str, Tuple[str, str, List[str]]] = {
    "sqli": ("CWE-89", "A03:2021 – Injection", [
        "改用预编译语句（PreparedStatement / 参数化查询），禁止字符串拼接 SQL",
        "对输入做严格类型与白名单校验（如 id 必须为整数、排序字段限定枚举）",
        "数据库账号最小化权限，禁用堆叠查询与 FILE / 写文件权限",
        "统一错误处理，禁止把数据库原始报错回显到前端",
    ]),
    "nosql": ("CWE-943", "A03:2021 – Injection", [
        "禁止把用户输入直接拼进查询对象，使用驱动提供的参数化查询",
        "对输入类型做强校验（字符串不得被解析为对象/操作符）",
        "禁用 $where / $eval / mapReduce 等可执行表达式的能力",
    ]),
    "xss": ("CWE-79", "A03:2021 – Injection", [
        "输出编码：按上下文使用 HTML / 属性 / JS / URL 编码器（勿只过滤关键字）",
        "启用 CSP（Content-Security-Policy）并禁用 unsafe-inline",
        "敏感 Cookie 设置 HttpOnly + Secure + SameSite",
        "富文本场景使用白名单消毒库（如 DOMPurify 服务端版）",
    ]),
    "cmdi": ("CWE-78", "A03:2021 – Injection", [
        "移除命令拼接，改用语言原生 API 或受控的库函数",
        "必须使用子进程数组传参（禁止 shell=True / 字符串命令）",
        "参数走白名单校验，禁止 ; | & $ ` 换行等元字符",
        "执行进程使用低权限账号并置于沙箱/容器中",
    ]),
    "rce": ("CWE-94", "A03:2021 – Injection", [
        "禁止将用户输入传入 eval / exec / 反序列化 / 模板求值等危险函数",
        "升级存在已知 RCE 的组件到官方修复版本",
        "启用最小权限运行与出站网络限制，降低利用后影响",
    ]),
    "lfi": ("CWE-22", "A01:2021 – Broken Access Control", [
        "禁止用用户输入直接拼接文件路径，改为 ID → 路径的映射表",
        "对最终路径做 realpath 规范化并校验必须在根目录内（前缀白名单）",
        "过滤 ../ 及其各种编码变体（%2e%2e%2f、..%2f、..%5c 等）",
        "关闭目录列表，运行账号仅授予必要文件读权限",
    ]),
    "rfi": ("CWE-98", "A03:2021 – Injection", [
        "禁用 allow_url_include / 远程文件包含相关配置",
        "包含路径使用白名单常量，禁止用户可控",
        "限制服务端出网（防远程拉取恶意文件）",
    ]),
    "ssrf": ("CWE-918", "A10:2021 – SSRF", [
        "URL 只允许 http/https，禁用 file:// gopher:// dict:// 等协议",
        "目标地址走白名单（域名/IP 双校验，解析后校验 IP 防 DNS rebinding）",
        "禁止访问 169.254.169.254 等元数据与内网私有网段",
        "统一出网代理，禁止跟随重定向到内网",
    ]),
    "xxe": ("CWE-611", "A05:2021 – Security Misconfiguration", [
        "关闭 XML 外部实体解析（setFeature 禁用 DTD / 外部实体）",
        "改用 JSON 等更安全的数据格式",
        "使用修复版本 XML 解析库并限制出网",
    ]),
    "ssti": ("CWE-1336", "A03:2021 – Injection", [
        "禁止用用户输入拼接模板，改用模板变量传参",
        "使用沙箱环境渲染，移除危险对象与内建函数访问",
        "对模板语法字符做严格转义",
    ]),
    "el_injection": ("CWE-917", "A03:2021 – Injection", [
        "禁止把用户输入作为表达式求值（SpEL / OGNL / EL）",
        "表达式解析使用 SimpleEvaluationContext 等受限上下文",
        "对 ${} #{} 等特殊结构做输入校验",
    ]),
    "deserialization": ("CWE-502", "A08:2021 – Software and Data Integrity Failures", [
        "禁止反序列化不可信数据，改用 JSON 等数据格式",
        "必须使用时启用类白名单校验（JEP 290 filter）",
        "对序列化数据做完整性签名，密钥妥善保管",
    ]),
    "idor": ("CWE-639", "A01:2021 – Broken Access Control", [
        "每个对象访问都做归属校验（当前用户是否有权操作该资源）",
        "资源 ID 使用不可枚举的随机值（UUID）",
        "统一在服务端鉴权，禁止依赖前端隐藏字段",
    ]),
    "jwt": ("CWE-347", "A02:2021 – Cryptographic Failures", [
        "服务端强制校验签名算法（固定 HS256/RS256，禁止 alg=none）",
        "使用高强度密钥并定期轮换，禁止硬编码密钥",
        "校验 exp / nbf / iss / aud 声明，登出时使用黑名单",
    ]),
    "oauth": ("CWE-346", "A01:2021 – Broken Access Control", [
        "redirect_uri 使用精确匹配白名单（禁止前缀/通配匹配）",
        "强制校验 state 参数并绑定一次性会话",
        "授权码一次性使用并短时效，token 绑定客户端",
    ]),
    "graphql": ("CWE-200", "A05:2021 – Security Misconfiguration", [
        "生产环境关闭内省（Introspection）与 GraphiQL",
        "限制查询深度与复杂度，启用请求限流",
        "在 GraphQL 层复用与 REST 一致的鉴权与字段级权限",
    ]),
    "file_upload": ("CWE-434", "A04:2021 – Insecure Design", [
        "校验文件类型（魔数 + 扩展名白名单），禁止仅依赖 Content-Type",
        "存储在非 Web 根目录并随机重命名，禁止保留用户可控路径",
        "存储目录禁止执行权限，图片走二次渲染/压缩",
    ]),
    "session": ("CWE-384", "A02:2021 – Cryptographic Failures", [
        "登录成功后轮换 Session ID（防会话固定）",
        "登出/改密时服务端立即失效会话",
        "Cookie 设置 HttpOnly + Secure + SameSite，设置合理超时",
    ]),
    "cors": ("CWE-942", "A05:2021 – Security Misconfiguration", [
        "Access-Control-Allow-Origin 使用精确白名单，禁止反射任意 Origin",
        "如无需凭证不要同时开启 Allow-Credentials: true",
        "预检请求限制方法与头部，禁止通配",
    ]),
    "csrf": ("CWE-352", "A01:2021 – Broken Access Control", [
        "为状态变更操作加入 CSRF Token 并服务端校验",
        "Cookie 设置 SameSite=Lax/Strict",
        "校验 Origin / Referer 头",
    ]),
    "open_redirect": ("CWE-601", "A01:2021 – Broken Access Control", [
        "跳转目标使用白名单或相对路径，禁止用户可控绝对 URL",
        "必须跳转外网时增加中间确认页",
    ]),
    "crlf": ("CWE-93", "A03:2021 – Injection", [
        "过滤或编码输入中的 CR/LF（%0d%0a）后再写入响应头",
        "使用框架提供的响应头设置 API，避免字符串拼接",
    ]),
    "host_header": ("CWE-644", "A05:2021 – Security Misconfiguration", [
        "服务端校验 Host 头白名单，禁止未知名义访问",
        "生成绝对链接时使用配置的规范域名，而非请求 Host",
        "缓存键不要直接使用 Host 头",
    ]),
    "cache_poison": ("CWE-444", "A05:2021 – Security Misconfiguration", [
        "明确声明缓存键，避免未键控输入（Header/Cookie）影响缓存",
        "正确配置 Vary，对不可缓存内容进行标记",
        "CDN 与源站解析行为保持一致",
    ]),
    "smuggling": ("CWE-444", "A05:2021 – Security Misconfiguration", [
        "统一前后端对 Content-Length / Transfer-Encoding 的解析规则",
        "禁用连接复用歧义，升级中间件到修复版本",
        "在边界网关拒绝含双重长度头的请求",
    ]),
    "race_condition": ("CWE-362", "A04:2021 – Insecure Design", [
        "关键操作加锁或使用数据库事务/乐观锁（版本号）",
        "额度校验与扣减放在同一原子操作中",
        "增加幂等键，防止重复提交",
    ]),
    "business_logic": ("CWE-840", "A04:2021 – Insecure Design", [
        "所有金额/数量/权限校验必须在服务端完成",
        "补充业务规则层校验与异常行为监控告警",
        "关键流程增加二次确认与审计日志",
    ]),
    "info_leak": ("CWE-200", "A01:2021 – Broken Access Control", [
        "关闭调试模式与详细错误回显，使用统一错误页",
        "清理备份文件、源码目录、.git 与示例文件",
        "移除响应中的版本指纹与内部路径信息",
    ]),
    "security_headers": ("CWE-693", "A05:2021 – Security Misconfiguration", [
        "补齐 CSP、X-Content-Type-Options、X-Frame-Options、Referrer-Policy",
        "全站 HTTPS 并启用 HSTS（含 preload）",
        "定期用安全基线扫描校验响应头配置",
    ]),
    "ldap": ("CWE-90", "A03:2021 – Injection", [
        "使用 LDAP 转义函数处理特殊字符（* ( ) \\ NUL）",
        "采用参数化 LDAP 查询（LDAP 过滤器编码）",
        "绑定账号使用最小权限",
    ]),
    "xpath": ("CWE-643", "A03:2021 – Injection", [
        "使用参数化 XPath 表达式（预编译 + 变量绑定）",
        "对用户输入中的 XPath 元字符做转义",
    ]),
    "hpp": ("CWE-235", "A03:2021 – Injection", [
        "显式指定取参数的方式（单值），拒绝同名多参数请求",
        "在网关层规范化 query string",
    ]),
    "cred": ("CWE-1392", "A07:2021 – Identification and Authentication Failures", [
        "立即修改默认/弱口令，接入强密码策略",
        "关键系统启用 MFA 与登录失败锁定",
        "定期做弱口令与撞库检测",
    ]),
    "container_security": ("CWE-250", "A05:2021 – Security Misconfiguration", [
        "容器以非 root 运行，删除不必要的 capabilities",
        "禁止挂载宿主机敏感目录（如 /var/run/docker.sock）",
        "镜像定期扫描并升级基础镜像",
    ]),
    "websocket_security": ("CWE-346", "A01:2021 – Broken Access Control", [
        "WebSocket 握手阶段校验 Origin 与会话身份",
        "消息内容按 HTTP 同等标准做鉴权与输入校验",
        "启用 wss 并设置消息大小与频率限制",
    ]),
    "api_version": ("CWE-1059", "A04:2021 – Insecure Design", [
        "下线旧版本 API 或补齐同等鉴权与限流",
        "统一网关管理版本，避免绕过新版本安全校验",
    ]),
    "path_traversal": ("CWE-22", "A01:2021 – Broken Access Control", [
        "对最终路径做 realpath 规范化并校验必须在根目录内",
        "禁止用户输入直接拼接路径，使用映射表",
    ]),
}

_SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def _match_cwe(vuln_type: str):
    """2.3: 按漏洞类型匹配 (CWE, OWASP, 修复建议列表)。"""
    vtype = str(vuln_type or "").lower()
    for key, val in VULN_TYPE_CWE_MAP.items():
        if key in vtype:
            return val
    return None


def _confidence_rank(vuln: Dict) -> int:
    """2.2: 置信度排序权重（100/高 > 中 > 低）。"""
    conf = vuln.get("confidence")
    if conf == 100:
        return 3
    text = str(conf or "").lower()
    if "high" in text or "高" in text:
        return 3
    if "medium" in text or "中" in text:
        return 2
    if "low" in text or "低" in text:
        return 1
    return 0


def _sigma_score(vuln: Dict) -> 'tuple[int, str]':
    """D3: 证据运营——置信度量化 + 分档。

    权重：实锤类证据 +3/+2，AI 背书 +2，多源证据 +1；降级（pending_review/Info）减分。
    分档：>=5 实锤高优先复核 / 3-4 中（需人工确认）/ <3 低（批量复核）。
    """
    s = 0
    if vuln.get('exploited') or vuln.get('exploit_verified'):
        s += 3
    for _k in ("cross_confirmed", "cross_tool_confirmed",
               "oob", "oob_verified", "sqlmap_confirmed"):
        if vuln.get(_k):
            s += 2
    _verdict = str(vuln.get("ai_verdict", "")).lower()
    # Audit K1: Scoring criteria - 'Real vulnerability (locally confirmed)' is the local rule after LLM downgrade/failure
    if "真实" in _verdict and "本地规则确认" in _verdict:
        s += 1
    elif "真实" in _verdict or "高置信" in _verdict or _verdict == "real":
        s += 2
    _sources = [k for k in ("evidence", "nuclei_result", "sqlmap_extracted", "oob_evidence")
                 if vuln.get(k)]
    if len(_sources) >= 2:
        s += 1
    if vuln.get('pending_review'):
        s -= 2
    if str(vuln.get("severity", "")).strip().capitalize() == "Info":
        s -= 3
    if s >= 5:
        return s, "★ 高优先复核（实锤）"
    if s >= 3:
        return s, "★ 中（需人工确认）"
    return s, "低（批量复核）"


def _build_evidence_chain(vuln: Dict, cap_len: int = 4000) -> List[str]:
    """D3: 多源证据合并为单一证据链（按来源前缀分段，总长截断）。"""
    parts: List[str] = []
    order = (
        ("evidence", "引擎证据"),
        ("nuclei_result", "Nuclei 原始输出"),
        ("cross_tool_evidence", "开源对照"),
        ("sqlmap_extracted", "sqlmap"),
        ("engine_confidence", "引擎置信度"),
        ("ai_verdict", "AI 裁决"),
        ("oob_evidence", "OOB 回调"),
    )
    for key, label in order:
        raw = vuln.get(key)
        if not raw:
            continue
        text = str(raw).strip()
        if not text or text in ("无", "N/A", "n/a"):
            continue
        parts.append(f"[{label}] {text}"[:cap_len])
        if sum(len(p) for p in parts) >= cap_len:
            break
    total = 0
    out: List[str] = []
    for p in parts:
        total += len(p)
        if total > cap_len:
            p = p[: max(0, cap_len - (total - len(p)))]
            out.append(p)
            break
        out.append(p)
    return out



# ============================================================
# Task A（2026-11-29）：差分证据门禁（differential-evidence gate）
# ------------------------------------------------------------
# 背景：docs/reports/HOLDOUT_EVAL.md 实测出现过 false_positive（reason=
# no_differential_evidence）——"声称有洞但拿不出可验证差分证据"的发现混进
# 主报告冒充结论；全仓此前没有任何全局出口门禁（上游只有零散的疑似型/终稿门降级）。
# 本门禁在报告相位出口（任何统计/排序/台账汇总之前）对每条 finding 判定：
#   1) 带差分证据（OOB 回调/交叉确认/nuclei/sqlmap/实锤字段/差分文本）→ 保留；
#   2) 无差分证据但确信度高（confidence=high/高/数值≥0.8）→ 保守保留，不误杀；
#   3) 无差分证据且低确信 → 移出主报告，转入 _pending_review 台账，
#      reason=no_differential_evidence（与 HOLDOUT_EVAL 评测口径同词），
#      报告 pending_review 计数 + diff_evidence_gate 快照可见 —— 降级必须可见。
# 红线：verdict 已是 confirm/pending_review/likely/suspicious 的条目不重复处理；
#       Low/Info（信息级，不构成高危断言）不在作用域；开关复用 C10 的
#       settings.hallucination_suppression（默认 True；HALLUCINATION_SUPPRESSION=0 可关）；
#       任何异常只降级跳过，绝不影响出报告。
# ============================================================

#: 差分证据的结构化字段（全部来自代码里真实存在的 finding 字段；口径与
#: _sigma_score / _build_evidence_chain / _classify_finding_noise / report_generator 一致）。
_DIFF_EVIDENCE_KEYS: Tuple[str, ...] = (
    "exploited", "exploit_verified", "rce_confirmed", "commands_confirmed",
    "technical_confirmed", "verified",
    "cross_confirmed", "cross_tool_confirmed", "cross_tool_evidence",
    "oob", "oob_verified", "oob_evidence",
    "sqlmap_confirmed", "sqlmap_extracted", "nuclei_result", "response_evidence",
    "reflect",
)

#: evidence 文本字段里视为"差分证据"的标记词（小写匹配；中文不受 lower 影响）。
_DIFF_EVIDENCE_MARKERS: Tuple[str, ...] = (
    "差分", "差异", "diff", "status", "状态码", "长度", "回显", "reflect", "echo",
    "callback", "回调", "对比", "baseline", "oob", "dnslog", "interactsh", "重放",
)

#: evidence 类文本的占位符（不算证据）。
_DIFF_EVIDENCE_PLACEHOLDERS: Tuple[str, ...] = (
    "无", "n/a", "none", "null", "-", "待补充", "todo", "unknown", "缺失",
)

#: 已带显式结论的条目交给上游门（B5 终稿门 / scan_runner verdict 标注），本门禁不重复处理。
_GATE_SKIP_VERDICTS: Tuple[str, ...] = (
    "confirm", "confirmed", "pending_review", "likely", "suspicious",
    "manual_review", "manual",
)

#: 门禁作用域：只有会构成"高危断言"的严重度才要求差分证据（Low/Info 仅为信息级提示）。
_GATE_SEVERITY_SCOPE: Tuple[str, ...] = ("Critical", "High", "Medium")


def _has_differential_evidence(vuln: Dict) -> bool:
    """判定一条 finding 是否携带**可验证的差分证据**（Task A 判据，纯函数可测）。

    口径：结构化证据字段任一非空（非占位文本）即成立；纯文本 `evidence` 字段
    必须命中差分标记词才算 —— 避免"值得关注/建议人工分析"这类叙述冒充证据。
    """
    if not isinstance(vuln, dict):
        return False
    for key in _DIFF_EVIDENCE_KEYS:
        val = vuln.get(key)
        if val in (None, "", [], {}, False):
            continue
        if isinstance(val, str):
            text = val.strip()
            if not text or text.lower() in _DIFF_EVIDENCE_PLACEHOLDERS:
                continue
        return True
    ev = str(vuln.get("evidence") or "").strip()
    if not ev or ev.lower() in _DIFF_EVIDENCE_PLACEHOLDERS:
        return False
    low = ev.lower()
    return any(marker in low for marker in _DIFF_EVIDENCE_MARKERS)


def _gate_low_confidence(vuln: Dict) -> bool:
    """判定 finding 确信度是否低于门禁阈值（低于 ⇒ 无差分证据时降级）。

    阈值口径（复用现有分级常量，不新增 settings 配置）：high/高/数值≥0.8 视为
    "确信兜底"；medium/中/low/低/待验证/缺失/不可识别一律视为低确信。
    confidence 缺失回落 engine_confidence（与 capability_dispatch 的回落链
    severity→engine_confidence→confidence 同向）；manual_review=True 是
    report_generator 已认定的降权信号，直接视为低确信。
    """
    if not isinstance(vuln, dict):
        return True
    if vuln.get("manual_review"):
        return True
    raw = vuln.get("confidence")
    if raw in (None, ""):
        raw = vuln.get("engine_confidence")
    if raw in (None, ""):
        return True
    if isinstance(raw, bool):
        return True
    if isinstance(raw, (int, float)):
        return float(raw) < 0.8
    text = str(raw).strip().lower()
    if not text:
        return True
    if "高" in text or "high" in text:
        return False
    return True


def apply_diff_evidence_gate(orch) -> Dict:
    """报告出口的全局差分证据门禁（Task A，2026-11-29）。

    在 `_generate_report` 的统计/排序/台账汇总**之前**调用：无差分证据且低确信
    的 finding 从 `orch.findings` 移出，转入 `orch._pending_review`
    （build_entry 统一构造，reason=no_differential_evidence），同时给原 finding
    打 `verdict=pending_review` + `gate_demoted=True`。台账随报告落盘
    `pending_review` + `pending_review_summary`（计数与 reason 可见），门禁快照
    落 `report["diff_evidence_gate"]` —— 降级必须可见，绝不静默吞掉。

    Fail-open：开关关闭 ⇒ 零降级；宿主缺 `_pending_review` 属性 ⇒ 记
    ledger_skipped 照常降级；任何异常由调用方吞掉（门禁故障不影响出报告）。
    """
    stats: Dict = {"checked": 0, "kept": 0, "demoted": 0, "ledger_skipped": 0}
    try:
        if not bool(settings.hallucination_suppression):
            stats["disabled"] = True
            return stats
    except Exception:  # noqa: BLE001 - 开关读取失败按开启处理（默认安全侧）
        pass
    findings = getattr(orch, "findings", None)
    if not isinstance(findings, list):
        return stats
    ledger = getattr(orch, "_pending_review", None)
    if not isinstance(ledger, list):
        ledger = None
    kept: List[Dict] = []
    for f in findings:
        if not isinstance(f, dict):
            kept.append(f)
            continue
        stats["checked"] += 1
        verdict = str(f.get("verdict") or "").strip().lower()
        if verdict in _GATE_SKIP_VERDICTS:
            kept.append(f)
            stats["kept"] += 1
            continue
        if _norm_severity(f.get("severity")) not in _GATE_SEVERITY_SCOPE:
            kept.append(f)
            stats["kept"] += 1
            continue
        if _has_differential_evidence(f):
            kept.append(f)
            stats["kept"] += 1
            continue
        if not _gate_low_confidence(f):
            # 无差分证据但确信度高 ⇒ 保守保留（不误杀引擎/AI 高确信结论）。
            kept.append(f)
            stats["kept"] += 1
            continue
        # —— 命中降级：无差分证据 + 低确信 ——
        stats["demoted"] += 1
        if ledger is not None:
            try:
                from vulnclaw.core.pending_review import build_entry as _gate_build_entry

                ledger.append(_gate_build_entry(
                    kind="finding",
                    reason="no_differential_evidence",
                    finding=f,
                    extra={"gate": "diff_evidence_gate",
                           "gate_verdict": verdict or "(none)"},
                    review_id="RV-%04d" % (len(ledger) + 1),
                ))
            except Exception:  # noqa: BLE001 - 台账构造失败不阻断降级本身
                stats["ledger_skipped"] += 1
        else:
            stats["ledger_skipped"] += 1
        f["verdict"] = "pending_review"
        f["gate_demoted"] = True
    orch.findings = kept
    return stats


#: 噪声分桶标记 —— **必须**与 scripts/gt_check.py 的 _PROBE_MARKERS/_INFO_MARKERS 一致。
#: drift 守卫：tests/test_report_noise_breakdown.py 会 AST 比对两份清单。
_NOISE_PROBE_MARKERS = ("疑似", "待确认", "发现候选", "blind")
_NOISE_INFO_MARKERS = (
    "安全头", "security headers", "版本泄露", "技术栈", "x-powered-by",
    "cache-control", "cors", "cookie",
)


def _classify_finding_noise(finding: Dict) -> str:
    """confirmed / probe / info / other —— 与 gt_check 同口径。"""
    blob = (str(finding.get("type") or "") + " " + str(finding.get("type_name") or "")).lower()
    if any(m in blob for m in _NOISE_PROBE_MARKERS):
        return "probe"
    if any(m in blob for m in _NOISE_INFO_MARKERS):
        return "info"
    if finding.get("verified") or finding.get("technical_confirmed"):
        return "confirmed"
    return "other"


def _noise_breakdown(findings) -> Dict:
    """把报告条目按确认/疑似/信息级/其它分桶，并给出对账口径。

    为什么放进报告：客户看"31 条漏洞"时无法区分 27 条确认与 4 条疑似；
    只给总数会让"疑似"冒充"确认"。此处显式拆分，且 probe 明细可追。
    """
    buckets = {"confirmed": 0, "probe": 0, "info": 0, "other": 0}
    probe_types: Dict[str, int] = {}
    for f in (findings or []):
        if not isinstance(f, dict):
            continue
        kind = _classify_finding_noise(f)
        buckets[kind] = buckets.get(kind, 0) + 1
        if kind == "probe":
            name = str(f.get("type") or "<no type>")
            probe_types[name] = probe_types.get(name, 0) + 1
    out = dict(buckets)
    out["total"] = sum(buckets.values())
    out["probe_types"] = dict(sorted(probe_types.items(), key=lambda kv: -kv[1])[:20])
    out["note"] = ("confirmed=已验证/技术确认；probe=疑似/待确认（oob 盲打等，属线索不是结论）；"
                   "info=安全头/版本类；other=未分类（需人工判断）。口径与 scripts/gt_check.py 一致。")
    return out


def _judge_provenance(findings) -> Dict:
    """报告级「结论出处」统计：多少条是工具下的、多少条是自研判据、多少条未标注。

    为什么进报告：口径换成"现成工具作主判据"之后，唯一的验证方式就是数比例。
    tool_share 低不可怕（业务逻辑类本来没有开源实现），**不可见**才可怕：
    没有这个字段，"工具到底有没有参与判定"永远只能靠读代码猜。
    """
    try:
        from vulnclaw.core.tool_triage import summarize_provenance
        out = summarize_provenance(findings)
        # 统计口径 = **过滤前**的 findings_ordered（与 noise_breakdown 同源）。
        # 报告 JSON 的 vulnerabilities 可能因后续合规/低危过滤而更少，两个数不同不是矛盾，
        # 但必须写在字段里，否则读者会把「14 条出处统计 / 1 条 vulnerabilities」当成 bug。
        out["scope"] = "pre_filter_findings"
        out["note"] = (
            "tool=现成工具下的结论（judged_by=tool:<name>，模板/规则可追溯）；"
            "builtin=自研判据（judged_by=builtin:<engine>，兜底路径）；"
            "unknown=未标注（历史条目/外部注入）。"
        )
        return out
    except Exception as _exc:  # noqa: BLE001 - 统计失败不得中断报告生成
        logger.debug(f"[report] 出处统计失败: {_exc}")
        return {"available": False}


def _queue_admission_snapshot(orch) -> Dict:
    """收尾准入闸门的运行快照（本次扫描是否停止接新活、拒了多少）。

    没有它，"队列为什么没跑完"在报告里永远只能靠猜；有了它，
    任何一轮都能回答：闸门关没关、什么原因、拒收多少、去重多少。
    """
    try:
        q = getattr(orch, "task_queue", None)
        if q is None:
            return {"available": False}
        adm = q.admission_state() if hasattr(q, "admission_state") else {}
        stats = q.get_stats() if hasattr(q, "get_stats") else {}
        return {
            "available": True,
            "closed": bool(adm.get("closed")),
            "reason": str(adm.get("reason") or ""),
            "min_priority": adm.get("min_priority"),
            "rejected": int(adm.get("rejected") or 0),
            "deduped": int((stats or {}).get("total_deduped") or 0),
            "param_rejected": int((stats or {}).get("total_param_rejected") or 0),
            "note": ("closed=true 表示本轮回合在收尾窗口停止接新活（只放行高优先级/受保护任务），"
                     "被拒任务已计入账本 dropped(queue_reject)；不是静默丢弃。"),
        }
    except Exception as _exc:  # noqa: BLE001 - 快照失败不得中断报告生成
        logger.debug(f"[report] 队列准入快照失败: {_exc}")
        return {"available": False}

def _collect_unreachable_surfaces(self, cap: int = 50) -> Dict:
    """未覆盖面登记：把"识别到但打不通/进不去"的业务面显式写进报告（2026-09-29 新增）。

    为什么必须有（用户实证）：报告此前只有"引擎×资产"的**调度**覆盖（coverage.json），
    完全没有"这块业务没测到、原因是卡在登录/风控/超时"的登记 —— 复核方会把
    「没测到」误读成「没问题」。赏金实战里最常见的恰恰是**业务无法触发**
    （登录/MFA/邀请制/地区限制/付费墙），这类必须留痕并写清原因。

    数据源＝HTTP 归档（`HTTP_ARCHIVE=1`；默认**只归档候选/异常**：状态 >=400、
    外部跳转、请求失败/无响应、引擎显式标记）⇒ 天然就是"被拒/打不通"的集合。
    纯本地读：不发任何请求、不解压；任何异常返回空结构（绝不影响出报告）。
    分类口径：401/403＝缺会话或权限；429＝被限流；5xx＝服务端错误；0＝无响应（超时/拒连）。
    """
    out: Dict = {"counts": {}, "auth_gated": [], "rate_limited": [],
                 "server_error": [], "no_response": [], "note": "",
                 "source": "http_archive", "window_start_ts": 0.0}
    try:
        import glob as _glob
        import json as _json
        from pathlib import Path as _Path
        from urllib.parse import urlparse as _up

        from vulnclaw.config import PROJECT_CACHE_DIR as _CACHE
    except Exception:  # noqa: BLE001 - If dependency is unavailable, abandon this field (does not affect the rest of the report)
        return out
    try:
        since = float(getattr(self, "_start_time", 0) or 0)
        out["window_start_ts"] = since
        buckets: Dict[str, Dict[str, Dict]] = {
            "auth_gated": {}, "rate_limited": {}, "server_error": {}, "no_response": {},
            "not_found": {},
        }
        pat = str(_Path(str(_CACHE)) / "http_archive" / "*.jsonl")
        for fp in sorted(_glob.glob(pat)):
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = _json.loads(line)
                        except Exception:  # noqa: BLE001 - Skip single-line corruption
                            continue
                        if not isinstance(rec, dict):
                            continue
                        if since and float(rec.get("ts") or 0) < since:
                            continue
                        _url = str(rec.get("url") or "")
                        if not _url.lower().startswith(("http://", "https://")):
                            continue
                        try:
                            _status = int(rec.get("status") or 0)
                        except Exception:  # noqa: BLE001 - Handle status exception as 'unresponsive'
                            _status = 0
                        _kind = ("auth_gated" if _status in (401, 403)
                                 else "rate_limited" if _status == 429
                                 else "server_error" if _status >= 500
                                 else "not_found" if _status == 404
                                 else "no_response" if _status == 0 else "")
                        if not _kind:
                            continue
                        _p = _up(_url)
                        _key = f"{str(rec.get('method') or 'GET').upper()} {_p.scheme}://{_p.netloc}{_p.path}"
                        _b = buckets[_kind]
                        if _key not in _b:
                            _b[_key] = {"endpoint": _key, "url": _url[:300],
                                        "status": _status,
                                        "reason": str(rec.get("candidate_reason") or "")[:160]}
            except Exception:  # noqa: BLE001 - Skip if reading a single archive file fails
                continue
        for _kind, _items in buckets.items():
            out["counts"][_kind] = len(_items)
            out[_kind] = [] if _kind == "not_found" else list(_items.values())[:cap]
        out["counts"]["total"] = sum(out["counts"].get(k, 0)
                                     for k in ("auth_gated", "rate_limited",
                                               "server_error", "no_response"))
        if out["counts"]["total"] or out["counts"].get("not_found"):
            out["note"] = (
                "下列业务面/接口本轮**未覆盖成功**（被拒/限流/错误/无响应）：auth_gated 多为"
                "需要登录态或更高权限（含 MFA/邀请制/地区限制），rate_limited 为被目标限流，"
                "server_error/no_response 为服务端错误或网络不可达；not_found 只给**计数**"
                "（404 数量，供 SPA/catch-all 目标参考，不逐条列举）。复核时**不要**把它们"
                "当作『已测且无问题』。数据源＝HTTP 归档（候选/异常请求；不含 200 正常流量）。"
            )
        else:
            out["note"] = ("本次扫描窗口内未观察到被拒/错误类请求"
                           "（或 HTTP_ARCHIVE 未开启、无候选流量）。")
    except Exception:  # noqa: BLE001 - Failure to register does not affect report generation
        logger.debug("[report] 未覆盖面登记跳过")
    return out


def _build_review_manifest_safe(orch) -> Dict:
    """构建人工审核清单（`review_manifest`），**任何异常都降级为空清单**。

    2026-10-03 新增。此前该字段全仓无人写入 ⇒ HTML 报告永远显示
    "✅ 无可疑线索，无需人工审核"（虚假安全感）。

    纪律：本函数在**报告生成的 dict 字面量里**被调用，属收尾路径——
    线索导出失败（目录无权限、context 缺失、字段异常）**绝不能中断出报告**，
    故全段 fail-safe；失败时返回 `{"total_clues": 0, "clues": []}`（等价于旧行为）。
    """
    empty = {"total_clues": 0, "clues": []}
    try:
        from vulnclaw.core.review_exporter import export_review_manifest
        ctx = getattr(orch, "context", None)
        if ctx is None:
            return empty
        import os

        from vulnclaw.config import PROJECT_CACHE_DIR
        out_dir = os.path.join(PROJECT_CACHE_DIR, "reports", "review_clues")
        target = str(getattr(orch, "target", "") or "")
        manifest = export_review_manifest(ctx, out_dir, target)
        return manifest if isinstance(manifest, dict) else empty
    except Exception as exc:  # noqa: BLE001 - Exporting clues does not affect report generation
        from vulnclaw.core.logger import logger
        logger.warning(f"[report] 人工审核清单构建失败（报告其余部分不受影响）: {exc}")
        return empty


def _wire_handoff_into_report(orch, report: Dict) -> None:
    """把移交包（handoff）接进报告落盘（2026-10-16 接线）。

    背景：`ai/orchestration/handoff.py::write_handoff` 写好后**全仓零生产调用点**，唯一读
    `settings.handoff_enabled`（settings.py:245，默认 True）的只有它自己 => 死配置。
    本函数是其**唯一**生产接线点：`_pending_review` 非空且开关为真时，在
    `_runtime_cache/reports/`（与 needs_review_* 同目录，口径对齐
    `runners/scan_runner.py:2833` 的 REPORT_DIR）落一份移交包，并把文件路径挂进
    `report["handoff_file"]`（handoff.py 内部已 INFO 落盘路径）。

    防重名口径：移交包文件名里的 `handoff_id` 含 `secrets.token_hex(2)`
    （handoff.py:193），同 target 同秒重复生成也不重名，与 scan_runner._uniq
    的"同秒不覆盖"目标一致。
    纪律：**handoff 绝不影响报告落盘** —— 全程 try/except，失败只 debug
    （与 `_build_review_manifest_safe` 同一降级纪律）。
    """
    try:
        if not settings.handoff_enabled:
            return
        if not list(getattr(orch, "_pending_review", None) or []):
            return
        import os

        from vulnclaw.ai.orchestration.handoff import write_handoff
        from vulnclaw.config import PROJECT_CACHE_DIR

        out_dir = os.path.join(PROJECT_CACHE_DIR, "reports")
        p = write_handoff(orch, out_dir=out_dir)
        if p:
            report["handoff_file"] = p
            logger.info(f"   [handoff] 移交包已随报告落盘: {p}")
    except Exception as exc:  # noqa: BLE001 - Handoff does not affect report writing
        logger.debug(f"[report] handoff 接线跳过: {exc}")


def _register_review_manifest_file(orch, report: Dict) -> None:
    """给 `review_manifest` 补上**导出文件路径**：`report["review_manifest_file"]`。

    背景（2026-10-16 核实）：`core/review_exporter.export_review_manifest` **已有**
    生产调用点（本模块 `_build_review_manifest_safe` -> report dict 的
    `review_manifest` 键，2026-10-03 接线），但只把**清单内容**进报告，写出的
    `manual_review_*.json` 文件路径从未回填 => 复核方拿不到文件位置。
    本函数**不新增导出**（避免双写），只回填本轮导出的文件路径：以 "mtime 距今
    <=120s" 判定是本轮产物（报告 dict 组装与登记间隔为毫秒级；陈旧文件必超窗）。
    前置 `review_clues` 非空校验与 `export_review_manifest` 的跳过口径一致
    （无线索 => 它根本不导出 => 不能拿上一轮的陈旧文件充数）。
    开关与 handoff 同一个 `settings.handoff_enabled`（两者都是"给复核方的导出物"）。
    失败只 debug：路径登记绝不影响报告落盘。
    """
    try:
        if not settings.handoff_enabled:
            return
        import os
        import time as _t

        _ctx = getattr(orch, "context", None)
        _clues = list(getattr(_ctx, "review_clues", None) or []) if _ctx else []
        if not _clues:
            return
        from vulnclaw.config import PROJECT_CACHE_DIR

        _dir = os.path.join(PROJECT_CACHE_DIR, "reports", "review_clues")
        _target = str(getattr(orch, "target", "") or "")
        _safe = _target.replace("https://", "").replace("http://", "").replace("/", "_")
        _now = _t.time()
        _fresh = [
            os.path.join(_dir, n)
            for n in os.listdir(_dir)
            if n.startswith(f"manual_review_{_safe}_") and n.endswith(".json")
            and (_now - os.path.getmtime(os.path.join(_dir, n))) <= 120
        ]
        if _fresh:
            _latest = max(_fresh, key=os.path.getmtime)
            report["review_manifest_file"] = _latest
            logger.info(f"   [review] 人工审核清单文件已登记: {_latest}")
    except Exception as exc:  # noqa: BLE001 - Path registration does not affect report writing
        logger.debug(f"[report] review_manifest 文件登记跳过: {exc}")


async def enrich_findings_with_intel(findings: List[Dict]) -> Dict:
    """P0-1：按 finding 里的 CVE 号回填 `kev_known_exploited` / `epss_score`。

    **为什么接在这一层**：`_generate_report` 是报告前唯一持有**完整** findings 的时点，
    而既有的 CWE/OWASP 回填就在同一函数内、且发生在排序**之前** ⇒ 回填结果能影响
    展示顺序（KEV 命中置顶）。接在各引擎里则要改三个引擎，且覆盖不到导入/历史源。

    **口径复用**：CVE 号一律用 `core.report_generator._extract_cve_ids` 抽 ——
    那是全仓唯一的 CVE 抽取口径（扫 type/url/evidence/ai_reason/reproduce_cmd 文本
    加 `cve_poc.cve_id`）。**不另发明第二套**，否则两处口径必然漂移。

    **失败处理**：整段包在 try/except 里。情报源不可达时 `fetch_*` 自己返回 `{}`
    并记 SKIPPED；这里只兜"连导入都失败"这类意外 —— **情报缺失绝不能让报告生不出来**。
    """
    stats = {"findings_with_cve": 0, "kev_hits": 0, "epss_hits": 0, "skipped": False}
    try:
        from vulnclaw.core.report_generator import _extract_cve_ids
        from vulnclaw.modules.intelligence import kev_epss

        await kev_epss.fetch_kev()
        await kev_epss.fetch_epss()

        for v in findings or []:
            if not isinstance(v, dict):
                continue
            cves = _extract_cve_ids(v)
            if not cves:
                continue
            stats["findings_with_cve"] += 1
            known = False
            best_epss = 0.0
            for cve in cves:
                info = kev_epss.lookup(cve)
                if info.get("kev_known_exploited"):
                    known = True
                best_epss = max(best_epss, float(info.get("epss_score") or 0.0))
            v["kev_known_exploited"] = bool(known)
            v["epss_score"] = round(best_epss, 6)
            if known:
                stats["kev_hits"] += 1
            if v["epss_score"] > 0:
                stats["epss_hits"] += 1
    except Exception as exc:  # noqa: BLE001 - Intelligence filling does not affect report generation
        stats["skipped"] = True
        logger.warning(f"🌐 [KEV/EPSS] 回填跳过（报告其余部分不受影响）: {exc}")

    if stats["findings_with_cve"]:
        logger.info(
            f"🌐 [KEV/EPSS] 回填 {stats['findings_with_cve']} 条带 CVE 的 finding："
            f"KEV 命中 {stats['kev_hits']} 条，EPSS 有分 {stats['epss_hits']} 条"
        )
    return stats


async def collect_host_forensics_for_report(orch) -> Dict:
    """P0-2 接线：报告相位**只读**采集本机主机侧时间线（Windows 事件日志 / Linux 认证日志）。

    为什么接在这一层：与上面的 KEV/EPSS 回填**同一时点** —— 报告生成前是唯一的全局收口，
    这里拿到的时间线随 report.json 一起落盘（键 `host_forensics`），复核方才能把
    "目标侧结果"与"扫描期间主机侧发生了什么（登录/提权/建用户）"对上。
    此前该采集器**包外零生产调用方**（孤岛：能力写好了但生产永远不跑），本条即为接线。

    只读纪律（与 `modules/forensics/host_collector.py` 的红线一致，两处都有守卫）：
      * 一律经 `run_tool('wevtutil')` 的 `qe` 只读查询采集，**不直连 subprocess**；
      * 权限不足 / 工具缺失 / 日志不存在 ⇒ 采集器返回 **SKIPPED + 人话原因**，
        本函数把 status/reason **照实**带进报告并显式记 warning —— 绝不静默消失、
        绝不伪造事件（伪造的时间线比没有时间线更危险）；
      * 任何异常都返回 SKIPPED 结构，**绝不影响出报告**（其余段落照常生成）。
    """
    skipped: Dict = {
        "version": "host-timeline-1",
        "scan_session_id": "",
        "platform": "",
        "status": "SKIPPED",
        "reason": "",
        "counts": {"events": 0},
        "events": [],
    }
    try:
        from vulnclaw.modules.forensics.host_collector import collect_host_timeline
    except Exception as exc:  # noqa: BLE001 - Non-importable collection module does not interrupt report generation
        logger.warning(f"[取证] 主机时间线模块导入失败，本段按 SKIPPED 记录: {exc}")
        skipped["reason"] = f"采集模块导入失败: {exc}"
        return skipped

    _target = str(getattr(orch, "target", "") or "unknown")
    _since = int(float(getattr(orch, "_start_time", 0) or 0))
    session_id = str(getattr(orch, "session_id", "") or "") or f"{_target}@{_since}"
    skipped["scan_session_id"] = session_id

    try:
        timeline = await collect_host_timeline(session_id)
    except Exception as exc:  # noqa: BLE001 - Collection exceptions do not interrupt report generation
        logger.warning(f"[取证] 主机时间线采集异常，本段按 SKIPPED 记录: {exc}")
        skipped["reason"] = f"采集异常: {exc}"
        return skipped

    if not isinstance(timeline, dict):
        logger.warning("[取证] 主机时间线返回非 dict，本段按 SKIPPED 记录")
        skipped["reason"] = "采集器返回类型异常"
        return skipped

    if str(timeline.get("status") or "") == "OK":
        logger.info(
            f"🧾 [取证] 主机时间线已并入报告："
            f"{int((timeline.get('counts') or {}).get('events') or 0)} 条事件"
            f"（platform={timeline.get('platform')}）"
        )
    else:
        # ⚠️ Must **mention** if unavailable/no permission/no logs (unavailable capabilities must not return empty silently),
        logger.warning(
            f"🧾 [取证] 主机时间线 SKIPPED（照实并入报告）: {timeline.get('reason')}"
        )
    return timeline


# ==========================================================================
#
# **Never** call `record_adjudication` - The judgment can only be given by an independent reviewer, the scanner cannot fill in itself.
# Failure contract: fail-open throughout, any exception only debug, **never affects report generation**.
# ==========================================================================

#: The real total is always retained in `adjudication_queue["total"]`.
_ADJUDICATION_QUEUE_CAP = 100


def _attach_adjudication_queue(orch, report: Dict) -> None:
    """接线：把独立裁决工作台的结果挂到报告 dict 上（就地修改，不回传）。

    - case 来源：`report["vulnerabilities"]`，为空时退回 `orch.findings`。
      **必须**在 dedupe 之后调用，否则同一漏洞会被算成多个 case。
    - `adjudication_queue` = {items, returned, total, truncated, reconstructable,
      reconstructability_rate}；items 取自 `cases_needing_adjudication`，即
      **≥Medium 全量 + 分层抽样**（低危 / 信息级**必须**作为独立层入样），
      每条附 `reconstructable` / `missing`（来自 `build_evidence_package`）。
    - `adjudication_summary` = `adjudication_report()` 聚合视图，另挂 `queue`
      子键记录本次队列侧口径（不覆盖上游契约键）。
    - fail-open：异常只 debug；**且不留半截键**（两个键都算完再一起落）。
    """
    try:
        from vulnclaw.core.adjudication import (
            adjudication_report,
            build_evidence_package,
            cases_needing_adjudication,
        )

        cases = report.get("vulnerabilities") or getattr(orch, "findings", None) or []
        cases = [c for c in cases if isinstance(c, dict)]

        # To recalculate reconstructability, it must be back to the original finding.
        case_by_id: Dict[str, Dict] = {}
        for _case in cases:
            _pkg = build_evidence_package(_case)
            case_by_id.setdefault(_pkg.get("case_id") or "", _case)

        items: List[Dict] = []
        for _row in cases_needing_adjudication(cases):
            if not isinstance(_row, dict):
                continue
            _item = dict(_row)
            _src = case_by_id.get(_item.get("case_id") or "")
            if _src is not None:
                _pkg = build_evidence_package(_src)
                _item["reconstructable"] = bool(_pkg.get("reconstructable"))
                _item["missing"] = list(_pkg.get("missing") or [])
            else:
                _item.setdefault("reconstructable", False)
                _item.setdefault("missing", [])
            items.append(_item)

        total = len(items)
        reconstructable = sum(1 for _r in items if _r.get("reconstructable"))
        rate = round(reconstructable / total, 4) if total else None
        returned = min(total, _ADJUDICATION_QUEUE_CAP)
        _truncated = total > _ADJUDICATION_QUEUE_CAP

        queue_payload = {
            "items": items[:returned],
            "returned": returned,
            "total": total,
            "truncated": _truncated,
            "reconstructable": reconstructable,
            "reconstructability_rate": rate,
        }
        queue_view = {
            "cases_considered": len(cases),
            "total": total,
            "returned": returned,
            "truncated": _truncated,
            "reconstructable": reconstructable,
            "reconstructability_rate": rate,
        }
        summary_payload = adjudication_report()
        if isinstance(summary_payload, dict):
            summary_payload["queue"] = queue_view
        else:
            summary_payload = {"ok": False, "queue": queue_view}
        report["adjudication_queue"] = queue_payload
        report["adjudication_summary"] = summary_payload
        _rate_txt = "N/A" if rate is None else f"{rate:.1%}"
        logger.info(
            f"⚖️ [裁决] 待裁决 {total} 条 / 可重建 {reconstructable} 条 / 覆盖率 {_rate_txt}"
        )
    except Exception as _exc:  # noqa: BLE001 - Failure to connect judgment does not affect report generation
        logger.debug(f"[裁决] 队列接线跳过: {_exc}")

_SEVERITY_BUCKETS = ("Critical", "High", "Medium", "Low", "Info", "Unknown")
_VERDICT_BUCKETS = ("confirm", "likely", "suspicious", "pending_review", "unknown")


def _norm_severity(raw) -> str:
    """归一化 severity 到报告用的六个桶之一（与 `severity_stats` 完全同口径）。"""
    if raw is None or not str(raw).strip():
        return "Unknown"
    s = str(raw).strip().capitalize()
    return s if s in _SEVERITY_BUCKETS else "Unknown"


def split_severity_by_verdict(findings) -> tuple[dict, dict]:
    """把 findings 分成「严重度 × verdict」两轨，返回 `(已确认严重度分布, verdict 分布)`。

    2026-11-05：headline 的 `severity_stats` **不区分 verdict**，把「待人工复核」的
    条目算成已确认高危。实测（testasp 02:23 报告）：`severity_stats.High=5`，而
    `verdict=="confirm" && severity=="High"` 只有 **2** 条 —— 另外 3 条
    （安全头综合评分 / 缺 STS / 缺 CSP）全是 `pending_review`。

    根因是「上游分了桶、headline 没分桶」：终稿门在 AI 缺席时刻意**保留 severity**
    （避免把 .env 原判 Critical 压成 Info 那类历史失真），只把 `verdict` 改
    `pending_review`，注释写明「绝不当成已确认」—— 但统计层三次重算
    （`:758-769` / 去重后重算 / `:994`）**零处读 verdict**，没兑现该意图。

    修法：**加分轨，不改旧键语义**（`docs/design/SEVERITY_RECONCILIATION_GAP.md`
    已定的「双轨」结论）。`severity_stats` 仍是「报告里出现的严重度分布」，
    `severity_stats_confirmed` 才是「其中已确认的」，`verdict_stats` 给出分档明细。
    旧键不动 ⇒ dashboard / mcp 四个消费方零破坏。

    抽成模块级纯函数是为了让**测试直接调它**（而不是复制一份等价判据 —— 本会话
    已经因「测试里手写等价物」制造过一次假红）。
    """
    sc_conf = dict.fromkeys(_SEVERITY_BUCKETS, 0)
    vs = dict.fromkeys(_VERDICT_BUCKETS, 0)
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        vd = str(f.get("verdict") or "").strip()
        vs[vd if vd in vs else "unknown"] += 1
        if vd != "confirm":
            continue
        sc_conf[_norm_severity(f.get("severity"))] += 1
    return sc_conf, vs


def _finalize_report_sections(orch, report: Dict) -> Dict:
    """R17e: build the four report sections, funnel and confirmation stats.

    Pure post-processing on the assembled report dict: never raises, never
    reorders ``vulnerabilities``; every failure degrades to skipping the field.
    """
    if not isinstance(report, dict):
        return report
    try:
        from vulnclaw.core.confirmation import (
            build_evidence_bundle as _build_bundle,
        )
        from vulnclaw.core.confirmation import classify as _cf_classify
        from vulnclaw.core.finding_schema import (
            KIND_ADVISORY as _KIND_ADVISORY,
        )
        from vulnclaw.core.finding_schema import classify_finding_kind as _kind_of
    except Exception:  # noqa: BLE001 - dependency missing: skip the whole block
        return report
    try:
        vulns = [v for v in (report.get("vulnerabilities") or [])
                 if isinstance(v, dict)]
        confirmed: list = []
        advisories: list = []
        fam_counter: Dict[str, int] = {}
        ai_dissent = 0
        safe_verify_executed = 0
        for v in vulns:
            cf = v.get("confirmation")
            if not isinstance(cf, dict) or not cf:
                try:
                    cf = _cf_classify(v)
                    v["confirmation"] = cf
                except Exception:  # noqa: BLE001
                    cf = {}
            if isinstance(cf, dict):
                if cf.get("ai_dissent"):
                    ai_dissent += 1
                _fam = str(cf.get("family") or "unknown")
                fam_counter[_fam] = fam_counter.get(_fam, 0) + 1
            if v.get("technical_verification"):
                safe_verify_executed += 1
            _vd = str(v.get("verdict") or "")
            if _vd == "confirm":
                try:
                    v.setdefault("evidence_bundle", _build_bundle(v))
                except Exception:  # noqa: BLE001
                    pass
                confirmed.append(v)
            elif _kind_of(v) == _KIND_ADVISORY:
                advisories.append(v)
            if _vd == "pending_review" or "待人工复核" in str(v.get("ai_verdict") or ""):
                _miss = list(cf.get("missing") or []) if isinstance(cf, dict) else []
                if _miss:
                    v.setdefault("missing_checks", _miss)
        pending_entries = [e for e in (report.get("pending_review") or [])
                           if isinstance(e, dict)]
        for e in pending_entries:
            if e.get("missing_checks"):
                continue
            try:
                _src = e.get("finding") if isinstance(e.get("finding"), dict) else e
                _miss2 = list(_cf_classify(_src).get("missing") or [])
                if _miss2:
                    e["missing_checks"] = _miss2
            except Exception:  # noqa: BLE001
                pass
        uncovered_rows: list = []
        _ubs = report.get("unreachable_business_surfaces")
        if isinstance(_ubs, dict):
            for _kind in ("auth_gated", "rate_limited", "server_error", "no_response"):
                _rows = _ubs.get(_kind)
                if not isinstance(_rows, list):
                    continue
                for _row in _rows:
                    if isinstance(_row, dict):
                        uncovered_rows.append({
                            "asset": str(_row.get("endpoint") or _row.get("url") or "")[:200],
                            "status": _row.get("status"),
                            "reason": _kind,
                        })
        _f = getattr(orch, "_funnel", None)
        _f = _f if isinstance(_f, dict) else {}
        _dropped = _f.get("dropped") if isinstance(_f.get("dropped"), dict) else {}
        dropped_top = [{"reason": k, "count": int(v)}
                       for k, v in sorted(_dropped.items(), key=lambda kv: -int(kv[1]))[:8]]
        _starved = int(getattr(orch, "_starved_engine_skips", 0) or 0)
        skipped_top = ([{"reason": "engine_starved", "count": _starved}]
                       if _starved else [])
        _atl = report.get("ai_token_ledger")
        _ai_calls = int((_atl or {}).get("calls") or 0) if isinstance(_atl, dict) else 0
        # HCS-3: converge the confirmed section into a deterministic actionable list
        try:
            from vulnclaw.core.dedupe import (
                ACTIONABLE_RULE as _ACTIONABLE_RULE,
                converge_confirmed_actionable as _converge_confirmed,
            )
            _actionable, _actionable_clusters = _converge_confirmed(confirmed)
        except Exception:  # noqa: BLE001 - convergence must never break the report
            _actionable, _actionable_clusters = list(confirmed), []
            _ACTIONABLE_RULE = {}
        report["sections"] = {
            "confirmed": _actionable,
            "pending_review": pending_entries,
            "advisories": advisories,
            "uncovered": uncovered_rows,
        }
        report["confirmed_vulnerabilities"] = _actionable
        report["confirmed_raw_count"] = len(confirmed)
        report["actionable_confirmed_count"] = len(_actionable)
        report["actionable_folded_count"] = max(0, len(confirmed) - len(_actionable))
        report["actionable_clusters"] = _actionable_clusters
        report["actionable_rule"] = dict(_ACTIONABLE_RULE)
        report["funnel"] = {
            "tasks_generated": int(report.get("total_tasks") or 0),
            "tasks_executed": int(report.get("processed_tasks") or 0),
            "engine_hits": int(_f.get("engine_hits") or 0),
            "queued_verify": int(_f.get("queued_for_verify") or 0),
            "confirmed": len(confirmed),
            "confirmed_actionable": len(_actionable),
            "pending": len(pending_entries),
            "dropped_top": dropped_top,
            "skipped_top": skipped_top,
        }
        report["confirmation_stats"] = {
            "safe_verify_executed": safe_verify_executed,
            "ai_calls": _ai_calls,
            "ai_dissent": ai_dissent,
            "by_family": dict(fam_counter),
        }
    except Exception as _exc:  # noqa: BLE001 - sections must never break the report
        logger.debug(f"[report] four sections skipped: {_exc}")
    return report


async def _generate_report(self) -> Dict:
    from vulnclaw.core.scanner import get_engine_inventory

    try:
        from vulnclaw.core.finding_schema import split_core_ineligible

        _kept, _dropped, _by_cat = split_core_ineligible(self.findings)
        if _dropped:
            logger.info(
                f"🛡️ [合规模式] 按 HackerOne 核心不合格清单过滤 {len(_dropped)} 条（不计奖金）: "
                + ", ".join(f"{k}×{v}" for k, v in sorted(_by_cat.items(), key=lambda x: -x[1])[:8])
            )
            self.findings = _kept
            self._compliance_filtered = _dropped
    except Exception as _exc:  # noqa: BLE001 - Compliance filtering exceptions do not affect report
        logger.debug(f"[合规模式] 过滤跳过: {_exc}")

    # Task A 差分证据门禁（2026-11-29）：必须在任何统计/排序/台账汇总之前执行，
    # ⇒ severity_count / noise_breakdown / pending_review_summary 读到的都是门禁后的口径。
    # 无差分证据且低确信的发现不进主报告，转入待复核台账（reason=no_differential_evidence）。
    # P2-7 第二杠杆：报告出口 retro 锚点兜底 —— 引擎已判定 exploitable/ab_verified
    # 等真实差分观测的 finding，若仍缺锚点字段，从 finding 自身观测补齐
    # （matched_param 取 parameter；diff_text 引用 verify 方法，绝不编造）。
    try:
        from vulnclaw.core.anchor_evidence import inject_anchor_evidence as _inject_anchor
        for _f in (self.findings or []):
            if isinstance(_f, dict) and _f.get("differential_confirmed") and not _f.get("diff_text"):
                _diff = _f.get("differential") if isinstance(_f.get("differential"), dict) else None
                _inject_anchor(_f, _diff, _f.get("parameter") or _f.get("param"))
    except Exception as _anchor_exc:  # noqa: BLE001 - 锚点兜底失败不影响出报告
        logger.debug(f"[差分锚点兜底] 跳过: {_anchor_exc}")
    _gate_stats: Dict = {}
    try:
        _gate_stats = apply_diff_evidence_gate(self)
        if int(_gate_stats.get("demoted") or 0):
            logger.warning(
                "🚧 [差分证据门禁] %d/%d 条发现缺差分证据且低确信 → 转入待复核台账"
                "（reason=no_differential_evidence，明细见报告 pending_review，快照见 diff_evidence_gate）"
                % (int(_gate_stats.get("demoted") or 0), int(_gate_stats.get("checked") or 0))
            )
    except Exception as _gate_exc:  # noqa: BLE001 - 门禁故障只降级，绝不影响出报告
        logger.debug(f"[差分证据门禁] 跳过: {_gate_exc}")
        _gate_stats = {}

    elapsed = int(time.time() - self._start_time)
    severity_count = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0, "Unknown": 0}
    _severity_missing = 0
    for v in self.findings:
        _sev_raw = v.get("severity")
        if _sev_raw is None or not str(_sev_raw).strip():
            sev = "Unknown"
            _severity_missing += 1
        else:
            sev = str(_sev_raw).strip().capitalize()
        if sev in severity_count:
            severity_count[sev] += 1

    remediation_index: Dict[str, Dict] = {}
    remediated = 0
    for v in self.findings:
        matched = _match_cwe(v.get("type", ""))
        if not matched:
            continue
        cwe, owasp, suggestions = matched
        v.setdefault("cwe", cwe)
        v.setdefault("owasp", owasp)
        v.setdefault("remediation", list(suggestions))
        remediated += 1
        entry = remediation_index.setdefault(
            cwe,
            {"cwe": cwe, "owasp": owasp, "vuln_types": [], "suggestions": list(suggestions)},
        )
        vtype = str(v.get("type", ""))
        if vtype and vtype not in entry["vuln_types"]:
            entry["vuln_types"].append(vtype)

    # Must call before the following sorting: KEV hits must participate in sorting key (top),
    intel_stats = await enrich_findings_with_intel(self.findings)
    if intel_stats.get("kev_hits"):
        logger.warning(
            f"🌐 [KEV] {intel_stats['kev_hits']} 条 finding 命中 CISA 已知被利用漏洞，"
            "已在报告内置顶"
        )

    # Read-only + degradable (no permission/no logs ⇒ SKIPPED + reason), exceptions do not affect report generation.
    # Guardian: tests/test_forensics_collector.py::test_report_phase_is_a_real_production_call_site
    host_forensics = await collect_host_forensics_for_report(self)

    # Track 2 2.2: Double engine cross-verification priority display (severity → cross-verification → confidence → original order)
    # Track 2 2.2 + D3: Solid evidence highest priority → severity → cross-verification → sigma → confidence → original order
    ordered = sorted(
        enumerate(self.findings),
        key=lambda pair: (
            0 if pair[1].get("kev_known_exploited") else 1,
            0 if (pair[1].get("exploited") or pair[1].get("exploit_verified")) else 1,
            -_SEVERITY_RANK.get(str(pair[1].get("severity", "Low")).strip().capitalize(), 0),
            0 if pair[1].get("cross_confirmed") else 1,
            -int(pair[1].get("sigma_score") or 0),
            -_confidence_rank(pair[1]),
            pair[0],
        ),
    )
    findings_ordered = [v for _i, v in ordered]
    sigma_stats: Dict = {}
    if settings.report_sigma_enable:
        for _v in findings_ordered:
            _sc, _bucket = _sigma_score(_v)
            _v["sigma_score"] = _sc
            _v["sigma_bucket"] = _bucket
            _v.setdefault("evidence_chain", _build_evidence_chain(_v))
            sigma_stats[_bucket] = sigma_stats.get(_bucket, 0) + 1
    cross_confirmed_count = sum(1 for v in self.findings if v.get("cross_confirmed"))
    try:
        from vulnclaw.core.pending_review import summarize as _pr_summarize

        _pending_review_summary = _pr_summarize(list(getattr(self, "_pending_review", []) or []))
    except Exception:  # noqa: BLE001 - Overview failure does not affect report generation
        _pending_review_summary = {}

    # Agent assumes ledger into pending review ledger - otherwise, the assumptions proposed by external agents will never be seen (written ≠ connected).
    _agent_hyp_rows = []
    try:
        from pathlib import Path as _P
        import json as _json
        from vulnclaw.core.pending_review import build_entry as _build_entry
        _hyp_path = _P("_runtime_cache/audit/agent_hypotheses.jsonl")
        if _hyp_path.is_file():
            for _ln in _hyp_path.read_text(encoding="utf-8", errors="replace").splitlines():
                _ln = _ln.strip()
                if not _ln:
                    continue
                try:
                    _h = _json.loads(_ln)
                except Exception:  # noqa: BLE001 - Skip directly if single-line parsing fails
                    continue
                _agent_hyp_rows.append(_build_entry(
                    kind="finding", reason="agent_hypothesis",
                    finding={"type": _h.get("vuln_type"), "url": _h.get("url"),
                             "parameter": _h.get("param"), "payload": _h.get("payload"),
                             "confidence": _h.get("confidence")},
                    extra={"source": _h.get("extra", {}).get("source", "mcp_agent"),
                           "hypothesis_id": _h.get("hypothesis_id"),
                           "rationale": _h.get("rationale")},
                ))
        if _agent_hyp_rows:
            self._pending_review.extend(_agent_hyp_rows)
            logger.info("agent 假设收敛进待复核台账: %d 条" % len(_agent_hyp_rows))
    except Exception as _hyp_exc:  # noqa: BLE001 - Ledger merging failure does not affect report generation
        logger.debug("agent 假设台账并入失败（不影响报告）: %s" % _hyp_exc)

    # Place adjacent to ledger entry point: Both read the same agent_hypotheses.jsonl, must be viewed closely.
    try:
        _confirmation_funnel_summary = await _consume_agent_hypotheses(self, None)
    except Exception as _cf_exc:  # noqa: BLE001 - Funnel consumption does not affect report writing
        logger.debug("[agent假设] 漏斗消费调用失败（不影响报告）: %s" % _cf_exc)
        _confirmation_funnel_summary = {}
    # Maintain results when agent hypotheses produce output (identity contract is anchored by test_hypothesis_consumption.py:229).
    try:
        _verify_funnel = getattr(self, "_confirmation_funnel", None)
        if isinstance(_verify_funnel, dict) and int(_verify_funnel.get("total_events") or 0) > 0:
            if not _confirmation_funnel_summary or not int(_confirmation_funnel_summary.get("total_events") or 0):
                _confirmation_funnel_summary = _verify_funnel
    except Exception:  # noqa: BLE001 - Bottom-line failure maintains original value, never affects report writing.
        pass

    rate_stats = await self.get_rate_stats_cached()
    filter_stats = self.local_filter.get_stats()
    batch_stats = self.batch_processor.get_stats()
    queue_stats = self.task_queue.get_stats()
    balancer_stats = self.balancer.get_stats()
    balancer_stats = dict(balancer_stats or {})
    balancer_stats["_metric_note"] = (
        "按**引擎检查**计数（唯一自增点=total_engine_calls，"
        "record_success 的全部调用点都在 _execute_engine_check 内），"
        "**不是 LLM 调用数**。⇒ 某厂商计数为 0 不代表它没参与 AI 调用；"
        "真实调用数看 ai_token_ledger。计数字段本身未改动。"
    )
    balancer_stats["_metric_field"] = "success"
    model_stats = await self.get_model_stats_cached()
    ai_token_ledger: Dict = {}
    try:
        from vulnclaw.core_modules.metrics import UsageLedger

        _since = time.strftime('%Y-%m-%dT%H:%M:%S',
                               time.localtime(float(self._start_time)))
        _rows = [r for r in UsageLedger.rows() if str(r.get('ts') or '') >= _since]
        _by_model: Dict = {}
        _by_site: Dict = {}
        _tp = _tc = 0
        for _r in _rows:
            _p = int(_r.get('prompt_tokens') or 0)
            _c = int(_r.get('completion_tokens') or 0)
            _tp += _p
            _tc += _c
            for _bucket, _key in (
                (_by_model, f"{_r.get('provider') or ''}/{_r.get('model') or ''}"),
                (_by_site, str(_r.get('site') or '(unknown)')),
            ):
                _a = _bucket.setdefault(
                    _key, {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0})
                _a["calls"] += 1
                _a["prompt_tokens"] += _p
                _a["completion_tokens"] += _c
        ai_token_ledger = {
            "calls": len(_rows),
            "prompt_tokens": _tp,
            "completion_tokens": _tc,
            "total_tokens": _tp + _tc,
            "by_model": _by_model,
            "by_site": _by_site,
            "note": ("**真实** AI 调用数与 token 台账（metrics/usage.jsonl，本次扫描窗口内）。"
                     "同级的 ai_model_usage/per_model 是**选模型次数**（含重试/降级/被本地预筛"
                     "拦下的），不是计费调用数——估成本请用本字段。"),
        }
    except Exception as _exc:  # noqa: BLE001 - Ledger injection failure never affects report output.
        logger.debug(f"[report] AI 用量台账注入跳过: {_exc}")
    unreachable_surfaces = _collect_unreachable_surfaces(self)
    engine_inventory = get_engine_inventory()
    # Failure silently degraded to empty list, never allows audit field missing to interrupt report generation.
    try:
        from vulnclaw.ai.prompt_registry import used_versions as _pv
        prompt_versions = _pv()
    except Exception:  # noqa: BLE001 - Audit field downgrade
        prompt_versions = []
    report = {
        "target": self.target,
        "scan_time": __import__('datetime').datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "elapsed_seconds": elapsed,
        "total_tasks": queue_stats.get("total_added", 0),
        "processed_tasks": queue_stats.get("total_processed", 0),
        "total_engine_calls": self._total_engine_calls,
        "direct_findings": self._direct_findings,
        "nuclei_findings": self._nuclei_findings,
        "idor_findings": self._idor_findings,
        "cred_findings": self._cred_findings,
        "business_findings": self._business_findings,
        "api_version_findings": self._api_version_findings,
        "smuggling_findings": self._smuggling_findings,
        "http2_ws_findings": self._http2_ws_findings,
        "cache_poison_findings": self._cache_poison_findings,
        "verified_findings": len(self.findings),
        "engine_inventory": engine_inventory,
        "prompt_versions": prompt_versions,
        "vulnerabilities": findings_ordered,
        # 2026-11-19：把「确认 / 疑似 / 信息级」拆开，避免疑似条数冒充确认条数。
        "noise_breakdown": _noise_breakdown(findings_ordered),
        # 2026-11-19：收尾准入闸门快照（本轮回合是否停止接新活、拒收多少）。
        # 2026-11-19：结论出处（tool / builtin / unknown）实测比例 —— 让"工具作主判据"
        # 变成可量的数字，而不是口头承诺（口径见 core/tool_triage.py）。
        "judge_provenance": _judge_provenance(findings_ordered),
        "queue_admission": _queue_admission_snapshot(self),
        "severity_stats": severity_count,
        "severity_missing_count": _severity_missing,
        "pending_review": list(getattr(self, "_pending_review", []) or []),
        # `pending_review` = Standardized ledger details (reason enumeration + hint + minimal repro context);
        "pending_review_summary": _pending_review_summary,
        "agent_hypotheses_count": len(_agent_hyp_rows),
        # Overview of agent hypothesis lifecycle funnel (consumption / repetition / blocking reason / verdict distribution / verifier availability).
        "confirmation_funnel_summary": _confirmation_funnel_summary,
        # Task A（2026-11-29）：差分证据门禁快照 —— demoted>0 表示有发现被移出主报告、
        # 转入待复核台账（reason=no_differential_evidence，明细见 pending_review）。
        "diff_evidence_gate": _gate_stats,
"compliance_filtered_count": len(getattr(self, "_compliance_filtered", []) or []),
        "compliance_filtered": [
            {
                "type": str(_cf.get("type") or ""),
                "url": str(_cf.get("url") or "")[:300],
                "severity": str(_cf.get("severity") or ""),
                "source": str(_cf.get("source") or ""),
                "ineligible_category": str(_cf.get("ineligible_category") or ""),
                "ineligible_reason": str(_cf.get("ineligible_reason") or "")[:200],
            }
            for _cf in (getattr(self, "_compliance_filtered", []) or [])[:200]
            if isinstance(_cf, dict)
        ],
        "needs_review_note": (
            "本报告含扫描器自身判不准的条目：既未确认成洞、也未确认误报（引擎超时/阶段超时/"
            "OOB 无回调/合规拦截/catch-all 抑制/疑似型）。每条带 reason/hint/复现命令，"
            "供人工或 AI agent 二次验证；明细同目录 needs_review_*.md / .jsonl。"
        ),
        "cross_confirmed_count": cross_confirmed_count,
        "remediation": list(remediation_index.values()),
        "tech_stack": self._recon_brief.get("tech_stack", []),
        "subdomains": self._recon_brief.get("subdomains", []),
        "alive_assets": self._recon_brief.get("alive_assets", []),
        "nuclei_results": self._recon_brief.get("nuclei_results", []),
        "js_endpoints": self._recon_brief.get("js_endpoints", []),
        "crawled_endpoints": self._recon_brief.get("crawled_endpoints", []),
        "open_ports": self._recon_brief.get("open_ports", []),
        "found_dirs": self._recon_brief.get("found_dirs", []),
        # （`orchestrator.py:128 self.context = get_scan_context()`），
        # (2026-09-17 incident: It previously called an async method to get a coroutine, any connection would immediately fail),
        "review_manifest": _build_review_manifest_safe(self),
        "collaborator_domain": self._collaborator_domain,
        "ai_model_usage": model_stats,
        "ai_token_ledger": ai_token_ledger,
        "unreachable_business_surfaces": unreachable_surfaces,
        # status=SKIPPED with human-readable reason (do not fabricate events). See
        # `ai/orchestration/phases/phases_report.py::collect_host_forensics_for_report`。
        "host_forensics": host_forensics,
        "sigma_stats": sigma_stats,
        "phase_timings": dict(getattr(self, "_phase_timings", {}) or {}),
        "performance": {
            "rate_limiter": rate_stats,
            "local_filter": filter_stats,
            "batch_processor": {"enabled": True, **batch_stats},
            "smart_queue": queue_stats,
            "balancer": balancer_stats,
            # 2026-10-06 P0 (D2 Out-of-bounds): Out-of-bounds removal must be included in the report.
            "scope_enforcement": {
                "enabled": bool(getattr(self, "_d2_enabled", None)) or None,
                "dropped": int(getattr(self, "_d2_dropped", 0) or 0),
                "dropped_by_host": dict(getattr(self, "_d2_dropped_hosts", {}) or {}),
                "authorized_targets": [str(x) for x in
                                       (getattr(self, "_d2_authorized", None) or [])],
                "allowed_scope": [str(x) for x in
                                  (getattr(self, "_d2_scope_entries", None) or [])],
                "note": ("ALLOWED_SCOPE 只是**上界**（最多只许碰这些域）；"
                         "实际发包还需命中本轮**显式目标**。"
                         "dropped>0 即表示有任务因越界被剔除（未发任何请求）"),
            },
        },
        "summary": {
            "total_findings": len(self.findings),
            "critical": severity_count.get("Critical", 0),
            "high": severity_count.get("High", 0),
            "medium": severity_count.get("Medium", 0),
            "low": severity_count.get("Low", 0),
            "info": severity_count.get("Info", 0)
        }
    }
    logger.info("=" * 70)
    logger.info("Scan completed")
    logger.info(f"   ⏱️ 耗时: {elapsed}s")
    logger.info(f"   Tasks: {queue_stats.get('total_processed', 0)}")
    logger.info(f"   Engine calls: {self._total_engine_calls}")
    logger.info(f"   Findings: {len(self.findings)}")
    logger.info(f"      Nuclei: {self._nuclei_findings}")
    logger.info(f"      IDOR: {self._idor_findings}")
    logger.info(f"      Default credentials: {self._cred_findings}")
    logger.info(f"      Business logic: {self._business_findings}")
    logger.info(f"      API version: {self._api_version_findings}")
    logger.info(f"      Request smuggling: {self._smuggling_findings}")
    logger.info(f"      HTTP2/WS: {self._http2_ws_findings}")
    logger.info(f"      Cache poisoning: {self._cache_poison_findings}")
    other = len(self.findings) - self._nuclei_findings - self._idor_findings - self._cred_findings - self._business_findings - self._api_version_findings - self._smuggling_findings - self._http2_ws_findings - self._cache_poison_findings
    logger.info(f"      Other engines: {other}")
    logger.info("   🤖 AI 模型*选中*次数（含重试/降级/被本地预筛拦下；"
                "真实调用与 token 见报告 ai_token_ledger）:")
    for model, count in model_stats.get('per_model', {}).items():
        failures = model_stats.get('failures', {}).get(model, 0)
        logger.info(f"      {model}: {count} 次（失败: {failures}）")
    logger.info(f"   Critical: {severity_count.get('Critical', 0)}")
    logger.info(f"   High: {severity_count.get('High', 0)}")
    logger.info(f"   🔁 双引擎交叉确认: {cross_confirmed_count} 条")
    logger.info(
        f"   🛠️ 修复建议覆盖: {remediated} 条 / {len(remediation_index)} 类 CWE"
    )
    logger.info("=" * 70)
    try:
        from vulnclaw.core_modules.alerting import alert_findings

        await alert_findings(self.findings, min_severity="high")
    except Exception as e:  # noqa: BLE001
        logger.debug(f"告警发送跳过: {e}")
    # E1.3: Attack graph + TOP attack path (build failure does not block main report, degraded to skip).
    try:
        from vulnclaw.core.attack_graph import AttackGraph

        _ag = AttackGraph().build_from_report(report)
        report["attack_graph"] = _ag.to_json()
        report["attack_paths"] = _ag.top_attack_paths(top_k=5)
        logger.info(f"   E1 攻击图: {len(report['attack_paths'])} 条 TOP 攻击路径")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"E1 攻击图构建失败，报告降级跳过: {exc}")
    # (Keep the strongest for each fingerprint), eliminate duplicate findings from cross-engine/multi-path, retain ambiguous clusters separately.
    try:
        from vulnclaw.core.dedupe import deterministic_dedupe
        _raw = list(report.get("vulnerabilities") or [])
        _kept, _ambiguous = deterministic_dedupe(_raw)
        try:
            # 2026-12-12 (R11): 同簇路径变体折叠 —— struts2 复扫 47 条 CRLF-Cookie 洪水实证。
            # 折叠开关与阈值在 core/dedupe._fold_threshold 内读取（异常兜底默认开）。
            from vulnclaw.core.dedupe import _fold_path_variants, _fold_threshold
            _fold_min = _fold_threshold()
            if _fold_min >= 2:
                _kept, _folded_groups = _fold_path_variants(_kept, _fold_min)
                if _folded_groups:
                    _ambiguous = list(_ambiguous) + list(_folded_groups)
                    logger.info(
                        "   [去重] 路径变体折叠: %d 条折叠为 %d 个代表（同 host+type+param 仅 path 不同）"
                        % (sum(g.get("count", 0) for g in _folded_groups), len(_folded_groups))
                    )
        except Exception as _fold_exc:  # noqa: BLE001 - 折叠失败退回未折叠结果，绝不影响出报告
            logger.debug(f"路径变体折叠失败（忽略，保留未折叠结果）: {_fold_exc}")
        report["vulnerabilities"] = _kept
        try:
            _SEV_VALID = ("Critical", "High", "Medium", "Low", "Info")
            for _v in _kept:
                if not isinstance(_v, dict):
                    continue
                _sv = _v.get("severity")
                _sv_n = str(_sv).strip().capitalize() if _sv is not None else ""
                if _sv_n not in _SEV_VALID:
                    _t = str(_v.get("type") or "").upper()
                    _sv_n = "High" if "XXE" in _t else "Info"
                _v["severity"] = _sv_n
            logger.info("   [口径] severity 归一化: %d 条已统一 Title Case + 缺键兜底" % len(_kept))
        except Exception as _sev_exc:  # noqa: BLE001 - Normalization failure must not affect report writing.
            logger.debug(f"severity 归一化失败（忽略）: {_sev_exc}")
        try:
            _post = list(_kept)
            report["pre_dedupe_total"] = len(_raw)
            report["dedupe_merged_count"] = max(0, len(_raw) - len(_post))
            _sc = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0, "Unknown": 0}
            for _v in _post:
                _r = _v.get("severity") if isinstance(_v, dict) else None
                _s = "Unknown" if (_r is None or not str(_r).strip()) else str(_r).strip().capitalize()
                if _s in _sc:
                    _sc[_s] += 1
            report["severity_stats"] = _sc
            # **Preserve severity** (avoid downgrading .env Critical to Info type historical distortion),
            try:
                _sc_conf, _vs = split_severity_by_verdict(_post)
                report["severity_stats_confirmed"] = _sc_conf
                report["verdict_stats"] = _vs
            except Exception as _conf_exc:  # noqa: BLE001 - Track statistics must not affect report writing.
                logger.debug(f"已确认分轨统计失败（忽略）: {_conf_exc}")
            report["verified_findings"] = len(_post)
            # Note: This field only reflects **determination results**, does not mean the task was truly assigned to LLM.
            try:
                from vulnclaw.ai.orchestration.scheduling_autonomy import (
                    summarize_autonomy,
                )
                from vulnclaw.core.settings import settings as _sched_settings
                # ⚠️ Direct attribute access, **do not use getattr as a fallback** - this project's ratchet guardian.
                # (TestNoNewGetattrSettingsFallback) strictly prohibits adding new.
                # `getattr(settings, "x", default)`: It would turn "field not declared" into a silent default value failure.
                if bool(_sched_settings.scheduling_tier_report):
                    report["scheduling_autonomy"] = summarize_autonomy(
                        getattr(self, "_autonomy_decisions", []) or [],
                        tier=str(_sched_settings.scheduling_tier or ""))
            except Exception as _sa_exc:  # noqa: BLE001 - Statistics failure must not affect writing.
                logger.debug(f"scheduling_autonomy 统计失败（忽略）: {_sa_exc}")
            # Why must the report be generated: `eval_holdout` cross_role_access criterion read
            try:
                if hasattr(self, "_identity_evidence"):
                    report["identity_evidence"] = dict(self._identity_evidence or {})
                    report["identity_established"] = bool(
                        getattr(self, "_identity_established", False))
            except Exception as _id_exc:  # noqa: BLE001 - Identity field write failure must not affect writing
                logger.debug(f"identity_established 写入失败（忽略）: {_id_exc}")
            if isinstance(report.get("summary"), dict):
                report["summary"]["total_findings"] = len(_post)
                for _k, _kk in (("critical", "Critical"), ("high", "High"), ("medium", "Medium"),
                                ("low", "Low"), ("info", "Info")):
                    report["summary"][_k] = _sc.get(_kk, 0)
            logger.info("   [口径] 去重后重算派生计数: vulnerabilities=%d (pre=%d, merged=%d)" % (len(_post), len(_raw), int(report.get("dedupe_merged_count", 0))))
        except Exception as _recalc_exc:  # noqa: BLE001 - Recalculation failure must not affect report writing
            logger.debug(f"去重后口径重算失败（忽略）: {_recalc_exc}")
        if _ambiguous:
            report["dedupe_ambiguous"] = _ambiguous
            for _ag in _ambiguous:
                for _c in _ag.get("candidates", []):
                    _c["llm_pending"] = True
            logger.warning(
                f"   [去重] 合并 {len(_raw) - len(_kept)} 条重复；{len(_ambiguous)} 簇语义疑似"
                f"（暂未接入 LLM 裁决，全部保留备查，报告命中 dedupe_ambiguous 字段）"
            )
        else:
            logger.info(f"   [去重] 合并 {len(_raw) - len(_kept)} 条重复 finding")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[去重] 失败，跳过（保留原始 findings）: {exc}")
    # SP10: finding lifecycle ledger + comparison grouping (failure does not block main report)
    from vulnclaw.core.finding_lifecycle import apply_lifecycle

    report = apply_lifecycle(report)

    # Place before report dict assembly, return - purely enhancement, any failure only downgrade, never affects report writing.
    _wire_handoff_into_report(self, report)
    _register_review_manifest_file(self, report)
    # **Must be done after deduplication** (see above 'P1-6 Deduplication Closure' block): otherwise, the same vulnerability will be counted as multiple cases.
    _attach_adjudication_queue(self, report)
    _finalize_report_sections(self, report)
    return report

# ==========================================================================
#
#   Opus : "nothing consumes a submitted hypothesis and drives it through
#           targeted confirmation."
#   Astra: "Lifecycle: submitted → triaged → confirmation_planned → executing
#           → adjudicated。Preserve execution state separately from verdict."
# Fail-open contract: throughout, any exception only debug, **never affects report writing**.
# ==========================================================================

_AGENT_HYP_SOURCE = "_runtime_cache/audit/agent_hypotheses.jsonl"
_AGENT_HYP_CASES = "_runtime_cache/audit/hypothesis_cases.jsonl"
_CONFIRMATION_FUNNEL_METRICS = "_runtime_cache/metrics/confirmation_funnel.jsonl"

_HYP_STATE_ORDER = ("submitted", "triaged", "confirmation_planned", "executing", "adjudicated")
_HYP_BUDGET_SECONDS = 120.0
_HYP_BUDGET_REQUESTS = 20
# Vulnerability family with multi-role preconditions (IDOR/Unauthorized Access): cannot get ≥2 roles ⇒ **blocked** (missing execution prerequisite)
_HYP_MULTIROLE_TOKENS = ("idor", "bola", "越权", "authz", "access_control", "unauthorized")

_HYP_FAMILY_MAP = (
    (("idor", "bola", "越权", "authz", "access_control", "unauthorized"), "cross_identity"),
    (("oob", "blind", "ssrf", "xxe", "rce", "log4j"), "oob_blind"),
    (("timing", "race", "竞争", "time_based"), "timing"),
)


def _hyp_family(vuln_type):
    """漏洞类型 ⇒ verifier 候选族；无映射返回 ""（**不猜**）。"""
    _vt = str(vuln_type or "").lower()
    for _toks, _fam in _HYP_FAMILY_MAP:
        if any(_t in _vt for _t in _toks):
            return _fam
    return ""


def _hyp_state_rank(state):
    """状态在状态机中的序号；非状态机成员（如 duplicate）返回 -1。"""
    try:
        return _HYP_STATE_ORDER.index(str(state))
    except ValueError:
        return -1


def _normalize_hyp_verdict(res):
    """verifier 返回值 ⇒ confirmed / refuted / inconclusive（**恒不为空串**）。"""
    _v = ""
    if isinstance(res, dict):
        _v = str(res.get("verdict") or res.get("status") or res.get("result") or "").strip().lower()
        if not _v and isinstance(res.get("confirmed"), bool):
            _v = "confirmed" if res["confirmed"] else "refuted"
    elif isinstance(res, bool):
        _v = "confirmed" if res else "refuted"
    elif isinstance(res, str):
        _v = res.strip().lower()
    return {"confirmed": "confirmed", "true": "confirmed", "pass": "confirmed",
            "vuln": "confirmed", "refuted": "refuted", "false": "refuted",
            "fail": "refuted", "safe": "refuted"}.get(_v, "inconclusive")


def _resolve_agent_verifier(orch=None):
    """间接取验证器：优先编排器钩子，其次 `core.exploit_verify.verify_candidate_family`。

    **为什么间接 + 降级**：验证器由另一路并行开发（仓内当前可能尚未落地）⇒ 取不到时
    记 `blocked: verifier_unavailable`，**不抛异常、不伪造结论**。
    """
    _hook = getattr(orch, "_verify_agent_hypothesis", None)
    if callable(_hook):
        return _hook
    try:
        from vulnclaw.core import exploit_verify as _ev

        _vfn = getattr(_ev, "verify_candidate_family", None)
    except Exception:  # noqa: BLE001 - Validator missing/import failure always downgrade, do not block main process
        _vfn = None
    return _vfn if callable(_vfn) else None


async def _invoke_agent_verifier(vfn, orch, probe):
    """按目标签名**适配调用** verifier，async / sync 皆可（awaitable 会被 await）。

    兼容两族形态：
      · **真实契约** `exploit_verify.verify_candidate_family(family, *, url, param, session, context=None)`
        ⇒ 按参数名装配关键字参数；`session` 取编排器自己的 HTTP session
        （`V100Orchestrator.session` 与 verifier 内部 `async_get(session=...)` 是同一类对象），
        无 session 时传 None —— 其契约把"无可用 session"明确表达为
        `execution_state="unavailable"`，属**合法输入**而非伪造。
      · 轻量实现：单参 `(probe)` / 双参 `(orch, probe)` / 零参。
    **真实实现是 async** ⇒ 本函数必须 async，否则只会拿到未 await 的协程（假接线）。
    """
    import inspect as _inspect

    try:
        _sig = _inspect.signature(vfn)
    except Exception:  # noqa: BLE001 - Signature not available ⇒ Call with single parameter
        _sig = None

    if _sig is not None and "family" in _sig.parameters:
        _names = _sig.parameters
        _kwargs = {}
        if "url" in _names:
            _kwargs["url"] = probe.get("url")
        if "param" in _names:
            _kwargs["param"] = probe.get("param")
        if "session" in _names:
            _kwargs["session"] = probe.get("session")
        if "context" in _names:
            _kwargs["context"] = {"case_id": probe.get("case_id"),
                                  "target": probe.get("target"),
                                  "source": probe.get("source")}
        _out = vfn(probe.get("family"), **_kwargs)
    elif _sig is None:
        _out = vfn(probe)
    else:
        _n = len([p for p in _sig.parameters.values()
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
                  and p.default is p.empty])
        if _n >= 2:
            _out = vfn(orch, probe)
        elif _n == 1:
            _out = vfn(probe)
        else:
            _out = vfn()
    if _inspect.isawaitable(_out):
        _out = await _out
    return _out


def _agent_role_count():
    """已登录角色数（多角色前置条件用）。取不到 ⇒ None ⇒ 记 blocked，**不猜**。"""
    try:
        from vulnclaw.core.auth.session_manager import get_session_manager

        return len(list(get_session_manager().get_roles() or []))
    except Exception:  # noqa: BLE001 - Role source unavailable ⇒ Precondition judgment is "unsatisfiable"
        return None


def _append_jsonl(path_like, rows):
    """append-only 追加：每行一条事件，**历史行永不重写**（不是覆盖写）。"""
    import json as _json
    from pathlib import Path as _P

    _p = _P(path_like)
    _p.parent.mkdir(parents=True, exist_ok=True)
    with _p.open("a", encoding="utf-8") as _fh:
        for _row in rows:
            _fh.write(_json.dumps(_row, ensure_ascii=False) + "\n")
    return len(rows)


def _read_consumed_keys(path_like):
    """从既有事件台账读回**已消耗**的 (target,url,param,vuln_type) ⇒ case_id。

    跨轮去重靠它：报告每轮都要重读同一份 `agent_hypotheses.jsonl`，没有这一层
    就会**每轮重复验证**同一个假设（去重必须落在台账上，而不是只靠单次进程内集合）。
    口径：只认 `to == "submitted"` 的**建档事件**行（duplicate 行本身不算已消耗）。
    """
    import json as _json
    from pathlib import Path as _P

    _out = {}
    _p = _P(path_like)
    if not _p.is_file():
        return _out
    for _raw in _p.read_text(encoding="utf-8", errors="replace").splitlines():
        _raw = _raw.strip()
        if not _raw:
            continue
        try:
            _row = _json.loads(_raw)
        except Exception:  # noqa: BLE001 - Bad line skipped (ledger is an append-only bypass object)
            continue
        if not isinstance(_row, dict) or _row.get("to") != "submitted":
            continue
        _k = (str(_row.get("target") or ""), str(_row.get("url") or ""),
              str(_row.get("param") or ""), str(_row.get("vuln_type") or ""))
        _out.setdefault(_k, str(_row.get("case_id") or ""))
    return _out


async def _consume_agent_hypotheses(orch, report=None):
    """消费 MCP agent 假设台账：状态机推进 + 真触发验证 + append-only 事件持久化。

    **异步**：真实 verifier（`exploit_verify.verify_candidate_family`）是 `async def`
    ⇒ 本函数必须 async 才能真的 await 它（sync 实现只会拿到未 await 的协程 = 假接线）。

    返回 `confirmation_funnel_summary`（计数分布 / 阻塞原因 / verifier 可用性）；
    `report` 为 dict 时同时写入 `report["confirmation_funnel_summary"]`。
    调用点若在报告 dict 组装**之前**，传 `None` 并在报告字面量里用返回值。

    **任何异常只 debug**：本函数绝不影响报告落盘（返回值恒为 dict）。
    """
    import json as _json
    import time as _t
    from hashlib import sha1 as _sha1
    from pathlib import Path as _P

    _summary = {
        "total": 0, "advanced": 0, "duplicate": 0, "cases": 0,
        "by_state": {}, "by_execution_state": {}, "by_verdict": {},
        "blocked_reason": {}, "verifier_available": False,
        "funnel_enabled": False, "funnel_events": 0,
        "prior_known": 0, "cases_file": _AGENT_HYP_CASES,
    }
    _cases = []
    _events = []

    def _bump(_bucket, _key):
        _summary[_bucket][_key] = _summary[_bucket].get(_key, 0) + 1

    def _emit(_case, _frm, _to, _reason, _dur):
        """一次状态迁移 ⇒ 一条事件（append-only 的最小单位）。"""
        _ev = {"ts": round(_t.time(), 6), "case_id": _case["case_id"],
               "hypothesis_id": _case["hypothesis_id"], "target": _case["target"],
               "url": _case["url"], "param": _case["param"],
               "vuln_type": _case["vuln_type"], "from": _frm, "to": _to,
               "reason": _reason, "execution_state": _case["execution_state"],
               "verdict": _case["verdict"], "duration_s": round(float(_dur or 0.0), 6)}
        _case["transitions"].append(_ev)
        _events.append(_ev)
        _case["state"] = _to

    try:
        try:
            _funnel_on = bool(settings.confirmation_funnel)
        except Exception:  # noqa: BLE001 - Configuration read failure ⇒ Considered off, do not block main process
            _funnel_on = False
        _summary["funnel_enabled"] = _funnel_on

        _src = _P(_AGENT_HYP_SOURCE)
        _seen = dict(_read_consumed_keys(_AGENT_HYP_CASES))
        _summary["prior_known"] = len(_seen)
        if _src.is_file():
            try:
                _vfn = _resolve_agent_verifier(orch)
            except Exception:  # noqa: BLE001 - Retrieval of validator failure ⇒ Equivalent to unavailable
                _vfn = None
            _summary["verifier_available"] = _vfn is not None

            for _raw in _src.read_text(encoding="utf-8", errors="replace").splitlines():
                _raw = _raw.strip()
                if not _raw:
                    continue
                try:
                    _h = _json.loads(_raw)
                except Exception:  # noqa: BLE001 - Single-line bad data skipped (merged with ledger at the same standard)
                    continue
                if not isinstance(_h, dict):
                    continue
                _summary["total"] += 1
                _vtype = str(_h.get("vuln_type") or _h.get("type") or "").strip()
                _url = str(_h.get("url") or "").strip()
                _param = str(_h.get("param") or _h.get("parameter") or "").strip()
                _extra = _h.get("extra") if isinstance(_h.get("extra"), dict) else {}
                _target = str(_h.get("target") or _extra.get("target")
                              or _extra.get("host") or "").strip()
                _hid = str(_h.get("hypothesis_id") or "").strip()
                _key = (_target, _url, _param, _vtype)
                _case_id = _hid or ("hyp_" + _sha1("|".join(_key).encode("utf-8")).hexdigest()[:16])
                _case = {
                    "case_id": _case_id, "hypothesis_id": _hid, "target": _target,
                    "url": _url, "param": _param, "vuln_type": _vtype,
                    "payload": _h.get("payload"), "confidence": _h.get("confidence"),
                    "source": str(_extra.get("source") or "mcp_agent"),
                    "rationale": _h.get("rationale"),
                    "state": "submitted", "execution_state": "", "verdict": "",
                    "blocked_reason": "", "role_count": None,
                    "budget": {"requests": 0, "elapsed_s": 0.0,
                               "max_requests": _HYP_BUDGET_REQUESTS,
                               "max_seconds": _HYP_BUDGET_SECONDS, "exhausted": False},
                    "transitions": [],
                }
                _cases.append(_case)

                _dup_of = _seen.get(_key)
                if _dup_of is not None:
                    _case["duplicate_of"] = _dup_of
                    _emit(_case, "submitted", "duplicate", "duplicate_of:" + _dup_of, 0.0)
                    _summary["duplicate"] += 1
                    _bump("by_state", "duplicate")
                    continue
                _seen[_key] = _case_id

                _t0 = _t.time()
                _emit(_case, "", "submitted", "hypothesis_received", 0.0)
                _emit(_case, "submitted", "triaged",
                      "classified:" + (_vtype or "unknown"), _t.time() - _t0)
                _summary["advanced"] += 1

                _multi = any(_tok in _vtype.lower() for _tok in _HYP_MULTIROLE_TOKENS)
                if _multi:
                    _case["role_count"] = _agent_role_count()
                _blocked_reason = ""
                if _multi and (_case["role_count"] is None or _case["role_count"] < 2):
                    _blocked_reason = "insufficient_roles"

                _emit(_case, "triaged", "confirmation_planned",
                      "plan:" + ("multi_role_probe" if _multi else "single_role_probe"),
                      _t.time() - _t0)

                _precheck = _blocked_reason or ("" if _vfn is not None else "verifier_unavailable")
                if _precheck:
                    # Final state stops at executing; the blocking reason is written on the last event's reason.
                    _case["execution_state"] = "blocked"
                    _case["blocked_reason"] = _precheck
                    _emit(_case, "confirmation_planned", "executing",
                          "blocked:" + _precheck, _t.time() - _t0)
                else:
                    _case["execution_state"] = "attempted"
                    _emit(_case, "confirmation_planned", "executing", "execution_started",
                          _t.time() - _t0)
                    _probe = {
                        "case_id": _case_id, "hypothesis_id": _hid, "target": _target,
                        "url": _url, "param": _param, "vuln_type": _vtype,
                        "payload": _h.get("payload"), "method": _h.get("method"),
                        "confidence": _h.get("confidence"),
                        "role_count": _case.get("role_count"), "source": _case["source"],
                        "family": _hyp_family(_vtype),
                        "session": getattr(orch, "session", None),
                    }
                    _t1 = _t.time()
                    _res = None
                    try:
                        _res = await _invoke_agent_verifier(_vfn, orch, _probe)
                    except Exception as _vex:  # noqa: BLE001 - Validator exception ⇒ Record blocked, do not throw
                        _case["execution_state"] = "blocked"
                        _case["blocked_reason"] = "verifier_error"
                        logger.debug("[agent假设] 验证器异常 %s: %s" % (_case_id, _vex))
                    _dur = _t.time() - _t1
                    _req = 0
                    if isinstance(_res, dict):
                        _req = int(_res.get("attempts") or _res.get("requests")
                                   or _res.get("request_count") or _res.get("probes") or 0)
                        _dur = float(_res.get("duration_s") or _dur)
                        _vstate = str(_res.get("execution_state") or "").strip().lower()
                        _case["verifier_result"] = {
                            "family": _res.get("family") or _probe.get("family"),
                            "verdict": _res.get("verdict") or _res.get("status") or "",
                            "execution_state": _vstate, "attempts": _req,
                            "reason": str(_res.get("reason") or "")[:300],
                            "duration_s": round(_dur, 6)}
                        if _vstate in ("blocked", "unavailable"):
                            _case["execution_state"] = "blocked"
                            _case["blocked_reason"] = "verifier_reported_" + _vstate
                    _case["budget"]["requests"] = _req
                    _case["budget"]["elapsed_s"] = round(_dur, 6)
                    _case["budget"]["exhausted"] = bool(
                        _req >= _HYP_BUDGET_REQUESTS or _dur >= _HYP_BUDGET_SECONDS)
                    if _case["budget"]["exhausted"] and _case["execution_state"] == "attempted":
                        _case["execution_state"] = "blocked"
                        _case["blocked_reason"] = "budget_exhausted"
                    if _case["execution_state"] == "blocked":
                        _case["verdict"] = ""
                        _emit(_case, "executing", "executing",
                              "blocked:" + _case["blocked_reason"], _t.time() - _t0)
                    else:
                        _case["verdict"] = _normalize_hyp_verdict(_res)
                        _emit(_case, "executing", "adjudicated",
                              "verdict:" + _case["verdict"], _t.time() - _t0)
                _bump("by_state", _case["state"])
                _bump("by_execution_state", _case["execution_state"] or "none")
                _bump("by_verdict", _case["verdict"] or "none")
                if _case["blocked_reason"]:
                    _bump("blocked_reason", _case["blocked_reason"])

        _summary["cases"] = len(_cases)
        _summary["funnel_events"] = len(_events)
        if _events:
            try:
                _append_jsonl(_AGENT_HYP_CASES, _events)
            except Exception as _pex:  # noqa: BLE001 - Ledger write failure does not affect report
                logger.debug("[agent假设] 事件台账写入失败: %s" % _pex)
            if _funnel_on:
                try:
                    _append_jsonl(_CONFIRMATION_FUNNEL_METRICS, [
                        {"ts": _e["ts"], "case_id": _e["case_id"], "from": _e["from"],
                         "to": _e["to"], "reason": _e["reason"],
                         "duration_s": _e["duration_s"]} for _e in _events])
                except Exception as _mex:  # noqa: BLE001 - Instrumentation failure does not affect report
                    logger.debug("[agent假设] 漏斗插桩写入失败: %s" % _mex)
        try:
            orch._hypothesis_cases = _cases
        except Exception:  # noqa: BLE001 - Compiler does not accept external attributes ⇒ Ignore (only for self-check within the process)
            pass
        if _cases:
            logger.info("agent 假设消费: %d 条（重复 %d / 阻塞 %d），状态分布 %s"
                        % (len(_cases), _summary["duplicate"],
                           _summary["by_execution_state"].get("blocked", 0),
                           _summary["by_state"]))
    except Exception as _exc:  # noqa: BLE001 - Consumption failure never affects report writing
        logger.debug("[agent假设] 生命周期消费失败（不影响报告）: %s" % _exc)

    if isinstance(report, dict):
        try:
            report["confirmation_funnel_summary"] = _summary
        except Exception:  # noqa: BLE001 - Injection failure does not affect report writing
            pass
    return _summary


__all__ = ['_generate_report']
from typing import Dict  # noqa: E402 - Deliberate env/sys.path prefix before import
