# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""独立裁决工作台（Independent Adjudication Workbench）。

存在理由（两个顶级复核模型给出的**同一处**缺口）
------------------------------------------------
Astra 原话：
    "Commission **independent adjudication** of all high-consequence cases, the five
     confirmations, and a stratified sample of the remainder. **Measure reviewer
     agreement, confirmed unique issues, unsupported severity assignments, and the
     causes of indeterminacy.** This step is **falsified as a useful evaluation
     foundation if reviewers cannot reconstruct cases from the recorded evidence.**"
Opus 原话：
    "Report precision and **resolution coverage** together... A low false-positive rate
     achieved by leaving everything unresolved does not qualify."

⇒ 本模块把这两句话变成**可运行的三件事**：

  1. build_evidence_package —— 把一条 finding 摊成**自解释证据包**：复核者**不查原始
     报告**就能重建 case，同时如实列出 missing（缺哪些重建要素）。这正是 Astra 的
     falsifier：**若 reviewer 无法据记录的证据重建 case，本步作废**。故本模块的第一
     价值不是"再判一次"，而是**暴露证据缺口**。
  2. record_adjudication / adjudication_report —— 记录**人工/独立复核者**的裁决并聚合出
     Astra 要的四个量（reviewer agreement、confirmed unique issues、unsupported
     severity、indeterminacy 原因）+ Opus 要的 resolution coverage。
  3. cases_needing_adjudication —— 待裁决清单：**全部 high-consequence** + 按
     severity x verdict **分层抽样**的余量（低危/信息级**必须**入样，否则 precision 的
     分母只覆盖高危，抽样偏差会把指标做成自证）。

三条设计红线（违反即失去工具价值）
----------------------------------
1. **本模块绝不产出裁决**。ADJUDICATION_VERDICTS 里刻意**没有** auto_* 一类的机器结论；
   模块内**不存在任何**"按规则猜一个 verdict"的代码路径。裁决只能由 record_adjudication
   从**人/独立复核者**写入，且 reviewer **强制非空**——无署名的裁决无法计算一致性，
   等同噪声。
2. **只搬运、不推断**。证据包只从 finding 的**已记录字段**取值：绝不解析 URL 去补
   parameter、绝不从 payload 猜 PoC、绝不把相似文本当 baseline comparison。
   因此 missing 反映的是**记录的真实缺口**，而不是本模块补全后的假象。
   （唯一例外：结构化字段 dict/list 会被序列化成文本搬运，因为那是**已记录**内容；
   布尔型如 response_evidence=True **不算**证据文本，只算一个标志位。）
3. **全 fail-open**。三个公开函数吞掉一切异常并返回部分结果（空包 / 空报告 / 空清单）：
   复核链路的异常绝不允许打断扫描主流程，也不允许让"聚合失败"看起来像"没有裁决"。
   record_adjudication 只在**业务校验失败**（无署名 / 非法 verdict / 空 case_id）时返回
   {"ok": False, ...}，其余异常一律记为 internal_error 并返回 ok: False。

落地形态：**append-only JSONL**（默认 _runtime_cache/audit/adjudications.jsonl）。
同一 case_id 被多个 reviewer 各判一次时**全部保留**（绝不覆盖）——不保留全部就算不出
agreement；覆盖写就等于把分歧抹平。
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vulnclaw.core.finding_schema import (
    EXECUTION_DEPTH_DEFAULT,
    EXECUTION_DEPTH_STATIC,
    normalize_execution_depth,
)
from vulnclaw.paths import RUNTIME_DIR

__all__ = [
    "ADJUDICATION_VERDICTS",
    "RECONSTRUCTABILITY_FIELDS",
    "CRITICAL_RECONSTRUCTABILITY_FIELDS",
    "DEFAULT_ADJUDICATIONS_PATH",
    "SOURCE_ORIGINS",
    "SOURCE_ORIGIN_INTERNAL",
    "SOURCE_ORIGIN_EXTERNAL",
    "EXTERNAL_AGENT_PROVENANCE_KEY",
    "EXTERNAL_FIELD_MAP",
    # 执行深度门禁（证据硬度；刻意**不在** RECONSTRUCTABILITY_FIELDS）
    "EXECUTION_DEPTH_GATE_SEVERITY_MIN",
    "WEAK_EXECUTION_DEPTHS",
    "DOWNGRADED_VERDICT_LABEL",
    "build_evidence_package",
    "record_adjudication",
    "adjudication_report",
    "cases_needing_adjudication",
    "resolve_source_origin",
    "split_by_source_origin",
    "import_external_finding",
]

# ============================================================
# 枚举与常量
# ============================================================

#: 裁决结论枚举。**刻意不含 auto_***：机器不得代替独立复核者下结论。
ADJUDICATION_VERDICTS: Tuple[str, ...] = (
    "confirmed",
    "rejected",
    "indeterminate",
    "insufficient_evidence",
)

#: 证据包"可重建性"检查项（Astra 的 falsifier 依据）。
#:
#: 2026-10-17 扩展：按检测类型补两类此前缺失、却决定"能否独立复核"的字段。
#:
#:   · reflection_location —— 反射型（XSS/Open Redirect）的必要证据。
#:     没有它就无法区分"载荷在 HTML body 里被原样回显"（可能真 XSS）与
#:     "载荷出现在 JSON 字符串/注释里"（无害回显）。缺此字段时复核方只能盲信。
#:
#:   · cross_identity_evidence —— 越权型（IDOR/水平垂直越权）的必要证据。
#:     越权**本质上是对比**：单个请求"返回了数据"证明不了越权，必须同时给出
#:     身份 A 的正常请求与身份 B 的越权请求、两个身份的角色、以及 B 拿到 A 资源
#:     的响应片段。这也是 cross_identity 候选族全部 blocked(missing_prerequisite)
#:     时无法自证的根因——不是验证器不work，是证据结构里根本没有位置放它。
#:
#: 两者都**不进入 CRITICAL 集**：缺失只记 missing，不否定可重建性（与既有口径一致）；
#: 且**只对适用的检测类型**进 missing（反射型 / 越权型，判定表见下方 _FIELD_APPLICABILITY，
#: 2026-10-18 落成代码 —— 此前无条件全列，等于给每条 SQLi 永久挂两个补不上的缺口）。
RECONSTRUCTABILITY_FIELDS: Tuple[str, ...] = (
    "url",
    "type",
    "parameter",
    "payload_or_poc",
    "observed_evidence",
    "baseline_comparison",
    "reproduce_command",
    "reflection_location",
    "cross_identity_evidence",
)

#: **关键项**：有这三项才可能重建"最小 case"（在哪个点、是什么问题、看到了什么）。
#: 缺任一项 ⇒ reconstructable=False（其余四项缺失只记 missing，不否定可重建性）。
CRITICAL_RECONSTRUCTABILITY_FIELDS: Tuple[str, ...] = (
    "url",
    "type",
    "observed_evidence",
)

# ============================================================
# 执行深度门禁（execution_depth gate）—— 「证据齐」≠「证据硬」
# ============================================================
#: 门禁的最低严重度：Medium 及以上才触发（Low/Info 不受影响，避免噪音）。
EXECUTION_DEPTH_GATE_SEVERITY_MIN = "Medium"

#: 视为「未在实际执行层取得证据」的深度档（纯静态 / 替身推演）。
WEAK_EXECUTION_DEPTHS: Tuple[str, ...] = (EXECUTION_DEPTH_STATIC, "mock")

#: 被门禁降级后的标记。**不是** ADJUDICATION_VERDICTS 的一员 —— reviewer 的原始
#: verdict 一字不改，本模块只给出降级标签与理由（呼应红线①「绝不产出裁决」）。
DOWNGRADED_VERDICT_LABEL = "suspected"

#: why_downgraded 固定文案（口径单一，便于跨条对比与统计）。
_WHY_DOWNGRADED_TEMPLATE = (
    "证据未在实际执行层取得（execution_depth={depth}，severity={severity}）："
    "该结论的证据只来自{weak_desc}，未在隔离沙箱或真实目标上实际执行取得，故 Medium 及以上降级为 suspected"
)
_WEAK_DESC = {
    EXECUTION_DEPTH_STATIC: "纯静态/模板匹配（无任何执行痕迹）",
    "mock": "替身/离线推演（非真实执行）",
}


def _resolve_execution_depth(
    execution_depth: Any = None,
    finding: Optional[Dict[str, Any]] = None,
) -> str:
    """取 execution_depth：显式参数优先，其次 finding 字段，再缺省一律 static。

    fail-safe：**没记录就按最弱处理**（绝不因缺记录而抬高结论）。
    """
    raw = execution_depth
    if raw is None and isinstance(finding, dict):
        raw = finding.get("execution_depth")
    return normalize_execution_depth(raw)


def _execution_depth_gate(verdict: Any, severity: Any, execution_depth: Any) -> dict:
    """Med+ 且证据硬度 ∈ {static, mock} ⇒ 降级为 suspected。

    只返回**降级标记 + 理由**，绝不改写 reviewer 原始 verdict（模块红线①）。
    Low/Info 不触发（避免把低危条目全染成 suspected 而成噪音）。
    """
    depth = normalize_execution_depth(execution_depth)
    sev = _norm_severity(severity)
    vd_text = str(verdict or "")
    med_plus = (
        _severity_rank(sev) >= _severity_rank(EXECUTION_DEPTH_GATE_SEVERITY_MIN)
    )
    downgrade = bool(med_plus and depth in WEAK_EXECUTION_DEPTHS)
    if not downgrade:
        return {
            "downgraded": False,
            "execution_depth": depth,
            "why_downgraded": "",
            "downgraded_from": vd_text,
            "effective_verdict": vd_text,
        }
    return {
        "downgraded": True,
        "execution_depth": depth,
        "why_downgraded": _WHY_DOWNGRADED_TEMPLATE.format(
            depth=depth,
            severity=sev,
            weak_desc=_WEAK_DESC.get(depth, _WEAK_DESC[EXECUTION_DEPTH_STATIC]),
        ),
        "downgraded_from": vd_text,
        "effective_verdict": DOWNGRADED_VERDICT_LABEL,
    }

#: **字段适用性表**：哪些检测类型才"该有"某一项重建字段（missing **只在这些字段上**算）。
#:
#: 2026-10-18 修正：2026-10-17 把 reflection_location / cross_identity_evidence 加进
#: RECONSTRUCTABILITY_FIELDS 时是**无条件**算 missing 的 —— 等于给每一条 SQLi / RCE /
#: 信息泄露 finding 永久挂上「缺 reflection_location + 缺 cross_identity_evidence」。
#: 而 missing 的唯一用途是"告诉采集侧该补什么"：恒挂的两项会把真实缺口淹没成噪音，
#: 信号彻底失效。模块 docstring 的口径本来就是**按检测类型**的，本表把那句话落成代码。
#:
#: 判定规则（判定输入 = 证据包自己报出的 type 文本，见 _resolve_field("type")，
#: 大小写不敏感的子串匹配）：
#:   · 命中某字段的关键词 ⇒ 该字段对该 type **适用**，缺了就进 missing。
#:     "适用"取**从宽**口径：宁可多报一个缺口，绝不漏报 —— 漏报会让复核者以为
#:     证据齐备，比噪音贵得多。
#:   · 未命中、且 type 文本**非空** ⇒ 该字段**不适用**，不因它计入 missing。
#:   · type **缺失 / 为空**（含非 dict 输入）⇒ 类型未知 ⇒ **fail-open**：全部 9 项
#:     都可适用（判不出类型时绝不因为"判不出"就少报缺口）。
#:   · 本表**没有**的字段 = 全类型适用：其余 6 项（url / type / payload_or_poc /
#:     observed_evidence / baseline_comparison / reproduce_command）是任何 case 都该有
#:     的重建要素；parameter 已按**参数型**检测类型收进本表（2026-10-18，实测归档
#:     671 条缺失里 (a) 无参数语义类型占绝对主导，见表内注释）。
#:
#: 每条规则的依据（"凭什么这些类型才要这项"）：
#:   · reflection_location —— 只有"载荷会出现在**响应体文本**里"的缺陷才需要区分
#:     「原样回显进 HTML body」（可能真 XSS）与「出现在 JSON 字符串/注释里」（无害回显）。
#:     故取：反射型 XSS / DOM XSS / HTML 注入 / 开放重定向 / CRLF(响应头注入) /
#:     SSTI（模板注入同样是"渲染回显"）。反向排除：SQLi 靠报错与布尔差分自证、
#:     RCE 靠命令回显自证、信息泄露靠响应内容自证 —— 与"回显在页面哪个位置"无关。
#:   · cross_identity_evidence —— 只有"本质是对比"的缺陷才需要两个身份：
#:     IDOR / 越权（水平·垂直）/ BOLA·BFLA / 未授权访问 / 访问控制失效。
#:     反向排除：SQLi 是单身份、单请求即可复现的缺陷，**没有"另一个身份"可给** ——
#:     要它等于要求证据里出现一个不存在的东西。
#:   · 关键词刻意**只放具体词**（"html injection" / "crlf" / "idor" …），**不放**
#:     "injection" / "注入" / "权限" 这类泛词：泛词会立刻把 "SQL Injection" / "SQL注入" /
#:     主机提权吸进来，正是本表要修掉的毛病（裸 "privilege"/"权限提升" 刻意不收：
#:     主机层提权不是"身份对比型"缺陷；Web 垂直越权已由"垂直越权"等词覆盖）。
_FIELD_APPLICABILITY: Dict[str, Tuple[str, ...]] = {
    "reflection_location": (
        "xss", "cross site scripting", "跨站脚本", "跨站", "反射型", "反射",
        "open redirect", "redirect", "重定向",
        "crlf", "response splitting", "响应拆分", "header injection", "响应头注入",
        "html injection", "html注入", "html 注入", "template injection", "ssti",
    ),
    "cross_identity_evidence": (
        "idor", "bola", "bfla", "越权", "水平越权", "垂直越权",
        "authz", "authorization", "access control", "访问控制",
        "unauthorized", "未授权",
    ),
    # 2026-10-18：parameter 从"全类型通用"改为**按类型适用**。
    # WHY（实测归档 1003 条 / unique case 347）：此前 parameter 无条件算 missing，
    # 671 条缺失里 (a) 合理缺失占绝对主导 —— Burp/安全头/信息泄露/DNS/CORS 等类型
    # 的检测目标本来就无"请求参数"语义（87 条 Strict-Transport-Security、70 条
    # Frameable、各 19 条 agent 安全头……），复核者重放它们根本不需要参数名；
    # 真正参数化的类型（SQLi/SSRF/SSTI/EL/IDOR候选等）实测 **273 条全部带
    # parameter、0 缺失**（引擎本来就会写）。逼无参数类型写参数只会把真信号
    # （"这条 SQLi 缺参数名，PoC 不可重放"）淹没在噪音里。
    # 判定输入仍是证据包自己报出的 type 文本（_resolve_field("type")），大小写
    # 不敏感子串匹配；先过 _FIELD_INAPPLICABILITY 黑名单（类型名含关键词但语义
    # 明确无参数，如 "X-XSS-Protection" 字面含 "xss"），再查本白名单。
    "parameter": (
        # 参数级注入族（中英文 + 缩写）：注入点=请求参数
        "sql", "nosql", "ldap", "inject", "注入", "ssti", "模板注入",
        # 反射/DOM 型：载荷落在哪个位置是复核必读（从宽：路径/DOM sink 位置也是"参数"）
        "xss", "reflected", "反射", "dom",
        # 重定向/SSRF/XXE/LFI/RFI/RCE/上传/文件读取/路径遍历
        "redirect", "重定向", "ssrf", "xxe", "lfi", "rfi", "文件读取", "文件包含",
        "路径遍历", "目录遍历", "traversal", "upload", "上传", "rce", "command",
        # 越权/对象级：REST 路径对象 ID 也是"参数"（复核重放必须知道改哪个 ID）
        "idor", "bola", "越权", "object level",
        # 业务参数滥用：短信/OTP/验证码/口令重置
        "sms", "短信", "otp", "验证码", "captcha", "password reset", "密码重置",
        # Burp 字面 "… in parameter"
        "parameter",
    ),
}

#: **字段不适用黑名单**（2026-10-18）：类型名**字面命中白名单关键词**、但语义明确
#: 无参数的排除表。优先级高于 _FIELD_APPLICABILITY 白名单。
#: WHY：实测归档里 "建议添加安全头: X-XSS-Protection"（19 条）字面含 "xss"、
#: "缓存键污染" 族含 "反射"（已带 param 键不受影响）、DNS/CORS/信息泄露类含
#: 各白名单泛词 —— 只靠白名单它们仍会被误挂 parameter 缺口。黑名单关键词刻意
#: 只放**具体头名/具体措辞**，不放 "cookie"/"缓存" 这类会被真参数型（DOM Cookie
#: 操纵、缓存键参数反射）反向误伤的裸词。
_FIELD_INAPPLICABILITY: Dict[str, Tuple[str, ...]] = {
    "parameter": (
        # 安全头 / 传输层 / 缓存策略（响应头问题，无请求参数语义）
        "安全头", "security headers", "综合评分", "strict transport", "hsts",
        "content security policy", "x-frame", "content-type-options",
        "referrer-policy", "permissions-policy", "x-xss-protection",
        "cache-control", "pragma", "明文传输", "缺少 hsts",
        "缓存策略", "cacheable", "缓存欺骗", "缓存键包含",
        # 帧/CORS/响应元数据
        "clickjacking", "frameable", "cors", "跨域", "max-age",
        # 信息泄露 / 暴露面（响应内容问题，无注入点）
        "信息泄露", "日志文件", "配置文件", "环境变量泄露", "敏感信息泄露",
        "源码", "source code", "email addresses", "js miner", "subdomains",
        "hidden http", "content type", "referer-dependent",
        # 白名单短词的字面误伤排除（实测归档逐条复核得出）：
        #   "cross-domain script include" 字面含 "dom"（domain ≠ DOM sink）；
        #   "Cookie manipulation (DOM-based)" 的注入点是页面 JS 里的 cookie 读写，
        #     Burp 样本不记录参数名（(a) 类）；"cross-origin resource sharing"
        #     字面含 "rce"（resou-rce 子串）；三者都是泛词子串假命中。
        "cross-domain", "cross-domain script",
        "cookie manipulation",
        "cross-origin resource sharing",
        # 资产发现 / DNS / 邮件 / WebSocket（端点与协议层，无参数）
        "graphql endpoint", "端点发现", "endpoint discovered", "endpoint found",
        "websocket", "spf", "dnssec", "dns_", "重绑定", "rebinding", "tls", "ssl",
        # Cookie 标志/属性（排除裸 "cookie" 以免误伤 DOM Cookie 操纵等真参数型）
        "cookie 标志", "cookie security", "cookie 属性",
    ),
}

#: 默认落盘：与 policy_ledger 同目录（_runtime_cache/audit/）。可注入覆盖（测试用 tmp_path）。
DEFAULT_ADJUDICATIONS_PATH: Path = RUNTIME_DIR / "audit" / "adjudications.jsonl"

# ============================================================
# 产出方标记（source origin）—— 2026-10-18，外部 agent 入站桥的地基
# ============================================================
# WHY 必须有这一层（否则 CP / ECR 指标被外部产出污染）：
#   裁决层的两个公开指标 —— ECR（scripts/judgment_metrics.py:evidence_completeness
#   直接调 build_evidence_package）与 CP（人工确认真漏洞 / 总 finding）—— 的**分母**
#   都来自"我方引擎产出的 finding 集合"。外部 agent（PentAGI 类）回流的候选点一旦
#   与自产 finding 混在同一张表里，就会出现两种必然的错误：
#     · 外部产出**证据很全** ⇒ ECR 被抬高，看起来"引擎证据质量提升"，实则只是
#       外部 agent 把证据写全了；
#     · 外部产出**证据很烂** ⇒ ECR 被压低，我方引擎被外部 agent 的贫证据拖累。
#   两种情况都不是"我方引擎变好/变坏"，却都会写进同一个分数。
#   ⇒ 产出方是 finding 的**属性**，必须在证据包里可读、可分组，指标才能按组算。
#
# 语义（刻意只有两档 + 未知档）：
#   · internal —— 我方确定性引擎 / 内置 AI Agent 产出（默认，无标记即此档）；
#   · external —— 外部 agent 回流的产出（**必须**带 provenance 键才算，见下）；
#   · unknown  —— 只在 split_by_source_origin 里出现，表示"读不出标记"。
#   默认值是 internal 而不是 external：既有全部调用点（报告接线 / 指标脚本 /
#   历史 finding）都不带标记，改成默认 external 会把历史数据整体误判。
SOURCE_ORIGIN_INTERNAL = "internal"
SOURCE_ORIGIN_EXTERNAL = "external_agent"
SOURCE_ORIGINS: Tuple[str, ...] = (SOURCE_ORIGIN_INTERNAL, SOURCE_ORIGIN_EXTERNAL)

#: 入站桥写入的 provenance 键名。证据包 context 下挂同名字段，供裁决层/统计区分。
EXTERNAL_AGENT_PROVENANCE_KEY = "external_agent_provenance"

#: 外部 agent 产出的**字段映射表**（外部字段名 → 我方 canonical 重建字段）。
#: 与 _FIELD_ALIASES 的关系：这里是"外部世界怎么叫"，那边是"我方历史怎么叫"。
#: 入站桥**先按本表归一，再交给 build_evidence_package**，因此 external 侧字段名
#: 永远不与内部别名混用 —— 外部 agent 就算交来一个叫 "evidence_chain" 的键，
#: 也不会被当成本方语义的历史别名（见 import_external_finding 的 staged 两段式）。
#:
#: 刻意**只收外部 agent 生态里真实出现过的键名**（PentAGI / 通用 LLM JSON 产出），
#: 不收我方别名表的键 —— 收了就等于让外部产出冒充内部字段。
#:
#: 两条刻意的**拒收**（对应任务书"不信任输入 / 不做推断补全"，宁可报 missing）：
#:   · **title / name / category 不收进 type**：任务书点名"不从 title 猜 type"。
#:     外部 agent 的 title 常常是 "Login page" / "Interesting endpoint" 这类描述，
#:     把它提升成 type 会**凭空造出一个关键字段**，让一条本该 missing 的记录变成
#:     reconstructable —— 这正是"推断补全"污染可重建性的入口。
#:     这些键改落 aux_text（**记录但不提升**）：复核者照样能看到原文，只是它不参与
#:     可重建性判定。
#:   · **description / summary 同理**：它们是叙述，不是缺陷类型。
#: 代价（已知、接受）：只给 title 不给 type 的 PentAGI 产出会被如实判 missing=type。
#: 这是正确的方向 —— 让外部 agent 的集成方去补字段，而不是让裁决层替它猜。
EXTERNAL_FIELD_MAP: Dict[str, Tuple[str, ...]] = {
    "url": ("url", "target", "target_url", "host", "endpoint", "affected_url", "location"),
    # 只收**显式声明类型**的键；title/name/category 见上（落 aux_text）
    "type": ("vuln_type", "vulnerability_type", "vulnerability", "type",
             "finding_type", "issue_type", "check", "rule"),
    "parameter": ("parameter", "param", "params", "injection_point", "input", "argument"),
    "payload_or_poc": ("payload", "poc", "proof_of_concept", "exploit", "request",
                       "http_request", "attack_vector"),
    "observed_evidence": ("evidence", "observed", "observation", "response",
                          "response_body", "response_snippet", "output", "details",
                          "evidence_text", "observed_evidence"),
    "baseline_comparison": ("baseline", "baseline_comparison", "control", "comparison",
                            "diff", "expected_vs_actual"),
    "reproduce_command": ("reproduce", "reproduce_command", "curl", "curl_command",
                          "replay", "reproduction", "steps_to_reproduce"),
    "severity": ("severity", "risk", "severity_level", "cvss_severity"),
    "confidence": ("confidence", "confidence_score", "score", "likelihood"),
    "agent_name": ("agent", "agent_name", "source_agent", "tool", "tool_name", "model"),
    # **非 canonical**：只留档给复核者读，绝不参与可重建性判定（见 build_evidence_package
    # 只解析 RECONSTRUCTABILITY_FIELDS 里的名字 ⇒ aux_text 天然是惰性的）。
    "aux_text": ("title", "name", "category", "claim", "description", "summary",
                 "impact", "detail", "rationale"),
}

#: 入站输入里**声明产出方**的键。若显式声明为 internal（或任何非 external 的值），
#: 导入器**不**打 external 标记 —— 否则任何外部 JSON 都能靠伪造声明污染统计。
_EXTERNAL_ORIGIN_DECLARATION_KEYS: Tuple[str, ...] = ("source_origin", "producer", "origin")

#: 归一后的严重度秩（与 report_generator.SEVERITY_RANK 同口径；未知/空按 Info 处理）。
_SEVERITY_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}
_SEVERITY_CANON: Dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

#: 字段别名表：**只搬运已记录字段**，不推断。（顺序即优先级）
_FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "url": ("url", "target_url", "target", "endpoint", "uri", "host", "location"),
    "type": ("type", "vuln_type", "vulnerability_type", "name", "title", "category", "check", "rule"),
    "parameter": ("parameter", "param", "parameters", "args", "argument", "injection_point", "query_param", "point"),
    "payload_or_poc": ("payload_or_poc", "payload", "payloads", "poc", "poc_file", "poc_path", "poc_sha256", "exploit", "reproduction"),
    "observed_evidence": ("observed_evidence", "evidence", "evidence_text", "response_snippet",
                          "evidence_chain", "response_body", "raw"),
    "baseline_comparison": ("baseline_comparison", "baseline", "baseline_response", "baseline_evidence",
                            "comparison", "diff", "delta", "control_comparison"),
    "reproduce_command": ("reproduce_command", "reproduce_cmd", "repro_cmd", "reproduction_command",
                          "curl_command", "replay_command"),
}

# 2026-10-17: 嵌套字段回填路径（Burp 导入类 finding 的 url 只在 reproduction.url 里）。
# WHY: 实测归档 506 条中 129 条缺顶层 url，全部是 Burp 安全头类；它们有 reproduction.url
# 与 curl_command，只是没回填顶层。别名表只读顶层键，读不到嵌套 => ECR 被这 129 条
# 压住（66.2% 上不去 90%）。这不是缺证据，是取值路径不全。
_NESTED_URL_PATHS: Tuple[Tuple[str, str], ...] = (
    ("reproduction", "url"),
    ("reproduction", "request_url"),
    ("chain_info", "url"),
    ("context", "url"),
)

#: insufficient_evidence 的缺失字段 Top N 长度（"证据采集要修哪里"的答案条目数）。
_MISSING_TOP_N = 10


# ============================================================
# 内部工具
# ============================================================

def _as_text(value: Any) -> str:
    """把**已记录**的值搬成文本。空 / 布尔 / 无法序列化的对象 ⇒ ""（视为缺失）。

    布尔**刻意不转文本**：response_evidence=True 是"报告宣称有响应证据"的标志位，
    不是证据本身；把它当证据会直接污染 Astra 的 falsifier 判定。
    """
    try:
        if value is None or isinstance(value, bool):
            return ""
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, (list, tuple)):
            parts = [_as_text(v) for v in value]
            return "\n".join(p for p in parts if p)
        if isinstance(value, dict):
            return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        return str(value).strip()
    except Exception:  # noqa: BLE001 - T15: 搬运层异常不得上传
        return ""


def _norm_severity(value: Any) -> str:
    try:
        key = str(value or "").strip().lower()
        return _SEVERITY_CANON.get(key, "Info")
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return "Info"


def _severity_rank(value: Any) -> int:
    try:
        return _SEVERITY_RANK.get(_norm_severity(value).lower(), 0)
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return 0


def _norm_verdict(value: Any) -> str:
    try:
        return str(value or "").strip().lower()
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return ""


def _case_id_for(finding: Dict[str, Any]) -> str:
    """稳定 case_id：优先用已记录的显式 id，否则由 (url|target|type|parameter) 摘要派生。

    稳定性是硬要求：两个 reviewer 拿到**同一条** finding 必须算出**同一个** case_id，
    否则 agreement 永远算成"每案各一人"。
    """
    for key in ("case_id", "finding_id", "finding_uid", "id"):
        val = finding.get(key)
        if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
            return str(val).strip()
    seed = "|".join(_as_text(finding.get(k)) for k in ("url", "target", "type", "parameter"))
    return "case_" + hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()[:16]


def _resolve_field(finding: Dict[str, Any], field: str,
                    staged_keys: Optional[Dict[str, Any]] = None) -> str:
    """按别名表取**已记录**的值。

    staged_keys（2026-10-18，外部 agent 入站桥专用）：当调用方传入本参数时，
    **只读这一份 dict**，完全不走内部 _FIELD_ALIASES / 嵌套回填。

    WHY 需要它（两段式归一，而不是给外部字段直接灌进 _FIELD_ALIASES）：
      外部 agent 的 JSON 字段名与外部世界同名（"evidence" / "title" / "command"），
      而 _FIELD_ALIASES 里的同名键是**我方历史报告**的语义。若把外部键直接并进别名表，
      一条外部产出里随手写的 "title" 就会被当成本方 finding 的 type、"command" 会被
      当成 reproduce_command —— 外部产出由此**冒充**内部字段，污染 source 标记之外的
      一切统计（且没有任何地方能看出它是外部的）。
      ⇒ 外部键先在 EXTERNAL_FIELD_MAP 下归一成 canonical 名（见 import_external_finding），
      再以 staged_keys 进入本函数：外部语义与我方语义**永不共用同一个键名空间**。
    """
    source: Dict[str, Any] = staged_keys if isinstance(staged_keys, dict) else finding
    aliases = ((field,) if isinstance(staged_keys, dict) else _FIELD_ALIASES.get(field, (field,)))
    for alias in aliases:
        if alias in source:
            text = _as_text(source.get(alias))
            if text:
                return text
    # 2026-10-17: url 专属嵌套回填（只对 url，避免其他字段过度猜测）。
    # Burp 导入的安全头/配置类 finding 把 url 放在 reproduction.url 里，顶层没有。
    if field == "url" and not isinstance(staged_keys, dict):
        for outer, inner in _NESTED_URL_PATHS:
            sub = finding.get(outer)
            if isinstance(sub, dict) and sub.get(inner):
                text = _as_text(sub.get(inner))
                if text:
                    return text
    return ""


def _applicable_reconstructability_fields(type_text: Any) -> List[str]:
    """按检测类型给出**适用**的重建字段 —— `missing` 只在这些字段上计算。

    为什么需要它：missing 的用途是"告诉采集侧该补什么"。把反射型 / 越权型的专属
    字段无条件算进每一条 finding 的 missing，等于让所有 SQLi / RCE / 信息泄露永久
    挂着两个永远补不上的缺口（它们**不该有**那两项），真信号被噪音淹没。

    规则（依据见 _FIELD_APPLICABILITY 的注释，本函数只做机械匹配、**不推断**任何值）：
      · type_text 为空（类型未知；含非 dict 输入、type 缺失/为空）⇒ **fail-open**：
        返回全部 RECONSTRUCTABILITY_FIELDS，绝不因为"判不出类型"就少报缺口；
      · 否则：本表没有的字段（通用项）恒适用；表里的字段仅在 type_text
        命中其关键词时适用（命中 = 从宽口径，宁可多报不误以为是齐备）。
      · **黑名单优先**（2026-10-18，_FIELD_INAPPLICABILITY）：类型名**字面命中**
        白名单关键词、但语义明确无该字段语义的（如 "建议添加安全头:
        X-XSS-Protection" 字面含 "xss"、实为响应头缺失），先被黑名单排除 ——
        白名单管"谁该有"，黑名单管"字面像但确实不该有"。
      · 判定只吃 evidence 里**已记录**的 type 文本，绝不从别的字段反推类型。

    注：判定输入就是证据包自己报出的 `evidence["type"]`（同一别名解析口径），所以
    复核者看到的 type 与"为什么这项没进 missing"永远自洽。可 monkeypatch
    `_FIELD_APPLICABILITY` 做反证（表清空 ⇒ 退化为旧的"无条件全量"行为）。
    """
    try:
        if not type_text:
            return list(RECONSTRUCTABILITY_FIELDS)
        low = str(type_text).lower()
        out: List[str] = []
        for field in RECONSTRUCTABILITY_FIELDS:
            inapplicable = _FIELD_INAPPLICABILITY.get(field)
            if inapplicable and any(k in low for k in inapplicable):
                continue                           # 黑名单：字面像但语义无参数
            keywords = _FIELD_APPLICABILITY.get(field)
            if not keywords:                       # 通用项：全类型适用
                out.append(field)
            elif any(k in low for k in keywords):
                out.append(field)
        return out
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return list(RECONSTRUCTABILITY_FIELDS)


def resolve_source_origin(finding: Any) -> str:
    """读 finding 上的**产出方标记**：external_agent / internal。绝不启发式推断。

    唯一判据是 provenance 键（EXTERNAL_AGENT_PROVENANCE_KEY）里 self-described 的
    origin 字段。没有该键 ⇒ internal（我方引擎产出的默认档）。

    WHY 不能靠 source / engine 文本猜：
      CP / ECR 的分组是**统计口径**。若按 "source" 字符串做子串匹配（"agent" in source），
      一条我方引擎的 source="react_agent" / "remote_agent"（真实存在，见
      ai/dispatcher.py:1414/1474）会被误判成外部产出 —— 我方 AI Agent 的产出被
      踢出内部指标，分母凭空少一块。故只认**显式写入的 provenance**。
    """
    try:
        if not isinstance(finding, dict):
            return SOURCE_ORIGIN_INTERNAL
        prov = finding.get(EXTERNAL_AGENT_PROVENANCE_KEY)
        if isinstance(prov, dict):
            origin = str(prov.get("source_origin") or "").strip().lower()
            if origin == SOURCE_ORIGIN_EXTERNAL:
                return SOURCE_ORIGIN_EXTERNAL
        return SOURCE_ORIGIN_INTERNAL
    except Exception:  # noqa: BLE001 - 标记读取失败 ⇒ 最保守的内部档（绝不反向误判）
        return SOURCE_ORIGIN_INTERNAL


def split_by_source_origin(findings: Sequence[Any]) -> Dict[str, List[Dict[str, Any]]]:
    """按产出方把 finding 分成三组：internal / external_agent / unknown。

    用途（**这是 CP / ECR 不被污染的唯一机制**）：指标脚本必须**分组**算，
    而不是把外部产出并进同一个分母。本函数只是分组器，**不改任何 finding**、
    也不重算证据包 —— 可重建性仍由 build_evidence_package 权威给出。

    - unknown 组 = 输入里**不是 dict** 的元素（伪造/坏数据）。刻意单列而不是并进
      internal：把无法解析的东西算成我方产出，等于让垃圾数据进入我方分母。
    - fail-open：任何异常返回**已分组的部分**（最坏为空三组），绝不抛。
    """
    out: Dict[str, List[Dict[str, Any]]] = {
        SOURCE_ORIGIN_INTERNAL: [],
        SOURCE_ORIGIN_EXTERNAL: [],
        "unknown": [],
    }
    try:
        for item in (findings or []):
            if not isinstance(item, dict):
                out["unknown"].append(item)  # type: ignore[arg-type]
                continue
            out[resolve_source_origin(item)].append(item)
        return out
    except Exception:  # noqa: BLE001 - 容错路径，单点异常不得中断主流程
        return out


def _target_path(path: Any) -> Path:
    if path is None:
        return Path(DEFAULT_ADJUDICATIONS_PATH)
    return Path(path)


def _iter_records(path: Path) -> Tuple[List[Dict[str, Any]], int]:
    """读 JSONL：坏行**跳过并计数**，绝不抛（聚合口径必须可见"读不了几行"）。"""
    records: List[Dict[str, Any]] = []
    malformed = 0
    if not path.exists():
        return records, malformed
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:  # noqa: BLE001 - 坏行跳过，不中断聚合
                malformed += 1
                continue
            if isinstance(obj, dict) and obj.get("case_id"):
                records.append(obj)
            else:
                malformed += 1
    return records, malformed


# ============================================================
# 1) 证据包
# ============================================================

def build_evidence_package(finding: dict, *, staged_keys: Optional[Dict[str, Any]] = None) -> dict:
    """把一条 finding 展开成**自解释**的证据包（供复核者不查原始报告就能重建 case）。

    返回 {"case_id","claim","evidence":{...},"missing":[...],"reconstructable":bool}
    （另附 context / why_not_reconstructable / applicable_fields / source_origin /
    external_agent_provenance 五个**附加**视图，不改动上述契约键）。

    staged_keys（2026-10-18，外部 agent 入站桥）：给出**已归一**的外部字段 dict 时，
    重建字段只从它取值（不走 _FIELD_ALIASES，理由见 _resolve_field）。cas_id（url/type/
    parameter）、severity、source 仍从 finding 读 —— 因为入站桥构造的 finding 里这些
    本来就是**我方 canonical 键**，不存在冒充问题。

    - missing 列出**该类型适用**的重建字段里缺失/为空（或值为布尔标志位）的项：
      6 项通用项恒适用；parameter 只对**参数型**检测类型适用（白名单 + 黑名单，
      见 _FIELD_APPLICABILITY / _FIELD_INAPPLICABILITY：Burp 安全头、信息泄露、
      点击劫持等本就无请求参数语义的类型不再被挂缺口）；reflection_location /
      cross_identity_evidence 只对**反射型 / 越权型** finding 适用 —— 一条 SQLi
      finding 缺这两项**不是**缺口，把它们算进 missing 只会让采集侧永远看到补不上
      的缺口、把真信号淹掉。type 未知/缺失/为空 ⇒ fail-open，照旧全列（判不出类型
      时绝不少报缺口）。
      applicable_fields 如实给出本次判定的适用集，供复核者核对 missing 的口径。
    - reconstructable = **关键项齐全**（url + type + observed_evidence）。
      其余项缺失（含两项类型专属项）不否定可重建性，只体现在 missing 里供采集侧修。
    - fail-open：任何异常都退回"未知包"（reconstructable=False 且 missing 全列），
      **绝不**因为异常而报"可重建"。
    """
    empty = {
        "case_id": "",
        "claim": "",
        "evidence": {f: "" for f in RECONSTRUCTABILITY_FIELDS},
        "context": {},
        "missing": list(RECONSTRUCTABILITY_FIELDS),
        "why_not_reconstructable": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
        "reconstructable": False,
        "expected_fields": list(RECONSTRUCTABILITY_FIELDS),
        "critical_fields": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
        "applicable_fields": list(RECONSTRUCTABILITY_FIELDS),
    }
    try:
        src = finding if isinstance(finding, dict) else {}
        _staged = staged_keys if isinstance(staged_keys, dict) else None
        evidence = {f: _resolve_field(src, f, _staged) for f in RECONSTRUCTABILITY_FIELDS}
        # 2026-10-18: missing 只在**该类型适用**的字段上算（见 _FIELD_APPLICABILITY）。
        # 判定吃的是 evidence["type"]（已记录、别名解析后）——不另外猜类型；type 空 ⇒ 全列。
        applicable = _applicable_reconstructability_fields(evidence.get("type") or "")
        missing = [f for f in applicable if not evidence.get(f)]
        why = [f for f in CRITICAL_RECONSTRUCTABILITY_FIELDS if not evidence.get(f)]
        sev = _norm_severity(src.get("severity"))
        claim_bits = [evidence["type"] or "(type?)", "in", evidence["url"] or "(url?)"]
        if evidence["parameter"]:
            claim_bits.append("param=" + evidence["parameter"])
        claim = " ".join(claim_bits) + " [severity=" + sev + "]"
        if evidence["payload_or_poc"]:
            claim += " payload=" + evidence["payload_or_poc"][:120]
        return {
            "case_id": _case_id_for(src),
            "claim": claim,
            "evidence": evidence,
            "context": {
                "severity": sev,
                "source": _as_text(src.get("source")) or _as_text(src.get("engine")),
                "engine_verdict": _as_text(src.get("verdict")) or _as_text(src.get("engine_confidence")),
                # 只搬标志位原文，**不作**为前提下结论（给人看的复核提示，不是裁决）。
                "recorded_flags": {k: src.get(k) for k in (
                    "rule_hit", "verified", "reproduced", "oob_success",
                    "cross_confirmed", "response_evidence", "confidence") if k in src},
            },
            "missing": missing,
            "why_not_reconstructable": why,
            "reconstructable": not why,
            "expected_fields": list(RECONSTRUCTABILITY_FIELDS),
            "critical_fields": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
            "applicable_fields": list(applicable),
            # 产出方标记（2026-10-18）：**只搬运已记录的标记**，绝不按启发式猜产出方
            # （"URL 长得像外部扫的"之类全是推断，会污染分组口径）。见 resolve_source_origin。
            "source_origin": resolve_source_origin(src),
            "external_agent_provenance": (
                dict(src.get(EXTERNAL_AGENT_PROVENANCE_KEY))
                if isinstance(src.get(EXTERNAL_AGENT_PROVENANCE_KEY), dict) else None
            ),
        }
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        empty_with_origin = dict(empty)
        # 异常路径也必须如实标产出方：外部产出**不得**因为异常而退回 internal
        # （那等于异常一发生就把外部数据洗成内部数据）。标记只依赖已记录的键，不依赖推断。
        try:
            empty_with_origin["source_origin"] = resolve_source_origin(
                finding if isinstance(finding, dict) else {})
            empty_with_origin["external_agent_provenance"] = None
        except Exception:  # noqa: BLE001 - 兜底：连标记都算不出时退回最保守的内部档
            empty_with_origin["source_origin"] = SOURCE_ORIGIN_INTERNAL
            empty_with_origin["external_agent_provenance"] = None
        return empty_with_origin


# ============================================================
# 2) 裁决记录（append-only）
# ============================================================

def record_adjudication(case_id, verdict, *, reviewer="", note="", unsupported_severity=False,
                        missing_fields: Optional[Sequence[str]] = None, path=None,
                        severity=None, execution_depth=None,
                        finding: Optional[Dict[str, Any]] = None) -> dict:
    """追加一条裁决记录（append-only JSONL，默认 _runtime_cache/audit/adjudications.jsonl）。

    校验（业务性拒绝，返回 {"ok": False, "reason": ...}）：
      - case_id 非空；
      - verdict 必须在 ADJUDICATION_VERDICTS 内；
      - reviewer **非空**（强制署名 —— 无署名裁决无法计算一致性，属噪声）。

    语义：**绝不覆盖既有记录**；同 case_id 多次裁决**全部保留**（用于算 agreement）。
    missing_fields 可选：记录该案被判 insufficient_evidence 时缺哪些字段，是
    adjudication_report() 里"缺失字段 Top N"的输入（不传则该案不进 Top N）。

    执行深度门禁（可选入参，向后兼容 —— 不传 severity ⇒ 按 Info 处理 ⇒ 不触发）：
      - severity：该案严重度；execution_depth：证据取得层 static/mock/container/live；
        finding：可选，直接从中读取 severity / execution_depth。
        execution_depth 缺省依次读 finding 字段、再缺省按 static（fail-safe）。
    门禁命中（Med+ 且 depth ∈ {static, mock}）时**不改写 verdict**，只在记录里追加
    effective_verdict="suspected" 与 why_downgraded 理由。
    """
    try:
        cid = str(case_id or "").strip()
        if not cid:
            return {"ok": False, "reason": "case_id_required"}
        vd = str(verdict or "").strip()
        if vd not in ADJUDICATION_VERDICTS:
            return {"ok": False, "reason": "invalid_verdict",
                    "allowed": list(ADJUDICATION_VERDICTS), "got": vd}
        rev = str(reviewer or "").strip()
        if not rev:
            # 无署名 ⇒ 无法归因 ⇒ 一致性指标无从计算 ⇒ 拒绝落盘（不是"降级记录"）。
            return {"ok": False, "reason": "reviewer_required"}
        missing: List[str] = []
        if missing_fields:
            try:
                missing = [str(x).strip() for x in list(missing_fields) if str(x).strip()]
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                missing = []
        sev_val = severity
        if sev_val is None and isinstance(finding, dict):
            sev_val = finding.get("severity")
        depth_val = _resolve_execution_depth(execution_depth, finding)
        gate = _execution_depth_gate(vd, sev_val, depth_val)
        record = {
            "ts": time.time(),
            "case_id": cid,
            "verdict": vd,
            "reviewer": rev,
            "note": str(note or ""),
            "unsupported_severity": bool(unsupported_severity),
            "missing_fields": missing,
            # 执行深度门禁产物（verdict 一字不改，只附加降级标记与理由）
            "severity": _norm_severity(sev_val),
            "execution_depth": depth_val,
            "effective_verdict": gate["effective_verdict"],
            "downgraded": gate["downgraded"],
            "why_downgraded": gate["why_downgraded"],
            "module": "adjudication",
        }
        target = _target_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
        # mode="a"：只追加。单次 write（行远小于 PIPE_BUF 量级）保证行完整。
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return {"ok": True, "record": record, "path": str(target), "append_only": True}
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return {"ok": False, "reason": "internal_error", "detail": str(exc)}


# ============================================================
# 3) 聚合视图
# ============================================================

def adjudication_report(path=None) -> dict:
    """聚合视图（供评估用）。fail-open：读不到就返回**空但结构完整**的报告。

    关键口径（写死在此，避免下游各自解读）：
      - per_verdict：全部记录的 verdict 计数（四条枚举恒存在，缺失记 0）。
      - reviewer_agreement：**按 case 分组，先取每个 reviewer 的"最新一次"裁决**；
        该 case 有 **>=2 个不同 reviewer** 才构成一组：组内 verdict 全同 ⇒ 一致。
        同一人重复裁决**不计**（那是自我重复，不是跨人一致）。
      - confirmed_unique_issues：**至少一条** confirmed 记录的**唯一** case 数。
      - unsupported_severity_count：标记 unsupported_severity 的**记录**条数。
      - insufficient_evidence_count：verdict=insufficient_evidence 的记录条数；
        insufficient_evidence_missing_top：这些记录里 missing_fields 的 Top-N 频次
        —— **这就是"证据采集要修哪里"的答案**。
      - resolution_coverage = (已解决 case 数) / (有裁决的 case 数)，单 case 取**最新**
        verdict，属于 {confirmed, rejected} 记已解决。（Opus 的指标：不给分母、靠"全判
        indeterminate"换低误报率 ⇒ coverage 掉下来。）
    """
    report: Dict[str, Any] = {
        "ok": True,
        "path": str(_target_path(path)),
        "exists": False,
        "records": 0,
        "malformed_lines": 0,
        "cases": 0,
        "reviewers": 0,
        "per_verdict": {v: 0 for v in ADJUDICATION_VERDICTS},
        "reviewer_agreement": {
            "cases_with_multiple_reviewers": 0,
            "consistent": 0,
            "inconsistent": 0,
            "agreement_rate": None,
            "disagreements": [],
        },
        "confirmed_unique_issues": 0,
        "unsupported_severity_count": 0,
        "insufficient_evidence_count": 0,
        "insufficient_evidence_missing_top": [],
        "resolved_cases": 0,
        "unresolved_cases": 0,
        "resolution_coverage": None,
        "case_verdicts": {},
    }
    try:
        target = _target_path(path)
        report["path"] = str(target)
        report["exists"] = target.exists()
        records, malformed = _iter_records(target)
        report["records"] = len(records)
        report["malformed_lines"] = malformed
        if not records:
            return report

        per_verdict = report["per_verdict"]
        reviewers = set()
        latest: Dict[str, Dict[str, Any]] = {}   # case_id -> 最后一条记录
        confirmed_cases = set()
        unsupported = 0
        insufficient = 0
        missing_counter: Dict[str, int] = {}

        for rec in records:
            cid = str(rec.get("case_id") or "").strip()
            vd = str(rec.get("verdict") or "").strip()
            rev = str(rec.get("reviewer") or "").strip()
            if vd in per_verdict:
                per_verdict[vd] += 1
            if rev:
                reviewers.add(rev)
            if vd == "confirmed":
                confirmed_cases.add(cid)
            if rec.get("unsupported_severity"):
                unsupported += 1
            if vd == "insufficient_evidence":
                insufficient += 1
                for fld in (rec.get("missing_fields") or []):
                    key = str(fld).strip()
                    if key:
                        missing_counter[key] = missing_counter.get(key, 0) + 1
            latest[cid] = rec

        report["cases"] = len(latest)
        report["reviewers"] = len(reviewers)
        report["confirmed_unique_issues"] = len(confirmed_cases)
        report["unsupported_severity_count"] = unsupported
        report["insufficient_evidence_count"] = insufficient
        report["insufficient_evidence_missing_top"] = [
            {"field": k, "count": v}
            for k, v in sorted(missing_counter.items(), key=lambda kv: (-kv[1], kv[0]))[:_MISSING_TOP_N]
        ]

        # 每 case 每 reviewer 的最后一条（文件顺序 = 追加顺序）
        by_case_reviewer: Dict[str, Dict[str, str]] = {}
        for rec in records:
            cid = str(rec.get("case_id") or "").strip()
            rev = str(rec.get("reviewer") or "").strip() or "(anonymous)"
            by_case_reviewer.setdefault(cid, {})[rev] = str(rec.get("verdict") or "").strip()

        multi = 0
        consistent = 0
        inconsistent = 0
        disagreements: List[Dict[str, Any]] = []
        for cid in sorted(by_case_reviewer):
            votes = by_case_reviewer[cid]
            if len(votes) < 2:
                continue          # 单人（含同一人重复）不构成跨人一致，**不计**
            multi += 1
            if len(set(votes.values())) == 1:
                consistent += 1
            else:
                inconsistent += 1
                disagreements.append({"case_id": cid, "votes": dict(sorted(votes.items()))})
        rate = (consistent / multi) if multi else None
        report["reviewer_agreement"] = {
            "cases_with_multiple_reviewers": multi,
            "consistent": consistent,
            "inconsistent": inconsistent,
            "agreement_rate": rate,
            "disagreements": disagreements,
        }

        resolved = sum(1 for rec in latest.values()
                       if str(rec.get("verdict") or "").strip() in ("confirmed", "rejected"))
        report["resolved_cases"] = resolved
        report["unresolved_cases"] = len(latest) - resolved
        report["resolution_coverage"] = (resolved / len(latest)) if latest else None
        report["case_verdicts"] = {cid: str(rec.get("verdict") or "").strip()
                                   for cid, rec in sorted(latest.items())}
        return report
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        report["ok"] = False
        report["error"] = str(exc)
        return report


# ============================================================
# 4) 待裁决清单（全部 high-consequence + 分层抽样）
# ============================================================

def cases_needing_adjudication(cases: list, *, high_consequence_min_severity="Medium",
                               sample_per_stratum=5) -> list:
    """给出待裁决清单：**全部 high-consequence** + **分层抽样**（按 severity x verdict）。

    - high-consequence：severity_rank >= rank(high_consequence_min_severity)，**全部**入列；
    - 余量按 (severity, engine verdict) 分层，每层**最多** sample_per_stratum 条
      （不足则全取），按 case_id 排序 ⇒ **同一输入必得同一清单**（可复现）。
      低危 / 信息级**必须**作为独立层入样（Astra 明确要求；只抽高危＝抽样偏差，
      会把 precision 做成"只看好案子"的自证）。
    - 每条附 reconstructable / missing（直接复用 build_evidence_package），复核者开工前
      即可看到"哪些 case 的证据本来就重建不了"。missing 已按检测类型适用收窄：
      反射型 / 越权型的专属字段不会挂在无关类型（如 SQLi）的 case 上；
      parameter 也不会挂在无参数语义的类型（Burp 安全头 / 信息泄露等）。
    - fail-open：任何异常返回**已收集到的部分**（最坏为空表）。
    """
    out: List[Dict[str, Any]] = []
    try:
        rows: List[Dict[str, Any]] = []
        for item in (cases or []):
            if not isinstance(item, dict):
                continue
            try:
                pkg = build_evidence_package(item)
                sev = _norm_severity(item.get("severity"))
                rows.append({
                    "case_id": pkg["case_id"],
                    "severity": sev,
                    "severity_rank": _severity_rank(sev),
                    "verdict": _norm_verdict(item.get("verdict") or item.get("engine_confidence")),
                    "type": pkg["evidence"]["type"],
                    "url": pkg["evidence"]["url"],
                    "reconstructable": pkg["reconstructable"],
                    "missing": pkg["missing"],
                })
            except Exception:  # noqa: BLE001 - T15: 单条坏输入跳过，不得中断整表
                continue

        threshold = _severity_rank(high_consequence_min_severity)
        high: List[Dict[str, Any]] = []
        rest: List[Dict[str, Any]] = []
        for row in rows:
            (high if row["severity_rank"] >= threshold else rest).append(row)

        for row in sorted(high, key=lambda r: (-r["severity_rank"], r["case_id"])):
            out.append({**row, "reason": "high_consequence",
                        "stratum": row["severity"] + "|" + (row["verdict"] or "unjudged")})

        strata: Dict[str, List[Dict[str, Any]]] = {}
        for row in rest:
            strata.setdefault(row["severity"] + "|" + (row["verdict"] or "unjudged"), []).append(row)
        try:
            cap = max(0, int(sample_per_stratum))
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            cap = 5
        for key in sorted(strata):
            for row in sorted(strata[key], key=lambda r: r["case_id"])[:cap]:
                out.append({**row, "reason": "stratified_sample", "stratum": key})
        return out
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return out

# ============================================================
# 5) 入站桥：外部 agent 产出导入器（2026-10-18）
# ============================================================
# 契约级对接（第一阶段，不做代码级 fork）：
#   外部 agent（PentAGI 类）产出的 JSON **形状不固定** —— 不同框架的字段名各自为政。
#   本导入器的职责只有一条：把外部产出**如实**摊成我方证据包，并回答"它可重建吗"。
#
# 三条不可商量的设计（对应任务书的关键设计）：
#
# (1) **不信任输入**：缺字段 / 类型不对 / 容器坏掉 ⇒ 一律走 build_evidence_package 的
#     fail-open 路径，以 missing 如实报缺口。**不做任何推断补全**：不从 URL 抠 parameter、
#     不从 title 猜 type、不把 evidence 里的片段当 baseline、不挑最长的字符串当证据。
#     唯一允许的"加工"是**名字归一**（EXTERNAL_FIELD_MAP：外部键名 → 我方 canonical 键），
#     那是映射而非推断 —— 值一个字节都不改。
#
# (2) **必须打标记**：产出 finding 带 source="external_agent" 与 provenance 键，证据包
#     的 source_origin 因此为 external_agent。裁决层 / 统计脚本用 split_by_source_origin
#     分组后，CP、ECR 的分子分母都不会把外部产出并进我方引擎口径。
#
# (3) **外部键与内部别名隔离**：外部值归一后走 build_evidence_package(staged_keys=...)，
#     **不**走 _FIELD_ALIASES。否则外部 JSON 里随手写的 "title" / "command" 会被当成本方
#     历史 finding 的 type / reproduce_command（外部产出冒充内部字段），且事后无法分辨。
#
# 另外记录"哪些东西被丢掉了"（malformed_fields / unmapped_keys / rejected），
# 因为"输入坏了"与"输入本来就没有"必须分得开：前者是集成缺陷，后者是采集缺口。

#: 外部产出里可以直接当"信封"包裹 findings 的容器键（首次出现即采用，不合并多个）。
_ENVELOPE_KEYS: Tuple[str, ...] = (
    "findings", "vulnerabilities", "results", "issues", "report", "data", "output",
)

#: 单条 finding 里形如标量的字段：**只接受 str/int/float**。dict/list/bool ⇒ 视为
#: 畸形并记 malformed —— 不做"从 dict 里挑 name 字段"这类推断（那正是污染 type 的入口）。
_EXTERNAL_SCALAR_FIELDS: Tuple[str, ...] = ("url", "type", "parameter", "severity")


def _external_pick_index(raw: Dict[str, Any]) -> Dict[str, str]:
    """给外部 finding 建"小写归一 → 原始键名"索引（只归一键名，不动值）。"""
    return {str(k).strip().lower(): str(k) for k in raw.keys()}


def _external_normalize(raw: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, str],
                                                     List[str], List[str]]:
    """把一条外部 finding 归一成 {canonical: 已记录值}。

    返回 (staged, malformed_fields, unmapped_keys, used_original_keys)：
      · staged             —— canonical 名 → **原样搬运**的值（未改一个字节）；
      · malformed_fields   —— {field: reason}：字段在，但形态无法如实搬运（标量位置上给了
                              dict/list/bool、值是空串…）。这些**不会**被补成别的东西；
      · unmapped_keys      —— 归一表里没有的外部键名（如实记下，不静默丢弃）；
      · used_original_keys —— 被采用的外部原始键名（审计用：谁被当真了）。
    """
    staged: Dict[str, Any] = {}
    malformed: Dict[str, str] = {}
    used: List[str] = []
    index = _external_pick_index(raw)

    for field, aliases in EXTERNAL_FIELD_MAP.items():
        for alias in aliases:
            orig = index.get(alias.lower())
            if orig is None:
                continue
            value = raw.get(orig)
            if value is None or (isinstance(value, str) and not value.strip()):
                continue                      # 显式 null / 空串 = 没记录，交给 missing 报
            if field in _EXTERNAL_SCALAR_FIELDS:
                if isinstance(value, bool) or isinstance(value, (dict, list, tuple)):
                    malformed[field] = (
                        "scalar_slot_got_" + type(value).__name__
                        + "（不猜测从容器里取哪个值）")
                    continue
                if not isinstance(value, (str, int, float)):
                    malformed[field] = "scalar_slot_got_" + type(value).__name__
                    continue
                staged[field] = value
            else:
                if isinstance(value, bool):
                    malformed[field] = "boolean_is_a_flag_not_evidence（布尔不算证据文本）"
                    continue
                staged[field] = value           # str/int/list/tuple/dict 都可如实搬运
            used.append(orig)
            break

    mapped = {a.lower() for aliases in EXTERNAL_FIELD_MAP.values() for a in aliases}
    unmapped = [orig for low, orig in index.items()
                if low not in mapped and low not in _EXTERNAL_ORIGIN_DECLARATION_KEYS
                and low not in _ENVELOPE_KEYS]
    return staged, malformed, unmapped, used


def _external_select_records(payload: Any) -> Tuple[List[Any], str]:
    """从外部 payload 里取出**记录列表**，返回 (records, shape)。

    只认"结构上明确"的容器：list，或带 _ENVELOPE_KEYS 之一的 dict。
    **不**做"到处搜 dict 当 finding"的推断 —— 那会把 agent 的元数据也当漏洞导进来。
    """
    try:
        if isinstance(payload, list):
            return list(payload), "list"
        if isinstance(payload, dict):
            for key in _ENVELOPE_KEYS:
                env = payload.get(key)
                if isinstance(env, list):
                    return list(env), "envelope:" + key
                if isinstance(env, dict):
                    return [env], "envelope:" + key
            return [payload], "single_object"
        return [], "unsupported_payload_type"
    except Exception:  # noqa: BLE001 - 容错路径，单点异常不得中断主流程
        return [], "payload_read_error"


def _external_case_identity(staged: Dict[str, Any]) -> Dict[str, str]:
    """构造外部产出的 case_id —— 只含 canonical 键，且**绝不与内部 case 撞号**。

    WHY 要独立命名空间：同一处漏洞被外部 agent 也报一次时，两条是**两个独立 case**
    （一条 internal、一条 external_agent），复核者要能分别裁决。若 case_id 相同，
    adjudications.jsonl 里两边的裁决会混进同一个 case 的 agreement 统计 ——
    外部产出于是间接改写了内部 case 的裁决记录。
    ⇒ case_id = "case_ext_" + sha256(agent|url|type|parameter)[:16]
       （agent 参与摘要：两个不同外部 agent 报同一点，也是两个 case。）
    参数不足时仍产出稳定 id（空串参与摘要），**不**回落到内部 case_ 前缀。
    """
    url = staged.get("url")
    typ = staged.get("type")
    param = staged.get("parameter")
    agent = staged.get("agent_name")
    seed = "|".join(_as_text(v) for v in (agent, url, typ, param))
    return {"case_id": "case_ext_" + hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()[:16]}


def _import_one(raw: Any, *, agent_default: str = "", index: int = 0) -> Dict[str, Any]:
    """导入**单条**外部产出（内部实现；公开入口见 import_external_finding）。"""
    base: Dict[str, Any] = {
        "ok": True,
        "rejected": False,
        "reject_reason": "",
        "case_id": "",
        "claim": "",
        "reconstructable": False,
        "missing": list(RECONSTRUCTABILITY_FIELDS),
        "why_not_reconstructable": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
        "applicable_fields": list(RECONSTRUCTABILITY_FIELDS),
        "source_origin": SOURCE_ORIGIN_EXTERNAL,
        "external_agent_provenance": None,
        "evidence": {f: "" for f in RECONSTRUCTABILITY_FIELDS},
        "context": {},
        "accepted_fields": [],
        "absent_fields": list(RECONSTRUCTABILITY_FIELDS),
        "malformed_fields": {},
        "unmapped_keys": [],
        "used_original_keys": [],
        "aux_text": "",
        "input_sha256": "",
        "record_index": index,
    }
    try:
        if not isinstance(raw, dict):
            base.update({
                "ok": False,
                "rejected": True,
                "reject_reason": "not_an_object:" + type(raw).__name__,
                "source_origin": "unknown",
            })
            return base
        try:
            base["input_sha256"] = hashlib.sha256(
                json.dumps(raw, ensure_ascii=False, sort_keys=True,
                           default=str).encode("utf-8", "replace")).hexdigest()
        except Exception:  # noqa: BLE001 - 摘要失败不影响判定
            base["input_sha256"] = ""

        staged, malformed, unmapped, used = _external_normalize(raw)
        base["malformed_fields"] = malformed
        base["unmapped_keys"] = unmapped
        base["used_original_keys"] = used
        base["accepted_fields"] = [f for f in RECONSTRUCTABILITY_FIELDS if f in staged]
        base["absent_fields"] = [f for f in RECONSTRUCTABILITY_FIELDS if f not in staged]

        # 外部自述的产出方：**只当原始记录留档**，不作为标记依据。本入口的语境就是
        # "导入外部产出"，允许自述改写标记等于给外部数据一个洗白自己的开关。
        declared = ""
        low_index = _external_pick_index(raw)
        for key in _EXTERNAL_ORIGIN_DECLARATION_KEYS:
            orig = low_index.get(key.lower())
            if orig is not None:
                declared = _as_text(raw.get(orig))[:80]
                if declared:
                    break

        # aux_text：叙述性字段（title/description…）只留档，**不**进 canonical 键
        # ⇒ 它不可能让任何重建字段"从缺失变成有值"（见 EXTERNAL_FIELD_MAP 注释）。
        aux = staged.get("aux_text")

        finding: Dict[str, Any] = {
            "url": staged.get("url", ""),
            "type": staged.get("type", ""),
            "parameter": staged.get("parameter", ""),
            # 我方 canonical 键：让 build_evidence_package 里读 finding 自身的地方
            # （severity → context、verdict → engine_verdict）照常工作。
            # 重建字段的**权威取值**仍走 staged_keys（见下），这里不构成第二个来源。
            "severity": staged.get("severity", ""),
            # confidence 是**标志位**不是证据（与 response_evidence=True 同口径）：
            # 搬进 finding 只是让证据包的 context.recorded_flags 如实显示"外部自评有多自信"，
            # 它绝不参与 reconstructable 判定。外部 agent 写 confidence=0.99 并不能
            # 让一条没有证据的记录变得可重建。
            "confidence": staged.get("confidence", ""),
            "source": SOURCE_ORIGIN_EXTERNAL,
        }
        finding.update(_external_case_identity(staged))
        finding[EXTERNAL_AGENT_PROVENANCE_KEY] = {
            "source_origin": SOURCE_ORIGIN_EXTERNAL,
            "agent": _as_text(staged.get("agent_name")) or str(agent_default or ""),
            "declared_origin": declared,
            "imported_at": time.time(),
            "input_sha256": base["input_sha256"],
            "importer": "adjudication.import_external_finding",
            "field_map_version": 1,
            "malformed_fields": sorted(malformed),
            "unmapped_keys": unmapped,
            "record_index": index,
        }

        # 归一后的**标准 finding**（只含 canonical 键）：给下游当普通 finding 用 ——
        # 可以进 case 表、进 split_by_source_origin、进 adjudications 队列，
        # 用 build_evidence_package(finding) 复算必得同一结论（见测试里的往返断言）。
        #
        # 没有它，外部产出就只能在"导入回执"里活着：回执本身不是 finding（没有顶层
        # url/type），直接喂 build_evidence_package 会得到 url 缺失的假结论 ——
        # 那样的"入站桥"等于只能看不能算。
        #
        # 写入的键全部是 canonical 名（来自 EXTERNAL_FIELD_MAP 的名字归一，值一字未改），
        # 绝不回填任何内部别名键（title/command 之类）⇒ 不与内部字段空间混用。
        canonical_finding: Dict[str, Any] = {
            "case_id": finding["case_id"],
            "url": staged.get("url", ""),
            "type": staged.get("type", ""),
            "parameter": staged.get("parameter", ""),
            "severity": staged.get("severity", ""),
            "confidence": staged.get("confidence", ""),
            "source": SOURCE_ORIGIN_EXTERNAL,
            EXTERNAL_AGENT_PROVENANCE_KEY: finding[EXTERNAL_AGENT_PROVENANCE_KEY],
        }
        for _f in RECONSTRUCTABILITY_FIELDS:
            if _f in staged:
                canonical_finding[_f] = staged[_f]

        pkg = build_evidence_package(finding, staged_keys=staged)
        base["finding"] = canonical_finding
        base.update({
            "case_id": pkg.get("case_id", ""),
            "claim": pkg.get("claim", ""),
            "reconstructable": bool(pkg.get("reconstructable")),
            "missing": list(pkg.get("missing") or []),
            "why_not_reconstructable": list(pkg.get("why_not_reconstructable") or []),
            "evidence": dict(pkg.get("evidence") or {}),
            "context": dict(pkg.get("context") or {}),
            "applicable_fields": list(pkg.get("applicable_fields") or []),
            "source_origin": pkg.get("source_origin", SOURCE_ORIGIN_EXTERNAL),
            "external_agent_provenance": pkg.get("external_agent_provenance"),
            # 叙述性字段：给人看，不参与可重建性判定（证据包也只从 staged 的 canonical
            # 键取值，aux_text 不是 canonical 名 ⇒ 不会溜进 evidence）。
            "aux_text": _as_text(aux),
        })
        return base
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        base.update({"ok": False, "reconstructable": False,
                     "reject_reason": "internal_error:" + str(exc)})
        return base


def import_external_finding(payload, *, agent_default: str = "",
                           strict: bool = False) -> Dict[str, Any]:
    """**外部 agent 产出导入器**（入站桥的公开入口）。

    payload：外部 agent 的原始产出 —— dict / list / JSON 字符串 / UTF-8 bytes 均可。
    agent_default：产出来源名字（写进 provenance；单条 payload 里有 agent 字段则优先用它）。
    strict：True 时只要有一条被拒（rejected）就令 ok=False（批量场景做硬门禁用）。

    返回（**键恒存在**，坏输入也不会缺键）：
      {"ok", "source_origin", "count", "accepted", "rejected_count", "payload_shape",
       "items": [ 单条结果 … ], "summary": {...}}

    单条结果 = _import_one 的结构，要点：
      · reconstructable —— 与内部 finding **同一套** build_evidence_package 判据
        （不另立标准，否则"可重建"会出现两套答案）；
      · missing / why_not_reconstructable —— 如实缺口，**只报不补**；
      · source_origin = "external_agent" + external_agent_provenance：裁决层与统计据此
        分组，CP / ECR 的分母不并外部产出；
      · malformed_fields / unmapped_keys —— 被丢弃/未映射的输入，与"本来就没有"分开报。

    注意（残余风险，已知且**故意不修**）：本函数无法识破"内容自相矛盾"的伪造产出
    —— 证据包判的是**可重建性**（有没有 url/type/evidence 去重建 case），不是**真实性**。
    一条编得很圆的假证据照样 reconstructable=True。拦它靠复核裁决
    （record_adjudication，reviewer 强制非空）与 source_origin 分组，不是导入器。
    """
    out: Dict[str, Any] = {
        "ok": True,
        "source_origin": SOURCE_ORIGIN_EXTERNAL,
        "count": 0,
        "accepted": 0,
        "rejected_count": 0,
        "payload_shape": "",
        "items": [],
        "summary": {
            "reconstructable": 0,
            "not_reconstructable": 0,
            "missing_top": [],
            "malformed_records": 0,
            "unmapped_key_count": 0,
        },
    }
    try:
        data = payload
        if isinstance(data, (bytes, bytearray)):
            data = bytes(data).decode("utf-8", "replace")
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:  # noqa: BLE001 - 非 JSON 字符串 ⇒ 无记录可导
                out["payload_shape"] = "unparsable_string"
                out["rejected_count"] = 1
                out["ok"] = not strict
                # 结构与正常条目**同形**（缺键会让调用方被迫写 if-分支，
                # 而"外部数据坏了"恰恰是最需要统一形状的时刻）。
                out["items"] = [{
                    "ok": False, "rejected": True, "reject_reason": "payload_not_json",
                    "reconstructable": False, "source_origin": "unknown",
                    "case_id": "", "claim": "",
                    "missing": list(RECONSTRUCTABILITY_FIELDS),
                    "why_not_reconstructable": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
                    "applicable_fields": list(RECONSTRUCTABILITY_FIELDS),
                    "external_agent_provenance": None,
                    "evidence": {f: "" for f in RECONSTRUCTABILITY_FIELDS},
                    "context": {}, "accepted_fields": [],
                    "absent_fields": list(RECONSTRUCTABILITY_FIELDS),
                    "malformed_fields": {}, "unmapped_keys": [],
                    "used_original_keys": [], "aux_text": "", "input_sha256": "",
                    "record_index": 0,
                }]
                return out

        records, shape = _external_select_records(data)
        out["payload_shape"] = shape
        items: List[Dict[str, Any]] = []
        missing_counter: Dict[str, int] = {}
        for i, raw in enumerate(records):
            item = _import_one(raw, agent_default=agent_default, index=i)
            items.append(item)
            if item.get("rejected"):
                out["rejected_count"] += 1
                continue
            out["accepted"] += 1
            if item.get("reconstructable"):
                out["summary"]["reconstructable"] += 1
            else:
                out["summary"]["not_reconstructable"] += 1
            for k in (item.get("missing") or []):
                missing_counter[k] = missing_counter.get(k, 0) + 1
            if item.get("malformed_fields"):
                out["summary"]["malformed_records"] += 1
            out["summary"]["unmapped_key_count"] += len(item.get("unmapped_keys") or [])

        out["count"] = len(records)
        out["items"] = items
        out["summary"]["missing_top"] = [
            {"field": k, "count": v}
            for k, v in sorted(missing_counter.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        if strict and out["rejected_count"]:
            out["ok"] = False
        return out
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        out["ok"] = False
        out["error"] = str(exc)
        return out

