# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""扫描模式（scan profiles）——预设预算包，供 CLI/调度选择。

设计约束
--------
1. **纯数据 + 纯函数**：模式定义是冻结 dataclass，`apply_budget` 是确定性裁减，
   无 IO / 无网络 / 无时钟。
2. **成本口径唯一来源**：请求数估算一律走 ``core.cost_model.estimate_scan_cost``，
   不在此模块重复实现成本公式。
3. **fail-closed 裁减**：``apply_budget`` 超预算时**显式返回被裁项**，
   绝不静默降级；裁减顺序确定（低优先级 → 高成本 → 名称字典序）。
4. **与 CLI 解耦**：本模块不 import cli/scan；接线方式见 docs/RESOURCE_BUDGET.md。
"""
from __future__ import annotations

import logging

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.core.cost_model import (
    DEFAULT_REQUEST_LATENCY_MS,
    CostEstimate,
    estimate_scan_cost,
)

__all__ = [
    "ScanProfile",
    "BudgetResult",
    "PROFILES",
    "FAST_COVERAGE_ENGINES",
    "PRIORITY_P0",
    "PRIORITY_P1",
    "engine_priority",
    "engine_allowlist_for",
    "get_profile",
    "list_profiles",
    "apply_budget",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------
# ---------------------------------------------------------------
PRIORITY_P0: Tuple[str, ...] = (
    "sqli", "xss", "cmdi", "lfi", "ssrf", "ssti",
    "deserialization", "idor", "jwt", "file_upload",
    "nosql", "open_redirect", "struts2_ognl",
)
PRIORITY_P1: Tuple[str, ...] = (
    "xxe", "fastjson_deserialization", "log4shell", "shiro_rememberme",
    # tests/test_engine_priority_registration.py::TestNoDuplicateRegistration::
    # Delete P1 residue, retain P0 registration: priority semantics unchanged (all three are P0=2), remove duplicates from level set.
    "spring4shell", "ldap", "graphql",
    "cors", "info_leak", "api_security",
    "mass_assignment", "auth_enumeration", "idor_dual_session",
    "security_headers", "backup_file_leak", "source_code_leak",
    # ② The reduction order of `apply_budget` is 'low priority → high cost → name lexicographical order' —
    "phishing_domain",
    # Supplement registration reasons with the above `phishing_domain`: `engine_priority()`
    # Unregistered = 0, while the reduction order of `apply_budget` is 'low priority → high cost → name lexicographical order'.
    "ad_enum",
    "api_version",
    "api_version_diff",
    "mobile_api",
    "oauth",
    "rate_limit",
    # Supplement registration reasons with `ad_enum`: `engine_priority()` unregistered = 0,
    # The `apply_budget` trimming order is 'low priority → high cost → name lexicographical order'
    #   `graphql_introspection`/`iac_misconfig`/`mobile_static`/`re_static`/
    # `requires_artifact=True` must remain 0 and not appear in any engines level).
    "admin_console_exposure", "backend_component_cve", "business_logic", "business_probe", "cache_poison",
    "cloud_container_exposure", "confluence_exposure", "container_platform_exposure", "container_security",
    "crlf", "csrf", "css_exfiltration", "dns_rebinding",
    "dns_security", "dom_clobbering", "dotnet_deserialization", "el_injection",
    "exposure_fingerprint", "host_header", "hpp", "http2_ws",
    "js_library_cve", "jsonp_hijacking", "llm_agent_injection", "llm_injection",
    "metamorphic", "nacos_exposure", "parsing_shadow", "password_reset",
    "prometheus_metrics", "prototype_pollution", "race_condition", "request_smuggling",
    "rfi", "sequence_chain", "session", "solr_exposure",
    "spring_actuator", "spring_cloud_gateway", "ssi_injection", "state_chain",
    "stored_tracker", "subdomain_takeover", "swagger_api_doc", "tls_security",
    "verb_tampering", "view_state", "weak_credential", "web_cache_deception",
    "websocket_security", "xpath_injection",
    # 2026-11-16: deep_chimera is registered in ENGINE_REGISTRY and wired into
    # the global engine list (phases_taskgen.py:3564) and cost_model, but was
    # absent from PRIORITY_P1, so _GENERIC_ENGINES (standard/deep/budget) never
    # contained it and engine_allowlist_for() filtered it out of every scan --
    # a structural coverage hole ("registry=97 vs standard=88"), not a tuned skip.
    "deep_chimera",
    "form_post_probe",  # 2026-11-16 production POST-chain engine
    "form_stored_xss",  # 2026-11-17 stored-XSS replay engine (ground-truth backlog)
    # 2026-10-19: Deep parsing of dependency list (`engines/dependency_manifest_engine.py`).
    "dependency_manifest",
    "ot_probe",
    "protocol_fuzz",
    # 2026-11-16 q3 fix-2d: cross_subdomain is registered and now wired into
    # the global engine list (phases_taskgen.py global_engines) with an L2
    # producer (subdomain-task path) feeding its evidence bundle; without a
    # P1 slot _GENERIC_ENGINES (standard/deep/budget) would never contain it
    # and engine_allowlist_for() would silently filter it out of every scan
    # -- same structural hole as deep_chimera above.
    "cross_subdomain",
    "redis_unauth",  # 2026-12-11 R10: read-only RESP probe (deep_chimera rationale)
    # 2026-12-11 R10 收尾: Session-A 三引擎补注册 P1(它们早已在 FAST_COVERAGE
    # 但漏了 P1, 违反 FAST_COVERAGE 每项必须 P1 契约, test_fast_profile_coverage 判红)
    "schema_fuzz", "stored_param_chain", "second_order_injection",
    # 2026-12-14 R16: ua_gate (UA 门禁差异引擎, commit 4c6b0d7) is registered
    # but was absent from _GENERIC_ENGINES -- engine_allowlist_for() filtered it
    # out of every standard scan (same structural hole as deep_chimera above);
    # without this slot the pico-picobrowser bench fixture can never HIT.
    "ua_gate",
)

#:
#: **44/72 (61%) GT endpoints have no corresponding engines ⇒ structurally impossible to detect**
#: business_logic(2) business_probe(2)。
#:
#: ① engine_priority() is consumed by the `apply_budget` trimming order (P0=2 / P1=1 / unregistered=0),
#: that is a prior agreement, should not be changed for a level's coverage gap.
#:
#: Agreement: Each item of this tuple must be registered in PRIORITY_P1 (otherwise engine_priority()==0 ⇒
FAST_COVERAGE_ENGINES: Tuple[str, ...] = (
    "xxe",
    "ldap",
    "cors",
    "js_library_cve",
    "dependency_manifest",
    "business_logic",
    "business_probe",
    # All registered in PRIORITY_P1; after expansion, fast is still < P0+P1 true subset, budget/timeout agreement unchanged).
    "el_injection",
    "xpath_injection",
    "host_header",
    "log4shell",
    "graphql",
    "dotnet_deserialization",
    "rfi",
    "ssi_injection",
    "weak_credential",
    "spring_actuator",
    "source_code_leak",
    "shiro_rememberme",
    # 2026-11-17: POST form chain is cheap, bounded and high-yield (stored XSS
    # + postback SQLi); both are registered in PRIORITY_P1 so the agreement
    # invariant (each item must be in P1) still holds.
    "form_post_probe",
    "form_stored_xss",
    # 2026-12-06 fast扩容(+16): 全部已在 PRIORITY_P1 且有 cost 条目；
    # depth=4 追加 ~247 请求 → fast 总计 476/2000 预算，仍为 standard 真子集。
    "oauth",
    "session",
    "password_reset",
    "verb_tampering",
    "mass_assignment",
    "csrf",
    "auth_enumeration",
    "rate_limit",
    "cache_poison",
    "web_cache_deception",
    "websocket_security",
    "hpp",
    "crlf",
    "jsonp_hijacking",
    "prototype_pollution",
    "race_condition",
    # 2026-12-06 fast扩容第二批(+24): API面/基础设施/暴露面高价值引擎；
    # 全部已在 PRIORITY_P1 且有 cost 条目（Round 2 补齐）。
    # depth=4 追加 ~189 请求 → fast 总计 540/2000。
    "api_security",
        "schema_fuzz",
    "stored_param_chain",
    "second_order_injection",
    "api_version",
    "api_version_diff",
    "cross_subdomain",
    "dns_rebinding",
    "dns_security",
    "dom_clobbering",
    "exposure_fingerprint",
    "fastjson_deserialization",
    "http2_ws",
    "idor_dual_session",
    "info_leak",
    "llm_agent_injection",
    "llm_injection",
    "request_smuggling",
    "security_headers",
    "sequence_chain",
    "state_chain",
    "stored_tracker",
    "subdomain_takeover",
    "swagger_api_doc",
    "tls_security",
    "view_state",
    "backup_file_leak",
    # 2026-12-06 fast 扩容第三批(+4): 轻量 info/复合注入补全（css_exfiltration
    # 3+8req / mobile_api 2+4req / prometheus_metrics 1+4req / deep_chimera 17req，
    # depth=4 合计追加 ~47 请求，fast 总计 ~587/2000 预算内）。全部在
    # PRIORITY_P1 且 cost_model 已登记，契约不变式保持。
    "css_exfiltration",
    "mobile_api",
    "prometheus_metrics",
    "deep_chimera",
    # 2026-12-06 fast 扩容第四批(+2, 用户放行 opt-in 引擎): ad_enum 1+2*4req /
    # phishing_domain 1+3*4req，合计追加 ~22 请求，fast 总计 ~609/2000。
    "ad_enum",
    "phishing_domain",
    # 2026-12-11 R10: redis_unauth read-only RESP probe (PING/INFO/DBSIZE),
    # fast budget still far below 2000; registered in PRIORITY_P1.
    "redis_unauth",
)

_P0_SET = frozenset(PRIORITY_P0)
_P1_SET = frozenset(PRIORITY_P1)

#
#
_OPT_IN_ENGINES = frozenset({"ot_probe", "protocol_fuzz"})
_GENERIC_ENGINES: Tuple[str, ...] = tuple(
    e for e in (PRIORITY_P0 + PRIORITY_P1) if e not in _OPT_IN_ENGINES
)


def engine_priority(engine_name: str) -> int:
    """引擎优先级：P0=2 / P1=1 / 未登记=0（数值越大越先保留）。"""
    name = str(engine_name or "")
    if name in _P0_SET:
        return 2
    if name in _P1_SET:
        return 1
    return 0


# ---------------------------------------------------------------
# ---------------------------------------------------------------
@dataclass(frozen=True)
class ScanProfile:
    """一次扫描的预算包。

    Attributes:
        name: 模式名（唯一键）。
        description: 人读说明。
        engines: 显式引擎清单；空元组 = "全部已加载引擎"（由调度侧展开）。
        payload_depth: 逐引擎 payload 深度覆盖（缺省用 default_payload_depth）。
        default_payload_depth: 清单内未覆盖引擎的 payload 深度。
        concurrency: 并发度。
        per_request_latency_ms: 单请求经验耗时（毫秒），用于估算。
        scan_timeout_s: 墙钟超时（秒；0 = 不限）。
        report_detail: 报告详细度（与 report_generator.compact_report 口径一致）。
        budget_requests: 请求预算上限（0 = 不限）；apply_budget 用它裁减。
        recon_budget_ceiling_s: recon 阶段预算**上界**（秒；``None`` = 不设上界）。

            ⚠️ 为什么需要这个字段（2026-10-07，`DEEP_RECON_TIMEOUT_S` 耦合事故）：
            recon 阶段地板在 ``orchestrator._recompute_phase_budget`` 里是
            ``max(RECON_BUDGET_FLOOR_S, DEEP_RECON_TIMEOUT_S + 300)`` ——
            **两个变量是耦合的**，只压`RECON_BUDGET_FLOOR_S` 会被 ``max`` 顶回去
            （生产 .env 是1500/1200 ⇒ 地板硬性 1500s≈ 25 分钟，任何轻档位都降不下来）。

            本字段让"档位说了 900 秒墙钟"真正成为**全局上界**：recon 地板不得超过它，
            且内层``DEEP_RECON_TIMEOUT_S`` 同步收紧以保持
            「外层 ≥ 内层 + 300s」不变量（否则会重演 2026-09-21「内层> 外层」矛盾）。

            纪律：**只在用户显式选择档位时生效**（档位本身就是显式意图），
            缺省 ``None`` ⇒ 生产默认逐位不变。
    """

    name: str
    description: str
    engines: Tuple[str, ...]
    payload_depth: Dict[str, int] = field(default_factory=dict)
    default_payload_depth: int = 10
    concurrency: int = 5
    per_request_latency_ms: float = DEFAULT_REQUEST_LATENCY_MS
    scan_timeout_s: int = 0
    report_detail: str = "full"
    budget_requests: int = 0
    recon_budget_ceiling_s: Optional[int] = None

    def effective_recon_ceiling_s(self) -> Optional[int]:
        """本档位实际施加的recon 上界（秒）；``None`` = 不施加。

        默认取 ``scan_timeout_s``（0/None 视为不施加）——
        语义：**档位承诺的墙钟就是全局上界**，recon 不得排到它之外。
        ``recon_budget_ceiling_s`` 可显式覆盖（用于"档位墙钟很宽但 recon 想更窄"）。
        """
        if self.recon_budget_ceiling_s is not None:
            explicit = int(self.recon_budget_ceiling_s)
            return explicit if explicit > 0 else None
        return int(self.scan_timeout_s) if int(self.scan_timeout_s) > 0 else None

    def payload_count_for(self, engine_name: str) -> int:
        """返回某引擎在本模式下的 payload 深度（显式覆盖优先）。"""
        return int(self.payload_depth.get(str(engine_name), self.default_payload_depth))

    def engine_spec(self) -> List[Tuple[str, int]]:
        """展开为 ``[(engine, payload_count), ...]``（顺序稳定）。"""
        return [(name, self.payload_count_for(name)) for name in self.engines]


#: All profiles (order is the same as list_profiles output order)
PROFILES: Dict[str, ScanProfile] = {
    "fast": ScanProfile(
        name="fast",
        description=(
            "快速：P0 引擎 + 检出覆盖补全集（xxe/ldap/cors/组件CVE/依赖清单/业务逻辑）、"
            "浅 payload，先判断是否存在明显问题"
        ),
        engines=PRIORITY_P0 + FAST_COVERAGE_ENGINES,
        default_payload_depth=4,
        concurrency=10,
        # ⚠️ 2026-11-18 实测：本档声明的 300s 墙钟 < 它自己的阶段预算合计（≈740s），
        # 这是档位内部的自相矛盾 —— 加了全局硬墙钟后，300s 内实测报告 0 条（r5）。
        # **墙钟数字不因扩容而改**（tests/test_fast_profile_coverage.py 有明文守卫），
        # 真实取舍由 orchestrator 启动时明写告警；要召回请用 standard/deep 或调
        # PROFILE_SCAN_TIMEOUT_S。
        scan_timeout_s=300,
        report_detail="summary",
        budget_requests=2_000,
    ),
    "standard": ScanProfile(
        name="standard",
        description="标准：P0+P1、常规 payload 深度（默认推荐）",
        engines=_GENERIC_ENGINES,
        default_payload_depth=8,
        concurrency=5,
        scan_timeout_s=1_800,
        report_detail="full",
        budget_requests=20_000,
    ),
    "deep": ScanProfile(
        name="deep",
        description="深度：P0+P1、加深 payload（含预算内全量），耗时长",
        engines=_GENERIC_ENGINES,
        default_payload_depth=16,
        concurrency=3,
        scan_timeout_s=7_200,
        report_detail="full",
        budget_requests=0,
    ),
    "low-noise": ScanProfile(
        name="low-noise",
        description="低噪声：仅高价值验证型引擎 + 最浅 payload，适合生产窗口",
        engines=(
            "sqli", "cmdi", "lfi", "ssrf", "deserialization",
            "jwt", "xxe", "log4shell",
        ),
        default_payload_depth=2,
        concurrency=2,
        scan_timeout_s=900,
        report_detail="summary",
        budget_requests=400,
    ),
    "oob": ScanProfile(
        name="oob",
        description="带外专项：盲打类引擎（SSRF/XXE/Log4Shell/Fastjson）",
        engines=("ssrf", "xxe", "log4shell", "fastjson_deserialization"),
        default_payload_depth=6,
        concurrency=3,
        scan_timeout_s=1_200,
        report_detail="full",
        budget_requests=1_500,
    ),
    "api": ScanProfile(
        name="api",
        description="API 专项：接口/鉴权/组件类引擎",
        engines=(
            "api_security", "api_version", "api_version_diff", "graphql",
            "mass_assignment", "mobile_api", "idor", "idor_dual_session",
            "jwt", "oauth", "rate_limit", "cors",
        ),
        default_payload_depth=6,
        concurrency=5,
        scan_timeout_s=1_800,
        report_detail="full",
        budget_requests=4_000,
    ),
    "budget": ScanProfile(
        name="budget",
        description="预算模式：标准集 + 低请求上限，超限由 apply_budget 显式裁减",
        engines=_GENERIC_ENGINES,
        default_payload_depth=4,
        concurrency=5,
        scan_timeout_s=1_200,
        report_detail="summary",
        budget_requests=1_000,
    ),
    "ad-assessment": ScanProfile(
        name="ad-assessment",
        description=(
            "AD 内网评估：仅 AD 只读枚举与攻击路径分析（LDAP 明文 + 可选 SMB 空会话）。"
            "⚠️ 需要调用方显式传入 authorities；未授权目标会在覆盖率账本里记为 blocked。"
            "⚠️ 本档位**不含任何利用动作** —— 不请求票据、不做口令尝试、不跑 kerbrute/nxc。"
        ),
        engines=("ad_enum",),
        default_payload_depth=1,
        concurrency=1,
        scan_timeout_s=900,
        report_detail="full",
        budget_requests=50,
    ),
    "ot-readonly": ScanProfile(
        name="ot-readonly",
        description=(
            "OT/工控**只读**协议探测：Modbus TCP / S7comm / EtherNet/IP 等设备识别与功能码扫描。"
            "⚠️ 需要调用方显式传入 authorities；未授权目标会 fail-closed 拒绝并在覆盖率账本记为 blocked。"
            "⚠️ 本档位**只发只读功能码**（Modbus 0x01/0x02/0x03/0x04），"
            "写功能码（0x05/0x06/0x0F/0x10）**在数据结构上不可能出现**——"
            "不是「过滤掉」，而是根本不在 READ_ONLY_FUNCTION_CODES 里。"
            "⚠️ 写操作在任何授权下都可能造成生产事故，本项目**不实现**。"
        ),
        engines=("ot_probe",),
        default_payload_depth=1,
        concurrency=1,
        scan_timeout_s=900,
        report_detail="full",
        budget_requests=50,
    ),
    "fuzz-optin": ScanProfile(
        name="fuzz-optin",
        description=(
            "协议 fuzzing（**需显式开启**）：boofuzz 构造畸形报文探测解析健壮性。"
            "⚠️ 三道闸门缺一不可：① 默认关（FUZZ_DEFAULT_ENABLED=False）；"
            "② 目标白名单（空白名单一律拒绝，无回环豁免）；③ 请求预算硬上限（到限即停并报告）。"
            "⚠️ fuzzing 本质是发畸形数据，与 `nmap --script` 同级危险；"
            "**未开启不等于无风险**——本档位只说明「允许跑」，不构成对任何目标的授权。"
        ),
        engines=("protocol_fuzz",),
        default_payload_depth=1,
        concurrency=1,
        scan_timeout_s=900,
        report_detail="full",
        budget_requests=50,
    ),
    "full": ScanProfile(
        name="full",
        description=(
            "全量档：所有已注册引擎 + 不限预算。"
            "用于 agent 驱动的定向深挖（agent 自己负责范围与安全控制），"
            "或人工全量审计。不是默认档。"
            "⚠️ engines=()（空元组）= 调度侧展开全部已加载引擎"
            "（orchestrator._apply_scan_profile 的 if prof.engines: 分支对空元组"
            "不裁剪 ⇒ ENGINE_REGISTRY 全集随引擎新增自动跟随，无需手动补清单）。"
            "⚠️ scan_timeout_s=0 / budget_requests=0 = 均不限。"
            "⚠️ get_profile('full') 会打 WARNING：仅限授权范围内使用。"
        ),
        engines=(),
        default_payload_depth=8,
        concurrency=5,
        per_request_latency_ms=DEFAULT_REQUEST_LATENCY_MS,
        scan_timeout_s=0,
        report_detail="full",
        budget_requests=0,
        recon_budget_ceiling_s=None,
    ),
}

_VALID_DETAILS = frozenset({"full", "summary", "compact"})


def get_profile(name: str) -> ScanProfile:
    """按名取模式；未登记 → ``ValueError``（fail-closed，不静默回退）。

    档位选择守卫（2026-10-16）：``full`` 档 = 全量引擎 + 不限预算，
    属于显式高风险选择，取用时打 WARNING 留痕（不阻断 —— 选档位本身就是
    显式意图，守卫只负责让"用了 full"这件事出现在日志里）。
    """
    key = str(name or "").strip().lower()
    if key not in PROFILES:
        raise ValueError(
            f"未登记的扫描模式 {name!r}；可用: {', '.join(sorted(PROFILES))}"
        )
    if key == "full":
        logger.warning("full 档 = 全量引擎 + 不限预算，仅限授权范围内使用")
    return PROFILES[key]


def list_profiles() -> List[str]:
    """全部模式名（声明顺序，确定性）。"""
    return list(PROFILES)


def engine_allowlist_for(orchestrator: Any) -> Optional[frozenset]:
    """扫描模式生效时返回其引擎白名单；未启用模式返回 ``None``（不过滤）。

    背景（2026-09-24 定案的"声明≠接线"）：``profile.engines`` 此前只参与成本估算 /
    ``apply_budget`` / payload 深度 / 报告详细度，**不参与实际引擎调度** ——
    taskgen 的参数级引擎池是硬编码字典，orchestrator 里按 ``prof.engines`` 过滤
    ``self.engines`` 的逻辑对它无效（实测 ``--profile low-noise`` 下 ssti/crlf/
    el_injection 照样全量跑）。

    数据源取 orchestrator 实例状态（``_apply_scan_profile`` 成功时已按
    ``profile.engines`` 过滤 ``self.engines``），保证「声明 → 调度」单一口径。
    纯函数：只读属性、无 IO / 无副作用；解析失败一律返回 ``None``（退化为不过滤，
    绝不让模式功能反过来打断扫描主流程）。
    """
    try:
        if not getattr(orchestrator, "scan_profile_applied", False):
            return None
        names = {
            str(getattr(e, "name", "") or "")
            for e in (getattr(orchestrator, "engines", None) or [])
        }
        names.discard("")
        return frozenset(names) or None
    except Exception:  # noqa: BLE001 - Do not block scheduling if whitelist parsing fails
        return None


# ---------------------------------------------------------------
# ---------------------------------------------------------------
@dataclass(frozen=True)
class BudgetResult:
    """``apply_budget`` 的结果。

    Attributes:
        profile: 裁减后的模式（原模式未超限时原样返回）。
        estimate: 裁减后残余请求数估算。
        dropped: 被裁引擎（按裁减顺序）。
        dropped_estimate: 被裁引擎原请求数合计。
        reason: 人读原因（未裁减时为空串）。
    """

    profile: ScanProfile
    estimate: CostEstimate
    dropped: Tuple[str, ...] = ()
    dropped_estimate: int = 0
    reason: str = ""


def _estimate_profile(profile: ScanProfile) -> CostEstimate:
    return estimate_scan_cost(
        profile.engine_spec(),
        targets=1,
        concurrency=profile.concurrency,
        per_request_latency_ms=profile.per_request_latency_ms,
    )


def _drop_order(profile: ScanProfile) -> List[str]:
    """裁减候选顺序：低优先级 → 高请求成本 → 名称字典序（全确定）。"""
    costs = dict(profile.engine_spec())
    return sorted(
        profile.engines,
        key=lambda name: (
            engine_priority(name),
            -int(costs.get(name, 0)),
            str(name),
        ),
    )


def apply_budget(profile: ScanProfile, budget_requests: Optional[int] = None) -> BudgetResult:
    """按请求预算裁减引擎清单（确定、显式、可解释）。

    - ``budget_requests`` 缺省时用 ``profile.budget_requests``；0 = 不限。
    - 裁减总是从"低优先级 + 高成本"的引擎开始，P0 引擎尽可能保留；
    - 循环直到预算内或只剩 1 个引擎（最后 1 个 P0 引擎即使超限也保留，
      并把 ``reason`` 标注为不可再裁——探测"最小可用集"比"空扫描"诚实）。
    """
    budget = int(profile.budget_requests if budget_requests is None else budget_requests)
    if budget < 0:
        raise ValueError(f"budget_requests 不能为负：{budget}")

    estimate = _estimate_profile(profile)
    if budget == 0 or estimate.requests <= budget:
        return BudgetResult(profile=profile, estimate=estimate)

    remaining = list(profile.engines)
    dropped: List[str] = []
    reason = f"请求预算 {budget} < 估算 {estimate.requests}，按低优先级优先裁减"
    costs = dict(profile.engine_spec())
    for name in _drop_order(profile):
        if not remaining or estimate.requests <= budget:
            break
        if len(remaining) <= 1:
            reason += "；已到最小集，无法继续裁减"
            break
        remaining.remove(name)
        dropped.append(name)
        estimate = estimate_scan_cost(
            [(n, profile.payload_count_for(n)) for n in remaining],
            targets=1,
            concurrency=profile.concurrency,
            per_request_latency_ms=profile.per_request_latency_ms,
        )

    trimmed = ScanProfile(
        name=profile.name,
        description=profile.description,
        engines=tuple(remaining),
        payload_depth=dict(profile.payload_depth),
        default_payload_depth=profile.default_payload_depth,
        concurrency=profile.concurrency,
        per_request_latency_ms=profile.per_request_latency_ms,
        scan_timeout_s=profile.scan_timeout_s,
        report_detail=profile.report_detail,
        budget_requests=budget,
    )
    return BudgetResult(
        profile=trimmed,
        estimate=estimate,
        dropped=tuple(dropped),
        dropped_estimate=sum(int(costs.get(n, 0)) for n in dropped),
        reason=reason,
    )
