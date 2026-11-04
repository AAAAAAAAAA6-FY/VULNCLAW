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
# 引擎优先级（预算裁减时"先丢谁"的唯一事实源）
# ---------------------------------------------------------------
#: P0：检测价值最高、几乎必开的核心引擎
PRIORITY_P0: Tuple[str, ...] = (
    "sqli", "xss", "cmdi", "lfi", "ssrf", "ssti",
    "deserialization", "idor", "jwt", "file_upload",
    # 2026-10-19：注入族核心引擎提级 —— nosql/open_redirect/struts2_ognl 原在 P1，
    # fast 档（engines=P0）下被 engine_allowlist_for 白名单裁掉，hint 也救不了
    # （hint 追加条件 _h in engine_priority 同样受白名单约束）⇒ 靶场实测
    # /nosql /redirect /struts2/action 三端点 fast 档结构性零检出。三者均为
    # 强证据型注入/重定向族，提入 P0。
    "nosql", "open_redirect", "struts2_ognl",
)
#: P1：高价值但不属于 P0 的引擎
PRIORITY_P1: Tuple[str, ...] = (
    "xxe", "fastjson_deserialization", "log4shell", "shiro_rememberme",
    # 2026-10-20 修（既有 bug）：这三项已在上方 PRIORITY_P0 提级登记，P1 里的旧行
    # 是 10-19 提级时漏删的残留 ⇒ PRIORITY_P0 ∩ PRIORITY_P1 ≠ ∅，
    # tests/test_engine_priority_registration.py::TestNoDuplicateRegistration::
    # test_priority_lists_are_disjoint 一直红；连带 _GENERIC_ENGINES 出现 3 个重复项
    # （91 项 / 88 唯一）⇒ standard/deep/budget 三档的实际引擎集被重复计入。
    # 删 P1 残留、保留 P0 登记：优先级语义不变（三者仍是 P0=2），档位集合去重。
    "spring4shell", "ldap", "graphql",
    "cors", "info_leak", "api_security",
    "mass_assignment", "auth_enumeration", "idor_dual_session",
    "security_headers", "backup_file_leak", "source_code_leak",
    # 2026-10-10：钓鱼域名仿冒判定（`engines/phishing_domain_engine.py`）。
    # 登记进 P1 是**接线必需**，不是"顺手加一项"：
    #   ① `phases_taskgen` 的**目标级**池同样受模式白名单约束
    #      （`engine_allowlist_for(self)` 会裁掉 `profile.engines` 之外的全局引擎）；
    #   ② `apply_budget` 的裁减顺序是「低优先级 → 高成本 → 名称字典序」——
    #      未登记 = `engine_priority()==0` ⇒ **第一个被预算裁掉**。
    # 反过来说：本行删掉 ⇒ 引擎在启用档位时零调度（测试会红，见
    # tests/test_phishing_domain.py 的档位可见性用例）。
    "phishing_domain",
    # 2026-10-11：AD 只读枚举 + 攻击路径分析。
    #   补登记原因与上面 `phishing_domain` **完全同型**：`engine_priority()`
    #   未登记 = 0，而 `apply_budget` 的裁减顺序是「低优先级 → 高成本 → 名称字典序」
    #   ⇒ 优先级 0 = **第一个被裁**。
    #   实测当前影响为零（`ad_enum` 只被 `ad-assessment` 一个档位引用，且
    #   `apply_budget(ad-assessment)` 得 `dropped=()` —— 只剩 1 个引擎触发
    #   「最小可用集」保护；`estimate.requests=3` 也远低于 `budget_requests=50`）。
    #   但它是**隐患**：档位一旦加入第二个引擎、或预算调到 < 3，
    #   `ad_enum` 会**第一个**被裁掉 ⇒ 档位静默失去 AD 能力（形态与
    #   「声明了但没接线」同族）。
    "ad_enum",
    # 2026-10-11：`api` 档位里的 5 个引擎（全局体检时与 `ad_enum` **同型**漏项）。
    #   实测 `apply_budget(api)` 当前 `dropped=0`（estimate.requests=116 远低于
    #   budget_requests=4000）⇒ **当下不影响裁减**，但它们与 `ad_enum` 一样处于
    #   「优先级 0 = 预算裁减的第一个目标」的位置：预算一旦收紧或档位加入
    #   更多引擎，这 5 个会**先**被裁掉。
    #   登记为 P1（API 安全属高价值、非通用 Web P0 范畴）。
    "api_version",
    "api_version_diff",
    "mobile_api",
    "oauth",
    "rate_limit",
    # 2026-10-12：OT 只读探测与协议 fuzzing（GAP_CLOSURE_PLAN P2-1 / P2-3）。
    #   补登记原因与 `ad_enum` **完全同型**：`engine_priority()` 未登记 = 0，
    #   而 `apply_budget` 的裁减顺序是「低优先级 → 高成本 → 名称字典序」
    #   ⇒ 优先级 0 = **第一个被裁**。
    #   这两个引擎都只被各自的**专用单引擎档位**引用
    #   （`ot-readonly` / `fuzz-optin`），实测 `apply_budget` 得
    #   `dropped=()` —— 只剩 1 个引擎触发「最小可用集」保护。
    #   但它们是**隐患**：档位一旦加入第二个引擎、或预算调到 < 1，
    #   引擎会**第一个**被裁掉 ⇒ 档位静默失去该能力（与「声明了但没接线」同族）。
    #   登记为 P1（既非通用 Web P0，也不是"顺手加一项"）。
    #   ⚠️ 另注：两引擎均为**目标型**（`requires_artifact=False`），
    #      但 `protocol_fuzz` 默认关（`FUZZ_DEFAULT_ENABLED=False`）、
    #      `ot_probe` 要求显式 authorities ⇒ 未授权时 fail-closed 拒绝，
    #      与 `ad_enum` 同形态。
    # 2026-10-15：平台化补登记（50 个「零档位可见」引擎）。
    #   病灶：登记前 registered=94 而 P0(10)+P1(28)=38 ⇒ 56 个引擎
    #   `engine_priority()==0`，而 `_GENERIC_ENGINES`（standard/deep/budget
    #   三档的引擎集）只有 36 个 ⇒ 这 56 个既被 `engine_allowlist_for` 从启用档位
    #   整段裁掉，又是 `apply_budget` 裁减的第一目标 ⇒ **档位静默失去能力**。
    #   补登记依据：探针 `_runtime_cache/verify/acc/prio_plan_probe.py` 逐个证明
    #   这 50 个在 `phases_taskgen` 里**有真实的参数级或目标级调度路径**
    #   （param_level 池 / global_level 池），不是「顺手加一项」。
    #   有意不登记的 6 个：`deep_chimera`（tests/test_cost_model.py:182 钉 0）、
    #   `graphql_introspection`/`iac_misconfig`/`mobile_static`/`re_static`/
    #   `symbolic_logic`（全在 `_known_unscheduled`；样本型 3 个
    #   `requires_artifact=True` 必须保持 0 且不出现在任何档位的 engines 里）。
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
    # 2026-10-19：依赖清单深度解析（`engines/dependency_manifest_engine.py`）。
    #   接线必需，与 `phishing_domain` 同型：未登记 = engine_priority()==0 = 预算裁减第一目标，
    #   且 `engine_allowlist_for` 会把未进档位引擎集的全局引擎整段裁掉。
    "dependency_manifest",
    "ot_probe",
    "protocol_fuzz",
)

#: fast 档的「检出覆盖补全集」（2026-10-20 新增，**不是把 P1 提成 P0**）。
#:
#: 定因依据（实测，非猜测）：把 scripts/local_lab.py 的 72 个 GT 端点按
#: 「期望类型 → 应有引擎」映射后，对照 fast 档原本的引擎集（= PRIORITY_P0 的 13 个），
#: **44/72（61%）个 GT 端点没有任何对应引擎 ⇒ 结构性不可能检出**，
#: fast 档理论天花板 ≈ 28/72 = 38.9%，而 R4/R5/R6 实测只有 4.2% / 6.9% / 6.9%。
#: 被裁掉的是整族而非零星：xxe(1) ldap(1) cors(1)
#: js_library_cve(19 个 /static/* 组件) dependency_manifest(20 个清单文件)
#: business_logic(2) business_probe(2)。
#:
#: 为什么**不动 PRIORITY_P0**（曾考虑过，否决）：
#:   ① engine_priority() 同时被 apply_budget 的裁减顺序消费（P0=2 / P1=1 / 未登记=0），
#:      把 P1 提成 P0 等于同时改掉预算裁减语义，影响 standard/deep/budget 三个档位；
#:   ② tests/test_cost_model.py::test_priority_mapping 钉着 engine_priority('xxe') == 1，
#:      那是既有契约，不该为一个档位的覆盖缺口去改。
#: 因此只用「档位引擎集 = P0 + 补全集」这个**更窄**的开关：优先级语义一字不动。
#:
#: 契约：本元组的每一项都必须已登记进 PRIORITY_P1（否则 engine_priority()==0 ⇒
#: 既是预算裁减第一目标，又会被 tests/test_engine_priority_registration.py 判红）。
FAST_COVERAGE_ENGINES: Tuple[str, ...] = (
    "xxe",
    "ldap",
    "cors",
    "js_library_cve",
    "dependency_manifest",
    "business_logic",
    "business_probe",
    # 2026-10-30：poc_meta_lab(8791) 归因表第③层扩容（8 族 GT 端点在 fast 档结构性检不出，
    # 全部已登记 PRIORITY_P1；扩容后 fast 仍 < P0+P1 真子集，预算/超时契约不变）。
    "el_injection",
    "xpath_injection",
    "host_header",
    "log4shell",
    "graphql",
    "dotnet_deserialization",
    "rfi",
    "ssi_injection",
    # 2026-10-30：hard_lab(8091) 归因 —— /admin/default（401+Basic）在 fast 档零检出的
    # 根因：weak_credential 只在 PRIORITY_P1，fast 引擎集=P0+本补全集不含它 ⇒
    # phases_taskgen :3398 的 /admin→weak_credential 无参映射被 _prof_allow 白名单
    # 整段裁掉（:3457 条件不成立），任务零派发。引擎有真实无参 Basic 探测线
    # （auth_credential_engines.py :95 起），补进 fast 属检出覆盖扩容，与上面 8 族同型。
    # 2026-10-30：hard_lab(8090) 归因 —— /shiro/app、/.git/config、/actuator/env
    # 三个 GT 端点在 fast 档零检出的根因：shiro_rememberme / source_code_leak /
    # spring_actuator 均只在 PRIORITY_P1，fast 引擎集=P0+本补全集不含它们 ⇒
    # phases_taskgen 参数级池与目标级池被 _prof_allow 白名单整段裁掉
    # （扫描日志 19:56:28/19:56:29 "白名单生效…裁掉 ['shiro_rememberme',
    # 'source_code_leak', 'spring_actuator', …]"）。三个引擎判定逻辑与靶场
    # 响应完全匹配（shiro: rememberMe→deleteMe 回显；source_code_leak:
    # .git/config 的 [core]/repositoryformatversion；spring_actuator:
    # /actuator/env 的 propertySources），纯调度侧结构性漏报，补进 fast
    # 属检出覆盖扩容，与上面 8 族同型。
    "weak_credential",
    "spring_actuator",
    "source_code_leak",
    "shiro_rememberme",
)

_P0_SET = frozenset(PRIORITY_P0)
_P1_SET = frozenset(PRIORITY_P1)

# 通用档位（standard / deep / budget）的引擎集 = P0 + P1，但**排除"须显式开启"的引擎**。
#
# 2026-10-12：`ot_probe` / `protocol_fuzz` 登记进 PRIORITY_P1 后，被
# `PRIORITY_P0 + PRIORITY_P1` 自动吸收进三个通用档位 ⇒ **语义错位**：
#   * `protocol_fuzz` 默认关（`FUZZ_DEFAULT_ENABLED=False`）⇒ 每次 standard 扫描
#     都会走一遍闸一并留下 warning + 覆盖率账本里一条 BLOCKED ⇒ 「默认关」变成
#     「默认吵」，而能力本身一次都没跑。**默认关的能力不该被通用档位调度。**
#   * `ot_probe` 要求显式 authorities，且探测的是 Modbus/S7/ENIP 等**工业协议端口**
#     ⇒ 挂在通用 Web 档位上会对普通 Web 目标发起工业协议连接（额外端口 + 额外噪声）。
# 两者都只应由各自的**专用单引擎档位**（`ot-readonly` / `fuzz-optin`）触达。
#
# ⚠️ 不能改为「把两者移出 PRIORITY_P1」：那样 `engine_priority()==0`，
#    `test_engine_priority_registration.py:26-39` 会红（专用档位里确实引用了它们），
#    且预算收紧时它们会被**第一个**裁掉。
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
# 模式定义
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


#: 全部模式（顺序即 list_profiles 输出顺序）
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
        budget_requests=0,  # 不限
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
        engines=(),  # 空元组 = 调度侧展开全部已加载引擎（勿改为显式清单）
        default_payload_depth=8,
        concurrency=5,  # 与 standard 一致（保守并发；"不限"的是预算与墙钟，不是并发）
        per_request_latency_ms=DEFAULT_REQUEST_LATENCY_MS,
        scan_timeout_s=0,  # 不限
        report_detail="full",
        budget_requests=0,  # 不限
        recon_budget_ceiling_s=None,  # 不设上界
    ),
}

#: 报告详细度合法值（与 report_generator.compact_report 对齐）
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
    except Exception:  # noqa: BLE001 - 白名单解析失败不得阻断调度
        return None


# ---------------------------------------------------------------
# 预算裁减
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
