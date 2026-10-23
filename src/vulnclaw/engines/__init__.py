# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Engine facade for vulnclaw.

Import engine classes directly from the package root, e.g.:
    from vulnclaw.engines import SQLiEngine, XSSEngine
"""

from .auth_engines import IDOREngine, JWTEngine, OAuthEngine, SessionEngine, WeakCredentialEngine, PasswordResetEngine
from .auxiliary_engines import APIVersionDiffEngine, HTTP2WebSocketEngine, RequestSmugglingEngine
from .api_security_engines import APISecurityEngine, MassAssignmentEngine
from .api_version import APIVersionEngine
from .base import BaseEngine, CaseInsensitiveDict
from .container_engines import ContainerSecurityEngine
from .deserialization import DeserializationEngine
from .dotnet_deserialization import DotNetDeserializationEngine
from .framework_zero_day_engines_2 import (
    AdminConsoleExposureEngine,
    CloudAndContainerExposureEngine,
    ContainerPlatformExposureEngine,
    ShiroRememberMeEngine,
    SpringCloudGatewayEngine,
)
from .http_engines import (
    CachePoisonEngine,
    HostHeaderEngine,
    OpenRedirectEngine,
    RaceConditionEngine,
    SecurityHeadersEngine,
)
from .input_engines import (
    BusinessLogicEngine,
    CORSEngine,
    CRLFEngine,
    ELInjectionEngine,
    FileUploadEngine,
    HPPEngine,
    InfoLeakEngine,
    LDAPEngine,
)
from .logic_leak_engines_2 import (
    BackendComponentFingerprintEngine,
    BackupFileLeakEngine,
    GraphQLIntrospectionEngine,
    JsLibraryCveEngine,
    PrometheusMetricsExposureEngine,
    RateLimitEngine,
    SwaggerApiDocEngine,
    VerbTamperingEngine,
)
from .mobile_engines import MobileAPIEngine
from .net_engines import DnsRebindingEngine, DnsSecurityEngine, GraphQLEngine, SSRFEngine, TlsSecurityEngine, XXEEngine
from .web_engines import CMDIEngine, LFIEngine, NoSQLEngine, RFIEngine, SQLiEngine, SSTIEngine, XSSEngine
from .http_advanced_engines import CSRFEngine, WebCacheDeceptionEngine
from .middleware_exposure_engines import (
    ConfluenceExposureEngine,
    NacosExposureEngine,
    SolrExposureEngine,
)
from .framework_zero_day_engines import FastjsonDeserializationEngine, Log4ShellEngine, Spring4ShellEngine, Struts2OGNLEngine, ViewStateEngine
from .leak_logic_engines import AuthEnumerationEngine, SourceCodeLeakEngine, SpringActuatorEngine
from .web_advanced_engines import CssExfiltrationEngine, JSONPHijackingEngine, PrototypePollutionEngine, SSIInjectionEngine, XPathInjectionEngine
from .websocket_security import WebSocketSecurityEngine
from .dom_clobbering import DOMClobberingEngine
from .subdomain_takeover import SubdomainTakeoverEngine
from .deep_chimera import DeepChimeraEngine
from .biz_oracle_engines import DualSessionOracleEngine
from .state_chain import StateChainEngine
from .stored_tracker import StoredPayloadTrackerEngine
from .parsing_shadow import ParsingShadowEngine
from .symbolic_engine import SymbolicLogicEngine
# 2026-10-10：钓鱼域名仿冒判定（同形字 / punycode / 打字错误）的**生产接线**。
# 该能力此前是"模块是孤岛"：`core/phishing_domain.py` + `core/data/phishing_brands.yaml`
# 判定逻辑与数据都齐全，却**全仓零 import**。本引擎是它唯一的调用点（纯离线 Unicode
# 运算、零网络），静态登记在 `phases_taskgen.global_engines`（目标级调度）。
# 与上面同理：不在此 import 就不会进 ENGINE_REGISTRY ⇒ 调度层按 name 取不到类。
from .phishing_domain_engine import PhishingDomainEngine  # noqa: F401

# 2026-10-19：依赖清单深度解析（SCA 前置）：识别 18+ 清单文件名，解析 (包,版本)，
# 危险包特征表升级 High/Critical，finding["packages"] 供 taskgen CVE 索引比对。
from .dependency_manifest_engine import DependencyManifestEngine  # noqa: F401

__all__ = [
    "BaseEngine",
    "CaseInsensitiveDict",
    "SymbolicLogicEngine",
    "IDOREngine",
    "JWTEngine",
    "OAuthEngine",
    "SessionEngine",
    "APIVersionDiffEngine",
    "HTTP2WebSocketEngine",
    "RequestSmugglingEngine",
    "DeserializationEngine",
    "DotNetDeserializationEngine",
    "SecurityHeadersEngine",
    "HostHeaderEngine",
    "OpenRedirectEngine",
    "RaceConditionEngine",
    "CachePoisonEngine",
    "ELInjectionEngine",
    "FileUploadEngine",
    "CORSEngine",
    "CRLFEngine",
    "LDAPEngine",
    "BusinessLogicEngine",
    "InfoLeakEngine",
    "MobileAPIEngine",
    "SSRFEngine",
    "XXEEngine",
    "GraphQLEngine",
    "XSSEngine",
    "SQLiEngine",
    "LFIEngine",
    "CMDIEngine",
    "SSTIEngine",
    "NoSQLEngine",
    "ContainerSecurityEngine",
    "WebSocketSecurityEngine",
    "APISecurityEngine",
    "APIVersionEngine",
    "RFIEngine",
    "HPPEngine",
    "XPathInjectionEngine",
    "SSIInjectionEngine",
    "PrototypePollutionEngine",
    "JSONPHijackingEngine",
    "CssExfiltrationEngine",
    "DOMClobberingEngine",
    "SubdomainTakeoverEngine",
    "CSRFEngine",
    "WebCacheDeceptionEngine",
    "Log4ShellEngine",
    "FastjsonDeserializationEngine",
    "Struts2OGNLEngine",
    "Spring4ShellEngine",
    "ViewStateEngine",
    "SpringActuatorEngine",
    "SourceCodeLeakEngine",
    "AuthEnumerationEngine",
    "ShiroRememberMeEngine",
    "SpringCloudGatewayEngine",
    "ContainerPlatformExposureEngine",
    "AdminConsoleExposureEngine",
    "BackupFileLeakEngine",
    "SwaggerApiDocEngine",
    "GraphQLIntrospectionEngine",
    "RateLimitEngine",
    "VerbTamperingEngine",
    "PrometheusMetricsExposureEngine",
    "TlsSecurityEngine",
    "DnsSecurityEngine",
    "DnsRebindingEngine",
    "MassAssignmentEngine",
    "WeakCredentialEngine",
    "JsLibraryCveEngine",
    "PasswordResetEngine",
    "CloudAndContainerExposureEngine",
    "BackendComponentFingerprintEngine",
    "ConfluenceExposureEngine",
    "NacosExposureEngine",
    "SolrExposureEngine",
    "ParsingShadowEngine",
    "StateChainEngine",
    "StoredPayloadTrackerEngine",
    "DeepChimeraEngine",
    "DualSessionOracleEngine",
    "REStaticEngine",
    "MobileStaticEngine",
    "ADEnumEngine",
    "IacMisconfigEngine",
    "ProtocolFuzzEngine",
    "OTProbeEngine",
    "PhishingDomainEngine",
    "DependencyManifestEngine",
    # ── 平台 API（2026-10-14 平台化改造：把"注册表"本身固化为门面契约）──
    # 动机：这三个名字此前只在模块命名空间可达、**不在 `__all__`** ⇒
    # `from vulnclaw.engines import *` 拿不到注册表，插件宿主/第三方扩展
    # 无法稳定地读到「本进程实际注册了哪些引擎」这一事实。
    # `_discovery` 的两个可调用同样在此导出（它们是目录发现的唯一入口）。
    "ENGINE_REGISTRY",
    "ENGINE_DISCOVERY_REPORT",
    "get_engine_class",
    "engine_names",
    "discover_engine_classes",
    "engine_module_names",
]

# ⚠️ 本段 import **不再是注册必需**（2026-10-14 起注册表由目录发现驱动，见文件末尾）。
# 保留它们只为两件事：① 门面 `from vulnclaw.engines import X` 的向后兼容；
# ② scripts/engine_registry_check.py 的静态 `in_init` 列仍有据可查。
# 历史背景（2026-09-16 曾因漏 import 导致运行时 86 vs 注册表 83）已由发现机制根除，
# 但 ruff 的 F401 在此仍属**误报**（这些名字是包门面的一部分），故逐条显式豁免。
from vulnclaw.engines.llm_security_engines import LLMInjectionEngine, LLMAgentInjectionEngine  # noqa: F401
# 2026-09-16：补全注册表缺口。ENGINE_REGISTRY 只收录**本文件 import 过**的引擎类，
# 以下 3 个引擎原先未在此 import → 注册表缺 3 项（运行时 86 vs 注册表 83）→
# core/cost_model.py（引擎→请求代价画像按 registry 的 name 对齐）会为它们走兜底画像。
from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine  # noqa: F401
from vulnclaw.engines.metamorphic_engines import MetamorphicEngine  # noqa: F401
from vulnclaw.engines.sequence_engines import SequenceChainEngine  # noqa: F401
# 2026-10-09：离线静态逆向引擎（PE/ELF/APK/DEX）。scan-only（无 HTTP check），
# 样本身份编成 artifact://sha256/<digest>/<name> 以通过 findings_fingerprint 去重键。
# 与上面同理：不在此 import 就不会进 ENGINE_REGISTRY。
from vulnclaw.engines.re_static_engine import REStaticEngine  # noqa: F401
# 2026-10-09：离线静态移动端分析（APK）。同为样本型引擎，`requires_artifact = True`
# ⇒ 不进覆盖率兜底池（否则每轮扫描会拿 URL 调它），其调用需显式生产者。
from vulnclaw.engines.mobile_static_engine import MobileStaticEngine  # noqa: F401
# 2026-10-09：内网/AD 只读枚举（LDAP + 可选 SMB）。**目标型**引擎（吃 host，不吃样本），
# 故 `requires_artifact` 保持默认 False ⇒ 它会进覆盖率兜底池；但 `_authorize` 要求
# 显式 authorities，兜底池只传 URL 时会被 fail-closed 拒绝（见 tests/test_ad_enum_guard.py）。
from vulnclaw.engines.ad_enum_engine import ADEnumEngine  # noqa: F401
# 2026-10-12：IaC 配置审计（Terraform / K8s manifest / Dockerfile / CloudFormation），
# 复用既有 `code/engines/trivy_adapter.py`（`trivy config` 子命令，纯离线）。
# **样本型**引擎（`requires_artifact = True`）⇒ **绝不进 URL 调度池**
# （engine_priority / global_engines），必须在 `phases_taskgen._known_unscheduled`
# 里显式声明"ⓑ 样本型：无 URL 语义，由 artifact_scan 生产者入队"。
# ⚠️ 该声明与本次 import 必须同一批改：tests/test_engines_core.py
#    ::TestEngineSchedulingReachability 与 tests/test_re_static_guard.py
#    （两条按注册表驱动）会分别从两侧抓。
from vulnclaw.engines.iac_misconfig_engine import IacMisconfigEngine  # noqa: F401
# 2026-10-12：OT/工控**只读**协议探测（GAP_CLOSURE_PLAN P2-1）。
# **目标型**引擎（`requires_artifact` 保持默认 False）⇒ 进覆盖率兜底池；
# 未授权时自身 fail-closed（`_authorize` 要求显式 authorities + ALLOWED_SCOPE 上界）
# 并把该目标记入账本 BLOCKED ⇒ 挂在通用档位上也不会误发包。
# 只发只读功能码（`READ_ONLY_FUNCTION_CODES`：Modbus 0x01/0x02/0x03/0x04/0x11；
# EtherNet/IP ListIdentity cmd=0x0063），写功能码在本模块中**不存在**（构造性保证，
# 非运行时过滤）。纯 socket，零 subprocess —— nmap NSE 那条路已被 danger_guard
# 的 `--script`/`-sC` 黑名单挡死（实测），故不复用 NSE。
# ⚠️ 已实现仅 Modbus TCP + EtherNet/IP；S7/IEC104/BACnet **未实现**且不在 PROBES 表里
#    （模块 docstring 有诚实披露，不存在"声明了但不发"的伪能力）。
from vulnclaw.engines.ot_probe_engine import OTProbeEngine  # noqa: F401
# 2026-10-12：协议 fuzzing（GAP_CLOSURE_PLAN P2-3）。
# **目标型**引擎（`requires_artifact` 保持默认 False）⇒ 进覆盖率兜底池。
# ⚠️ 默认关（`FUZZ_DEFAULT_ENABLED=False`）：未显式开启时只打 warning 并返回，
#    三道闸门 = 默认关 + 目标白名单（空白名单一律拒绝）+ 请求预算硬上限。
# `boofuzz` 只在函数内惰性 import —— 顶层 import 会因包未安装而炸掉本文件的
# 自动注册（ENGINE_REGISTRY 全靠 globals() 汇总）。
from vulnclaw.engines.protocol_fuzz_engine import ProtocolFuzzEngine  # noqa: F401


# ============ P0-3：统一引擎注册表（目录发现驱动 + 可达性自检辅助） ============
# 设计背景：core/scanner._do_load_engines 用 inspect.getmembers 自动发现所有
# BaseEngine 子类（不依赖本文件 import），但引擎"是否被调度"取决于 phases_taskgen
# 的 engine_priority / global_engines 两调度池。新增引擎若忘了进池，会"注册但不跑"。
# 这里在包加载时自动汇总所有引擎类为注册表，供调度层与可达性自检统一查询，
# 并让 phased_taskgen 在启动时自动兜底未入池引擎（消除漏调度隐患）。
#
# ⚠️ 2026-10-14 平台化改造（扩展性）：注册表**不再从 globals() 汇总**。
# 旧实现只收录「本文件 import 过」的引擎类 ⇒ 新增引擎必须手改本文件，漏一处就
# 表现为静默"注册但不可调度"（历史事故：2026-09-16 运行时 86 vs 注册表 83）。
# 现改为调用 `_discovery.discover_engine_classes()` 扫目录，与
# `core/scanner._do_load_engines` **同一份判定语义** —— 三处口径（本注册表 /
# 运行时加载 / 目录）从此不会再各自漂移。
# 实测等价（2026-10-14）：94 = 94，双向差集为空，且类对象同一。
# 上面那些 import 保留有两个理由：① 面向 `from vulnclaw.engines import X` 的门面；
# ② 保持 `scripts/engine_registry_check.py` 的静态 `in_init` 列有据可查。
# 但它们**不再是注册的必要条件** —— 只放一个 .py 进本目录即可完成注册。
import logging as _logging  # noqa: E402

from . import _discovery as _engine_discovery  # noqa: E402

# 把目录发现的两个入口**再导出到包命名空间**（而不只是 `_discovery` 子模块）。
# 理由：它们是「本包如何发现引擎」这一平台契约的一部分，插件宿主/第三方扩展
# 应当能从 `vulnclaw.engines` 直接取用；且 `__all__` 已登记这两个名字，
# 若此处不前置赋值就会变成**幽灵导出**（`from vulnclaw.engines import *` 后
# 名字取不到）—— 本仓库对"声明了但取不到"有专门的守卫类反模式。
discover_engine_classes = _engine_discovery.discover_engine_classes
engine_module_names = _engine_discovery.engine_module_names

ENGINE_REGISTRY, ENGINE_DISCOVERY_REPORT = _engine_discovery.discover_engine_classes(BaseEngine)

# 把发现的类注入包命名空间：新引擎无需改本文件，也能
# `from vulnclaw.engines import SomeEngine`（不覆盖已显式 import 的名字）。
for _reg_name, _reg_cls in ENGINE_REGISTRY.items():
    globals().setdefault(_reg_cls.__name__, _reg_cls)

# 单模块加载失败绝不影响整包（与运行时加载同策略），但必须**可见**而非静默。
for _fail in ENGINE_DISCOVERY_REPORT["failed"]:
    _logging.getLogger(__name__).warning(
        "⚠️ 引擎模块加载失败 %s.py: %s", _fail["module"], _fail["error"])


def get_engine_class(name: str):
    """按 name 取引擎类；找不到返回 None。调度层统一入口，替代散落的 getattrs。"""
    return ENGINE_REGISTRY.get(name)


def engine_names() -> list:
    """返回所有已注册引擎名（用于可达性自检与覆盖统计）。"""
    return list(ENGINE_REGISTRY.keys())