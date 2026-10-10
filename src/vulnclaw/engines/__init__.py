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
    "PhishingDomainEngine",
]

# ⚠️ 本段 import 是**注册必需**，不是"未使用"：下方 ENGINE_REGISTRY 由 globals() 汇总，
# 只有在此 import 过的引擎类才会进注册表（2026-09-16 曾因漏 import 导致运行时 86 vs 注册表 83）。
# 因此 ruff 的 F401 在此属**误报**，逐条显式豁免（2026-09-18）。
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


# ============ P0-3：统一引擎注册表（自动汇总 + 可达性自检辅助） ============
# 设计背景：core/scanner._do_load_engines 用 inspect.getmembers 自动发现所有
# BaseEngine 子类（不依赖本文件 import），但引擎"是否被调度"取决于 phases_taskgen
# 的 engine_priority / global_engines 两调度池。新增引擎若忘了进池，会"注册但不跑"。
# 这里在包加载时自动汇总所有引擎类为注册表，供调度层与可达性自检统一查询，
# 并让 phased_taskgen 在启动时自动兜底未入池引擎（消除漏调度隐患）。
ENGINE_REGISTRY = {}
for _n, _obj in list(globals().items()):
    if (isinstance(_obj, type) and issubclass(_obj, BaseEngine) and _obj is not BaseEngine):
        # key 统一用引擎的 name 属性（如 "sqli"），与调度池 / scanner._ENGINE_MAP 一致；
        # name 缺失时退回类名，避免漏注册。
        _ename = getattr(_obj, "name", None)
        ENGINE_REGISTRY[_ename if _ename else _n] = _obj


def get_engine_class(name: str):
    """按 name 取引擎类；找不到返回 None。调度层统一入口，替代散落的 getattrs。"""
    return ENGINE_REGISTRY.get(name)


def engine_names() -> list:
    """返回所有已注册引擎名（用于可达性自检与覆盖统计）。"""
    return list(ENGINE_REGISTRY.keys())