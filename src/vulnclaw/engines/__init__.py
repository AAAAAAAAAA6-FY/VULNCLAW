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
from .api_security_engines import APISecurityEngine, MassAssignmentEngine, SchemaFuzzEngine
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
from .phishing_domain_engine import PhishingDomainEngine  # noqa: F401

# 2026-10-19: Deep dependency list analysis (SCA prerequisite): Identify 18+ list filenames, parse (package, version),
from .dependency_manifest_engine import DependencyManifestEngine  # noqa: F401

# Action item 4: dedicated cross-subdomain engine (glob auto-discovered; facade re-export).
from .cross_subdomain_engines import CrossSubdomainEngine  # noqa: F401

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
    "SchemaFuzzEngine",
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
    "CrossSubdomainEngine",
    # ── Platform API (Platform transformation on 2026-10-14: Solidify 'registry' itself as a facade contract)──
    "ENGINE_REGISTRY",
    "ENGINE_DISCOVERY_REPORT",
    "get_engine_class",
    "engine_names",
    "discover_engine_classes",
    "engine_module_names",
]

# Maintain them for two reasons: 1. Backward compatibility of the facade `from vulnclaw.engines import X`;
# Historical context (2026-09-16: runtime 86 vs registry 83 due to missing import) has been eliminated by the discovery mechanism;
from vulnclaw.engines.llm_security_engines import LLMInjectionEngine, LLMAgentInjectionEngine  # noqa: F401
from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine  # noqa: F401
from vulnclaw.engines.metamorphic_engines import MetamorphicEngine  # noqa: F401
from vulnclaw.engines.sequence_engines import SequenceChainEngine  # noqa: F401
from vulnclaw.engines.re_static_engine import REStaticEngine  # noqa: F401
# ⇒ Not included in the coverage safety net (otherwise each scan would call it), its invocation requires an explicit producer.
from vulnclaw.engines.mobile_static_engine import MobileStaticEngine  # noqa: F401
from vulnclaw.engines.ad_enum_engine import ADEnumEngine  # noqa: F401
# (engine_priority / global_engines) must be in `phases_taskgen._known_unscheduled`
# ⚠️ This declaration must be corrected in the same batch as the current import: tests/test_engines_core.py
from vulnclaw.engines.iac_misconfig_engine import IacMisconfigEngine  # noqa: F401
from vulnclaw.engines.ot_probe_engine import OTProbeEngine  # noqa: F401
from vulnclaw.engines.protocol_fuzz_engine import ProtocolFuzzEngine  # noqa: F401


# BaseEngine subclasses (not dependent on imports from this file), but the scheduling of the engine depends on phases_taskgen
#
# The old implementation only included engine classes imported in this file ⇒ New engines must be manually modified in this file, missing one would
# Result in silent "registered but not schedulable" (historical incident: 2026-09-16 runtime 86 vs registry 83).
# The above imports are retained for two reasons: 1. Facade for `from vulnclaw.engines import X`;
import logging as _logging  # noqa: E402

from . import _discovery as _engine_discovery  # noqa: E402

# Reason: They are part of the platform contract of how this package discovers engines, plugin hosts/third-party extensions
# Cannot access the name) - This repository has a special guard class anti-pattern for "declared but not accessible".
discover_engine_classes = _engine_discovery.discover_engine_classes
engine_module_names = _engine_discovery.engine_module_names

ENGINE_REGISTRY, ENGINE_DISCOVERY_REPORT = _engine_discovery.discover_engine_classes(BaseEngine)

for _reg_name, _reg_cls in ENGINE_REGISTRY.items():
    globals().setdefault(_reg_cls.__name__, _reg_cls)

# Single module load failure does not affect the entire package (same strategy as runtime loading), but must be **visible** not silent.
for _fail in ENGINE_DISCOVERY_REPORT["failed"]:
    _logging.getLogger(__name__).warning(
        "⚠️ 引擎模块加载失败 %s.py: %s", _fail["module"], _fail["error"])


def get_engine_class(name: str):
    """按 name 取引擎类；找不到返回 None。调度层统一入口，替代散落的 getattrs。"""
    return ENGINE_REGISTRY.get(name)


def engine_names() -> list:
    """返回所有已注册引擎名（用于可达性自检与覆盖统计）。"""
    return list(ENGINE_REGISTRY.keys())