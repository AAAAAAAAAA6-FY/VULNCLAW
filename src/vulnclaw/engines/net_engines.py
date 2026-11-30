# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/net_engines.py
# ruff: noqa: F401, E402 - pure re-export compatibility shell: unused imports are intentional
# (external stubs/references) and the import order rule does not apply here.
# Since 2026-09-30 this file is ONLY a re-export compatibility shell: the implementation
# was split per vulnerability family into: net_ssrf_engines.py, net_graphql_engines.py, net_tls_dns_engines.py
# It is kept so the existing import paths keep working (8 explicit src-side imports, all
# tests, and the `module:` field of tests/fixtures/engines/*.yaml - already rewritten).
# Do NOT add new logic here; write new engines into the matching family module.
"""合并网络协议引擎模块
功能：SSRF、XXE、GraphQL 漏洞检测"""

import re
import ssl
import time
import asyncio
import ipaddress
import datetime
import json
import random
from urllib.parse import urlparse, quote, unquote
from vulnclaw.core.utils import (
    async_get, async_post, build_attack_url, CLOUD_METADATA_ENDPOINTS,
    is_timeout_result,
)
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.oob_channel import local_oob_ldap_base, wait_local_oob
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple


# engines/ssrf.py
"""
SSRF（服务端请求伪造）检测引擎 - 重构版

功能：
1. SSRF 参数探测（url, path, redirect, callback 等）
2. 内网 IP 探测（127.0.0.1, 10.0.0.1, 172.16.0.1, 192.168.1.1）
3. 云元数据探测（169.254.169.254, 100.100.100.200）
4. 协议探测（file://, dict://, gopher://, ftp://）
5. 端口扫描探测（内网服务发现）
6. WAF 绕过

检测流程：
1. 快速探测：识别可能的 SSRF 参数
2. 逐个测试 Payload
3. 检测响应特征（云元数据、内网IP、文件内容）
4. WAF 检测与绕过
"""


# engines/xxe.py
"""
XXE（XML外部实体注入）检测引擎 - 重构版
功能：
1. XML 内容检测
2. XXE Payload 注入（文件读取、内网探测）
3. 响应分析（文件内容、错误信息）
4. WAF 绕过
5. XPath 注入检测（增强）
"""


# engines/graphql.py
"""
GraphQL 攻击检测引擎 - 重构版
功能：
1. GraphQL 端点自动发现
2. 内省查询检测（获取完整 Schema）
3. 别名碰撞攻击（资源耗尽检测）
4. 递归查询攻击（深度嵌套检测）
5. 批量字段提取（数据过量检测）
6. 敏感字段提取（基于内省结果）
7. 深度嵌套查询检测
"""


from .net_ssrf_engines import (  # noqa: F401 Compatibility for re-export
    SSRFEngine as SSRFEngine,
    XXEEngine as XXEEngine,
)
from .net_graphql_engines import (  # noqa: F401 Compatibility for re-export
    GraphQLEngine as GraphQLEngine,
)
from .net_tls_dns_engines import (  # noqa: F401 Compatibility for re-export
    DNS_AVAILABLE as DNS_AVAILABLE,
    DnsRebindingEngine as DnsRebindingEngine,
    DnsSecurityEngine as DnsSecurityEngine,
    TlsSecurityEngine as TlsSecurityEngine,
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    dns as dns,
)

__all__ = [
    'DnsRebindingEngine',
    'DnsSecurityEngine',
    'GraphQLEngine',
    'SSRFEngine',
    'TlsSecurityEngine',
    'XXEEngine',
]
