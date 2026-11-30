# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/input_engines.py
# ruff: noqa: F401, E402 - pure re-export compatibility shell: unused imports are intentional
# (external stubs/references) and the import order rule does not apply here.
# Since 2026-09-30 this file is ONLY a re-export compatibility shell: the implementation
# was split per vulnerability family into: input_injection_engines.py, input_header_engines.py, input_content_engines.py, input_business_engines.py
# It is kept so the existing import paths keep working (8 explicit src-side imports, all
# tests, and the `module:` field of tests/fixtures/engines/*.yaml - already rewritten).
# Do NOT add new logic here; write new engines into the matching family module.
"""合并输入验证引擎模块
功能：EL注入、文件上传、CORS、CRLF、LDAP、业务逻辑、信息泄露、HPP 漏洞检测"""

import asyncio
import json
import os
import random
import re
import secrets
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse
import aiohttp
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_options, async_post, build_attack_url
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Set, Tuple


# engines/el_injection.py
"""
EL（表达式语言）注入检测引擎 - 重构版

功能：
1. EL 表达式注入检测（${...}、#{...}）
2. 算术运算检测（7*7=49）
3. 配置读取检测（${spring.application.name}）
4. 响应分析
5. WAF 绕过

适用场景：
- Java/Spring 应用
- JSP 页面
- Thymeleaf 模板
- JSF 视图

检测流程：
1. 快速探测：判断参数是否可能用于 EL 表达式
2. 注入算术表达式
3. 检测响应中是否包含计算结果
4. 尝试读取配置信息
5. WAF 检测与绕过
"""


# engines/file_upload.py
"""
文件上传漏洞检测引擎 - 重构版

功能：
1. 文件上传端点自动发现
2. 多种文件类型测试（php, phtml, asp, jsp, jpg伪装等）
3. 扩展名绕过（双扩展名、大小写、空字节）
4. MIME 类型绕过（修改 Content-Type）
5. 响应分析（成功标志、路径泄露）
6. 文件大小测试（超大文件、0字节）
7. 竞争条件测试（文件覆盖）

检测流程：
1. 从扫描上下文中提取上传端点
2. 逐个测试各种文件类型
3. 检测响应中的成功标志
4. 检测是否泄露文件路径
5. AI 辅助验证
"""


# engines/cors.py
"""
CORS（跨域资源共享）配置错误检测引擎 - 重构版
功能：
1. CORS 头检测（Access-Control-Allow-Origin）
2. 通配符检测（ACAO: *）
3. 反射攻击者域名检测（ACAO 反射 Origin）
4. 凭证允许检测（Access-Control-Allow-Credentials: true）
5. 预检请求检测（OPTIONS 方法）
"""


# engines/crlf.py
"""
CRLF（回车换行）注入检测引擎 - 重构版

功能：
1. HTTP 头注入检测（注入自定义响应头）
2. 响应拆分攻击检测（分割 HTTP 响应）
3. Set-Cookie 注入检测（注入恶意 Cookie）
4. Location 头注入检测（重定向劫持）
5. 日志伪造检测（注入虚假日志条目）
6. 浏览器缓存投毒检测
7. WAF 绕过

检测流程：
1. 识别可能注入 CRLF 的参数
2. 注入 CRLF 序列 + 恶意头
3. 检测响应中是否包含注入的头
4. 检测响应拆分
5. 生成漏洞报告
"""


# engines/ldap.py
"""
LDAP 注入检测引擎 - 重构版

功能：
1. LDAP 参数识别（user, username, login, cn, uid, mail 等）
2. LDAP 注入 Payload（*、|、&、通配符、逻辑运算）
3. 响应分析（错误信息、长度异常）
4. LDAP 端口探测（389, 636, 3268, 3269）
5. 匿名绑定检测
6. 搜索过滤器注入

检测流程：
1. 识别可能的 LDAP 参数
2. 注入 LDAP 搜索过滤器
3. 检测响应中的 LDAP 错误
4. 检测响应长度异常
5. 端口探测（辅助）
"""


# engines/misc_engines.py
"""
合并杂项引擎模块
功能：业务逻辑、信息泄露 检测
修复：
1. InfoLeakEngine 敏感信息正则收紧（aws_secret 要求大小写混合、排除纯十六进制）
2. 增加 Base64 图片数据预过滤
3. aws_secret 无 aws_key 佐证时自动降级为低置信度
4. 增加误报白名单过滤
"""


from .input_injection_engines import (  # noqa: F401 Compatible re-export
    ELInjectionEngine as ELInjectionEngine,
    LDAPEngine as LDAPEngine,
)
from .input_header_engines import (  # noqa: F401 Compatible re-export
    CORSEngine as CORSEngine,
    CRLFEngine as CRLFEngine,
    HPPEngine as HPPEngine,
)
from .input_content_engines import (  # noqa: F401 Compatible re-export
    FileUploadEngine as FileUploadEngine,
    InfoLeakEngine as InfoLeakEngine,
)
from .input_business_engines import (  # noqa: F401 Compatible re-export
    BATCH_PARAMS as BATCH_PARAMS,
    BUSINESS_FLOW_STAGES as BUSINESS_FLOW_STAGES,
    BUSINESS_KEYWORDS as BUSINESS_KEYWORDS,
    BusinessLogicEngine as BusinessLogicEngine,
    CLOUD_METADATA as CLOUD_METADATA,
    COUPON_PARAMS as COUPON_PARAMS,
    ORDER_PARAMS as ORDER_PARAMS,
    PAYMENT_AMOUNT_PARAMS as PAYMENT_AMOUNT_PARAMS,
    PAYMENT_QTY_PARAMS as PAYMENT_QTY_PARAMS,
    RACE_KEYWORDS as RACE_KEYWORDS,
    ROLE_PARAMS as ROLE_PARAMS,
    STATUS_PARAMS as STATUS_PARAMS,
    _build_cloud_metadata as _build_cloud_metadata,
)

__all__ = [
    'BusinessLogicEngine',
    'CORSEngine',
    'CRLFEngine',
    'ELInjectionEngine',
    'FileUploadEngine',
    'HPPEngine',
    'InfoLeakEngine',
    'LDAPEngine',
]
