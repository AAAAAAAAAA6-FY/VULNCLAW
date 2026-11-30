# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/orchestration/local_filter.py
"""
本地规则引擎 - 0成本预筛选
修复：阈值改为从 settings 读取
"""

import re

from vulnclaw.core.settings import settings
from typing import Dict, Optional, Tuple


class LocalFilter:
    """
    本地预筛选规则
    - 不需要API调用
    - 快速过滤明显无漏洞的情况
    - 减少80%的AI调用
    """

    def __init__(self):
        self._stats = {
            "total_checked": 0,
            "skipped": 0,
            "passed": 0,
            "direct_findings": 0
        }

        self._min_interval = settings.filter_min_interval
        self._skip_threshold = settings.filter_skip_threshold

        self._static_extensions = {
            '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
            '.woff', '.woff2', '.ttf', '.eot', '.mp3', '.mp4', '.webp',
            '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.zip', '.tar', '.gz',
            '.json', '.xml', '.yaml', '.yml',
            '.txt', '.csv', '.tsv', '.log',
            '.ico', '.webmanifest', '.map',
            '.min.js', '.min.css'
        }

        self._safe_params = {
            'callback', '_', 'timestamp', 'nonce', 'version', 'format',
            'cors', 't', 'v', 'ver', 'ts', 'time', 'rand', 'random',
            'session', 'token', 'csrf', 'authenticity_token', 'utf8',
            'limit', 'offset', 'per_page', 'page_size'
        }

        self._blind_params = {
            'id', 'user', 'uid', 'uuid', 'guid', 'page', 'file', 'path',
            'order', 'order_id', 'invoice', 'invoice_id', 'account', 'account_id',
            'profile', 'profile_id', 'product', 'product_id', 'customer', 'customer_id',
            'email', 'username', 'login', 'name', 'key', 'token'
        }

        self._blind_response_patterns = {
            'true': r'^(true|yes|1|ok|success|valid|exist)$',
            'false': r'^(false|no|0|error|invalid|not exist|fail)$',
        }

        self._sql_error_patterns = [
            r'SQL syntax.*?error',
            r'You have an error in your SQL syntax',
            r'Unclosed quotation mark',
            r'Microsoft OLE DB Provider for ODBC Drivers',
            r'MySQLSyntaxErrorException',
            r'PostgreSQL.*?ERROR',
            r'SQLite error',
            r'ORA-\d{5}',
            r'Warning: mysql_',
            r'Invalid query',
            r'Database error',
            r'SQLSTATE',
            r'ODBC Driver',
            r'DB2 SQL Error',
            r'SQL Server.*?Error',
        ]
        self._sql_error_re = re.compile('|'.join(self._sql_error_patterns), re.IGNORECASE)

        # Structural, payload-anchored forms only. The old list carried bare tokens
        # (alert( / onerror= / <script>) which fire on the target's OWN page copy and
        # on HTML-ESCAPED echoes: live 2026-11-17 produced 5 x "XSS跨站脚本" High on
        # login.aspx whose evidence was `&quot;&lt;img src=x onerror=...` -- escaped
        # text that cannot execute. An opening tag char is now mandatory.
        self._xss_patterns = [
            r'<script[^>]*>\s*(?:alert|confirm|prompt)\s*\(',
            r'<img[^>]+onerror\s*=',
            r'<svg[^>]+onload\s*=',
            r'<iframe[^>]+src\s*=\s*["\']?javascript:',
            r'<body[^>]+onload\s*=',
        ]
        self._xss_re = re.compile('|'.join(self._xss_patterns), re.IGNORECASE)

        self._sensitive_patterns = [
            r'root:x:0:0:',
            r'\[boot loader\]',
            r'\[operating systems\]',
            r'DB_PASSWORD',
            r'SECRET_KEY',
            r'APP_KEY',
            r'-----BEGIN.*?PRIVATE KEY-----',
            r'AKIA[0-9A-Z]{16}',
            r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
            r'gh[pousr]_[A-Za-z0-9]{36}',
            r'sk-[a-zA-Z0-9]{20,}',
        ]
        self._sensitive_re = re.compile('|'.join(self._sensitive_patterns), re.IGNORECASE)

        self._error_page_patterns = [
            r'404 Not Found',
            r'403 Forbidden',
            r'Access Denied',
            r'Page not found',
            r'页面不存在',
            r'访问被拒绝',
            r'Unauthorized',
            r'Authentication required',
            r'Permission denied',
        ]

        self._blind_keywords = ['true', 'false', 'yes', 'no', '1', '0', 'ok', 'error']

    def should_skip(self, url: str, param: str, response_text: str = "", status_code: int = 0) -> Tuple[bool, str]:
        """
        判断是否跳过这个参数的AI分析
        返回 (should_skip, reason)
        """
        self._stats["total_checked"] += 1

        url_lower = url.lower()
        for ext in self._static_extensions:
            if url_lower.endswith(ext):
                self._stats["skipped"] += 1
                return True, f"静态资源 ({ext})"

        param_lower = param.lower()
        if param_lower in self._safe_params:
            self._stats["skipped"] += 1
            return True, f"非攻击参数 ({param})"

        if response_text and len(response_text) < self._skip_threshold:
            is_blind_param = any(p in param_lower for p in self._blind_params)
            if is_blind_param:
                self._stats["passed"] += 1
                return False, f"盲注候选参数 ({param})"

            if response_text:
                text_lower = response_text.lower().strip()
                if text_lower in ['true', 'false', 'yes', 'no', '1', '0']:
                    self._stats["passed"] += 1
                    return False, f"盲注响应特征 ({param})"

            self._stats["skipped"] += 1
            return True, "响应体过小（非盲注参数）"

        if response_text:
            for pattern in self._error_page_patterns:
                if pattern.lower() in response_text.lower():
                    self._stats["skipped"] += 1
                    return True, f"错误页面 ({pattern})"

        if status_code:
            is_blind_param = any(p in param_lower for p in self._blind_params)
            if status_code in (401, 403) and is_blind_param:
                self._stats["passed"] += 1
                return False, f"越权候选 ({status_code}, {param})"

            if 400 <= status_code < 500 and status_code not in (401, 403):
                self._stats["skipped"] += 1
                return True, f"状态码 {status_code}"

        if '?' not in url and not param:
            self._stats["skipped"] += 1
            return True, "无参数"

        self._stats["passed"] += 1
        return False, "需要分析"

    def quick_rule_check(self, param: str, response: str, url: str = "",
                        payload: str = "") -> Optional[Dict]:
        """快速规则检查 - 发现明显的漏洞迹象

        不需要AI调用，直接返回结果；返回 None 表示未发现，Dict 表示发现明显漏洞。

        2026-11-18 真实扫描（demo.testfire.net r1）暴露的断链：这里只说
        「检测到XSS特征: <script>alert(1)</script>」，**不声明证据种类**，于是
        evidence_rules 的 xss.echo_payload.v1（required_kinds=reflected_input+response_body）
        永远判空（日志实锤：requires kinds [...] but finding provides []）⇒ 引擎明明看见了
        原样回显，finding 仍被降级成 Info/待复核 ⇒ 真值漏报。
        现在：response 里出现的注入串算 response_body；**当且仅当调用方给了 payload
        且该 payload 原样出现在响应里**，才追加 reflected_input（没有 payload 就不许声明，
        否则「页面自带 <script>」会被当成我们注入的反射）。
        """
        _pl = str(payload or "").strip()
        _echoed = bool(_pl) and _pl in response
        if not response:
            return None

        response_lower = response.lower()

        if len(response) < self._skip_threshold:
            stripped = response_lower.strip()
            if stripped in ('true', 'false', 'yes', 'no', '1', '0'):
                return {
                    "type": f"盲注特征 ({stripped})",
                    "severity": "High",
                    "confidence": "高（规则检测）",
                    "evidence": f"响应为 '{stripped}'，可能为布尔盲注",
                    "parameter": param,
                    "url": url,
                    "method": "boolean_blind",
                    "source": "local_filter"
                }

        if self._sql_error_re.search(response):
            self._stats["direct_findings"] += 1
            evidence = self._extract_evidence(response, self._sql_error_re)
            return {
                "type": "SQL注入",
                "severity": "High",
                "confidence": "高（规则检测）",
                # 2026-11-18：规则的判定面是 finding["evidence"]（bundled 规则文件里
                # scope_fields=("evidence",) 优先于代码 seed）。而 _extract_evidence 会
                # 在匹配点附近截断 —— 实测把 "You have an error in your SQL syntax"
                # 截成 "You have an error " ⇒ sqli.db_error_leak.v1 判空。
                # 这里把响应原文（前 600 字）写进 evidence，判据才读得到完整指纹。
                "evidence": f"检测到SQL错误: {str(response or '')[:600]}",
                # 报错型 SQLi 的硬证据就是「响应体里有数据库报错指纹」——声明出来，
                # 让 sqli.db_error_leak.v1 能按 kinds 判定，而不是靠严重度猜。
                # 片段用原文前 600 字（_extract_evidence 会截断到匹配点附近，
                # 实测把 "You have an error in your SQL" 截成半句 ⇒ 规则判不出来）。
                "response_snippet": str(response or "")[:600],
                "evidence_kinds": ["db_error", "response_body"],
                "payload": _pl,
                "parameter": param,
                "url": url,
                "method": "error_based",
                "source": "local_filter"
            }

        if self._xss_re.search(response):
            self._stats["direct_findings"] += 1
            evidence = self._extract_evidence(response, self._xss_re)
            # 只有"注入串原样回显"才声明证据种类：规则的 required_kinds 是 **ANY-of**，
            # 无条件塞 response_body 会让「页面自带的 <script>」也过 xss.echo_payload.v1
            # ⇒ 那是拿假证据换召回，不能做。
            _kinds = ["reflected_input", "response_body"] if _echoed else []
            return {
                "type": "XSS跨站脚本",
                "severity": "High",
                "confidence": "高（规则检测）",
                "evidence": f"检测到XSS特征: {evidence}",
                "response_snippet": evidence if _echoed else "",
                "evidence_kinds": _kinds,
                "payload": _pl,
                "parameter": param,
                "url": url,
                "method": "reflected",
                "source": "local_filter"
            }

        if self._sensitive_re.search(response):
            self._stats["direct_findings"] += 1
            evidence = self._extract_evidence(response, self._sensitive_re)
            return {
                "type": "敏感信息泄露",
                "severity": "Critical",
                "confidence": "高（规则检测）",
                "evidence": f"检测到敏感信息: {evidence}",
                "parameter": param,
                "url": url,
                "method": "disclosure",
                "source": "local_filter"
            }

        return None

    def _extract_evidence(self, response: str, pattern: re.Pattern) -> str:
        """提取匹配证据"""
        match = pattern.search(response)
        if match:
            match.group(0)
            start = max(0, match.start() - 30)
            end = min(len(response), match.end() + 30)
            context = response[start:end].replace('\n', ' ')
            if len(context) > 100:
                context = context[:100] + "..."
            return context
        return response[:100]

    def get_stats(self) -> Dict:
        """获取统计信息"""
        total = self._stats["total_checked"]
        return {
            **self._stats,
            "skip_rate": f"{self._stats['skipped'] / max(1, total) * 100:.1f}%",
            "direct_findings": self._stats["direct_findings"],
            "min_interval": self._min_interval,
            "skip_threshold": self._skip_threshold
        }


_local_filter = None


def get_local_filter() -> LocalFilter:
    global _local_filter
    if _local_filter is None:
        _local_filter = LocalFilter()
    return _local_filter


__all__ = ['LocalFilter', 'get_local_filter']
