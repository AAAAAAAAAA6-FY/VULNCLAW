# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ============================================================
# ============================================================

# modules/js_deep_analyzer.py
"""
JS 深度分析模块 - 完整增强版 v2.3
功能：
1. AST解析（使用 esprima，若可用）
2. 从 JS 提取 API、子域名、密钥、依赖
3. SourceMap还原（若可用）
4. 增强密钥提取（40+ 种模式，减少误报）
5. GraphQL内省检测
6. 框架检测（React/Vue/Angular）
7. 修复：递归深度限制，防止栈溢出
"""

import re
import os
import json
import asyncio
import tempfile
import aiohttp
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get

try:
    import esprima
    ESPRIMA_AVAILABLE = True
except ImportError:
    ESPRIMA_AVAILABLE = False
    logger.debug("⚠️ esprima 未安装，JS AST解析功能不可用")


class JSDeepAnalyzer:
    def __init__(self, js_content: str, base_url: str = "", source_url: str = ""):
        self.js_content = js_content
        self.base_url = base_url
        self.source_url = source_url
        self.ast = None
        self.findings = {
            "api_endpoints": [],
            "subdomains": [],
            "secrets": [],
            "routes": [],
            "strings": [],
            "source_map_url": None,
            "dependencies": [],
            "graphql_introspection": [],
            "frameworks": [],
        }

    STATIC_EXTENSIONS = {
        '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
        '.woff', '.woff2', '.ttf', '.eot', '.otf', '.webp', '.bmp',
        '.mp3', '.mp4', '.webm', '.ogg', '.wav', '.flac',
        '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
        '.zip', '.tar', '.gz', '.rar', '.7z', '.bz2',
        '.exe', '.dmg', '.msi', '.deb', '.rpm',
        '.map', '.min.js', '.min.css'
    }

    API_PATTERNS = [
        '/api/', '/v1/', '/v2/', '/v3/', '/v4/', '/v5/',
        '/graphql', '/graphiql', '/playground',
        '/rest/', '/soap/', '/rpc/',
        '/auth/', '/login', '/signin', '/register',
        '/upload', '/download', '/export', '/import',
        '/admin/', '/manage/', '/dashboard/',
        '/payment/', '/order/', '/checkout/',
        '/user/', '/profile/', '/account/',
        '/search/', '/query/', '/filter/',
        '/config/', '/setting/', '/preference/',
        '/webhook/', '/callback/', '/event/',
        '/stream/', '/websocket', '/ws/',
        '/notification/', '/alert/', '/message/'
    ]

    MAX_RECURSION_DEPTH = settings.collector_max_recursion_depth

    async def analyze(self) -> Dict:
        if not self.js_content:
            return self.findings
        logger.info(f"📜 分析 JS: {self.source_url or 'inline'} ({len(self.js_content)} 字符)")

        if settings.crawl_js_sourcemap:
            await self._extract_source_map()

        if ESPRIMA_AVAILABLE and len(self.js_content) < 500000:
            try:
                self.ast = esprima.parseScript(self.js_content, {"jsx": True})
                await self._analyze_ast()
            except RecursionError as e:
                logger.warning(f"⚠️ AST 递归深度超限，使用正则降级: {e}")
                self._analyze_regex()
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
                logger.debug(f"AST解析失败: {e}，使用正则降级")
                self._analyze_regex()
        else:
            self._analyze_regex()

        self._analyze_enhanced()

        # 3.5 Second opinion for gitleaks key (enhance built-in regex; optional, skip silently on missing/failure)
        try:
            await self._enhance_secrets_gitleaks()
        except Exception as e:  # noqa: BLE001 - Key enhancement does not affect main analysis
            logger.debug(f"[JS] gitleaks 密钥增强跳过: {e}")

        if settings.crawl_js_sourcemap and self.findings["source_map_url"]:
            await self._fetch_source_map()

        # Filter static resources, retain only API paths
        self.findings["api_endpoints"] = self._filter_api_endpoints(self.findings["api_endpoints"])
        self.findings["routes"] = self._filter_api_endpoints(self.findings["routes"])

        self.findings["api_endpoints"] = list(dict.fromkeys(self.findings["api_endpoints"]))[:200]
        self.findings["subdomains"] = list(dict.fromkeys(self.findings["subdomains"]))[:100]
        self.findings["routes"] = list(dict.fromkeys(self.findings["routes"]))[:100]
        self.findings["secrets"] = list({s["value"]: s for s in self.findings["secrets"]}.values())[:20]

        return self.findings

    async def _enhance_secrets_gitleaks(self) -> None:
        """gitleaks 密钥发现第二意见：用其 100+ 规则 + 熵检测，补强内置正则
        （JSDeepAnalyzer._extract_secrets_enhanced 仅 40+ 手写模式）。

        仅当 gitleaks 已安装（thirdparty/gitleaks/，不在系统 PATH）才执行；
        失败/缺失/超时一律静默跳过，绝不打断主分析。结果并入 findings['secrets']。

        实测旗标（gitleaks.exe detect --help）：`-s <path>` 源、`--no-git` 当普通目录扫、
        `--exit-code 0` 命中也不非零退出、`-f json -r <file>` 落盘、`--no-banner` 去横幅。
        """
        from vulnclaw.core.tool_registry import run_tool, tool_available
        if not tool_available("gitleaks") or not self.js_content:
            return

        js_fd, js_path = tempfile.mkstemp(suffix=".js", prefix="gitleaks_js_")
        os.write(js_fd, self.js_content.encode("utf-8", "ignore"))
        os.close(js_fd)
        out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="gitleaks_")
        os.close(out_fd)
        try:
            result = await run_tool(
                "gitleaks",
                args=["detect", "--no-banner", "--no-git", "--exit-code", "0",
                      "-s", js_path, "-f", "json", "-r", out_path],
                timeout=60,
            )
            rows = []
            if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
                try:
                    with open(out_path, "r", encoding="utf-8", errors="ignore") as f:
                        rows = json.load(f)
                except (OSError, json.JSONDecodeError, ValueError):
                    rows = []
            if not rows and not result.get("success"):
                logger.debug(
                    f"[JS] gitleaks 执行失败: {str(result.get('stderr') or result.get('error'))[:160]}")
                return

            existing = {s.get("value") for s in self.findings["secrets"] if isinstance(s, dict)}
            for row in (rows if isinstance(rows, list) else []):
                val = (row.get("Secret") or "").strip()
                if not val or val in existing:
                    continue
                if val.lower() in {"your-secret-here", "xxx", "test", "example", "changeme"}:
                    continue
                self.findings["secrets"].append({
                    "type": f"Gitleaks:{row.get('RuleID', 'secret')}",
                    "value": val[:200],
                })
                existing.add(val)
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[JS] gitleaks 调用异常: {e}")
        finally:
            for p in (js_path, out_path):
                try:
                    if os.path.exists(p):
                        os.unlink(p)
                except OSError:
                    pass

    def _filter_api_endpoints(self, endpoints: List[str]) -> List[str]:
        """过滤静态资源，只保留 API 特征路径"""
        filtered = []
        for ep in endpoints:
            if not isinstance(ep, str) or len(ep) < 3:
                continue

            ep_lower = ep.lower()

            skip = False
            for ext in self.STATIC_EXTENSIONS:
                if ep_lower.endswith(ext):
                    skip = True
                    break
            if skip:
                continue

            is_api = False
            for pattern in self.API_PATTERNS:
                if pattern in ep_lower:
                    is_api = True
                    break

            if '?' in ep and '=' in ep:
                is_api = True

            if not is_api:
                api_keywords = ['get', 'post', 'put', 'delete', 'patch', 'list', 'view', 'detail', 'create', 'update']
                if any(kw in ep_lower for kw in api_keywords):
                    is_api = True

            if is_api:
                filtered.append(ep)

        return filtered

    async def _extract_source_map(self):
        patterns = [
            r'//# sourceMappingURL=([^\s]+)',
            r'/*# sourceMappingURL=([^\s]+) */',
            r'//@ sourceMappingURL=([^\s]+)',
        ]
        for pattern in patterns:
            match = re.search(pattern, self.js_content)
            if match:
                source_map_url = match.group(1).strip()
                if source_map_url.startswith('/'):
                    source_map_url = urljoin(self.base_url, source_map_url)
                self.findings["source_map_url"] = source_map_url
                logger.info(f"   🗺️ 发现 SourceMap: {source_map_url}")
                break

    async def _fetch_source_map(self):
        if not self.findings["source_map_url"]:
            return
        try:
            from vulnclaw.core.utils import active_proxy as _active_proxy
            _px = _active_proxy()   # 2026-09-20: Self-built sessions must not bypass user-configured proxy
            async with aiohttp.ClientSession() as session:
                async with session.get(self.findings["source_map_url"], timeout=10, ssl=False, proxy=_px) as resp:
                    if resp.status == 200:
                        data = await resp.text()
                        try:
                            sm = json.loads(data)
                            sources = sm.get('sources', [])
                            for src in sources:
                                if self._is_static_resource(src):
                                    continue
                                if '/api/' in src or '/routes/' in src:
                                    self.findings["api_endpoints"].extend(self._extract_api_from_path(src))
                                if src.endswith('.js'):
                                    self.findings["dependencies"].append(src)
                        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
                            audit_suppressed()
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
            logger.debug(f"SourceMap获取失败: {e}")

    def _is_static_resource(self, path: str) -> bool:
        path_lower = path.lower()
        for ext in self.STATIC_EXTENSIONS:
            if path_lower.endswith(ext):
                return True
        return False

    async def _analyze_ast(self):
        if not self.ast:
            return
        for node in self._walk_ast_iterative(self.ast):
            if node.get('type') == 'Literal' and isinstance(node.get('value'), str):
                self._extract_from_string(node['value'])
            if node.get('type') == 'Property':
                key = node.get('key', {})
                if key.get('type') == 'Identifier':
                    key_name = key.get('name', '')
                    if key_name in ['path', 'route', 'url', 'uri'] and node.get('value', {}).get('type') == 'Literal':
                        path = node['value'].get('value', '')
                        if isinstance(path, str) and path.startswith('/'):
                            self.findings["routes"].append(path)
            if node.get('type') == 'TemplateLiteral':
                quasis = node.get('quasis', [])
                for quasi in quasis:
                    value = quasi.get('value', {}).get('raw', '')
                    self._extract_from_string(value)
            if node.get('type') == 'CallExpression':
                callee = node.get('callee', {})
                if callee.get('type') == 'Identifier':
                    name = callee.get('name', '')
                    if name in ['fetch', 'get', 'post', 'put', 'delete', 'patch']:
                        args = node.get('arguments', [])
                        if args and args[0].get('type') == 'Literal':
                            url_value = args[0].get('value', '')
                            if isinstance(url_value, str):
                                self.findings["api_endpoints"].append(url_value)
                if callee.get('type') == 'MemberExpression':
                    if callee.get('object', {}).get('name') == 'Route':
                        args = node.get('arguments', [])
                        for arg in args:
                            if arg.get('type') == 'ObjectExpression':
                                for prop in arg.get('properties', []):
                                    if prop.get('key', {}).get('name') == 'path':
                                        path_val = prop.get('value', {}).get('value')
                                        if path_val:
                                            self.findings["routes"].append(path_val)

    def _walk_ast_iterative(self, root):
        """迭代遍历 AST，避免递归栈溢出"""
        stack = [root]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                yield node
                for key, value in node.items():
                    if isinstance(value, dict):
                        stack.append(value)
                    elif isinstance(value, list):
                        for item in value:
                            if isinstance(item, dict):
                                stack.append(item)
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, dict):
                        stack.append(item)

    def _analyze_regex(self):
        content = self.js_content
        string_pattern = r'["\']([^"\']+)["\']'
        strings = re.findall(string_pattern, content)
        for s in strings:
            self._extract_from_string(s)

        route_patterns = [
            r'path\s*:\s*["\']([^"\']+)["\']',
            r'<Route[^>]*path=["\']([^"\']+)["\']',
            r'<Redirect[^>]*to=["\']([^"\']+)["\']',
            r'router\.get\(["\']([^"\']+)["\']',
        ]
        for pattern in route_patterns:
            matches = re.findall(pattern, content, re.I)
            for m in matches:
                if not self._is_static_resource(m):
                    self.findings["routes"].append(m)

        api_patterns = [
            r'fetch\(["\']([^"\']+)["\']',
            r'axios\.(?:get|post|put|delete|patch)\(["\']([^"\']+)["\']',
            r'\.get\(["\']([^"\']+)["\']',
            r'\.post\(["\']([^"\']+)["\']',
            r'request\(["\']([^"\']+)["\']',
            r'http\.(?:get|post)\(["\']([^"\']+)["\']',
        ]
        for pattern in api_patterns:
            matches = re.findall(pattern, content, re.I)
            for m in matches:
                if isinstance(m, str) and not self._is_static_resource(m):
                    self.findings["api_endpoints"].append(m)

        self.findings["subdomains"] = self._extract_subdomains(content)
        self.findings["secrets"] = self._extract_secrets_enhanced(content)

    def _extract_from_string(self, value: str):
        if not isinstance(value, str) or len(value) < 3:
            return

        if self._is_static_resource(value):
            return

        if value.startswith('/') and len(value) > 2:
            is_api = False
            for pattern in self.API_PATTERNS:
                if pattern in value:
                    is_api = True
                    break
            if is_api:
                self.findings["api_endpoints"].append(value)
            elif len(value.split('/')) >= 3 and not any(ext in value for ext in ['.css', '.js', '.png', '.jpg']):
                self.findings["api_endpoints"].append(value)

        if value.startswith(('http://', 'https://')):
            parsed = urlparse(value)
            path = parsed.path
            if path and path != '/' and not self._is_static_resource(path):
                self.findings["api_endpoints"].append(path)
            domain = parsed.netloc
            if domain and '.' in domain:
                if self.base_url and self.base_url not in domain:
                    self.findings["subdomains"].append(domain)
        if '.' in value and len(value) < 100 and not value.startswith(('http', '/', 'data:')):
            if re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
                self.findings["subdomains"].append(value)

    def _analyze_enhanced(self):
        content = self.js_content

        frameworks = {
            "React": ['React', 'react', 'ReactDOM', 'useState', 'useEffect', 'createElement'],
            "Vue": ['Vue', 'vue', 'v-model', 'v-for', 'v-if', 'createApp'],
            "Angular": ['Angular', 'NgModule', 'Component', 'Injectable', 'angular'],
            "jQuery": ['jQuery', 'jquery', '$('],
            "Next.js": ['next', 'getServerSideProps', 'getStaticProps', 'NextRouter'],
            "Nuxt.js": ['nuxt', 'nuxt-link', 'nuxt-child'],
        }
        for name, indicators in frameworks.items():
            if any(ind in content for ind in indicators):
                self.findings["frameworks"].append(name)

        graphql_patterns = [
            r'__schema\s*\{',
            r'__typename',
            r'query\s*\{\s*__schema',
            r'gql\s*`[^`]*__schema',
            r'apollo\s*:\s*gql\s*`[^`]*__schema',
        ]
        for pattern in graphql_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                self.findings["graphql_introspection"].append("GraphQL内省查询")

    def _extract_subdomains(self, content: str) -> List[str]:
        pattern = r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,})'

        matches = []
        for segment in content.split():
            if len(segment) > 2000:
                continue
            found = re.findall(pattern, segment)
            matches.extend(found)

        common = ['google', 'facebook', 'twitter', 'github', 'cloudflare',
                  'amazonaws', 'azure', 'gstatic', 'googleapis', 'youtube',
                  'linkedin', 'instagram', 'whatsapp', 'wechat', 'tiktok',
                  'netflix', 'amazon', 'apple', 'microsoft', 'meta']

        result = []
        seen = set()
        for m in matches:
            if m in seen:
                continue
            seen.add(m)
            is_common = False
            for c in common:
                if c in m:
                    is_common = True
                    break
            if not is_common and len(m) > 5:
                result.append(m)

        return result[:200]

    def _extract_secrets_enhanced(self, content: str) -> List[Dict]:
        secrets = []

        content = re.sub(r'[a-f0-9]{32,64}(?=[;\s\}])', '[HASH]', content, flags=re.I)
        content = re.sub(r'xxxx[0-9a-f]+', '[PLACEHOLDER]', content, flags=re.I)
        content = re.sub(r'v\d+\.\d+\.\d+', '[VERSION]', content)

        patterns = [
            (r'AKIA[0-9A-Z]{16}', 'AWS_Access_Key'),
            (r'ASIA[0-9A-Z]{16}', 'AWS_Temporary_Key'),
            (r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+', 'JWT'),
            (r'sk-[a-zA-Z0-9]{20,}', 'OpenAI_Key'),
            (r'sk-proj-[a-zA-Z0-9]{20,}', 'OpenAI_Project_Key'),
            (r'pk_[a-zA-Z0-9]{20,}', 'Stripe_Publishable'),
            (r'[sr]k_(live|test)_[0-9a-zA-Z]{24}', 'Stripe_Secret'),
            (r'AIza[0-9A-Za-z\\-_]{35}', 'Google_API_Key'),
            (r'gh[pousr]_[A-Za-z0-9]{36}', 'GitHub_Token'),
            (r'github_pat_[A-Za-z0-9_]{22,}', 'GitHub_PAT'),
            (r'xox[baprs]-[0-9A-Za-z-]{10,}', 'Slack_Token'),
            (r'hooks\.slack\.com/services/T[A-Za-z0-9_]{8,}/B[A-Za-z0-9_]{8,}/[A-Za-z0-9_]{24}', 'Slack_Webhook'),
            (r'-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----', 'Private_Key'),
            (r'-----BEGIN CERTIFICATE-----', 'Certificate'),
            (r'api[_-]?key\s*[:=]\s*["\']([a-zA-Z0-9_\-]{16,})["\']', 'API_Key'),
            (r'secret\s*[:=]\s*["\']([a-zA-Z0-9_\-]{16,})["\']', 'Secret'),
            (r'token\s*[:=]\s*["\']([a-zA-Z0-9_\-]{16,})["\']', 'Token'),
            (r'password\s*[:=]\s*["\']([a-zA-Z0-9_\-]{8,})["\']', 'Password'),
            (r'(mysql|postgresql|mongodb|redis|sqlite)://[^"\'\s<>]+', 'Database_URI'),
            (r'(?:DATABASE_URL|REDIS_URL|MONGODB_URI|JWT_SECRET|APP_KEY)\s*[:=]\s*["\']([^"\']+)["\']', 'Env_Variable'),
            (r'FirebaseConfig\s*[:=]\s*{[^}]*apiKey[^}]*}', 'Firebase_Config'),
            (r'sentry\s*[:=]\s*["\']([^"\']+)["\']', 'Sentry_DSN'),
            (r'cognito\.(?:UserPoolId|ClientId)\s*=\s*["\']([^"\']+)["\']', 'Cognito_Config'),
        ]

        for pattern, label in patterns:
            matches = re.findall(pattern, content, re.IGNORECASE)
            if matches:
                for m in set(matches):
                    if isinstance(m, tuple):
                        m = m[0] if m else ""
                    if m and len(m) > 5 and len(m) < 200:
                        if m in ['xxxx', 'test', 'demo', 'example', 'your-api-key', 'YOUR_KEY']:
                            continue
                        if m.isdigit() or m.isalpha() and len(m) < 10:
                            continue
                        secrets.append({"type": label, "value": m[:80]})

        return secrets

    def _extract_api_from_path(self, path: str) -> List[str]:
        result = []
        if self._is_static_resource(path):
            return result
        api_matches = re.findall(r'(/api/[a-zA-Z0-9\-_/?&=]+)', path)
        result.extend(api_matches)
        v_matches = re.findall(r'(/v[0-9]+/[a-zA-Z0-9\-_/?&=]+)', path)
        result.extend(v_matches)
        return result


async def analyze_js_deep(js_content: str, base_url: str = "", source_url: str = "") -> Dict:
    """
    对外包装：超时 + 任意异常兜底，保证调用方永远不会因单个 JS 分析失败抛异常中断。
    """
    DEFAULT_RESULT: Dict = {
        "api_endpoints": [],
        "subdomains": [],
        "secrets": [],
        "routes": [],
        "strings": [],
        "source_map_url": None,
        "dependencies": [],
        "graphql_introspection": [],
        "frameworks": [],
    }
    if not js_content or not isinstance(js_content, str):
        return DEFAULT_RESULT

    try:
        analyzer = JSDeepAnalyzer(js_content, base_url, source_url)
        return await asyncio.wait_for(analyzer.analyze(), timeout=30)
    except asyncio.TimeoutError:
        logger.warning(
            f"📜 [JS] analyze_js_deep 超时(>30s) 兜底返回空: source={source_url[:120]} len={len(js_content)}"
        )
        return DEFAULT_RESULT
    except RecursionError as e:
        logger.warning(
            f"📜 [JS] analyze_js_deep 递归异常兜底返回空: source={source_url[:120]} err={e}"
        )
        return DEFAULT_RESULT
    except MemoryError as e:
        logger.warning(
            f"📜 [JS] analyze_js_deep 内存异常兜底返回空: source={source_url[:120]} err={e}"
        )
        return DEFAULT_RESULT
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
        logger.warning(
            f"📜 [JS] analyze_js_deep 异常兜底返回空: source={source_url[:120]} err={type(e).__name__}:{e}"
        )
        return DEFAULT_RESULT


deep_analyze_js = analyze_js_deep

__all__ = ['JSDeepAnalyzer', 'analyze_js_deep', 'deep_analyze_js']

# ------------------------------------------------------------
#   CORS                 engines/input_header_engines.py:24 CORSEngine
#   JWT                  engines/auth_token_engines.py:31 JWTEngine
#   NoSQL                engines/web_injection_engines.py:1907 NoSQLEngine
#   Log4jShell           engines/framework_zero_day_engines.py:211 Log4jShellEngine
# Preserve the named import of the only external consumer in modules/__init__.py:11 when deleting
# ------------------------------------------------------------


# ============================================================
# ============================================================

# modules/browser_collector.py
"""
浏览器收集器 - 从 core/browser_ai_agent.py 分离
"""
from vulnclaw.core.browser_ai_agent import BrowserAIAgent, create_browser_agent, HAS_PLAYWRIGHT  # noqa: E402 - Deliberately prepend env/sys.path before import

__all__ += ['BrowserAIAgent', 'create_browser_agent', 'HAS_PLAYWRIGHT']

# ============================================================
# ============================================================

# modules/api_spec_parser.py
"""
API 规范解析器 - 修复版 v2.1
解析 OpenAPI/Swagger/Postman 规范，提取端点、参数、认证信息。
支持 AI 辅助解析（当格式不标准时）。
修复：懒加载，避免在 __init__ 中执行异步操作导致死锁
"""
from pathlib import Path  # noqa: E402 - Deliberately prepend env/sys.path before import
from typing import Dict, List  # noqa: E402 - Deliberately prepend env/sys.path before import

from vulnclaw.core.logger import logger  # noqa: E402 - Deliberately prepend env/sys.path before import
from vulnclaw.ai.core import get_llm_client  # noqa: E402 - Deliberately prepend env/sys.path before import


def _safe_json_loads(text: str) -> Optional[Dict]:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        text = text.replace("'", '"')
        text = re.sub(r',\s*}', '}', text)
        text = re.sub(r',\s*]', ']', text)
        try:
            return json.loads(text)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process
            return None


class APISpecParser:
    """
    API 规范解析器 - 修复版
    修复：使用懒加载，不在 __init__ 中执行异步操作
    """

    def __init__(self, spec_path: str, base_url: Optional[str] = None):
        self.spec_path = Path(spec_path)
        self.base_url = base_url
        self.spec_data: Optional[Dict] = None
        self._parsed_endpoints: List[Dict] = []
        self._loaded = False
        self._load_error = None

    # ============================================================
    # ============================================================

    def _ensure_loaded(self):
        """懒加载：首次访问时同步加载 JSON/YAML"""
        if self._loaded:
            return
        if self._load_error:
            return

        try:
            with open(self.spec_path, 'r', encoding='utf-8') as f:
                content = f.read()

            self.spec_data = _safe_json_loads(content)
            if self.spec_data:
                logger.info(f"✅ 成功解析 API 规范 (JSON): {self.spec_path.name}")
                self._loaded = True
                return

            try:
                import yaml
                self.spec_data = yaml.safe_load(content)
                if self.spec_data and isinstance(self.spec_data, dict):
                    logger.info(f"✅ 成功解析 API 规范 (YAML): {self.spec_path.name}")
                    self._loaded = True
                    return
            except ImportError:
                logger.debug("⚠️ PyYAML 未安装")
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process
                audit_suppressed()

            # If all fail, mark as loaded (empty data), do not call AI here
            self.spec_data = None
            self._loaded = True
            logger.warning(f"⚠️ 无法解析 API 规范: {self.spec_path.name}，将尝试 AI 辅助解析")

        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process
            self._load_error = str(e)
            logger.error(f"❌ 加载 API 规范失败: {e}")

    # ============================================================
    # ============================================================

    async def ai_parse_async(self, content: str = None) -> bool:
        """
        异步 AI 辅助解析 API 规范
        返回 True 表示成功
        """
        if content is None:
            try:
                with open(self.spec_path, 'r', encoding='utf-8') as f:
                    content = f.read()
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.error(f"❌ 读取文件失败: {e}")
                return False

        client = get_llm_client()
        # T12: Close to the registry (api_spec.parse), retain word by word, only change references
        from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

        prompt = _rof(
            "api_spec.parse",
            "你是一个 API 规范解析专家。以下是一段可能不完整的 API 规范文本。\n"
            "请提取 base_url、endpoints（path/method/params/auth）。\n"
            "输出 JSON 格式：{\"base_url\": \"...\", \"endpoints\": [{\"path\": \"...\", "
            "\"method\": \"GET\", \"params\": [{\"name\": \"...\", \"location\": \"query\", "
            "\"type\": \"string\", \"required\": true}], \"auth\": \"...\"}]}\n"
            "\n"
            "文本：\n"
            "{content}\n",
            content=content[:4000],
        )

        try:
            result = await client.ask(
                prompt,
                system="只输出 JSON。",
                temperature=0.1,
                wrap_data=False
            )
            json_match = re.search(r'\{.*\}', result, re.DOTALL)
            if json_match:
                data = json.loads(json_match.group())
                if data:
                    self.spec_data = data
                    self._loaded = True
                    logger.info(f"✅ AI 辅助解析成功，提取到 {len(data.get('endpoints', []))} 个端点")
                    return True
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"AI 辅助解析失败: {e}")

        self._regex_extract_endpoints(content)
        if self._parsed_endpoints:
            self.spec_data = {"endpoints": self._parsed_endpoints}
            self._loaded = True
            return True

        return False

    # ============================================================
    # ============================================================

    def _regex_extract_endpoints(self, content: str):
        """使用正则表达式提取端点（降级方案）"""
        patterns = [
            r'(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^\s\n]+)',
            r'["\']/(api|v\d+|[a-z]+)/[^"\']+["\']',
        ]
        endpoints = set()
        for pattern in patterns:
            matches = re.findall(pattern, content, re.IGNORECASE)
            for match in matches:
                if isinstance(match, tuple):
                    method, path = match[0].upper(), match[1]
                    if path.startswith('/') or path.startswith('http'):
                        endpoints.add((method, path))
                elif isinstance(match, str) and (match.startswith('/') or 'api' in match):
                    endpoints.add(("GET", match))

        for method, path in endpoints:
            if not path.startswith(('http://', 'https://')):
                if self.base_url:
                    full = urljoin(self.base_url, path)
                else:
                    full = path
            else:
                full = path
            self._parsed_endpoints.append({"path": full, "method": method})

    # ============================================================
    # ============================================================

    def is_valid(self) -> bool:
        self._ensure_loaded()
        return self.spec_data is not None

    def get_base_url(self) -> Optional[str]:
        self._ensure_loaded()
        if not self.spec_data:
            return self.base_url

        servers = self.spec_data.get('servers')
        if servers and isinstance(servers, list) and len(servers) > 0:
            return servers[0].get('url', '').rstrip('/')

        host = self.spec_data.get('host')
        schemes = self.spec_data.get('schemes', ['https'])
        if host:
            scheme = schemes[0] if schemes else 'https'
            base_path = self.spec_data.get('basePath', '')
            return f"{scheme}://{host}{base_path}".rstrip('/')

        if self.spec_data.get('info', {}).get('_postman_id'):
            variables = self.spec_data.get('variable', [])
            for var in variables:
                if var.get('key') == 'baseUrl':
                    return var.get('value', '').rstrip('/')

        if self.spec_data.get('base_url'):
            return self.spec_data.get('base_url')

        return self.base_url

    def extract_urls(self) -> List[str]:
        return [ep.get('path', '') for ep in self._extract_endpoints_with_details()]

    def _extract_endpoints_with_details(self) -> List[Dict]:
        self._ensure_loaded()
        if self._parsed_endpoints:
            return self._parsed_endpoints

        if not self.is_valid():
            return []

        base = self.get_base_url()
        if not base:
            return []

        endpoints = []

        if 'paths' in self.spec_data:
            for path, methods in self.spec_data['paths'].items():
                for method, details in methods.items():
                    if method.lower() not in ['get', 'post', 'put', 'delete', 'patch', 'head', 'options']:
                        continue
                    full_url = urljoin(base, path)
                    endpoint = {
                        "path": full_url,
                        "method": method.upper(),
                        "params": self._extract_params(details),
                        "auth": self._extract_auth(details),
                        "summary": details.get('summary', ''),
                        "description": details.get('description', '')[:200],
                        "deprecated": details.get('deprecated', False)
                    }
                    endpoints.append(endpoint)

        elif self.spec_data.get('info', {}).get('_postman_id'):
            endpoints = self._extract_postman_endpoints(self.spec_data, base)

        elif self.spec_data.get('endpoints'):
            for ep in self.spec_data.get('endpoints', []):
                path = ep.get('path', '')
                if not path.startswith(('http://', 'https://')):
                    path = urljoin(base, path)
                endpoints.append({
                    "path": path,
                    "method": ep.get('method', 'GET'),
                    "params": ep.get('params', []),
                    "auth": ep.get('auth', ''),
                    "summary": '',
                    "description": '',
                    "deprecated": False
                })

        self._parsed_endpoints = endpoints
        return endpoints

    def _extract_params(self, details: Dict) -> List[Dict]:
        params = []
        if 'parameters' in details:
            for p in details['parameters']:
                schema = p.get('schema', {})
                params.append({
                    "name": p.get('name', ''),
                    "location": p.get('in', 'query'),
                    "type": schema.get('type', 'string'),
                    "required": p.get('required', False),
                    "description": p.get('description', '')[:100],
                    "example": p.get('example', '')
                })
        if 'requestBody' in details:
            body = details['requestBody']
            content = body.get('content', {})
            for media_type, spec in content.items():
                if 'schema' in spec:
                    schema = spec['schema']
                    required = schema.get('required', [])
                    properties = schema.get('properties', {})
                    for prop_name, prop_schema in properties.items():
                        params.append({
                            "name": prop_name,
                            "location": "body",
                            "type": prop_schema.get('type', 'string'),
                            "required": prop_name in required,
                            "description": prop_schema.get('description', '')[:100],
                            "example": ''
                        })
        return params

    def _extract_auth(self, details: Dict) -> str:
        if 'security' in details:
            sec = details['security']
            if sec:
                names = []
                for item in sec:
                    if isinstance(item, dict):
                        names.extend(item.keys())
                if names:
                    return f"需要认证: {', '.join(names)}"
        if 'security' in self.spec_data:
            sec = self.spec_data.get('security', [])
            if sec:
                return f"需要认证: {', '.join(sec[0].keys()) if sec else '未知'}"
        return "无认证（公开）"

    def _extract_postman_endpoints(self, node: Any, base: str) -> List[Dict]:
        endpoints = []
        if isinstance(node, dict):
            request = node.get('request')
            if request:
                url = request.get('url')
                if isinstance(url, dict):
                    raw = url.get('raw', '')
                    if raw:
                        raw = re.sub(r'{{[^}]+}}', '', raw)
                        if raw.startswith('/'):
                            full = urljoin(base, raw)
                        else:
                            full = raw
                        if full.startswith(('http://', 'https://')):
                            endpoints.append({
                                "path": full,
                                "method": request.get('method', 'GET'),
                                "params": [],
                                "auth": "",
                                "summary": "",
                                "description": "",
                                "deprecated": False
                            })
            for key, val in node.items():
                if isinstance(val, (dict, list)):
                    endpoints.extend(self._extract_postman_endpoints(val, base))
        elif isinstance(node, list):
            for item in node:
                endpoints.extend(self._extract_postman_endpoints(item, base))
        return endpoints

    def get_param_summary(self) -> Dict[str, List[str]]:
        result = {"query": [], "path": [], "body": [], "header": []}
        for ep in self._extract_endpoints_with_details():
            for p in ep.get('params', []):
                location = p.get('location', 'query')
                if location in result:
                    result[location].append(p.get('name', ''))
        for key in result:
            result[key] = list(set(result[key]))
        return result

    def get_endpoints_by_method(self) -> Dict[str, List[str]]:
        result = {}
        for ep in self._extract_endpoints_with_details():
            method = ep.get('method', 'GET')
            if method not in result:
                result[method] = []
            result[method].append(ep.get('path', ''))
        return result

    def get_authenticated_endpoints(self) -> List[Dict]:
        return [ep for ep in self._extract_endpoints_with_details() if ep.get('auth') and '无认证' not in ep.get('auth', '')]

    def get_deprecated_endpoints(self) -> List[Dict]:
        return [ep for ep in self._extract_endpoints_with_details() if ep.get('deprecated', False)]

    async def ai_analyze_security(self) -> Dict:
        endpoints = self._extract_endpoints_with_details()
        if not endpoints:
            return {"error": "无端点可分析"}

        ep_summary = []
        for ep in endpoints[:20]:
            ep_summary.append({
                "path": ep.get('path', ''),
                "method": ep.get('method', 'GET'),
                "auth": ep.get('auth', '无认证'),
                "params": [p.get('name', '') for p in ep.get('params', [])[:5]]
            })

        client = get_llm_client()
        # T12: Close to the registry (api_spec.security), retain word by word, only change references
        from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

        prompt = _rof(
            "api_spec.security",
            "你是一位 API 安全专家。请分析以下 API 规范，找出潜在的安全风险。\n"
            "\n"
            "端点列表（共 {n_endpoints} 个，展示前 20 个）：\n"
            "{ep_json}\n"
            "\n"
            "请分析：\n"
            "1. 哪些端点缺少认证保护（高风险）\n"
            "2. 哪些端点可能包含敏感数据（用户信息、支付信息）\n"
            "3. 哪些端点存在参数注入风险（ID、路径参数）\n"
            "4. 整体安全评分\n"
            "\n"
            "输出 JSON：{\"unauthenticated_endpoints\": [], \"sensitive_endpoints\": [], "
            "\"injection_risk_endpoints\": [], \"overall_score\": 70, \"recommendations\": []}\n",
            n_endpoints=len(endpoints),
            ep_json=json.dumps(ep_summary, indent=2, ensure_ascii=False),
        )
        try:
            result = await client.ask(
                prompt,
                system="只输出 JSON。",
                temperature=0.2,
                wrap_data=False
            )
            json_match = re.search(r'\{.*\}', result, re.DOTALL)
            if json_match:
                data = json.loads(json_match.group())
                data['endpoint_count'] = len(endpoints)
                return data
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"AI 安全性分析失败: {e}")

        return {"error": "分析失败", "endpoint_count": len(endpoints)}

    def generate_scan_targets(self) -> List[Dict]:
        targets = []
        for ep in self._extract_endpoints_with_details():
            target = {
                "url": ep.get('path'),
                "method": ep.get('method', 'GET'),
                "params": [p.get('name', '') for p in ep.get('params', [])],
                "has_auth": '无认证' not in ep.get('auth', '无认证'),
                "is_deprecated": ep.get('deprecated', False),
                "suggested_tests": []
            }
            if target["params"]:
                if any('id' in p.lower() for p in target["params"]):
                    target["suggested_tests"].append("越权测试 (IDOR)")
                if any(('page' in p.lower() or 'limit' in p.lower()) for p in target["params"]):
                    target["suggested_tests"].append("分页越权测试")
                target["suggested_tests"].append("参数注入测试")
            if target["has_auth"]:
                target["suggested_tests"].append("认证绕过测试")
            else:
                target["suggested_tests"].append("未授权访问测试")
            if target["is_deprecated"]:
                target["suggested_tests"].append("废弃端点安全测试")
            if not target["suggested_tests"]:
                target["suggested_tests"] = ["基础漏洞扫描"]
            targets.append(target)
        return targets


# ============================================================
# ============================================================

__all__ += ['APISpecParser', '_safe_json_loads']

# ============================================================
# ============================================================

# modules/session_scanner.py
"""
Session 管理深度测试
"""
from vulnclaw.core.logger import logger  # noqa: E402 - Deliberately import after env/sys.path is prefixed


async def scan(target: str, session) -> dict:
    """
    测试 Session 安全性
    """
    logger.info("🔐 开始 Session 安全测试...")
    results = {
        "session_fixation": False,
        "session_replay": False,
        "session_timeout": False,
        "session_id_entropy": False,
        "session_id_in_url": False,
        "session_id_leak": False,
        "details": []
    }

    try:
        resp = await async_get(target, session=session, timeout=10)
        set_cookie = resp[2].get('Set-Cookie', '') if len(resp) > 2 else ''
        if not set_cookie:
            logger.warning("⚠️ 未检测到 Set-Cookie，跳过 Session 测试")
            return results

        cookie_name = re.split(r'[=;]', set_cookie)[0].strip()
        if not cookie_name:
            return results

        # 2. Test if Session ID appears in the URL (by checking historical requests)
        if 'jsessionid' in target.lower() or 'sid' in target.lower():
            results['session_id_in_url'] = True
            results['details'].append("Session ID 出现在 URL 中，可能泄漏")

        if set_cookie:
            cookie_value = re.search(rf'{cookie_name}=([^;]+)', set_cookie)
            if cookie_value:
                value = cookie_value.group(1)
                if len(value) < 16:
                    results['session_id_entropy'] = False
                    results['details'].append(f"Session ID 长度过短: {len(value)} 字符")
                elif not re.search(r'[a-z]', value) or not re.search(r'[A-Z]', value) or not re.search(r'[0-9]', value):
                    results['session_id_entropy'] = False
                    results['details'].append("Session ID 字符集简单，熵值低")
                else:
                    results['session_id_entropy'] = True



        # Test Referer leakage (check if cookies are included in historical requests)
        # 2026-11-23：Burp 移除后改用 ZAP 历史接口（tool_directory 已登记 zap/mitmdump
        # 为 Burp 替代）；ZAP 未运行（8092 不通或 ZAP_API_URL 另配）⇒ 容错跳过，
        # 不影响其余 Session 测试结论。泄露判定只看「请求行 / Referer 头」里出现
        # Session ID 值——Cookie 头本身携带属于正常，不算泄露。
        _zap_base = str(os.environ.get("ZAP_API_URL") or "http://127.0.0.1:8092").rstrip("/")
        _tgt_origin = str(target or "").rstrip("/")
        try:
            _hist = await async_get(
                _zap_base + "/JSON/core/view/messages/?baseurl=" + _tgt_origin + "&start=0&count=200",
                session=session, timeout=5, no_retry=True,
            )
            _payload = {}
            if _hist and len(_hist) > 1 and (_hist[1] or "").strip():
                try:
                    _payload = json.loads(_hist[1])
                except ValueError:
                    _payload = {}
            _msgs = (_payload.get("messages") or [])[:200]
            _cv = (cookie_value.group(1) if cookie_value else "") or ""
            _leak_hits = []
            for _m in _msgs:
                if not isinstance(_m, dict):
                    continue
                _req_header = str(_m.get("requestHeader") or "")
                if not _req_header or not _cv:
                    continue
                _req_line = _req_header.split("\r\n", 1)[0]
                _leaky = (_cv in _req_line)
                for _hl in _req_header.split("\r\n"):
                    if _hl.lower().startswith("referer:") and _cv in _hl.lower():
                        _leaky = True
                        break
                if _leaky:
                    _leak_hits.append(_req_line[:120])
            if _leak_hits:
                results["session_id_leak"] = True
                results["details"].append(
                    "Session ID 出现在其他请求的 URL/Referer 中（ZAP 历史证据）："
                    + "；".join(_leak_hits[:3])
                )
        except Exception as _zap_exc:  # noqa: BLE001 - ZAP 缺席只是少一个检查项
            logger.debug(f"ZAP 历史不可用（未运行或 ZAP_API_URL 未配），跳过 Referer 泄露检查: {_zap_exc}")

        logger.info(f"✅ Session 测试完成，发现 {len(results['details'])} 个问题")

    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        logger.error(f"❌ Session 测试异常: {e}")
        results['error'] = str(e)

    return results


scan_session_security = scan


