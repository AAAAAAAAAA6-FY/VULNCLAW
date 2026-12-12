# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/logic_leak_engines_2.py
"""
复杂逻辑 + 敏感泄露 引擎组（名实对照：_2 后缀表示第二组同族引擎，
与 leak_logic_engines.py 并列、由 engines/_discovery.py 按文件名装载）
BackupFileLeakEngine / SwaggerApiDocEngine / GraphQLIntrospectionEngine /
RateLimitEngine / VerbTamperingEngine / PrometheusMetricsExposureEngine
设计原则：
  - 泄露类用"字节魔数 / 固定指纹"判定（低误报）；
  - 逻辑类（如爆破防护缺失）仅给差异证据并标注"需人工复核"，不做破坏性操作。
"""
import re
import random
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post, async_options
from vulnclaw.core.tool_judges import ToolFirstExposureMixin
from vulnclaw.engines.base import BaseEngine


# ============================================================
# ============================================================
class BackupFileLeakEngine(BaseEngine):
    """敏感文件 / 备份 / 源码 / 环境变量泄露检测（字节魔数 + 固定指纹）"""

    name = "backup_file_leak"
    description = "备份/源码/.env/phpinfo/SQL 转储泄露检测"

    # 【2026-11-19 核对模板后回退，且已确认无同类模板】按 id 子串 backup 命中的实测是
    # **备份产品登录页**（/login.zul, /mlb/），与「/backup.sql、/.env 泄露」不是一件事。
    # 进一步枚举本机模板库：http/exposures/{configs,backups} 为空，
    # 全库也没有 .env / .git-config / dotenv 类模板（只有云厂商的 env 示例与 wordpress 插件）。
    # ⇒ **不存在测同一件事的模板**，接工具必然是假阴性来源；保留自研判据。
    # 若将来模板库升级出 configs/*.env 类模板，按 nuclei_template_ids 精确 id 接入即可。

    PROBES = [
        (".env", (r"(?im)^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S"), ".env 环境变量泄露", "High"),
        (".env.production", (r"(?im)^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S"), ".env.production 泄露", "High"),
        ("phpinfo.php", (r"(?i)(php\s*version|<title>phpinfo|phpinfo\(\))"), "phpinfo 配置泄露", "High"),
        ("info.php", (r"(?i)(php\s*version|<title>phpinfo|phpinfo\(\))"), "phpinfo 配置泄露", "High"),
        ("config.php.bak", (r"(?i)<\?php|define\s*\(|db_host|mysql"), "PHP 源码备份泄露", "High"),
        ("config.php~", (r"(?i)<\?php|define\s*\(|db_host|mysql"), "PHP 源码备份泄露", "High"),
        ("config.phps", (r"(?i)<\?php|class\s+config|db_"), "PHP 源码备份泄露", "Medium"),
        ("index.php.bak", (r"(?i)<\?php"), "PHP 源码备份泄露", "High"),
        ("index.php~", (r"(?i)<\?php"), "PHP 源码备份泄露", "High"),
        ("database.sql", (r"(?i)create\s+table|insert\s+into|drop\s+table"), "SQL 转储泄露", "High"),
        ("dump.sql", (r"(?i)create\s+table|insert\s+into"), "SQL 转储泄露", "High"),
        ("backup.sql", (r"(?i)create\s+table|insert\s+into"), "SQL 转储泄露", "High"),
        # Archive (PGK magic number retains the prefix when decoded in utf-8)
        ("backup.zip", ("PK\x03\x04",), "备份压缩包泄露", "High"),
        ("backup.rar", ("Rar!\x1a\x07",), "备份压缩包泄露", "High"),
        ("backup.tar.gz", ("\x1f\x8b\x08",), "备份压缩包泄露", "High"),
        (".htaccess.bak", (r"(?i)rewriterule|order\s+deny|directoryindex"), ".htaccess 备份泄露", "Medium"),
        ("web.config.bak", (r"(?i)<configuration>|connectionstrings"), "Web.Config 备份泄露", "Medium"),
    ]

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        for path, sig, title, severity in self.PROBES:
            probe_url = f"{base}/{path}"
            try:
                resp = await async_get(probe_url, session=session, timeout=settings.timeout, no_retry=True)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            if not resp or resp[0] != 200:
                continue
            text = resp[1] or ""
            if not isinstance(text, str) or not text:
                continue
            matched = False
            # 2026-11-23 修复：归档类探针的 sig 是元组（如 ("PK\x03\x04",)），
            # 旧代码 sig.startswith ⇒ AttributeError ⇒ 引擎在 backup.zip 条目崩溃、
            # 此前已收集的全部 finding 被异常丢弃（静默死亡引擎，基线脚本揪出）。
            if isinstance(sig, tuple):
                matched = any(text.startswith(_m) for _m in sig)
            elif sig.startswith(("PK\x03", "Rar!", "\x1f\x8b")):
                matched = text.startswith(sig)
            else:
                matched = re.search(sig, text) is not None
            if not matched:
                continue
            if "环境变量" in title and len(re.findall(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", text)) < 2:
                continue
            findings.append({
                'url': probe_url, 'parameter': '',
                'payload': path,
                'type': title,
                'severity': severity, 'engine_confidence': '高', 'confidence': 'high',
                'evidence': f'未授权访问 {probe_url}（状态 200）命中 `{title}` 指纹（{path}），内容可能暴露凭据/源码/配置',
                'recommendation': '生产环境删除备份文件/phpinfo/源码备份，Web 服务器与 WAF 拦截 (.) 开头的隐藏文件与备份扩展名',
            })
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class SwaggerApiDocEngine(BaseEngine, ToolFirstExposureMixin):
    """Swagger UI / OpenAPI / api-docs 文档暴露（API 面测绘）"""

    name = "swagger_api_doc"
    description = "Swagger / OpenAPI / api-docs 接口文档暴露检测"

    #: 工具优先切片（2026-11-19）：nuclei 的 swagger/openapi 暴露面板模板
    nuclei_template_substrings = ("swagger", "openapi", "api-docs")
    nuclei_slice_name = "swagger_api_doc"
    # 2026-11-20 纠偏：模板实际在 http/exposures/apis/swagger-api.yaml，
    # 原来要求 http/exposed-panels 是**错的切片**（只是面板线恰好把三个目录捆在一起跑，
    # 才碰巧成立）。要求写错不会报错，只会让"覆盖"变成运气。
    nuclei_required_slices = ("http/exposures",)

    JSON_PROBES = ["/v3/api-docs", "/v2/api-docs", "/api-docs", "/swagger-resources", "/openapi.json"]
    HTML_PROBES = ["/swagger-ui/index.html", "/swagger-ui.html", "/swagger-ui/", "/docs", "/api-docs/"]
    OPENAPI_HINT_RE = re.compile(r'"openapi"\s*:|\bswagger\s*:|\"paths\"\s*:|\"info\"\s*:', re.I)
    SWAGGER_HTML_RE = re.compile(r'swagger-ui|swaggerUIBundle|<title>\s*Swagger', re.I)

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        # 2026-11-19 工具优先（三态见 core/tool_judges.py）：工具跑过就以工具为准，
        # 跑过且未命中即返回 []，只有工具没跑过才走下面的自研探针。
        _tool = self._tool_first(target)
        if _tool is not None:
            return _tool
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        for path in self.JSON_PROBES:
            probe_url = base + path
            try:
                resp = await async_get(probe_url, session=session, timeout=settings.timeout, no_retry=True)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            if not resp or resp[0] != 200:
                continue
            text = resp[1] or ""
            if not isinstance(text, str) or not text.lstrip().startswith(("{", "[")):
                continue
            if self.OPENAPI_HINT_RE.search(text):
                findings.append({
                    'url': probe_url, 'parameter': '',
                    'payload': path,
                    'type': 'OpenAPI/Swagger 接口文档暴露',
                    'severity': 'Medium', 'engine_confidence': '高', 'confidence': 'high',
                    'evidence': f'未授权访问 {probe_url} 返回 OpenAPI/Swagger 定义，可据此批量测绘全部接口',
                    'recommendation': '生产环境关闭文档端点或做身份鉴权，防止接口结构被批量枚举',
                })
                return findings

        for path in self.HTML_PROBES:
            probe_url = base + path
            try:
                resp = await async_get(probe_url, session=session, timeout=settings.timeout, no_retry=True)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            if not resp or resp[0] != 200:
                continue
            text = resp[1] or ""
            if self.SWAGGER_HTML_RE.search(text or ""):
                findings.append({
                    'url': probe_url, 'parameter': '',
                    'payload': path,
                    'type': 'Swagger UI 文档暴露',
                    'severity': 'Medium', 'engine_confidence': '中', 'confidence': 'high',
                    'evidence': f'未授权访问 {probe_url} 返回 Swagger UI 页面',
                    'recommendation': '生产关闭 Swagger UI 或加鉴权',
                })
                return findings
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class GraphQLIntrospectionEngine(BaseEngine):
    """GraphQL introspection 探测（__schema 可查询 => 接口边界泄露）

    2026-11-19 工具优先：nuclei 的 graphql 模板若已在本 origin 跑过，结论以工具为准。
    """

    name = "graphql_introspection"
    description = "GraphQL introspection 探测（__schema 查询）"

    # 【2026-11-19 核对模板后回退】全模板库**没有**任何 *introspection* 模板；
    # 带 graphql 的模板判的是 batching / field-suggestion / get-method 等别的事实。
    # 本引擎判「__schema 可查」⇒ 工具不覆盖，必须自研。

    ENDPOINTS = ["/graphql", "/gql", "/api/graphql", "/v1/graphql", "/graphiql"]
    SCHEMA_QUERY = "{__schema{queryType{name}types{name}}}"

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        for path in self.ENDPOINTS:
            ep = base + path
            try:
                resp = await async_post(
                    ep, json={"query": self.SCHEMA_QUERY},
                    session=session, timeout=settings.timeout, no_retry=True,
                )
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            if not resp:
                continue
            text = resp[1] or ""
            if not isinstance(text, str):
                continue
            if "data" in text and "__schema" in text:
                findings.append({
                    'url': ep, 'parameter': '',
                    'payload': self.SCHEMA_QUERY,
                    'type': 'GraphQL introspection 开启',
                    'severity': 'Medium', 'engine_confidence': '高', 'confidence': 'high',
                    'evidence': 'POST 构造 __schema 查询可获取完整 Schema（类型/字段/注释）—— 接口边界与模型信息泄露，'
                                '可结合 query 探测未授权数据访问',
                    'status_code': resp[0],
                    'recommendation': '生产环境关闭 GraphQL introspection（graphql: { introspection: false }）或做鉴权',
                })
                return findings
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class RateLimitEngine(BaseEngine):
    """登录接口爆破/速率限制缺失检测（非破坏性：仅用随机不存在的账号）"""

    name = "rate_limit"
    description = "登录接口爆破/速率限制缺失检测（需人工复核）"

    LOGIN_PATHS = ["/login", "/signin", "/api/login", "/user/login", "/auth/login", "/account/login"]
    MAX_ATTEMPTS = settings.logic_leak_max_attempts
    LOCKOUT_HINTS = re.compile(
        r"(?i)(rate\s*limit|too\s*many\s*attempts|account\s*locked|temporarily\s*lock|"
        r"brute\s*force|短信?发送过.{0,4}频繁|请求过.{0,4}频繁|captcha|验证码)",
    )

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        candidates = [base] + [base + p for p in self.LOGIN_PATHS]
        for login_url in candidates:
            try:
                resp = await async_get(login_url, session=session, timeout=settings.timeout, no_retry=True)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            if not resp:
                continue
            body = resp[1] or ""
            if not isinstance(body, str) or ("password" not in body.lower() and resp[0] not in (200, 405)):
                continue
            ghost = "vlcrate" + "".join(random.sample("abcdefghijklmnopqrstuvwxyz", 8))
            no_protection = True
            for _ in range(self.MAX_ATTEMPTS):
                try:
                    r = await async_post(
                        login_url, data={"username": ghost, "password": "vlc_wrong_xyz"},
                        session=session, timeout=settings.timeout, no_retry=True,
                    )
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    break
                if not r:
                    break
                body2 = r[1] or ""
                if r[0] == 429 or (isinstance(body2, str) and self.LOCKOUT_HINTS.search(body2)):
                    no_protection = False
                    break
            if no_protection:
                findings.append({
                    'url': login_url, 'parameter': 'username',
                    'payload': f'{self.MAX_ATTEMPTS} 次连续错误登录',
                    'type': '登录爆破防护缺失(速率限制)',
                    'severity': 'Low', 'engine_confidence': '中', 'confidence': 'low',
                    'evidence': f'对 {login_url} 使用随机账号连续 {self.MAX_ATTEMPTS} 次错误登录均未触发锁定/限流(429/提示)，'
                                '存在在线爆破面。黑盒判定，建议人工复核并确认业务是否需要加锁',
                    'recommendation': '登录接口加入速率限制/账户锁定/图形验证码，并统一错误提示',
                })
                return findings
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class VerbTamperingEngine(BaseEngine):
    """HTTP 方法篡改 / TRACE 开启（XST）检测"""

    name = "verb_tampering"
    description = "TRACE 开启(XST) / HTTP 方法滥权检测"
    # —— 模式C（2026-11-22 接线 http-trace，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = ("http-trace",)
    NUCLEI_REQUIRED_SLICES = ("http/miscellaneous",)
    _TOOL_BACKING_TYPE_PREFIX = "TRACE 开启"

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        try:
            resp = await async_options(base, session=session, timeout=settings.timeout)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            return findings
        if not resp:
            return findings
        headers = resp[2] if len(resp) > 2 else {}
        allow = ""
        for k, v in (headers or {}).items():
            if k.lower() == "allow":
                allow = str(v)
                break
        if not allow or resp[0] not in (200, 204, 405):
            return findings
        methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
        if "TRACE" in methods:
            findings.append({
                'url': base, 'parameter': '',
                'payload': 'OPTIONS -> Allow: ' + allow,
                'type': 'TRACE 开启(XSS via XST)',
                'severity': 'Medium', 'engine_confidence': '高', 'confidence': 'high',
                'evidence': f'OPTIONS 请求 {base} 返回 Allow 头含 TRACE —— 开启 TRACE 可能导致跨站跟踪(XST)，'
                            '配合已存储 XSS 可窃取 HttpOnly Cookie',
                'status_code': resp[0],
                'recommendation': '禁用 TRACE 方法（部署层默认 Deny TRACE）',
            })
            findings[-1] = self._apply_tool_backing_verb(findings[-1], target=target)
        elif methods & {"PUT", "DELETE"}:
            findings.append({
                'url': base, 'parameter': '',
                'payload': 'OPTIONS -> Allow: ' + allow,
                'type': '危险HTTP方法可用(信息)',
                'severity': 'Low', 'engine_confidence': '中', 'confidence': 'medium',
                'evidence': f'OPTIONS 请求 {base} 的 Allow 头声明 PUT/DELETE 方法，可能存在上传/篡改面，请人工确认',
                'status_code': resp[0],
                'recommendation': '按需关闭不必要的 HTTP 方法，或对 PUT/DELETE 做鉴权',
            })
        return findings

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    def _apply_tool_backing_verb(self, finding: Dict, target: str = '') -> Dict:
        """给 TRACE 开启行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-22 接线 http-trace（http/miscellaneous/，info）：
        · 模板事实 = ①TRACE 请求响应体回显 "TRACE / HTTP" ②OPTIONS 响应 Allow 头含 TRACE；
        · 引擎事实 = OPTIONS 响应 Allow 头含 TRACE ⇒ 与模板②同一事实、同一通道；
        · 按「同一主机（scheme://netloc）」对齐 ⇒ 背书范围 same-origin；
        · 模板档位 info ⇒ 不覆盖引擎档位，仅补出处；
        · 本方法只补出处：不改 severity / type / confidence，不新增条目，零网络请求。
        """
        if not isinstance(finding, dict) or not finding:
            return finding
        if not str(finding.get('type') or '').startswith(self._TOOL_BACKING_TYPE_PREFIX):
            return finding
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                target or str(finding.get('url') or ''),
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix='Nuclei',
                source='nuclei',
            )
        except Exception as e:
            self.log_debug(f'TRACE 工具背书查询失败: {e}')
            return finding
        if not _hits:
            return finding
        _engine_origin = self._tool_origin(str(finding.get('url') or ''))
        for _h in _hits:
            _tid = str(_h.get('template_id') or '').strip()
            _hit_origin = self._tool_origin(str(_h.get('url') or '') or str(_h.get('parameter') or ''))
            if not _tid or not _engine_origin or _hit_origin != _engine_origin:
                continue
            finding['judged_by'] = 'tool:nuclei'
            finding['template_id'] = _tid
            finding['tool_severity'] = _h.get('severity')
            finding['tool_endorsement_scope'] = 'same-origin'
            finding['evidence'] = str(finding.get('evidence') or '') + (
                f"；工具模板 {_tid} 独立命中同一事实（模板档位 {_h.get('severity')}，"
                '同一主机 Allow 头含 TRACE）'
            )
            return finding
        return finding

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class PrometheusMetricsExposureEngine(BaseEngine):
    """Prometheus / 指标端点未授权暴露检测

    【2026-11-19 实测后刻意不接工具优先】（唯一一个回退的引擎）：
      · 本地模板库里唯一带 prometheus 的模板是 prometheus-exposed-panel，它测的是
        /graph 页面的 HTML 标题（面板 UI 暴露），不是「未授权 /metrics 抓取」；
      · 全库 grep 确认没有任何模板请求 BaseURL + /metrics。
    实测证据：本地 fixture 真在 /metrics 返回 Prometheus 指标，nuclei 面板线跑 1278
    个请求 matched=0，引擎按「工具跑过且干净」闭嘴 ⇒ 假阴性。
    结论：保留自研判据；接工具的前提是先有一条「测同一件事」的模板，
    而不是模板 id 子串长得像。
    """

    name = "prometheus_metrics"
    description = "Prometheus / 指标端点未授权暴露检测"

    PROBE_PATHS = ["/metrics", "/prometheus", "/metrics/prometheus", "/actuator/prometheus", "/api/metrics"]
    # 2026-11-19 修漏报：真 Prometheus 指标几乎都带标签（如
    # http_requests_total{method="GET"} 12），旧正则只认「无标签的 name value」，
    # 于是对**真实** /metrics 正文命中数不足 5 而判"没有暴露"——这是个长期假阴性。
    # 现在同时接受可选标签集：name{...} value。
    METRIC_LINE_RE = re.compile(
        r"(?m)^\s*(?:#\s*HELP|#\s*TYPE"
        r"|[a-zA-Z_:][a-zA-Z0-9_:]*(?:\{[^}\n]{0,200}\})?\s+\d)"
    )

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        for path in self.PROBE_PATHS:
            probe_url = base + path
            try:
                resp = await async_get(probe_url, session=session, timeout=settings.timeout, no_retry=True)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            if not resp or resp[0] != 200:
                continue
            text = resp[1] or ""
            if not isinstance(text, str) or len(text) < 200:
                continue
            matches = self.METRIC_LINE_RE.findall(text)
            if len(matches) >= 5:
                findings.append({
                    'url': probe_url, 'parameter': '',
                    'payload': path,
                    'type': 'Prometheus 监控指标泄露',
                    'severity': 'Medium', 'engine_confidence': '高', 'confidence': 'high',
                    'evidence': f'未授权访问 {probe_url} 返回 Prometheus 格式指标（`{text[:80]}...`），'
                                '可能泄露内部版本/路由/资源使用等敏感信息',
                    'status_code': resp[0],
                    'recommendation': '生产关闭指标端点或做内网/鉴权隔离',
                })
                return findings
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


class JsLibraryCveEngine(BaseEngine):
    """前端 JS 依赖版本识别与已知漏洞匹配（CWE-1104 使用有漏洞组件）

    从首页 HTML / 脚本引用中提取前端库名与版本号，
    与内置已知漏洞版本区间比对，命中即报组件漏洞。
    """

    name = "js_library_cve"
    description = "前端 JS 库版本识别与已知 CVE 匹配（组件漏洞）"

    LIBRARY_PATTERNS = (
        ("jQuery", r"jquery[.-](\d+\.\d+(?:\.\d+)?)"),
        ("jQuery UI", r"jquery[-.]ui[.-](\d+\.\d+(?:\.\d+)?)"),
        ("React", r"react(?:\.production|\.development)?[.-](\d+\.\d+(?:\.\d+)?)"),
        ("Vue", r"vue(?:\.runtime|\.min)?[.-](\d+\.\d+(?:\.\d+)?)"),
        ("AngularJS", r"angular(?:\.min)?[.-](\d+\.\d+(?:\.\d+)?)"),
        ("Bootstrap", r"bootstrap(?:\.min)?[.-](\d+\.\d+(?:\.\d+)?)"),
        ("lodash", r"lodash(?:\.min)?[.-](\d+\.\d+(?:\.\d+)?)"),
        ("moment", r"moment(?:\.min)?[.-](\d+\.\d+(?:\.\d+)?)"),
        ("Handlebars", r"handlebars(?:\.min)?[.-](\d+\.\d+(?:\.\d+)?)"),
        ("D3", r"d3(?:\.min)?[.-](\d+\.\d+(?:\.\d+)?)"),
    )

    # (Database name, Minimum affected version, Maximum affected version, CVE, Severity, Risk description)
    KNOWN_VULNERABLE_RANGES = (
        # 2026-12-02 边界 FP 修复：权威阈值 vulnerable_below="3.5.0"（builtin.py:526）
        # 是**排他上界**——3.5.0 即修复首版不得检出。此处回退区间上界原为闭区间
        # (3,5,0) ⇒ 3.5.0 误报（test_version_regression_matrix 边界用例红）。
        # 上界改 (3,4,999) 承载 "3.4.x 全系受影响、3.5.0 排除" 语义。
        ("jQuery", (1, 0, 0), (3, 4, 999), "CVE-2020-11022 / CVE-2020-11023", "Medium",
         "html() 等方法处理不可信 HTML 时可导致 XSS"),
        ("jQuery UI", (1, 10, 0), (1, 12, 1), "CVE-2021-41184", "Low",
         "对话框 title 选项未转义导致 XSS"),
        ("lodash", (0, 0, 0), (4, 17, 20), "CVE-2021-23337", "High",
         "template 处理不可信输入可导致命令注入"),
        ("moment", (0, 0, 0), (2, 29, 1), "CVE-2022-31129", "Medium",
         "路径遍历与 ReDoS 风险"),
        ("Handlebars", (0, 0, 0), (4, 7, 6), "CVE-2021-23369", "High",
         "模板编译过程可被利用执行任意代码（RCE）"),
        ("AngularJS", (1, 0, 0), (1, 8, 2), "CVE-2024-21490", "Medium",
         "$sanitize 正则绕过导致 XSS"),
        ("Bootstrap", (0, 0, 0), (4, 1, 2), "CVE-2019-8331", "Low",
         "tooltip/popover 的 data 属性可导致 XSS"),
    )
    CVE_SEVERITY = {
        "CVE-2021-23369": "High",
        "CVE-2020-8203": "High",
        "CVE-2021-23337": "High",
        "CVE-2020-7660": "High",    # serialize-javascript RCE
        "CVE-2024-4367": "High",
        "CVE-2018-6341": "Low",
        "CVE-2021-23358": "Low",
        "CVE-2024-6783": "Low",
    }

    # ---- retire.js 数据面（2026-11-25 接线，检测面只增不减）----
    # thirdparty/retirejs/jsrepository.json（RetireJS 官方 JSONC，gh-proxy 落盘验真
    # 628,849B）：数据驱动判定优先；本文件硬编码 KNOWN_VULNERABLE_RANGES 保留为
    # 回退（文件缺失/解析失败时），既有检出一条不减。
    _RETIREJS_PATH = ("thirdparty", "retirejs", "jsrepository.json")
    _RETIREJS_CACHE: Optional[List[Dict]] = None
    _RX_CACHE: Dict[str, object] = {}

    @staticmethod
    def _strip_jsonc(text: str) -> str:
        """宽松去 JSONC 注释（// 行注释与 /* */ 块注释），保护字符串字面量。

        retire.js 的 jsrepository.json 含大量 /* */ 注释，直接 json.loads 会炸；
        逐字符扫描跟踪引号/转义状态后剔除注释，避免把字符串里的 "/*" 误删。
        """
        out: List[str] = []
        i, n = 0, len(text)
        in_str = False
        while i < n:
            c = text[i]
            if in_str:
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if c == '"':
                    in_str = False
                i += 1
                continue
            if c == '"':
                in_str = True
                out.append(c)
                i += 1
                continue
            if c == "/" and i + 1 < n and text[i + 1] == "/":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if c == "/" and i + 1 < n and text[i + 1] == "*":
                j = text.find("*/", i + 2)
                i = n if j < 0 else j + 2
                continue
            out.append(c)
            i += 1
        return "".join(out)

    @staticmethod
    def _retirejs_signatures_from_text(text: str) -> List[Dict]:
        """retire.js JSONC 文本 → 引擎签名列表（解析/映射失败向上抛，调用方兜底）。

        retire.js 版本区间结构：libraries[key].vulnerabilities[] =
        {below, above?, severity, identifiers: {CVE: [...], summary}}。
        映射到本引擎 finding schema：
          - below  → vulnerable_below（开上界：pv < below 命中，与既有判定一致）；
          - above  → vulnerable_above（闭下界：pv >= above 才命中，缺省 0）；
          - identifiers.CVE → component_cve（无 CVE 编号的条目不进 CVE 型 finding 面）；
          - severity → High/Medium/Low（info 归 Low，未知归 Medium）。
        """
        import json as _json
        sigs: List[Dict] = []
        data = _json.loads(JsLibraryCveEngine._strip_jsonc(text))
        sev_map = {"high": "High", "medium": "Medium", "moderate": "Medium",
                   "low": "Low", "info": "Low"}
        for lib_key, lib in (data.items() if isinstance(data, dict) else ()):
            if not isinstance(lib, dict):
                continue  # 'dont check' 等非库节点
            vulns = lib.get("vulnerabilities")
            if not isinstance(vulns, list):
                continue
            key_esc = re.escape(str(lib_key)).replace("\\-", "[-._]")
            if not key_esc:
                continue
            # 库名变体兼容：jquery-ui → jquery[-._]ui；分隔符含 -._@（CDN 的 pkg@ver）与 v 前缀
            pattern = rf"(?i)(?:^|[^a-z0-9]){key_esc}[-._@]?v?(\d+(?:\.\d+)*)"
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                below = str(v.get("below") or "").strip()
                if not below:
                    continue
                ident = v.get("identifiers") or {}
                cves = [str(c).strip() for c in (ident.get("CVE") or []) if str(c).strip()]
                if not cves:
                    continue
                above = str(v.get("above") or "").strip()
                severity = sev_map.get(str(v.get("severity") or "").strip().lower(), "Medium")
                summary = str(ident.get("summary") or "")[:200]
                for cve in cves[:4]:
                    sigs.append({
                        "lib": str(lib_key),
                        "pattern": pattern,
                        "vulnerable_below": below,
                        "vulnerable_above": above,
                        "cve": cve,
                        "severity": severity,
                        "summary": summary,
                        "source": "retirejs",
                    })
        return sigs

    @classmethod
    def _load_retirejs_signatures(cls) -> List[Dict]:
        """读 retire.js jsrepository.json → 引擎签名列表（类级缓存）。

        文件缺失/解析失败 → []（硬编码表回退，检测面只增不减）。
        """
        if cls._RETIREJS_CACHE is not None:
            return cls._RETIREJS_CACHE
        sigs: List[Dict] = []
        try:
            import os as _os
            path = _os.path.join(*cls._RETIREJS_PATH)
            try:
                # 锚定项目根：扫描进程 cwd 可能不是项目根（服务化/从别处启动）
                from vulnclaw.paths import PROJECT_ROOT as _root
                cand = _os.path.join(str(_root), *cls._RETIREJS_PATH)
                if _os.path.isfile(cand):
                    path = cand
            except Exception:  # noqa: BLE001 - T15: paths 不可用时保持相对路径
                pass
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            sigs = cls._retirejs_signatures_from_text(raw)
            logger.info(
                f"✅ [JsLibCVE] retire.js 数据面加载 {len(sigs)} 条 CVE 签名"
                f"（thirdparty/retirejs/jsrepository.json）"
            )
        except Exception as exc:  # noqa: BLE001 - T15: 数据面失败回退硬编码表，不中断扫描
            logger.warning(f"[JsLibCVE] retire.js 数据面加载失败（回退内置区间表）: {exc}")
            sigs = []
        cls._RETIREJS_CACHE = sigs
        return sigs

    @classmethod
    def _match_retirejs(cls, hay: str,
                        sigs: Optional[List[Dict]] = None) -> List[Tuple[str, str, str, str, str]]:
        """retire.js 数据签名在 hay 上的匹配（正则按 pattern 缓存编译）。

        sigs 缺省时读类级缓存的数据面（jsrepository.json）；测试可注入小样本。
        返回与既有 hits 同构的 (lib, version, cve, vulnerable_below, severity)；
        above 指定时要求 pv >= above（闭下界），pv < below（开上界）才命中。
        """
        if not hay:
            return []
        if sigs is None:
            sigs = cls._load_retirejs_signatures()
        if not sigs:
            return []
        hits: List[Tuple[str, str, str, str, str]] = []
        seen = set()
        for sig in sigs:
            pat = str(sig.get("pattern") or "")
            rx = cls._RX_CACHE.get(pat)
            if rx is None:
                try:
                    rx = re.compile(pat)
                except re.error:
                    rx = False
                cls._RX_CACHE[pat] = rx
            if rx is False:
                continue
            m = rx.search(hay)
            if not m:
                continue
            pv = cls._parse_version(m.group(1))
            if not pv:
                continue
            below = cls._parse_version(sig.get("vulnerable_below") or "")
            if not below or pv >= below:
                continue
            above = cls._parse_version(sig.get("vulnerable_above") or "")
            if above and pv < above:
                continue
            cve = str(sig.get("cve") or "").strip()
            lib = str(sig.get("lib") or "unknown")
            version = ".".join(str(x) for x in pv)
            key = (lib.lower(), version, cve)
            if key in seen:
                continue
            seen.add(key)
            hits.append((lib, version, cve,
                         str(sig.get("vulnerable_below") or ""),
                         str(sig.get("severity") or "Medium")))
        return hits

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None

    @classmethod
    def _scan_concurrency(cls) -> int:
        """本引擎单任务内的并发探测上限（jslib F3）。

        2026-10-21 实测（_runtime_cache/tmp/r16_scan.log）：js_library_cve 于 02:16:42 被 pick，
        随后**串行**请求 27 条 /static/*.js（每条 ~3s），到 02:18:12（87s）撞上
        phases_executor 的 asyncio.wait_for(ENGINE_TASK_TIMEOUT_S=90)，日志记
        "任务执行超时 (90s), 判失败出队(不重试)"，scan() 从未走到 return —— 
        27 条已识别的前端组件 CVE 全部丢弃（报告 url 含 /static/ 的 0 条）。
        并发度直接复用既有 SCAN_CONCURRENCY（不新增配置项，避免死配置守卫）。
        """
        try:
            base = int(settings.scan_concurrency or 7)
        except Exception:  # noqa: BLE001 - T15: Configuration exceptions must not interrupt the main process
            base = 7
        return max(1, min(8, base))

    @classmethod
    def _scan_budget_s(cls) -> float:
        """单任务内部软时长预算（秒）：用尽即收口，返回**已收集**结果。

        必须明显小于外层 ENGINE_TASK_TIMEOUT_S（默认 90），给 HTTP 收尾与
        线程池 join 留余量，避免再次被外层 wait_for 取消而丢掉全部产出。
        """
        try:
            cap = float(settings.engine_task_timeout_s or 90)
        except Exception:  # noqa: BLE001 - T15: Configuration exceptions must not interrupt the main process
            cap = 90.0
        return max(1.0, cap * 0.7)

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """扫描目标页面 / 脚本引用的前端 JS 库，匹配已知漏洞版本。

        2026-10-20 修复（F2）：真实 JS 文件的库名与版本主要在**文件名**里
        （/static/jquery-1.7.1.js），文件头常写作 "/*! jQuery v1.7.1 */"（空格 + v）。
        旧实现只扫响应体 → 0 命中；此处 haystack 改为「URL 路径 + 换行 + 响应体」，
        并优先复用 vulnspec 的权威 CVE 表（vulnerable_below 阈值判定）。
        """
        from vulnclaw.config.settings import settings as _st
        if not _st.component_cve_check:
            return []

        findings: List[Dict] = []
        import asyncio

        # Otherwise, only scan the target.
        #
        # 2026-10-20 (Endpoint consumption chain evidence): The old implementation was **first come, first served truncation**
        # Break after the 50th item, while the endpoint pool order = arrival order of each source, recon's
        # component library is truncated in one piece. Measured 161 endpoint pools / 83 .js: Pure order covers first 50
        # Maintain original order within the same tier (stable sorting), so it will not disrupt the existing deduplication/order semantics.
        cand: List[str] = []
        for _u in (kwargs.get("endpoints") or []):
            if not isinstance(_u, str):
                continue
            try:
                if not (urlparse(_u).path or "").lower().endswith(".js"):
                    continue
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            if _u not in cand:
                cand.append(_u)
        urls = self._prioritize_js_candidates(cand, sigs=self._load_vulnspec_signatures())[:50]
        if not urls:
            urls = [target]

        sigs = self._load_vulnspec_signatures()

        def _match(hay: str) -> List[Tuple[str, str, str, str, str]]:
            """在 haystack 上识别库/版本并判定是否脆弱（纯 CPU，线程池执行）。"""
            hits: List[Tuple[str, str, str, str, str]] = []
            seen = set()
            if sigs:
                best: Dict[Tuple[str, str], Tuple[str, str, str, str]] = {}
                for sig in sigs:
                    try:
                        m = re.search(sig.get("pattern") or "", hay)
                    except re.error:
                        continue
                    if not m:
                        continue
                    lib = str(sig.get("lib") or "unknown")
                    version = m.group(1)
                    below = str(sig.get("vulnerable_below") or "")
                    cve = str(sig.get("cve") or "").strip()
                    pv, pbelow = self._parse_version(version), self._parse_version(below)
                    if not pv or not pbelow or pv >= pbelow:
                        continue
                    version = ".".join(str(x) for x in pv)
                    key = (lib.lower(), version)
                    prev = best.get(key)
                    if prev is None or (not prev[2] and cve):
                        best[key] = (lib, version, cve, below)
                for key, (lib, version, cve, below) in best.items():
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append((lib, version, cve, below,
                                  self._severity_for_cve(cve)))
            # retire.js 数据面（2026-11-25 接线）：与 vulnspec 检出合并，
            # 键 (lib, version, cve) 去重；数据文件缺失/解析失败 → 空，
            # 两个数据源都拿不到时才走下方硬编码 KNOWN_VULNERABLE_RANGES 回退。
            for _t in self._match_retirejs(hay):
                _key = (_t[0].lower(), _t[1], _t[2])
                if _key not in seen:
                    seen.add(_key)
                    hits.append(_t)
            if hits:
                return hits

            for lib_name, pattern in self.LIBRARY_PATTERNS:
                try:
                    m = re.search(pattern, hay, re.IGNORECASE)
                except re.error:
                    continue
                if not m:
                    continue
                version = m.group(1)
                pv = self._parse_version(version)
                if not pv:
                    continue
                for (name, low, high, cve, severity, _risk) in self.KNOWN_VULNERABLE_RANGES:
                    if name != lib_name or not (low <= pv <= high):
                        continue
                    key = (lib_name, version, cve)
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append((lib_name, version, cve, self._fmt(high), severity))
                    break
            return hits

        # Findings order strictly equals urls order (backfilled by index), does not affect reconciliation/deduplication semantics.
        budget = float(self._scan_budget_s())
        sem = asyncio.Semaphore(int(self._scan_concurrency()))

        async def _probe(url: str) -> List[Dict]:
            async with sem:
                text = ""
                try:
                    resp = await async_get(url, session=session, timeout=settings.timeout, no_retry=True)
                    if isinstance(resp, tuple):
                        status, text = resp[0], resp[1] or ""
                    else:
                        status, text = resp.status, (await resp.text()) or ""
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    return []
                if status != 200 or not text:
                    return []

                try:
                    hay = (urlparse(url).path or "") + chr(10) + text
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    hay = text

                hits = await asyncio.to_thread(_match, hay)
                if not hits:
                    return []
                logger.info(f"🔍 [JsLibCVE] {url} 识别到前端库: {[(h[0], h[1]) for h in hits]}")

                out: List[Dict] = []
                for (lib, version, cve, below, severity) in hits:
                    if cve:
                        _type = f'前端组件漏洞（组件 · {cve}）：{lib} {version}'
                        _ev = (
                            f'{url} 暴露前端组件 {lib} {version}，低于安全版本 {below}，'
                            f'命中 {cve}（已知组件 CVE）'
                        )
                        _sev = severity
                        _cvss = 7.5 if severity == 'High' else (5.4 if severity == 'Medium' else 3.7)
                    else:
                        # CVE 抽不到：只作加固建议级事实，不再声称命中已知 CVE（防哑数据）
                        _type = f'前端组件版本泄露（未匹配已知 CVE）：{lib} {version}'
                        _ev = f'{url} 暴露前端组件 {lib} {version}，低于安全版本 {below}（未匹配已知 CVE，按加固建议处理）'
                        _sev = 'Info'
                        _cvss = 0
                    out.append({
                        'url': url,
                        'parameter': '',
                        'type': _type,
                        'severity': _sev,
                        'engine_confidence': '高',
                        'confidence': 'medium',
                        'evidence': _ev,
                        'recommendation': f'将 {lib} 升级到 {below} 或更高版本',
                        'remediation': f'升级 {lib} 至 {below}+，锁定依赖版本并用 SCA 持续监控 CVE',
                        'method': 'GET',
                        'component_library': lib,
                        'component_version': version,
                        'component_safe_version': below,
                        'component_cve': cve,
                        'cvss': _cvss,
                    })
                return out

        tasks = {asyncio.ensure_future(_probe(u)): i for i, u in enumerate(urls)}
        try:
            done, pending = await asyncio.wait(set(tasks.keys()), timeout=budget)
        except asyncio.CancelledError:
            # Outer layer (phases_executor's asyncio.wait_for) forced cancellation: Must also complete the child tasks built by this engine
            # Otherwise, orphaned tasks will continue to make requests in the event loop
            for _t in tasks:
                _t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        if pending:
            for _t in pending:
                _t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            logger.warning(
                f"   ⚠️ JsLibCVE 软预算 {budget:.0f}s 用尽，"
                f"{len(pending)}/{len(tasks)} 条 URL 未扫完（保留已收集结果，不再整体丢弃）"
            )

        slots: List[Optional[List[Dict]]] = [None] * len(urls)
        for _done_task in done:
            if _done_task.cancelled() or _done_task.exception() is not None:
                continue
            slots[tasks[_done_task]] = _done_task.result()
        for _part in slots:
            if _part:
                findings.extend(_part)

        _pre_dedup = len(findings)
        findings = self._dedupe_component_findings(findings)
        if len(findings) < _pre_dedup:
            logger.info(
                f"   [去重] JsLibCVE 同组件同版本 CVE："
                f"{_pre_dedup} → {len(findings)}"
                f"（折叠 {_pre_dedup - len(findings)} 条别名副本）"
            )

        logger.info(f"   ✅ JsLibCVE 完成，发现 {len(findings)} 个问题")
        return findings

    @classmethod
    def _prioritize_js_candidates(cls, cand: List[str], sigs: Optional[List[Dict]] = None) -> List[str]:
        """把 .js 候选按"本引擎能不能认出来"排序：能识别的在前，再按原顺序。

        tier0 = basename 里带版本号，或能被 vulnspec / 内置库正则命中
                （jQuery / lodash / vue / angular / dompurify 等库名正则）；
        tier1 = 其余（无版本号、签名也匹配不上的通用 bundle）。

        存在的理由（2026-10-20 端点消费链取证）：50 个请求上限是硬约束，
        只能决定"**谁**进上限"。按池到达顺序截断时，recon well-known 探到的
        带版本组件库排在后面被整段挤掉（实测丢 7/19 条 GT，其中 6 条引擎本就能
        检出）；按可识别性排序让上限优先花在能出 finding 的 URL 上。同 tier
        内保持入参顺序，因此不改变既有去重与稳定顺序语义。
        """
        if not cand:
            return []
        if len(cand) <= 1:
            return list(cand)
        pats: List = []
        for _s in (sigs if sigs is not None else cls._load_vulnspec_signatures()):
            _p = _s.get("pattern") if isinstance(_s, dict) else None
            if not _p:
                continue
            try:
                pats.append(re.compile(_p))
            except re.error:
                continue
        for _s in cls._load_retirejs_signatures():
            # retire.js 数据面 pattern 也算"本引擎能识别"（2026-11-25 接线），
            # 带 retire 库名/版本的 URL 优先进请求预算（_RX_CACHE 复用编译结果）。
            _p = _s.get("pattern") if isinstance(_s, dict) else None
            if not _p:
                continue
            _rx = cls._RX_CACHE.get(_p)
            if _rx is None:
                try:
                    _rx = re.compile(_p)
                except re.error:
                    _rx = False
                cls._RX_CACHE[_p] = _rx
            if _rx is not False:
                pats.append(_rx)
        for _pair in cls.LIBRARY_PATTERNS:
            try:
                pats.append(re.compile(_pair[1]))
            except (re.error, IndexError, TypeError):
                continue
        ver_re = re.compile(r"\d+\.\d+(?:\.\d+)?")

        def _tier(u: str) -> int:
            try:
                base = (urlparse(u).path or "").rsplit("/", 1)[-1].lower()
            except Exception:  # noqa: BLE001 - Fault tolerance: Parse failure treated as unrecognized
                return 1
            if not base:
                return 1
            if any(p.search(base) for p in pats):
                return 0
            return 0 if ver_re.search(base) else 1

        return sorted(cand, key=_tier)

    @staticmethod
    def _load_vulnspec_signatures() -> List[Dict]:
        """复用 vulnspec 权威 CVE 表：component_version_disclosure.detect.signatures。"""
        try:
            from vulnclaw.core.vulnspec.builtin import get_spec
            spec = get_spec("component_version_disclosure")
            # Both forms are compatible: Otherwise, attribute access exception will be swallowed by except → silently degraded to the old table.
            det = spec.get("detect") if isinstance(spec, dict) else getattr(spec, "detect", None)
            sigs = (det.get("signatures") if isinstance(det, dict)
                    else getattr(det, "signatures", ())) or ()
            return [s for s in sigs if isinstance(s, dict) and s.get("pattern")]
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, fallback to built-in table if not accessible
            return []

    @staticmethod
    def _severity_for_cve(cve: str) -> str:
        """按 CVE 微调严重度；未收录的一律 Medium（不低于 Low）。"""
        key = str(cve or "").strip().split()
        if not key:
            return "Medium"
        return JsLibraryCveEngine.CVE_SEVERITY.get(key[0], "Medium")

    @staticmethod
    def _parse_version(version: str):
        """稳健版本解析：支持 "3.5.0" / "3.5" / "16.4.1" / "1.7.1-beta"。"""
        try:
            parts: List[int] = []
            for p in str(version).strip().split(".")[:3]:
                d = re.match("[0-9]+", p)
                if not d:
                    break
                parts.append(int(d.group(0)))
            if not parts:
                return None
            while len(parts) < 3:
                parts.append(0)
            return tuple(parts[:3])
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            return None

    @classmethod
    def _dedupe_component_findings(cls, findings: List[Dict]) -> List[Dict]:
        """同一组件 + 同一版本 + 同一 CVE 只保留一条。

        同一份静态库文件在目标站上常有多个别名副本
        （lodash.js / lodash-3.10.1.js / lodash-3.10.1.min.js），引擎对每个 URL 各产出一条 finding，
        而合并层的 finding_dedup_key 含 url，没法自动折叠。

        键 = (scheme, netloc, query, 组件名, 版本, CVE)：
          - scheme+netloc+query 表达同一个请求实例，所以 ?n=0 / ?n=1 这类同一文件
            的不同请求参数各自保留（每个参数是一条可独立复现的发现）；
          - 组件名 + 版本 + CVE 表达同一条漏洞，所以同内容的多个别名副本折叠成一条；
          - 版本显式进入键，所以 lodash 3.10.1 与 4.17.20 都命中 CVE-2020-8203 时
            仍然各保留一条（不能把不同版本合成一条）。

        版本缺失时额外把 path 放进键里，避免在版本未知的情况下误折叠。
        保留首条（列表顺序即 URL 优先级顺序）。
        """
        seen: Dict[Tuple[str, ...], Dict] = {}
        kept: List[Dict] = []
        for _f in findings:
            _cve = str(_f.get("component_cve") or "").strip().upper()
            _lib = str(_f.get("component_library") or "").strip().lower()
            _ver = str(_f.get("component_version") or "").strip()
            if not (_cve and _lib):
                kept.append(_f)
                continue
            _p = urlparse(str(_f.get("url") or ""))
            _path = _p.path or ""
            _key = (
                _p.scheme.lower(),
                _p.netloc.lower(),
                _p.query,
                _lib,
                _ver,
                _cve,
                "" if _ver else _path,
            )
            if _key in seen:
                continue
            seen[_key] = _f
            kept.append(_f)
        return kept

    @staticmethod
    def _fmt(version) -> str:
        return ".".join(str(p) for p in version)




# ============================================================
# Detects component vulnerabilities when hitting the built-in "outdated/high-risk version range" table (self-contained, does not rely on nuclei).
# ============================================================
class BackendComponentFingerprintEngine(BaseEngine):
    """后端组件版本指纹与已知 CVE 匹配（CWE-1104 有漏洞组件）。

    数据来源：
    1. HTTP 响应头 Server / X-Powered-By / Via
    2. HTML 中的生成器 meta 标签（meta name=generator）
    3. 常见框架暴露的特征串（如 WordPress /wp-content、Express、Django 错误页）

    仅当解析出版本号且落在精简映射表内才报，未版本化不报（低误报）。
    """

    name = "backend_component_cve"
    description = "后端组件版本指纹与已知 CVE 匹配（CWE-1104）"

    BACKEND_RULES = (
        ("Apache", r"Apache/(\d+\.\d+(?:\.\d+)?)", "CVE-2021-41773 / CVE-2021-42013",
         (2, 4, 49), (2, 4, 50), "Critical", "Apache 2.4.49/50 路径穿越与 RCE"),
        ("Apache", r"Apache/(\d+\.\d+(?:\.\d+)?)", "CVE-2017-15715",
         (2, 4, 0), (2, 4, 34), "Medium", "换行解析差异导致文件上传绕过"),
        ("Nginx", r"nginx/(\d+\.\d+(?:\.\d+)?)", "CVE-2021-23017",
         (0, 6, 18), (1, 20, 0), "High", "DNS 响应处理内存损坏 RCE"),
        ("PHP", r"PHP/(\d+\.\d+(?:\.\d+)?)", "CVE-2019-11043",
         (7, 1, 0), (7, 1, 28), "High", "PHP-FPM + 特定配置远程代码执行"),
        ("ASP.NET", r"ASP\.NET/?(\d+\.\d+(?:\.\d+)?)?", "CVE-2022-21986",
         (4, 0, 0), (4, 8, 0), "Medium", "ASP.NET 凭据泄露相关加固问题"),
        ("OpenSSL", r"OpenSSL/(\d+\.\d+(?:\.\d+)?)", "CVE-2014-3566 / CVE-2016-6309",
         (1, 0, 1), (1, 0, 2), "High", "历史 SSL/TLS 已知漏洞"),
        ("Jetty", r"Jetty/(\d+\.\d+\.\d+)", "CVE-2021-28164",
         (9, 4, 0), (9, 4, 37), "High", "Jetty 路径信息泄露"),
    )
    HTML_GENERATOR_RE = re.compile(
        r'<meta[^>]+name=["'']generator["''][^>]+content=["'']([^"'']+)',
        re.I,
    )
    FRAMEWORK_FINGERPRINTS = (
        ("WordPress", r"/wp-content/|wp-includes"),
        ("Express", r"express global|powered by express"),
        ("Django", r"django.core|csrftoken|django/"),
    )

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        from vulnclaw.config.settings import settings as _st
        if not _st.component_cve_check:
            return []

        findings: List[Dict] = []
        headers: Dict = {}
        body = ""
        try:
            resp = await async_get(target, session=session, timeout=settings.timeout, no_retry=True)
            if isinstance(resp, tuple):
                status, body, headers = resp[0], resp[1] or "", resp[2] or {}
            else:
                status, body = resp.status, (await resp.text()) or ""
                headers = dict(resp.headers)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process.
            return findings
        if status not in (200, 301, 302, 403, 500):
            return findings

        header_text = " ".join(f"{k}: {v}" for k, v in (headers or {}).items())
        haystack = header_text + "\n" + body

        for name, pat, cve, low, high, sev, risk in self.BACKEND_RULES:
            m = re.search(pat, haystack, re.I)
            if not m or len(m.groups()) < 1:
                continue
            ver = m.group(1)
            pv = self._parse_version(ver)
            if not pv:
                continue
            if low <= pv <= high:
                findings.append(self._mk(target, f"后端组件漏洞：{name} {ver}", sev, cve, risk, ver))
                break

        gm = self.HTML_GENERATOR_RE.search(body or "")
        if gm:
            meta_val = gm.group(1).strip()
            vm = re.search(r"(\d+\.\d+(?:\.\d+)?)", meta_val)
            if vm:
                findings.append(self._mk(
                    target, f"后端框架指纹：{meta_val[:60]}", "Info",
                    "", "", meta_val[:100]))
            else:
                findings.append(self._mk(
                    target, f"生成器泄露：{meta_val[:80]}", "Info",
                    "", "", meta_val[:100]))

        for fname, fpat in self.FRAMEWORK_FINGERPRINTS:
            if re.search(fpat, body or "", re.I):
                findings.append(self._mk(
                    target, f"后端框架指纹：{fname}", "Info", "", "", fname))
                break

        seen = set()
        uniq = []
        for f in findings:
            k = (f.get("type"), f.get("url"))
            if k in seen:
                continue
            seen.add(k)
            uniq.append(f)
        return uniq

    @staticmethod
    def _parse_version(version: str):
        try:
            parts = [int(p) for p in str(version).split(".")[:3]]
            while len(parts) < 3:
                parts.append(0)
            return tuple(parts[:3])
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process.
            return None

    def _mk(self, url: str, title: str, sev: str, cve: str, risk: str, ver: str) -> Dict:
        return {
            "url": url, "parameter": "", "type": title,
            "severity": sev,
            "engine_confidence": {"Critical": "严重", "High": "高", "Medium": "中", "Info": "信息"}.get(sev, "中"),
            "confidence": "medium",
            "evidence": f"指纹 {ver!r} 命中{'已知漏洞 ' + cve + (' —— ' + risk) if cve else '暴露面（无版本，仅提示）'}",
            "recommendation": "升级受影响组件至安全版本，并移除/收紧 Server 与 generator 指纹暴露",
        }

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs) -> Optional[Dict]:
        return None


__all__ = [
    'BackupFileLeakEngine',
    'SwaggerApiDocEngine',
    'GraphQLIntrospectionEngine',
    'RateLimitEngine',
    'VerbTamperingEngine',
    'PrometheusMetricsExposureEngine',
    'JsLibraryCveEngine',
    'BackendComponentFingerprintEngine',
]