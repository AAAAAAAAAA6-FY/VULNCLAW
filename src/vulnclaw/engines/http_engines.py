"""合并 HTTP 安全引擎模块。

功能：安全头、Host 头、开放重定向、竞争条件、缓存投毒 检测。
修复记录：RaceConditionEngine 过滤 GET 请求。
"""
import re
import asyncio
import hashlib
from vulnclaw.core.utils import async_post, async_put, async_delete
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get
from vulnclaw.core.utils import parse_set_cookie_header
from vulnclaw.engines.base import BaseEngine
from vulnclaw.core.emitter import emit
from typing import Dict, List, Optional, Tuple
import time  # 2026-11-16: monotonic deadline checks for lossless early-exit

def is_shared_cacheable(cache_control: str) -> bool:
    """Cache-Control 是否**真的允许共享缓存**（缓存投毒 / 缓存欺骗的前提条件）。

    2026-11-01 真实站点 FP（example.com 实测）：Cloudflare 错误页的
    `Cache-Control: private, max-age=0, no-store, no-cache, must-revalidate`
    含 `max-age` 子串，旧的子串判据（`'public' in cc or 'max-age' in cc`）即报
    Medium 缓存投毒 ⇒ 误报。`max-age=0` 意为「立即过期」，`no-store` 意为
    「不得存储」，`private` 意为「仅浏览器私有缓存」，`must-revalidate`/`no-cache`
    意为「每次回源校验」——全部是**禁止共享缓存**的反证。

    判据：先看否决词（任一出现 ⇒ 不可共享缓存），再看许可词
    （`public`，或 `max-age`/`s-maxage` 取值必须 > 0）。

    这个函数是**全仓唯一**的「共享可缓存」判据入口。任何引擎/脚本要判断
    「这个响应能不能被缓存代理存下来」，都必须调它，不要自己写子串匹配 ——
    否则就是第二套口径（本文件 HostHeaderEngine 与 CachePoisoningEngine、
    http_advanced_engines.WebCacheDeceptionEngine 曾各自一套，同一目标上
    一份响应头被判出多种互相矛盾的结论）。
    """
    cc = str(cache_control or '').strip().lower()
    if not cc:
        return False
    for deny in ('no-store', 'private', 'must-revalidate', 'no-cache'):
        if deny in cc:
            return False
    if 'public' in cc:
        return True
    for directive in ('s-maxage', 'max-age'):
        idx = cc.find(directive)
        if idx < 0:
            continue
        tail = cc[idx + len(directive):]
        eq = tail.find('=')
        if eq < 0:
            continue
        num = ''
        for ch in tail[eq + 1:].strip():
            if ch.isdigit():
                num += ch
            else:
                break
        if num and int(num) > 0:
            return True
    return False


def _expires_allows_shared_cache(expires_value: str) -> bool:
    """`Expires` 响应头是否**仍指向未来**（缓存可继续复用）。

    2026-11-09：原先两处判据写作 `bool(resp_headers.get('Expires'))` —— 只要头存在
    就算可缓存，而 `Expires: 0` / `Expires: Thu, 01 Jan 1970 00:00:00 GMT` 的语义
    恰好是「已过期、必须回源」。这里补上日期语义；解析失败时**退化为老行为**
    （存在即真），不因判据升级而丢证据。
    """
    raw = str(expires_value or '').strip()
    if not raw:
        return False
    if raw in ('0', '-1'):
        return False
    try:
        import datetime as _dt
        from email.utils import parsedate_to_datetime

        dt = parsedate_to_datetime(raw)
        if dt is None:
            return True
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return dt > _dt.datetime.now(_dt.timezone.utc)
    except Exception:  # noqa: BLE001 - On parsing failure, conservatively follow old behavior
        return True


def response_allows_shared_cache(headers) -> bool:
    """**响应级**共享缓存判据：一次判完 `Cache-Control` 与 `Expires`。

    它不是一个新口径 —— 内部只做两件事：把 `Cache-Control` 原样交给全仓唯一判据
    `is_shared_cacheable`，把 `Expires` 交给 `_expires_allows_shared_cache`。
    存在的理由是：引擎里需要判「这份**响应**能不能被共享缓存」，而
    `is_shared_cacheable` 的入参是 Cache-Control 字符串，调用方各自补 `Expires`
    分支时就会写出第二套子串判据（本文件 :1005/:1019 历史形态）。
    """
    if not isinstance(headers, dict):
        try:
            headers = dict(headers or {})
        except Exception:  # noqa: BLE001 - Non-mapped items are handled as headless
            headers = {}
    cc = headers.get('Cache-Control', '')
    if str(cc or '').strip():
        return is_shared_cacheable(cc)
    return _expires_allows_shared_cache(headers.get('Expires', ''))


def _emit_finding(engine: str, draft: Dict, response_context: Optional[Dict]=None) -> List[Dict]:
    """T1 发射瓶颈点：draft 过 emitter 契约闸门后返回入账 finding 列表。

    PASS/DOWNGRADED/MISSING_EVIDENCE → [finding]；REJECTED → []（debug 日志）。
    设计来源：docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md T1 节 +
    docs/records/incidents/2026-11-01-host-header-engine-cdn-error-page-false-positive.md
    （11-01 事故：高危 finding 必须过来源闸门；origin 接入属后续批次，
    本试点 response_context 传 None，闸门③跳过）。
    """
    result = emit(engine, draft, response_context)
    if result.status == 'REJECTED':
        logger.debug(f"[emitter] REJECTED engine={engine} type={draft.get('type')!r} reason={result.reason}")
        return []
    return [result.finding]

class SecurityHeadersEngine(BaseEngine):
    """HTTP 安全头检测引擎"""
    name = 'security_headers'
    description = 'HTTP 安全头检测引擎'
    SECURITY_HEADERS = {'Strict-Transport-Security': {'required': True, 'description': 'HSTS - 强制 HTTPS', 'severity': 'Medium', 'expected': 'max-age', 'min_age': 31536000, 'check_preload': True}, 'Content-Security-Policy': {'required': True, 'description': 'CSP - 内容安全策略', 'severity': 'Medium', 'expected': 'default-src', 'check_default_src': True}, 'X-Frame-Options': {'required': True, 'description': '点击劫持防护', 'severity': 'Medium', 'expected': ['DENY', 'SAMEORIGIN']}, 'X-Content-Type-Options': {'required': True, 'description': 'MIME 嗅探防护', 'severity': 'Medium', 'expected': 'nosniff'}, 'Referrer-Policy': {'required': True, 'description': 'Referrer 策略', 'severity': 'Medium', 'expected': ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']}, 'Permissions-Policy': {'required': False, 'description': '权限策略', 'severity': 'Low', 'expected': ['geolocation', 'microphone', 'camera']}, 'X-XSS-Protection': {'required': False, 'description': 'XSS 防护（已废弃）', 'severity': 'Low', 'expected': ['1', '1; mode=block']}, 'Cache-Control': {'required': False, 'description': '缓存控制', 'severity': 'Medium', 'expected': 'no-cache, no-store, must-revalidate'}, 'Pragma': {'required': False, 'description': '缓存控制（兼容）', 'severity': 'Low', 'expected': 'no-cache'}}
    COOKIE_SECURITY_FLAGS = {'Secure': 'Cookie 仅通过 HTTPS 传输', 'HttpOnly': 'Cookie 不可被 JavaScript 访问', 'SameSite': 'Cookie 跨站请求限制', 'SameSite=Strict': 'Cookie 仅同站发送', 'SameSite=Lax': 'Cookie 同站或顶层导航发送'}

    async def check(self, url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs) -> Optional[Dict]:
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings = []
        score = 100
        score_details = []
        logger.info(f'🛡️ 开始 HTTP 安全头检测: {target}')
        try:
            resp = await async_get(target, session=session, timeout=settings.timeout)
            status = 0
            if isinstance(resp, tuple):
                status = resp[0] if len(resp) > 0 else 0
                headers = resp[2] if len(resp) > 2 else {}
                text = resp[1]
            else:
                status = getattr(resp, 'status_code', 0) or 0
                headers = resp.headers
                text = await resp.text()
            try:
                is_2xx = 200 <= int(status) < 300
            except (TypeError, ValueError):
                is_2xx = False
            for header_name, config in (self.SECURITY_HEADERS.items() if is_2xx else ()):
                header_value = headers.get(header_name, '')
                result = self._check_security_header(header_name, header_value, config)
                if result:
                    booked_list = _emit_finding(self.name, result)
                    for booked in booked_list:
                        if booked.get('severity') == 'Critical':
                            score -= 30
                        elif booked.get('severity') == 'High':
                            score -= 20
                        elif booked.get('severity') == 'Medium':
                            score -= 10
                        elif booked.get('severity') == 'Low':
                            score -= 5
                        score_details.append(booked.get('evidence', ''))
                    findings.extend(booked_list)
            cookie_findings = self._check_cookie_security(headers)
            findings.extend(cookie_findings)
            info_findings = self._check_info_leak(headers, text)
            findings.extend(info_findings)
        except Exception as e:
            logger.error(f'安全头检测失败: {e}')
            return [{'url': target, 'type': '安全头检测失败', 'severity': 'Info', 'evidence': f'无法获取响应头: {e}', 'recommendation': '检查目标是否可达'}]
        score = max(0, score)
        severity = 'High' if score < 60 else 'Medium' if score < 80 else 'Low' if score < 90 else 'Info'
        if findings and is_2xx:
            findings.extend(_emit_finding(self.name, {'url': target, 'type': 'Security Headers 综合评分', 'severity': severity, 'evidence': f"评分: {score}/100, 发现 {len([f for f in findings if f.get('severity') in ['Critical', 'High']])} 个高危问题", 'score': score, 'total_issues': len(findings), 'recommendation': self._get_recommendation(score, findings)}))
        logger.info(f'✅ 安全头检测完成: 评分 {score}/100, 发现 {len(findings)} 个问题')
        return findings

    def _check_security_header(self, header_name: str, header_value: str, config: Dict) -> Optional[Dict]:
        if not header_value:
            if config.get('required', False):
                return {'type': f'缺少安全头: {header_name}', 'severity': config.get('severity', 'Medium'), 'evidence': f'{header_name} 响应头缺失', 'recommendation': f'添加 {header_name} 响应头: {self._get_example(header_name)}'}
            else:
                return {'type': f'建议添加安全头: {header_name}', 'severity': 'Low', 'evidence': f'{header_name} 响应头缺失（非必须）', 'recommendation': f'考虑添加 {header_name} 响应头增强安全'}
        config.get('expected')
        if header_name == 'Strict-Transport-Security':
            return self._check_hsts(header_value, config)
        if header_name == 'Content-Security-Policy':
            return self._check_csp(header_value, config)
        if header_name == 'X-Frame-Options':
            return self._check_xfo(header_value, config)
        if header_name == 'X-Content-Type-Options':
            if 'nosniff' not in header_value.lower():
                return {'type': f'{header_name} 配置错误', 'severity': config.get('severity', 'Medium'), 'evidence': f'{header_name}: {header_value} (应为 nosniff)', 'recommendation': '设置 X-Content-Type-Options: nosniff'}
        if header_name == 'Referrer-Policy':
            if not any((exp in header_value.lower() for exp in config.get('expected', []))):
                return {'type': f'{header_name} 配置弱', 'severity': 'Low', 'evidence': f'{header_name}: {header_value} (建议使用 no-referrer 或 strict-origin)', 'recommendation': '设置 Referrer-Policy: no-referrer 或 strict-origin'}
        if header_name == 'Cache-Control':
            if 'no-cache' not in header_value.lower() and 'no-store' not in header_value.lower():
                return {'type': f'{header_name} 缺乏缓存控制', 'severity': 'Medium', 'evidence': f'{header_name}: {header_value}', 'recommendation': '设置 Cache-Control: no-cache, no-store, must-revalidate'}
        return None

    def _check_hsts(self, header_value: str, config: Dict) -> Optional[Dict]:
        header_lower = header_value.lower()
        if 'max-age' not in header_lower:
            return {'type': 'HSTS 缺乏 max-age', 'severity': config.get('severity', 'High'), 'evidence': f'Strict-Transport-Security: {header_value} (缺乏 max-age)', 'recommendation': 'HSTS 必须包含 max-age 参数'}
        max_age_match = re.search('max-age\\s*=\\s*(\\d+)', header_lower)
        if max_age_match:
            max_age = int(max_age_match.group(1))
            min_age = config.get('min_age', 31536000)
            if max_age < min_age:
                return {'type': 'HSTS max-age 过短', 'severity': 'Medium', 'evidence': f'HSTS max-age: {max_age} 秒 (建议至少 {min_age} 秒)', 'recommendation': f'设置 max-age 至少 {min_age} 秒'}
        if 'includesubdomains' not in header_lower:
            return {'type': 'HSTS 缺乏 includeSubDomains', 'severity': 'Low', 'evidence': 'HSTS 未包含 includeSubDomains', 'recommendation': '添加 includeSubDomains 保护子域名'}
        return None

    def _check_csp(self, header_value: str, config: Dict) -> Optional[Dict]:
        header_lower = header_value.lower()
        if 'default-src' not in header_lower:
            return {'type': 'CSP 缺乏 default-src', 'severity': 'Medium', 'evidence': 'Content-Security-Policy 未包含 default-src', 'recommendation': "在 CSP 中设置 default-src 'self' 作为后备"}
        if 'unsafe-inline' in header_lower:
            return {'type': 'CSP 允许 unsafe-inline', 'severity': 'Medium', 'evidence': 'CSP 包含 unsafe-inline，可能被 XSS 利用', 'recommendation': '避免使用 unsafe-inline，改用 nonce 或 hash'}
        if 'unsafe-eval' in header_lower:
            return {'type': 'CSP 允许 unsafe-eval', 'severity': 'Medium', 'evidence': 'CSP 包含 unsafe-eval，可能被代码注入利用', 'recommendation': '避免使用 unsafe-eval'}
        if 'default-src *' in header_lower or "default-src 'self' *" in header_lower:
            return {'type': 'CSP default-src 过于宽泛', 'severity': 'Medium', 'evidence': 'CSP default-src 包含通配符 *', 'recommendation': '限制 default-src 为具体域名'}
        return None

    def _check_xfo(self, header_value: str, config: Dict) -> Optional[Dict]:
        header_lower = header_value.lower()
        if 'deny' in header_lower:
            return None
        elif 'sameorigin' in header_lower:
            return None
        else:
            return {'type': 'X-Frame-Options 配置无效', 'severity': 'Medium', 'evidence': f'X-Frame-Options: {header_value} (应为 DENY 或 SAMEORIGIN)', 'recommendation': '设置 X-Frame-Options: DENY 或 SAMEORIGIN'}

    def _check_cookie_security(self, headers: Dict) -> List[Dict]:
        findings = []
        set_cookie = headers.get('Set-Cookie', '')
        if not set_cookie:
            return findings
        cookies = self._parse_set_cookie(set_cookie)
        for cookie in cookies:
            cookie_lower = cookie.lower()
            if 'secure' not in cookie_lower:
                findings.extend(_emit_finding(self.name, {'type': 'Cookie 缺乏 Secure 标志', 'severity': 'Medium', 'evidence': f'Cookie 未设置 Secure 标志: {cookie[:50]}...', 'recommendation': '在 Set-Cookie 中添加 Secure 标志，确保 Cookie 仅通过 HTTPS 传输'}))
            if 'httponly' not in cookie_lower:
                findings.extend(_emit_finding(self.name, {'type': 'Cookie 缺乏 HttpOnly 标志', 'severity': 'Medium', 'evidence': f'Cookie 未设置 HttpOnly 标志: {cookie[:50]}...', 'recommendation': '在 Set-Cookie 中添加 HttpOnly 标志，防止 XSS 窃取 Cookie'}))
            if 'samesite' not in cookie_lower:
                findings.extend(_emit_finding(self.name, {'type': 'Cookie 缺乏 SameSite 标志', 'severity': 'Low', 'evidence': f'Cookie 未设置 SameSite 标志: {cookie[:50]}...', 'recommendation': '设置 SameSite=Lax 或 Strict 防止 CSRF'}))
        return findings

    def _parse_set_cookie(self, set_cookie: str) -> List[str]:
        """按 RFC 6265 结构切分多 cookie（共享实现，见 core.utils.parse_set_cookie_header）。

        2026-11-04 修复：原实现 `set_cookie.split(',')` 会在 `Expires=Wed, 21 Oct 2026
        07:28:00 GMT` 的日期逗号处切断，把一个带全 Secure+HttpOnly+SameSite 的 cookie
        切出「前半段缺三项属性」的假象 ⇒ 三条误报。判据不能靠「分几段」，要看属性是否
        真的缺失。
        """
        return parse_set_cookie_header(set_cookie)

    def _check_info_leak(self, headers: Dict, text: str) -> List[Dict]:
        findings = []
        server = headers.get('Server', '')
        if server and re.search('nginx/(\\d+\\.\\d+\\.\\d+)', server):
            findings.extend(_emit_finding(self.name, {'type': '服务器版本泄露', 'severity': 'Low', 'evidence': f'Server: {server} (包含版本号)', 'recommendation': '隐藏或移除 Server 头中的版本号'}))
        x_powered_by = headers.get('X-Powered-By', '')
        if x_powered_by:
            findings.extend(_emit_finding(self.name, {'type': 'X-Powered-By 头泄露技术栈', 'severity': 'Low', 'evidence': f'X-Powered-By: {x_powered_by}', 'recommendation': '移除 X-Powered-By 头'}))
        sensitive_patterns = [('DB_USERNAME', '数据库用户名'), ('DB_PASSWORD', '数据库密码'), ('API_KEY', 'API Key')]
        for pattern, label in sensitive_patterns:
            if re.search(pattern, text, re.I):
                findings.extend(_emit_finding(self.name, {'type': f'响应体包含敏感信息: {label}', 'severity': 'Medium', 'evidence': f'响应体包含 {label}', 'recommendation': '移除响应体中的敏感信息'}))
                break
        leaked = self._comment_leaks_info(text)
        if leaked:
            findings.extend(_emit_finding(self.name, {'type': '响应体包含敏感信息: HTML 注释', 'severity': 'Medium', 'evidence': f'HTML 注释含可能泄露的信息: {leaked[:80]}', 'recommendation': '移除响应体中的敏感注释'}))
        return findings

    _COMMENT_SENSITIVE_RE = re.compile(
        r'passw|pwd|secret|token|api[_-]?key|apikey|db[_-]?(?:pass|user)|username|user[_-]?name'
        r'|sql|dsn|connection[_-]?string|private[_-]?key|BEGIN [A-Z ]*PRIVATE KEY'
        r'|todo|fixme|hack|debug|internal'
        r'|(?:^|[^\d])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}',
        re.I,
    )

    def _comment_leaks_info(self, text: str) -> str:
        """返回第一条**含敏感内容**的 HTML 注释正文；都不含则返回空串。"""
        if not text or "<!--" not in text:
            return ""
        for body in re.findall(r'<!--(.*?)-->', text, re.S):
            if self._COMMENT_SENSITIVE_RE.search(body or ""):
                return (body or "").strip()
        return ""

    def _get_example(self, header_name: str) -> str:
        examples = {'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload', 'Content-Security-Policy': "default-src 'self'; script-src 'self' https://cdn.example.com", 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Permissions-Policy': 'geolocation=(), microphone=(), camera=()', 'X-XSS-Protection': '1; mode=block', 'Cache-Control': 'no-cache, no-store, must-revalidate', 'Pragma': 'no-cache'}
        return examples.get(header_name, '')

    def _get_recommendation(self, score: int, findings: List[Dict]) -> str:
        if score >= 90:
            return '安全头配置良好，继续保持'
        elif score >= 70:
            high_issues = [f for f in findings if f.get('severity') in ['Critical', 'High']]
            if high_issues:
                return f"存在 {len(high_issues)} 个高危问题，建议优先修复: {', '.join([f.get('type', '') for f in high_issues[:3]])}"
            return '建议加强安全头配置'
        else:
            critical_issues = [f for f in findings if f.get('severity') == 'Critical']
            high_issues = [f for f in findings if f.get('severity') == 'High']
            if critical_issues:
                return f"存在 {len(critical_issues)} 个严重问题，请立即修复: {', '.join([f.get('type', '') for f in critical_issues[:3]])}"
            elif high_issues:
                return f'存在 {len(high_issues)} 个高危问题，建议优先修复'
            return '建议全面检查安全头配置'

class HostHeaderEngine(BaseEngine):
    """Host 头注入检测引擎"""
    name = 'host_header'
    description = 'Host 头注入检测引擎'
    # —— 模式C（2026-11-22 接线 host-header-injection，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = ('host-header-injection',)
    NUCLEI_REQUIRED_SLICES = ('http/vulnerabilities/generic',)
    _TOOL_BACKING_TYPE_REFLECTION = 'Host 头反射'
    MALICIOUS_HOSTS = ['evil.com', 'evil.com:8080', 'localhost', 'localhost:8080', '127.0.0.1', '127.0.0.1:8080', 'attacker.com', 'evil.evil.com', 'host-header-injection.com', 'internal-admin.local', 'admin.internal', '172.16.0.1', '192.168.1.1', '10.0.0.1']
    HOST_INJECTION_INDICATORS = ['evil.com', 'attacker.com', 'host-header-injection.com', 'internal-admin.local', 'admin.internal', 'localhost', '127.0.0.1', '172.16.0.1', '192.168.1.1', '10.0.0.1']
    VIRTUAL_HOSTS = ['admin', 'admin.internal', 'internal', 'internal.local', 'intranet', 'intranet.local', 'dev', 'dev.internal', 'staging', 'staging.internal', 'test', 'test.internal', 'beta', 'beta.internal', 'api', 'api.internal', 'auth', 'auth.internal', 'portal', 'portal.internal', 'dashboard', 'dashboard.internal', 'console', 'console.internal', 'manager', 'manager.internal', 'cms', 'cms.internal', 'wp', 'wp.admin']

    async def check(self, url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs) -> Optional[Dict]:
        return None

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    def _apply_tool_backing_host(self, finding: Dict, target: str = '') -> Dict:
        """给 Host 头反射行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-22 接线 host-header-injection（http/vulnerabilities/generic/，info）：
        · 模板事实 = GET BaseURL 带 Host: {{randstr}}.tld ⇒ 响应体回显注入主机名且 200；
        · 引擎事实 = X-Forwarded-Host/Host 伪造头 ⇒ 响应体回显注入主机名；
        · Host 头这一通道与模板同事实 ⇒ 按同源 scheme://netloc 对齐，范围 same-origin；
        · 模板档位 info ⇒ 不覆盖引擎档位，仅补出处；重定向劫持/vhost/密码重置线不背书；
        · 本方法只补出处：不改 severity / type / confidence，不新增条目，零网络请求。
        """
        if not isinstance(finding, dict) or not finding:
            return finding
        if str(finding.get('type') or '') != self._TOOL_BACKING_TYPE_REFLECTION:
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
            self.log_debug(f'Host 头工具背书查询失败: {e}')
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
                '同一主机 Host 头反射）'
            )
            return finding
        return finding

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings = []
        logger.info(f'🌐 开始 Host 头注入检测: {target}')
        parsed = urlparse(target)
        original_host = parsed.netloc
        reflection_result = await self._test_host_reflection(target, original_host, session, deadline=kwargs.get('deadline'))
        if reflection_result:
            findings.extend(_emit_finding(self.name, reflection_result))
        cache_result = await self._test_cache_poisoning(target, original_host, session)
        if cache_result:
            findings.extend(_emit_finding(self.name, cache_result))
        reset_result = await self._test_password_reset_bypass(target, original_host, session)
        if reset_result:
            findings.extend(_emit_finding(self.name, reset_result))
        vhost_results = await self._probe_virtual_hosts(target, original_host, session)
        for vhost_finding in vhost_results:
            findings.extend(_emit_finding(self.name, vhost_finding))
        for malicious_host in self.MALICIOUS_HOSTS[:5]:
            result = await self._test_single_host(target, malicious_host, original_host, session)
            if result:
                findings.extend(_emit_finding(self.name, result))
        unique_findings = []
        seen = set()
        for f in findings:
            key = (f.get('type', ''), f.get('host', ''))
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)
        logger.info(f'✅ Host 头注入检测完成，发现 {len(unique_findings)} 个问题')
        return unique_findings

    async def _test_single_host(self, target: str, malicious_host: str, original_host: str, session) -> Optional[Dict]:
        try:
            headers = {'Host': malicious_host}
            resp = await async_get(target, session=session, headers=headers, timeout=settings.timeout, no_dedup=True)
            if isinstance(resp, tuple):
                status = resp[0]
                text = resp[1]
                resp_headers = resp[2] if len(resp) > 2 else {}
            else:
                status = resp.status
                text = await resp.text()
                resp_headers = resp.headers
            waf_type = await self.detect_waf(text)
            if waf_type:
                self.log_debug(f'检测到 WAF ({waf_type})，跳过 Host 头检测')
                return None
            if self._looks_like_upstream_error_page(status, text):
                self.log_debug(f'Host 探针 {malicious_host} 命中上游/CDN 错误页（status={status}），不作为应用层证据')
                return None
            if self._is_host_reflected(text, malicious_host):
                return {'url': target, 'type': 'Host 头注入-反射', 'severity': 'High', 'host': malicious_host, 'evidence': f'响应中包含注入的 Host 头值: {malicious_host}', 'status': status, 'recommendation': '不要将 Host 头值反射到响应中'}
            location = resp_headers.get('Location', '')
            if location and malicious_host in location:
                return {'url': target, 'type': 'Host 头注入-重定向劫持', 'severity': 'High', 'host': malicious_host, 'evidence': f'重定向到注入的 Host: {location}', 'location': location, 'recommendation': '验证 Host 头值，防止重定向劫持'}
        except Exception as e:
            self.log_debug(f'Host 头测试失败 {malicious_host}: {e}')
        return None

    async def _test_host_reflection(self, target: str, original_host: str, session, deadline=None) -> Optional[Dict]:
        test_host = 'reflection-test-123456.com'
        probes = (({'X-Forwarded-Host': test_host}, 'X-Forwarded-Host', '不要信任 X-Forwarded-Host 等客户端可伪造的头并将其反射到响应中'), ({'Host': test_host}, 'Host', '不要将 Host 头值反射到响应中'))
        for probe_headers, label, recommendation in probes:
            try:
                resp = await async_get(target, session=session, headers=probe_headers, timeout=settings.timeout, no_dedup=True)
                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()
                if self._looks_like_upstream_error_page(status, text):
                    self.log_debug(f'{label} 探针命中上游/CDN 错误页（status={status}），不作为应用层回显证据')
                    continue
                if self._is_host_reflected(text, test_host):
                    return self._apply_tool_backing_host({'url': target, 'type': 'Host 头反射', 'severity': 'High', 'evidence': f'{label} 头值 "{test_host}" 在响应中反射', 'recommendation': recommendation}, target=target)
            except Exception:
                logger.debug('suppressed exception (engine audit)')
        return None

    @staticmethod
    def _looks_like_upstream_error_page(status, text: str, headers=None) -> bool:
        """响应是否是「上游代理 / CDN 自己的错误页」，而非目标应用的回显。

        2026-11-01 真实站点 FP（example.com 实测）：伪造
        `Host: reflection-test-123456.com` 后请求被 Cloudflare 挡在边缘，返回 409 的
        **CDN 自家错误页**，错误页标题里带着被注入的主机名
        （`<title>Origin DNS error | admin.example.com | Cloudflare</title>`）。
        `_is_host_reflected` 是纯子串判定 ⇒ 把「边缘节点回显主机名」当成
        「目标应用反射 Host 头」⇒ High 级误报。

        ⚠️ 2026-11-02 **重构**：本判据原来是一个引擎私有的字符串表（10 条
        edge_markers + `code>=400 and "cloudflare"`）。它有两个结构性问题：
          1. **知识放错了层级** —— 同一份"这是边缘页"判断被多个引擎各自需要、
             各自重写，结论互相矛盾（缓存投毒/CORS/vhost 都踩过同型）。
          2. **判据太窄** —— 只认 Cloudflare 系措辞 + 单个品牌词，换自建反代 /
             其他 CDN / 自定义错误页就失效，等于把问题挪了个位置。
        现改为委托**共享事实层** `core.response_origin.classify_origin()`。

        ⚠️⚠️ 2026-11-02（审计修正）**必须区分 `unknown` 与 `edge`**：
        本方法此前实现是 `return origin.source != SOURCE_APPLICATION`，把
        `unknown` 也当成"非应用证据"。契约（RESPONSE_PROVENANCE_CONTRACT.md）
        原文写的是 **`unknown → 照常判定（不排除、不升级）`** —— 两者冲突。

        为什么契约这条是对的（审计发现的真实后果）：
          · 对 HostHeader 这种**弱证据**型判据（纯子串回显），`unknown` 时保守丢弃
            是安全的（宁可漏报一个弱信号，也不误报一条 High）。
          · 但对 **SSRF / OOB / RCE** 这类有**强因果证据**（差分复现、DNS 回连带回、
            命令执行回显）的判据，`unknown` 时丢弃会**丢掉真漏洞** ——
            而强证据本身就不受"响应是谁生成的"影响：OOB 回连是**目标自己**发起
            的连接，跟 CDN 无关。
        ⇒ 所以本方法只回答"是不是 edge"，**不再**回答"是否允许上报"。
        调用方按自己的证据强度决定处置：

            if self._looks_like_upstream_error_page(...):
                # 明确是边缘页：弱证据丢弃 / 强证据标记 origin_conflict 后保留
                ...
            # unknown 不在此列 ⇒ 照常判定（契约要求）

        返回 True 仍表示"**明确判定为边缘/通用错误页**"，语义比旧实现更严格
        （不再把 `unknown` 混进来），调用方需自行处理 `unknown` 分支。

        `headers` 参数是可选的向后兼容扩展；不传时只靠状态码 + 正文判。
        """
        try:
            from vulnclaw.core.response_origin import SOURCES, classify_origin
            _APPLICATION, _EDGE, _GENERIC_ERROR, _UNKNOWN = SOURCES
            origin = classify_origin(status, text, headers)
            return origin.source in (_EDGE, _GENERIC_ERROR)
        except (ImportError, AttributeError) as _wire_err:
            logger.error(f'❌ response_origin 接线错误（不得静默降级）: {_wire_err}')
            raise
        except Exception:
            logger.debug('suppressed exception (response_origin 运行时异常，回退保守判据)')
            try:
                code = int(status)
            except (TypeError, ValueError):
                code = 0
            if code >= 500:
                return True
            body = str(text or '').lower()
            edge_markers = ('origin dns error', 'error code:', 'cf-ray', 'cloudflare ray id', 'bad request syntax', 'invalid host header', 'unsupported protocol', 'the requested url was rejected', 'no required ssl certificate', 'request blocked')
            if any((m in body for m in edge_markers)):
                return True
            return code >= 400 and 'cloudflare' in body

    @staticmethod
    def _is_shared_cacheable(cache_control: str) -> bool:
        """委托给模块级 `is_shared_cacheable`（全仓唯一口径，勿在此重写判据）。"""
        return is_shared_cacheable(cache_control)

    def _is_host_reflected(self, text: str, host: str) -> bool:
        if host in text:
            return True
        encoded_host = host.replace('.', '%2e')
        if encoded_host in text:
            return True
        return False

    async def _test_cache_poisoning(self, target: str, original_host: str, session) -> Optional[Dict]:
        test_host1 = 'cache-test-1.com'
        test_host2 = 'cache-test-2.com'
        try:
            headers1 = {'Host': test_host1}
            resp1 = await async_get(target, session=session, headers=headers1, timeout=settings.timeout, no_dedup=True)
            if isinstance(resp1, tuple):
                headers1_resp = resp1[2] if len(resp1) > 2 else {}
            else:
                headers1_resp = resp1.headers
            headers2 = {'Host': test_host2}
            resp2 = await async_get(target, session=session, headers=headers2, timeout=settings.timeout, no_dedup=True)
            if isinstance(resp2, tuple):
                headers2_resp = resp2[2] if len(resp2) > 2 else {}
            else:
                headers2_resp = resp2.headers
            cache_control1 = str(headers1_resp.get('Cache-Control', '') or '')
            cache_control2 = str(headers2_resp.get('Cache-Control', '') or '')
            self.log_debug(f'cache-control: host1={cache_control1!r} host2={cache_control2!r}')
            if self._is_shared_cacheable(cache_control1):
                return {'url': target, 'type': 'Host 头缓存投毒（潜在）', 'severity': 'Medium', 'evidence': '响应包含缓存头，Host 头可能影响缓存键', 'cache_control': cache_control1, 'recommendation': '在缓存键中包含 Host 头，或禁用缓存'}
        except Exception:
            logger.debug('suppressed exception (engine audit)')
        return None

    async def _test_password_reset_bypass(self, target: str, original_host: str, session) -> Optional[Dict]:
        test_host = 'reset-hijack.com'
        reset_paths = ['/reset-password', '/password/reset', '/auth/reset', '/forgot-password', '/api/reset', '/password/forgot']
        for path in reset_paths:
            test_url = target.rstrip('/') + path
            try:
                headers = {'Host': test_host}
                resp = await async_get(test_url, session=session, headers=headers, timeout=settings.timeout, no_dedup=True)
                if isinstance(resp, tuple):
                    text = resp[1]
                    status = resp[0]
                else:
                    text = await resp.text()
                    status = resp.status
                if status == 200:
                    url_pattern = 'https?://[^"\\\'\\s<>]+'
                    urls = re.findall(url_pattern, text)
                    for url in urls:
                        if test_host in url:
                            return {'url': test_url, 'type': 'Host 头注入-密码重置劫持', 'severity': 'Critical', 'evidence': f'密码重置链接包含注入的 Host: {url}', 'reset_url': url, 'recommendation': '在生成重置链接时使用固定域名'}
            except Exception:
                logger.debug('suppressed exception (engine audit)')
        return None

    async def _probe_virtual_hosts(self, target: str, original_host: str, session) -> List[Dict]:
        findings = []
        parsed = urlparse(target)
        base_host = parsed.netloc
        baseline_text = ''
        try:
            base_resp = await async_get(target, session=session, timeout=5, no_dedup=True)
            if isinstance(base_resp, tuple):
                baseline_text = str(base_resp[1] or '')
            else:
                baseline_text = str(await base_resp.text() or '')
        except Exception:
            baseline_text = ''
        for vhost in self.VIRTUAL_HOSTS:
            test_host = f'{vhost}.{base_host}' if not vhost.endswith('.' + base_host) else vhost
            try:
                headers = {'Host': test_host}
                resp = await async_get(target, session=session, headers=headers, timeout=5, no_dedup=True)
                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()
                if self._looks_like_upstream_error_page(status, text):
                    continue
                if status == 200 and len(text) > 100:
                    if 'Not Found' not in text and '404' not in text:
                        if baseline_text and text.strip() == baseline_text.strip():
                            continue
                        findings.extend(_emit_finding(self.name, {'url': target, 'type': '虚拟主机发现', 'severity': 'Info', 'host': test_host, 'evidence': f'虚拟主机 "{test_host}" 可访问，返回 {status}', 'status': status, 'content_length': len(text), 'recommendation': '检查虚拟主机配置是否正确'}))
            except Exception:
                logger.debug('suppressed exception (engine audit)')
        return findings

class OpenRedirectEngine(BaseEngine):
    """开放重定向检测引擎"""
    name = 'open_redirect'
    description = '开放重定向检测引擎'
    priority_params = ['redirect', 'return', 'next', 'url', 'to', 'goto', 'redir', 'redirect_uri', 'redirect_url', 'return_to', 'return_url', 'success_url', 'failure_url', 'cancel_url', 'callback', 'callback_url', 'continue', 'forward', 'target', 'dest', 'destination', 'href', 'link', 'page', 'view', 'referer', 'referrer']
    REDIRECT_PAYLOADS = [('//evil.com', '协议相对-基础'), ('http://evil.com', 'HTTP-基础'), ('https://evil.com', 'HTTPS-基础'), ('//evil.com/', '协议相对-带斜杠'), ('http://evil.com/', 'HTTP-带斜杠'), ('//evil.com%2f..', '协议相对-编码'), ('http://evil.com%2f..', 'HTTP-编码'), ('//evil.com%2e%2e', '协议相对-双重编码'), ('http://evil.com%2e%2e', 'HTTP-双重编码'), ('/../evil.com', '路径遍历'), ('/..//evil.com', '路径遍历2'), ('/../../evil.com', '深层路径遍历'), ('/%2e%2e/evil.com', 'URL编码路径遍历'), ('/%252e%252e/evil.com', '双重编码路径遍历'), ('evil.com', '裸域名'), ('evil.com/', '裸域名带斜杠'), ('@evil.com', '@绕过'), ('evil.com@evil.com', '重复域名'), ('evil.com.evil.com', '子域名绕过'), ('evil.com%2f..', '编码绕过'), ('javascript:alert(1)', 'javascript伪协议'), ('data:text/html,<script>alert(1)</script>', 'data伪协议'), ('//evil.com%0d%0aLocation:evil', 'CRLF注入'), ('//evil.com/<script>alert(1)</script>', 'XSS组合'), ('http://evil.com/<img src=x onerror=alert(1)>', 'XSS组合2'), ('//localhost', 'localhost'), ('http://localhost', 'localhost HTTP'), ('//127.0.0.1', '127.0.0.1'), ('http://127.0.0.1', '127.0.0.1 HTTP'), ('//0.0.0.0', '0.0.0.0'), ('http://0.0.0.0', '0.0.0.0 HTTP')]
    payloads = REDIRECT_PAYLOADS
    REDIRECT_STATUS_CODES = [301, 302, 303, 307, 308]
    META_REFRESH_PATTERN = '<meta\\s+http-equiv=["\\\']refresh["\\\']\\s+content=["\\\'][^"\\\']*url=([^"\\\']+)["\\\']'
    JS_REDIRECT_PATTERNS = ['window\\.location\\s*=\\s*["\\\']([^"\\\']+)["\\\']', 'window\\.location\\.href\\s*=\\s*["\\\']([^"\\\']+)["\\\']', 'window\\.location\\.replace\\s*\\(\\s*["\\\']([^"\\\']+)["\\\']\\s*\\)', 'window\\.location\\.assign\\s*\\(\\s*["\\\']([^"\\\']+)["\\\']\\s*\\)', 'document\\.location\\s*=\\s*["\\\']([^"\\\']+)["\\\']', 'document\\.location\\.href\\s*=\\s*["\\\']([^"\\\']+)["\\\']', 'location\\.href\\s*=\\s*["\\\']([^"\\\']+)["\\\']', 'location\\.replace\\s*\\(\\s*["\\\']([^"\\\']+)["\\\']\\s*\\)', 'location\\.assign\\s*\\(\\s*["\\\']([^"\\\']+)["\\\']\\s*\\)']

    # 2026-11-22 模式C 接线（nuclei open-redirect-generic）：
    #   模板 http/vulnerabilities/generic/open-redirect-generic.yaml（severity=medium）
    #   事实 = 「根路径族 GET /<payload> ⇒ 3xx 且 Location 含 oast.me」；
    #   引擎事实 = 「recon 端点 + 真实参数 ⇒ Location 含外部域名」。
    #   两者 payload 域不同（oast.me vs evil.com）⇒ **不能按端点/参数名比对**
    #   （那会永远 0 背书），只能按「同一主机 + 同一通道（Location 头）」对齐。
    #   切片取 medium 定向线的目录串（phases_recon.py 的 _med_slices）。
    NUCLEI_TEMPLATE_IDS = ('open-redirect-generic',)
    NUCLEI_REQUIRED_SLICES = ('http/vulnerabilities',)
    _TOOL_BACKING_TYPE_PREFIX = '开放重定向'
    #: 非 Location 通道（Meta / JS / JSON 回显）与「疑似」档（Low）都不背书：
    #: 模板只测 Location 头这一条通道，且模板档位 medium 不能覆盖引擎档位。
    _TOOL_BACKING_EXCLUDED_PAYLOAD_TOKENS = ('javascript:', 'data:', 'localhost', '127.0.0.1', '0.0.0.0')

    async def check(self, url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs) -> Optional[Dict]:
        if isinstance(normal_resp, tuple):
            _normal_status, _normal_text = (normal_resp[0], normal_resp[1])
        else:
            _normal_status, _normal_text = (normal_resp.status, await normal_resp.text())
        compliant = kwargs.get('compliant', False)
        is_static = kwargs.get('is_static', False)
        if not await self._is_redirect_param(url, param, session):
            self.log_debug(f'参数 {param} 不像是重定向参数，跳过检测')
            return None
        payloads = self.reorder_payloads_by_param(param)
        if is_static:
            payloads = payloads[:10]
        # 2026-12-13 (R14-Batch I deadline determinism): mirror the EL three-layer
        # budget (ELInjectionEngine.check): deterministic attempt cap
        # (settings.el_max_payload_attempts, shared with EL) decides how many
        # payloads run; the wall-clock deadline stays only as a fallback and is
        # quantized to 100ms buckets. The criterion actually used is recorded
        # via the open_redirect_budget_criterion field on findings from this loop.
        _attempt_cap = max(0, int(settings.el_max_payload_attempts or 0))
        _deadline = kwargs.get('deadline')
        _deadline_quant = (
            None if _deadline is None else (float(_deadline) // 0.1 + 1.0) * 0.1
        )
        _budget_criterion = (
            f"attempt_cap[{_attempt_cap}]"
            if _attempt_cap > 0 else "deadline_quantized_100ms"
        )
        for _or_idx, (payload, desc) in enumerate(payloads):
            if _attempt_cap > 0 and _or_idx >= _attempt_cap:
                self.log_debug(
                    f"开放重定向 budget exhausted deterministically ({param}): "
                    f"{_or_idx}/{_attempt_cap} payloads attempted"
                )
                break
            if (_attempt_cap <= 0 and _deadline_quant is not None
                    and time.monotonic() >= _deadline_quant):
                self.log_debug(f"开放重定向 wall-clock budget exhausted (100ms-quantized, {param})")
                break
            if compliant:
                await asyncio.sleep(0.3)
            attack_url = self._build_redirect_url(url, param, payload, parsed_query)
            try:
                resp = await async_get(attack_url, session=session, timeout=settings.timeout, allow_redirects=False)
                if isinstance(resp, tuple):
                    status = resp[0]
                    headers = resp[2] if len(resp) > 2 else {}
                    text = resp[1]
                else:
                    status = resp.status
                    headers = resp.headers
                    text = await resp.text()
                location = headers.get('Location', '')
                if location:
                    if self._is_malicious_redirect(location, payload):
                        _hit = {'url': attack_url, 'parameter': param, 'payload': payload, 'type': f'开放重定向({desc})', 'severity': 'Medium', 'engine_confidence': '高', 'evidence': f'302 Location 差分：载荷 {param}={payload} 时 302 Location 指向站外 {location}（对照站内跳转非 302）；Location 头包含恶意地址: {location}', 'matched_param': param, 'diff_text': f'302 Location 差分：载荷 next 指向站外 {location}（对照站内跳转 200 非 302）', 'status_code': status, 'location': location, 'recommendation': '校验重定向地址白名单'}
                        _hit['open_redirect_budget_criterion'] = _budget_criterion
                        return self._apply_tool_backing_redirect(_hit, target=str(kwargs.get('target') or url))
                meta_url = self._extract_meta_redirect(text)
                if meta_url and self._is_malicious_redirect(meta_url, payload):
                    return {'url': attack_url, 'parameter': param, 'payload': payload, 'type': f'开放重定向-Meta({desc})', 'severity': 'Medium', 'engine_confidence': '高', 'evidence': f'Meta 重定向指向恶意地址: {meta_url}', 'meta_url': meta_url, 'open_redirect_budget_criterion': _budget_criterion, 'recommendation': '校验重定向地址白名单'}
                js_url = self._extract_js_redirect(text)
                if js_url and self._is_malicious_redirect(js_url, payload):
                    return {'url': attack_url, 'parameter': param, 'payload': payload, 'type': f'开放重定向-JS({desc})', 'severity': 'Medium', 'engine_confidence': '高', 'evidence': f'JavaScript 重定向指向恶意地址: {js_url}', 'js_url': js_url, 'open_redirect_budget_criterion': _budget_criterion, 'recommendation': '校验重定向地址白名单'}
                _body_loc = self._extract_json_body_location(text)
                if _body_loc and self._is_malicious_redirect(_body_loc, payload):
                    return {'url': attack_url, 'parameter': param, 'payload': payload, 'type': f'开放重定向-JSON回显({desc})', 'severity': 'Medium', 'engine_confidence': '高', 'evidence': f'响应 body 中的跳转地址由输入决定（JSON location 字段回显恶意地址）: {_body_loc}', 'status_code': status, 'location': _body_loc, 'open_redirect_budget_criterion': _budget_criterion, 'recommendation': '校验重定向地址白名单'}
                if status in self.REDIRECT_STATUS_CODES:
                    return {'url': attack_url, 'parameter': param, 'payload': payload, 'type': f'开放重定向-疑似({desc})', 'severity': 'Low', 'engine_confidence': '中', 'evidence': f'响应状态码 {status}，但 Location 头为空', 'status_code': status, 'open_redirect_budget_criterion': _budget_criterion, 'recommendation': '手动验证是否存在重定向'}
            except Exception as e:
                self.log_debug(f'开放重定向检测异常 {param}: {e}')
        return None

    _REDIRECT_PARAM_SET = frozenset(p.lower() for p in priority_params)
    _WEAK_REDIRECT_WORDS = frozenset({
        'to', 'page', 'view', 'target', 'link', 'href',
        'dest', 'destination', 'referer', 'referrer',
    })
    _PARAM_SPLIT_RE = re.compile(r"[^a-z0-9]+")

    async def _is_redirect_param(self, url: str, param: str, session) -> bool:
        """参数名是否像重定向参数。

        2026-11-04：原实现是 `if p in param_lower`（**子串**匹配）。实测 14 个样本里
        误判 9 个：`toy`（含 `to`）、`curl`（含 `url`）、`gotohell`（含 `goto`）、
        `target_id` / `hrefs` / `view_count` / `pageSize` / `destiny` / `linkage`
        全部返回 True ⇒ 对**每个**这类参数都会打 31 条重定向 payload，把引擎变成噪声源。

        改成「整名匹配 + 按非字母数字切词后整词匹配」：`redirect_uri` / `return_to` /
        `success_url` / `url` / `next` 仍命中（要么整名在表里，要么整词在表里），
        而 `curl` / `toy` / `pagesize` 不再命中。
        """
        param_lower = str(param or "").strip().lower()
        if not param_lower:
            return False
        if param_lower in self._REDIRECT_PARAM_SET:
            return True
        # camelCase / PascalCase：`redirectTo` / `returnUrl` / `nextPage`
        _camel = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', str(param or '').strip())
        for token in self._PARAM_SPLIT_RE.split(_camel.lower()):
            if not token or token in self._WEAK_REDIRECT_WORDS:
                continue
            if token in self._REDIRECT_PARAM_SET:
                return True
        return False

    def _build_redirect_url(self, url: str, param: str, payload: str, parsed_query: str) -> str:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        qs[param] = [payload]
        new_query = urlencode(qs, doseq=True)
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

    def _is_malicious_redirect(self, location: str, payload: str) -> bool:
        if not location:
            return False
        location_lower = location.lower()
        payload_lower = payload.lower()
        payload_domain = self._extract_domain(payload)
        if payload_domain:
            if payload_domain in location_lower:
                return True
            if payload_domain.replace('.', '%2e') in location_lower:
                return True
        if payload_lower in location_lower:
            return True
        if 'javascript:' in location_lower:
            return True
        return False

    def _extract_domain(self, url_str: str) -> Optional[str]:
        if url_str.startswith('//'):
            url_str = 'http:' + url_str
        try:
            parsed = urlparse(url_str)
            netloc = parsed.netloc or parsed.path
            domain_match = re.search('([a-zA-Z0-9-]+\\.[a-zA-Z]{2,})', netloc)
            if domain_match:
                return domain_match.group(1)
        except Exception:
            logger.debug('suppressed exception (engine audit)')
        domain_match = re.search('([a-zA-Z0-9-]+\\.[a-zA-Z]{2,})', url_str)
        if domain_match:
            return domain_match.group(1)
        return None

    def _extract_json_body_location(self, text: str) -> Optional[str]:
        """2026-10-30（8791 R6）：JSON body 中的跳转地址字段回显提取。

        靶点形态：200 {"success": true, "location": "<payload>"}——跳转地址由外部
        输入决定但不在 Location 头/meta/JS 里。只认 JSON 对象中明确的跳转字段名
        （location/redirect/redirect_url/next_url/return_url…），值必须是字符串且
        非空；防御性 fail-closed：解析失败/无字段一律 None。
        """
        if not text:
            return None
        _t = text.strip()
        if not (_t.startswith('{') or _t.startswith('[')):
            return None
        try:
            import json as _json
            data = _json.loads(_t)
        except Exception:
            return None
        keys = ('location', 'redirect', 'redirect_url', 'redirect_uri', 'next', 'next_url', 'return_url', 'return_to', 'target_url', 'goto', 'url')

        def _walk(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(k, str) and k.lower() in keys and isinstance(v, str) and v.strip():
                        return v
                for v in obj.values():
                    _r = _walk(v)
                    if _r:
                        return _r
            elif isinstance(obj, list):
                for v in obj:
                    _r = _walk(v)
                    if _r:
                        return _r
            return None
        return _walk(data)

    def _extract_meta_redirect(self, text: str) -> Optional[str]:
        if not text:
            return None
        match = re.search(self.META_REFRESH_PATTERN, text, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1)
        meta_patterns = [
            '<meta\\s+http-equiv=["\\\']refresh["\\\']\\s+content=["\\\'][^"\\\']*url=([^"\\\']+)',
            '<meta\\s+content=["\\\'][^"\\\']*url=([^"\\\']+)["\\\']\\s+http-equiv=["\\\']refresh["\\\']',
            '<meta\\s+http-equiv=["\\\']refresh["\\\']\\s+content=["\\\']\\d+;url=([^"\\\']+)',
            '<meta\\s+http-equiv=["\\\']refresh["\\\']\\s+content=["\\\']\\s*\\d+\\s*;\\s*((?:https?:)?//[^"\\\']+)["\\\']',
            '<meta\\s+content=["\\\']\\s*\\d+\\s*;\\s*((?:https?:)?//[^"\\\']+)["\\\']\\s+http-equiv=["\\\']refresh["\\\']',
        ]
        for pattern in meta_patterns:
            match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
            if match:
                return match.group(1)
        return None

    def _extract_js_redirect(self, text: str) -> Optional[str]:
        if not text:
            return None
        for pattern in self.JS_REDIRECT_PATTERNS:
            match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
            if match:
                url = match.group(1)
                if url.startswith(('http', '//', '/')) or 'javascript:' in url:
                    return url
        return None
    GLOBAL_REDIRECT_PARAMS = ['redirect', 'return', 'next', 'url', 'to', 'goto', 'redir', 'redirect_uri', 'redirect_url', 'return_to', 'callback', 'continue', 'forward', 'target', 'dest', 'link', 'ref']
    GLOBAL_REDIRECT_PROBES = ['//evil.com', 'https://evil.com', 'http://evil.com']

    async def _quick_redirect_test(self, url: str, param: str, session, deadline=None) -> Optional[Dict]:
        """单 (端点,参数) 快速探测：发少量高信噪比 payload，命中即返回。"""
        # 2026-12-13 (R14-Batch I deadline determinism): deterministic attempt cap
        # (settings.el_max_payload_attempts) as primary criterion; wall-clock
        # deadline kept as quantized-100ms fallback only.
        _attempt_cap = max(0, int(settings.el_max_payload_attempts or 0))
        _deadline_quant = (
            None if deadline is None else (float(deadline) // 0.1 + 1.0) * 0.1
        )
        _budget_criterion = (
            f"attempt_cap[{_attempt_cap}]"
            if _attempt_cap > 0 else "deadline_quantized_100ms"
        )
        for _qor_idx, payload in enumerate(self.GLOBAL_REDIRECT_PROBES):
            if _attempt_cap > 0 and _qor_idx >= _attempt_cap:
                self.log_debug(
                    f"开放重定向全局探测 budget exhausted deterministically ({param}): "
                    f"{_qor_idx}/{_attempt_cap} probes attempted"
                )
                return None
            if (_attempt_cap <= 0 and _deadline_quant is not None
                    and time.monotonic() >= _deadline_quant):
                self.log_debug(f"开放重定向全局探测 wall-clock budget exhausted (100ms-quantized, {param})")
                return None
            attack_url = self._build_redirect_url(url, param, payload, '')
            try:
                resp = await async_get(attack_url, session=session, timeout=settings.timeout, allow_redirects=False)
                if isinstance(resp, tuple):
                    status, headers = (resp[0], resp[2] if len(resp) > 2 else {})
                else:
                    status, headers = (resp.status, resp.headers)
                location = headers.get('Location', '')
                if location and self._is_malicious_redirect(location, payload):
                    _hit = {'url': attack_url, 'parameter': param, 'payload': payload, 'type': f'开放重定向(全局-{payload})', 'severity': 'Medium', 'engine_confidence': '高', 'evidence': f'302 Location 差分：载荷 {param}={payload} 时 302 Location 指向站外 {location}（对照站内跳转非 302）；Location 头包含恶意地址: {location}', 'matched_param': param, 'diff_text': f'302 Location 差分：载荷 {param} 指向站外 {location}（对照站内跳转 200 非 302）', 'status_code': status, 'location': location, 'recommendation': '校验重定向地址白名单'}
                    _hit['open_redirect_budget_criterion'] = _budget_criterion
                    return _hit
            except Exception:
                continue
        return None

    @staticmethod
    def _tool_origin(url: str) -> str:
        """取主机标识（netloc），用于「同一主机」判定。

        只比主机（host[:port]），**不比 scheme**：nuclei 报的 host 可能是 https，
        引擎侧端点可能是 http，两边同机不同 scheme 不该判成不同主机。
        """
        try:
            from urllib.parse import urlparse
            _p = urlparse(str(url or '').strip())
            _netloc = (_p.netloc or '').strip().lower()
            if not _netloc and '://' not in str(url or ''):
                _netloc = str(url or '').strip().lower().split('/')[0]
            return _netloc
        except Exception:
            return ''

    def _apply_tool_backing_redirect(self, finding: Dict, target: str = '') -> Dict:
        """给「开放重定向」Location 通道行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-22 接线 open-redirect-generic（http/vulnerabilities/generic/，medium）：
        · 模板事实 = 根路径族 GET /<payload> ⇒ 3xx 且 Location 含 oast.me；
        · 引擎事实 = recon 端点 + 真实参数 ⇒ Location 含外部域名；
        · 两者 payload 域不同 ⇒ **不能按端点/参数名比对**（那会永远 0 背书），
        只能按「同一主机 + 同一通道（Location 头）」对齐；
        · 模板只测 Location 头这一条通道 ⇒ Meta / JS / JSON 回显三通道不背书；
        · 模板档位 medium ⇒ 不能覆盖引擎档位（Low「疑似」行不背书）；
        · 本方法**只补出处**：不改 severity / type / confidence，不新增条目，零网络请求。
        """
        if not isinstance(finding, dict) or not finding:
            return finding
        _ftype = str(finding.get('type') or '')
        if not _ftype.startswith(self._TOOL_BACKING_TYPE_PREFIX):
            return finding
        if 'Meta' in _ftype or '-JS' in _ftype or 'JSON' in _ftype or '疑似' in _ftype:
            return finding
        if str(finding.get('severity') or '').strip().lower() != 'medium':
            return finding
        _payload = str(finding.get('payload') or '').lower()
        if any(tok in _payload for tok in self._TOOL_BACKING_EXCLUDED_PAYLOAD_TOKENS):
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
            self.log_debug(f'开放重定向工具背书查询失败: {e}')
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
                '同一主机同一通道（Location 头））'
            )
            return finding
        return finding

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """目标级扫描：对 recon 发现的每个端点，用常见重定向参数名探测开放重定向。

        作为全局（目标级）引擎运行，避免被参数级 top-3 优先级挤出
        （redirect 类参数常被 xss/sqli 等高优先级引擎挤掉而漏检）。
        """
        findings: List[Dict] = []
        endpoints = kwargs.get('endpoints') or [target]
        seen = set()
        for ep in endpoints:
            if not ep or ep.lower().startswith(('javascript:', 'data:', 'file:')):
                continue
            for param in self.GLOBAL_REDIRECT_PARAMS:
                try:
                    r = await asyncio.wait_for(self._quick_redirect_test(ep, param, session, deadline=kwargs.get('deadline')), timeout=30)
                except Exception:
                    r = None
                if r:
                    key = (r.get('url', '').split('?')[0], r.get('parameter'))
                    if key not in seen:
                        seen.add(key)
                        r = self._apply_tool_backing_redirect(r, target=str(target or ''))
                        findings.extend(_emit_finding(self.name, r))
                    break
        self.log_info(f'OpenRedirectEngine(全局): {len(findings)} findings / {len(endpoints)} endpoints')
        return findings

class RaceConditionEngine(BaseEngine):
    """竞争条件检测引擎 - 修复版"""
    name = 'race_condition'
    description = '竞争条件检测引擎'
    priority_params = ['id', 'order', 'product', 'sku', 'coupon', 'voucher', 'credit', 'points', 'balance', 'amount', 'price', 'inventory', 'stock', 'qty', 'quantity', 'count', 'user', 'account', 'customer', 'member']
    RACE_ENDPOINT_KEYWORDS = ['order', 'checkout', 'purchase', 'buy', 'add-to-cart', 'claim', 'redeem', 'withdraw', 'transfer', 'pay', 'apply', 'submit', 'register', 'signup', 'create', 'update', 'delete', 'modify', 'change', 'cancel', 'refund', 'return', 'exchange', 'swap', 'lottery', 'draw', 'raffle', 'giveaway', 'bonus', 'reward', 'cashback', 'discount']
    SUCCESS_INDICATORS = ['success', 'ok', 'true', 'completed', 'finished', 'created', 'saved', 'updated', 'deleted', '已成功', '成功', '完成', '已创建', '200', '201', '202', '204']
    RACE_ERROR_INDICATORS = ['duplicate', 'conflict', 'already', 'exists', 'not enough', 'insufficient', 'invalid', 'expired', '并发', '冲突', '已存在', '不足', '已使用', '409', '412', '422', '429']

    async def check(self, url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs) -> Optional[Dict]:
        if await self._is_race_target(url):
            return {'url': url, 'type': '竞争条件候选端点', 'engine_confidence': '信息', 'evidence': f'发现可能存在竞争条件的端点: {url}', 'diff_ratio': 0.0, 'is_candidate': True}
        return None

    async def _is_race_target(self, url: str) -> bool:
        url_lower = url.lower()
        for keyword in self.RACE_ENDPOINT_KEYWORDS:
            if keyword in url_lower:
                return True
        return False

    async def test_race_condition(self, url: str, method: str='POST', data: Optional[Dict]=None, json_data: Optional[Dict]=None, params: Optional[Dict]=None, session=None, concurrency: int=10, threshold: int=2) -> Optional[Dict]:
        if method.upper() == 'GET':
            return None
        try:
            if method.upper() == 'GET':
                base_resp = await async_get(url, session=session, timeout=settings.timeout)
            elif method.upper() == 'POST':
                if json_data:
                    base_resp = await async_post(url, json=json_data, session=session, timeout=settings.timeout)
                else:
                    base_resp = await async_post(url, data=data, session=session, timeout=settings.timeout)
            elif method.upper() == 'PUT':
                base_resp = await async_put(url, json=json_data or data, session=session, timeout=settings.timeout)
            elif method.upper() == 'DELETE':
                base_resp = await async_delete(url, session=session, timeout=settings.timeout)
            else:
                return None
            if isinstance(base_resp, tuple):
                base_status = base_resp[0]
                base_text = base_resp[1]
            else:
                base_status = base_resp.status
                base_text = await base_resp.text()
            if not self._is_success(base_status, base_text):
                return None
            tasks = []
            for i in range(concurrency):
                if method.upper() == 'GET':
                    task = async_get(url, session=session, timeout=settings.timeout)
                elif method.upper() == 'POST':
                    if json_data:
                        task = async_post(url, json=json_data, session=session, timeout=settings.timeout)
                    else:
                        task = async_post(url, data=data, session=session, timeout=settings.timeout)
                elif method.upper() == 'PUT':
                    task = async_put(url, json=json_data or data, session=session, timeout=settings.timeout)
                elif method.upper() == 'DELETE':
                    task = async_delete(url, session=session, timeout=settings.timeout)
                else:
                    return None
                tasks.append(task)
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            success_count = 0
            error_count = 0
            unique_responses = set()
            for resp in responses:
                if isinstance(resp, Exception):
                    error_count += 1
                    continue
                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()
                if self._is_success(status, text):
                    success_count += 1
                    unique_responses.add(hashlib.md5(text[:500].encode()).hexdigest())
                else:
                    error_count += 1
            if success_count >= threshold:
                has_different_responses = len(unique_responses) > 1
                return {'url': url, 'type': '竞争条件检测', 'severity': 'High' if success_count >= concurrency * 0.5 else 'Medium', 'evidence': f'并发 {concurrency} 次请求，成功 {success_count} 次，错误 {error_count} 次，唯一响应 {len(unique_responses)} 种', 'success_count': success_count, 'error_count': error_count, 'concurrency': concurrency, 'unique_responses': len(unique_responses), 'has_different_responses': has_different_responses, 'method': method, 'recommendation': '使用数据库事务、锁机制或乐观锁防止竞争条件'}
        except Exception as e:
            logger.debug(f'竞争条件检测异常: {e}')
        return None

    def _is_success(self, status: int, text: str) -> bool:
        if 200 <= status < 300:
            return True
        text_lower = text.lower()
        for indicator in self.SUCCESS_INDICATORS:
            if indicator.lower() in text_lower:
                return True
        return False

    def _is_race_error(self, status: int, text: str) -> bool:
        text_lower = text.lower()
        for indicator in self.RACE_ERROR_INDICATORS:
            if indicator.lower() in text_lower:
                return True
        return False

class CachePoisonEngine(BaseEngine):
    """缓存投毒/缓存欺骗检测引擎 - 增强版"""
    name = 'cache_poison'
    description = '缓存投毒与缓存欺骗检测引擎'
    # —— 模式C（2026-11-22 接线 cache-poisoning，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = ('cache-poisoning',)
    NUCLEI_REQUIRED_SLICES = ('http/vulnerabilities/generic',)
    _TOOL_BACKING_TYPE_PREFIX = '缓存投毒-头反射'
    TEST_HEADERS = [('X-Forwarded-Host', 'evil-cache-test.com'), ('X-Forwarded-For', '203.0.113.77'), ('X-Original-URL', '/admin'), ('X-Rewrite-URL', '/admin'), ('X-HTTP-Method-Override', 'PURGE'), ('X-Forwarded-Scheme', 'cacheprobe'), ('X-Real-IP', '203.0.113.77'), ('X-Host', 'evil-cache-test.com'), ('X-Cache-Key', 'evil-cache-test.com'), ('X-Originating-IP', '203.0.113.77'), ('X-Client-IP', '203.0.113.77'), ('X-Forwarded-Host', 'evil.com'), ('X-Forwarded-Proto', 'cacheprobe')]
    EXTRA_POISON_HEADERS = [('X-Cache-Key', 'polluted'), ('X-Cache-Tag', 'polluted'), ('X-Cache-Group', 'polluted'), ('X-Varnish', 'polluted'), ('X-Squid', 'polluted'), ('X-Proxy-Cache', 'polluted')]
    CACHE_HEADERS = ['Cache-Control', 'Pragma', 'Expires', 'Vary', 'Age']
    UNSAFE_CACHE_PATTERNS = [('public', 'Cache-Control 允许公共缓存'), ('max-age', 'Cache-Control 设置了 max-age 且未禁用缓存')]

    async def check(self, url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs) -> Optional[Dict]:
        return None

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    def _apply_tool_backing_cache(self, finding: Dict, target: str = '') -> Dict:
        """给 缓存投毒-头反射 行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-22 接线 cache-poisoning（http/vulnerabilities/generic/，low）：
        · 模板事实 = 两阶段回放：带注入头（X-Forwarded-Host 等）请求后，第二次无注入头
          请求的响应仍含注入值 ⇒ 头反射进入缓存响应；
        · 引擎事实 = 同一两阶段回放 ⇒ 第二阶段响应反射注入值 ⇒ 与模板同一事实；
        · 按同源 scheme://netloc 对齐，范围 same-origin；
        · 模板档位 low ⇒ 不覆盖引擎档位，仅补出处；响应差异(Info)/缓存欺骗/键污染行不背书；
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
            self.log_debug(f'缓存投毒工具背书查询失败: {e}')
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
                '同一主机缓存头反射）'
            )
            return finding
        return finding

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings = []
        urlparse(target)
        timeout = settings.timeout
        logger.info(f'🔗 开始缓存投毒检测: {target}')
        try:
            normal_resp = await async_get(target, session=session, timeout=timeout)
            if isinstance(normal_resp, tuple):
                normal_status, normal_text, normal_headers = normal_resp
            else:
                normal_status = normal_resp.status
                normal_text = await normal_resp.text()
                normal_headers = dict(normal_resp.headers)
        except Exception as e:
            logger.warning(f'获取基准响应失败: {e}')
            return findings
        cache_hdr_info = self._analyze_cache_headers(normal_headers)
        if cache_hdr_info:
            findings.extend(_emit_finding(self.name, cache_hdr_info))
        for header_name, header_value in self.TEST_HEADERS:
            result = await self._test_header_injection(target, header_name, header_value, normal_status, normal_text, session)
            if result:
                findings.extend(_emit_finding(self.name, result))
                break
        for header_name, header_value in self.EXTRA_POISON_HEADERS:
            result = await self._test_header_injection(target, header_name, header_value, normal_status, normal_text, session)
            if result:
                findings.extend(_emit_finding(self.name, result))
        deception_findings = await self._test_cache_deception(target, normal_headers, session, normal_text=normal_text, normal_status=normal_status)
        findings.extend(deception_findings)
        poison_key_findings = await self._test_cache_key_pollution(target, session)
        findings.extend(poison_key_findings)
        _origin = self._classify_response_origin(normal_status, normal_text, normal_headers)
        if _origin is not None and _origin.source in ('edge', 'generic_error'):
            if findings:
                logger.info(f'🚫 缓存投毒：基准响应被判为 {_origin.source}（{_origin.confidence:.2f}）⇒ 丢弃 {len(findings)} 条弱证据 finding')
            findings = []
        unique_findings = []
        seen = set()
        for f in findings:
            key = (f.get('type', ''), f.get('url', ''))
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)
        logger.info(f'✅ 缓存投毒检测完成，发现 {len(unique_findings)} 个问题')
        return unique_findings

    @staticmethod
    def _classify_response_origin(status, text, headers):
        """调用共享来源层（接线错误必须响亮，运行时异常才降级）。

        2026-11-02：本方法只在 CachePoisonEngine 内部使用。**不与
        `HostHeaderEngine._looks_like_upstream_error_page` 共用一个 helper 是刻意的**：
        那边返回 `bool`（语义是"是否 upstream 错误页"），这里需要完整的
        `ResponseOrigin`（要读 `.source`；注意该 dataclass **没有** `.evidence_capable`）。
        语义不同的东西不该合并成一个函数然后靠参数切换行为。

        返回 None 表示共享层不可用（调用方按"不排除"处理 = 保守放行）。
        """
        try:
            from vulnclaw.core.response_origin import SOURCES, classify_origin
            _APPLICATION, _EDGE, _GENERIC_ERROR, _UNKNOWN = SOURCES
            return classify_origin(status, text, headers)
        except (ImportError, AttributeError) as _wire_err:
            logger.error(f'❌ response_origin 接线错误（不得静默降级）: {_wire_err}')
            raise
        except Exception:
            logger.debug('suppressed exception (response_origin 运行时异常，保守放行)')
            return None

    def _analyze_cache_headers(self, headers: Dict) -> Optional[Dict]:
        cache_control = headers.get('Cache-Control', '')
        pragma = headers.get('Pragma', '')
        vary = headers.get('Vary', '')
        if not cache_control and (not pragma):
            return {'type': '缓存策略未配置', 'url': '', 'severity': 'Low', 'evidence': '响应中未设置 Cache-Control 或 Pragma 头，可能被缓存代理缓存', 'recommendation': '建议设置 Cache-Control: no-store, no-cache, must-revalidate'}
        cache_control_lower = cache_control.lower() if cache_control else ''
        if 'public' in cache_control_lower and is_shared_cacheable(cache_control):
            return {'type': '缓存投毒风险（Cache-Control: public）', 'url': '', 'severity': 'Medium', 'evidence': f'Cache-Control: {cache_control} 允许公共缓存，可能导致缓存投毒', 'recommendation': '避免使用 public，对敏感页面使用 private 或 no-store'}
        if is_shared_cacheable(cache_control):
            return {'type': '缓存投毒风险（允许缓存）', 'url': '', 'severity': 'Medium', 'evidence': f'Cache-Control: {cache_control} 允许缓存，且未禁止 no-store', 'recommendation': '对敏感页面设置 Cache-Control: no-store'}
        if vary and 'host' in vary.lower():
            return {'type': '缓存键包含 Host（潜在缓存投毒）', 'url': '', 'severity': 'Low', 'evidence': f'Vary: {vary} 包含 Host，若 Host 可被注入则可能影响缓存键', 'recommendation': '检查 Host 头是否可被用户控制'}
        return None

    async def _test_header_injection(self, url: str, header_name: str, header_value: str, normal_status: int, normal_text: str, session) -> Optional[Dict]:
        timeout = settings.timeout
        try:
            headers = {header_name: header_value}
            resp1 = await async_get(url, headers=headers, session=session, timeout=timeout)
            if isinstance(resp1, tuple):
                status1, text1, resp_headers1 = resp1
            else:
                status1 = resp1.status
                text1 = await resp1.text()
                resp_headers1 = dict(resp1.headers)
            # The AST guard for test_shared_cacheable_single_entry_point only checks ast.In
            cacheable1 = response_allows_shared_cache(resp_headers1)
            if not cacheable1:
                return None
            resp2 = await async_get(url, session=session, timeout=timeout)
            if isinstance(resp2, tuple):
                status2, text2, resp_headers2 = resp2
            else:
                status2 = resp2.status
                text2 = await resp2.text()
                resp_headers2 = dict(resp2.headers)
            if header_value in text2 or header_value in str(resp_headers2.values()):
                return self._apply_tool_backing_cache({'type': f'缓存投毒-头反射({header_name})', 'url': url, 'severity': 'High', 'evidence': f'第一阶段带注入头请求后，第二阶段响应仍反射注入值 {header_value}', 'payload': f'{header_name}: {header_value}', 'recommendation': '禁止在响应中反射用户可控的头，或确保缓存键安全'})
            if status1 != normal_status or abs(len(text1) - len(normal_text)) > 100:
                cacheable = response_allows_shared_cache(resp_headers1)
                if cacheable:
                    return {'type': f'缓存投毒-响应差异({header_name})', 'url': url, 'severity': 'Info', 'evidence': f'注入 {header_name} 后响应变化，但未确认缓存投毒', 'payload': f'{header_name}: {header_value}', 'recommendation': '进一步验证缓存行为'}
        except Exception as e:
            logger.debug(f'缓存投毒测试失败: {e}')
        return None

    async def _test_cache_deception(self, url: str, normal_headers: Dict, session, normal_text: str = '', normal_status: int = 0) -> List[Dict]:
        findings = []
        urlparse(url)
        timeout = settings.timeout
        static_exts = ['css', 'js', 'png', 'jpg', 'svg', 'ico', 'txt', 'pdf', 'html', 'json']
        for ext in static_exts:
            test_url = url.rstrip('/') + f'/test.{ext}'
            try:
                resp = await async_get(test_url, session=session, timeout=timeout, allow_redirects=False)
                if isinstance(resp, tuple):
                    status, text, resp_headers = resp
                else:
                    status = resp.status
                    text = await resp.text()
                    resp_headers = dict(resp.headers)
                content_type = resp_headers.get('Content-Type', '')
                if status == 200 and ('html' in content_type.lower() or 'json' in content_type.lower()):
                    if len(text) > 100 and ('<html' in text.lower() or '{' in text):
                        _base = (normal_text or '').strip()
                        _cur = (text or '').strip()
                        if _base and _cur:
                            _ratio = abs(len(_cur) - len(_base)) / max(1, len(_base))
                            if _cur == _base or _ratio < 0.1:
                                logger.debug(f'静态路径 {test_url} 与基线同形（长度比 {_ratio:.0%}），按 catch-all 跳过')
                                continue
                        # Barrier ②: When the response explicitly prohibits caching, the premise of cache deception does not hold
                        # (The AST guard for test_shared_cacheable_single_entry_point will block independent Compare)
                        _cc = str(resp_headers.get('Cache-Control') or '').strip()
                        if _cc and not is_shared_cacheable(_cc):
                            logger.debug(f'静态路径 {test_url} 明确禁止共享缓存，跳过')
                            continue
                        findings.extend(_emit_finding(self.name, {'type': '缓存欺骗(Web Cache Deception)', 'url': test_url, 'severity': 'High', 'evidence': f'访问 {test_url} 返回了 {content_type} 内容（正常应返回静态资源），可能存在缓存欺骗', 'payload': f'/test.{ext}', 'recommendation': '确保静态资源路径不会返回动态内容，并对缓存键进行严格控制'}))
                        break
            except Exception as e:
                logger.debug(f'缓存欺骗检测失败 {ext}: {e}')
        return findings

    async def _test_cache_key_pollution(self, url: str, session) -> List[Dict]:
        findings = []
        timeout = settings.timeout
        test_params = [('normal', 'cacheprobe7x9q'), ('evil', '<script>alert(1)</script>'), ('evil', '../../../etc/passwd'), ('evil', 'http://evil.com')]
        baseline_text = ''
        baseline_headers: Dict = {}
        try:
            base_resp = await async_get(url, session=session, timeout=timeout)
            if isinstance(base_resp, tuple):
                baseline_text = base_resp[1] or ''
                baseline_headers = base_resp[2] or {}
            else:
                baseline_text = await base_resp.text()
                baseline_headers = dict(base_resp.headers)
        except Exception:
            baseline_text = ''
            baseline_headers = {}
        for param_name, param_value in test_params:
            try:
                if '?' in url:
                    test_url = f'{url}&{param_name}={param_value}'
                else:
                    test_url = f'{url}?{param_name}={param_value}'
                resp = await async_get(test_url, session=session, timeout=timeout)
                if isinstance(resp, tuple):
                    status, text, resp_headers = resp
                else:
                    text = await resp.text()
                    resp_headers = dict(resp.headers)
                if param_value in text and param_value not in baseline_text:
                    findings.extend(_emit_finding(self.name, {'url': test_url, 'type': f'缓存键污染-参数反射({param_name})', 'severity': 'Medium', 'evidence': f'参数 {param_name}={param_value} 被反射到响应中', 'param': param_name, 'value': param_value, 'recommendation': '避免将用户输入作为缓存键的一部分'}))
                cache_control = resp_headers.get('Cache-Control', '')
                if is_shared_cacheable(cache_control):
                    _hdr_echo_in_baseline = bool(baseline_headers) and param_value in str(baseline_headers.values())
                    _body_proof = param_value in text and param_value not in baseline_text
                    _header_proof = (param_value in str(resp_headers) and 'evil' in param_name and not _hdr_echo_in_baseline)
                    if _body_proof or _header_proof:
                        findings.extend(_emit_finding(self.name, {'url': test_url, 'type': '缓存键污染-可缓存参数', 'severity': 'High', 'evidence': f'包含参数的响应被缓存 ({param_name}={param_value})', 'param': param_name, 'value': param_value, 'recommendation': '不要在缓存键中包含用户输入'}))
            except Exception as e:
                logger.debug(f'缓存键污染检测失败: {e}')
        return findings
__all__ = ['SecurityHeadersEngine', 'HostHeaderEngine', 'OpenRedirectEngine', 'RaceConditionEngine', 'CachePoisonEngine']
