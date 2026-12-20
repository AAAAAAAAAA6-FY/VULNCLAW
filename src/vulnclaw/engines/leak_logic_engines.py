# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/leak_logic_engines.py
"""
源码/配置泄露 + 认证逻辑引擎组（v104 新增）
SpringActuatorEngine / SourceCodeLeakEngine / AuthEnumerationEngine
设计原则：泄露类以"字节级魔数/固定指纹"判定（低误报）；认证枚举类保守，仅给出差异证据并标注复核。
"""
import random
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post
from vulnclaw.core.tool_judges import ToolFirstExposureMixin, tool_upgrades
from vulnclaw.engines.base import BaseEngine


class _ProbeEngine(BaseEngine):
    """scan 型基类：依次请求固定路径列表，命中 200 即返回首个命中项。"""

    async def _probe(self, target: str, session):
        base = target.split("?")[0].rstrip("/")
        hit = await self._probe_base(base, session)
        if hit is None:
            origin = "/".join(base.split("/", 3)[:3]) if base.count("/") >= 3 else base
            if origin and origin != base:
                hit = await self._probe_base(origin, session)
        return hit

    async def _probe_base(self, base: str, session):
        for path in getattr(self, "PROBE_PATHS", []):
            probe_url = f"{base}/{path.lstrip('/')}"
            try:
                resp = await async_get(probe_url, session=session, timeout=settings.timeout, no_retry=True)
                if resp is None:
                    continue
                status, text = resp[0], resp[1] or ""
                if status == 200:
                    headers = resp[2] if len(resp) > 2 else {}
                    return probe_url, text or "", headers, path
            except Exception:  # noqa: BLE001 - Fault-tolerant path, single exception must not interrupt the main process
                continue
        return None


# ============================================================
# ============================================================
class SpringActuatorEngine(_ProbeEngine):
    """Spring Boot 未授权 Actuator 端点暴露检测

    **2026-11-20 回退工具优先（假覆盖）**：曾接 `nuclei_required_slices=("http/exposed-panels",)`，
    但实测该目录（1458 个模板）里**没有任何** actuator 模板——真正的
    `http/technologies/springboot-actuator.yaml`（severity=info）既不在面板线的三个目录内，
    也会被 CVE 线的 `-severity critical,high` 滤掉。于是切片"满足"但模板永不加载：
    `lookup` 返回 `[]` ⇒ 引擎闭嘴 ⇒ **静默漏报**，且日志看不出任何异常。
    这正是"死要求"的镜像：死要求让引擎永远回退（安全），假覆盖让引擎永远闭嘴（危险）。
    重接前置：recon 必须有一条**以模板文件为单位**的定向线（见 4.6.1），并能记录该文件为切片。
    """

    name = "spring_actuator"
    description = "Spring Boot Actuator 未授权端点暴露检测"

    PROBE_PATHS = [
        "actuator",
        "actuator/health",
        "actuator/env",
        "actuator/configprops",
        "actuator/beans",
        "actuator/mappings",
        "actuator/heapdump",
        "actuator/threaddump",
        "env",
        "health",
        "heapdump",
    ]

    ENV_HINT_RE = __import__("re").compile(
        r'"propertySources"|"java\.version"|"server\.port"|"spring\.'
    )

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        hit = await self._probe(target, session)
        if not hit:
            return findings
        probe_url, text, headers, path = hit
        text_lower = (text or "").lower()
        ctype = str(headers.get("content-type", "") or "").lower()

        is_binary = text_lower.encode("utf-8", "ignore").startswith(b"\xca\xfe\xba\xbe") if text_lower else False
        if path in ("actuator/heapdump", "heapdump") and (is_binary or ("octet-stream" in ctype and len(text) > 1000)):
            findings.append({
                'url': probe_url, 'parameter': '',
                'payload': path,
                'type': 'Spring Actuator heapdump批量泄露',
                'severity': 'High', 'engine_confidence': '高', 'confidence': 'high',
                'evidence': f'未授权访问 {probe_url} 返回堆转储二进制（content-type={ctype}，约 {len(text)}B）',
                'recommendation': '生产禁用 Actuator 或仅内网+鉴权暴露 management.endpoints.web.exposure',
            })
            return findings

        if path in ("actuator", "actuator/env", "env") and self.ENV_HINT_RE.search(text):
            findings.append({
                'url': probe_url, 'parameter': '',
                'payload': path,
                'type': 'Spring Actuator 环境配置泄露',
                'severity': 'High', 'engine_confidence': '高', 'confidence': 'high',
                'evidence': f'未授权访问 {probe_url} 泄露环境配置（命中环境键特征）',
                'recommendation': '生产禁用 Actuator 或限制 env/configprops 端点',
            })
            return findings

        if path in ("actuator/health", "health") and '"status"' in text_lower and any(
            s in text_lower for s in ('"up"', '"down"', '"out_of_service"')
        ):
            findings.append({
                'url': probe_url, 'parameter': '',
                'payload': path,
                'type': 'Spring Actuator health端点暴露',
                'severity': 'Medium', 'engine_confidence': '高', 'confidence': 'high',
                'evidence': f'未授权访问 {probe_url} 返回健康状态 JSON（{text[:60]}...）',
                'recommendation': '生产限定 Actuator 端点访问',
            })
            return findings

        if "json" in ctype and text_lower.startswith(("{\"", "[")):
            findings.append({
                'url': probe_url, 'parameter': '',
                'payload': path,
                'type': 'Spring Actuator 端点暴露',
                'severity': 'Medium', 'engine_confidence': '中', 'confidence': 'medium',
                'evidence': f'未授权访问 {probe_url} 返回 JSON（content-type={ctype}）',
                'recommendation': '生产禁用 Actuator 或做访问控制',
            })
        return findings

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class SourceCodeLeakEngine(_ProbeEngine):
    """Git / SVN / .DS_Store 源码泄露检测"""

    name = "source_code_leak"
    description = "Git/SVN/.DS_Store 版本控制与源码泄露检出"

    PROBE_PATHS = [
        ".git/config",
        ".git/HEAD",
        ".gitignore",
        ".svn/entries",
        ".svn/wc.db",
        ".DS_Store",
        ".idea/workspace.xml",
        # R16au(2026-12-20, natas-6 MISS 实证)：PHP include 资源文件族 —— 源码里的
        # `include "includes/secret.inc"` 指向**不经解释器执行**的裸 .inc 文件，GET 直取即泄露
        # （靶侧实测：includes/secret.inc 200/39B，正文 `<? $secret = "..." ?>`）。
        # 判据见 _looks_like_php_include_resource；无扩展名裸目录不在清单内（误报面大，留给 dirsearch 线）。
        "includes/secret.inc",
        "includes/config.inc",
        "includes/secret.inc.php",
        "includes/config.inc.php",
        "inc/secret.inc",
        "inc/config.inc",
        "config.inc",
        "secret.inc",
    ]

    #: PHP include 资源文件形态判据：短小、非 HTML 兜底页、含 PHP 开头标记或变量赋值。
    _PHP_INCLUDE_RE = __import__("re").compile(r"<\?php|<\?\s|\$\w+\s*=", )

    #: 模式C（只追加不替代，见 core/tool_judges.tool_upgrades 与规范 4.6.2）。
    #: **必须精确列 id**：子串 "git" 会撞 exposed-gitmodules/.gitmodules、git-logs-exposure、
    #: git-config-nginxoffbyslash（不同文件/不同路径）；"idea" 会撞 jetbrains-datasource。
    NUCLEI_TEMPLATE_IDS = (
        "git-config", "exposed-gitignore", "exposed-svn",
        "svn-wc-db", "ds-store-file", "idea-folder-exposure",
    )
    #: 切片只写面板线**实际请求过**的那一条；写成 CVE 线的 severity:critical,high 就是假覆盖
    #: （medium/low/info 的 exposures 模板在那条线永远不加载）。
    NUCLEI_REQUIRED_SLICES = ("http/exposures",)

    @staticmethod
    def _norm_url(url: str) -> str:
        """同 URL 去重键：保留 path/query（svn-wc-db 还会报 /wc.db，与 /.svn/wc.db 是两条事实）。"""
        return str(url or "").strip().split("?")[0].split("#")[0].rstrip("/")

    GIT_CONFIG_RE = __import__("re").compile(r'\[(core|remote|branch)\]|repositoryformatversion', __import__("re").I)
    GIT_HEAD_RE = __import__("re").compile(r'ref:\s*refs/heads/', __import__("re").I)
    SVN_ENTRIES_RE = __import__("re").compile(r'^(?:dir|file)($|\t)', __import__("re").M)
    DS_STORE_MAGIC = b"\x00\x00\x00\x01Bud1"
    _HTML_FALLBACK_RE = __import__("re").compile(
        r"(?i)<!doctype|<html|<head|<body|<script|<div|<title")
    _GITIGNORE_LINE_RE = __import__("re").compile(
        r"(?m)^\s*[#!]?\s*[A-Za-z0-9_./*\[\]?{}!-]{2,}")

    def _looks_like_gitignore(self, text: str) -> bool:
        """是否像真正的 .gitignore 内容。

        旧判据只有 `status == 200 and text.strip()` —— 任何"根路径 200 兜底页"
        （SPA / CDN / WAF 把未知路径回落首页）都会被判成 High 级源码泄露（误报）。
        现在要求：非 HTML 兜底页，且至少有一行像 gitignore 模式。
        """
        if not text or not text.strip():
            return False
        if self._HTML_FALLBACK_RE.search(text):
            return False
        return bool(self._GITIGNORE_LINE_RE.search(text))

    def _looks_like_php_include_resource(self, path: str, status: int, text: str) -> bool:
        """R16au: .inc 资源文件泄露判据（natas6 形态）。

        ① status==200 ② 非 HTML 兜底页（SPA/404 页回落首页会撞）③ 正文含 PHP 开头
        标记或变量赋值 ④ 长度上限（include 资源文件普遍 <2KB；兜底整页远大于此）。
        `.inc.php` 双扩展名可能被解释器执行后输出空 ⇒ 200+空体也判（nonce：路径本身是证据）。
        """
        if status != 200:
            return False
        text = text or ""
        if self._HTML_FALLBACK_RE.search(text):
            return False
        if len(text) > 2048:
            return False
        return bool(self._PHP_INCLUDE_RE.search(text))

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        # 2026-11-20 模式C：工具命中只做**背书/追加**，工具跑过但没命中**照旧**跑自研。
        # 为什么不能替代：模板档位普遍低于引擎（git-config=medium、ds-store-file=low、
        # exposed-gitignore/idea=info），替代会把 .gitignore 从 High 降到 Info，直接少报；
        # 而模板判据有的更严（要 text/plain / accept-ranges / <project version），
        # 工具干净更不能否定引擎。.git/HEAD 全库无模板，只能靠自研。
        _tool = tool_upgrades(
            target,
            template_any=self.NUCLEI_TEMPLATE_IDS,
            require_slices=self.NUCLEI_REQUIRED_SLICES,
            type_prefix="源码/版本控制泄露",
            source="nuclei",
        )
        _tool_by_url: Dict[str, List[Dict]] = {}
        for _tf in _tool:
            _tool_by_url.setdefault(self._norm_url(_tf.get("url")), []).append(_tf)
        for path in self.PROBE_PATHS:
            probe_url = f"{base}/{path}"
            try:
                resp = await async_get(probe_url, session=session, timeout=settings.timeout, no_retry=True)
                if resp is None:
                    continue
                status, text = resp[0], resp[1] or ""
                raw = (text or "").encode("utf-8", "ignore")
            except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single exception must not interrupt the main process
                self.log_debug(f"源码泄露探测异常 {path}: {e}")
                continue

            evidence = None
            severity = "High"
            if path == ".git/config" and self.GIT_CONFIG_RE.search(text):
                evidence = "git config 泄露，可能暴露仓库地址/子模块/凭据"
            elif path == ".git/HEAD" and self.GIT_HEAD_RE.search(text):
                evidence = "git HEAD 泄露，可尝试 .git 对象回源下载源码"
            elif path == ".gitignore" and status == 200 and self._looks_like_gitignore(text):
                evidence = "gitignore 泄露（目录结构/文件线索）"
            elif path == ".svn/entries" and self.SVN_ENTRIES_RE.search(text):
                evidence = "svn entries 泄露（文件/目录列表）"
            elif path == ".svn/wc.db" and raw.startswith(b"SQLite format 3"):
                evidence = "svn wc.db(sqlite)泄露，可导出元数据"
            elif path == ".DS_Store" and raw.startswith(self.DS_STORE_MAGIC):
                evidence = ".DS_Store 泄露（目录/文件名列表）"
            elif path == ".idea/workspace.xml" and "<module " in text:
                evidence = "JetBrains 项目配置泄露（模块/路径信息）"
                severity = "Medium"
            elif path.endswith((".inc", ".inc.php")) and self._looks_like_php_include_resource(path, status, text):
                # R16au: PHP include 资源直取（natas6 形态：includes/secret.inc 39B 含 $secret 赋值）
                _m = self._PHP_INCLUDE_RE.search(text)
                _snip = text[_m.start():_m.start()+80].strip() if _m else ""
                evidence = f"PHP include 资源文件可直取（含敏感变量赋值）：{_snip!r}"

            if evidence:
                _row = {
                    'url': probe_url, 'parameter': '',
                    'payload': path,
                    'type': f'源码/版本控制泄露({path})',
                    'severity': severity, 'engine_confidence': '高', 'confidence': 'high',
                    'evidence': f'{probe_url} 可未授权访问：{evidence}',
                    'recommendation': '生产移除 .git/.svn/.DS_Store/.idea 等元数据目录，或在 Web 服务器/WAF 拦截点(.)开头路径',
                }
                # 同一 URL 上工具也命中 ⇒ 只落一条，**保留自研档位**并附工具出处（背书）。
                # 不 write 工具 severity：模板档位低于引擎，替换即少报（见文件头 2026-11-20 注）。
                _tfs = _tool_by_url.pop(self._norm_url(probe_url), [])
                if _tfs:
                    _row['judged_by'] = str(_tfs[0].get('judged_by') or 'tool:nuclei')
                    _row['template_id'] = str(_tfs[0].get('template_id') or '')
                    _row['tool_severity'] = str(_tfs[0].get('severity') or '')
                    _row['evidence'] = (
                        f"{_row['evidence']}；工具模板 {_row['template_id']} 独立命中"
                        f"（模板档位 {_row['tool_severity']}，matcher {len(_tfs)} 条）")
                findings.append(_row)
        # 引擎路径之外的工具命中（例如 svn-wc-db 的 /wc.db）如实追加，不冒充引擎路径
        for _rest in _tool_by_url.values():
            findings.extend(_rest)
        return findings

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class AuthEnumerationEngine(BaseEngine):
    """登录/注册用户枚举检测（scan 型：存在/不存在用户响应差异，保守标注）"""

    name = "auth_enumeration"
    description = "登录/注册用户枚举检测（响应差异证据，需复核）"

    USER_EXISTS_HINT = __import__("re").compile(
        r"(incorrect password|invalid password|wrong password|bad password|"
        r"password.*incorrect|invalid credentials)", __import__("re").I,
    )
    USER_NOT_FOUND_HINT = __import__("re").compile(
        r"(user not found|account not found|invalid user|invalid username|"
        r"no account|doesn't exist|does not exist|unregistered)", __import__("re").I,
    )
    LOGIN_PATHS = [
        "/login", "/signin", "/signup", "/register", "/user/login", "/api/login",
        "/account/login", "/auth/login",
    ]

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        root = base
        candidates = [root] + [root + p for p in self.LOGIN_PATHS]

        for login_url in candidates:
            try:
                resp = await async_get(login_url, session=session, timeout=settings.timeout, no_retry=True)
            except Exception:  # noqa: BLE001 - Fault-tolerant path, single exception must not interrupt the main process
                continue
            if resp is None:
                continue
            body = resp[1] or ""
            if not isinstance(body, str) or ("password" not in body.lower() and "login" not in body.lower()):
                continue
            diff = await self._probe_enumeration(login_url, session)
            if diff:
                findings.append(diff)
                return findings
        return findings

    async def _probe_enumeration(self, login_url: str, session) -> Optional[Dict]:
        existing_user = "admin"
        ghost_user = "vlcgh" + "".join(random.sample("abcdefghijklmnopqrstuvwxyz", 8))
        resp_exist = await self._login_try(login_url, existing_user, session)
        resp_ghost = await self._login_try(login_url, ghost_user, session)
        if not resp_exist or not resp_ghost:
            return None
        se, te = resp_exist[0], resp_exist[1] or ""
        sg, tg = resp_ghost[0], resp_ghost[1] or ""
        if not isinstance(te, str) or not isinstance(tg, str):
            return None

        ex_name = bool(self.USER_NOT_FOUND_HINT.search(tg)) and not bool(self.USER_NOT_FOUND_HINT.search(te))
        ex_pass = bool(self.USER_EXISTS_HINT.search(te)) and not bool(self.USER_EXISTS_HINT.search(tg))
        status_diff = se != sg and se in (200, 401, 403) and sg in (200, 401, 403, 302)

        if ex_name or ex_pass or status_diff:
            bits = []
            if ex_name:
                bits.append("随机用户出现'未找到'提示而 admin 没有")
            if ex_pass:
                bits.append("admin 出现'密码错误'提示而随机用户没有")
            if status_diff:
                bits.append(f"两者响应状态码不同({se} vs {sg})")
            return {
                'url': login_url, 'parameter': 'username',
                'payload': f'{existing_user} vs {ghost_user}',
                'type': '用户枚举(响应差异)',
                'severity': 'Medium', 'engine_confidence': '中', 'confidence': 'low',
                'evidence': f"对 {login_url} 比对存在用户 `{existing_user}` 与随机用户 `{ghost_user}`：{'；'.join(bits)}。黑盒判定，建议人工复核",
                'recommendation': '统一登录失败提示（不区分用户是否存在），并加入速率限制/账户锁定',
            }
        return None

    async def _login_try(self, login_url: str, username: str, session):
        try:
            return await async_post(
                login_url,
                data={"username": username, "password": "vlc_incorrect_xyz"},
                session=session, timeout=settings.timeout, no_retry=True,
            )
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single exception must not interrupt the main process
            return None

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        return None


__all__ = [
    'SpringActuatorEngine',
    'SourceCodeLeakEngine',
    'AuthEnumerationEngine',
]