# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/input_content_engines.py
"""input_content_engines —— 由 input_engines.py（input_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import asyncio
import random
import re
import time
import aiohttp
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse as _urlparse_url

# 敏感信息扫描的输入长度上限（ReDoS 护栏，2026-10-03）。
# 背景：下游 15+ 条正则对全文逐条 `re.findall`，而 text 上游只受 MAX_RESPONSE_SIZE
# （默认 50MB）约束 ⇒ 目标方返回一段长 base64/字典文本即可让 `email` 模式退化成
# Θ(n²) 回溯。2MB 足以覆盖真实页面里全部有意义的敏感信息。
_SENSITIVE_SCAN_LIMIT = 2 * 1024 * 1024


def _url_origin(url: str) -> str:
    """取 URL 的 origin（scheme://host[:port]），解析不出就退化为去尾斜杠。

    2026-10-21 新增：路径候选必须相对 origin 探测，不能相对 target 本身
    （target 可能本身就是某个已发现的上传页，见 FileUploadEngine.discover_endpoints）。
    """
    m = re.match(r'^[a-zA-Z][a-zA-Z0-9+.\-]*://[^/?#]+', str(url or ''))
    return m.group(0) if m else str(url or '').rstrip('/')


class FileUploadEngine(BaseEngine):
    """文件上传漏洞检测引擎"""

    name = "file_upload"
    description = "文件上传漏洞检测引擎"

    # ===== 优先测试的参数名 =====
    priority_params = [
        "file", "upload", "image", "avatar", "profile",
        "picture", "photo", "attachment", "document",
        "media", "content", "asset", "import", "files",
        "photo", "logo", "banner", "icon", "thumbnail"
    ]
    # ===== 扫描预算护栏（2026-10-21，R17 /upload 漏报修复）=====
    # 外层对单个引擎任务的硬上限是 settings.engine_task_timeout_s（默认 90s），
    # phases_executor 用 asyncio.wait_for 超时即"判失败出队(不重试)"。
    # 本引擎此前无论端点多少都逐端点跑满 15 个测试文件 × 3 个参数名 + 4 套绕过 +
    # 竞争条件（rps=2 时最坏 45 次 POST/端点），实测 3~5 分钟 ⇒ 稳定被超时杀掉、
    # 零 finding。下面三个常量把它改成"预算内扫"，与具体站点无关。
    _MAX_UPLOAD_TARGETS = 12    # 单轮最多实测多少个上传端点
    _BUDGET_SAFETY = 0.7        # 用掉单任务上限的多少比例后停止发请求
    _TIMEOUT_BUDGET_S = 90.0    # settings 取不到时的兜底上限


    # ===== 测试文件类型 =====
    TEST_FILES = [
        # (filename, content, description, content_type)
        ("test.php", "<?php echo 'test'; ?>", "PHP文件", "application/octet-stream"),
        ("test.phtml", "<?php echo 'test'; ?>", "PHTML文件", "application/octet-stream"),
        ("test.php5", "<?php echo 'test'; ?>", "PHP5文件", "application/octet-stream"),
        ("test.asp", "<% Response.Write(\"test\") %>", "ASP文件", "application/octet-stream"),
        ("test.aspx", "<%@ Page Language=\"C#\" %>", "ASPX文件", "application/octet-stream"),
        ("test.jsp", "<% out.println(\"test\"); %>", "JSP文件", "application/octet-stream"),
        ("test.html", "<html><body>test</body></html>", "HTML文件", "text/html"),
        ("test.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"></svg>", "SVG XSS", "image/svg+xml"),
        ("test.txt", "This is a test file", "TXT文件", "text/plain"),
        ("test.jpg", "\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00", "JPEG图片", "image/jpeg"),
        ("test.png", "\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR", "PNG图片", "image/png"),
        ("test.gif", "GIF89a\x01\x00\x01\x00\x80\x00\x00\xFF\xFF\xFF\x00\x00\x00\x21\xF9\x04\x01\x00\x00\x00\x00\x2C\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3B", "GIF图片", "image/gif"),
        ("test.hta", "<html><head><title>test</title></head><body>test</body></html>", "HTA文件", "application/hta"),
        ("test.htaccess", "AddType application/x-httpd-php .php", "HTACCESS文件", "text/plain"),
        ("shell.php.jpg", "<?php echo 'test'; ?>", "双扩展名-JPG", "image/jpeg"),
        ("shell.php.png", "<?php echo 'test'; ?>", "双扩展名-PNG", "image/png"),
        ("shell.php.gif", "<?php echo 'test'; ?>", "双扩展名-GIF", "image/gif"),
        ("shell.phar", "<?php echo 'test'; ?>", "PHAR文件", "application/octet-stream"),
        ("shell.inc", "<?php echo 'test'; ?>", "INC文件", "application/octet-stream"),
        ("shell.php%00.jpg", "<?php echo 'test'; ?>", "空字节绕过", "image/jpeg"),
    ]

    # ===== 上传成功标志（2026-11-08 收紧：只认**特异**短语）=====
    # 旧口径是"任意子串命中裸词"（ok / saved / created / success / uploaded）：
    #   · 'ok' 会命中 book / took / look，'saved' 会命中 unsaved，
    #     'created' 会命中 recreated ⇒ 成功判定近乎恒真；
    #   · 旧 test_upload 判成功时**完全不看 status_code** ⇒ 4xx/5xx 错误页
    #     里出现这些词也报 High『文件上传漏洞』（误报放大器）。
    # 现口径：裸 'ok' / 'saved' / 'created' / 'success' **一律不算成功标志**，
    # 只认自带上传语义（upload / file / 上传 / 文件）的特异短语，
    # 或 'upload' 与 'success' 的邻近共现（见 _match_success_indicator）。
    SUCCESS_INDICATORS = [
        # 英文特异短语
        "uploaded successfully", "successfully uploaded", "upload success",
        "upload successful", "upload succeeded", "upload completed",
        "upload finished", "upload ok", "uploaded ok", "upload received",
        "file uploaded", "file saved", "file created", "file stored",
        "file was saved", "file was created", "image uploaded",
        # 中文特异短语
        "上传成功", "上传完成", "上传完毕", "上传已成功", "文件上传成功",
        "文件保存成功", "存储成功", "保存成功", "写入成功",
    ]

    #: 'upload' 与 'success'（或 '上传' 与 '成功'）的邻近共现窗口（字符）
    _SUCCESS_PROXIMITY_WINDOW = 40

    #: 非 2xx 响应的留痕类型前缀（每个端点只留一条 Info）
    _FAILURE_TRACE_TYPE = "文件上传-异常响应"

    # ===== 服务端错误指纹（异常响应的**特异**证据）=====
    # 旧口径用 'error' / 'denied' / 'permission' / 'php' / 'script' / 'execute' /
    # 'syntax' / 'exception' 这类通用词做子串匹配 ⇒ 几乎任何错误页都命中。
    # 现只认语言/框架级指纹（fatal error、栈回溯、SQLSTATE、框架异常……）。
    ERROR_SIGNATURES = [
        (r'(?i)fatal\s+error\s*:', '运行时 fatal error'),
        (r'(?i)uncaught\s+exception', '未捕获异常'),
        (r'(?i)\bphp\s+(?:warning|fatal\s+error|parse\s+error|notice)\b', 'PHP 运行时告警'),
        (r'(?i)warning\s*:\s*(?:include|require|fopen|file_get_contents|unlink|move_uploaded_file)\b',
         'PHP 文件操作告警'),
        (r'(?i)move_uploaded_file\(\)', 'PHP 上传处理函数告警'),
        (r'(?i)traceback\s*\(most recent call last\)', 'Python 栈回溯'),
        (r'(?i)java\.lang\.\w*(?:exception|error)', 'Java 异常'),
        (r'(?i)org\.apache\.(?:commons|struts|catalina|jasper)', 'Java 框架异常'),
        (r'(?i)sqlstate\[\w+\]', '数据库错误'),
        (r'(?i)ora-\d{5}', 'Oracle 错误'),
        (r'(?i)microsoft ole db provider', '数据库驱动错误'),
        (r'(?i)django\.core\.exceptions', 'Django 异常'),
        (r'(?i)werkzeug\.exceptions', 'Werkzeug 异常'),
        (r'(?i)\bnginx\s+\d+\.\d+\.\d+\s+\d+\s+\[error\]', 'nginx 错误日志'),
        (r'(?i)\[error\]\s+\d+#\d+:.*\b(?:php|script|upstream)\b', 'Web 服务器错误日志'),
    ]

    # ===== 成功标志识别的补充规则（2026-11-08）=====
    #: 'success' 家族词（单词边界 ⇒ 不命中 unsuccessful / successly）
    _SUCCESS_WORD_RE = re.compile(r'(?i)\b(?:success|successful|successfully)\b|成功')
    #: 'upload' 家族词
    _UPLOAD_WORD_RE = re.compile(r'(?i)\b(?:upload|uploaded|uploading)\b|上传')
    #: 否定语境（命中即不算成功标志，如 not / failed / 失败）
    _NEGATION_RE = re.compile(
        r'(?i)(?:\b(?:not|failed|failure|unsuccessful|denied|cannot|unable|invalid)\b'
        r'|失败|未成功|不成功|拒绝)'
    )

    # ===== 路径泄露模式 =====
    PATH_PATTERNS = [
        r'/(?:uploads?|files|media|images?|assets?|storage)/[^"\'\s<>]+',
        r'/(?:tmp|temp|upload)/[^"\'\s<>]+',
        r'/var/www/[^"\'\s<>]+',
        r'[A-Z]:\\[^"\'\s<>]+',
        r'https?://[^"\'\s<>]+/(?:uploads?|files|media)/[^"\'\s<>]+',
    ]

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """
        文件上传检测入口
        """
        # 2026-10-30 hard_lab(8091) 误报归因：旧逻辑 URL 小写含 'profile' 等任意子串
        # 即判"文件上传端点发现"，/idor/profile/1（个人资料页，无任何上传语义）被误报。
        # 改为两级判据（fail-closed）：
        # 1) 路径触发词收窄为强上传语义词（upload/import/avatar/attachment/上传 等），
        #    'profile'/'image'/'photo'/'media' 这类普通业务词不再单独触发；
        # 2) 路径词命中后还需端点响应确有上传表单（multipart/form-data 或
        #    <input type=file，口径对齐 vulnspec/builtin.py file_upload_point spec），
        #    或参数名本身属上传语义集，才出"端点发现"。
        url_lower = url.lower()
        path_part = url_lower.split('?')[0]
        strong_path_keywords = ['upload', 'import', 'avatar', 'attachment', '上传']
        path_hit = any(kw in path_part for kw in strong_path_keywords)
        upload_param_names = {
            'file', 'files', 'upload', 'uploadedfile', 'userfile', 'attachment',
            'avatar', 'image', 'photo', 'picture', 'media', 'importfile', 'myfile',
        }
        param_hit = str(param or '').strip().lower() in upload_param_names
        if not (path_hit or param_hit):
            return None
        if path_hit and not param_hit:
            body_text = normal_resp[1] if isinstance(normal_resp, tuple) and len(normal_resp) > 1 and isinstance(normal_resp[1], str) else ''
            has_upload_form = bool(
                re.search(r'(?i)<form[^>]+enctype\s*=\s*["\']?multipart/form-data', body_text)
                or re.search(r'(?i)<input[^>]+type\s*=\s*["\']?file', body_text)
            )
            if not has_upload_form:
                # 路径词命中但页面无上传表单、参数亦无上传语义 → 不判上传端点
                return None
        return {
            'url': url,
            'type': '文件上传端点发现',
            'engine_confidence': '信息',
            'evidence': f'发现文件上传端点: {url}',
            'diff_ratio': 0.0,
            'is_upload_endpoint': True
        }

    # ============================================================
    # 上传端点发现
    # ============================================================

    async def discover_endpoints(
        self,
        base_url: str,
        session,
        extra: Optional[List[str]] = None
    ) -> List[str]:
        """
        发现文件上传端点

        参数:
            base_url: 基础 URL（**可能带路径**：全局调度按已发现 URL 逐个派发）
            session: aiohttp ClientSession
            extra:   调用方已发现的候选端点（可选，来自 kwargs["endpoints"]）；
                     只做同 origin 收窄，最终仍以"页面上真有文件上传表单"为准。
        """
        base = str(base_url or '').split('?')[0].rstrip('/')
        if not base:
            return []

        # 2026-10-21 修复（R17 /upload 漏报根因之一）：此前直接拿 base_url 拼候选路径，
        # 而全局调度传入的 target 常常**带路径**（http://h:8090/upload），于是候选变成
        # /upload/upload、/upload/file 这类不存在的 URL，30 次探测全部空转
        #（实测 target=/upload ⇒ 33 个 /upload/... 怪路径、0 命中）。
        # 修法：路径候选一律相对 **origin** 探测，同时把 base 自身也当候选
        #（它本身可能正是那个上传页）。
        origin = _url_origin(base)

        candidates: List[str] = []
        seen = set()

        def _add(url: str) -> None:
            if url and url not in seen:
                seen.add(url)
                candidates.append(url)

        for raw in (extra or []):
            if isinstance(raw, dict):
                raw = raw.get('url') or ''
            if not isinstance(raw, str) or not raw:
                continue
            clean = raw.split('?')[0].rstrip('/')
            # 同 origin 收窄：绝不把上传请求发到站外
            if clean and _url_origin(clean) == origin:
                _add(clean)
        _add(base)

        # 检查常见上传路径
        upload_paths = [
            "/upload", "/uploads", "/file", "/files", "/media", "/assets",
            "/api/upload", "/api/uploads", "/api/file", "/api/files",
            "/upload/", "/uploads/", "/file/", "/files/",
            "/import", "/imports", "/export", "/exports",
            "/avatar", "/avatars", "/profile/picture", "/profile/photo",
            "/image/upload", "/images/upload", "/photo/upload",
            "/document/upload", "/documents/upload", "/attachment/upload",
            "/admin/upload", "/admin/uploads", "/admin/file",
            "/cms/upload", "/cms/uploads",
        ]
        for path in upload_paths:
            _add(origin + path)

        endpoints: List[str] = []
        for test_url in candidates:
            try:
                resp = await async_get(test_url, session=session, timeout=5)
                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
                continue

            # fail-closed：仅 200 且页面确实带文件上传表单才算上传端点
            if status == 200 and self._looks_like_upload_page(text):
                endpoints.append(test_url)
                logger.info(f"📎 发现文件上传端点: {test_url}")

        return endpoints

    @staticmethod
    def _looks_like_upload_page(text: str) -> bool:
        """fail-closed 判据：响应体里确实有 multipart 表单或 file 输入框。"""
        low = str(text or '').lower()
        return (
            'enctype="multipart/form-data"' in low
            or "enctype='multipart/form-data'" in low
            or 'type="file"' in low
            or "type='file'" in low
        )

    def _budget_seconds(self) -> float:
        """本轮可用秒数：单任务硬上限（engine_task_timeout_s）× 安全系数。

        超时任务会被外层判失败出队，引擎必须自己在预算内收手。
        """
        try:
            limit = float(settings.engine_task_timeout_s or self._TIMEOUT_BUDGET_S)
        except (TypeError, ValueError):
            limit = self._TIMEOUT_BUDGET_S
        return max(20.0, limit * self._BUDGET_SAFETY)

    @staticmethod
    def _expired(deadline: float) -> bool:
        """本轮预算是否已耗尽（发请求前检查，fail-closed 收手）。"""
        return time.monotonic() >= deadline

    def _pool_upload_candidates(self, endpoints) -> List[str]:
        """从调用方给的端点池里按 URL 关键字预筛上传类端点。

        2026-10-21：全局扫描把 recon 已发现的端点以 endpoints= 传进来
        （phases_executor._execute_global_scan → engine.scan(..., endpoints=...)），
        本引擎此前完全忽略它，只能靠 30 条硬编码路径猜。这里只按 **URL 关键字**
        预筛（口径与 check() 一致，绝不猜参数名），"能不能真的上传"仍由
        discover_endpoints 的表单 marker 判定 ⇒ fail-closed 不变。
        """
        keywords = ('upload', 'file', 'import', 'avatar', 'profile',
                    'picture', 'photo', 'image', 'media', 'attach',
                    'document', 'asset')
        out: List[str] = []
        seen = set()
        for raw in (endpoints or []):
            if isinstance(raw, dict):
                raw = raw.get('url') or ''
            if not isinstance(raw, str) or not raw:
                continue
            clean = raw.split('?')[0].rstrip('/')
            if not clean or clean in seen:
                continue
            tail = clean.split('://', 1)[-1].split('/', 1)
            ep_path = ('/' + tail[1]) if len(tail) > 1 else '/'
            if not any(kw in ep_path.lower() for kw in keywords):
                continue
            seen.add(clean)
            out.append(clean)
            if len(out) >= self._MAX_UPLOAD_TARGETS * 2:
                break
        return out

    # ============================================================
    # 核心上传检测
    # ============================================================

    async def test_upload(
        self,
        upload_url: str,
        param_name: str,
        test_file: Tuple[str, str, str, str],
        session
    ) -> Optional[Dict]:
        """
        测试单个文件上传

        参数:
            upload_url: 上传目标 URL
            param_name: 文件参数名（默认 file）
            test_file: (filename, content, description, content_type)
            session: aiohttp ClientSession
        """
        filename, content, description, content_type = test_file

        # 尝试不同的参数名
        param_names = [param_name, "file", "upload", "image", "avatar", "photo", "picture", "media", "attachment"]
        if param_name and param_name not in param_names:
            param_names.insert(0, param_name)

        for pname in param_names[:3]:
            try:
                # 创建 multipart form data
                data = aiohttp.FormData()
                data.add_field(pname, content, filename=filename, content_type=content_type)

                resp = await async_post(
                    upload_url,
                    data=data,
                    session=session,
                    timeout=settings.timeout
                )

                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()

                # ===== 检测上传成功（2026-11-08 收紧判据）=====
                # 三条件缺一不可：
                #   (a) HTTP 状态 2xx；
                #   (b) 命中**特异**成功标志（裸 ok/saved/created/success 不算）；
                #   (c) 响应回显了本次上传的 filename 或提取到的 filepath。
                # 旧逻辑只看「文本里有没有裸词」，完全不看 status_code ⇒
                # 任何 4xx/5xx 错误页只要出现 ok/saved/created 就报 High。
                ok, indicator, filepath = self._assess_upload_success(
                    status, text, filename
                )
                if ok:
                    finding = {
                        'url': upload_url,
                        'parameter': pname,
                        'filename': filename,
                        'file_type': description,
                        'type': f'文件上传漏洞({description})',
                        'severity': 'High',
                        'engine_confidence': '高',
                        'evidence': (
                            f'文件 {filename} 被接受（HTTP {status}），'
                            f'响应命中上传成功标志「{indicator}」'
                            + (f'，并回显存储路径 {filepath}' if filepath
                               else f'，并回显文件名 {filename}')
                        ),
                        'filepath': filepath,
                        'status': status,
                        'recommendation': '限制文件类型，执行内容验证'
                    }
                    # B2: 上传后回连访问验证（确认是否可被公开访问甚至被解析执行）
                    access = await self._verify_uploaded_access(
                        upload_url, filepath, filename, session, content=content
                    )
                    if access:
                        finding['upload_verified'] = True
                        finding['severity'] = 'Critical'
                        finding['type'] = f'文件上传-可访问/可执行({description})'
                        finding['evidence'] = (
                            f'{finding["evidence"]}；上传后访问 {access["url"]} '
                            f' 返回 HTTP {access["status"]}'
                            + ('，且文件内容被原样返回（可直接访问/被解析执行）'
                               if access.get('echoed') else '（文件可公开访问）')
                        )
                        finding['recommendation'] = (
                            '将上传目录与 Web 目录隔离并禁用其脚本执行权限，'
                            '校验文件内容类型、随机重命名存储，禁止直接返回可访问路径'
                        )
                        # 2026-11-05 攻击链 C 路：把上传回执写回 finding，键名与
                        # phases_executor._chain_upload（:2111-2112）读取的完全一致。
                        # 只有 access 非 None（即 assess_upload_artifact 判 PROVEN、
                        # 取回内容 == 本次上传内容）时才走到这里；取回的是表单页/
                        # 软 404 ⇒ _verify_uploaded_access 返回 None ⇒ 绝不写这三键、
                        # 绝不声称产物可访问。此前恒缺 ⇒ 链判据第 1/2 层永不可达。
                        finding['upload_artifact_locator'] = access['locator']
                        finding['upload_content_hash'] = access['content_hash']
                        finding['upload_claim_id'] = access.get('claim_id', '')
                    return finding

                # ===== 非 2xx：只允许 Info 留痕，且必须写明 status =====
                # 2026-11-08：异常响应分支由「通用词（error/denied/php/…）命中」
                # 改为「语言/框架级错误指纹命中」，并把 severity 降到 Info ——
                # 非 2xx 一律不得产出任何『文件上传漏洞』High finding；
                # 非 2xx 的其它留痕也只允许 Info（路径泄露分支因此只对 2xx 生效）。
                # ===== 非 2xx：只允许 Info 留痕，且必须写明 status =====
                # 2026-11-08：异常响应分支由「通用词（error/denied/php/…）命中」
                # 改为「语言/框架级错误指纹命中」，并把 severity 降到 Info ——
                # 非 2xx 一律不得产出任何『文件上传漏洞』High finding；
                # 非 2xx 的其它留痕也只允许 Info（路径泄露分支因此只对 2xx 生效）。
                # 2026-11-08（第二轮）：异常响应只能算「疑似」—— 通用错误词 +
                # 长响应体本身不构成漏洞证据 ⇒ 固定 Info + needs_manual 交人工复核。
                if not (200 <= self._status_int(status) < 300):
                    signature = self._match_error_signature(text)
                    if signature:
                        return {
                            'url': upload_url,
                            'parameter': pname,
                            'filename': filename,
                            'file_type': description,
                            'type': f'{self._FAILURE_TRACE_TYPE}({description})',
                            'severity': 'Info',
                            'engine_confidence': '信息',
                            'needs_manual': True,
                            'evidence': (
                                f'HTTP {status}：疑似异常响应，上传未被接受'
                                f'（{signature}）；响应片段：{text[:200]}'
                            ),
                            'status': status,
                            'recommendation': '检查服务器错误日志并人工复核该响应'
                        }
                    # 无特异错误指纹 ⇒ fail-closed，不留痕。
                    return None

                # ===== 检测路径泄露（仅 2xx）=====
                path = self._extract_filepath(text)
                if path:
                    return {
                        'url': upload_url,
                        'parameter': pname,
                        'filename': filename,
                        'file_type': description,
                        'type': f'文件上传-路径泄露({description})',
                        'severity': 'Medium',
                        'engine_confidence': '中',
                        'evidence': f'响应泄露文件路径: {path}',
                        'filepath': path,
                        'status': status,
                        'recommendation': '不要在响应中返回文件路径'
                    }

            except Exception as e:  # noqa: BLE001
                logger.debug(f"文件上传测试异常 {filename}: {e}")

        return None

    # ============================================================
    # 响应分析
    # ============================================================

    async def _verify_uploaded_access(
        self,
        upload_url: str,
        filepath: Optional[str],
        filename: str,
        session,
        content: str = "",
    ) -> Optional[Dict]:
        """B2: 上传成功后回连访问该文件，确认是否可被公开访问甚至被解析执行。

        仅做只读 GET 请求（不执行任何命令）；访问不到时返回 None，不改变原有检出结论。

        **2026-10-28 判据重建**（靶场实测缺陷）：
        旧判据 `if status == 200 and body:` **只查 HTTP 200 + 非空 body**
        ⇒ 任何返回 200 的页面都会被当成"产物可访问/可执行"。
        实测后果：本地靶场 `/upload` 是**假上传**（回固定文案、不存文件），
        `/uploads/test.txt` 取回的其实是**上传表单页**（也是 200）⇒
        产出 **20 条 Critical 级误报**（source=agent_coordinator）。

        现改为 `chain_proof.assess_upload_artifact` 的**第 1 层判据**：
        取回内容哈希必须 == 本次上传内容哈希 ⇒ 才能说"该 URL 承载本次产物"。
        取回的是别的页面（表单页/首页/软 404）⇒ 哈希不匹配 ⇒ **不算可访问**。
        """
        from urllib.parse import urlparse as _urlparse

        from vulnclaw.core.chain_proof import VERDICT_PROVEN, assess_upload_artifact

        parsed = _urlparse(upload_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        candidates: List[str] = []

        if filepath:
            if filepath.startswith(("http://", "https://")):
                candidates.append(filepath)
            else:
                candidates.append(base + (filepath if filepath.startswith("/") else "/" + filepath))
        # 兜底：尝试常见上传目录
        for folder in ("/uploads/", "/upload/", "/files/", "/static/uploads/", "/media/"):
            candidates.append(base + folder + filename)

        # 本次上传内容的哈希（绑定判据的唯一期望值来源）
        import hashlib as _hashlib

        expect_hash = _hashlib.sha256(
            str(content or "").encode("utf-8", "replace")).hexdigest()

        for url in candidates[:5]:
            try:
                resp = await async_get(url, session=session, timeout=6, no_retry=True)
                status = resp[0]
                body = resp[1] or ""
                headers = resp[2] if len(resp) > 2 and isinstance(resp[2], dict) else {}
            except Exception:  # noqa: BLE001
                continue
            verdict = assess_upload_artifact(
                fetch_status=status,
                fetch_body=body,
                fetch_content_type=str(headers.get("content-type") or ""),
                upload_artifact_locator=url,
                upload_content_hash=expect_hash,
            )
            # 只有"取回内容 == 本次上传内容"才算产物真的可访问。
            # 注意：`uploaded_code_executed`（第 2 层）需要上传后生成的挑战，
            # 本引擎没有该观测 ⇒ 只能到第 1 层，**不得**声称"被解析执行"。
            if str(verdict.get("verdict") or "") == VERDICT_PROVEN:
                return {
                    "url": url,
                    "status": status,
                    "echoed": True,
                    "claim_id": str(verdict.get("claim_id") or ""),
                    # 2026-11-05 攻击链 C 路：把本次上传的**回执**（产物定位 + 内容
                    # 哈希）一并返回给调用点，供其写回 finding。此前只回 url/status/
                    # echoed/claim_id ⇒ test_upload 无从写回 ⇒ phases_executor
                    # ._chain_upload（:2111-2112 读 upload_artifact_locator /
                    # upload_content_hash）恒拿到 None ⇒ 第 1/2 层判据在生产路径
                    # 上永远不可达。只有 PROVEN（取回内容 == 本次上传内容）才走到
                    # 这里；哈希口径与 chain_proof._sha256_text 完全一致
                    # （str + utf-8/replace）。
                    "content_hash": expect_hash,
                    "locator": url,
                }
        return None

    def _is_upload_success(self, text: str) -> bool:
        """检测上传是否成功（2026-11-08 收紧：只认**特异**成功标志）。

        旧口径对 SUCCESS_INDICATORS 做裸词子串匹配（ok / saved / created /
        success / uploaded）：'ok' 会命中 book / took / look，'saved' 会命中
        unsaved ⇒ 成功判定近乎恒真。现口径只认自带上传语义的短语
        （见 SUCCESS_INDICATORS）或 upload↔success 邻近共现。

        注意：本方法**不**看 HTTP 状态码。是否判『文件上传漏洞』High 必须
        走 _assess_upload_success()（状态 2xx + 特异标志 + 文件名/路径回显）。
        """
        return self._match_success_indicator(text) is not None

    def _status_int(self, status) -> int:
        """把各种形态的 HTTP 状态归一成 int（解析不了按 0 ⇒ 不算 2xx）。"""
        if status is None or isinstance(status, bool):
            return 0
        if isinstance(status, int):
            return status
        raw = getattr(status, "status", None)
        if raw is not None and not callable(raw):
            status = raw
        try:
            return int(str(status).strip())
        except (TypeError, ValueError):
            return 0

    def _match_success_indicator(self, text: str) -> Optional[str]:
        """返回命中的**特异**上传成功标志；命中不到返回 None。

        两条路：
          1) SUCCESS_INDICATORS 里的特异短语（uploaded successfully /
             file saved / 上传成功 …），且上下文没有否定词（not / failed / 失败…）；
          2) 'upload' 与 'success' 在 _SUCCESS_PROXIMITY_WINDOW 字符内共现。
        裸 'ok' / 'saved' / 'created' / 'success' **不算**成功标志。
        """
        text = str(text or "")
        if not text:
            return None
        lower = text.lower()
        for indicator in self.SUCCESS_INDICATORS:
            needle = indicator.lower()
            start = 0
            while True:
                idx = lower.find(needle, start)
                if idx < 0:
                    break
                if not self._has_negation(text, idx):
                    return indicator
                start = idx + len(needle)
        return self._match_success_proximity(text)

    def _match_success_proximity(self, text: str) -> Optional[str]:
        """'upload' 与 'success' 邻近共现（并排除否定语境）。"""
        window = self._SUCCESS_PROXIMITY_WINDOW
        uploads = list(self._UPLOAD_WORD_RE.finditer(text))
        if not uploads:
            return None
        for succ in self._SUCCESS_WORD_RE.finditer(text):
            for up in uploads:
                if succ.start() - up.end() > window or up.start() - succ.end() > window:
                    continue
                seg = text[min(up.start(), succ.start()):max(up.end(), succ.end())]
                if self._NEGATION_RE.search(seg):
                    continue
                lo = max(0, min(up.start(), succ.start()) - 10)
                hi = min(len(text), max(up.end(), succ.end()) + 10)
                snippet = " ".join(text[lo:hi].split())
                return f"upload↔success 共现（{snippet[:120]}）"
        return None

    #: 子句分隔符（否定词只看同一子句，别把上一句的错误带到下一句）
    _CLAUSE_SEP_RE = re.compile(r'[\n\r.;!?\u3002\uff1b\uff01\uff1f]')

    def _has_negation(self, text: str, idx: int, window: int = 30) -> bool:
        """命中位置所在的**同一子句**里有没有否定词（not / failed / 失败 …）。

        只看命中点之前的一小段，且截到最近的子句分隔符为止 —— 否则
        "Invalid token. Upload successful" 会被上一句的 invalid 误杀。
        """
        seg = text[max(0, idx - window):idx]
        seps = list(self._CLAUSE_SEP_RE.finditer(seg))
        if seps:
            seg = seg[seps[-1].end():]
        return bool(self._NEGATION_RE.search(seg))

    def _echoes_upload_artifact(self, text: str, filename: str) -> bool:
        """响应里是否回显了本次上传的文件名。"""
        name = str(filename or "").strip()
        if not name:
            return False
        return name.lower() in str(text or "").lower()

    def _match_error_signature(self, text: str) -> Optional[str]:
        """非 2xx 响应的**特异**错误指纹（语言/框架级）；命中不到返回 None。

        旧口径用 'error' / 'denied' / 'php' / 'script' 这类通用词做子串
        匹配，几乎任何错误页都命中 ⇒ 只剩噪音。现只认 ERROR_SIGNATURES。
        """
        text = str(text or "")
        if not text:
            return None
        for pattern, label in self.ERROR_SIGNATURES:
            if re.search(pattern, text):
                return label
        return None

    def _assess_upload_success(
        self,
        status,
        text: str,
        filename: str = "",
    ) -> Tuple[bool, str, Optional[str]]:
        """上传成功三条件判定（2026-11-08）。

        返回 (ok, indicator, filepath)：
          (a) HTTP 状态必须 200 <= status < 300；
          (b) 文本必须命中**特异**成功标志（裸 ok/saved/created/success 不算）；
          (c) 响应必须回显本次上传的 filename，或能提取到 filepath。
        三者缺一 ⇒ ok=False。非 2xx 更不得产出任何『文件上传漏洞』High。
        """
        text = str(text or "")
        status_code = self._status_int(status)
        if not (200 <= status_code < 300):
            return False, "", None
        indicator = self._match_success_indicator(text)
        if not indicator:
            return False, "", None
        filepath = self._extract_filepath(text)
        if filepath:
            return True, indicator, filepath
        if self._echoes_upload_artifact(text, filename):
            return True, indicator, None
        return False, indicator, None


    def _extract_filepath(self, text: str) -> Optional[str]:
        """从响应中提取文件路径"""
        for pattern in self.PATH_PATTERNS:
            matches = re.findall(pattern, text, re.I)
            if matches:
                # 过滤掉明显的 URL 编码
                for match in matches:
                    if '%' not in match or len(match) > 20:
                        return match[:200]
        return None

    # ============================================================
    # MIME 类型绕过
    # ============================================================

    async def test_mime_bypass(
        self,
        upload_url: str,
        param_name: str,
        session
    ) -> List[Dict]:
        """
        测试 MIME 类型绕过

        将 PHP 文件的 Content-Type 改为 image/jpeg
        """
        findings = []

        mime_bypass_files = [
            ("shell.php", "<?php echo 'test'; ?>", "PHP (MIME绕过)", "image/jpeg"),
            ("shell.php", "<?php echo 'test'; ?>", "PHP (MIME绕过)", "image/png"),
            ("shell.php", "<?php echo 'test'; ?>", "PHP (MIME绕过)", "image/gif"),
            ("shell.php", "<?php echo 'test'; ?>", "PHP (MIME绕过)", "application/octet-stream"),
            ("shell.asp", "<% Response.Write(\"test\") %>", "ASP (MIME绕过)", "image/jpeg"),
            # 内容型绕过：魔数头 + 代码（验证是否可通过白名单内容校验但被当脚本保存/执行）
            ("shell.php", "GIF89a\x01\x00\x01\x00\x00\x00\x00;<?php echo 'test'; ?>", "PHP (内容型绕过-GIF魔数)", "image/gif"),
            ("shell.php", "\xff\xd8\xff\xe0<?php echo 'test'; ?>", "PHP (内容型绕过-JPEG魔数)", "image/jpeg"),
            ("shell.png", "\x89PNG\r\n\x1a\n<?php echo 'test'; ?>", "PHP (内容型绕过-PNG魔数)", "image/png"),
            ("shell.php", "<?php /*000000000*/ __halt_compiler(); ?><?php echo 'test'; ?>", "PHP (内容型绕过-halt_compiler)", "application/octet-stream"),
            ("shell.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert('xss')</script></svg>", "SVG (内容型绕过-隐式XSS)", "image/svg+xml"),
        ]

        for filename, content, description, content_type in mime_bypass_files:
            result = await self.test_upload(
                upload_url,
                param_name,
                (filename, content, description, content_type),
                session
            )
            if result:
                findings.append(result)

        return findings

    # ============================================================
    # 双扩展名绕过
    # ============================================================

    async def test_double_extension(
        self,
        upload_url: str,
        param_name: str,
        session
    ) -> List[Dict]:
        """
        测试双扩展名绕过

        文件名为 shell.php.jpg, shell.php.png 等
        """
        findings = []

        double_ext_files = [
            ("shell.php.jpg", "<?php echo 'test'; ?>", "双扩展名 JPG"),
            ("shell.php.png", "<?php echo 'test'; ?>", "双扩展名 PNG"),
            ("shell.php.gif", "<?php echo 'test'; ?>", "双扩展名 GIF"),
            ("shell.aspx.jpg", "<% Response.Write(\"test\") %>", "双扩展名 JPG"),
            ("shell.jsp.jpg", "<% out.println(\"test\"); %>", "双扩展名 JPG"),
        ]

        for filename, content, description in double_ext_files:
            result = await self.test_upload(
                upload_url,
                param_name,
                (filename, content, description, "image/jpeg"),
                session
            )
            if result:
                findings.append(result)

        return findings

    # ============================================================
    # 大小写绕过
    # ============================================================

    async def test_case_bypass(
        self,
        upload_url: str,
        param_name: str,
        session
    ) -> List[Dict]:
        """
        测试大小写绕过

        文件名为 shell.PhP, shell.pHp 等
        """
        findings = []

        case_files = [
            ("shell.PhP", "<?php echo 'test'; ?>", "大小写绕过 PhP"),
            ("shell.pHp", "<?php echo 'test'; ?>", "大小写绕过 pHp"),
            ("shell.PHP", "<?php echo 'test'; ?>", "大小写绕过 PHP"),
            ("shell.php5", "<?php echo 'test'; ?>", "大小写绕过 php5"),
        ]

        for filename, content, description in case_files:
            result = await self.test_upload(
                upload_url,
                param_name,
                (filename, content, description, "application/octet-stream"),
                session
            )
            if result:
                findings.append(result)

        return findings

    # ============================================================
    # 空字节绕过
    # ============================================================

    async def test_null_byte_bypass(
        self,
        upload_url: str,
        param_name: str,
        session
    ) -> List[Dict]:
        """
        测试空字节绕过

        文件名为 shell.php%00.jpg
        """
        findings = []

        # 注意：实际请求中需要正确编码
        null_byte_files = [
            ("shell.php%00.jpg", "<?php echo 'test'; ?>", "空字节绕过"),
            ("shell.asp%00.jpg", "<% Response.Write(\"test\") %>", "空字节绕过"),
        ]

        for filename, content, description in null_byte_files:
            result = await self.test_upload(
                upload_url,
                param_name,
                (filename, content, description, "image/jpeg"),
                session
            )
            if result:
                findings.append(result)

        return findings

    # ============================================================
    # 竞争条件测试
    # ============================================================

    async def test_race_condition(
        self,
        upload_url: str,
        param_name: str,
        session
    ) -> Optional[Dict]:
        """
        测试文件上传竞争条件

        并发上传同一文件名，检测是否触发 race condition
        """
        filename = f"race_{random.randint(1000, 9999)}.txt"
        content = f"Race test content {random.randint(1000, 9999)}"

        try:
            # 创建多个并发任务
            tasks = []
            for _ in range(10):
                data = aiohttp.FormData()
                data.add_field(param_name, content, filename=filename)
                tasks.append(async_post(upload_url, data=data, session=session, timeout=10))

            responses = await asyncio.gather(*tasks, return_exceptions=True)

            success_count = 0
            for resp in responses:
                if isinstance(resp, Exception):
                    continue
                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()

                # 2026-11-08 收紧：与主上传判据同口径 ——
                # 2xx + 特异成功标志 + 回显本次文件名/提取到路径，缺一不算成功。
                ok, _indicator, _filepath = self._assess_upload_success(
                    status, text, filename
                )
                if ok:
                    success_count += 1

            if success_count > 1:
                # 2026-11-08：竞争条件与主上传判据同口径收紧 —— 并发多次返回 2xx
                # 本身不是漏洞证据（可能是幂等写入）⇒ 只留 Info + needs_manual，
                # 不得升到 Medium/High。
                return {
                    'url': upload_url,
                    'parameter': param_name,
                    'type': '文件上传-竞争条件',
                    'severity': 'Info',
                    'engine_confidence': '疑似',
                    'needs_manual': True,
                    'evidence': (
                        f'并发上传同一文件，{success_count} 次响应均判定上传成功'
                        '（疑似竞争条件，需人工复核）'
                    ),
                    'recommendation': '使用文件锁或唯一文件名，并人工复核并发写入结果'
                }
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")

        return None

    # ============================================================
    # 主扫描方法
    # ============================================================

    async def scan(
        self,
        target: str,
        session,
        **kwargs
    ) -> List[Dict]:
        """
        完整的文件上传扫描

        2026-10-21 修复（R17 /upload 漏报）：
          1) 消费调用方给的端点池（kwargs["endpoints"]，全局扫描经
             phases_executor._execute_global_scan 传入）—— 本引擎此前**完全忽略**它，
             只靠 30 条硬编码路径猜，recon 已知的 /upload 因而被无视；
          2) 单任务预算内收手（_budget_seconds），避免被 asyncio.wait_for 超时
             判失败出队 —— 此前 13~33 端点 × 45 POST 在 rps=2 下要 3~5 分钟，
             稳定超过 engine_task_timeout_s（默认 90s）⇒ 零 finding。
        """
        findings = []
        deadline = time.monotonic() + self._budget_seconds()

        # 1. 发现上传端点：先用调用方给的池（同 origin），再用常见路径兜底。
        endpoints = await self.discover_endpoints(
            target, session,
            extra=self._pool_upload_candidates(kwargs.get('endpoints')),
        )

        if not endpoints:
            logger.info("ℹ️ 未发现文件上传端点，跳过检测")
            return findings

        # 预算护栏：端点太多时按"发现顺序"截断（fail-closed：宁少扫不超时不误报）
        if len(endpoints) > self._MAX_UPLOAD_TARGETS:
            logger.info(
                f"⏱️ 文件上传端点 {len(endpoints)} 个，"
                f"受任务时间预算限制仅实测前 {self._MAX_UPLOAD_TARGETS} 个"
            )
            endpoints = endpoints[:self._MAX_UPLOAD_TARGETS]

        logger.info(f"📎 发现 {len(endpoints)} 个文件上传端点")

        for endpoint in endpoints:
            if self._expired(deadline):
                logger.info("⏱️ 文件上传：任务时间预算耗尽，停止后续端点")
                break
            logger.info(f"📤 测试文件上传端点: {endpoint}")

            # 探测参数名：沿用优先参数名，口径不变（不猜站点特定名字）
            param_name = self.priority_params[0] if self.priority_params else "file"

            # 2. 测试各种文件类型（预算内逐个，High 命中即停该端点的类型轮换）
            for test_file in self.TEST_FILES[:15]:
                if self._expired(deadline):
                    break
                result = await self.test_upload(endpoint, param_name, test_file, session)
                if result:
                    findings.append(result)
                    # 如果找到高危漏洞，继续测试其他绕过方式
                    if result.get('severity') == 'High':
                        break

            # 3. MIME 类型绕过
            if not any(f.get('severity') == 'High' for f in findings):
                if not self._expired(deadline):
                    results = await self.test_mime_bypass(endpoint, param_name, session)
                    findings.extend(results)

            # 4. 双扩展名绕过
            if not any(f.get('severity') == 'High' for f in findings):
                if not self._expired(deadline):
                    results = await self.test_double_extension(endpoint, param_name, session)
                    findings.extend(results)

            # 5. 大小写绕过
            if not any(f.get('severity') == 'High' for f in findings):
                if not self._expired(deadline):
                    results = await self.test_case_bypass(endpoint, param_name, session)
                    findings.extend(results)

            # 6. 空字节绕过
            if not any(f.get('severity') == 'High' for f in findings):
                if not self._expired(deadline):
                    results = await self.test_null_byte_bypass(endpoint, param_name, session)
                    findings.extend(results)

            # 7. 竞争条件（最贵：10 并发 POST，故放最后且先看预算）
            if not self._expired(deadline):
                result = await self.test_race_condition(endpoint, param_name, session)
                if result:
                    findings.append(result)

        # 每个端点只留一条『文件上传-异常响应』Info 留痕：
        # 非 2xx 时 15 个测试文件 + 21 个绕过组合会重复命中同一条错误指纹 ⇒ 噪音放大。
        findings = self._dedupe_failure_traces(findings)

        findings = self._collapse_access_findings(findings)
        logger.info(f"✅ 文件上传扫描完成，发现 {len(findings)} 个问题")
        return findings

    def _dedupe_failure_traces(self, findings: List[Dict]) -> List[Dict]:
        """同一个端点只保留一条『文件上传-异常响应』Info 留痕。

        非 2xx 时 scan() 会用 15 个测试文件 + 多个绕过组合反复打同一个端点，
        每次都可能命中同一条错误指纹 ⇒ 同一个端点堆出十几条同型 Info。
        这里按 url 去重（保留第一条），其余留痕（High/路径泄露/端点发现）一律不动。
        """
        seen = set()
        out = []
        for f in findings:
            if str(f.get('type') or '').startswith(self._FAILURE_TRACE_TYPE):
                key = str(f.get('url') or '')
                if key in seen:
                    continue
                seen.add(key)
            out.append(f)
        return out

    def _collapse_access_findings(self, findings: List[Dict]) -> List[Dict]:
        """降噪：把同一上传点的"可访问/可执行"逐类型条目聚合为 1 条。

        实测：9 个上传点 × 27 种绕过 = 243 条 Info，占全量 vulnerabilities 约
        75%，把真实高危（LFI / CRLF / 反序列化）淹在噪声里。
        仅合并同 (url, parameter) 的 `文件上传-可访问/可执行(...)`：severity 取
        最高，绕过类型全量保留在 `bypass_types`，判定依据不丢，只压缩条目数。
        """
        prefix = "文件上传-可访问/可执行"
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        out: List[Dict] = []
        groups: Dict[Tuple[str, str], List[Dict]] = {}
        for f in findings or []:
            if str(f.get("type") or "").startswith(prefix):
                key = (str(f.get("url") or ""), str(f.get("parameter") or ""))
                groups.setdefault(key, []).append(f)
            else:
                out.append(f)

        for (_url, _param), items in groups.items():
            types: List[str] = []
            for f in items:
                d = (str(f.get("type") or "")[len(prefix):].strip().strip("()")
                     or str(f.get("file_type") or ""))
                if d and d not in types:
                    types.append(d)
            best = max(items, key=lambda f: sev_rank.get(
                str(f.get("severity") or "").lower(), 0))
            merged = dict(best)
            merged["type"] = prefix
            merged["bypass_types"] = types
            merged["bypass_count"] = len(types)
            shown = "、".join(types[:8]) + ("等" if len(types) > 8 else "")
            merged["evidence"] = (
                f"{len(types)} 种绕过方式均上传成功且可访问/可执行：{shown}。"
                f"{best.get('evidence') or ''}"
            )
            out.append(merged)

        if findings and len(findings) != len(out):
            logger.info(f"📎 [降噪] 上传可访问类聚合：{len(findings)} -> {len(out)} 条")
        return out


class InfoLeakEngine(BaseEngine):
    """信息泄露检测引擎 - 修复版：降低误报率"""

    name = "info_leak"
    description = "信息泄露检测引擎（误报优化版）"

    SENSITIVE_PATHS = [
        "/.git/HEAD", "/.git/config", "/.git/index", "/.git/logs/HEAD",
        "/.git/refs/heads/master", "/.svn/entries", "/.svn/wc.db",
        "/.hg/hgrc", "/.hg/dirstate",
        "/.env", "/.env.local", "/.env.production", "/.env.development",
        "/.env.example", "/.aws/credentials", "/.aws/config",
        "/.ssh/id_rsa", "/.ssh/authorized_keys", "/.bash_history",
        "/wp-config.php", "/config.php", "/settings.inc.php",
        "/application/config/config.php", "/app/config/parameters.yml",
        "/config/database.php", "/web.config", "/web.xml", "/.htaccess",
        "/.htpasswd", "/nginx.conf", "/php.ini",
        "/backup.zip", "/backup.tar.gz", "/backup.sql", "/db_backup.sql",
        "/dump.sql", "/old.zip", "/old.tar.gz",
        "/composer.json", "/composer.lock", "/package.json",
        "/package-lock.json", "/requirements.txt", "/pom.xml",
        "/gradle.lockfile",  # 2026-10-21：Gradle 构建清单泄露（R16 漏报端点之一）
        "/secrets.js",  # 2026-10-21：前端硬编码密钥文件（GT /secrets.js?q= 漏报端点）
        "/Dockerfile", "/docker-compose.yml", "/Makefile",
        "/error.log", "/access.log", "/debug.log", "/logs/error.log",
        "/logs/access.log", "/var/log/error.log",
        "/swagger.json", "/swagger-ui.html", "/openapi.json",
        "/api-docs", "/api-docs.json", "/docs", "/redoc",
        "/graphql/playground", "/graphiql", "/playground",
        "/v2/api-docs", "/v3/api-docs",
        "/phpinfo.php", "/info.php", "/test.php", "/debug.php",
        "/server-status", "/server-info", "/status", "/health",
        "/actuator/health", "/actuator/info", "/actuator/env",
        "/metrics", "/prometheus",
        "/", "/admin/", "/images/", "/css/", "/js/", "/assets/",
        "/files/", "/media/", "/uploads/", "/download/",
        "/static/", "/public/", "/content/", "/storage/",
        "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
        "/favicon.ico", "/humans.txt", "/security.txt",
        "/.well-known/security.txt",
    ]

    HIGH_RISK_PATHS = [
        '/.git/config', '/.git/HEAD', '/.git/index',
        '/.env', '/.env.local', '/.env.production', '/.env.development',
        '/wp-config.php', '/config.php', '/settings.inc.php',
        '/.aws/credentials', '/.aws/config',
        '/backup.sql', '/db_backup.sql', '/dump.sql',
        '/.ssh/id_rsa', '/.ssh/authorized_keys',
        '/etc/passwd', '/etc/shadow', '/etc/hosts',
        '/proc/self/environ', '/proc/self/cmdline',
        '/web.config', '/web.xml', '/appsettings.json',
        '/secrets.yml', '/secrets.yaml', '/credentials.json',
        '/composer.json', '/composer.lock', '/package.json',
        '/.htaccess', '/.htpasswd'
    ]

    DIRECTORY_LISTING_INDICATORS = [
        "Index of /", "Parent Directory", "<title>Index of",
        "[DIR]", "[TXT]", "[SND]", "Directory Listing",
        "Directory listing", "<pre>", "nginx directory listing",
        "Apache directory listing", "IIS directory listing",
        "Directory: /", "Folder: ",
    ]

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
    # scan 方法（修复：支持 max_paths + 误报过滤）
    # ============================================================

    async def scan(
        self,
        target: str,
        session,
        **kwargs
    ) -> List[Dict]:
        findings = []
        base_url = target.rstrip('/')
        timeout = settings.timeout
        import asyncio  # H.2 扩展：目录列表判定/敏感数据提取是全文正则（≤50 路径×N 模式），纯 CPU 挪线程池

        max_paths = kwargs.get('max_paths')
        if max_paths is None:
            max_paths = kwargs.get('max_payloads', 50)
        if not isinstance(max_paths, int) or max_paths < 1:
            max_paths = 50
        max_paths = min(max_paths, len(self.SENSITIVE_PATHS))

        logger.info(f"🔍 开始信息泄露检测: {target} (扫描 {max_paths}/{len(self.SENSITIVE_PATHS)} 个路径)")

        paths_to_scan = list(self.SENSITIVE_PATHS[:max_paths])

        # 2026-10-21（结构性修复，非单点补洞）：端点池会把 /secrets.js、/gradle.lockfile、
        # /.env 这类**敏感文件本身**当独立端点派给 info_leak（taskgen 无参分支
        # `_noparam_hint_matches` → type=global_scan，target=该文件路径）。而本引擎的语义是
        # 「以 target 为 base 逐个拼接 SENSITIVE_PATHS」，于是拼出 `/secrets.js/.git/HEAD`、
        # `/.env/.env` 这类永 404 的路径 ⇒ 该端点恒 0 finding（R18 的 /secrets.js FN 即此因）。
        # 修法：**仅当 target 本身就是一条待检敏感路径时**改语义 —— 直检 target 自身，
        # 其余清单路径改挂到 origin 根；target 不是敏感文件时保持旧口径（base+path），
        # 免得给普通业务端点的 info_leak 任务凭空多打上百个根路径请求。
        # _self_url：直检用的完整 URL；_self_path：其相对路径（下游 '.git'/'.env' 等语义判据用它）。
        _self_url = ""
        _self_path = ""
        try:
            _tp = _urlparse_url(base_url)
            _tpath = (_tp.path or "")
            if _tp.scheme and _tp.netloc and _tpath.strip("/"):
                _norm_tpath = _tpath if _tpath.startswith("/") else f"/{_tpath}"
                _cand = {_norm_tpath, _norm_tpath.rstrip("/")}
                if _cand & (set(self.SENSITIVE_PATHS) | set(self.HIGH_RISK_PATHS)):
                    _self_path = _norm_tpath
                    _self_origin = f"{_tp.scheme}://{_tp.netloc}"
                    _self_url = _self_origin + _norm_tpath
                    paths_to_scan = [_self_url] + [
                        p for p in self.SENSITIVE_PATHS[:max_paths]
                        if p not in _cand
                    ]
                    logger.info(f"   🎯 target 本身即待检敏感文件，优先直检: {_self_url}")
        except Exception:  # noqa: BLE001 - fail-open：解析不了就退回旧的 base+path 口径
            audit_suppressed()

        for path in paths_to_scan:
            if _self_url and path is _self_url:
                test_url = _self_url
            elif _self_url:
                # 必须挂到 **origin 根**，不是父目录 —— 否则 /.aws/credentials 会拼成
                # http://host/.aws/.git/HEAD（父目录拼接的经典错，R19 首版补丁即栽在这）。
                test_url = _self_origin + path
            else:
                test_url = base_url + path
            _sp = _self_path if (_self_url and path == _self_url) else path
            try:
                resp = await async_get(test_url, session=session, timeout=5)
                if isinstance(resp, tuple):
                    status, text, headers = resp
                else:
                    status = resp.status
                    text = await resp.text()
                    headers = dict(resp.headers)

                if status == 404:
                    continue

                # ===== SPA 全捕获（catch-all）闸门（**单一收口点**）=====
                # 见 docs/records/incidents/2026-09-21-info-leak-spa-catch-all.md —— 事故：一轮 9 条 info_leak **全误报**；SPA 对**任意未知路径**返回同一份兜底页（与随机瞎编路径响应体 **sha256 完全相同**）⇒ 下游所有"路径猜测 + 200 + 关键词"判据**全中**。既然与"不存在路径"逐字节一致，"此文件存在/泄露"的结论不成立 ⇒ 在所有分支之前统一挡掉（与 OAuth / 密码重置 / 后台暴露同一道门，见 `core/catch_all.py`）；判定不可用时放行（fail-open，绝不误杀真 finding）。
                try:
                    from vulnclaw.core.catch_all import is_catch_all

                    if await is_catch_all(test_url, status=status, body=text, session=session):
                        continue
                except Exception:  # noqa: BLE001 - fail-open：判不了就照旧走原判据
                    audit_suppressed()

                if await asyncio.to_thread(self._is_directory_listing, text):
                    findings.append({
                        'url': test_url,
                        'type': f'目录列表: {_sp}',
                        'severity': 'Medium',
                        'evidence': '目录列表已开启，可浏览目录内容',
                        'path': _sp,
                        'status': status,
                        'recommendation': '关闭目录列表功能'
                    })
                    continue

                # ===== 修复：提取敏感数据（已收紧正则） =====
                # 2026-09-21：单点隔离 —— 敏感数据抽取失败**不得**连带跳过本路径后续的
                # .git/.env/备份/日志/robots/API 文档分支。原实现让抽取异常落进外层
                # `except: continue` ⇒ 一次抽取失败 = **整条路径漏检**（已由 internal_ip 的
                # 捕获组元组 bug 实测触发）。现在降级为空结果，继续走其余分支。
                try:
                    sensitive_matches = await asyncio.to_thread(
                        self._extract_sensitive_data, text)
                except Exception as _se:  # noqa: BLE001 - 降级而非跳过
                    logger.debug(f"敏感数据抽取失败（继续走其余分支） {test_url}: {_se}")
                    sensitive_matches = {}
                if sensitive_matches:
                    for label, matches in sensitive_matches.items():
                        # 跳过 aws_secret 的误报（无 aws_key 佐证且出现次数过多）
                        if label == 'aws_secret':
                            if len(matches) > 2 and 'aws_key' not in sensitive_matches:
                                logger.debug(f"      ⏭️ 跳过疑似误报: aws_secret (无 aws_key 佐证，出现 {len(matches)} 次)")
                                continue
                            # 如果匹配到的内容都是纯十六进制，也跳过
                            all_hex = all(re.match(r'^[0-9a-f]+$', m, re.I) for m in matches)
                            if all_hex:
                                logger.debug("      ⏭️ 跳过疑似误报: aws_secret (纯十六进制字符串)")
                                continue

                        severity = 'High' if label in ['aws_key', 'private_key', 'github_token'] else 'Medium'
                        # 如果 label 是 aws_secret 且没有 aws_key 佐证，降低严重性
                        if label == 'aws_secret' and 'aws_key' not in sensitive_matches:
                            severity = 'Low'

                        findings.append({
                            'url': test_url,
                            'type': f'敏感信息泄露: {label}',
                            'severity': severity,
                            'evidence': f'发现 {len(matches)} 个 {label}: {", ".join(matches[:3])}',
                            'path': _sp,
                            'status': status,
                            'matches': matches[:5],
                            'recommendation': '移除响应中的敏感信息'
                        })
                    continue

                if status == 200 and len(text) > 10:
                    if '.git' in _sp:
                        if self._looks_like_git_internals(text):
                            findings.append({
                                'url': test_url,
                                'type': f'Git 仓库泄露: {_sp}',
                                'severity': 'Critical',
                                'evidence': 'Git 文件可访问，可能泄露源代码',
                                'path': _sp,
                                'status': status,
                                'recommendation': '移除 .git 目录或设置访问控制'
                            })
                            continue

                    if '.env' in _sp:
                        if self._looks_like_env_secrets(text):
                            findings.append({
                                'url': test_url,
                                'type': f'环境变量泄露: {_sp}',
                                'severity': 'Critical',
                                'evidence': '环境配置文件可访问，包含敏感信息',
                                'path': _sp,
                                'status': status,
                                'recommendation': '禁止访问 .env 文件'
                            })
                            continue

                    # 见 docs/records/incidents/2026-09-30-backup-file-unreachable-condition.md —— 原判据恒不可达：要求"备份后缀 AND 路径含 .php/.ini/.conf"，而备份归档（/backup.zip 等）都不含这些子串 ⇒ 候选恒为空、这个 High 分支从未产出过 finding。现分两类判定：源码/配置副本沿用原判据；备份归档额外要求响应体具备**备份内容特征**（避免 SPA catch-all 的 200 HTML 壳误报）。
                    _src_backup = _sp.endswith(('.bak', '.old', '.backup', '.swp', '~')) and (
                        '.php' in _sp or '.ini' in _sp or '.conf' in _sp)
                    _upper_text = text[:4096].upper()
                    _archive_backup = _sp.endswith(('.zip', '.tar.gz', '.tgz', '.sql')) and (
                        text[:2] == 'PK'                      # zip 本地文件头魔数
                        or 'INSERT INTO' in _upper_text       # SQL dump 特征
                        or 'CREATE TABLE' in _upper_text
                        or 'DROP TABLE' in _upper_text
                    )
                    if _src_backup or _archive_backup:
                        findings.append({
                            'url': test_url,
                            'type': f'备份文件泄露: {_sp}',
                            'severity': 'High',
                            'evidence': '备份文件可访问，可能包含源代码',
                            'path': _sp,
                            'status': status,
                            'recommendation': '删除备份文件'
                        })
                        continue

                    if 'log' in _sp.lower():
                        # 2026-09-21：在原关键词判据之外加**日志语义门**。
                        # 原判据（正文含 error/exception/warning/fatal）在 SPA 站上必中 ——
                        # 兜底页 JS 里就有 `browserPinError`/`cookieError` 这类标识符，
                        # 于是一批不存在的 log 路径被批量判成"日志文件泄露"（本次 7 条误报）。
                        # 真日志必须有日志行证据：时间戳（ISO / Apache CLF）或异常栈帧。
                        _log_evidence = bool(re.search(
                            r'\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}'      # ISO 时间戳
                            r'|\[\d{1,2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}'          # Apache CLF
                            r'|Traceback \(most recent call last\)'              # Python 栈
                            r'|\bat [\w.$<>]+\([\w.$]+\.java:\d+\)',             # Java 栈帧
                            text or ''))
                        if _log_evidence and any(
                                kw in text.lower()
                                for kw in ['error', 'exception', 'warning', 'fatal']):
                            findings.append({
                                'url': test_url,
                                'type': f'日志文件泄露: {_sp}',
                                'severity': 'Medium',
                                'evidence': '日志文件可访问，包含错误信息',
                                'path': _sp,
                                'status': status,
                                'recommendation': '限制日志文件访问'
                            })
                            continue
                        logger.debug(
                            f"      ⏭️ 跳过疑似误报（无日志行证据，疑 SPA 兜底页）: {test_url}")

                    if any(kw in _sp.lower() for kw in ['swagger', 'openapi', 'api-docs', 'graphql']):
                        if '{"' in text or '{"openapi"' in text or '{"swagger"' in text:
                            findings.append({
                                'url': test_url,
                                'type': f'API 文档泄露: {_sp}',
                                'severity': 'Low',
                                'evidence': 'API 文档可访问，可能泄露 API 结构',
                                'path': _sp,
                                'status': status,
                                'recommendation': '限制 API 文档访问或移除'
                            })
                            continue

                    if _sp in ['/robots.txt', '/sitemap.xml']:
                        # 2026-09-21：加**语义门** —— 真 robots.txt/sitemap.xml 必是纯文本/XML 形态；
                        # 返回 HTML（含 SPA 兜底页）一律不算。原判据只有"路径在清单里 + 200"，
                        # 兜底页必然命中（本次 2 条误报：/robots.txt、/sitemap.xml 与随机
                        # 瞎编路径响应体 sha256 完全相同、均为 text/html 3496B）。
                        _head = (text or '').lstrip()[:600].lower()
                        _looks_like = (
                            'user-agent' in _head or 'disallow' in _head
                            or 'sitemap:' in _head or _head.startswith('<?xml')
                            or '<urlset' in _head
                        )
                        _hdr_ct = ''
                        try:
                            for _k, _v in (headers or {}).items():
                                if str(_k).lower() == 'content-type':
                                    _hdr_ct = str(_v).lower()
                                    break
                        except Exception:  # noqa: BLE001 - 头不可用不阻断
                            _hdr_ct = ''
                        if _looks_like and 'text/html' not in _hdr_ct:
                            findings.append({
                                'url': test_url,
                                'type': f'信息文件: {_sp}',
                                'severity': 'Info',
                                'evidence': f'{_sp} 可访问，可能泄露目录结构',
                                'path': _sp,
                                'status': status,
                                'recommendation': '检查是否包含敏感路径'
                            })
                            continue
                        logger.debug(
                            f"      ⏭️ 跳过疑似误报（非 robots/XML 语义，疑 SPA 兜底页）: {test_url}")

            # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— 原 `except asyncio.TimeoutError` 恒不可达（async_get 超时是**返回值** status=0 而非异常）；与原语义完全等价（两个 handler 都是 log+continue）⇒ 删除后行为零变化，超时场景仍由下面的通用 handler 覆盖。
            except Exception as e:  # noqa: BLE001
                logger.debug(f"信息泄露检测失败 {path}: {e}")
                continue

        try:
            resp = await async_get(target, session=session, timeout=timeout)
            if isinstance(resp, tuple):
                headers = resp[2] if len(resp) > 2 else {}
            else:
                headers = resp.headers

            header_leaks = self._check_header_leaks(headers)
            for leak in header_leaks:
                findings.append(leak)
        except Exception as e:  # noqa: BLE001
            logger.debug(f"响应头检测失败: {e}")

        logger.info(f"✅ 信息泄露检测完成，发现 {len(findings)} 个问题")
        return findings

    # ============================================================
    # 辅助方法
    # ============================================================

    # ===== 敏感文件暴露判据（2026-11-08 收紧）=====
    # 旧口径：.git 分支只要正文出现 'ref:' 或 'commit'、.env 分支只要出现
    # 'DB_'/'API_'/'SECRET'/'KEY'/'PASSWORD' 之一就判 Critical ⇒ 普通页面里
    # 一句 "commit message"、一个 "KEY" 表单字段就能伪造出「仓库/密钥泄露」。
    # 现口径：只认**专有**形态 ——
    #   .git/config ⇒ '[core]' / '[remote "…"]' 段
    #   .git/HEAD  ⇒ 'ref: refs/heads/…'
    #   .git/logs  ⇒ '<sha> commit <sha>' 回移行
    #   .git/index  ⇒ '<mode> <sha> <stage>\t<path>' 索引行
    #   .env       ⇒ 凭据型变量赋值（变量名段命中 KEY/SECRET/PASSWORD/TOKEN…）
    _GIT_INTERNAL_PATTERNS = (
        re.compile(r'(?mi)^\s*\[core\]\s*$'),
        re.compile(r'(?mi)^\s*\[remote\s+"[^"]*"\]\s*$'),
        re.compile(r'(?mi)^\s*ref:\s*refs/(?:heads|tags|remotes)/'),
        re.compile(r'(?mi)^\s*[0-9a-f]{7,40}\s+commit\s+[0-9a-f]{7,40}'),
        re.compile(r'(?m)^\d{6}\s+[0-9a-f]{40}\s+\d+\t'),
        re.compile(r'(?i)unnamed repository; edit this file'),
    )

    #: 凭据型变量名段（小写比较）—— 命中即视为 .env 里的敏感配置
    _ENV_CREDENTIAL_NAME_SEGMENTS = frozenset({
        'key', 'keys', 'apikey', 'secret', 'secrets', 'token', 'tokens',
        'password', 'passwd', 'pwd', 'credential', 'credentials',
        'privatekey', 'accesskey', 'sessionkey', 'signingkey',
        'encryptionkey', 'authtoken', 'passphrase',
    })

    def _looks_like_git_internals(self, text: str) -> bool:
        """只认 Git 仓库内部的**专有**形态，不认正文里的泛词 'commit'。"""
        if not text:
            return False
        return any(p.search(text) for p in self._GIT_INTERNAL_PATTERNS)

    def _looks_like_env_secrets(self, text: str) -> bool:
        """只认 .env 里的**凭据型**变量赋值（KEY=/SECRET=/PASSWORD= …）。

        变量名按 '_' 切段后逐段比对 ⇒ 'monkey=' 这类普通单词不误命中；
        APP_NAME / APP_ENV / LOG_LEVEL / APP_DEBUG / DB_HOST 等非凭据变量不认。
        """
        if not text:
            return False
        for line in text.splitlines():
            m = re.match(r'\s*([A-Za-z_][A-Za-z0-9_]*)\s*=', line)
            if not m:
                continue
            name = m.group(1).lower()
            if name in self._ENV_CREDENTIAL_NAME_SEGMENTS:
                return True
            if any(seg in self._ENV_CREDENTIAL_NAME_SEGMENTS
                   for seg in name.split('_')):
                return True
        return False

    def _is_directory_listing(self, text: str) -> bool:
        text_lower = text.lower()
        for indicator in self.DIRECTORY_LISTING_INDICATORS:
            if indicator.lower() in text_lower:
                return True
        return False

    # ============================================================
    # 修复：_extract_sensitive_data（核心修复）
    # ============================================================
    def _extract_sensitive_data(self, text: str) -> Dict[str, List[str]]:
        """提取敏感信息 - 修复版：大幅降低误报率

        2026-10-03 加输入长度上限（ReDoS 防护）：下游是 15+ 条正则对**全文**逐条
        `re.findall`，而 `text` 上游只受 `MAX_RESPONSE_SIZE`（默认 **50MB**）约束
        ⇒ 目标方（攻击者）只要返回一段不含`@` 的长base64/字典文本，就能让
        `email` 模式退化��� **Θ(n²) 多项式回溯**（1MB 即可让单核跑数分钟），
        50MB 则完全不可完成。真实敏感信息不会出现在"前若干 MB 之外"才有意义的位置，
        故截断是安全的。截断必须发生在**三次预清理 sub之后**（那三次 sub 自身是
        线性的，且能显著缩短正文）。
        """
        import re
        result = {}

        # 先移除 Base64 图片/字体数据，避免误报
        text = re.sub(r'data:image/[^;]+;base64,[A-Za-z0-9+/=]+', '[BASE64_IMAGE]', text)
        text = re.sub(r'data:font/[^;]+;base64,[A-Za-z0-9+/=]+', '[BASE64_FONT]', text)
        # 移除 CSS 中的哈希值
        text = re.sub(r'[a-f0-9]{32,64}(?=[;\s\}])', '[CSS_HASH]', text, flags=re.I)

        # ReDoS 护栏：见docstring。2MB 足以覆盖绝大多数真实页面的全部敏感信息。
        if len(text) > _SENSITIVE_SCAN_LIMIT:
            logger.info(
                f"[sensitive] 正文 {len(text)} 字节超过扫描上限 {_SENSITIVE_SCAN_LIMIT}，"
                f"仅扫描前 {_SENSITIVE_SCAN_LIMIT} 字节（防 ReDoS）"
            )
            text = text[:_SENSITIVE_SCAN_LIMIT]

        patterns = {
            # 邮箱：本地部分与总长都加上界（RFC 5321local-part ≤ 64、域名 ≤ 253）。
            # 去掉无界 `+` 后单次匹配从 O(n) 降到 O(64) ⇒ 消除 Θ(n²)，
            # 而**真实邮箱一律在界内**⇒ 检测能力零损失（原先超长的只是误报）。
            'email': r'[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,252}\.[a-zA-Z]{2,24}',
            'phone': r'1[3-9]\d{9}',
            'id_card': r'\d{18}|\d{17}X',
            'credit_card': r'\d{16,19}',
            # AWS Access Key：以 AKIA/ASIA 开头，长度 16/20
            'aws_key': r'AKIA[0-9A-Z]{16}',
            # AWS Secret Key：长度 40，必须包含大小写字母混合，前后不能有字母数字
            'aws_secret': r'(?<![A-Za-z0-9/+=])(?=.*[a-z])(?=.*[A-Z])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])',
            # JWT：必须在常见上下文中
            'jwt': r'(?:Bearer\s+|Authorization:\s*["\']?|["\'](?:token|access_token|refresh_token|id_token)["\']\s*[:=]\s*["\']?)eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
            'google_api_key': r'AIza[0-9A-Za-z\\-_]{35}',
            'github_token': r'gh[pousr]_[A-Za-z0-9]{36}',
            'slack_webhook': r'hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,10}/B[a-zA-Z0-9_]{8,10}/[a-zA-Z0-9_]{24}',
            'stripe_key': r'[sr]k_(live|test)_[0-9a-zA-Z]{24}',
            'openai_key': r'sk-[a-zA-Z0-9]{40,128}',
            'private_key': r'-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
            # 见 docs/records/incidents/2026-09-21-capture-group-findall-tuple.md —— 内层分组必须写成**非捕获组** `(?:...)`：带捕获组时 `re.findall` 返回**元组**，喂给下方 `re.match` 会 TypeError，而该异常被路径级 `except: continue` 吞掉 ⇒ 正文里出现内网 IP 样式字符串就会让整条路径所有检测被跳过（漏报）。
            'internal_ip': r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})',
            'database_dsn': r'(mysql|postgresql|mongodb|redis|sqlite)://[^"\'\s<>]+',
        }

        for label, pattern in patterns.items():
            matches = re.findall(pattern, text, re.I)
            if matches:
                filtered = []
                for m in set(matches):
                    # 见 docs/records/incidents/2026-09-21-capture-group-findall-tuple.md —— 带捕获组的模式会让 re.findall 返回**元组**，直接喂给 re.match 会 TypeError（并让整条路径检测被 except 跳过 ⇒ 漏报）。
                    # 这里统一压平成字符串，任何后续新增模式都不会再触发同一坑。
                    if isinstance(m, tuple):
                        m = next((x for x in m if isinstance(x, str) and x), "")
                    if not isinstance(m, str) or not m:
                        continue
                    # 跳过纯十六进制（可能是哈希或 CSS 类名）
                    if re.match(r'^[0-9a-f]{16,128}$', m, re.I) and not re.match(
                        r'^(?:AKIA|ASIA|sk-|gh_)', m, re.I
                    ):
                        continue
                    # 跳过包含明显 CSS/JS 特征的
                    if any(x in m for x in ['.css', '.js', '.png', '.jpg', '.gif', '.svg', '.woff', '.ttf']):
                        continue
                    # 跳过全是数字的（可能是随机数）
                    if re.match(r'^\d+$', m) and len(m) > 10:
                        continue
                    filtered.append(m)
                if filtered:
                    result[label] = filtered[:5]

        # 如果同时匹配到 aws_secret 和 aws_key，保留 aws_key 更可靠
        if 'aws_secret' in result and result.get('aws_key'):
            # 有 aws_key 佐证，保留
            pass
        elif 'aws_secret' in result and len(result.get('aws_secret', [])) > 2:
            # 没有 aws_key 且出现多次，标记为可疑
            result['_note'] = 'aws_secret 出现多次且无 aws_key 佐证，可能为误报'

        return result

    def _check_header_leaks(self, headers: Dict) -> List[Dict]:
        findings = []
        server = headers.get('Server', '')
        if server:
            if re.search(r'\d+\.\d+\.\d+', server):
                findings.append({
                    'url': '',
                    'type': 'Server 头版本泄露',
                    'severity': 'Low',
                    'evidence': f'Server: {server}',
                    'recommendation': '隐藏或移除版本号'
                })

        x_powered_by = headers.get('X-Powered-By', '')
        if x_powered_by:
            findings.append({
                'url': '',
                'type': 'X-Powered-By 头泄露技术栈',
                'severity': 'Low',
                'evidence': f'X-Powered-By: {x_powered_by}',
                'recommendation': '移除 X-Powered-By 头'
            })

        x_aspnet = headers.get('X-AspNet-Version', '')
        if x_aspnet:
            findings.append({
                'url': '',
                'type': 'ASP.NET 版本泄露',
                'severity': 'Low',
                'evidence': f'X-AspNet-Version: {x_aspnet}',
                'recommendation': '移除 X-AspNet-Version 头'
            })

        x_aspnet_mvc = headers.get('X-AspNetMvc-Version', '')
        if x_aspnet_mvc:
            findings.append({
                'url': '',
                'type': 'ASP.NET MVC 版本泄露',
                'severity': 'Low',
                'evidence': f'X-AspNetMvc-Version: {x_aspnet_mvc}',
                'recommendation': '移除 X-AspNetMvc-Version 头'
            })

        x_generator = headers.get('X-Generator', '')
        if x_generator:
            findings.append({
                'url': '',
                'type': 'X-Generator 头泄露技术信息',
                'severity': 'Info',
                'evidence': f'X-Generator: {x_generator}',
                'recommendation': '移除 X-Generator 头'
            })

        return findings


