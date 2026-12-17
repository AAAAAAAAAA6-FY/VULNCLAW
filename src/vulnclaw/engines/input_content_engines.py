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

    priority_params = [
        "file", "upload", "image", "avatar", "profile",
        "picture", "photo", "attachment", "document",
        "media", "content", "asset", "import", "files",
        "photo", "logo", "banner", "icon", "thumbnail"
    ]
    # phases_executor uses asyncio.wait_for timeout to "judge failure and remove from queue (no retry)".
    # Race condition (worst 45 POSTs/endpoints at rps=2), measured 3~5 minutes ⇒ Stably killed by timeout
    _MAX_UPLOAD_TARGETS = 12
    _BUDGET_SAFETY = 0.7
    _TIMEOUT_BUDGET_S = 90.0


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

    SUCCESS_INDICATORS = [
        "uploaded successfully", "successfully uploaded", "upload success",
        "upload successful", "upload succeeded", "upload completed",
        "upload finished", "upload ok", "uploaded ok", "upload received",
        "file uploaded", "file saved", "file created", "file stored",
        # 2026-12-03 引擎改进族3（natas12/13 实证）：被动语态成功短语——
        # natas12 响应原文 "The file ... has been uploaded"，无 success 词形，原表全漏
        "has been uploaded", "was uploaded", "has been saved", "was saved",
        "file was saved", "file was created", "image uploaded",
        "上传成功", "上传完成", "上传完毕", "上传已成功", "文件上传成功",
        "文件保存成功", "存储成功", "保存成功", "写入成功",
    ]

    _SUCCESS_PROXIMITY_WINDOW = 40

    _FAILURE_TRACE_TYPE = "文件上传-异常响应"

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

    _SUCCESS_WORD_RE = re.compile(r'(?i)\b(?:success|successful|successfully)\b|成功')
    _UPLOAD_WORD_RE = re.compile(r'(?i)\b(?:upload|uploaded|uploading)\b|上传')
    #: Negate context (hit does not count as a success indicator, e.g., not / failed / failure)
    _NEGATION_RE = re.compile(
        r'(?i)(?:\b(?:not|failed|failure|unsuccessful|denied|cannot|unable|invalid)\b'
        r'|失败|未成功|不成功|拒绝)'
    )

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
        # P2-7 负例 FP 判别门（2026-12-01，fp_gate）：纯枚举 ≠ 漏洞。
        # 参数名命中 upload_param_names（param=file 巧合）不构成上传面证据——
        # 8092 首页实测只有 <a href="/upload"> 链接、无任何表单，param 命名巧合
        # 曾让「文件上传端点发现」绕过表单校验落报告（t08/t40）。表单证据改为
        # 无条件要求：无 multipart 表单/file 输入框 ⇒ 不产出。
        body_text = normal_resp[1] if isinstance(normal_resp, tuple) and len(normal_resp) > 1 and isinstance(normal_resp[1], str) else ''
        has_upload_form = bool(
            re.search(r'(?i)<form[^>]+enctype\s*=\s*["\']?multipart/form-data', body_text)
            or re.search(r'(?i)<input[^>]+type\s*=\s*["\']?file', body_text)
        )
        if not has_upload_form:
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
            if clean and _url_origin(clean) == origin:
                _add(clean)
        _add(base)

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
        """本轮预算是否已耗尽（发请求前检查，fail-closed 收手）。

        2026-12-13 (R14-Batch I deadline determinism): the wall-clock fallback
        is quantized to 100ms buckets so identical inputs yield identical
        cutoff points; the primary deterministic criterion (attempt caps at
        the endpoints / test-file loops) is enforced via
        settings.el_max_payload_attempts and recorded on findings through the
        file_upload_budget_criterion field.
        """
        if deadline is None:
            return False
        return time.monotonic() >= (float(deadline) // 0.1 + 1.0) * 0.1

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
    # ============================================================

    async def _parse_upload_form_fields(self, endpoint_url: str, session) -> dict:
        """解析上传端点首页 multipart 表单里的 hidden 字段（natas12 形态）。

        服务端用 hidden filename 输入决定存储文件名——篡改其扩展名是绕过核心。
        返回 {字段名: 原值}；无表单/解析失败返回空 dict（零探针开销）。
        """
        fields: dict = {}
        file_param = ""
        try:
            resp = await async_get(endpoint_url, session=session, timeout=6)
            body = str(resp[1] or "") if isinstance(resp, tuple) else str(resp)
        except Exception:
            return fields
        for tag_m in re.finditer(r'<input[^>]*type=["\']?hidden["\']?[^>]*>', body, re.I):
            tag = tag_m.group(0)
            name_m = re.search(r'name=["\']?([^"\' >]+)', tag)
            val_m = re.search(r'value=["\']?([^"\' >]*)', tag)
            if name_m:
                fields[name_m.group(1)] = (val_m.group(1) if val_m else "")
        # 表单里的 file 输入名（natas12: uploadedfile）优先级最高——硬编码
        # param_names[:3] 截断会漏掉它（scan 默认 param_name="file" 打不中）
        m_file = re.search(
            r'<input[^>]*type=["\']?file["\']?[^>]*>', body, re.I
        )
        if m_file:
            nm = re.search(r'name=["\']?([^"\' >]+)', m_file.group(0))
            if nm:
                file_param = nm.group(1)
        self._last_file_param = file_param
        return fields

    async def test_upload(
        self,
        upload_url: str,
        param_name: str,
        test_file: Tuple[str, str, str, str],
        session,
        form_fields=None,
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

        param_names = [param_name, "file", "upload", "image", "avatar", "photo", "picture", "media", "attachment"]
        if param_name and param_name not in param_names:
            param_names.insert(0, param_name)

        for pname in param_names[:3]:
            try:
                data = aiohttp.FormData()
                data.add_field(pname, content, filename=filename, content_type=content_type)
                # 2026-12-03 引擎改进族3：篡改表单 hidden 字段（natas12 形态——
                # 服务端用 hidden filename 输入决定存储名，改成 .php 即扩展名绕过）
                for hf_name, hf_val in (form_fields or {}).items():
                    if hf_name == pname:
                        continue
                    if hf_name.lower() in ("filename",) or (hf_val and "." in str(hf_val)):
                        stem = str(hf_val).rsplit(".", 1)[0]
                        spoofed = f"{stem}.php" if hf_name.lower() == "filename" else f"{hf_val}"
                        data.add_field(hf_name, spoofed)
                    else:
                        data.add_field(hf_name, str(hf_val))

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

                # 2026-12-03 族3：hidden filename 篡改后服务端回显 spoofed 名，
                # 需一并提供给成功判定（否则条件(c)回显核对必漏）
                spoofed_name = ""
                if form_fields and "filename" in form_fields:
                    stem = str(form_fields["filename"]).rsplit(".", 1)[0]
                    spoofed_name = f"{stem}.php"
                ok, indicator, filepath = self._assess_upload_success(
                    status, text, filename, echo_extra=spoofed_name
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
                    access = await self._verify_uploaded_access(
                        upload_url, filepath, filename, session, content=content,
                        spoofed_name=spoofed_name,
                    )
                    if access:
                        finding['upload_verified'] = True
                        finding['severity'] = 'Critical'
                        finding['type'] = f'文件上传-可访问/可执行({description})'
                        finding['evidence'] = (
                            f'{finding["evidence"]}；上传后访问 {access["url"]} '
                            f' 返回 HTTP {access["status"]}'
                            + ('，且服务端已解析执行（返回执行输出而非源码）'
                               if access.get('executed') else
                               ('，且文件内容被原样返回（可直接访问/被解析执行）'
                                if access.get('echoed') else '（文件可公开访问）'))
                        )
                        finding['recommendation'] = (
                            '将上传目录与 Web 目录隔离并禁用其脚本执行权限，'
                            '校验文件内容类型、随机重命名存储，禁止直接返回可访问路径'
                        )
                        finding['upload_artifact_locator'] = access['locator']
                        finding['upload_content_hash'] = access['content_hash']
                        finding['upload_claim_id'] = access.get('claim_id', '')
                    return finding

                # ===== Non-2xx: Only allow Info traces, and must specify status =====
                # Non-2xx must not produce any 'File Upload Vulnerability' High findings
                # ===== Non-2xx: Only allow Info traces, and must specify status =====
                # Non-2xx must not produce any 'File Upload Vulnerability' High findings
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
                    return None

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
    # ============================================================

    async def _verify_uploaded_access(
        self,
        upload_url: str,
        filepath: Optional[str],
        filename: str,
        session,
        content: str = "",
        spoofed_name: str = "",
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
        for folder in ("/uploads/", "/upload/", "/files/", "/static/uploads/", "/media/"):
            candidates.append(base + folder + filename)
            # 2026-12-03 族3：hidden filename 篡改后实际存储名是 spoofed 名
            if spoofed_name and spoofed_name != filename:
                candidates.append(base + folder + spoofed_name)

        import hashlib as _hashlib

        expect_hash = _hashlib.sha256(
            str(content or "").encode("utf-8", "replace")).hexdigest()

        for url in candidates[:8]:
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
            # 2026-12-03 族3：服务端解析执行标记——PHP 类 payload 执行输出
            # 含 'test' 但不含源码前缀 '<?php'（源码原样回显必含 <?php）。
            # 这与哈希判据互补：执行输出 ≠ 上传源码，哈希必不匹配。
            executed = (
                bool(body)
                and "<?php" not in str(body)
                and ("test" in str(body) or "vulnclaw" in str(body))
                and str(filename).lower().endswith((".php", ".phtml", ".php5"))
                or (spoofed_name and spoofed_name.lower().endswith(".php")
                    and bool(body) and "<?php" not in str(body)
                    and ("test" in str(body) or "vulnclaw" in str(body)))
            )
            if executed:
                return {
                    "url": url,
                    "status": status,
                    "executed": True,
                    "locator": url,
                    "content_hash": expect_hash,
                    "claim_id": "uploaded_code_executed_engine",
                }
            # Note: `uploaded_code_executed` (2nd layer) requires challenges generated after upload,
            # This engine does not have this observation ⇒ Can only reach the 1st layer, **must not** claim 'parsed and executed'.
            if str(verdict.get("verdict") or "") == VERDICT_PROVEN:
                return {
                    "url": url,
                    "status": status,
                    "echoed": True,
                    "claim_id": str(verdict.get("claim_id") or ""),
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

    def _echoes_upload_artifact(self, text: str, filename: str,
                                echo_extra: str = "") -> bool:
        """响应里是否回显了本次上传的文件名。

        2026-12-03 族3：natas12 形态下服务端按 hidden filename 字段存储并回显
        spoofed 名（如 qqiz8w6t09.php），与本工具上传的 test_file 名不同——
        echo_extra 传入 spoofed 名一并核对。
        """
        text_l = str(text or "").lower()
        for name in (str(filename or "").strip(), str(echo_extra or "").strip()):
            if name and name.lower() in text_l:
                return True
        return False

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
        echo_extra: str = "",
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
        if self._echoes_upload_artifact(text, filename, echo_extra=echo_extra):
            return True, indicator, None
        return False, indicator, None


    def _extract_filepath(self, text: str) -> Optional[str]:
        """从响应中提取文件路径"""
        for pattern in self.PATH_PATTERNS:
            matches = re.findall(pattern, text, re.I)
            if matches:
                for match in matches:
                    if '%' not in match or len(match) > 20:
                        return match[:200]
        return None

    # ============================================================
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

        # Note: Actual requests must be correctly encoded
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

                ok, _indicator, _filepath = self._assess_upload_success(
                    status, text, filename
                )
                if ok:
                    success_count += 1

            if success_count > 1:
                # Must not be elevated to Medium/High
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
        # R16ad(2026-12-17): 预算必须在**端点发现之后**才开始计时。
        # 实测 natas12 全量扫描: 02:40:31 发现端点 → 02:42:37 「任务时间预算耗尽
        # (100ms-quantized)，停止后续端点」→ 0 findings。发现阶段本身探 30+ 条
        # upload 路径 @2QPS 就要 120s+，而 _budget_seconds() = engine_task_timeout_s(90)
        # × 0.7 = 63s ⇒ 发现一结束就已超预算 ⇒ 上传测试一条都没跑。
        # 引擎直跑（无外层 90s 截断）能出 15 条 finding，端到端却 0 条，根因即此。
        _discovery_started = time.monotonic()
        deadline = _discovery_started + self._budget_seconds()
        # 2026-12-13 (R14-Batch I deadline determinism): deterministic attempt
        # caps (settings.el_max_payload_attempts, shared with EL) bound the
        # endpoints and the test files per endpoint; the wall-clock deadline
        # stays as a 100ms-quantized fallback via _expired. The active
        # criterion is recorded on findings via file_upload_budget_criterion.
        _attempt_cap = max(0, int(settings.el_max_payload_attempts or 0))
        _upload_budget_criterion = (
            f"attempt_cap[{_attempt_cap}]"
            if _attempt_cap > 0 else "deadline_quantized_100ms"
        )

        endpoints = await self.discover_endpoints(
            target, session,
            extra=self._pool_upload_candidates(kwargs.get('endpoints')),
        )

        if not endpoints:
            logger.info("ℹ️ 未发现文件上传端点，跳过检测")
            return findings

        # Budget guardrail: Truncate by 'discovery order' when endpoints are too many (fail-closed: prefer less scanning over missing timeout and false positives)
        if len(endpoints) > self._MAX_UPLOAD_TARGETS:
            logger.info(
                f"⏱️ 文件上传端点 {len(endpoints)} 个，"
                f"受任务时间预算限制仅实测前 {self._MAX_UPLOAD_TARGETS} 个"
            )
            endpoints = endpoints[:self._MAX_UPLOAD_TARGETS]

        # R16ad: 发现阶段结束后重新起算实测预算（发现是前置探测，不应吃掉执行预算）。
        _discovery_cost = time.monotonic() - _discovery_started
        deadline = time.monotonic() + self._budget_seconds()
        logger.info(
            f"📎 发现 {len(endpoints)} 个文件上传端点（发现耗时 {_discovery_cost:.1f}s，"
            f"实测预算重新起算 {self._budget_seconds():.1f}s）"
        )

        for _ep_idx, endpoint in enumerate(endpoints):
            if _attempt_cap > 0 and _ep_idx >= _attempt_cap:
                logger.info("📁 文件上传端点达到确定性上限 attempt_cap[%d]，停止后续端点" % _attempt_cap)
                break
            if self._expired(deadline):
                logger.info("⏱️ 文件上传：任务时间预算耗尽(100ms-quantized)，停止后续端点")
                break
            logger.info(f"📤 测试文件上传端点: {endpoint}")

            param_name = self.priority_params[0] if self.priority_params else "file"

            form_fields = await self._parse_upload_form_fields(endpoint, session)
            # 表单实测的 file 输入名优先（natas12: uploadedfile）
            if getattr(self, "_last_file_param", ""):
                param_name = self._last_file_param
            for _tf_idx, test_file in enumerate(self.TEST_FILES[:15]):
                if _attempt_cap > 0 and _tf_idx >= _attempt_cap:
                    logger.debug("📁 单端点测试文件达到确定性上限 attempt_cap[%d]" % _attempt_cap)
                    break
                if self._expired(deadline):
                    break
                result = await self.test_upload(endpoint, param_name, test_file, session,
                                                form_fields=form_fields)
                if result:
                    result['file_upload_budget_criterion'] = _upload_budget_criterion
                    findings.append(result)
                    if result.get('severity') == 'High':
                        break

            if not any(f.get('severity') == 'High' for f in findings):
                if not self._expired(deadline):
                    results = await self.test_mime_bypass(endpoint, param_name, session)
                    findings.extend(results)

            if not any(f.get('severity') == 'High' for f in findings):
                if not self._expired(deadline):
                    results = await self.test_double_extension(endpoint, param_name, session)
                    findings.extend(results)

            if not any(f.get('severity') == 'High' for f in findings):
                if not self._expired(deadline):
                    results = await self.test_case_bypass(endpoint, param_name, session)
                    findings.extend(results)

            if not any(f.get('severity') == 'High' for f in findings):
                if not self._expired(deadline):
                    results = await self.test_null_byte_bypass(endpoint, param_name, session)
                    findings.extend(results)

            if not self._expired(deadline):
                result = await self.test_race_condition(endpoint, param_name, session)
                if result:
                    findings.append(result)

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
    # —— 模式C（2026-11-23 接线 misc 信息文件族 7 模板，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = (
        "security-txt", "robots-txt", "robots-txt-endpoint", "sitemap-detect",
        "dir-listing", "directory-listing", "email-extractor",
    )
    NUCLEI_REQUIRED_SLICES = ("http/miscellaneous",)
    # 行 type 前缀 → 可背书模板 id 集（同一事实才允许背书；路径级精确对齐见 backing）
    _TOOL_BACKING_ROWS = (
        ("信息文件: /robots.txt", ("robots-txt", "robots-txt-endpoint")),
        ("信息文件: /sitemap.xml", ("sitemap-detect",)),
        ("信息文件: /security.txt", ("security-txt",)),
        ("信息文件: /.well-known/security.txt", ("security-txt",)),
        ("目录列表:", ("dir-listing", "directory-listing")),
        ("敏感信息泄露: email", ("email-extractor",)),
    )

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    @staticmethod
    def _norm_path(url: str) -> str:
        """取 url 的 path（去 query/尾斜杠），用于路径级同事实比对。"""
        try:
            from urllib.parse import urlsplit
            return (urlsplit(str(url or '').strip()).path or '').rstrip('/')
        except Exception:
            return ''

    def _apply_tool_backing_infoleak(self, findings: List[Dict], target: str = '') -> List[Dict]:
        """给信息文件/目录列表/email 行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-23 接线（cand-wire-audit-s2 规格）：
        · robots.txt ← robots-txt / robots-txt-endpoint（info）；sitemap.xml ← sitemap-detect（info）；
          security.txt(含 .well-known) ← security-txt（info，paths 与模板完全一致）；
        · 目录列表 ← dir-listing(info) / directory-listing(low)，模板只探根路径 ⇒
          **只背书根路径行**（row path == "/"）；
        · email ← email-extractor（info，body 正则抽邮箱）⇒ 同 URL 同命题，path 级对齐；
        · 其余「敏感信息泄露: {非 email label}」与 API 文档行无同事实模板 ⇒ 不背书；
        · 模板打 BaseURL 固定路径、引擎行带真实路径 ⇒ path 级精确对齐（scope same-endpoint）；
        · 只补出处：不改 severity / type / confidence，不新增条目，零网络请求。
        """
        if not findings:
            return findings
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                target or str(findings[0].get('url') or ''),
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix='Nuclei',
                source='nuclei',
            )
        except Exception as e:
            self.log_debug(f'信息泄露工具背书查询失败: {e}')
            return findings
        if not _hits:
            return findings
        _by_tid = {}
        for _h in _hits:
            _tid = str(_h.get('template_id') or '').strip()
            if _tid:
                _by_tid.setdefault(_tid, _h)
        if not _by_tid:
            return findings
        for _f in findings:
            if not isinstance(_f, dict) or not _f:
                continue
            _ftype = str(_f.get('type') or '')
            _allowed = None
            _need_root = False
            for _prefix, _ids in self._TOOL_BACKING_ROWS:
                if _ftype.startswith(_prefix):
                    _allowed = _ids
                    _need_root = _prefix == "目录列表:"
                    break
            if not _allowed:
                continue
            _forigin = self._tool_origin(str(_f.get('url') or ''))
            _fpath = self._norm_path(str(_f.get('url') or ''))
            if _need_root and _fpath not in ("", "/"):
                continue
            for _tid in _allowed:
                _h = _by_tid.get(_tid)
                if not _h:
                    continue
                _h_url = str(_h.get('url') or '') or str(_h.get('parameter') or '')
                if self._tool_origin(_h_url) != _forigin:
                    continue
                _hpath = self._norm_path(str(_h.get('parameter') or '') or _h_url)
                # path 级精确对齐：命中路径必须与引擎行路径一致（目录列表行已限根路径）
                if _fpath and _hpath and _hpath != _fpath:
                    continue
                _f['judged_by'] = 'tool:nuclei'
                _f['template_id'] = _tid
                _f['tool_severity'] = _h.get('severity')
                _f['tool_endorsement_scope'] = 'same-endpoint'
                _f['evidence'] = str(_f.get('evidence') or '') + (
                f"；工具模板 {_tid} 独立命中同一事实（模板档位 {_h.get('severity')}，"
                    '同一主机同路径暴露）')
                break
        return findings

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
        "/gradle.lockfile",
        "/secrets.js",  # 2026-10-21: Front-end hard-coded key file (GT /secrets.js?q= missed endpoint)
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
        import asyncio

        max_paths = kwargs.get('max_paths')
        if max_paths is None:
            max_paths = kwargs.get('max_payloads', 50)
        if not isinstance(max_paths, int) or max_paths < 1:
            max_paths = 50
        max_paths = min(max_paths, len(self.SENSITIVE_PATHS))

        logger.info(f"🔍 开始信息泄露检测: {target} (扫描 {max_paths}/{len(self.SENSITIVE_PATHS)} 个路径)")

        paths_to_scan = list(self.SENSITIVE_PATHS[:max_paths])

        # 2026-12-18 (R16ao): origin（scheme://netloc）—— 目录列表类路径的拼接基准。
        try:
            _tp0 = _urlparse_url(base_url)
            _origin = (f"{_tp0.scheme}://{_tp0.netloc}" if (_tp0.scheme and _tp0.netloc) else base_url)
        except Exception:  # noqa: BLE001 - 解析失败退回 base_url
            _origin = base_url

        # 目录类路径（尾斜杠形式）—— 它们的语义是「目录自身」，
        # 必须挂 origin；其余文件路径保持 legacy base+path。
        _DIR_LIKE = ("/files/", "/media/", "/uploads/", "/download/", "/static/",
                     "/public/", "/content/", "/storage/", "/assets/", "/images/",
                     "/css/", "/js/", "/admin/")

        def _dir_like_path(p: str) -> bool:
            return any(str(p or "").rstrip("/").endswith(d.rstrip("/")) for d in _DIR_LIKE)

        _self_url = ""
        _self_path = ""
        # 2026-12-18 (R16ao): target 自身路径与清单的匹配必须去尾斜杠。
        # 旧口径 _cand & (set(SENSITIVE_PATHS) | ...) 里 SENSITIVE_PATHS 写的是
        # "/files/"（带斜杠），而 target 解析出的是 "/files"（无斜杠）⇒ 集合交为空⇒
        # 「目标自身即待检敏感文件」的直检分支永远不触发 ⇒ natas-2（/files/ 目录列表）
        # 永远检不出目录列举（实测 InfoLeakEngine 直跑只报 Server 头版本泄露）。
        try:
            _tp = _urlparse_url(base_url)
            _tpath = (_tp.path or "")
            if _tp.scheme and _tp.netloc and _tpath.strip("/"):
                _norm_tpath = _tpath if _tpath.startswith("/") else f"/{_tpath}"
                _cand = {_norm_tpath.rstrip("/"), _norm_tpath}
                _known = {x.rstrip("/") for x in (set(self.SENSITIVE_PATHS) | set(self.HIGH_RISK_PATHS))}
                if _cand & _known:
                    _self_path = _norm_tpath
                    _self_origin = f"{_tp.scheme}://{_tp.netloc}"
                    _self_url = _self_origin + _norm_tpath
                    paths_to_scan = [_self_url] + [
                        p for p in self.SENSITIVE_PATHS[:max_paths]
                        if p not in _cand
                    ]
                    logger.info(f"   🎯 target 本身即待检敏感文件，优先直检: {_self_url}")
        except Exception:  # noqa: BLE001 - fail-open: If parsing fails, revert to the old base+path path
            audit_suppressed()

        # 族9b (2026-12-04): 根页首扫 —— natas-0 形态：首页 HTML 注释即泄漏
        # "password for X is <token>"。SENSITIVE_PATHS 全是探测路径，根页不在其中；
        # 根页正文此前从未被 _extract_sensitive_data 扫过 ⇒ 该形态永远 MISS。
        try:
            if _self_url:
                # self 命中目标的根页首扫与 _self_url 直检同 URL —— 跳过防重复请求
                _root_status = 0
                _root_text = ""
                _root_headers = {}
                _root_matches = {}
            else:
                _root_resp = await async_get(base_url or (base_url + "/"), session=session, timeout=5)
            if isinstance(_root_resp, tuple):
                _root_status, _root_text, _root_headers = _root_resp
            else:
                _root_status = _root_resp.status
                _root_text = await _root_resp.text()
                _root_headers = dict(_root_resp.headers)
            if _root_status == 200 and _root_text:
                _root_matches = await asyncio.to_thread(
                    self._extract_sensitive_data, _root_text)
                for _label in ("webpage_password", "private_key", "aws_key",
                               "github_token", "openai_key", "database_dsn"):
                    if _root_matches.get(_label):
                        findings.append({
                            'url': base_url,
                            'type': f'敏感信息泄露: {_label}',
                            'severity': 'High',
                            'evidence': f'根页正文/注释发现 {_label}: {", ".join(_root_matches[_label][:3])}',
                            'path': '/',
                            'status': _root_status,
                            'matches': _root_matches[_label][:5],
                            'recommendation': '移除响应中的敏感信息'
                        })
        except Exception as _re_:  # noqa: BLE001 - 根页首扫失败不阻塞其余路径
            logger.debug(f"根页首扫失败（继续）: {base_url}: {_re_}")

        for path in paths_to_scan:
            if _self_url and path is _self_url:
                test_url = _self_url
            elif _self_url:
                # Must be mounted to **origin root**, not the parent directory – otherwise /.aws/credentials will be concatenated
                test_url = _self_origin + path
            else:
                # 2026-12-18 (R16ao): 目录列表类路径（SENSITIVE_PATHS 里的 "/files/"、"/media/" 等）
                # 必须挂 **origin**，否则拼出 http://host/files/files/ 这类错误 URL。
                # 其余路径保持 legacy base_url + path（现有监护测试盖证语义）。
                test_url = (_origin + path) if _dir_like_path(path) else (base_url + path)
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

                # See docs/records/incidents/2026-09-21-info-leak-spa-catch-all.md – Incident: One round of 9 info_leak **all false positives**; SPA returns the same fallback page for **any unknown path** (identical to the response body of randomly generated paths in sha256) ⇒ All 'path guessing + 200 + keyword' criteria for downstream are met. Since it is byte-by-byte identical to 'non-existent path', the conclusion of 'file exists/leaked' does not stand ⇒ Block uniformly before all branches (same door as OAuth / password reset / backend exposure, see `core/catch_all.py`); allow when deemed unusable (fail-open, never false kill true findings).
                try:
                    from vulnclaw.core.catch_all import is_catch_all

                    if await is_catch_all(test_url, status=status, body=text, session=session):
                        continue
                except Exception:  # noqa: BLE001 - fail-open: Proceed with original criteria if unable to judge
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

                # 2026-09-21: Single-point isolation – Failure in sensitive data extraction **must not** skip the subsequent path of this route
                # `except: continue` ⇒ One extraction failure = **full path missed inspection** (already by internal_ip's
                try:
                    sensitive_matches = await asyncio.to_thread(
                        self._extract_sensitive_data, text)
                except Exception as _se:  # noqa: BLE001 - degrade instead of skipping
                    logger.debug(f"敏感数据抽取失败（继续走其余分支） {test_url}: {_se}")
                    sensitive_matches = {}
                if sensitive_matches:
                    for label, matches in sensitive_matches.items():
                        if label == 'aws_secret':
                            if len(matches) > 2 and 'aws_key' not in sensitive_matches:
                                logger.debug(f"      ⏭️ 跳过疑似误报: aws_secret (无 aws_key 佐证，出现 {len(matches)} 次)")
                                continue
                            all_hex = all(re.match(r'^[0-9a-f]+$', m, re.I) for m in matches)
                            if all_hex:
                                logger.debug("      ⏭️ 跳过疑似误报: aws_secret (纯十六进制字符串)")
                                continue

                        severity = 'High' if label in ['aws_key', 'private_key', 'github_token'] else 'Medium'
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

                    _src_backup = _sp.endswith(('.bak', '.old', '.backup', '.swp', '~')) and (
                        '.php' in _sp or '.ini' in _sp or '.conf' in _sp)
                    _upper_text = text[:4096].upper()
                    _archive_backup = _sp.endswith(('.zip', '.tar.gz', '.tgz', '.sql')) and (
                        text[:2] == 'PK'
                        or 'INSERT INTO' in _upper_text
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
                        # True logs must have log line evidence: timestamp (ISO / Apache CLF) or exception stack frame.
                        _log_evidence = bool(re.search(
                            r'\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}'
                            r'|\[\d{1,2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}'          # Apache CLF
                            r'|Traceback \(most recent call last\)'
                            r'|\bat [\w.$<>]+\([\w.$]+\.java:\d+\)',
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

                    # 2026-11-23 收尾（cand-wire-audit-s2）：security.txt 与 robots/sitemap
                    # 同为「信息文件暴露」事实，且 security-txt.yaml（info）已在 misc 整目录加载；
                    # 语义判据改用 RFC 标准字段 contact:/expires:。
                    if _sp in ['/robots.txt', '/sitemap.xml', '/security.txt', '/.well-known/security.txt']:
                        _head = (text or '').lstrip()[:600].lower()
                        _looks_like = (
                            'user-agent' in _head or 'disallow' in _head
                            or 'sitemap:' in _head or _head.startswith('<?xml')
                            or '<urlset' in _head
                            or 'contact:' in _head or 'expires:' in _head
                        )
                        _hdr_ct = ''
                        try:
                            for _k, _v in (headers or {}).items():
                                if str(_k).lower() == 'content-type':
                                    _hdr_ct = str(_v).lower()
                                    break
                        except Exception:  # noqa: BLE001 - Do not block if the header is unavailable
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

            # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md – Original `except asyncio.TimeoutError` never reached (async_get timeout is **return value** status=0, not exception); completely equivalent to original semantics (both handlers are log+continue) ⇒ Removing it has no effect, timeout scenarios are still covered by the general handler below.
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
        return self._apply_tool_backing_infoleak(findings, target=str(target or ""))

    # ============================================================
    # ============================================================

    #   .git/HEAD  ⇒ 'ref: refs/heads/…'
    _GIT_INTERNAL_PATTERNS = (
        re.compile(r'(?mi)^\s*\[core\]\s*$'),
        re.compile(r'(?mi)^\s*\[remote\s+"[^"]*"\]\s*$'),
        re.compile(r'(?mi)^\s*ref:\s*refs/(?:heads|tags|remotes)/'),
        re.compile(r'(?mi)^\s*[0-9a-f]{7,40}\s+commit\s+[0-9a-f]{7,40}'),
        re.compile(r'(?m)^\d{6}\s+[0-9a-f]{40}\s+\d+\t'),
        re.compile(r'(?i)unnamed repository; edit this file'),
    )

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

        text = re.sub(r'data:image/[^;]+;base64,[A-Za-z0-9+/=]+', '[BASE64_IMAGE]', text)
        text = re.sub(r'data:font/[^;]+;base64,[A-Za-z0-9+/=]+', '[BASE64_FONT]', text)
        text = re.sub(r'[a-f0-9]{32,64}(?=[;\s\}])', '[CSS_HASH]', text, flags=re.I)

        if len(text) > _SENSITIVE_SCAN_LIMIT:
            logger.info(
                f"[sensitive] 正文 {len(text)} 字节超过扫描上限 {_SENSITIVE_SCAN_LIMIT}，"
                f"仅扫描前 {_SENSITIVE_SCAN_LIMIT} 字节（防 ReDoS）"
            )
            text = text[:_SENSITIVE_SCAN_LIMIT]

        patterns = {
            'email': r'[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,252}\.[a-zA-Z]{2,24}',
            'phone': r'1[3-9]\d{9}',
            'id_card': r'\d{18}|\d{17}X',
            'credit_card': r'\d{16,19}',
            'aws_key': r'AKIA[0-9A-Z]{16}',
            # AWS Secret Key: Length 40, must contain mixed case letters, no letters or numbers at the beginning or end
            'aws_secret': r'(?<![A-Za-z0-9/+=])(?=.*[a-z])(?=.*[A-Z])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])',
            # JWT: Must be in common contexts
            'jwt': r'(?:Bearer\s+|Authorization:\s*["\']?|["\'](?:token|access_token|refresh_token|id_token)["\']\s*[:=]\s*["\']?)eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
            'google_api_key': r'AIza[0-9A-Za-z\\-_]{35}',
            'github_token': r'gh[pousr]_[A-Za-z0-9]{36}',
            'slack_webhook': r'hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,10}/B[a-zA-Z0-9_]{8,10}/[a-zA-Z0-9_]{24}',
            'stripe_key': r'[sr]k_(live|test)_[0-9a-zA-Z]{24}',
            'openai_key': r'sk-[a-zA-Z0-9]{40,128}',
            'private_key': r'-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
            # See docs/records/incidents/2026-09-21-capture-group-findall-tuple.md – Inner groups must be written as **non-capturing groups** `(?:...)`: When there is a capturing group, `re.findall` returns **tuple**, feeding it to `re.match` will cause TypeError, and this exception is swallowed by the path-level `except: continue` ⇒ The appearance of an internal IP style string in the body will cause all detection in the entire path to be skipped (missed report).
            'internal_ip': r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})',
            'database_dsn': r'(mysql|postgresql|mongodb|redis|sqlite)://[^"\'\s<>]+',
            # 族9 (2026-12-04): 页面内嵌密码上下文泄漏 —— "password for X is <token>"
            # / "password: <token>" / "密码: <token>"。token 限 16-64 位 [A-Za-z0-9_-]
            # 且必须含至少一个大写或下划线（排除普通单词），注释 <!-- --> 内同样命中。
            'webpage_password': r'(?i)(?:password|passwd|pwd|密码)\s*(?:for\s+\S+)?\s*(?:is|:|=|为)\s*["\']?([A-Za-z0-9_]{16,64})["\']?',
        }

        for label, pattern in patterns.items():
            matches = re.findall(pattern, text, re.I)
            if matches:
                filtered = []
                for m in set(matches):
                    # Flatten into a string once, no subsequent patterns will trigger the same issue.
                    if isinstance(m, tuple):
                        m = next((x for x in m if isinstance(x, str) and x), "")
                    if not isinstance(m, str) or not m:
                        continue
                    if re.match(r'^[0-9a-f]{16,128}$', m, re.I) and not re.match(
                        r'^(?:AKIA|ASIA|sk-|gh_)', m, re.I
                    ):
                        continue
                    if any(x in m for x in ['.css', '.js', '.png', '.jpg', '.gif', '.svg', '.woff', '.ttf']):
                        continue
                    if re.match(r'^\d+$', m) and len(m) > 10:
                        continue
                    # 族9: webpage_password 只留 token 本身，且排除明显非密码词
                    if label == 'webpage_password':
                        if re.match(r'^(?:.{0,3})$', m) or m.lower() in (
                            'administrator', 'credentials', 'authentication'):
                            continue
                    filtered.append(m)
                if filtered:
                    result[label] = filtered[:5]

        # If both aws_secret and aws_key are matched, aws_key is more reliable to keep.
        if 'aws_secret' in result and result.get('aws_key'):
            # Keep with aws_key evidence.
            pass
        elif 'aws_secret' in result and len(result.get('aws_secret', [])) > 2:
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


