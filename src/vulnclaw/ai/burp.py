# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/burp.py
"""
Burp Suite 统一控制模块 - 修复版
修复：random→secrets，认证恢复机制
步骤0：移除伪造 oast.fun 假域名的降级（OOB 漏报复）；collaborator_poll 改走真实 interactsh
步骤1：实现 /v0.1/proxy/history 被动采集（get_history_since / Cookie / Token 提取）
"""

import asyncio
import json
import time
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

import aiohttp

from vulnclaw.config.settings import settings
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.utils import get_shared_session, resolve_burp_cookies_path


# Set-Cookie 属性名（出现在分号后，非 cookie 键值对）
_COOKIE_ATTRS = {"path", "domain", "expires", "max-age", "httponly", "secure", "samesite"}

# ---- Montoya 扩展桥（thirdparty/burp-bridge/vulnclaw-bridge.jar）----
# 精简 REST API 缺 /proxy/history 与 issue 详情，扩展桥以 JSONL 落盘补齐。
# 目录可由环境变量 VULNCLAW_BRIDGE_DIR 覆盖，默认 <项目根>/_runtime_cache/burp_bridge
_BRIDGE_DIR_ENV = os.environ.get("VULNCLAW_BRIDGE_DIR", "")


def _bridge_dir() -> str:
    if _BRIDGE_DIR_ENV:
        return _BRIDGE_DIR_ENV
    # burp.py 位于 <root>/src/vulnclaw/ai/ → 项目根为上三级
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    return os.path.join(root, "_runtime_cache", "burp_bridge")


# 请求头中视为 Token 的头名（小写）
_TOKEN_HEADERS = (
    "authorization", "x-auth-token", "x-api-key", "x-access-token",
    "x-csrf-token", "x-xsrf-token", "api-key", "access-token",
)

# Burp 扫描终态状态串（与 wait_for_scan 内的 terminal 判定保持一致）。
# 处于这些状态即表示该 scan 已结束，收尾取消时**绝不能**再 cancel —— 否则会取消
# 已完成/已失败的扫描，并可能让 GUI 侧的审计结果被标成 canceled。
_BURP_TERMINAL_STATES = (
    "completed", "succeeded", "aborted", "cancelled",
    "canceled", "failed", "paused", "paused_by_user",
)


class BurpClient:
    CACHE_FILE = ".burp_cache.json"

    def __init__(
        self,
        base_url: str = None,
        api_key: str = "",
        max_retries: int = 3,
        connect_timeout: int = 10,
        read_timeout: int = 30
    ):
        from vulnclaw.config.settings import settings as _st
        env_url = _st.burp_api_url or ""
        self.base_url = (env_url or base_url or "http://127.0.0.1:1337").rstrip('/')
        self.api_key = api_key or _st.burp_api_key or ""
        self.max_retries = max_retries
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout

        self._api_prefix = self._load_from_cache()
        self._connection_status = None
        self._auth_attempted = False
        self._auth_failed = False

        self.headers = {"Content-Type": "application/json", "Accept": "application/json"}
        self._auth_headers = self._build_auth_headers(self.api_key)
        self._active_auth_header = self._auth_headers[0] if self._auth_headers else {}

        self._collaborator_domain = None
        self._session = None
        # 步骤3：记录所有已提交扫描的 scan_id（含 recon 阶段 import_to_burp
        # 的"发射后不管"提交），供 scan_and_collect 统一收结果。
        self._scan_ids: List = []
        # 实测部分版本（如 Burp 2026.7.3）的 /scan/{id}/issues 恒 500，
        # issue 详情仅存在于 Burp GUI；探测一次后跳过空耗轮询
        self._issues_endpoint_broken = False
        # 扩展桥 JSONL 增量读取位置（轮转感知：文件变短即重置）
        self._bridge_offsets: Dict[str, int] = {}
        self._bridge_checked = False

        if self._api_prefix is not None:
            logger.debug(f"使用缓存 Burp API 前缀: '{self._api_prefix}'")

    def _build_auth_headers(self, api_key: str) -> List[Dict[str, str]]:
        if not api_key:
            return [{}]
        return [
            {"Authorization": f"Bearer {api_key}"},
            {"X-API-Key": api_key},          # 修复：去掉花括号
            {"Authorization": f"ApiKey {api_key}"},
        ]

    def _load_from_cache(self) -> Optional[str]:
        """从缓存文件读取 - 保留读取功能，但不会写入新文件"""
        try:
            if os.path.exists(self.CACHE_FILE):
                with open(self.CACHE_FILE, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if data.get('base_url') == self.base_url:
                        # 检查缓存时间，超过7天则视为失效
                        if data.get('timestamp', 0) > time.time() - 7 * 24 * 3600:
                            return data.get('api_prefix')
                        else:
                            return None
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()
        return None

    def _save_to_cache(self, prefix: str):
        # 已禁用缓存写入
        return

    async def _probe_prefix(self) -> Optional[str]:
        test_cases = [
            ("/v0.1", "/knowledge_base/issue_definitions"),
            ("/v0.1", "/issue_definitions"),
            ("", "/knowledge_base/issue_definitions"),
            ("", "/issue_definitions"),
            ("/api/v1", "/knowledge_base/issue_definitions"),
            ("/api", "/knowledge_base/issue_definitions"),
        ]
        logger.info("🔍 自动探测 Burp API 前缀...")
        async with aiohttp.ClientSession() as session:
            for prefix, path in test_cases:
                full_path = prefix + path
                url = self.base_url + full_path
                try:
                    async with session.get(url, timeout=5, ssl=False) as resp:
                        if resp.status == 200:
                            try:
                                data = await resp.json()
                                if data is not None:
                                    logger.info(f"✅ 发现可用前缀: '{prefix}'")
                                    return prefix
                            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                                audit_suppressed()
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    continue
        return None

    async def _ensure_prefix(self) -> bool:
        if self._api_prefix is not None:
            return True
        prefix = await self._probe_prefix()
        if prefix is not None:
            self._api_prefix = prefix
            return True
        self._api_prefix = ""
        return False

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = await get_shared_session()
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None

    async def _request(
        self,
        method: str,
        path: str,
        data: Optional[Dict] = None,
        operation: str = "default",
        retry_count: int = 0
    ) -> Optional[Any]:
        if self._auth_failed:
            logger.warning("⚠️ Burp 认证已失败，尝试恢复...")
            self._auth_failed = False
            self._auth_attempted = False

        if not await self._ensure_prefix():
            return None

        if not path.startswith('/'):
            path = '/' + path
        if path.startswith('/v0.1') or path.startswith('/api'):
            full_path = path
        else:
            full_path = self._api_prefix + path

        url = f"{self.base_url}{full_path}"
        headers = self.headers.copy()
        if self._active_auth_header:
            headers.update(self._active_auth_header)

        timeout = aiohttp.ClientTimeout(total=30)
        session = await self._get_session()

        try:
            async with session.request(
                method,
                url,
                headers=headers,
                json=data,
                timeout=timeout,
                ssl=False
            ) as resp:
                if resp.status in (200, 201, 202):
                    # Burp 2026.x 实测：POST /scan 返回 201 空 body，
                    # task_id 在 Location 响应头（如 "5"），必须透出
                    location = resp.headers.get("location") or ""
                    try:
                        body = await resp.json()
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        text = await resp.text()
                        if text and text.strip():
                            return {"status": "success", "raw": text}
                        return {"status": "success", "_location": location}
                    if isinstance(body, dict) and location:
                        body.setdefault("_location", location)
                    return body
                elif resp.status == 401:
                    if self.api_key and not self._auth_attempted and len(self._auth_headers) > 1:
                        self._auth_attempted = True
                        for auth in self._auth_headers:
                            if auth != self._active_auth_header:
                                self._active_auth_header = auth
                                logger.info("🔄 尝试切换认证方式")
                                return await self._request(method, path, data, operation, retry_count + 1)
                        self._auth_failed = True
                        logger.error("❌ 所有 Burp API 认证方式均失败")
                        return None
                    return None
                # 其他 4xx/5xx：透出 code + body 方便排错（如特殊字符被 API 输入校验拒绝）
                try:
                    body_text = (await resp.text())[:1500]
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    body_text = ""
                logger.debug(
                    f"Burp API HTTP {resp.status}: {method} {path[:80]} -> {body_text[:200]}"
                )
                return {
                    "status": f"http_{resp.status}",
                    "code": resp.status,
                    "body": body_text,
                    "_location": resp.headers.get("location") or "",
                }
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"Burp API 请求失败: {e}")
            return None

    async def get_status(self, force_refresh: bool = False) -> bool:
        if force_refresh:
            self._auth_failed = False
            self._api_prefix = None
            self._connection_status = None

        if not force_refresh and self._connection_status is not None:
            return self._connection_status

        result = await self._request("GET", "/knowledge_base/issue_definitions")
        if result is not None:
            self._connection_status = True
            logger.info(f"✅ Burp REST API 连接成功 (前缀: '{self._api_prefix}')")
            return True

        if os.path.exists(self.CACHE_FILE):
            try:
                os.remove(self.CACHE_FILE)
                logger.info("🔄 缓存失效，已清除，重新探测...")
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
        self._api_prefix = None
        self._connection_status = False

        if await self._ensure_prefix():
            result = await self._request("GET", "/knowledge_base/issue_definitions")
            if result is not None:
                self._connection_status = True
                logger.info(f"✅ Burp REST API 重新连接成功 (前缀: '{self._api_prefix}')")
                return True

        self._connection_status = False
        logger.warning("⚠️ Burp REST API 连接失败，将使用独立模式")
        return False

    # ================= Montoya 扩展桥（JSONL 文件读取） =================

    def _bridge_file(self, name: str) -> Optional[str]:
        """返回桥目录下指定文件的绝对路径（不存在则 None）。"""
        try:
            path = os.path.join(_bridge_dir(), name)
            return path if os.path.isfile(path) else None
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None

    def get_bridge_status(self) -> Optional[Dict]:
        """读取扩展心跳 status.json；扩展未加载返回 None。"""
        path = os.path.join(_bridge_dir(), "status.json")
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                hb = json.load(f)
            if isinstance(hb, dict):
                status = {
                    "ok": bool(hb.get("registered")) or hb.get("ok") is True,
                    "version": hb.get("version"),
                    "started": hb.get("started"),
                    "heartbeat": dict(hb),
                }
                for name, key in [("audit_issues.jsonl", "audit_issues_written"),
                                  ("proxy_history.jsonl", "proxy_events_written")]:
                    p = os.path.join(_bridge_dir(), name)
                    if os.path.isfile(p):
                        with open(p, "r", encoding="utf-8", errors="replace") as fh:
                            status["heartbeat"][key] = sum(1 for _ in fh if _.strip())
                    else:
                        status["heartbeat"][key] = 0
                return status
            return {"ok": False, "heartbeat": hb}
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None

    def _bridge_http_url(self) -> str:
        """扩展桥 mini HTTP server 地址（默认 127.0.0.1:18181，可 VULNCLAW_BRIDGE_URL 覆盖）。"""
        return (os.environ.get("VULNCLAW_BRIDGE_URL", "").strip().rstrip("/")
                or "http://127.0.0.1:18181")

    @staticmethod
    def _parse_bridge_version(raw) -> tuple:
        """'1.0.8' → (1, 0, 8)；不可解析返回 ()（空元组，比任何版本都小）。"""
        try:
            return tuple(int(x) for x in str(raw or "").strip().split(".")[:3])
        except Exception:  # noqa: BLE001 - 版本串格式未知时按"未知"处理，不抛错
            return ()

    def get_intruder_support(self) -> Dict:
        """诊断 burp_intruder 是否真的可用，区分「桥未加载」与「桥版本过低」。

        见 docs/records/incidents/2026-09-17-burp-intruder-version-misdiagnosis.md —— 「桥未加载」与「桥版本过低」修复动作互斥（装扩展 vs 升级 jar），混为一报会把用户引向错误方向。判据取自桥自己写入的 status.json.version。
        """
        st = self.get_bridge_status()
        if not st:
            return {"supported": False, "reason": "bridge_not_loaded", "version": None,
                    "message": "未检测到 Burp 扩展桥（桥目录下无 status.json）："
                               "需在 Burp → Extender 加载 thirdparty/burp-bridge/ 下的 jar，"
                               "并在 Burp 里正常浏览一次目标以产生心跳"}
        raw = st.get("version")
        ver = self._parse_bridge_version(raw)
        if not ver:
            return {"supported": False, "reason": "version_unknown", "version": raw,
                    "message": f"扩展桥版本未知（status.json 未写 version，读到 {raw!r}）："
                               f"无法确认是否含 /vulnclaw/intruder（该路由需 1.1.0+）"}
        if ver >= (1, 1, 0):
            return {"supported": True, "reason": "ok", "version": raw, "message": ""}
        return {"supported": False, "reason": "version_too_low", "version": raw,
                "message": f"扩展桥版本过低（当前 {raw}，/vulnclaw/intruder 需 1.1.0+）："
                           f"{raw} 仅提供 /vulnclaw/ping|scan|status 三个路由，"
                           f"缺 /vulnclaw/intruder。注意——桥本身工作正常，"
                           f"Burp 代理历史/审计采集等不受影响，仅 Intruder 模糊测试不可用；"
                           f"本仓库 thirdparty/burp-bridge/ 内只提供 1.0.8 的 jar"}

    async def run_intruder(
        self,
        url: str,
        payloads: List[str],
        marker: str = "FUZZ",
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: str = "",
        concurrency: int = 4,
        timeout_s: int = 120,
    ) -> Optional[Dict]:
        """真 Intruder：经扩展桥 /vulnclaw/intruder 逐 payload 发送并收集结果表。

        桥（vulnclaw-bridge.jar 1.1.0+）未运行时返回 None（调用方降级或如实报
        不可用）。payload 数上限 200；payload 含逗号时请用 marker 多占位规避
        （桥端为极简数组解析器，与 urls 解析同款）。
        """
        payload_list = [str(p) for p in (payloads or []) if str(p).strip()]
        url = str(url or "").strip()
        if not url or not payload_list:
            return None
        payload = json.dumps({
            "url": url,
            "payloads": payload_list[:200],
            "marker": str(marker or "FUZZ"),
            "method": str(method or "GET").upper(),
            "headers": dict(headers or {}),
            "body": str(body or ""),
            "concurrency": max(1, min(int(concurrency or 4), 16)),
        }, ensure_ascii=False).encode("utf-8")
        try:
            session = await get_shared_session()
            async with session.post(
                self._bridge_http_url() + "/vulnclaw/intruder",
                data=payload,
                headers={"Content-Type": "application/json"},
                timeout=aiohttp.ClientTimeout(total=max(30, int(timeout_s))),
            ) as resp:
                if resp.status != 200:
                    logger.debug(
                        f"[BurpBridge] intruder HTTP {resp.status}（桥版本过低或未加载）")
                    return None
                return await resp.json(content_type=None)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[BurpBridge] intruder 调用失败（桥未运行？）: {exc}")
            return None

    def _read_new_lines(self, name: str) -> List[Dict]:
        """增量读取桥 JSONL（记住 offset；轮转后文件变小则重头读）。"""
        path = self._bridge_file(name)
        if not path:
            return []
        out: List[Dict] = []
        try:
            size = os.path.getsize(path)
            offset = self._bridge_offsets.get(name, 0)
            if size < offset:  # 轮转发生
                offset = 0
            if size == offset:
                return []
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        out.append(json.loads(line))
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        continue
                self._bridge_offsets[name] = f.tell()
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"扩展桥读取 {name} 失败: {e}")
        return out

    def get_history_from_bridge(self, limit: int = 50) -> List[Dict]:
        """从桥 proxy_history.jsonl 取增量流量（结构对齐 _normalize_history_event 输出）。"""
        entries: List[Dict] = []
        for ev in self._read_new_lines("proxy_history.jsonl"):
            try:
                url = ev.get("url") or ""
                if not url:
                    continue
                parsed = urlparse(url)
                resp_headers = ev.get("response_headers") or {}
                ts = ev.get("ts") or ""
                try:
                    ms = int(datetime.fromisoformat(ts.replace("Z", "+00:00"))
                             .timestamp() * 1000)
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    ms = 0
                entries.append({
                    "url": url,
                    "method": ev.get("method") or "",
                    "host": ev.get("host") or parsed.netloc,
                    "path": parsed.path,
                    "status": ev.get("status"),
                    "timestamp": ms,
                    "request_headers": ev.get("request_headers") or {},
                    "response_headers": resp_headers,
                    "response_set_cookies": [v for k, v in resp_headers.items()
                                             if str(k).lower() == "set-cookie"],
                    "request_body": ev.get("request_body"),
                    # 扩展桥 jar 当前不写响应体（proxy_history.jsonl 全量无 response_body 字段），
                    # 故此处通常为 None；forward-compat：若桥后续补上响应体，直接透传，不再硬编码丢弃。
                    "response_body": ev.get("response_body"),
                    "source": "burp_bridge",
                })
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
        if entries:
            logger.info(f"🌉 扩展桥被动采集到 {len(entries)} 条流量")
        return entries[:limit] if limit else entries

    def history_tail(self, limit: int = 2000, max_bytes: int = 4 * 1024 * 1024) -> List[Dict]:
        """直接读桥 `proxy_history.jsonl` 的**文件尾部**（不依赖增量 offset）。

        见 docs/records/incidents/2026-09-20-burp-history-single-consumer-offset.md —— 增量 offset 是单消费者语义，被动采集先读走 ⇒ 端点池恒 0 入池。故按文件尾部独立读取（尾部 max_bytes 内最后 limit 条），不依赖 offset。
        """
        path = self._bridge_file("proxy_history.jsonl")
        if not path or not os.path.exists(path):
            return []
        out: List[Dict] = []
        try:
            size = os.path.getsize(path)
            start = max(0, size - int(max_bytes))
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                if start:
                    f.seek(start)
                    f.readline()  # 丢弃可能被截断的半行
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        out.append(json.loads(line))
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        continue
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"桥尾部读取失败: {e}")
        return out[-limit:] if limit else out

    def get_request_cookies_from_bridge(self, domains: Optional[List[str]] = None,
                                       exclude_ua: str = "", limit: int = 4000) -> Dict[str, str]:
        """从桥历史里取**真实浏览器**请求到目标域时携带的 Cookie 集（合并去重）。

        为什么需要（2026-09-22 实测，**"挖不到真实漏洞"的根因修复**）：
          该目标有一道验证门槛 —— 只带 `boxsessid` 时**任意路径都返回同一份 3496B 兜底壳**
          （实测：匿名 / 仅 boxsessid 两种取法的 body sha256 完全相同）；而带上真实浏览器那套
          cookie（`boxaverified`/`agree18`/`boxvid`/`pornboxcookie`…）后：
            `/`                        → 302（跳 /application）
            `/application/model/123796` → **200 / 239,876B 真实页面**
          原实现只从**响应 Set-Cookie** 与 `~/burp_cookies.json` 取会话 ⇒ 只拿到 `boxsessid`
          一个键 ⇒ 所有引擎都在**兜底壳**上做检测（零检出，或壳上的误报）。
        判据：非 dict/无 Cookie 头 ⇒ 跳过；UA 命中 `exclude_ua`（我们自己的扫描流量）⇒ 跳过。
        返回 {name: value}（后者覆盖前者，按文件顺序取到较新的即可）。
        """
        path = self._bridge_file("proxy_history.jsonl")
        if not path or not os.path.exists(path):
            return {}
        _doms = [str(d or "").strip().lower().lstrip(".") for d in (domains or []) if d]
        _excl = str(exclude_ua or "").strip().lower()
        out: Dict[str, str] = {}
        try:
            size = os.path.getsize(path)
            # 只读尾部（与 history_tail 同策略）：历史可达数 MB，全读没必要
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                if size > 4 * 1024 * 1024:
                    f.seek(size - 4 * 1024 * 1024)
                    f.readline()
                for line in f:
                    if "Cookie" not in line and "cookie" not in line:
                        continue
                    try:
                        ev = json.loads(line)
                    except Exception:  # noqa: BLE001 - 单行损坏跳过
                        continue
                    url = str(ev.get("url") or "")
                    if not url.startswith(("http://", "https://")):
                        continue
                    _host = ""
                    try:
                        _host = (urlparse(url).hostname or "").lower()
                    except Exception:  # noqa: BLE001
                        _host = ""
                    if _doms and not any(_host == d or _host.endswith("." + d) for d in _doms):
                        continue
                    hdrs = ev.get("request_headers") or {}
                    ua, ck = "", ""
                    for k, v in hdrs.items():
                        kl = str(k).lower()
                        if kl == "user-agent":
                            ua = str(v).strip()
                        elif kl == "cookie":
                            ck = str(v)
                    if not ck:
                        continue
                    if _excl and ua.strip().lower() == _excl:
                        continue          # 我们自己的扫描流量，不是真实身份
                    for part in ck.split(";"):
                        if "=" not in part:
                            continue
                        name, _, val = part.partition("=")
                        name, val = name.strip(), val.strip()
                        if name and val:
                            out[name] = val
            # 只保留尾部 limit 条的效果靠"后写覆盖"天然满足；limit 仅用于日志语义
            _ = limit
        except Exception as e:  # noqa: BLE001 - 读不到就返回已收集的部分
            logger.debug(f"桥请求 Cookie 提取失败: {e}")
        return out

    def get_issues_from_bridge(self, since_epoch: float = 0) -> List[Dict]:
        """从桥 audit_issues.jsonl 取增量 issue（since_epoch 过滤，秒级时间戳）。

        返回已对齐 normalize_issue 输入形态的列表。
        """
        out: List[Dict] = []
        seen = set()
        for ev in self._read_new_lines("audit_issues.jsonl"):
            try:
                ts = ev.get("ts") or ""
                if since_epoch > 0 and ts:
                    try:
                        epoch = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
                        if epoch < since_epoch - 5:
                            continue
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        audit_suppressed()
                name = ev.get("name") or "Unknown Issue"
                key = (name, ev.get("base_url") or "")
                if key in seen:
                    continue
                seen.add(key)
                url = ev.get("base_url") or ""
                if not url:
                    evd = ev.get("evidence") or []
                    if evd and isinstance(evd[0], dict):
                        url = evd[0].get("url") or ""
                sev = str(ev.get("severity") or "Medium").title()
                if sev == "Information":
                    sev = "Info"
                out.append({
                    "name": name,
                    "severity": sev,
                    "confidence": str(ev.get("confidence") or "").title(),
                    "url": url,
                    "issue_detail": ev.get("detail") or "",
                    "issue_remediation": ev.get("remediation") or "",
                    "issue_background": ev.get("issue_background") or "",
                    "evidence": ev.get("evidence") or [],
                    "source": "burp_bridge",
                })
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
        if out:
            logger.info(f"🌉 扩展桥收割到 {len(out)} 条 issue 详情")
        return out

    def _read_bridge_issues_all(self) -> List[Dict]:
        """读取扩展桥 audit_issues.jsonl 全部内容（无 since_epoch 过滤）。

        主要用于手动收尾或一次性全量收割；返回原始 issue 列表。
        """
        out: List[Dict] = []
        seen = set()
        for ev in self._read_new_lines("audit_issues.jsonl"):
            try:
                name = ev.get("name") or "Unknown Issue"
                key = (name, ev.get("base_url") or "")
                if key in seen:
                    continue
                seen.add(key)
                url = ev.get("base_url") or ""
                if not url:
                    evd = ev.get("evidence") or []
                    if evd and isinstance(evd[0], dict):
                        url = evd[0].get("url") or ""
                sev = str(ev.get("severity") or "Medium").title()
                if sev == "Information":
                    sev = "Info"
                out.append({
                    "name": name,
                    "severity": sev,
                    "confidence": str(ev.get("confidence") or "").title(),
                    "url": url,
                    "issue_detail": ev.get("detail") or "",
                    "issue_remediation": ev.get("remediation") or "",
                    "issue_background": ev.get("issue_background") or "",
                    "evidence": ev.get("evidence") or [],
                    "source": "burp_bridge",
                })
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
        return out

    # ---- 持久化水位收割（修「平台报告漏掉 Burp 的发现」）----
    # 见 docs/records/incidents/2026-09-20-burp-issue-ingestion-gap.md —— 事故：run5 报告 `burp_findings=0` 而桥 audit_issues.jsonl 里本目标有 584 条（两个根因都**不是**合规过滤）：① `_read_new_lines` 的 offset 是**单消费者**语义，extras 阶段先读走 ⇒ 报告前收割读到 0 条；② 收割带 `since=self._start_time` 时间窗，而 Burp 后台 crawl+audit 在本轮结束后仍继续产出 ⇒ 这些 issue 落在「轮次与轮次之间的死区」，**永远没人收**（实测 584 条里 415 条如此）。故水位持久化到桥目录、读文件尾部全量、按 `ts > 水位` 增量 + `name|base_url` 去重，收完立即落盘。
    def _ingest_state_path(self) -> str:
        """持久化收割水位文件路径（与桥同目录，随桥一起存在）。"""
        return os.path.join(_bridge_dir(), ".burp_ingest_state.json")

    def _load_ingest_state(self) -> Dict:
        """读收割水位；缺失/损坏一律按首次收割处理（watermark=0，全量收）。"""
        try:
            with open(self._ingest_state_path(), "r", encoding="utf-8") as f:
                st = json.load(f)
            if isinstance(st, dict):
                return st
        except Exception:  # noqa: BLE001 - 状态缺失/损坏不阻断收割
            audit_suppressed()
        return {"watermark": 0.0, "seen": []}

    def _save_ingest_state(self, state: Dict) -> None:
        """原子写水位（临时文件 + os.replace）；失败静默，绝不影响主流程。"""
        try:
            path = self._ingest_state_path()
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(state, f, ensure_ascii=False)
            os.replace(tmp, path)
        except Exception:  # noqa: BLE001
            audit_suppressed()

    def ingest_bridge_issues(self, max_bytes: int = 8 * 1024 * 1024) -> List[Dict]:
        """按**持久化水位**收割桥 audit_issues.jsonl 的新 issue（跨轮次不丢）。

        与 `get_issues_from_bridge` 的三点区别：
          · 不依赖 `_read_new_lines` 的进程内 offset（单消费者语义 ⇒ 第二个调用者只能拿 0）；
          · 不依赖调用方的 `since_epoch` 时间窗（跨轮空档期产出会被永久漏掉）；
          · 水位与去重键落盘到 `<桥目录>/.burp_ingest_state.json`，重启/换轮次都续上。

        只读文件尾部 max_bytes（默认 8MB），返回**已对齐 normalize_issue 输入形态**的列表
        （与 `get_issues_from_bridge` 同结构；scope 过滤由调用方做）。按 ts 升序落盘的
        正常情形下水位足够；同秒并列/乱序追加的行靠 `seen` 集合兜底。
        """
        path = self._bridge_file("audit_issues.jsonl")
        if not path:
            return []
        state = self._load_ingest_state()
        try:
            watermark = float(state.get("watermark") or 0)
        except Exception:  # noqa: BLE001
            watermark = 0.0
        seen = {str(x) for x in (state.get("seen") or []) if str(x)}
        out: List[Dict] = []
        max_epoch = watermark
        try:
            size = os.path.getsize(path)
            start = max(0, size - int(max_bytes))
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                if start:
                    f.seek(start)
                    f.readline()      # 丢弃可能被截断的半行
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except Exception:  # noqa: BLE001 - 单行损坏跳过
                        continue
                    if not isinstance(ev, dict):
                        continue
                    _ts = str(ev.get("ts") or "")
                    epoch = 0.0
                    if _ts:
                        try:
                            epoch = datetime.fromisoformat(
                                _ts.replace("Z", "+00:00")).timestamp()
                        except Exception:  # noqa: BLE001 - 时间串异常按"无时间"处理
                            epoch = 0.0
                    if epoch > max_epoch:
                        max_epoch = epoch
                    if epoch and epoch < watermark:
                        continue          # 水位之前的：往轮已收过
                    _base_url = ev.get("base_url") or ""
                    if not _base_url:
                        _evd = ev.get("evidence") or []
                        if _evd and isinstance(_evd[0], dict):
                            _base_url = _evd[0].get("url") or ""
                    _key = f"{ev.get('name') or ''}|{_base_url}"
                    if _key in seen:
                        continue
                    seen.add(_key)
                    _sev = str(ev.get("severity") or "Medium").title()
                    if _sev == "Information":
                        _sev = "Info"
                    out.append({
                        "name": ev.get("name") or "Unknown Issue",
                        "severity": _sev,
                        "confidence": str(ev.get("confidence") or "").title(),
                        "url": _base_url,
                        "issue_detail": ev.get("detail") or "",
                        "issue_remediation": ev.get("remediation") or "",
                        "issue_background": ev.get("issue_background") or "",
                        "evidence": ev.get("evidence") or [],
                        "source": "burp_bridge",
                    })
        except Exception as e:  # noqa: BLE001 - 读失败返回已收部分，水位不推进（下轮重试）
            logger.debug(f"扩展桥水位收割读取失败: {e}")
            return out
        try:
            self._save_ingest_state({
                "watermark": max_epoch,
                "seen": list(seen)[-4000:],   # 只留最近 4000 键，防状态文件无限膨胀
            })
        except Exception:  # noqa: BLE001
            audit_suppressed()
        if out:
            logger.info(
                f"🌉 扩展桥水位收割到 {len(out)} 条新 issue"
                f"（跨轮次，水位 {watermark:.0f} → {max_epoch:.0f}）"
            )
        return out

    async def _harvest_bridge_tail(
        self,
        start_epoch: float,
        idle_threshold_s: int = 10,
        max_total_s: int = 60,
    ) -> List[Dict]:
        """扩展桥尾流收割：持续轮询直到 N 秒没有新行，或达到最大时长。

        Burp crawl+audit 在平台 wait_timeout 结束后仍继续产出 issue；标准桥重试只等
        12s，会漏掉尾流。这个 helper 被 scan_and_collect 用于把滞后 issue 也收走，
        让用户后续手动删任务时不会丢结果。
        """
        out: List[Dict] = []
        seen_keys = set()
        start = time.time()
        last_new = start
        while time.time() - start < max_total_s:
            batch = self.get_issues_from_bridge(since_epoch=start_epoch)
            new_batch = []
            for issue in batch:
                key = (issue.get("name"), issue.get("url"))
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                new_batch.append(issue)
            if new_batch:
                out.extend(new_batch)
                last_new = time.time()
                await asyncio.sleep(3)
                continue
            if time.time() - last_new >= idle_threshold_s:
                break
            await asyncio.sleep(3)
        return out

    async def harvest_bridge_since(
        self, since_epoch: float = 0, scope_hint: str = ""
    ) -> List[Dict]:
        """对外接口：一次性全量/按时间窗收割扩展桥 issue，并做 scope 过滤与去重。

        用法示例（收尾/手动删任务前）：
            bc = BurpClient()
            issues = asyncio.run(bc.harvest_bridge_since(0, "https://www.pornbox.com"))
        """
        if not await self.get_status():
            return []
        raw = self._read_bridge_issues_all() if since_epoch <= 0 else self.get_issues_from_bridge(since_epoch=since_epoch)
        findings: List[Dict] = []
        for issue in raw:
            nrm = self.normalize_issue(issue)
            if not nrm:
                continue
            nrm["source"] = "burp_scanner"
            nrm["bridge_confirmed"] = True
            if issue.get("issue_remediation"):
                nrm.setdefault("remediation", issue["issue_remediation"])
            if issue.get("evidence"):
                nrm["evidence"] = issue["evidence"]
            findings.append(nrm)
        if scope_hint:
            _kept = []
            for f in findings:
                if self._issue_in_scope(str(f.get("url") or ""), scope_hint):
                    _kept.append(f)
            findings = _kept
        dedup: List[Dict] = []
        seen = set()
        for f in findings:
            k = (str(f.get("type") or f.get("name")), str(f.get("url"))[:200])
            if k in seen:
                continue
            seen.add(k)
            dedup.append(f)
        return dedup

    async def get_issue_definitions(self, severity: List[str] = None, limit: int = 50) -> List[Dict]:
        """获取 Burp 知识库的 issue 类型定义（步骤2 修正语义）。

        这是所有漏洞类型的静态目录描述，不是对目标的扫描结果。
        目标扫描结果请用 get_scan_issues(scan_id)。
        """
        if not await self.get_status():
            return []
        result = await self._request("GET", "/knowledge_base/issue_definitions")
        if result:
            issues = result if isinstance(result, list) else result.get('issue_definitions', []) or result.get('issues', [])
            if severity:
                issues = [i for i in issues if i.get('severity', '').lower() in [s.lower() for s in severity]]
            if limit:
                issues = issues[:limit]
            logger.info(f"📥 Burp 知识库 issue 类型定义: {len(issues)} 种")
            return issues
        return []

    @staticmethod
    def _extract_scan_id(result: Any) -> Optional[str]:
        """从 POST /scan 响应里抠 scan_id（body 字段 或 Location 头）。

        Burp 2026.x 实测：201 且 body 为空，task_id 只在 `Location` 头（`"5"` 或
        `"/v0.1/scan/5"`）里；另外 `_request` 对 200 但非 JSON 的响应返回
        `{"status": "success", "raw": ...}` ⇒ 必须显式校验 scan_id 存在，
        否则 Burp 返回 HTML 错误页时会被误判成"提交成功"（发射后不管）。
        """
        if not isinstance(result, dict):
            return None
        for key in ("scan_id", "scanId", "id"):
            if result.get(key) is not None:
                return str(result.get(key))
        loc = str(result.get("_location") or "").strip()
        if loc:
            return loc.rstrip("/").split("/")[-1]
        return None

    async def send_to_scanner(
        self, url: str, options: Optional[Dict] = None, register: bool = True
    ) -> Dict:
        """提交主动扫描（步骤2 重写）：捕获 scan_id 供后续轮询。

        2026-09-21（Burp 能力最大化）：新增可选 `options`，可与 `urls` 合并进 POST body
        （Burp REST v0.1 `POST /scan` 支持 `scan_configurations` / `scope` 等字段；
        已实测该端点对未知字段的接受行为：只校验 seed URLs，不报字段错）。
        **失败自愈**：带 options 提交拿不到 scan_id 时（配置名不存在会被 400 拒），
        自动**回退为原始的 `{"urls": [url]}` 再提一次** —— 保证"能力增强"永远不会
        退化成"一个端点都提交不出去"。
        `register=False` 时仅提交、不把 scan_id 记入 `self._scan_ids`（供出站探针等
        一次性扫描使用，避免污染收尾/诊断/收割）。
        """
        body: Dict = {"urls": [url]}
        if options:
            body.update(options)
        result = await self._request("POST", "/scan", body)
        scan_id = self._extract_scan_id(result)
        if scan_id is None and options:
            code = (result or {}).get("code") if isinstance(result, dict) else None
            detail = (result or {}).get("body") if isinstance(result, dict) else None
            logger.warning(
                f"⚠️ [Burp] 带 options 提交失败（http_code={code}，"
                f"detail={str(detail or '')[:160]!r}），回退为空 body 重提: {url[:120]}"
            )
            result = await self._request("POST", "/scan", {"urls": [url]})
            scan_id = self._extract_scan_id(result)
        if scan_id is None:
            code = (result or {}).get("code")
            body_txt = (result or {}).get("body") if isinstance(result, dict) else None
            logger.warning(
                f"⚠️ Burp 提交扫描未返回 scan_id: {url[:160]}  "
                f"http_code={code}  detail={((body_txt or str(result or ''))[:200])!r}"
            )
            return {"status": "error", "url": url, "code": code, "detail": body_txt}
        logger.info(f"🔍 Burp 开始扫描: {url} (scan_id={scan_id})")
        if register:
            self._scan_ids.append(scan_id)
        return {"status": "success", "url": url, "scan_id": scan_id}


    # ---- 提交前出站连通性自检（2026-09-25）----
    @staticmethod
    def _state_of(status) -> str:
        """从 GET /scan/{id} 响应里抠出小写状态串。"""
        if isinstance(status, dict):
            return str(
                status.get("scan_status") or status.get("scanStatus")
                or status.get("status") or ""
            ).lower()
        if isinstance(status, str):
            return status.lower()
        return ""

    @staticmethod
    def _caption_of(status) -> str:
        """从 GET /scan/{id} 响应里抠出 crawl_and_audit_caption（种子连通性诊断用）。"""
        if not isinstance(status, dict):
            return ""
        m = status.get("scan_metrics")
        if isinstance(m, dict):
            return str(m.get("crawl_and_audit_caption") or "")
        return str(status.get("crawl_and_audit_caption") or "")

    @staticmethod
    def _inc_burp_probe(result: str):
        """记录 Burp 出站探针结果（ok/skipped/error），失败静默。"""
        try:
            from vulnclaw.core_modules.metrics import get_metrics
            get_metrics().inc_burp_probe(result)
        except Exception:  # noqa: BLE001 - T15: 指标失败不得阻断主流程
            pass

    async def _probe_spider_outbound(
        self, probe_url: str = "https://example.com", probe_window: int = 20
    ) -> bool:
        """提交前探一次 Burp 蜘蛛出站连通性，避免批量 0 产出假象。

        做法：提交一个探针扫描（默认 example.com —— 公开可达、**最能暴露** Burp 的
        Upstream Proxy / JVM 代理劫持），短窗观察状态：
          · 进入 paused 且 caption 含 "could not connect"/"seed url"
            ⇒ 出站被劫持（攻击流量能通 ≠ 蜘蛛能通），返回 False；
          · 进入 crawling/auditing/running/completed 等 ⇒ 出站可达，返回 True；
          · 窗口内未 paused 也未失败 ⇒ 保守返回 True（按可达处理，不误杀正常扫描）。
        探针扫描用毕 best-effort 取消（2026.7.3 该端点恒 500，忽略失败），且
        `register=False` 不写入 `self._scan_ids`，不会被收尾/诊断/收割污染。
        """
        sid = await self.send_to_scanner(probe_url, register=False)
        if not sid:
            logger.warning(
                "⚠️ [Burp] 出站探针提交失败（无 scan_id），无法判定出站，按可达处理"
            )
            self._inc_burp_probe("error")
            return True
        try:
            start = time.time()
            while time.time() - start < probe_window:
                st = await self.get_scan_status(sid)
                s = self._state_of(st)
                if s == "paused":
                    cap = self._caption_of(st)
                    if cap and ("could not connect" in cap.lower()
                                or "seed url" in cap.lower()):
                        self._inc_burp_probe("skipped")
                        return False
                    # 非种子连接类暂停（如用户手动暂停）→ 视为瞬时，继续观察
                elif s in ("crawling", "auditing", "crawling_and_auditing",
                           "scanning", "running", "processing",
                           "completed", "succeeded"):
                    self._inc_burp_probe("ok")
                    return True
                await asyncio.sleep(5)
            self._inc_burp_probe("ok")
            return True
        except Exception:  # noqa: BLE001 - T15: 容错路径，探针失败只记 error 不中断主流程
            self._inc_burp_probe("error")
            return True
        finally:
            # 探针使命结束，尽力回收（失败静默，不影响主流程）
            await self.cancel_scan(sid)

    async def get_scan_status(self, scan_id) -> Optional[Dict]:
        """查询扫描状态（GET /v0.1/scan/{id}）。"""
        if not await self.get_status():
            return None
        return await self._request("GET", f"/scan/{scan_id}")

    async def get_scan_issues(self, scan_id) -> List[Dict]:
        """获取该次扫描发现的目标漏洞（GET /v0.1/scan/{id}/issues，步骤2 新增）。"""
        if not await self.get_status():
            return []
        result = await self._request("GET", f"/scan/{scan_id}/issues")
        if result is None:
            if not self._issues_endpoint_broken:
                self._issues_endpoint_broken = True
                logger.warning(
                    "⚠️ Burp /scan/{id}/issues 不可用（部分版本未实现或损坏），"
                    "issue 详情仅能在 Burp GUI 查看；后续将只提交不等待"
                )
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            issues = result.get('issues') or result.get('issue_details') or result.get('results') or []
            return issues if isinstance(issues, list) else []
        return []

    @staticmethod
    def _request_ok(result) -> bool:
        """Burp REST 响应是否为**真成功**（2026-09-19 补，修"假成功"）。

        `_request` 对 4xx/5xx 返回的是 `{'status': 'http_500', 'code': 500, 'body': ...}`
        **而不是 None**；原 `cancel_scan` 用 `result is not None` 判成功 ⇒ 一次 500 也被记成
        "🛑 已取消未完成扫描"（实测 Burp 2026.7.3 的 `/scan/{id}/cancel` **恒 500**，
        扫描照跑 12 分钟以上）——典型的"按路径存在性验收"。
        """
        if result is None:
            return False
        if isinstance(result, dict):
            st = str(result.get("status") or "")
            if st.startswith("http_") and st not in (
                    "http_200", "http_201", "http_202", "http_204"):
                return False
            code = result.get("code")
            if isinstance(code, int) and code >= 400:
                return False
        return True

    async def cancel_scan(self, scan_id) -> bool:
        """取消扫描（POST /v0.1/scan/{id}/cancel）——**返回是否真的生效**。

        注意：部分 Burp 版本该端点恒返回 500（实测 2026.7.3：cancel/pause/stop 六种
        方法×路径组合全部 500，仅 GET 正常）。此时如实返回 False 并告警，由
        `cancel_unfinished` 汇总提示用户在 GUI 手动取消——绝不谎报"已取消"。
        """
        if not await self.get_status():
            return False
        result = await self._request("POST", f"/scan/{scan_id}/cancel")
        ok = self._request_ok(result)
        if not ok:
            _code = result.get("code") if isinstance(result, dict) else None
            logger.warning(
                f"⚠️ [Burp] 取消 scan_id={scan_id} 未生效（http_code={_code}）："
                f"该版本 /scan/{{id}}/cancel 可能未实现，需在 Burp GUI 手动取消"
            )
        return ok

    async def cancel_unfinished(self, scan_ids) -> int:
        """取消仍未到终态的扫描，返回实际取消数（2026-09-19 新增）。

        背景：scan_and_collect 只等 wait_timeout 秒就转扩展桥收割，但 Burp 端的
        crawl+audit 会在后台继续跑完整轮（现象：本轮扫描早已结束，Burp 仍在爬取）。
        这里逐个**先查状态**，只对未到终态的调用 cancel_scan()：
          · 已到终态（_BURP_TERMINAL_STATES）→ 不取消；
          · 查不到状态（None / 空串）→ 保守跳过（宁可留后台任务，也不误杀）。
        取消属收尾动作：任何异常静默（audit_suppressed），
        绝不影响已收集的 issue，也不让扫描整体失败。
        """
        cancelled = 0
        failed: List = []
        for sid in (scan_ids or []):
            try:
                status = await self.get_scan_status(sid)
                if isinstance(status, dict):
                    state = str(
                        status.get("scan_status")
                        or status.get("scanStatus")
                        or status.get("status")
                        or ""
                    ).lower()
                elif isinstance(status, str):
                    state = status.lower()
                else:
                    state = ""
                if not state or state in _BURP_TERMINAL_STATES:
                    continue
                if await self.cancel_scan(sid):
                    cancelled += 1
                    logger.info(
                        f"🛑 [Burp] 已取消未完成扫描 scan_id={sid} (state={state})"
                    )
                else:
                    failed.append(sid)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                failed.append(sid)
                audit_suppressed()
        if failed:
            # 如实报告，不谎报：REST 取消在部分 Burp 版本不可用（恒 500），此时把
            # 仍在跑的 scan_id 明确列出来，用户可在 GUI 一键清理（不影响已收割的 issue）。
            logger.warning(
                f"⚠️ [Burp] {len(failed)} 个扫描仍在 Burp 端运行且平台无法取消：{failed}；"
                f"如需立刻停止请在 Burp → 仪表盘 → 任务 里手动取消（已收割的 issue 不受影响）"
            )
        return cancelled

    async def wait_for_scan(
        self, scan_id, timeout: int = 600, interval: int = 10
    ) -> Optional[str]:
        """轮询扫描直到终态（步骤2 新增）。

        返回终态字符串（completed/succeeded/aborted/canceled/failed），
        超时返回 None。调用方随后可用 get_scan_issues() 拉取结果。
        """
        start = time.time()
        # 2026-09-22（实锤修正）：原实现把 `paused` 直接当终态 ⇒ 20/20 个
        # "Paused task due to: Could not connect to any seed URLs." 任务让平台在 73s 内
        # 报"扫描完成 0 条"，把 Burp 端整体失效静默成"无发现"。
        # paused（非用户动作）多为卡住，但也可能是瞬停后自动恢复 ⇒ 连续 3 次仍 paused
        # 才判终态（约 30s），既不干等满 timeout、又给恢复机会；paused_by_user 才是真终态。
        terminal = ("completed", "succeeded", "aborted", "cancelled",
                    "canceled", "failed", "paused_by_user")
        succeeded = ("succeeded", "completed")
        _paused_seen = 0
        last_seen = ""
        while time.time() - start < timeout:
            status = await self.get_scan_status(scan_id)
            if isinstance(status, dict):
                s = str(
                    status.get("scan_status")
                    or status.get("scanStatus")
                    or status.get("status")
                    or ""
                ).lower()
                last_seen = s
                if s in terminal:
                    return s
                if s == "paused":
                    _paused_seen += 1
                    if _paused_seen >= 3:
                        return s
                    await asyncio.sleep(interval)
                    continue
                _paused_seen = 0
                # 若 scan_metrics 或 issue_events 显示扫描不再推进 (audit queue 0 & crawl 0)，提前判完成
                try:
                    metrics = status.get("scan_metrics") or {}
                    audit_q = (metrics.get("audit_queue_items")
                               if isinstance(metrics, dict) else None)
                    crawl_q = (metrics.get("crawl_queue_items")
                               if isinstance(metrics, dict) else None)
                    if (audit_q is not None and audit_q <= 0
                            and crawl_q is not None and crawl_q <= 0):
                        # 队列空 + 最近 scan_status 非 crawling/pending
                        if last_seen and last_seen in succeeded:
                            return last_seen
                        if last_seen in ("auditing", "crawling_and_auditing", "scanning",
                                         "running", "processing") and s in succeeded:
                            return s
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    audit_suppressed()
            elif isinstance(status, str) and status.lower() in terminal:
                return status.lower()
            await asyncio.sleep(interval)
        logger.warning(f"⏱️ Burp 扫描 {scan_id} 轮询超时 ({timeout}s)")
        return None

    def drain_scan_ids(self) -> List:
        """取出并清空已记录的 scan_id（步骤3）。"""
        ids = list(self._scan_ids)
        self._scan_ids.clear()
        return ids

    @staticmethod
    def normalize_issue(issue: Any, fallback_url: str = "") -> Optional[Dict]:
        """把 Burp scan issue 归一化为标准 finding 结构（步骤3）。

        兼容 issue name/issueName、severity、url/issueDetail/issueBackground
        等常见字段形态；Burp 的 "Information" 级别归为 "Info"。
        """
        if not isinstance(issue, dict):
            return None
        name = (
            issue.get("issue_name") or issue.get("issueName")
            or issue.get("name") or issue.get("issue_type")
            or issue.get("type") or "Unknown Issue"
        )
        sev = str(
            issue.get("severity") or issue.get("issue_severity") or "Medium"
        ).strip().title()
        if sev in ("Information", "Info"):
            sev = "Info"
        url = (
            issue.get("url") or issue.get("origin") or issue.get("host")
            or fallback_url
        )
        if url and not str(url).startswith(("http://", "https://")):
            # host-only（如 "t.com"）或 host:port 一律补 https:// 前缀
            url = f"https://{url}"
        detail = (
            issue.get("detail") or issue.get("issue_detail")
            or issue.get("issueDetail") or issue.get("description") or ""
        )
        # 2026-09-21：Burp **自己声明"纯信息性"**的 issue 不进报告。实测样本
        # `Burp: TLS certificate`（内文 "The server presented a valid, trusted TLS
        # certificate. This issue is purely informational."）——证书有效却被当成漏洞条目，
        # 只会拉低报告可信度。只过滤 Info 级 + 明确无利用价值的措辞，绝不碰 Low 以上。
        _detail_l = str(detail or "").lower()
        if sev == "Info" and (
            "purely informational" in _detail_l
            or "valid, trusted tls certificate" in _detail_l
        ):
            logger.info(f"   ⏭️ [Burp] 过滤纯信息性 issue（无利用价值）: {name}")
            return None
        return {
            "type": f"Burp: {name}",
            "severity": sev if sev in ("Info", "Low", "Medium", "High", "Critical") else "Medium",
            "url": str(url) if url else fallback_url,
            "evidence": str(detail)[:300],
            "source": "burp_scanner",
            "confidence": "high",
        }

    @staticmethod
    def _issue_in_scope(url: str, scope_hint: str = "") -> bool:
        """桥/REST 收割来的 issue 是否落在**扫描目标范围**内。

        见 docs/records/incidents/2026-09-20-burp-issue-ingestion-gap.md —— 事故：用户在同一个 Burp 里会手动浏览别的站点（实测 google.com / fonts.googleapis.com / 第三方 CDN），扩展桥把这些 issue 也写进 `audit_issues.jsonl`，而 `scan_and_collect` 按 `since_epoch` 时间窗收割时**不判 scope** ⇒ 混进本轮报告（ddfcontent 一轮 21 条里 13 条是用户自己浏览产生的）。
        判据：host == 目标主域或其子域 → 收；否则再看 ALLOWED_SCOPE 白名单；无 host（相对 URL/空）→ 无法判定，保守保留。任何异常 → 放行（不阻断收割）。
        """
        try:
            from urllib.parse import urlparse as _up
            h = (_up(str(url or "")).hostname or "").lower()
            if not h:
                return True
            t = (_up(str(scope_hint or "")).hostname or "").lower()
            if t and (h == t or h.endswith("." + t)):
                return True
            # 子域→主域方向也认（issue 主机是目标主域、scope_hint 是 www.<域> 时）
            if t and t.endswith("." + h):
                return True
            # 白名单**显式配置**时按其判定；注意 allowed_scope 为空时 url_in_scope
            # 默认放行（旧行为），此时不能拿它当"在范围内"的证明。
            _entries = ""
            try:
                from vulnclaw.config.settings import settings as _st
                _entries = str(getattr(_st, "allowed_scope", "") or "")
            except Exception:  # noqa: BLE001
                _entries = ""
            if _entries:
                from vulnclaw.core.http_client import url_in_scope
                if url_in_scope(url):
                    return True
            # 给了本次扫描目标（scope_hint）它就是**权威判据**：既非目标域/子域、
            # 又不在白名单 ⇒ 越界。scope_hint 为空时无从判定，退回放行（旧行为）。
            return not bool(t)
        except Exception:  # noqa: BLE001 - 校验不可用一律放行
            return True

    async def scan_and_collect(
        self,
        urls: Optional[List[str]] = None,
        wait_timeout: int = 60,
        poll_interval: int = settings.burp_poll_interval_s,
        scope_hint: str = "",
        options: Optional[Dict] = None,
    ) -> List[Dict]:
        # 2026-09-08: 轮询默认 240s->60s。Audible 实测 10 个并发扫描全部 240s
        # 超时（SPA 大响应拖慢 Burp 主动扫描），全局引擎被拖死 4 分钟+，
        # 超时后再依赖扩展桥收割兜底，不再干等。
        """一站式：提交扫描 → 轮询到终态 → 拉取 issues（步骤3）。

        会顺带收集此前提交（如 recon 阶段 import_to_burp）已记录的 scan_id，
        避免那些"发射后不管"的扫描结果永远丢失。
        urls 为空且无已记录 scan_id 时返回 []。
        """
        if not await self.get_status():
            return []

        scan_ids = self.drain_scan_ids()
        submitted = 0
        urls_to_submit = list(urls or [])
        # 2026-09-25：提交前先探一次 Burp 蜘蛛出站。若连不通种子（Upstream Proxy / JVM
        # 代理劫持，攻击流量能通 ≠ 蜘蛛能通），直接跳过全部 spider 任务并降级到桥收割，
        # 避免 20/20 paused 的 0 产出假象。可用环境变量 VULNCLAW_BURP_SKIP_PROBE=1 关掉。
        _probe_skipped = False
        if urls_to_submit and os.environ.get("VULNCLAW_BURP_SKIP_PROBE") != "1":
            if not await self._probe_spider_outbound():
                logger.warning(
                    "🚨 [Burp] 出站探针判定：Burp 蜘蛛连不通种子（Upstream Proxy / JVM 代理劫持）。"
                    f"跳过全部 {len(urls_to_submit)} 个 spider 任务，直接降级到扩展桥收割。\n"
                    "   排查顺序：① Burp → Settings → Network → Connections 是否配了不可用的 "
                    "Upstream Proxy；② Burp 启动 vmoptions 是否含 -Dhttp.proxyHost/-Dhttp.proxyPort；"
                    "③ Burp → Repeater 手发 https://example.com 验证出站是否通。"
                )
                _probe_skipped = True
                urls_to_submit = []
        if not _probe_skipped:
            for url in urls_to_submit:
                result = await self.send_to_scanner(str(url), options=options)
                if result.get("status") == "success":
                    submitted += 1
        # send_to_scanner 已把新 scan_id 记入 self._scan_ids
        scan_ids.extend(self.drain_scan_ids())
        if not scan_ids:
            logger.info("🔍 [Burp] 无待收集的扫描任务")
            return []

        # 统一流程（不区分 _issues_endpoint_broken）：
        #   1. 先等所有 scan 到终态
        #   2. 优先：扩展桥 audit_issues.jsonl（因为 REST /scan/id/issues 2026.7.3 常为空）
        #   3. 其次：scan_status.issue_events REST 回退合成
        #   4. 最后：get_scan_issues() 再兜底一次
        logger.info(
            f"🔍 [Burp] 等待 {len(scan_ids)} 个扫描完成 "
            f"(本轮新提交 {submitted}，历史遗留 {len(scan_ids) - submitted})"
        )
        start_ts = time.time() - 5
        states = await asyncio.gather(
            *[self.wait_for_scan(sid, timeout=wait_timeout,
                                 interval=poll_interval)
              for sid in scan_ids],
            return_exceptions=True,
        )
        ok_ids = [sid for sid, st in zip(scan_ids, states)
                  if isinstance(st, str) and st not in (None,)]
        if not ok_ids:
            logger.warning("⚠️ [Burp] 所有扫描终态异常，仅依赖扩展桥收割（不跳过）")

        # 2026-09-22（实锤）：paused 不是"完成"。本轮 20/20 任务 paused 且
        # caption="Could not connect to any seed URLs."（crawl_requests 6-30、网络错误 100%、
        # unique_locations=0、audit_requests=0），平台却静默报"扫描完成 0 条"——
        # Burp 端整体失效被误读成"目标无问题"。此处主动体检并按原文告警。
        _paused_n = 0
        _diag = ""
        for _sid, _st in zip(scan_ids, states):
            if isinstance(_st, str) and _st.lower() in ("paused", "paused_by_user"):
                _paused_n += 1
                if not _diag:
                    try:
                        _d = await self.get_scan_status(_sid)
                        _m = (_d or {}).get("scan_metrics") or {}
                        if isinstance(_m, dict):
                            _diag = "caption=%s visited=%s errs=%s audit_reqs=%s" % (
                                str(_m.get("crawl_and_audit_caption") or "")[:110],
                                _m.get("crawl_unique_locations_visited"),
                                _m.get("crawl_network_errors"),
                                _m.get("audit_requests_made"),
                            )
                    except Exception:  # noqa: BLE001
                        audit_suppressed()
        if _paused_n:
            logger.warning(
                "⚠️ [Burp] %s/%s 个扫描处于 paused（非正常完成，Burp 主动扫描未产出）%s\n"
                "   排查顺序：① Burp → Settings → Network → Connections 是否配了不可用的 "
                "Upstream Proxy（本机 example.com 亦 paused ⇒ 高概率此项）；"
                "② Burp 启动 vmoptions 是否含 -Dhttp.proxyHost/-Dhttp.proxyPort（Scanner 出站被劫持）；"
                "③ Burp → Repeater 手发一次 https://example.com 验证出站是否通。",
                _paused_n, len(scan_ids),
                ("（样例：" + _diag + "）") if _diag else "",
            )

        findings: List[Dict] = []
        bridge_issues = []
        # --- 层级 1：扩展桥 ---
        bridge_retry = 0
        while bridge_retry < 4:
            bridge_issues = self.get_issues_from_bridge(since_epoch=start_ts)
            if bridge_issues:
                break
            await asyncio.sleep(3)
            bridge_retry += 1
        for issue in bridge_issues:
            normalized = self.normalize_issue(issue)
            if normalized:
                normalized["source"] = "burp_scanner"
                normalized["bridge_confirmed"] = True
                if issue.get("issue_remediation"):
                    normalized.setdefault("remediation", issue["issue_remediation"])
                if issue.get("evidence"):
                    normalized["evidence"] = issue["evidence"]
                findings.append(normalized)
        logger.info(f"📥 [Burp] 层级1(扩展桥audit) = {len(bridge_issues)} 条")

        # --- 层级 1.5：扩展桥尾流收割（2026-09-25）---
        # Burp crawl+audit 在平台 wait_timeout 结束后仍继续产出 issue；标准桥重试只等
        # 12s，会漏掉尾流。这里追加"直到 10s 没有新行"或最长 60s 的尾流收割，把滞后
        # 产出也收走，之后用户删 Burp 任务也不会丢结果。2026.7.3 cancel 恒 500 时尤其
        # 关键——任务删不掉，只能靠把 issue 先捞回来。
        tail_issues = await self._harvest_bridge_tail(
            start_epoch=start_ts, idle_threshold_s=10, max_total_s=60
        )
        if tail_issues:
            logger.info(f"📥 [Burp] 扩展桥尾流追加 = {len(tail_issues)} 条")
            for issue in tail_issues:
                normalized = self.normalize_issue(issue)
                if normalized:
                    normalized["source"] = "burp_scanner"
                    normalized["bridge_confirmed"] = True
                    if issue.get("issue_remediation"):
                        normalized.setdefault("remediation", issue["issue_remediation"])
                    if issue.get("evidence"):
                        normalized["evidence"] = issue["evidence"]
                    findings.append(normalized)

        # --- 层级 2：REST issue_events 回退 ---
        if True:  # 始终尝试，避免 endpoint_broken 判断把分支切死
            fallback_evs = []
            for sid in ok_ids:
                st = await self.get_scan_status(sid)
                if not isinstance(st, dict):
                    continue
                events = st.get("issue_events")
                if isinstance(events, list):
                    fallback_evs.extend(ev for ev in events if isinstance(ev, dict))
                # 另外也看看 Burp 2026 另一个字段名
                alt = st.get("issueEvents") or st.get("new_issues")
                if isinstance(alt, list):
                    fallback_evs.extend(ev for ev in alt if isinstance(ev, dict))
            if fallback_evs:
                logger.info(
                    f"📥 [Burp] 层级2(REST issue_events) = {len(fallback_evs)} 条 raw"
                )
            # 去重键：name+host+path
            seen = set()
            for ev in fallback_evs:
                data = ev if (isinstance(ev, dict) and "name" in ev) else (ev.get("data") if isinstance(ev, dict) else None)
                if not isinstance(data, dict):
                    continue
                name = (data.get("name") or data.get("issueName")
                        or data.get("issue_name") or data.get("type_name") or "")
                if not name:
                    continue
                host = (data.get("host") or data.get("origin")
                        or data.get("base_url") or "")
                path_part = data.get("path") or data.get("location") or ""
                url = data.get("url") or ""
                if not url and host:
                    if str(path_part).startswith(("http://", "https://")):
                        url = str(path_part)
                    else:
                        pp = path_part if str(path_part).startswith("/") else f"/{path_part}"
                        url = str(host).rstrip("/") + pp
                sev = str(data.get("severity") or data.get("issueSeverity")
                          or data.get("issue_severity") or "Medium").title()
                if sev == "Information":
                    sev = "Info"
                conf = str(data.get("confidence") or data.get("issueConfidence")
                           or data.get("issue_confidence") or "Certain").title()
                key = (name, host, path_part, sev)
                if key in seen:
                    continue
                seen.add(key)
                item = {
                    "name": name,
                    "severity": sev,
                    "confidence": conf,
                    "url": url,
                    "issue_detail": (data.get("detail") or data.get("issueDetail")
                                     or data.get("issue_detail") or ""),
                    "issue_background": data.get("issue_background")
                                        or data.get("issueBackground") or "",
                    "issue_remediation": data.get("remediation")
                                         or data.get("issueRemediation") or "",
                    "issue_type_index": data.get("issue_type_index")
                                        or data.get("issueTypeIndex") or "",
                    "evidence": data.get("evidence") or [],
                }
                nrm = self.normalize_issue(item, fallback_url=url or "")
                if nrm:
                    nrm["bridge_confirmed"] = False
                    nrm["source"] = "burp_scanner_fallback"
                    if conf and conf.lower() not in ("unknown", ""):
                        nrm["confidence"] = conf
                    if item["issue_remediation"]:
                        nrm["remediation"] = item["issue_remediation"]
                    if item["evidence"]:
                        nrm["evidence"] = item["evidence"]
                    findings.append(nrm)

        # --- 层级 3：GET /scan/{id}/issues 官方端点最后兜底 ---
        rest_issues: List[Dict] = []
        for sid in ok_ids:
            try:
                raw = await self.get_scan_issues(sid)
                if isinstance(raw, list) and raw:
                    rest_issues.extend(raw)
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug(f"get_scan_issues({sid}) fail: {e}")
        logger.info(f"📥 [Burp] 层级3(GET /scan/id/issues) = {len(rest_issues)} 条")
        for issue in rest_issues:
            nrm = self.normalize_issue(issue)
            if nrm:
                findings.append(nrm)

        # 去重（按 finding 的 type + url）
        # 2026-09-20：先去 scope 过滤——桥是**整个 Burp 实例**的 issue 流，用户手动浏览
        # 别的站点产生的 issue 也会在里面；不过滤就会被算成本轮对我们目标的"检出"。
        if scope_hint:
            _kept, _dropped = [], []
            for f in findings:
                if not isinstance(f, dict):
                    continue
                if self._issue_in_scope(str(f.get("url") or ""), scope_hint):
                    _kept.append(f)
                else:
                    _dropped.append(str(f.get("url") or "")[:90])
            if _dropped:
                logger.warning(
                    f"⚠️ [Burp] 剔除 {len(_dropped)} 条 **scope 外**的 issue"
                    f"（多半来自同一 Burp 实例里的手动浏览，不是本目标的检出）: "
                    f"{_dropped[:5]}"
                )
            findings = _kept

        dedup: List[Dict] = []
        seen_f = set()
        for f in findings:
            if not isinstance(f, dict): continue  # noqa: E701 - 保持单行紧凑写法
            k = (str(f.get("type") or f.get("name")),
                 str(f.get("url"))[:200])
            if k in seen_f: continue  # noqa: E701 - 保持单行紧凑写法
            seen_f.add(k)
            dedup.append(f)
        logger.info(
            f"📥 [Burp] 扫描完成。合计 {len(findings)} 条 → 去重后 "
            f"{len(dedup)} 条（桥={len(bridge_issues)} 尾流={len(tail_issues)} "
            f"REST回退={max(0, len(findings) - len(bridge_issues) - len(tail_issues) - len(rest_issues))}"
            f" 官方端点={len(rest_issues)}）"
        )

        # --- 收尾：取消仍未到终态的扫描 ---
        # 超时/未拿到终态的 scan 在 Burp 端会继续 crawl+audit 跑完自己那一轮，
        # 表现为"VULNCLAW 已结束但 Burp 还在跑"。确认 issue 已收集完毕后主动取消
        # （已到终态的绝不在取消范围内，见 _BURP_TERMINAL_STATES 判定）。
        # 2026-09-21：把"未达终态"的 Burp 任务登记到实例上，供上层写进报告"待复核台账"。
        # 用户实证："总是有爬虫会中断" —— 真相是平台只等 wait_timeout（默认 60s）就放弃，
        # 且该版本 Burp（2026.7.3）的 /scan/{id}/cancel 恒 500 ⇒ Burp 侧任务要么被 GUI 手动
        # 取消、要么一直挂着，而**平台并未收割它们的完整审计结果**。这类"没测完"必须留痕，
        # 否则复核方会把"没测到"误读成"没问题"。**无论是否开启取消都要登记**。
        _unfinished_all = [sid for sid, st in zip(scan_ids, states)
                           if not (isinstance(st, str) and st)]
        self.unfinished_scans = list(_unfinished_all)
        if settings.burp_cancel_on_finish:
            unfinished = _unfinished_all
            if unfinished:
                cancelled = 0
                try:
                    cancelled = await self.cancel_unfinished(unfinished)
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    audit_suppressed()
                if cancelled:
                    logger.info(
                        f"🛑 [Burp] 扫描收尾：取消 {cancelled}/{len(unfinished)} 个"
                        f"未到终态的扫描，省去后台继续 crawl+audit"
                    )
        return dedup

    async def get_cookies_from_history(
        self,
        limit: int = 100,
        filter_self: bool = True,
        target_domain: Optional[str] = None
    ) -> Dict[str, Dict[str, str]]:
        """提取 Cookie（步骤1）。

        优先从 Burp Proxy History 响应头的 Set-Cookie 解析；
        Burp 不可用时回退到手工导出的 ~/burp_cookies.json。
        """
        cookies = await self._extract_cookies_from_history(limit)
        if not cookies:
            cookies = self._load_cookie_file()

        if not target_domain:
            if cookies:
                logger.warning("⚠️ get_cookies_from_history 未传入 target_domain，将返回所有 Cookie")
            return cookies

        if target_domain.startswith('www.'):
            target_domain = target_domain[4:]

        filtered = {}
        for domain, cookie_dict in cookies.items():
            clean_domain = str(domain).lstrip('.')
            if clean_domain == target_domain or clean_domain.endswith('.' + target_domain):
                filtered[domain] = cookie_dict

        logger.info(f"🔒 已过滤，返回 {len(filtered)} 个匹配域名的凭证")
        return filtered

    def _load_cookie_file(self) -> Dict[str, Dict[str, str]]:
        cookie_file = resolve_burp_cookies_path()
        if not os.path.exists(cookie_file):
            return {}
        try:
            with open(cookie_file, 'r', encoding='utf-8') as f:
                all_cookies = json.load(f)
            logger.debug(f"从 burp_cookies.json 加载了 {len(all_cookies)} 个域名的凭证")
            return all_cookies or {}
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"读取 burp_cookies.json 失败: {e}")
            return {}

    async def _extract_cookies_from_history(self, limit: int) -> Dict[str, Dict[str, str]]:
        """从 Proxy History 的响应头解析 Set-Cookie（后见覆盖先见）。"""
        try:
            if not await self.get_status():
                return {}
            history = await self.get_history_since(0, limit=limit)
            cookies: Dict[str, Dict[str, str]] = {}
            for entry in history:
                host = (entry.get("host") or "").split(":")[0]
                if not host:
                    continue
                for sc in entry.get("response_set_cookies") or []:
                    pair = sc.split(";", 1)[0].strip()
                    if not pair or "=" not in pair:
                        continue
                    name, _, value = pair.partition("=")
                    name, value = name.strip(), value.strip()
                    if not name or name.lower() in _COOKIE_ATTRS:
                        continue
                    if not value or value.lower() == "deleted":
                        continue
                    cookies.setdefault(host, {})[name] = value
            if cookies:
                logger.info(f"🍪 从 Burp Proxy history 提取到 {len(cookies)} 个域名的 Cookie")
            return cookies
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"从 Burp history 提取 Cookie 失败: {e}")
            return {}

    async def get_tokens_from_history(
        self,
        limit: int = 100,
        filter_self: bool = True,
        target_domain: Optional[str] = None
    ) -> Dict[str, Dict[str, str]]:
        """从 Proxy History 的请求头提取 Token 类凭证（步骤1）。"""
        tokens: Dict[str, Dict[str, str]] = {}
        try:
            if not await self.get_status():
                return {}
            history = await self.get_history_since(0, limit=limit)
            for entry in history:
                host = (entry.get("host") or "").split(":")[0]
                if not host:
                    continue
                for name, value in (entry.get("request_headers") or {}).items():
                    if str(name).lower() in _TOKEN_HEADERS and value:
                        tokens.setdefault(host, {})[name] = str(value)
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"从 Burp history 提取 Token 失败: {e}")
        if tokens:
            logger.info(f"🔑 从 Burp Proxy history 提取到 {len(tokens)} 个域名的 Token")
        if target_domain:
            if target_domain.startswith('www.'):
                target_domain = target_domain[4:]
            tokens = {
                d: v for d, v in tokens.items()
                if str(d).lstrip('.') == target_domain
                or str(d).lstrip('.').endswith('.' + target_domain)
            }
        return tokens

    async def get_traffic_by_browser(self) -> Dict[str, List[Dict]]:
        return {"edge": [], "chrome": [], "other": []}

    async def get_history_since(self, timestamp: float, limit: int = 50) -> List[Dict]:
        """从 Burp Proxy 历史拉取流量（GET /v0.1/proxy/history，步骤1）。

        timestamp <= 0 表示不限时间，取最新 limit 条（先查 count 再用 offset 定位）。
        返回扁平化条目（url/method/host/status/timestamp/请求响应头），
        供 _fetch_from_burp 等直接消费。
        服务端 after 过滤若不被当前版本支持，自动降级为全量拉取 + 本地时间过滤。
        """
        if not await self.get_status():
            return []
        num = int(limit) if limit and limit > 0 else 50
        try:
            if timestamp and timestamp > 0:
                iso = datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%S.%fZ"
                )
                result = await self._request(
                    "GET", f"/proxy/history?after={quote(iso)}&num={num}"
                )
                if not (isinstance(result, dict) and result.get("events")):
                    # 降级：某些版本不支持 after 参数
                    result = await self._request("GET", f"/proxy/history?num={num}")
                entries = self._parse_history_response(result, timestamp)
            else:
                probe = await self._request("GET", "/proxy/history?num=1")
                total = probe.get("count", 0) if isinstance(probe, dict) else 0
                offset = max(0, int(total or 0) - num)
                result = await self._request(
                    "GET", f"/proxy/history?offset={offset}&num={num}"
                )
                entries = self._parse_history_response(result, 0)
            if entries:
                _out = entries[:num] if num else entries
                self._feed_live_from_history(_out)
                return _out
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"Burp proxy history 获取失败: {e}")

        # ---- 扩展桥回退：精简 REST API（如 Burp 2026.x）无 /proxy/history 端点 ----
        if not self._bridge_checked:
            self._bridge_checked = True
            if self.get_bridge_status():
                logger.info("🌉 检测到 Burp 扩展桥，被动采集走 JSONL 通道")
        _bridge_entries = self.get_history_from_bridge(limit=num)
        self._feed_live_from_history(_bridge_entries)  # R2-A S1: Burp 流回注
        return _bridge_entries

    def _feed_live_from_history(self, entries: List[Dict]) -> int:
        """R2-A S1: Burp 流量流 → LiveIntake 回注（开关关时零成本短路）。

        每条历史条目的 URL 与其 query 参数构成注入面；重复/低分由 LiveIntake
        内部双层防重与评分阈值滤除。异常全吞，绝不影响被动采集主流程。
        """
        try:
            from urllib.parse import parse_qs, urlparse
            from vulnclaw.modules.live_intake import feed_live
        except Exception:  # noqa: BLE001
            return 0
        fed = 0
        for e in entries or []:
            try:
                url = str((e or {}).get("url") or "").strip()
                if not url.lower().startswith(("http://", "https://")):
                    continue
                q = parse_qs(urlparse(url).query, keep_blank_values=True)
                params = {k: (v[0] if v else "") for k, v in q.items()}
                if feed_live(url, method=str((e or {}).get("method") or "GET"),
                             params=params, source="burp"):
                    fed += 1
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (live intake burp)")
                continue
        return fed

    def _parse_history_response(self, result: Any, min_timestamp: float) -> List[Dict]:
        if not isinstance(result, dict):
            return []
        entries: List[Dict] = []
        for event in result.get("events") or []:
            try:
                entry = self._normalize_history_event(event)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
            if entry is None:
                continue
            if min_timestamp > 0:
                ts = entry.get("timestamp") or 0
                if ts and ts < min_timestamp * 1000:
                    continue
            entries.append(entry)
        if entries:
            logger.info(f"📥 Burp proxy history 解析出 {len(entries)} 条流量")
        return entries

    @classmethod
    def _normalize_history_event(cls, event: Any) -> Optional[Dict]:
        """把 /proxy/history 的 event 扁平化为稳定结构。

        兼容 requestResponse.request/response 嵌套与顶层 request/response 两种形态，
        兼容 headers 为 [{name,value}] 列表或 dict 两种形态。
        """
        if not isinstance(event, dict):
            return None
        rr = event.get("requestResponse")
        if not isinstance(rr, dict):
            rr = {}
        req = rr.get("request") if isinstance(rr.get("request"), dict) else event.get("request")
        resp = rr.get("response") if isinstance(rr.get("response"), dict) else event.get("response")
        req = req if isinstance(req, dict) else {}
        resp = resp if isinstance(resp, dict) else {}
        url = req.get("url") or ""
        if not url:
            return None
        parsed = urlparse(url)
        resp_headers = resp.get("headers")
        return {
            "url": url,
            "method": req.get("method") or "",
            "host": parsed.netloc,
            "path": parsed.path,
            "status": resp.get("statusCode"),
            "timestamp": cls._parse_event_time(event, rr),
            "request_headers": cls._headers_to_dict(req.get("headers")),
            "response_headers": cls._headers_to_dict(resp_headers),
            "response_set_cookies": cls._header_values(resp_headers, "set-cookie"),
            "request_body": req.get("body"),
            "response_body": resp.get("body"),
        }

    @staticmethod
    def _headers_to_dict(headers: Any) -> Dict[str, str]:
        result: Dict[str, str] = {}
        if isinstance(headers, dict):
            return {str(k): (v if isinstance(v, str) else str(v)) for k, v in headers.items()}
        if isinstance(headers, list):
            for h in headers:
                if isinstance(h, dict) and h.get("name"):
                    result[str(h["name"])] = str(h.get("value", ""))
        return result

    @staticmethod
    def _header_values(headers: Any, name_lower: str) -> List[str]:
        """取出指定头名的全部值（含重复头，如多个 Set-Cookie）。"""
        values: List[str] = []
        if isinstance(headers, list):
            for h in headers:
                if isinstance(h, dict) and str(h.get("name", "")).lower() == name_lower:
                    values.append(str(h.get("value", "")))
        elif isinstance(headers, dict):
            for k, v in headers.items():
                if str(k).lower() == name_lower:
                    if isinstance(v, list):
                        values.extend(str(x) for x in v)
                    elif v is not None:
                        values.append(str(v))
        return values

    @staticmethod
    def _parse_event_time(event: Dict, rr: Dict) -> Optional[int]:
        """解析事件时间为 epoch 毫秒。兼容秒/毫秒时间戳与 ISO-8601 字符串。"""
        candidates = []
        proxy = event.get("proxy")
        if isinstance(proxy, dict):
            candidates.append(proxy.get("time"))
        if isinstance(rr, dict):
            candidates.append(rr.get("time"))
        candidates.append(event.get("time"))
        for t in candidates:
            if isinstance(t, (int, float)):
                ts = int(t)
                if ts < 10 ** 12:  # 秒级时间戳
                    ts *= 1000
                return ts
            if isinstance(t, str) and t:
                try:
                    dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
                    return int(dt.timestamp() * 1000)
                except ValueError:
                    continue
        return None

    async def get_extension_data(self, extension_name: str) -> List[Dict]:
        return []

    async def collaborator_generate(self) -> Dict:
        """获取 OOB 域名（步骤0 重写）。

        Burp REST API（v0.1）没有 /collaborator/* 端点，旧代码该调用永远 404；
        旧降级实现还会伪造未注册的 oast.fun 假域名，导致 OOB 检测静默漏报。

        现在统一委托 core.oob_channel.OOBChannel（auto 模式：interactsh 为主，
        dnslog.cn 为备），interactsh-client 不可用时自动回退 dnslog，不再让
        主扫描路径在 interactsh 挂掉时直接跳过 OOB——此前与 verify 阶段的
        OOBVerifier（有 interactsh→dnslog→local 回退）行为不一致，构成能力缺口。
        两者均不可用才返回 {"domain": None}，由调用方跳过 OOB 检测，不再伪造域名。
        """
        if self._collaborator_domain:
            logger.debug(f"使用缓存的 Collaborator 域名: {self._collaborator_domain}")
            return {"domain": self._collaborator_domain}

        try:
            from vulnclaw.core.oob_channel import OOBChannel
            self._oob_channel = OOBChannel(provider="auto")
            domain = await asyncio.wait_for(self._oob_channel.request_domain(), timeout=settings.oob_domain_timeout)
        except asyncio.TimeoutError:
            logger.warning("⚠️ OOB 通道申请超时（interactsh + dnslog 均未在 20s 内就绪）")
            domain = None
        except Exception as e:  # noqa: BLE001
            logger.debug(f"OOB 通道申请异常: {e}")
            domain = None

        if domain and "." in domain:
            self._collaborator_domain = domain
            provider = getattr(self._oob_channel, "_resolved_provider", "unknown")
            logger.info(f"✅ OOB 通道就绪 ({provider}): {domain}")
            return {"domain": domain, "provider": provider}

        logger.warning("⚠️ 无可用 OOB 通道（interactsh 与 dnslog 均不可用），本轮跳过 OOB 检测")
        return {"domain": None, "error": "no_oob_channel"}

    async def collaborator_poll(self, domain: str) -> Dict:
        """轮询 OOB 回调（步骤0 重写）。

        优先复用 collaborator_generate 时创建的 OOBChannel 实例（它知道本次
        域名来自 interactsh 还是 dnslog，自动路由到对应轮询实现）；若该实例
        不存在（旧调用路径直接 check），回退到 legacy interactsh 轮询。
        """
        if not domain or "." not in domain:
            return {"results": [], "count": 0}
        ch = getattr(self, "_oob_channel", None)
        if ch is not None and getattr(ch, "_domain", None):
            try:
                interactions = await ch.poll(timeout=settings.oob_poll_timeout)
                results = [i.to_dict() for i in (interactions or [])]
                return {"results": results, "count": len(results)}
            except Exception as e:  # noqa: BLE001
                logger.debug(f"OOBChannel 回调轮询失败: {e}")
                return {"results": [], "count": 0}
        # legacy 回退：仅 interactsh 域名有效
        try:
            from vulnclaw.modules.vuln_scanner.oob_interactsh import get_interactsh_poll
            interactions = await get_interactsh_poll(domain, timeout=settings.oob_poll_timeout)
            interactions = interactions or []
            return {"results": interactions, "count": len(interactions)}
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"OOB 回调轮询失败: {e}")
            return {"results": [], "count": 0}


class BurpController:
    def __init__(self):
        self.burp = None
        self.session = None
        self._interactsh_domain = None

    def set_session(self, session):
        self.session = session

    def _get_burp(self):
        if self.burp is None:
            self.burp = get_burp_client()
        return self.burp

    async def _ensure_session(self):
        if self.session is None:
            logger.warning("⚠️ BurpController.session 未设置，使用共享会话")
            self.session = await get_shared_session()

    async def collaborator(
        self,
        action: str = "get_domain",
        payloads: List[str] = None,
        timeout: int = 30
    ) -> Dict:
        logger.info(f"📡 [Burp] AI 启动协作器: {action}")
        burp = self._get_burp()

        if action == "get_domain":
            if burp:
                result = await burp.collaborator_generate()
                if result and result.get('domain'):
                    self._interactsh_domain = result['domain']
                    logger.info(f"✅ Collaborator 就绪: {self._interactsh_domain}")
                    return {
                        "domain": self._interactsh_domain,
                        "url": f"http://{self._interactsh_domain}"
                    }
                logger.warning("⚠️ 无可用 OOB 通道，本轮跳过 OOB 检测（步骤0：不再伪造域名）")
                return {"domain": None, "error": "no_oob_channel"}
            return {"domain": None, "error": "burp_client_unavailable"}

        elif action == "check":
            if not self._interactsh_domain:
                return {"error": "没有 Collaborator 域名", "results": [], "count": 0}
            if burp:
                result = await burp.collaborator_poll(self._interactsh_domain)
                if result:
                    results = result.get('results', []) or result.get('interactions', [])
                    return {"results": results, "count": len(results)}
            return {"results": [], "count": 0}

        elif action == "generate_payload":
            if not self._interactsh_domain:
                await self.collaborator("get_domain")
            if not self._interactsh_domain:
                return {"payloads": [], "domain": None, "error": "no_oob_channel"}
            if not payloads:
                payloads = []
            generated = []
            for p in payloads:
                if self._interactsh_domain:
                    generated.append(p.replace("{{collaborator-domain}}", self._interactsh_domain))
            if not generated:
                generated = [
                    f"http://{self._interactsh_domain}",
                    f"ping {self._interactsh_domain}",
                ]
            logger.info(f"✅ 生成 {len(generated)} 个带外 Payload")
            return {"payloads": generated, "domain": self._interactsh_domain}

        return {"error": "未知操作"}


_burp_client: Optional[BurpClient] = None
_burp_controller: Optional[BurpController] = None


def get_burp_client() -> Optional[BurpClient]:
    global _burp_client
    if _burp_client is None:
        try:
            from vulnclaw.config.settings import settings as _st
            base_url = _st.burp_api_url or "http://127.0.0.1:1337"
            api_key = _st.burp_api_key or ""
            _burp_client = BurpClient(
                base_url=base_url,
                api_key=api_key,
                max_retries=3,
                connect_timeout=settings.request_timeout,
                read_timeout=30  # 保留原值：Burp 大响应读取需宽松超时（勿收紧）
            )
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"❌ 创建 BurpClient 失败: {e}")
            return None
    return _burp_client


def get_burp_controller() -> BurpController:
    global _burp_controller
    if _burp_controller is None:
        _burp_controller = BurpController()
    return _burp_controller


async def close_burp_client():
    global _burp_client
    if _burp_client:
        await _burp_client.close()
        _burp_client = None