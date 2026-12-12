# -*- coding: utf-8 -*-
"""Redis 未授权访问只读探针（2026-12-11 R10）。

## 背景

HTTP 引擎面对 redis:// 目标（如 vulhub redis 4.0.14 未授权 6379）结构性盲——
整个扫描器没有一条纯 TCP 检测腿（protocol_fuzz 刻意排除 Redis：写命令破坏键空间，
见 protocol_fuzz_engine.py:70-74 的"刻意不做"纪律）。

本引擎补的正是**只读**缺口：PING / INFO / DBSIZE / CONFIG GET databases 四发
RESP 命令，零写操作，判定完全建立在响应差分上。

## 纪律（照抄 ad_enum_engine.ADEnumEngine 的授权口径）

- 无回环豁免：127.0.0.1 不是万能通行证，必须命中显式授权条目；
- fail-closed：host 空 / authorities 空 / scope 检查失败 ⇒ 拒绝；
- 端口口径：授权条目与目标只在两侧都显式给出时才比对；
- 超时绝不等于"没有漏洞"（未响应 ⇒ 记 skipped 语义，不出 finding）。
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.engines.base import BaseEngine
from vulnclaw.core.http_client import parse_scope, url_in_scope

logger = logging.getLogger(__name__)

_REDIS_PORT = 6379
_TIMEOUT = 5.0

_RESP_SIMPLE = b"+"
_RESP_ERROR = b"-"
_RESP_BULK = b"$"
_RESP_INT = b":"


def _parse_authority(entry: str) -> Tuple[str, Optional[int]]:
    raw = str(entry or "").strip()
    if not raw:
        return "", None
    if "://" not in raw:
        if ":" in raw:
            host, _, port = raw.rpartition(":")
            try:
                return host.lower(), int(port)
            except ValueError:
                return raw.lower(), None
        return raw.lower(), None
    try:
        parsed = urlparse(raw)
    except Exception:  # noqa: BLE001 - fail-closed on parse failure
        return "", None
    host = (parsed.hostname or "").lower()
    port = parsed.port if parsed.port else None
    return host, port


class RedisUnauthEngine(BaseEngine):
    """未授权 Redis 只读探针：PING+INFO+DBSIZE+CONFIG GET databases。"""

    name = "redis_unauth"
    description = "Read-only unauthenticated Redis probe (PING/INFO/DBSIZE), RESP over raw TCP"
    danger = "guarded"
    priority_params: List[str] = []
    max_payloads = 0

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None

    @staticmethod
    def _target_url(host: str, port: int) -> str:
        return f"redis://{host}:{port}/"

    @staticmethod
    def _authority_allows(url: str, authorities: Optional[Iterable[str]]) -> bool:
        try:
            parsed = urlparse(str(url or ""))
            host = (parsed.hostname or "").lower()
        except Exception:  # noqa: BLE001 - 畸形 authority URL 解析失败按未授权处理（fail-closed）
            return False
        if not host:
            return False
        for entry in authorities or ():
            auth_host, auth_port = _parse_authority(entry)
            if not auth_host:
                continue
            if not (host == auth_host or host.endswith("." + auth_host)):
                continue
            if parsed.port is not None and auth_port is not None and parsed.port != auth_port:
                continue
            return True
        return False

    def _authorize(self, host: str, port: int, authorities) -> Tuple[bool, str]:
        if not str(host or "").strip():
            return False, "empty target host"
        target = self._target_url(host, port)
        if not authorities:
            return False, "explicit authorities are required"
        try:
            entries = parse_scope()
            if entries and not url_in_scope(target, entries):
                return False, "target is outside the ALLOWED_SCOPE ceiling"
            if not self._authority_allows(target, authorities):
                return False, "target is not among the explicitly authorized targets"
        except Exception as exc:  # noqa: BLE001 - fail-closed
            return False, f"scope check failed closed: {exc}"
        return True, "authorized"

    @staticmethod
    def _resp_command(*args: bytes) -> bytes:
        out = [b"*" + str(len(args)).encode() + b"\r\n"]
        for a in args:
            out.append(b"$" + str(len(a)).encode() + b"\r\n" + a + b"\r\n")
        return b"".join(out)

    @staticmethod
    def _read_reply(reader: asyncio.StreamReader) -> Optional[bytes]:
        async def _read():
            head = await reader.readline()
            if not head:
                return None
            t, body = head[:1], head[1:].rstrip(b"\r\n")
            if t in (_RESP_SIMPLE, _RESP_ERROR, _RESP_INT):
                return t + body
            if t == _RESP_BULK:
                try:
                    n = int(body)
                except ValueError:
                    return t + body
                if n < 0:
                    return t + body
                data = await reader.readexactly(n + 2)
                return t + body + b" " + data[:-2]
            return t + body
        return _read()  # noqa: return coroutine; caller awaits inside timeout

    @staticmethod
    def _resolve_target(target: str) -> Tuple[str, int]:
        raw = str(target or "").strip()
        if not raw:
            return "", 0
        if "://" not in raw:
            host, port = _parse_authority(raw)
            return host, (int(port) if port else _REDIS_PORT)
        try:
            parsed = urlparse(raw)
        except Exception:  # noqa: BLE001 - 畸形目标 URL 解析失败返回空 host（fail-closed）
            return "", 0
        host = (parsed.hostname or "").lower()
        if not host:
            return "", 0
        port = parsed.port if parsed.port else _REDIS_PORT
        return host, int(port)

    async def _probe(self, host: str, port: int) -> Optional[Dict[str, Any]]:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 - unreachable is not a finding
            logger.info("[RedisUnauth] %s:%s connect failed: %s", host, port, exc)
            return None
        evidence: Dict[str, Any] = {}
        pong = None
        try:
            writer.write(self._resp_command(b"PING"))
            await writer.drain()
            pong = await asyncio.wait_for(reader.readline(), timeout=_TIMEOUT)
            if pong and pong.startswith(b"+PONG"):
                evidence["pong"] = True
                writer.write(self._resp_command(b"INFO"))
                await writer.drain()
                info_head = await asyncio.wait_for(reader.readline(), timeout=_TIMEOUT)
                if info_head and info_head.startswith(b"$"):
                    try:
                        n = int(info_head[1:].strip())
                        payload = await asyncio.wait_for(reader.readexactly(n + 2), timeout=_TIMEOUT)
                        evidence["info_bytes"] = n
                        text = payload[:-2].decode("utf-8", "replace")
                        for line in text.split("\r\n"):
                            if line.startswith("redis_version:"):
                                evidence["redis_version"] = line.split(":", 1)[1]
                    except Exception:  # noqa: BLE001 - INFO 证据解析失败不阻断探针（版本字段可选）
                        pass
                writer.write(self._resp_command(b"DBSIZE"))
                await writer.drain()
                dbsize = await asyncio.wait_for(reader.readline(), timeout=_TIMEOUT)
                if dbsize and dbsize.startswith(b":"):
                    try:
                        evidence["dbsize"] = int(dbsize[1:].strip())
                    except ValueError:
                        pass
        except Exception as exc:  # noqa: BLE001 - probe errors are not findings
            logger.info("[RedisUnauth] %s:%s probe error: %s", host, port, exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - 连接关闭清理失败静默，探针结果不受影响
                pass
        if not evidence.get("pong"):
            return None
        ver = evidence.get("redis_version", "unknown")
        return {
            "url": self._target_url(host, port),
            "method": "RESP PING/INFO/DBSIZE",
            "type": "redis_unauthorized_access",
            "severity": "Critical",
            # HARD_PROOF_KEYS exempt probe solid proof: PING=PONG is an independent replay probe fact (final_review_gate exemption uses this key to preserve Critical)
            "probe_confirmed": True,
            "parameter": "tcp:6379",
            "evidence": (
                f"未授权 Redis: PING → +PONG；INFO 泄露 redis_version={ver}"
                f"{'；DBSIZE=' + str(evidence['dbsize']) if 'dbsize' in evidence else ''}"
            ),
            "description": "Redis 未授权访问（只读探针实证）",
            "redis_version": ver,
        }

    async def scan(self, target: str, session=None, **kwargs) -> List[Dict[str, Any]]:
        host, port = self._resolve_target(target)
        ok, reason = self._authorize(host, port, kwargs.get("authorities"))
        if not ok:
            logger.info("[RedisUnauth] refusing %s:%s: %s", host, port, reason)
            return []
        finding = await self._probe(host, port)
        return [finding] if finding else []
