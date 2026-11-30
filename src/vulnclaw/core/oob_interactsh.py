# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/oob_interactsh.py  (Z2.2 任务C)
"""
Interactsh HTTP 客户端（纯 aiohttp 直连，无 interactsh-client 二进制依赖）。

背景（任务C）：selfhost 通道只绑 127.0.0.1（显式配置才对外），公网目标的盲
SSRF/XXE/cmdi 回调到不了本机回环——需要一条公网可达通道。本模块实现 interactsh
协议的 HTTP 面：

  register：POST /register（RSA-OAEP 加密注册体）→ 服务端返回根域名
  poll    ：GET /poll?id=<correlation-id> → 解密返回的 interaction 列表

协议要点（对齐 projectdiscovery/interactsh v1.x 服务端语义）：
  · /register 请求体 = RSA-OAEP(SHA256) 加密的 AES-128 密钥 + correlation id；
    服务端返回明文 JSON（含 domain 字段）。
  · /poll 响应每条记录形如 {"aes_key": "<b64 RSA-OAEP 加密的 AES key>",
    "data": "<b64 AES-GCM 加密的交互 JSON>"}，本端持 RSA 私钥解密；
    兼容回退：老版/自部署变体的 AES-CFB8（见 _decrypt_record 三段尝试）。
  · mock/明文兼容：/poll 记录缺 aes_key（或 aes_key 解不开）时按明文 data
    解析——本地 mock server 与老版明文服务端语义可复用，测试零外呼。
  · 网络纪律：直连 aiohttp 会话（aiohttp 默认不读环境代理变量），第三方 OOB
    服务不混入目标流量，与 webhook.site 通道同一口径。

环境变量（全部显式 opt-in，未配置 = 通道不存在 = 现状零变化）：
  VULNCLAW_INTERACTSH_URL     interactsh 服务端基址（http://127.0.0.1:4533 等）
  OOB_INTERACTSH_PRIVATE_KEY  RSA 私钥 PEM 文本（可选；缺省自动生成 2048-bit
                              并落盘 _runtime_cache/oob/interactsh_key.pem，
                              重启复用：注册后进程重启仍能解密 poll 数据）

限制（诚实汇报项）：
  · 交互 payload 解密按序尝试 AES-GCM（projectdiscovery/interactsh 现行 wire）
    与 AES-CFB8（老版/自部署变体）；协议细节以所用服务端为准。
  · 未经真实公网 DNS 端到端验证（本机外网受限），HTTP 面以本地 mock server
    全流程验证为准——见 tests/test_oob_interactsh.py。
"""
import base64
import json
import os
import secrets
from typing import Dict, List, Optional

from vulnclaw.core.logger import logger

# ----------------------------------------------------------
# env 开关（显式 opt-in；未配置 = 通道不存在 = 现状零变化）
# ----------------------------------------------------------
def _env(key: str) -> str:
    return (os.environ.get(key) or "").strip()


def configured_server_url() -> str:
    """配置的 interactsh 服务端 URL；未配置返回空串（= 通道不存在）。"""
    return _env("VULNCLAW_INTERACTSH_URL")


def is_configured() -> bool:
    """是否显式配置了外部 interactsh 服务端（零外呼判定）。"""
    return bool(configured_server_url())


def validate_interactsh_http_url(url: str = "") -> Dict[str, object]:
    """离线校验 VULNCLAW_INTERACTSH_URL（与 validate_interactsh_server 同风格）。"""
    from urllib.parse import urlsplit
    value = (url if url else configured_server_url()).strip()
    if not value:
        return {"configured": False, "valid": True, "server": "", "error": ""}
    parsed = urlsplit(value)
    error = ""
    if parsed.scheme not in ("http", "https"):
        error = "must use http:// or https://"
    elif not parsed.hostname:
        error = "missing hostname"
    elif parsed.username or parsed.password:
        error = "credentials are not allowed"
    elif parsed.fragment:
        error = "fragment is not allowed"
    return {
        "configured": True,
        "valid": not error,
        "server": value,
        "error": error,
    }


# ----------------------------------------------------------
# RSA-OAEP / AES-CFB8（cryptography 可用则标准实现；缺失则明文兼容降级）
# ----------------------------------------------------------
try:  # pragma: no cover - 环境探测
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as _apadding
    from cryptography.hazmat.primitives.asymmetric import rsa as _arsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    try:  # cryptography>=49：CFB 移入 decrepit（仅老版服务端兼容用）
        from cryptography.hazmat.decrepit.ciphers.modes import CFB as _CFB_MODE
    except Exception:  # noqa: BLE001
        _CFB_MODE = modes.CFB
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    _CRYPTO_OK = True
except Exception:  # noqa: BLE001 - cryptography 缺失时仅影响加密通道
    _CRYPTO_OK = False


def _b64decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.b64decode(text + pad)


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _cfb8_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """老版 interactsh payload 解密：AES-CFB（8-bit feedback，decrepit 模式）。"""
    dec = Cipher(algorithms.AES(key), _CFB_MODE(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def _cfb8_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), _CFB_MODE(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def _oaep_decrypt(private_key, blob: bytes) -> bytes:
    return private_key.decrypt(
        blob,
        _apadding.OAEP(
            mgf=_apadding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _oaep_encrypt(public_key, blob: bytes) -> bytes:
    return public_key.encrypt(
        blob,
        _apadding.OAEP(
            mgf=_apadding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _runtime_key_path() -> str:
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))))
    return os.path.join(root, "_runtime_cache", "oob", "interactsh_key.pem")


def _load_or_create_private_key():
    """优先读 OOB_INTERACTSH_PRIVATE_KEY（PEM 文本），否则自动生成并落盘复用。

    落盘位置在 _runtime_cache（gitignore 运行时目录，非仓库内容）。
    cryptography 缺失时返回 None（加密通道不可用，明文 mock 语义仍可用）。
    """
    if not _CRYPTO_OK:
        return None
    pem_text = _env("OOB_INTERACTSH_PRIVATE_KEY")
    if pem_text:
        try:
            return serialization.load_pem_private_key(
                pem_text.encode("utf-8"), password=None)
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"[OOB][itsh-http] OOB_INTERACTSH_PRIVATE_KEY 解析失败: {exc}")
            return None
    path = _runtime_key_path()
    try:
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                return serialization.load_pem_private_key(fh.read(), password=None)
    except Exception as exc:  # noqa: BLE001 - 损坏文件重新生成
        logger.debug(f"[OOB][itsh-http] 私钥文件读取失败，将重新生成: {exc}")
    try:
        key = _arsa.generate_private_key(public_exponent=65537, key_size=2048)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        with open(path, "wb") as fh:
            fh.write(pem)
        return key
    except OSError as exc:
        logger.debug(f"[OOB][itsh-http] 私钥落盘失败（本次进程内仍可用）: {exc}")
        return key


def _public_key_der_b64(private_key) -> str:
    pub = private_key.public_key()
    der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return _b64encode(der)


# ----------------------------------------------------------
# InteractshClient
# ----------------------------------------------------------
class InteractshClient:
    """interactsh HTTP 通道客户端（register → poll → 解密）。

    零外呼契约：VULNCLAW_INTERACTSH_URL 未配置时 is_ready() 恒 False，
    register/poll 不发起任何网络请求。显式配置后才走 aiohttp 直连。

    用法：
        c = InteractshClient()
        if await c.register():
            host = c.build_payload_host(token)   # <token>.<domain>
            ...
            interactions = await c.poll()        # [{protocol, full-id, ...}]
    """

    def __init__(self, server_url: str = "", private_key=None):
        self.server_url = (server_url or configured_server_url()).rstrip("/")
        self._private_key = private_key if private_key is not None else (
            _load_or_create_private_key() if self.server_url else None)
        self.correlation_id: str = ""
        self.domain: str = ""
        self._register_json: Dict = {}
        self._last_error: str = ""

    # --- 就绪态 --------------------------------------------------
    def is_ready(self) -> bool:
        """是否具备发起注册的条件（URL 已配置；私钥仅影响加密注册体）。"""
        return bool(self.server_url)

    @property
    def crypto_enabled(self) -> bool:
        return _CRYPTO_OK and self._private_key is not None

    # --- register ------------------------------------------------
    async def register(self) -> bool:
        """POST /register 注册通道；成功返回 True 并填好 domain。

        加密模式（cryptography 可用）：请求体携带 RSA 公钥 + OAEP 加密的
        (aes_key + correlation)；明文兼容模式：无私钥/无 crypto 时直接 POST
        明文 JSON（自部署 mock 场景）。非 2xx / 响应缺 domain → False（fail-closed）。
        """
        if not self.is_ready():
            return False
        chk = validate_interactsh_http_url(self.server_url)
        if not chk.get("valid"):
            logger.warning(f"[OOB][itsh-http] 服务端 URL 非法，跳过注册: {chk.get('error')}")
            return False
        correlation = secrets.token_hex(8)
        try:
            import aiohttp
            if self.crypto_enabled:
                aes_key = secrets.token_bytes(16)
                blob = aes_key + correlation.encode("utf-8")
                payload = {
                    "public-key": _public_key_der_b64(self._private_key),
                    "secret-key": _b64encode(
                        _oaep_encrypt(self._private_key.public_key(), blob)),
                    "correlation-id": correlation,
                }
            else:
                payload = {"correlation-id": correlation}
            async with aiohttp.ClientSession() as session:
                async with session.post(
                        f"{self.server_url}/register", json=payload,
                        timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status not in (200, 201, 202):
                        logger.warning(
                            f"[OOB][itsh-http] register 失败: HTTP {resp.status}")
                        return False
                    data = await resp.json(content_type=None)
            if not isinstance(data, dict):
                logger.warning("[OOB][itsh-http] register 响应非 JSON 对象")
                return False
            self._register_json = dict(data)
            self.correlation_id = str(
                data.get("correlationID") or data.get("correlation-id")
                or data.get("correlation_id") or correlation or "").strip()
            domain = str(data.get("domain") or data.get("server") or "").strip().strip(".")
            if not domain:
                logger.warning("[OOB][itsh-http] register 响应无 domain")
                return False
            self.domain = domain
            logger.info(f"[OOB][itsh-http] 已注册外部 interactsh 通道: {domain}")
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"[OOB][itsh-http] register 异常: {exc}")
            return False

    # --- 载荷构造 ------------------------------------------------
    def build_payload_host(self, token: str) -> Optional[str]:
        """<token>.<domain>；未注册返回 None。"""
        token = str(token or "").strip().strip(".")
        if not self.domain or not token:
            return None
        return f"{token}.{self.domain}"

    # --- poll ----------------------------------------------------
    async def poll(self, timeout: int = 15) -> List[Dict]:
        """GET /poll?id=<correlation-id> → 解密后的 interaction 列表。

        · 加密记录（含 aes_key 且解密成功）→ 解出 JSON dict 后补全
          protocol / full-id / remote-address / timestamp 的 kebab 别名，
          与 interactsh-client v1.3.x JSON 输出对齐（_extract_itsh_token 可直接消费）。
        · 明文记录（无 aes_key）→ 直接按 dict/b64-JSON 解析（mock 兼容）。
        · 失败/未注册/超时 → []（fail-open，_last_error 供调用方记轮询故障）。
        """
        self._last_error = ""
        if not self.is_ready() or not self.correlation_id:
            return []
        try:
            import aiohttp
            url = f"{self.server_url}/poll?id={self.correlation_id}"
            async with aiohttp.ClientSession() as session:
                async with session.get(
                        url, timeout=aiohttp.ClientTimeout(
                            total=max(6, min(int(timeout or 15), 20)))) as resp:
                    if resp.status != 200:
                        self._last_error = f"poll HTTP {resp.status}"
                        return []
                    data = await resp.json(content_type=None)
            return self._decode_records(data)
        except Exception as exc:  # noqa: BLE001
            self._last_error = f"poll error: {exc}"[:200]
            logger.debug(f"[OOB][itsh-http] poll 异常: {exc}")
            return []

    # --- 解密 / 归一 ------------------------------------------------
    def _decode_records(self, data) -> List[Dict]:
        """/poll 响应 → 交互字典列表（加密解密 + 明文兼容）。"""
        if isinstance(data, dict):
            records = data.get("data")
            if records is None:
                records = data.get("interactions") or []
        elif isinstance(data, list):
            records = data
        else:
            return []
        out: List[Dict] = []
        for rec in (records or []):
            it = self._decode_one(rec)
            if it is not None:
                out.append(it)
        return out

    def _decode_one(self, rec):
        if isinstance(rec, str):
            try:
                rec = json.loads(rec)
            except (ValueError, TypeError):
                return {"raw": rec[:200]}
        if not isinstance(rec, dict):
            return None
        enc_key = str(rec.get("aes_key") or rec.get("aesKey") or "").strip()
        payload_b64 = str(rec.get("data") or "").strip()
        if enc_key and payload_b64:
            plain = self._decrypt_record(enc_key, payload_b64)
            if plain is None:
                return None
            rec = plain
        elif payload_b64:
            # 明文 b64 兼容（老服务端 / mock server）
            try:
                decoded = json.loads(_b64decode(payload_b64).decode("utf-8"))
                if isinstance(decoded, dict):
                    rec = decoded
            except (ValueError, UnicodeDecodeError):
                pass
        if not isinstance(rec, dict):
            return None
        return self._normalize(rec)

    def _decrypt_record(self, enc_key_b64: str, payload_b64: str) -> Optional[Dict]:
        """RSA-OAEP 解 AES key → 解 payload → JSON dict；失败返回 None。

        解密模式按序尝试（真实 wire 与自部署变体都覆盖）：
          1. AES-GCM（projectdiscovery/interactsh 现行实现：nonce=payload 前 12B）
          2. AES-CFB8（key=secret 前 16B，iv=zeros —— 老版/自部署变体）
          3. AES-CFB8（key=secret 前 16B，iv=secret 后 16B —— key+iv 注册变体）
        """
        if not self.crypto_enabled:
            return None
        try:
            secret = _oaep_decrypt(self._private_key, _b64decode(enc_key_b64))
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[OOB][itsh-http] RSA 解密失败: {exc}")
            return None
        if not secret:
            return None
        try:
            data = _b64decode(payload_b64)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[OOB][itsh-http] payload b64 解码失败: {exc}")
            return None
        plain: Optional[bytes] = None
        # 1) AES-GCM（现行 interactsh wire：nonce=payload[:12]）
        if len(secret) in (16, 24, 32) and len(data) > 12:
            try:
                plain = AESGCM(secret).decrypt(data[:12], data[12:], None)
            except Exception:  # noqa: BLE001 - 非 GCM 记录，继续尝试 CFB
                plain = None
        # 2/3) AES-CFB8 变体
        if plain is None:
            key = secret[:16]
            if len(key) < 16:
                return None
            for iv in (bytes(16), (secret[16:32] + bytes(16))[:16]):
                try:
                    plain = _cfb8_decrypt(data, key, iv)
                    break
                except Exception:  # noqa: BLE001
                    continue
        if plain is None:
            return None
        try:
            text = plain.decode("utf-8", errors="replace").strip().strip("\x00")
            decoded = json.loads(text)
            return decoded if isinstance(decoded, dict) else None
        except Exception as exc:  # noqa: BLE001 - 单条解密失败不拖垮整批
            logger.debug(f"[OOB][itsh-http] payload JSON 解析失败: {exc}")
            return None

    @staticmethod
    def _normalize(rec: Dict) -> Dict:
        """补全 kebab-case 别名，对齐 interactsh-client v1.3.x JSON 输出。"""
        out = dict(rec)
        proto = (out.get("protocol") or out.get("type") or "").lower()
        out.setdefault("protocol", proto)
        out.setdefault("type", proto)
        full = str(out.get("full-id") or out.get("fullId") or "").strip()
        if not full:
            uniq = str(out.get("unique-id") or out.get("uniqueId") or "").strip()
            raw = str(out.get("raw-request") or out.get("raw_request") or "")
            cand = ""
            for key in ("token", "subdomain"):
                cand = str(out.get(key) or "").strip().strip(".")
                if cand:
                    break
            if not cand:
                import re as _re
                m = _re.search(r"([A-Za-z0-9_-]{8,})", raw)
                cand = m.group(1) if m else ""
            if uniq:
                full = f"{cand}.{uniq}" if cand else uniq
            elif cand:
                full = cand
        if full:
            out.setdefault("full-id", full)
            out.setdefault("fullId", full)
        out.setdefault(
            "remote-address",
            out.get("remote_address") or out.get("remoteAddress") or "")
        out.setdefault("timestamp", out.get("timestamp") or out.get("time") or "")
        out.setdefault("raw-request", out.get("raw_request") or out.get("data") or "")
        return out

    # --- hits 文件（与 LocalOOBListener 相同契约） -------------------
    def write_hits(self, interactions: List[Dict], hits_file: str) -> int:
        """把交互归一成 selfhost hits 行写入 hits 文件，返回写入行数。

        行格式对齐 LocalOOBListener / _poll_selfhost 契约：
          · HTTP/HTTPS 交互 → "/<full-id>/" 形态路径行（token=full-id 首段，
            与 selfhost HTTP 行 "路径首段即 token" 同构）
          · 其他协议      → "<proto> <full-id>" 前缀行（与 LocalLDAPListener
            的 "ldap <text>" 行一致，local_oob_channel() 的 ldap 判定直接可用）
        """
        if not hits_file:
            return 0
        lines: List[str] = []
        for it in (interactions or []):
            if not isinstance(it, dict):
                continue
            full = str(it.get("full-id") or it.get("fullId") or "").strip().strip(".")
            if not full:
                continue
            proto = str(it.get("protocol") or it.get("type") or "").lower()
            if proto in ("http", "https"):
                lines.append(f"/{full}/")
            else:
                lines.append(f"{proto or 'oob'} {full}")
        if not lines:
            return 0
        try:
            with open(hits_file, "a", encoding="utf-8") as fh:
                for line in lines:
                    fh.write(line[:800] + "\n")
            return len(lines)
        except OSError as exc:
            logger.debug(f"[OOB][itsh-http] hits 写入失败（忽略）: {exc}")
            return 0


__all__ = [
    "InteractshClient",
    "configured_server_url",
    "is_configured",
    "validate_interactsh_http_url",
]
