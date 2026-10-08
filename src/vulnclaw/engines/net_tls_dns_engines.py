# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/net_tls_dns_engines.py
"""net_tls_dns_engines —— 由 net_engines.py（net_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import re
import ssl
import time
import asyncio
import ipaddress
import datetime
from urllib.parse import urlparse
from vulnclaw.core.utils import (
    async_get,
)
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple


try:  # dnspython 为可选依赖：缺失时 DNS/邮件安全引擎自动跳过，不影响其它检测
    import dns.resolver
    import dns.query
    import dns.zone

    DNS_AVAILABLE = True
except Exception:  # pragma: no cover - 环境未安装 dnspython  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
    DNS_AVAILABLE = False


class TlsSecurityEngine(BaseEngine):
    """TLS/SSL 传输层安全配置检测引擎"""

    name = "tls_security"
    description = "TLS/SSL 传输层安全检测（废弃协议 / 弱加密套件 / 证书无效或过期）"

    # 弱/废弃密码套件特征（对套件名做小写包含匹配）
    WEAK_CIPHER_KEYWORDS = (
        "rc4", "3des", "des-cbc", "null", "export", "anon", "md5", "idea", "seed",
    )
    # 命中即视为严重（无加密 / 可降级到导出级 / 匿名）
    CRITICAL_CIPHER_KEYWORDS = ("null", "export", "anon")
    # 已废弃协议（RFC 8996 要求禁用）
    LEGACY_PROTOCOLS = ("TLSv1", "TLSv1.1")

    EXPIRE_WARN_DAYS = 30
    CONNECT_TIMEOUT = 8

    _VERSION_RANK = {
        "SSLv2": 0, "SSLv3": 1, "TLSv1": 2,
        "TLSv1.1": 3, "TLSv1.2": 4, "TLSv1.3": 5,
    }

    @classmethod
    def _version_rank(cls, version: str) -> int:
        # 见 docs/records/incidents/2026-09-16-tls-engine-methods-misplaced.md —— 该方法原先只存在于 DnsSecurityEngine ⇒ scan() 调 self._version_rank 直接 AttributeError，tls_legacy_only 检测从未工作过（漏报）。
        return cls._VERSION_RANK.get(str(version).strip(), -1)

    @staticmethod
    def _finding(
        url: str,
        ftype: str,
        title: str,
        severity: str,
        cvss: float,
        description: str,
        evidence: str,
        remediation: str,
    ) -> Dict:
        # 见 docs/records/incidents/2026-09-16-tls-engine-methods-misplaced.md —— 同 _version_rank：原实现也只存在于 DnsSecurityEngine ⇒ TlsSecurityEngine 调 self._finding 会 AttributeError，TLS 全部 finding 均无法产出。
        return {
            "url": url,
            "type": ftype,
            "severity": severity,
            "title": title,
            "description": description,
            "remediation": remediation,
            "recommendation": remediation,
            "parameter": "",
            "method": "GET",
            "evidence": evidence,
            "confidence": "high",
            "cvss": cvss,
        }

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口：TLS 配置与 URL 参数无关，统一走 scan() 全局扫描。"""
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """扫描目标 TLS/SSL 配置（目标级；host:443 不可达时静默跳过，避免误报）。"""
        findings: List[Dict] = []
        host, port = self._resolve_endpoint(target)
        if not host:
            return findings

        try:
            negotiated = await asyncio.wait_for(
                self._handshake(host, port), timeout=self.CONNECT_TIMEOUT
            )
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            # 目标未提供 TLS 服务（纯 HTTP / 端口未开放）属正常情况，不产生误报
            logger.info(f"TLS 检测跳过：{host}:{port} 无可用 TLS 服务（{exc}）")
            return findings

        version = negotiated.get("version") or ""
        cipher = negotiated.get("cipher") or ""
        highest, legacy_supported = await self._probe_protocol_support(host, port)

        if highest and self._version_rank(highest) < self._version_rank("TLSv1.2"):
            findings.append(self._finding(
                target,
                "tls_legacy_only",
                "TLS 最高协议版本过低（仅支持废弃协议）",
                "High",
                7.4,
                f"服务端支持的最高 TLS 版本为 {highest}，低于 TLSv1.2，"
                f"暴露 BEAST/POODLE 等已知协议缺陷攻击面。",
                f"服务端最高支持协议: {highest}",
                "禁用 SSLv3/TLSv1.0/TLSv1.1，仅启用 TLSv1.2 及以上（优先 TLSv1.3）。",
            ))

        if legacy_supported:
            findings.append(self._finding(
                target,
                "tls_legacy_protocol_enabled",
                "服务端仍接受已废弃 TLS 协议",
                "Medium",
                5.9,
                f"服务端仍可与以下已废弃协议完成握手: {', '.join(legacy_supported)}，"
                f"RFC 8996 已要求禁用 TLSv1.0/TLSv1.1。",
                f"可接受废弃协议: {', '.join(legacy_supported)}；当前协商协议: {version}",
                "关闭 TLSv1.0/TLSv1.1（如 Nginx: ssl_protocols TLSv1.2 TLSv1.3;）。",
            ))

        lowered = cipher.lower()
        weak_hits = [k for k in self.WEAK_CIPHER_KEYWORDS if k in lowered]
        if weak_hits:
            critical = any(k in lowered for k in self.CRITICAL_CIPHER_KEYWORDS)
            findings.append(self._finding(
                target,
                "tls_weak_cipher",
                "TLS 协商使用弱加密套件",
                "High" if critical else "Medium",
                7.4 if critical else 5.9,
                f"协商出的加密套件 {cipher} 命中弱算法特征: {', '.join(weak_hits)}。"
                + ("（NULL/EXPORT/匿名套件等同未加密通信，可被直接解密或降级。）" if critical else ""),
                f"协商套件: {cipher}（协议 {version}）",
                "禁用 NULL/EXPORT/RC4/3DES 等弱套件，优先 AEAD 套件（AES-GCM / ChaCha20-Poly1305）。",
            ))

        findings.extend(await self._verify_certificate(host, port, target))

        logger.info(
            f"TLS 安全检测完成：{host}:{port} 协商 {version}/{cipher}，"
            f"最高支持 {highest or 'N/A'}，发现 {len(findings)} 个问题"
        )
        return findings

    # ---------- 内部实现 ----------

    def _resolve_endpoint(self, target: str) -> Tuple[str, int]:
        """解析出用于 TLS 握手的 host/port（统一探测 443，除非目标显式指定了端口）。"""
        raw = (target or "").strip()
        if not raw:
            return "", 0
        if "://" not in raw:
            raw = "https://" + raw
        parsed = urlparse(raw)
        host = parsed.hostname or ""
        if not host:
            return "", 0
        return host, parsed.port or 443

    async def _handshake(
        self,
        host: str,
        port: int,
        verify: bool = False,
        minimum=None,
        maximum=None,
        allow_legacy: bool = False,
    ) -> Dict:
        """与服务端完成一次 TLS 握手，返回协商出的协议版本 / 套件 / 证书信息。

        verify=True 时使用系统默认信任库做完整证书链校验；
        minimum/maximum 用于探测服务端对特定协议版本的支持情况；
        allow_legacy=True 时降低 OpenSSL 安全级别（SECLEVEL=0），
        避免本地 OpenSSL 策略拦掉对 TLSv1.0/1.1 的探测（否则废弃协议永远检不出）。
        """
        if verify:
            ctx = ssl.create_default_context()
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if allow_legacy:
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=0")
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug("suppressed exception (engine audit)")
        if minimum is not None:
            ctx.minimum_version = minimum
        if maximum is not None:
            ctx.maximum_version = maximum

        _reader, writer = await asyncio.open_connection(
            host, port, ssl=ctx, server_hostname=host
        )
        try:
            sslobj = writer.get_extra_info("ssl_object")
            if sslobj is None:
                transport = getattr(writer, "transport", None)
                sslobj = transport.get_extra_info("ssl_object") if transport else None
            version = sslobj.version() if sslobj else ""
            cipher_info = sslobj.cipher() if sslobj else None
            cert = sslobj.getpeercert() if sslobj else None
            return {
                "version": version or "",
                "cipher": (cipher_info[0] if cipher_info else "") or "",
                "cert": cert or {},
                "der": (sslobj.getpeercert(binary_form=True) if sslobj else b"") or b"",
            }
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug("suppressed exception (engine audit)")

    async def _probe_protocol_support(self, host: str, port: int) -> Tuple[str, List[str]]:
        """逐版本探测：返回（支持的最高协议, 仍可成功握手的废弃协议列表）。"""
        highest = ""
        legacy: List[str] = []
        candidates = (
            ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
            ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1", ssl.TLSVersion.TLSv1),
        )
        for label, ver in candidates:
            if ver is None:
                continue
            try:
                await asyncio.wait_for(
                    self._handshake(
                        host, port, minimum=ver, maximum=ver,
                        allow_legacy=label in self.LEGACY_PROTOCOLS,
                    ),
                    timeout=self.CONNECT_TIMEOUT,
                )
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                # 该版本不被服务端支持，或被本地 OpenSSL 安全策略禁用
                continue
            if not highest:
                highest = label
            if label in self.LEGACY_PROTOCOLS:
                legacy.append(label)
        return highest, legacy

    async def _verify_certificate(self, host: str, port: int, url: str) -> List[Dict]:
        """校验服务器证书：过期 / 即将过期 / 自签名 / 主机名不匹配 / 链不可信。

        优先解析证书真实字段（cryptography，无则回退 CPython 内置解码器），
        避免只依赖 OpenSSL 错误文案 —— 链错误会掩盖“证书已过期”这类真实问题。
        """
        findings: List[Dict] = []
        info = await self._cert_info(host, port)

        not_after_ts = info.get("not_after_ts")
        if not_after_ts is not None:
            days_left = (not_after_ts - time.time()) / 86400.0
            if days_left <= 0:
                findings.append(self._finding(
                    url, "tls_cert_expired", "TLS 证书已过期", "High", 7.4,
                    "服务端证书已过有效期，客户端无法验证服务身份，存在中间人攻击风险。",
                    f"{host}:{port} 证书有效期截止: {info.get('not_after_text') or 'N/A'}",
                    "立即续签并部署有效证书，配置到期前自动轮换。",
                ))
            elif days_left <= self.EXPIRE_WARN_DAYS:
                findings.append(self._finding(
                    url, "tls_cert_expiring", "TLS 证书即将过期", "Low", 3.7,
                    f"证书将在 {days_left:.0f} 天内过期，需提前安排续签以避免服务中断。",
                    f"{host}:{port} 证书有效期截止: {info.get('not_after_text') or 'N/A'}"
                    f"（剩余 {days_left:.0f} 天）",
                    "在到期前完成证书续签，建议配置自动轮换与到期告警。",
                ))

        if info.get("self_signed"):
            findings.append(self._finding(
                url, "tls_cert_self_signed", "TLS 证书为自签名", "Medium", 5.9,
                "服务端使用自签名证书，无法建立可信身份，通信易被中间人劫持。",
                f"{host}:{port} 证书的签发者(issuer)与主体(subject)相同，为自签名证书",
                "改用受信任 CA 签发的证书（内网可使用私有 CA 并下发根证书）。",
            ))

        sans = info.get("sans") or []
        if sans and not self._host_matches(host, sans):
            findings.append(self._finding(
                url, "tls_cert_hostname_mismatch", "TLS 证书主机名不匹配", "Medium", 5.9,
                "证书绑定的域名与访问主机名不一致，证书校验无法通过。",
                f"访问主机 {host} 未出现在证书 SAN 列表中: {', '.join(sans[:8])}",
                "为实际访问域名签发包含正确 SAN 的证书。",
            ))

        # 已定位到具体证书问题时不叠加“链不可信”（后者通常是这些问题的结果）
        if any(f["type"] != "tls_cert_expiring" for f in findings):
            return findings

        chain_error = await self._chain_verify_error(host, port)
        if not chain_error:
            return findings

        msg = chain_error.lower()
        if "expired" in msg:
            ftype, title, severity, cvss = "tls_cert_expired", "TLS 证书已过期", "High", 7.4
            desc = "服务端证书不在有效期内，客户端无法验证服务身份。"
            fix = "及时续签并部署有效证书，配置到期前自动轮换。"
        elif "self" in msg and "sign" in msg:
            ftype, title = "tls_cert_self_signed", "TLS 证书为自签名"
            severity, cvss = "Medium", 5.9
            desc = "服务端使用自签名证书，无法建立可信身份。"
            fix = "改用受信任 CA 签发的证书。"
        elif "hostname" in msg or "match" in msg or "altname" in msg:
            ftype, title = "tls_cert_hostname_mismatch", "TLS 证书主机名不匹配"
            severity, cvss = "Medium", 5.9
            desc = "证书绑定的域名与访问主机名不一致。"
            fix = "为实际访问域名签发包含正确 SAN 的证书。"
        else:
            ftype, title = "tls_cert_untrusted", "TLS 证书链校验失败（不受信任或不完整）"
            severity, cvss = "Medium", 5.9
            desc = ("证书链无法校验通过（缺少中间证书或根证书不受信任），"
                    "客户端会被拦截或被迫忽略证书校验。")
            fix = "补全中间证书链，使用受信任 CA 签发的证书。"
        findings.append(self._finding(
            url, ftype, title, severity, cvss, desc,
            f"{host}:{port} 证书校验失败: {chain_error}", fix,
        ))
        return findings

    async def _cert_info(self, host: str, port: int) -> Dict:
        """取回证书 DER 并解析出有效期 / 是否自签名 / SAN 列表。"""
        try:
            info = await asyncio.wait_for(
                self._handshake(host, port), timeout=self.CONNECT_TIMEOUT
            )
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return {}
        return self._decode_cert(info.get("der") or b"")

    async def _chain_verify_error(self, host: str, port: int) -> Optional[str]:
        """用系统信任库做完整校验，返回错误描述；校验通过返回 None。"""
        try:
            await asyncio.wait_for(
                self._handshake(host, port, verify=True), timeout=self.CONNECT_TIMEOUT
            )
        except ssl.SSLCertVerificationError as exc:
            return str(getattr(exc, "verify_message", "") or exc)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None
        return None

    @classmethod
    def _decode_cert(cls, der: bytes) -> Dict:
        """解析 DER 证书：优先 cryptography，其次内置最小 ASN.1 解析（均无则空）。"""
        if not der:
            return {}
        try:
            from cryptography import x509  # type: ignore

            cert = x509.load_der_x509_certificate(der)
            try:
                not_after = cert.not_valid_after_utc
            except AttributeError:  # cryptography < 42
                not_after = cert.not_valid_after
            try:
                san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                sans = san_ext.value.get_values_for_type(x509.DNSName)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                sans = []
            return {
                "not_after_ts": not_after.timestamp(),
                "not_after_text": not_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "self_signed": cert.issuer == cert.subject,
                "sans": list(sans),
            }
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug("suppressed exception (engine audit)")

        # 2) 纯标准库兜底：最小 ASN.1 解析提取有效期（无 cryptography 时仍能判断过期）
        not_after_ts = cls._der_extract_validity(der)
        if not_after_ts is None:
            return {}
        try:
            text = datetime.datetime.fromtimestamp(
                not_after_ts, datetime.timezone.utc
            ).strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            text = ""
        return {
            "not_after_ts": not_after_ts,
            "not_after_text": text,
            "self_signed": False,
            "sans": [],
        }

    @staticmethod
    def _der_read_tlv(data: bytes, offset: int):
        """读取一个 ASN.1 TLV，返回 (tag, value, next_offset)。"""
        if offset + 2 > len(data):
            return None, b"", offset
        tag = data[offset]
        length = data[offset + 1]
        offset += 2
        if length & 0x80:  # 长格式长度
            nbytes = length & 0x7F
            if nbytes == 0 or offset + nbytes > len(data):
                return None, b"", offset
            length = int.from_bytes(data[offset:offset + nbytes], "big")
            offset += nbytes
        if offset + length > len(data):
            return None, b"", offset
        return tag, data[offset:offset + length], offset + length

    @staticmethod
    def _der_parse_time(raw: bytes) -> Optional[float]:
        """解析 ASN.1 UTCTime / GeneralizedTime 为 UTC 时间戳。"""
        try:
            text = raw.decode("ascii").strip()
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None
        if text.endswith("Z"):
            text = text[:-1]
        # 去掉结尾 Z 之后的长度：UTCTime=12(YYMMDDHHMMSS)，GeneralizedTime=14(YYYYMMDDHHMMSS)
        if len(text) == 12:
            fmt = "%y%m%d%H%M%S"
        elif len(text) == 14:
            fmt = "%Y%m%d%H%M%S"
        elif len(text) == 10:
            fmt = "%y%m%d"
        elif len(text) == 8:
            fmt = "%Y%m%d"
        else:
            return None
        try:
            dt = datetime.datetime.strptime(text, fmt).replace(tzinfo=datetime.timezone.utc)
            return dt.timestamp()
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None

    @classmethod
    def _der_extract_validity(cls, der: bytes) -> Optional[float]:
        """从 DER 证书提取 notAfter 时间戳（无第三方依赖的最小 ASN.1 解析）。

        tbsCertificate 顶层字段顺序：
          [0]version(可选) / serialNumber / signature(SEQ) / issuer(SEQ) /
          validity(SEQ) / subject(SEQ) ...
        其中 validity = SEQUENCE { notBefore, notAfter }
        """
        try:
            tag, cert_body, _ = cls._der_read_tlv(der, 0)
            if tag != 0x30:
                return None
            tag, tbs, _ = cls._der_read_tlv(cert_body, 0)
            if tag != 0x30:
                return None

            top_sequences: List[bytes] = []
            offset = 0
            while offset < len(tbs) and len(top_sequences) < 6:
                t, value, nxt = cls._der_read_tlv(tbs, offset)
                if t is None or nxt <= offset:
                    break
                if t == 0x30:
                    top_sequences.append(value)
                offset = nxt

            # top_sequences: [signature, issuer, validity, subject, ...]
            if len(top_sequences) < 3:
                return None

            times: List[Optional[float]] = []
            offset = 0
            while offset < len(top_sequences[2]):
                t, value, nxt = cls._der_read_tlv(top_sequences[2], offset)
                if t is None or nxt <= offset:
                    break
                if t in (0x17, 0x18):  # UTCTime / GeneralizedTime
                    times.append(cls._der_parse_time(value))
                offset = nxt

            if len(times) >= 2:
                return times[1]
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None
        return None

    @staticmethod
    def _host_matches(host: str, sans: List[str]) -> bool:
        """主机名与证书 SAN 匹配（支持通配证书，如 *.example.com）。"""
        host_l = (host or "").lower().rstrip(".")
        for name in sans:
            name_l = str(name).lower().rstrip(".")
            if name_l == host_l:
                return True
            if name_l.startswith("*.") and host_l.endswith(name_l[1:]):
                return True
        return False


class DnsSecurityEngine(BaseEngine):
    """DNS 与邮件安全检测引擎"""

    name = "dns_security"
    description = "DNS/邮件安全检测（SPF/DKIM/DMARC、AXFR 区域传送、子域名接管、DNSSEC）"

    DNS_TIMEOUT = 5
    HTTP_TIMEOUT = 6
    MAX_NS = settings.dns_max_ns
    DNS_CONCURRENCY = settings.dns_concurrency

    # 常见 DKIM 选择器（命中任一即认为已配置 DKIM）
    DKIM_SELECTORS = ("default", "selector1", "selector2", "google")

    # 子域名接管： (CNAME 关键字, 接管后页面指纹, 服务名)
    TAKEOVER_FINGERPRINTS = (
        ("github.io", ("There isn't a GitHub Pages site here",), "GitHub Pages"),
        ("herokuapp.com", ("No such app", "There's nothing here, yet"), "Heroku"),
        ("s3.amazonaws.com", ("NoSuchBucket", "The specified bucket does not exist"), "AWS S3"),
        ("azurewebsites.net", ("Error 404 - Web app not found",), "Azure App Service"),
        ("netlify.app", ("Not Found - Request ID",), "Netlify"),
        ("vercel.app", ("The deployment could not be found", "404: NOT_FOUND"), "Vercel"),
        ("pantheonsite.io", ("404 error unknown site",), "Pantheon"),
        ("zendesk.com", ("Help Center Closed",), "Zendesk"),
        ("readme.io", ("Project doesnt exist",), "Readme.io"),
        ("ghost.io", ("The thing you were looking for is no longer here",), "Ghost"),
        ("shopify.com", ("Sorry, this shop is currently unavailable",), "Shopify"),
        ("fastly.net", ("Fastly error: unknown domain",), "Fastly"),
        ("unbouncepages.com", ("The requested URL was not found on this server",), "Unbounce"),
        ("surge.sh", ("project not found",), "Surge.sh"),
        ("bitbucket.io", ("Repository not found",), "Bitbucket"),
        ("tumblr.com", ("There's nothing here",), "Tumblr"),
        ("teamwork.com", ("Oops - We didn't find your site",), "Teamwork"),
        ("helpjuice.com", ("We could not find what you're looking for",), "Helpjuice"),
        ("helpscoutdocs.com", ("No settings were found for this company",), "HelpScout"),
        ("uservoice.com", ("This UserVoice subdomain is currently available",), "UserVoice"),
        ("feedpress.me", ("The feed has not been found",), "FeedPress"),
    )

    TAKEOVER_PREFIXES = (
        "www", "mail", "blog", "shop", "api", "docs", "status", "help",
        "cdn", "assets", "static", "dev", "test", "staging", "portal",
        "support", "forum", "community", "careers", "app", "admin",
        "img", "media", "download", "kb", "store", "beta", "demo",
        "m", "mobile", "secure", "git", "ci", "wiki",
    )

    # 常见二级后缀（用于基域提取）
    MULTI_LEVEL_SUFFIXES = {
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk",
        "co.uk", "org.uk", "com.tw", "co.jp", "com.au", "co.kr", "com.br",
    }

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口：DNS/邮件配置与 URL 参数无关，统一走 scan() 全局扫描。"""
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """扫描域名资产的 DNS 与邮件安全配置。"""
        findings: List[Dict] = []
        domain = self._base_domain(target)
        if not domain:
            return findings
        if not DNS_AVAILABLE:
            logger.info("DNS/邮件安全检测跳过：未安装 dnspython")
            return findings

        findings.extend(await self._check_email_security(domain))
        findings.extend(await self._check_zone_transfer(domain))
        findings.extend(await self._check_dnssec(domain))
        findings.extend(await self._check_subdomain_takeover(domain, session))

        logger.info(f"DNS/邮件安全检测完成：{domain}，发现 {len(findings)} 个问题")
        return findings

    # ---------- 邮件安全 ----------

    async def _check_email_security(self, domain: str) -> List[Dict]:
        findings: List[Dict] = []
        txts = await self._txt_records(domain)
        if txts is None:  # DNS 查询整体失败（无可用解析器）时不做缺失判定
            return findings

        spf = [t for t in txts if t.strip().lower().startswith("v=spf1")]
        if not spf:
            findings.append(self._finding(
                domain, "email_spf_missing", "邮件安全：缺少 SPF 记录", "Medium", 5.3,
                "域名未配置 SPF，攻击者可伪造该域发件人发起钓鱼/欺诈邮件。",
                f"{domain} 的 TXT 记录中未找到 v=spf1 记录",
                "添加 SPF 记录，例如 v=spf1 include:_spf.example.com -all。",
            ))
        else:
            record = spf[0].lower()
            if re.search(r"\+all|(\?\s*all)", record) or record.rstrip().endswith("+all"):
                findings.append(self._finding(
                    domain, "email_spf_permissive", "邮件安全：SPF 策略过宽", "Medium", 5.3,
                    "SPF 记录使用 +all/?all，等同于允许任意主机以该域名义发信，失去防伪造作用。",
                    f"SPF 记录: {spf[0][:200]}",
                    "将 SPF 结尾改为 -all（硬失败）或 ~all（软失败）。",
                ))

        dmarc_txts = await self._txt_records(f"_dmarc.{domain}")
        dmarc = [t for t in (dmarc_txts or []) if t.strip().lower().startswith("v=dmarc1")]
        if dmarc_txts is not None and not dmarc:
            findings.append(self._finding(
                domain, "email_dmarc_missing", "邮件安全：缺少 DMARC 记录", "Medium", 5.3,
                "未配置 DMARC，收件方无法按域策略处置伪造邮件，品牌易被用于钓鱼。",
                f"_dmarc.{domain} 未返回 v=DMARC1 记录",
                "添加 DMARC 记录，例如 v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com。",
            ))
        elif dmarc:
            policy = re.search(r"\bp\s*=\s*(\w+)", dmarc[0].lower())
            if policy and policy.group(1) == "none":
                findings.append(self._finding(
                    domain, "email_dmarc_none", "邮件安全：DMARC 策略为 p=none", "Low", 3.1,
                    "DMARC 仅处于监控模式（p=none），不会拦截或隔离伪造邮件。",
                    f"DMARC 记录: {dmarc[0][:200]}",
                    "在监控稳定后将策略提升为 p=quarantine 或 p=reject。",
                ))

        dkim_found = False
        dkim_results = await asyncio.gather(
            *[self._txt_records(f"{sel}._domainkey.{domain}") for sel in self.DKIM_SELECTORS]
        )
        for records in dkim_results:
            if records and any("v=dkim1" in r.lower() or "k=rsa" in r.lower() for r in records):
                dkim_found = True
                break
        if not dkim_found and any(r is not None for r in dkim_results):
            findings.append(self._finding(
                domain, "email_dkim_missing", "邮件安全：未发现 DKIM 记录", "Low", 3.1,
                f"常见 DKIM 选择器（{', '.join(self.DKIM_SELECTORS)}）均未返回密钥记录，"
                f"邮件缺少签名校验（如使用第三方邮件服务请以其实际选择器为准）。",
                f"{domain} 的常见 _domainkey 选择器无 DKIM 记录",
                "为外发邮件启用 DKIM 签名并发布公钥 TXT 记录。",
            ))
        return findings

    # ---------- 区域传送 ----------

    async def _check_zone_transfer(self, domain: str) -> List[Dict]:
        try:
            ns_answer = await self._dns_query(
                dns.resolver.resolve, domain, "NS", lifetime=self.DNS_TIMEOUT
            )
            nameservers = [str(rdata.target).rstrip(".") for rdata in ns_answer]
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            # ⚠️ 2026-10-09 补（审计 `docs/records/SWALLOW_AUDIT_20261009.md`）：
            #   原为 `except Exception: return []` —— **零日志**。
            #   而调用方（`:603findings.extend(await self._check_zone_transfer(...))`）
            #   **零兜底、零统计** ⇒ DNS 解析一失败，这个检查**静默消失**，
            #   报告上「没跑」与「跑了没发现」不可区分 ⇒ 假绿。
            #   与已归档事故 `failure_rootcause_audit.py:33,38` 同型。
            logger.warning(f"⚠️ [DNS] {domain} NS 解析失败，区域传送检查跳过: "
                           f"{type(e).__name__}: {e}")
            return []

        for ns in nameservers[: self.MAX_NS]:
            try:
                zone = await self._dns_query(
                    dns.zone.from_xfr,
                    dns.query.xfr(ns, domain, lifetime=self.DNS_TIMEOUT, timeout=self.DNS_TIMEOUT),
                )
                if zone is not None:
                    count = len(zone.nodes.keys())
                    return [self._finding(
                        domain, "dns_zone_transfer", "DNS 区域传送（AXFR）未受限", "High", 7.5,
                        "任意主机可从 authoritative DNS 服务器同步完整区域数据，"
                        "直接泄露内网主机名、子域与主机用途。",
                        f"名称服务器 {ns} 允许 AXFR 查询，返回 {count} 条记录",
                        "在 DNS 服务器上限制 AXFR 仅允许从服务器 IP（allow-transfer）。",
                    )]
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
        return []

    # ---------- DNSSEC ----------

    async def _check_dnssec(self, domain: str) -> List[Dict]:
        try:
            await self._dns_query(
                dns.resolver.resolve, domain, "DS", lifetime=self.DNS_TIMEOUT
            )
            return []
        except dns.resolver.NoAnswer:
            return [self._finding(
                domain, "dns_dnssec_missing", "域名未启用 DNSSEC", "Low", 3.1,
                "域名缺少 DS 记录，DNS 应答可被缓存投毒/劫持且无法校验来源。",
                f"{domain} 无 DS 记录（DNSSEC 未启用）",
                "在域名注册商与 DNS 服务商处启用 DNSSEC 并发布 DS 记录。",
            )]
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            # ⚠️ 2026-10-09 补（审计 `docs/records/SWALLOW_AUDIT_20261009.md`）：
            #   原为**零日志**。调用方（`:604findings.extend(await self._check_dnssec(...))`）
            #   零兜底 ⇒ DS 查询一失败，**整个 DNSSEC 检查静默消失**，
            #   报告上无法区分「没跑」与「跑了没发现」⇒ 假绿。
            #   注意与上面 `except dns.resolver.NoAnswer` 的区别：那个是
            #   **有意义的业务结论**（无 DS 记录 ⇒ 真的没启用 DNSSEC），
            #   这个是**查询本身失败** ⇒ 必须分开、且必须可见。
            logger.warning(f"⚠️ [DNS] {domain} DS 查询失败，DNSSEC 检查跳过（不等于已启用）: "
                           f"{type(e).__name__}: {e}")
            return []

    # ---------- 子域名接管 ----------

    async def _check_subdomain_takeover(self, domain: str, session) -> List[Dict]:
        semaphore = asyncio.Semaphore(self.DNS_CONCURRENCY)

        async def resolve(prefix: str):
            async with semaphore:
                return prefix, await self._cname(f"{prefix}.{domain}")

        pairs = await asyncio.gather(*[resolve(p) for p in self.TAKEOVER_PREFIXES])
        findings: List[Dict] = []
        for prefix, cname in pairs:
            if not cname:
                continue
            service = self._match_service(cname)
            if not service:
                continue
            host = f"{prefix}.{domain}"
            body = await self._http_text(f"http://{host}", session)
            if not body:
                continue
            for fingerprint in self._fingerprints_for(cname):
                if fingerprint.lower() in body.lower():
                    findings.append(self._finding(
                        f"http://{host}", "subdomain_takeover",
                        f"子域名接管风险：{host}（{service}）", "High", 8.1,
                        f"{host} 的 CNAME 指向 {cname}，但对应 {service} 资源已释放，"
                        f"攻击者可注册同名资源接管该子域并发布恶意内容。",
                        f"CNAME: {host} -> {cname}；页面命中接管指纹: {fingerprint}",
                        "删除悬空 CNAME 记录，或重新claim对应云服务资源。",
                    ))
                    break
        return findings

    # ---------- 内部实现 ----------

    @staticmethod
    def _base_domain(target: str) -> str:
        """提取基域（去 www、支持常见多级后缀）；IP 或非域名返回空。"""
        raw = (target or "").strip()
        if not raw:
            return ""
        if "://" not in raw:
            raw = "https://" + raw
        host = (urlparse(raw).hostname or "").lower().rstrip(".")
        if not host:
            return ""
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):  # 纯 IP 无域名类检测
            return ""
        if host.startswith("www."):
            host = host[4:]
        parts = host.split(".")
        if len(parts) <= 2:
            return host
        if ".".join(parts[-2:]) in DnsSecurityEngine.MULTI_LEVEL_SUFFIXES and len(parts) >= 3:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])

    async def _dns_query(self, func, *args, **kwargs):
        """把阻塞的 dnspython 调用放入线程池，避免阻塞 asyncio 事件循环。"""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lambda: func(*args, **kwargs))

    async def _txt_records(self, name: str) -> Optional[List[str]]:
        """查询 TXT 记录；返回 None 表示查询失败（区别于“记录不存在”）。"""
        try:
            answer = await self._dns_query(
                dns.resolver.resolve, name, "TXT", lifetime=self.DNS_TIMEOUT
            )
            records = []
            for rdata in answer:
                records.append("".join(
                    part.decode("utf-8", "ignore") if isinstance(part, bytes) else str(part)
                    for part in rdata.strings
                ))
            return records
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None

    async def _cname(self, host: str) -> Optional[str]:
        try:
            answer = await self._dns_query(
                dns.resolver.resolve, host, "CNAME", lifetime=self.DNS_TIMEOUT
            )
            for rdata in answer:
                return str(rdata.target).rstrip(".")
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None
        return None

    async def _http_text(self, url: str, session) -> str:
        try:
            resp = await async_get(url, session=session, timeout=self.HTTP_TIMEOUT, no_retry=True)
            if isinstance(resp, tuple):
                return resp[1] or ""
            return (await resp.text()) or ""
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return ""

    def _match_service(self, cname: str) -> str:
        lowered = (cname or "").lower()
        for key, _fingerprints, service in self.TAKEOVER_FINGERPRINTS:
            if key in lowered:
                return service
        return ""

    def _fingerprints_for(self, cname: str):
        lowered = (cname or "").lower()
        for key, fingerprints, _service in self.TAKEOVER_FINGERPRINTS:
            if key in lowered:
                return fingerprints
        return ()

    @staticmethod
    def _finding(
        url: str,
        ftype: str,
        title: str,
        severity: str,
        cvss: float,
        description: str,
        evidence: str,
        remediation: str,
    ) -> Dict:
        return {
            "url": url,
            "type": ftype,
            "severity": severity,
            "title": title,
            "description": description,
            "remediation": remediation,
            "recommendation": remediation,
            "parameter": "",
            "method": "GET",
            "evidence": evidence,
            "confidence": "high",
            "cvss": cvss,
        }

    @staticmethod
    def _finding(
        url: str,
        ftype: str,
        title: str,
        severity: str,
        cvss: float,
        description: str,
        evidence: str,
        remediation: str,
    ) -> Dict:
        return {
            "url": url,
            "type": ftype,
            "severity": severity,
            "title": title,
            "description": description,
            "remediation": remediation,
            "recommendation": remediation,
            "parameter": "",
            "method": "GET",
            "evidence": evidence,
            "confidence": "high",
            "cvss": cvss,
        }


class DnsRebindingEngine(BaseEngine):
    """DNS Rebinding 探测引擎（TOCTOU 竞争逻辑）"""

    name = "dns_rebinding"
    description = "DNS Rebinding 探测（TOCTOU 竞争 / 多 A 记录混合网段 / 低 TTL）"

    DNS_TIMEOUT = 5
    # 竞争窗口内两次解析的必要间隔（秒）。TTL 极低（接近 0）时缓存几乎即时刷新，
    # 用 0.5s 仍足以观察轮换；普通低 TTL 用 min(ttl,2) 等待缓存过期。该等待是
    # rebinding 竞争检测的固有开销（最多 2s 一次 resolve），属可接受的必要成本。
    RACE_INTERVAL = 2.0
    MIN_RACE_INTERVAL = settings.race_min_interval_s
    LOW_TTL_THRESHOLD = 60

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口：DNS rebinding 与 URL 参数无关，统一走 scan() 全局检测。"""
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """扫描目标域名是否具备可被 rebinding 利用的特征。"""
        findings: List[Dict] = []
        host = self._extract_host(target)
        if not host:
            return findings
        if not DNS_AVAILABLE:
            logger.info("DNS rebinding 检测跳过：未安装 dnspython")
            return findings

        # 第一次解析：收集 IP 集合 + rrset TTL
        try:
            first_ips, ttl = await asyncio.to_thread(self._resolve_a, host)
        except Exception as exc:  # DNS 解析失败 / 无记录 → fail-closed  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"DNS rebinding 首次解析失败/无记录: {host} ({exc})")
            return findings
        first_ips = {str(ip) for ip in (first_ips or ())}
        if not first_ips:
            return findings
        # 首次解析结果本身是私网/本机地址 → 目标自己就在内网，无 rebinding 意义
        if all(self._is_private(ip) for ip in first_ips):
            logger.debug(f"DNS rebinding 目标自身为内网地址，跳过: {host}")
            return findings

        # 多 A 记录：单查询返回公网+私网混合网段 IP → rebinding 特征（Medium）
        if self._is_mixed_network(first_ips):
            findings.append(self._mk_finding(
                host,
                "DNS 重绑定（多网段混合 A 记录）",
                "Medium",
                "medium",
                f"DNS rebinding 风险：{host} 单查询返回混合网段 IP"
                f"（{', '.join(sorted(first_ips))}），可被用于同源校验绕过",
                "域名单次解析同时返回公网与私网 IP，攻击者可通过轮换 A 记录"
                "先通过私网源地址审查再指向内网，绕过同源校验。",
                "避免将内网 IP 与公网 IP 配置在同一个 DNS 域名下；对信任域名做"
                "'解析结果必须为公网 IP'的严格校验，并配置 DNSSEC。",
            ))

        # TOCTOU 竞争：等待缓存过期窗口后第二次解析，比较两次 IP 集合
        interval = self._race_interval(ttl)
        if interval > 0:
            await asyncio.sleep(interval)
        try:
            second_ips, _ttl2 = await asyncio.to_thread(self._resolve_a, host)
            second_ips = {str(ip) for ip in (second_ips or ())}
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            # 第二轮失败：保留已产出的混合网段 finding；其余场景 fail-closed
            logger.debug(f"DNS rebinding 第二次解析失败/无记录: {host} ({exc})")
            return findings

        if first_ips != second_ips:
            findings.append(self._mk_finding(
                host,
                "DNS 重绑定（TOCTOU IP 轮换）",
                "High",
                "high",
                f"DNS rebinding 风险：{host} 两次解析 IP 不一致"
                f"（{', '.join(sorted(first_ips))} → {', '.join(sorted(second_ips))}），"
                f"TTL={ttl}s，存在 TOCTOU 竞争窗口",
                "目标域名的两次解析返回不同 IP 集合（含新增/移除/翻转到私网），"
                "配合极低 TTL 可在缓存过期后指向内网地址，绕过同源校验实现内网访问。",
                "对信任域名限制必须持续解析到固定公网 IP；对 SSRF/转发类入口按"
                "响应 IP 二次校验，禁止访问 RFC1918/回环地址，并对敏感域名做固定 IP 白名单。",
            ))
        elif ttl is not None and 0 < ttl < self.LOW_TTL_THRESHOLD:
            # 仅低 TTL 且两次解析一致：特征不足，fail-closed 不产出 finding
            logger.info(f"DNS rebinding 特征观察：{host} TTL={ttl}s（低），"
                        f"但两轮解析 IP 稳定（{', '.join(sorted(first_ips))}），不判定为风险")

        logger.info(f"DNS rebinding 检测完成：{host}，发现 {len(findings)} 个问题")
        return findings

    # ---------- 内部实现 ----------

    @staticmethod
    def _extract_host(target: str) -> str:
        """从目标提取 host（剥端口）；空 / IP 直连返回空。"""
        raw = (target or "").strip()
        if not raw:
            return ""
        if "://" not in raw:
            raw = "https://" + raw
        host = (urlparse(raw).hostname or "").lower().rstrip(".")
        if not host:
            return ""
        # 纯 IP 直连（含 IPv4 字面量）→ 无 rebinding 意义
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            return ""
        return host

    def _resolve_a(self, host: str):
        """同步解析 A 记录；返回 (IP list, TTL)。由 asyncio.to_thread 调用。

        测试可 monkeypatch 本方法返回固定元组；TTL 缺失时返回 None。
        """
        answer = dns.resolver.resolve(host, "A", lifetime=self.DNS_TIMEOUT)
        ips = [rdata.address for rdata in answer if hasattr(rdata, "address")]
        ttl = getattr(getattr(answer, "rrset", None), "ttl", None)
        return ips, ttl

    @staticmethod
    def _race_interval(ttl) -> float:
        """两次解析的竞争窗口间隔：TTL≤0 用最小区间，否则 min(ttl, 2) 且有下限。"""
        try:
            t = float(ttl)
        except (TypeError, ValueError):
            return DnsRebindingEngine.RACE_INTERVAL
        if t <= 0:
            return DnsRebindingEngine.MIN_RACE_INTERVAL
        return max(DnsRebindingEngine.MIN_RACE_INTERVAL,
                   min(t, DnsRebindingEngine.RACE_INTERVAL))

    @staticmethod
    def _is_private(ip: str) -> bool:
        """判定 IP 是否为私网/本机/链路本地/保留地址。"""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved

    @classmethod
    def _is_mixed_network(cls, ips) -> bool:
        """多 A 记录：集合中同时含（至少一条）公网与私网 IP 即视为混合网段。"""
        if len(ips) < 2:
            return False
        kinds = {"private" if cls._is_private(ip) else "public" for ip in ips}
        return "private" in kinds and "public" in kinds

    @staticmethod
    def _mk_finding(
        host: str,
        ftype: str,
        severity: str,
        confidence: str,
        evidence: str,
        description: str,
        recommendation: str,
    ) -> Dict:
        return {
            "url": host,
            "type": ftype,
            "severity": severity,
            "confidence": confidence,
            "title": ftype,
            "description": description,
            "evidence": evidence,
            "recommendation": recommendation,
            "remediation": recommendation,
            "parameter": "",
            "method": "GET",
        }


