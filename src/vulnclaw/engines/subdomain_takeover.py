# -*- coding: utf-8 -*-
"""子域接管（Subdomain Takeover）检测引擎。

原理：子域的 CNAME 指向**已释放的第三方服务**（GitHub Pages / Heroku / S3 / Azure …）。
攻击者在该服务上注册同名资源，即可"接管"这个子域 —— 用于钓鱼、窃取该域 cookie、
绕过 CSP / SameSite、甚至劫持邮件流。属 bug bounty 高频且纯被动可判的一类。

检测三件事（**缺一不可，否则全是误报**）：
  1. **泛解析识别**：随机子域也能解析 → 说明该域开了 wildcard DNS。此时任何子域
     都会返回同一张页面，直接按指纹判定会把整片域全报成接管（最典型的误报来源）；
  2. **服务指纹**：响应命中第三方服务的"资源不存在 / 未绑定"特征文案
     （每个服务的文案不同，逐条维护，见 TAKEOVER_FINGERPRINTS）；
  3. **差分排除**：若开泛解析，且目标响应与**随机子域响应**一致 → 判为泛解析产物，不报。

能力边界：
  - can_detect: 目标（或父域泛解析）响应中出现第三方服务的"未绑定"特征文案；
  - cannot_detect: 无响应差异且无指纹的静默接管（需 DNS CNAME 链分析 + 服务侧 API 查询）；
    CNAME 指向的服务需登录才能确认归属的场景。
  - 前置条件: 能拿到 HTTP 响应（DNS 解析成功）。
"""
import random
import re
import socket
import string
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine


class SubdomainTakeoverEngine(BaseEngine):
    """子域接管检测引擎（scan 型）。

    每个指纹 = (服务名, 响应特征正则, 处置建议)。正则**必须足够具体**：
    只写 "Not Found" 之类会把普通 404 页全部误报。
    """

    name = "subdomain_takeover"
    description = (
        "子域接管检测（第三方服务未绑定指纹 + 泛解析差分排除）"
    )

    # (服务, 特征正则, 建议)
    TAKEOVER_FINGERPRINTS: List[Tuple[str, str, str]] = [
        ("GitHub Pages", r"There isn'?t a GitHub Pages site here",
         "在 GitHub Pages 重新绑定该子域，或移除指向它的 CNAME"),
        ("Heroku", r"No such app",
         "在 Heroku 重新创建同名 app，或移除 CNAME"),
        ("AWS S3", r"NoSuchBucket|The specified bucket does not exist",
         "重新创建同名 bucket，或移除 CNAME"),
        ("Azure", r"404 Web Site not found",
         "在 Azure 重新绑定该自定义域"),
        ("Shopify", r"Sorry, this shop is currently unavailable",
         "在 Shopify 重新绑定域名，或移除 CNAME"),
        ("Fastly", r"Fastly error: unknown domain",
         "在 Fastly 重新配置该域名"),
        ("Netlify", r"Not Found - Request ID",
         "在 Netlify 重新绑定该站点，或移除 CNAME"),
        ("Vercel", r"The deployment could not be found",
         "在 Vercel 重新绑定该域名"),
        ("Surge.sh", r"project not found",
         "在 Surge 重新创建同名项目"),
        ("Bitbucket", r"Repository not found",
         "重新创建同名仓库，或移除 CNAME"),
        ("UserVoice", r"This UserVoice subdomain is currently available",
         "立即在该子域注册 UserVoice 或删除 CNAME"),
        ("Tumblr", r"Whatever you were looking for doesn'?t currently exist",
         "移除指向 Tumblr 的 CNAME"),
        ("Zendesk", r"Help Center Closed",
         "移除指向 Zendesk 的 CNAME"),
        ("Pantheon", r"The gods are wise, but do not know of the site which you seek",
         "在 Pantheon 重新绑定该站点"),
        ("Ghost", r"The thing you were looking for is no longer here",
         "在 Ghost 重新绑定该站点"),
        ("Cargo", r"If you'?re moving your domain away from Cargo",
         "在 Cargo 重新绑定域名"),
    ]

    MAX_BODY = 200_000
    _TLS_HINT_TIMEOUT = 5

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        # 子域接管是 scan 型（按主机判定，无 param 驱动）；check 留空桩。
        return None

    # ---------------- 工具 ----------------

    @staticmethod
    def _host_of(url_or_host: str) -> str:
        s = str(url_or_host or "").strip()
        if "://" in s:
            return (urlparse(s).netloc or "").split(":")[0].lower()
        return s.split("/")[0].split(":")[0].lower()

    @staticmethod
    def _resolve_ok(host: str) -> bool:
        """DNS 是否可解析（失败=不存在，属正常，不抛）。"""
        try:
            socket.getaddrinfo(host, None)
            return True
        except Exception:  # noqa: BLE001 - gaierror/超时都视为不可解析
            return False

    @staticmethod
    def _random_label(n: int = 12) -> str:
        return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))

    @staticmethod
    def _parent_domain(host: str) -> str:
        """取父域（用于泛解析探测）：a.b.example.com -> example.com。"""
        parts = [p for p in host.split(".") if p]
        return ".".join(parts[-2:]) if len(parts) >= 2 else host

    @staticmethod
    def _match_fingerprint(body: str) -> Optional[Tuple[str, str, str]]:
        for svc, pattern, advice in SubdomainTakeoverEngine.TAKEOVER_FINGERPRINTS:
            if re.search(pattern, body, re.IGNORECASE):
                return (svc, pattern, advice)
        return None

    # ---------------- 主流程 ----------------

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        try:
            host = self._host_of(target)
            if not host or host.replace(".", "").isdigit():
                return findings
            url = target if "://" in str(target) else f"http://{host}"

            resp = await async_get(url, session=session, timeout=settings.timeout,
                                   no_retry=True)
            status, body = self._parse(resp)
            if not body:
                return findings
            body = body[: self.MAX_BODY]

            hit = self._match_fingerprint(body)
            if not hit:
                return findings
            svc, _pat, advice = hit

            # 泛解析差分：随机兄弟子域若同样解析且响应与目标一致 → 判为泛解析产物，不报
            wildcard_note = ""
            parent = self._parent_domain(host)
            probe_host = f"{self._random_label()}.{parent}"
            if self._resolve_ok(probe_host):
                probe_url = f"{urlparse(url).scheme or 'http'}://{probe_host}"
                probe_resp = await async_get(probe_url, session=session,
                                             timeout=self._TLS_HINT_TIMEOUT, no_retry=True)
                _p_status, p_body = self._parse(probe_resp)
                p_body = (p_body or "")[: self.MAX_BODY]
                if p_body and self._similar(p_body, body):
                    wildcard_note = (f"；父域 {parent} 存在泛解析（随机子域 {probe_host} "
                                     f"响应与目标一致）—— 本条已按泛解析产物排除")
                    logger.info(f"   ℹ️ [{self.name}] 泛解析命中，按产物排除: {host}")
                    return findings
                wildcard_note = f"；父域 {parent} 存在泛解析，但随机子域响应与目标不同（指纹可信）"

            findings.append({
                "url": url,
                "type": f"子域接管-{svc}未绑定",
                "severity": "High",
                "engine_confidence": "高",
                "confidence": "high",
                "evidence": (
                    f"子域接管-{svc}未绑定 — 主机 {host} 响应命中 {svc} 的"
                    f"「资源未绑定」特征文案（正则 {_pat[:60]}），"
                    f"该子域可被第三方服务侧注册同名资源后接管{wildcard_note}"
                ),
                "recommendation": advice,
                "host": host,
                "service": svc,
            })
        except Exception as e:  # noqa: BLE001 - 单目标异常不影响整轮扫描
            logger.debug(f"[{self.name}] 子域接管检测异常: {e}")
        return findings

    # ---------------- 辅助 ----------------

    @staticmethod
    def _parse(resp) -> Tuple[int, str]:
        if isinstance(resp, tuple) and len(resp) >= 2:
            return int(resp[0] or 0), str(resp[1] or "")
        return 0, ""

    @staticmethod
    def _similar(a: str, b: str) -> bool:
        """粗粒度相似判定（避免引第三方依赖）：长度接近 + 公共前缀比例高。"""
        if not a or not b:
            return False
        la, lb = len(a), len(b)
        if la == 0 or lb == 0:
            return False
        if abs(la - lb) / max(la, lb) > 0.2:
            return False
        head = min(la, lb, 200)
        same = sum(1 for i in range(head) if a[i] == b[i])
        return (same / head) > 0.9
