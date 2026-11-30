# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/framework_zero_day_engines_2.py
"""
框架级 0day / 管理面暴露 引擎组（名实对照：_2 后缀表示第二组同族引擎，
与 framework_zero_day_engines.py 并列、由 engines/_discovery.py 按文件名装载）
ShiroRememberMeEngine / SpringCloudGatewayEngine / ContainerPlatformExposureEngine / AdminConsoleExposureEngine
设计原则：全部基于"字节级指纹 / 固定响应特征（如 Set-Cookie deleteMe、Docker-Distribution 头）"判定，
且特征只在攻击/探测响应出现、不在普通页面出现，未命中即返回 None —— 低误报、无 OOB 依赖。
"""
import json
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, CLOUD_METADATA_ENDPOINTS
from vulnclaw.core.tool_judges import ToolFirstExposureMixin, exposure_findings
from vulnclaw.engines.base import BaseEngine


# ============================================================
# ============================================================
class ShiroRememberMeEngine(BaseEngine):
    """Apache Shiro rememberMe 指纹检测（CVE-2016-4437 反序列化前奏）

    指纹原理：Shiro 对无法解密的 rememberMe Cookie 会在响应中追加
    `rememberMe=deleteMe`；普通站点不会出现该 Cookie。据此做黑盒判定。
    """

    name = "shiro_rememberme"
    description = "Apache Shiro rememberMe 指纹检测（CVE-2016-4437 rememberMe 反序列化风险）"

    #: 模式C（只追加不替代）：shiro-detect 与引擎是**同一事实同一通道**
    #: （发 rememberMe Cookie ⇒ 看 deleteMe 回应）。CVE-2016-4437 不接：
    #: 它要 interactsh DNS 回连 + 默认密钥 kPH+bIxk5D2deZiIxcaaaA== ⇒
    #: 没接 OAST 或换了密钥就永不命中，拿它的"干净"否定指纹结论 = 假覆盖。
    NUCLEI_TEMPLATE_IDS = ("shiro-detect",)
    NUCLEI_REQUIRED_SLICES = ("tech/shiro-detect",)
    _TOOL_BACKING_TYPE = "Shiro框架-rememberMe指纹(正常响应)"

    def _apply_tool_backing_shiro(self, findings: List[Dict], target: str) -> List[Dict]:
        """模式C背书：shiro-detect 与引擎同一事实（rememberMe ⇒ deleteMe）。

        只背书引擎产出的 finding，不新增工具独有条目（模板 info 档落库就是噪声）；
        工具没跑过/没命中 ⇒ 结论原样保留（不闭嘴、不降档）。
        """
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(target, template_any=self.NUCLEI_TEMPLATE_IDS,
                                  require_slices=self.NUCLEI_REQUIRED_SLICES,
                                  type_prefix="Nuclei", source="nuclei")
        except Exception as _tb:  # noqa: BLE001 - 背书失败不得影响引擎结论
            self.log_debug(f"Shiro 工具背书查询失败（忽略）: {_tb}")
            return findings
        if not _hits:
            return findings
        _hit = _hits[0]
        for row in findings:
            if str(row.get("type") or "").startswith("Shiro框架-rememberMe指纹"):
                row["judged_by"] = str(_hit.get("judged_by") or "tool:nuclei")
                row["template_id"] = str(_hit.get("template_id") or "shiro-detect")
                row["tool_severity"] = str(_hit.get("severity") or "")
                row["evidence"] = (str(row.get("evidence", ""))
                                   + f"；工具模板 shiro-detect 独立命中（模板档位 {row['tool_severity']}）")
        return findings

    def _cookie(self, headers) -> str:
        raw = ""
        for k, v in (headers or {}).items():
            if k.lower() == "set-cookie":
                raw = f"{raw}; {v}" if raw else str(v)
        return raw or ""

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/") or "/"
        reported = False
        try:
            resp = await async_get(base, session=session, timeout=settings.timeout, no_retry=True)
            if resp:
                status = resp[0]
                sc = self._cookie(resp[2] if len(resp) > 2 else {})
                if "rememberme=" in sc.lower():
                    findings.append({
                        'url': base, 'parameter': 'rememberMe',
                        'payload': '(正常请求观察 Cookie)',
                        'type': 'Shiro框架-rememberMe指纹(正常响应)',
                        'severity': 'Medium', 'engine_confidence': '中', 'confidence': 'high',
                        'evidence': f'正常请求 {base} 的响应 Set-Cookie 含 rememberMe —— Apache Shiro 框架暴露，'
                                    '若使用默认密钥/弱密钥且存在可反序列化组件，可构造 rememberMe 链触发 RCE (CVE-2016-4437)',
                        'status_code': status,
                        'recommendation': '升级 Shiro 至 >=1.7.1，更换强随机 rememberMe 密钥，限制反序列化 Gadget 类',
                    })
                    reported = True

            resp2 = await async_get(
                base, session=session, timeout=settings.timeout, no_retry=True,
                headers={"Cookie": "rememberMe=deadbeef"},
            )
            if resp2:
                status2 = resp2[0]
                sc2 = self._cookie(resp2[2] if len(resp2) > 2 else {})
                if not reported and "rememberme=deleteme" in sc2.lower():
                    findings.append({
                        'url': base, 'parameter': 'rememberMe',
                        'payload': 'rememberMe=deadbeef',
                        'type': 'Shiro框架-rememberMe指纹(deleteMe)',
                        'severity': 'Medium', 'engine_confidence': '中', 'confidence': 'high',
                        'evidence': '注入无效 rememberMe Cookie 后，响应 Set-Cookie 回 `rememberMe=deleteMe` '
                                    '—— Apache Shiro 框架暴露，存在 CVE-2016-4437 反序列化风险面',
                        'status_code': status2,
                        'recommendation': '升级 Shiro 至安全版本并更换强随机密钥',
                    })
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            self.log_debug(f"Shiro 指纹扫描异常: {e}")
        findings = self._apply_tool_backing_shiro(findings, target)
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class SpringCloudGatewayEngine(BaseEngine):
    """Spring Cloud Gateway actuator 路由端点探测（CVE-2022-22947 前置）

    仅上报"网关 Actuator 路由端点未授权可读"这一确凿事实，并提示 SpEL 注入 RCE 链路。
    """

    name = "spring_cloud_gateway"
    description = "Spring Cloud Gateway actuator 路由端点探测（CVE-2022-22947 SpEL RCE 前置）"

    PROBE_PATHS = [
        "/actuator/gateway/routes",
        "/actuator/gateway/globalfilters",
        "/actuator/routes",
    ]
    ROUTE_HINT_RE = re.compile(r'"route_id"|routeId|"predicates"|"uri"|"filters"', re.I)

    #: 模式C（只背书、不替代、不闭嘴）：nuclei 模板 springboot-gateway
    #: （http/misconfiguration/springboot/springboot-gateway.yaml，severity=medium）
    #: 与引擎判的是**同一事实**：Spring Cloud Gateway 的 actuator 路由端点未授权可读。
    #: 为什么只能是模式C：模板覆盖面**窄于**引擎 —— 模板只打 /gateway/routes 与
    #: /actuator/gateway/routes，且 matcher 要求响应头含 application/json；引擎探 3 条路径
    #: 且只要求响应体以 [{ 或 { 开头 ⇒ 模板"没命中"不能否定引擎结论（不闭嘴），
    #: 模板"命中"也不能替代引擎结论（不替代、不改档位），只给引擎自己的行补出处。
    #: 切片 http/misconfiguration 由暴露面板线如实登记（phases_recon.py:953 _panel_slices），
    #: 且该线 severity 含 medium ⇒ 这个 medium 模板今天就会被加载（不是假覆盖）。
    NUCLEI_TEMPLATE_IDS = ("springboot-gateway",)
    NUCLEI_REQUIRED_SLICES = ("http/misconfiguration",)
    _TOOL_BACKING_TYPE = "Spring Cloud Gateway 路由端点暴露"

    def _tool_matched_paths(self, raw: str) -> List[str]:
        """从 nuclei 命中里归一出被命中的路径。

        nuclei 命中里的 url 字段只有 host，路径在 matched-at（cve_nuclei.py:713-717）
        ⇒ 只能从 matched 里抠出路径，再与引擎自己 finding 的 url 路径比。
        """
        text = str(raw or "").strip()
        if not text:
            return []
        cands: List[str] = []
        try:
            _p = urlparse(text)
            if _p.path:
                cands.append(_p.path)
        except Exception:  # noqa: BLE001 - 归一失败按"没路径"处理
            pass
        # 兜底：matched 里可能夹带额外内容，按 '/' 起切找含 routes 的路径
        for _m in re.finditer(r"/[A-Za-z0-9._~%/-]*routes[A-Za-z0-9._~%/-]*", text):
            cands.append(_m.group(0))
        out: List[str] = []
        for _c in cands:
            _c = _c.split("?")[0].split("#")[0].rstrip("/") or "/"
            if _c not in out:
                out.append(_c)
        return out

    def _row_path(self, url: str) -> str:
        """引擎自己的 finding url → 归一路径（与工具侧同一把尺子）。"""
        text = str(url or "").strip()
        if not text:
            return ""
        _path = ""
        try:
            _path = urlparse(text).path or ""
        except Exception:  # noqa: BLE001 - 归一失败按"没路径"处理
            _path = ""
        if not _path and text.startswith("/"):
            _path = text
        return _path.split("?")[0].split("#")[0].rstrip("/") or "/"

    def _apply_tool_backing_gateway(self, findings: List[Dict], target: str) -> List[Dict]:
        """模式C背书：springboot-gateway 模板与引擎在**同一路径**上判同一事实。

        契约（模式C）：只给引擎自己的结论补出处（judged_by / template_id / tool_severity），
        不新增工具独有条目、不改 severity / type / confidence、不闭嘴（工具跑过但没命中
        ⇒ 结论原样保留）。零新增网络请求：只读共享命中索引（tool_hit_index）。
        """
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(target, template_any=self.NUCLEI_TEMPLATE_IDS,
                                  require_slices=self.NUCLEI_REQUIRED_SLICES,
                                  type_prefix="Nuclei", source="nuclei")
        except Exception as _tb:  # noqa: BLE001 - 背书失败不得影响引擎结论
            self.log_debug(f"Spring Cloud Gateway 工具背书查询失败（忽略）: {_tb}")
            return findings
        if not _hits:
            return findings
        for _hit in _hits:
            _paths = {p.lower() for p in self._tool_matched_paths(_hit.get("parameter") or "")}
            if not _paths:
                continue
            for row in findings:
                if not str(row.get("type") or "").startswith(self._TOOL_BACKING_TYPE):
                    continue
                _row_p = self._row_path(row.get("url") or "")
                if not _row_p or _row_p.lower() not in _paths:
                    continue
                _sev = str(_hit.get("tool_severity_raw") or _hit.get("severity") or "").strip().lower()
                row["judged_by"] = str(_hit.get("judged_by") or "tool:nuclei")
                row["template_id"] = str(_hit.get("template_id") or "springboot-gateway")
                row["tool_severity"] = _sev or "medium"
                row["evidence"] = (
                    str(row.get("evidence", ""))
                    + "；工具模板 springboot-gateway 独立命中同一事实"
                    + f"（模板档位 {row['tool_severity']}）"
                )
        return findings

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        for path in self.PROBE_PATHS:
            probe_url = base + path
            try:
                resp = await async_get(probe_url, session=session, timeout=settings.timeout, no_retry=True)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                continue
            if not resp or resp[0] != 200:
                continue
            text = resp[1] or ""
            if not isinstance(text, str) or not text.lstrip().startswith(("[{", "{")):
                continue
            if self.ROUTE_HINT_RE.search(text):
                findings.append({
                    'url': probe_url, 'parameter': '',
                    'payload': path,
                    'type': 'Spring Cloud Gateway 路由端点暴露',
                    'severity': 'High', 'engine_confidence': '高', 'confidence': 'high',
                    'evidence': f'未授权访问 {probe_url} 返回网关路由/过滤器 JSON（{text[:80]}...）—— '
                                'CVE-2022-22947 可在 route filter 注入 SpEL 实现 RCE',
                    'recommendation': '未使用网关 Actuator 则禁用 management 暴露；升级 Spring Cloud Gateway 并限制 actuator/gateway 端点',
                })
                findings = self._apply_tool_backing_gateway(findings, target)
                return findings
        findings = self._apply_tool_backing_gateway(findings, target)
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# 云/容器暴露面判定公共层：结构化判定（不看状态码/子串就下结论）
#
# 加固背景：旧版判定只有"状态码 + 正文含某子串"两档 —— 普通页面回显
# `items` / `kubelet` / `etcd` 之类字样就会被报成 High。现在每条判据都必须过
# **JSON 解析 + 类型/键检查**；401/403 一律只记 debug（受控 ≠ 未授权）。
# ============================================================
EVIDENCE_MAX_CHARS = 400

_SEVERITY_ENGINE_CONFIDENCE = {
    "Critical": "高", "High": "高", "Medium": "中", "Low": "低", "Info": "信息",
}


def _clip_evidence(text, limit: int = EVIDENCE_MAX_CHARS) -> str:
    """压平空白并按上限截断（finding 形状要求 evidence <= 400 字符）。"""
    flat = " ".join(str(text or "").split())
    if len(flat) <= limit:
        return flat
    return flat[: max(0, limit - 1)] + "…"


def _json_object(text):
    """**严格** JSON 对象解析：只有 `{...}` 且能解析成 dict 才返回 dict。

    刻意不做 `"items" in text` 这类子串判定 —— 普通页面回显同名词会被判成暴露面。
    解析失败/非对象一律 None（探针据此"不判"，而不是"判低"）。
    """
    if not isinstance(text, str):
        return None
    body = text.strip()
    if not body or body[0] != "{":
        return None
    try:
        parsed = json.loads(body)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _header_value(headers, name: str) -> str:
    """大小写不敏感取头值（响应头/请求头共用；取不到返回空串）。"""
    want = str(name or "").strip().lower()
    if not isinstance(headers, dict) or not want:
        return ""
    for key, value in headers.items():
        if str(key).strip().lower() == want:
            return str(value or "")
    return ""


def _make_finding(*, url, method, path, type_name, severity, confidence, evidence,
                  kinds, status_code=0, recommendation=""):
    """统一 finding 形状：url/method/type/severity/confidence/evidence(<=400)/evidence_kinds。"""
    verb = str(method or "GET").upper()
    return {
        "url": url,
        "method": verb,
        "path": path,
        "parameter": "",
        "payload": f"{verb} {path}",
        "type": type_name,
        "severity": severity,
        "confidence": confidence,
        "engine_confidence": _SEVERITY_ENGINE_CONFIDENCE.get(severity, "中"),
        "evidence": _clip_evidence(evidence),
        "evidence_kinds": list(kinds or ()),
        "status_code": int(status_code or 0),
        "recommendation": recommendation,
    }


def _dedupe_findings(findings):
    """去重键 (type, path)：同一探针的同一结论只报一条。"""
    seen = set()
    uniq = []
    for item in list(findings or ()):
        key = (str(item.get("type") or ""), str(item.get("path") or ""))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(item)
    return uniq


def _api_base_of(target) -> str:
    """目标归一为 scheme://netloc（探针只打站点根，避免继承路径/查询串）。"""
    base = str(target or "").split("?")[0].rstrip("/")
    if not base:
        return ""
    parsed = urlparse(base)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return base


async def _fetch_probe(url, session, headers=None, timeout=None):
    """单次 GET，**永不抛异常**：返回 {status,text,headers,sent,error}。

    `sent` 记录本次请求真正带出去的请求头 —— "GCP 必须真带 Metadata-Flavor"
    这条判据的证据来自这里，而不是"我以为我带了"。
    """
    sent = dict(headers or {})
    try:
        resp = await async_get(
            url, session=session, timeout=timeout or settings.timeout,
            no_retry=True, headers=sent or None,
        )
    except Exception as exc:  # noqa: BLE001 - T15: 单探针异常不得中断其它探针
        logger.debug(f"探测 {url} 异常: {exc}")
        return {"status": 0, "text": "", "headers": {}, "sent": sent, "error": str(exc)[:160]}
    if not resp:
        return {"status": 0, "text": "", "headers": {}, "sent": sent, "error": "no response"}
    try:
        status = int(resp[0] or 0)
    except (TypeError, ValueError):
        status = 0
    text = resp[1] if isinstance(resp[1], str) else ""
    resp_headers = resp[2] if len(resp) > 2 and isinstance(resp[2], dict) else {}
    return {"status": status, "text": text, "headers": resp_headers, "sent": sent, "error": ""}


# ============================================================
# ============================================================
class ContainerPlatformExposureEngine(BaseEngine):
    """Docker Registry v2 / Kubernetes API 未授权暴露（结构化判定，低误报）

    判定口径（每条都过结构校验，不凭状态码/子串下结论）：
    1. `GET /v2/_catalog` → 200 且 body 是 JSON 对象、`repositories` 是**数组** ⇒ High，
       evidence 带仓库名样本（匿名可枚举镜像目录）；
    2. `GET /v2/` → 401 且 `WWW-Authenticate` 含 `Bearer` ⇒ **Info**（存在 registry
       但受控，不是未授权，不得冒充未授权）；200 且带 `Docker-Distribution-Api-Version`
       ⇒ Medium（API 匿名可达但 catalog 未确认）；
    3. `GET /version` → 200 且 JSON 同时具备 `major`/`minor` 与 `vX.Y.Z` 形态的
       `gitVersion` ⇒ High。
    401/403 一律只记 debug；单探针异常不得中断其它探针。
    """

    name = "container_platform_exposure"
    description = "Docker Registry v2 / Kubernetes API 未授权暴露检测"

    REGISTRY_CATALOG_PATH = "/v2/_catalog"
    REGISTRY_PING_PATH = "/v2/"
    K8S_VERSION_PATH = "/version"
    _GIT_VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+")

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        api_base = _api_base_of(target)
        if not api_base:
            return findings
        # **通道级**工具优先（见 docs/ENGINE_TOOL_JUDGE_POLICY.md 4.6）：
        # nuclei 的 `docker-registry` 探的就是 /v2/_catalog（实测命中，errors=0），
        # 与 _probe_registry_catalog 判的是同一件事实 ⇒ 目录枚举这一通道交给工具。
        # k8s /version 通道库内无同事实模板（只有产品版本检测）⇒ 仍走自研。
        _registry_tool = exposure_findings(
            target,
            template_any=("docker-registry",),
            require_slices=("http/misconfiguration",),
            type_prefix="Nuclei",
        )
        if _registry_tool:
            findings.extend(_registry_tool)
        probes = [self._probe_registry_ping, self._probe_k8s_version]
        if _registry_tool is None:
            # 工具没跑过：目录枚举退回自研。[] = 工具跑过且干净 ⇒ 不自研二次判。
            probes.insert(0, self._probe_registry_catalog)
        for probe in probes:
            try:
                await probe(api_base, session, findings)
            except Exception as exc:  # noqa: BLE001 - T15: 单探针异常不得中断其它探针
                self.log_debug(f"container_platform_exposure 探针 {probe.__name__} 异常: {exc}")
        return _dedupe_findings(findings)

    async def _probe_registry_catalog(self, api_base, session, out):
        """匿名镜像目录枚举（唯一能证明 registry 未授权的结构证据）。"""
        url = api_base + self.REGISTRY_CATALOG_PATH
        res = await _fetch_probe(url, session)
        status = res["status"]
        if status in (401, 403):
            self.log_debug(f"{url} -> {status}（registry 鉴权开启，非未授权）")
            return
        if status != 200:
            return
        data = _json_object(res["text"])
        repos = data.get("repositories") if data else None
        if not isinstance(repos, list):
            self.log_debug(f"{url} -> 200 但 body 不是 JSON 对象/repositories 数组（疑似普通页面）")
            return
        names = [str(r).strip() for r in repos if isinstance(r, str) and str(r).strip()]
        sample = ", ".join(names[:5]) if names else "(空数组)"
        out.append(_make_finding(
            url=url, method="GET", path=self.REGISTRY_CATALOG_PATH,
            type_name="Docker Registry v2 未授权-镜像目录可枚举",
            severity="High", confidence="high",
            evidence=(f"GET {url} -> 200；JSON.repositories 是数组（{len(repos)} 项），样本: {sample} —— "
                      "匿名可枚举仓库名，可继续 /v2/<repo>/tags/list 拉取镜像层（可能含密钥/源码）"),
            kinds=["http.status:200", "json.key:repositories(array)", "response_body"],
            status_code=200,
            recommendation="为 Registry 启用 Bearer 鉴权与 TLS，关闭匿名 catalog，网络侧限制 5000 端口暴露",
        ))

    async def _probe_registry_ping(self, api_base, session, out):
        """`/v2/` 只用来判"存在/受控"：401+Bearer ⇒ Info，200+发行头 ⇒ Medium。"""
        url = api_base + self.REGISTRY_PING_PATH
        res = await _fetch_probe(url, session)
        status = res["status"]
        if any(f.get("path") == self.REGISTRY_CATALOG_PATH for f in out):
            return  # 已证明匿名可枚举，再报 Info/Medium 属噪声
        www_auth = _header_value(res["headers"], "www-authenticate")
        if status in (401, 403):
            if status == 401 and "bearer" in www_auth.lower():
                out.append(_make_finding(
                    url=url, method="GET", path=self.REGISTRY_PING_PATH,
                    type_name="Docker Registry v2 存在(受 Bearer 鉴权保护)",
                    severity="Info", confidence="high",
                    evidence=(f"GET {url} -> 401；WWW-Authenticate: {www_auth} —— 存在 Docker Registry v2，"
                              "但匿名访问被拒绝：这不是未授权暴露，仅登记「registry 存在」事实"),
                    kinds=["http.status:401", "response_header:www-authenticate"],
                    status_code=401,
                    recommendation="无需处置；若要收敛指纹面可关闭 /v2/ 的发行头暴露",
                ))
            else:
                self.log_debug(f"{url} -> {status}（未带 Bearer 挑战，不判）")
            return
        if status != 200:
            return
        dist_version = _header_value(res["headers"], "docker-distribution-api-version")
        if not dist_version:
            return
        out.append(_make_finding(
            url=url, method="GET", path=self.REGISTRY_PING_PATH,
            type_name="Docker Registry v2 匿名可达(catalog 未确认)",
            severity="Medium", confidence="medium",
            evidence=(f"GET {url} -> 200；Docker-Distribution-Api-Version={dist_version}，"
                      "但 /v2/_catalog 未返回 repositories 数组 —— registry API 匿名可达、catalog 受限，需人工确认是否有可读仓库"),
            kinds=["http.status:200", "response_header:docker-distribution-api-version"],
            status_code=200,
            recommendation="对 Registry 启用鉴权与 TLS；若已鉴权则确认 /v2/ 不返回发行头",
        ))

    async def _probe_k8s_version(self, api_base, session, out):
        """kube-apiserver 版本信息：必须 JSON + major/minor + 语义化 gitVersion。"""
        url = api_base + self.K8S_VERSION_PATH
        res = await _fetch_probe(url, session)
        status = res["status"]
        if status in (401, 403):
            self.log_debug(f"{url} -> {status}（apiserver 鉴权开启，非未授权）")
            return
        if status != 200:
            return
        data = _json_object(res["text"])
        if not data:
            return
        git_version = data.get("gitVersion")
        if not isinstance(git_version, str) or not self._GIT_VERSION_RE.match(git_version.strip()):
            return
        if data.get("major") is None or data.get("minor") is None:
            return
        out.append(_make_finding(
            url=url, method="GET", path=self.K8S_VERSION_PATH,
            type_name="Kubernetes API Server 未授权暴露-版本信息",
            severity="High", confidence="high",
            evidence=(f"GET {url} -> 200；JSON.major={data.get('major')} minor={data.get('minor')} "
                      f"gitVersion={git_version} —— 未认证可读 kube-apiserver 版本，"
                      "无 RBAC/anonymous-auth 开启时可进一步匿名读取集群资源"),
            kinds=["http.status:200", "json.key:gitVersion", "response_body"],
            status_code=200,
            recommendation="对 kube-apiserver 启用认证 + RBAC，关闭 --anonymous-auth，并仅内网/受信网络访问",
        ))

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None


# ============================================================
# ============================================================
class AdminConsoleExposureEngine(BaseEngine):
    """常见中间件管理控制台未授权暴露（WebLogic/Tomcat/JBoss/Jenkins）"""

    name = "admin_console_exposure"
    description = "WebLogic/Tomcat/JBoss/Jenkins 管理控制台暴露检测"

    # 【2026-11-19 核对模板后回退】本引擎探 /console, /manager/html, /jmx-console,
    # /jenkins/login（控制台**暴露**）；而带 weblogic/tomcat/jenkins 字样的模板实测是
    # default-login / weak-login（判**弱口令**）与 /api/xml（判 Jenkins API），
    # 路径与事实都不是同一件 ⇒ 接工具会把「工具没测暴露」当成「没有暴露」。
    # 若将来要接，必须按**精确模板 id**接 panels 类模板，不许按 id 子串。

    PROBES = [
        ("/console", "WebLogic", re.compile(r"(?i)(webLogic|oracle weblogic|/console/console\.portal|UserToken)"), "High", "WebLogic 管理控制台"),
        ("/wls-wsat", "WebLogic-WSAT", re.compile(r"(?i)(wsat|wls-wsat)"), "High", "WebLogic WSAT（CVE-2017-10271 RCE 面）"),
        ("/manager/html", "Tomcat", re.compile(r"(?i)(manager|tomcat)"), "High", "Tomcat Manager"),
        ("/host-manager/html", "Tomcat", re.compile(r"(?i)(manager|host-manager)"), "Medium", "Tomcat Host Manager"),
        ("/jmx-console", "JBoss", re.compile(r"(?i)(jmx[ -]?console)"), "High", "JBoss JMX Console"),
        ("/admin-console", "JBoss", re.compile(r"(?i)(jboss( management)?)"), "High", "JBoss Admin Console"),
        ("/jenkins/login", "Jenkins", re.compile(r"(?i)(sign in \[jenkins\]|jenkins)"), "Medium", "Jenkins"),
    ]

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        base = target.split("?")[0].rstrip("/")
        for path, name, sig, severity, title in self.PROBES:
            probe_url = base + path
            try:
                resp = await async_get(probe_url, session=session, timeout=settings.timeout, no_retry=True)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
            if not resp:
                continue
            status = resp[0]
            text = resp[1] or ""
            if status not in (200, 401, 403):
                continue
            if sig.search(text or ""):
                findings.append({
                    'url': probe_url, 'parameter': '',
                    'payload': path,
                    'type': f'{title} 暴露',
                    'severity': severity, 'engine_confidence': '中', 'confidence': 'high',
                    'evidence': f'访问 {probe_url}（状态 {status}）命中 `{title}` 指纹 —— 管理面暴露，尝试默认口令/已知 CVE',
                    'status_code': status,
                    'recommendation': f'限制 {title} 访问（IP 白名单/内网），禁用默认口令，及时修补已知 CVE',
                })
        return findings

    async def check(
        self,
        url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs
    ) -> Optional[Dict]:
        return None




# ============================================================
# ============================================================
class CloudAndContainerExposureEngine(BaseEngine):
    """K8s 控制面 / kubelet / etcd 暴露 + 云元数据直连暴露（结构化判定）。

    本轮加固修掉三处「判定过软」的真实缺陷：
    1. 旧版对 `/api/v1/*`、`/pods`、`/health`、`/manage` 一律用子串判定
       （`"kubelet" in text` / `"etcd" in text.lower()`）⇒ 任何回显这些词的普通页面
       都变成 High。现在全部要求 **JSON 解析 + 类型/键检查**（items 必须是数组且
       清单形状成立）；仅 HTML 形态的 /manage 退化为「提取 <title> 后精确比对」。
    2. 旧版把云元数据探针发往**扫描器自己所在**的 169.254.169.254，等于把本机 IMDS
       状态记到目标头上（归因错误，且目标本身永远判不出来）。现在改为对**目标自身**的
       `/latest/meta-data/`、`/metadata/v1/`、`/computeMetadata/v1/` 做结构化判定：
       AWS 要纯文本目录清单且**精确行**含 ami-id/instance-id；GCP **必须先真带
       `Metadata-Flavor: Google`** 再判 JSON 对象或 instance/ 目录清单；Azure 要 JSON 含 compute。
    3. 旧版 `/health` 200 即 High、`/v2/members` 只看 "cluster" 子串 ⇒ 过软；
       现在 etcd 各面各自结构化（members 数组元素带 name/id/peerURLs、health 值为 true/false）。
    401/403 一律只记 debug（受控 ≠ 未授权）；单探针异常不中断其它探针。
    """

    name = "cloud_container_exposure"
    description = "K8s 控制面/kubelet/etcd + 云元数据直连暴露（结构化判定）"

    # 权威元数据端点清单（唯一权威在 core/utils.CLOUD_METADATA_ENDPOINTS；本处只做引用，
    # 由 tests/test_ssrf_metadata_endpoints.py::test_cloud_container_engine_uses_registry 锁定）。
    # ⚠️ 本引擎**不再**向这些绝对地址发请求：那测的是扫描器本机的 IMDS，不是目标。
    CLOUD_META = tuple(CLOUD_METADATA_ENDPOINTS)

    # 目标自身即为元数据代理/反代时的相对路径（判定见 _classify_metadata）
    METADATA_PATHS = (
        ("/latest/meta-data/", "aws"),
        ("/metadata/v1/", "azure"),
        ("/computeMetadata/v1/", "gcp"),
    )
    GCP_METADATA_HEADERS = {"Metadata-Flavor": "Google"}

    # AWS 元数据根目录清单里可能出现的名字（用于「至少两个已知键」的强度判据）
    AWS_METADATA_KEYS = frozenset({
        "ami-id", "ami-launch-index", "ami-manifest-path", "ami-product-codes/",
        "block-device-mapping/", "events/", "hostname", "iam/", "identity-credentials/",
        "instance-action", "instance-id", "instance-life-cycle", "instance-type",
        "local-hostname", "local-ipv4", "mac", "metrics/", "network/", "placement/",
        "profile", "public-hostname", "public-ipv4", "public-keys/", "reservation-id",
        "security-groups", "services/", "spot/",
    })

    # 控制面面板（结构化特征见 _probe_dashboard / _probe_metrics）
    DASHBOARD_SERVICES_PATH = "/api/v1/namespaces/kubernetes-dashboard/services/"
    METRICS_PATH = "/metrics"

    # (path, kind)：kind 决定用哪套结构化判据
    CONTAINER_ENDPOINTS = (
        ("/api/v1/namespaces/kube-system/pods", "k8s-api"),
        ("/pods", "kubelet-pods"),
        ("/api/v1/nodes", "k8s-nodes"),
        ("/v2/members", "etcd-v2-members"),
        ("/health", "etcd-health"),
        ("/manage", "etcd-manage"),
    )
    _TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
    _CONTROL_METRIC_RE = re.compile(r"^(prometheus_|kube_)")

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        from vulnclaw.config.settings import settings as _st
        if not _st.cloud_container_exposure:
            return []

        findings: List[Dict] = []
        api_base = _api_base_of(target)
        if not api_base:
            return findings

        try:
            host = (urlparse(api_base).hostname or "").strip().lower()
        except Exception:  # noqa: BLE001 - T15: 归一失败不判
            host = ""
        is_local = (not host) or host in ("localhost", "::1") or host.startswith("127.")

        if is_local:
            # 回环目标 = 扫描器本机/本地靶场：探云元数据只会把本机状态记到目标头上
            # （历史归因缺陷），且本地靶场不应产生云/容器暴露告警
            # （tests/test_engines_core.py::test_cloud_container_exposure_skips_local 锁定该契约）。
            self.log_debug("目标为回环地址，跳过云元数据/容器控制面探针")
            return findings

        for probe in (
            self._probe_container_endpoints,
            self._probe_dashboard,
            self._probe_metrics,
            self._probe_metadata,
        ):
            try:
                await probe(api_base, session, findings)
            except Exception as exc:  # noqa: BLE001 - T15: 单探针异常不得中断其它探针
                self.log_debug(f"cloud_container_exposure 探针 {probe.__name__} 异常: {exc}")
        return _dedupe_findings(findings)

    # ---------------------------------------------------------------- 容器控制面
    async def _probe_container_endpoints(self, api_base, session, out):
        for path, kind in self.CONTAINER_ENDPOINTS:
            url = api_base + path
            try:
                res = await _fetch_probe(url, session)
                status = res["status"]
                if status in (401, 403):
                    self.log_debug(f"{url} -> {status}（鉴权开启/拒绝，不构成未授权暴露）")
                    continue
                if status != 200:
                    continue
                finding = self._classify_container(url, path, kind, res["text"])
            except Exception as exc:  # noqa: BLE001 - T15: 单探针异常不得中断其它探针
                self.log_debug(f"容器暴露探针 {url} 异常: {exc}")
                continue
            if finding:
                out.append(finding)

    def _classify_container(self, url, path, kind, text):
        """容器控制面结构化判定：返回 finding 或 None（判据见各分支注释）。"""
        body = text if isinstance(text, str) else ""
        if kind in ("k8s-api", "kubelet-pods", "k8s-nodes"):
            data = _json_object(body)
            items = data.get("items") if data else None
            if not isinstance(items, list):
                return None
            if not self._kube_list_shape(data, items):
                return None
            titles = {
                "k8s-api": "K8s API 未授权-kube-system Pod 清单可读",
                "kubelet-pods": "Kubelet /pods 未授权-Pod 清单可读",
                "k8s-nodes": "K8s API 未授权-节点清单可读",
            }
            return _make_finding(
                url=url, method="GET", path=path, type_name=titles[kind],
                severity="High", confidence="high",
                evidence=(f"GET {url} -> 200；JSON 通过清单结构校验（items 为数组，{len(items)} 项）: "
                          f"{_clip_evidence(body[:160], 120)} —— 未认证可读容器清单"
                          "（镜像/挂载/环境变量），可直接定位集群内部服务与凭证挂载"),
                kinds=["http.status:200", "json.items:array", "response_body"],
                status_code=200,
                recommendation="kubelet 关闭 --anonymous-auth 并对 kube-apiserver 启用认证 + RBAC，仅内网访问",
            )

        if kind == "etcd-v2-members":
            data = _json_object(body)
            members = data.get("members") if data else None
            if not isinstance(members, list) or not members:
                return None
            if not all(
                isinstance(m, dict) and ({"name", "id", "peerURLs"} & set(m))
                for m in members[:5]
            ):
                return None
            samples = [str(m.get("name") or m.get("id") or "") for m in members[:3]]
            return _make_finding(
                url=url, method="GET", path=path,
                type_name="Etcd v2 成员列表未授权",
                severity="High", confidence="high",
                evidence=(f"GET {url} -> 200；JSON.members 为非空数组（{len(members)} 项: {samples}）—— "
                          "未认证可读 etcd 集群成员/peer URL，可进一步 /v2/keys 读取全量键值"),
                kinds=["http.status:200", "json.members:array", "response_body"],
                status_code=200,
                recommendation="etcd 开启客户端证书双向认证，仅 kube-apiserver 可访问 2379",
            )

        if kind == "etcd-health":
            data = _json_object(body)
            if not data or "health" not in data:
                return None
            health = str(data.get("health")).strip().lower()
            if health not in ("true", "false"):
                return None
            return _make_finding(
                url=url, method="GET", path=path,
                type_name="Etcd 健康检查未授权(信息面)",
                severity="Medium", confidence="medium",
                evidence=(f"GET {url} -> 200；JSON.health={health} —— 未认证可读 etcd 健康状态"
                          "（仅信息面：证明 etcd 端口可达且无鉴权，未读取键值）"),
                kinds=["http.status:200", "json.key:health"],
                status_code=200,
                recommendation="etcd 开启客户端认证并限制 2379 暴露面",
            )

        if kind == "etcd-manage":
            title = self._html_title(body)
            if title not in ("etcd", "etcd server", "etcd dashboard"):
                return None
            return _make_finding(
                url=url, method="GET", path=path,
                type_name="Etcd /manage 管理页暴露",
                severity="High", confidence="high",
                evidence=(f"GET {url} -> 200；HTML <title> 精确等于 {title!r} —— etcd v2 管理页暴露，"
                          "可枚举集群键值"),
                kinds=["http.status:200", "html.title:etcd"],
                status_code=200,
                recommendation="下线 etcd v2 API /manage 页面，或置于内网鉴权网关之后",
            )
        return None

    @staticmethod
    def _kube_list_shape(data, items):
        """K8s 清单形状校验：kind 以 List 结尾 / apiVersion 从 v1 起头 / kubelet 版本块 /
        items 前几项都带 metadata。任一成立才算「真的是清单」——避免 {"items": [..]} 这类
        业务 JSON 被当集群数据。"""
        kind = data.get("kind")
        api_version = data.get("apiVersion")
        if isinstance(kind, str) and kind.endswith("List"):
            return True
        if isinstance(api_version, str) and api_version.startswith("v1"):
            return True
        if isinstance(data.get("kubelet"), dict):
            return True
        return bool(items) and all(
            isinstance(item, dict) and isinstance(item.get("metadata"), dict)
            for item in items[:3]
        )

    def _html_title(self, text):
        match = self._TITLE_RE.search(text if isinstance(text, str) else "")
        return match.group(1).strip().lower() if match else ""

    # ---------------------------------------------------------------- 控制面板
    async def _probe_dashboard(self, api_base, session, out):
        """K8s Dashboard Service 清单：必须 kind == ServiceList 且 items 是数组。"""
        url = api_base + self.DASHBOARD_SERVICES_PATH
        try:
            res = await _fetch_probe(url, session)
            status = res["status"]
            if status in (401, 403):
                self.log_debug(f"{url} -> {status}（apiserver 鉴权开启，不判未授权）")
                return
            if status != 200:
                return
            data = _json_object(res["text"])
            kind = data.get("kind") if data else None
            items = data.get("items") if data else None
            if kind != "ServiceList" or not isinstance(items, list):
                self.log_debug(f"{url} -> 200 但不是 ServiceList（kind={kind!r}），不判")
                return
            out.append(_make_finding(
                url=url, method="GET", path=self.DASHBOARD_SERVICES_PATH,
                type_name="Kubernetes Dashboard 控制面暴露-Service 清单可读",
                severity="Medium", confidence="medium",
                evidence=(f"GET {url} -> 200；JSON.kind=ServiceList 且 items 为数组（{len(items)} 项）—— "
                          "控制面暴露，需人工确认鉴权：dashboard 命名空间可匿名枚举，"
                          "通常意味着 kube-apiserver 未启用 RBAC/匿名授权"),
                kinds=["http.status:200", "json.key:kind=ServiceList", "json.items:array"],
                status_code=200,
                recommendation="kube-apiserver 启用认证 + RBAC，禁止匿名访问 kubernetes-dashboard，dashboard 前置鉴权代理",
            ))
        except Exception as exc:  # noqa: BLE001 - T15: 单探针异常不得中断其它探针
            self.log_debug(f"dashboard 探针 {url} 异常: {exc}")

    async def _probe_metrics(self, api_base, session, out):
        """Prometheus 控制面指标：≥3 条 # HELP 行且指标名命中 prometheus_/kube_ 前缀。"""
        url = api_base + self.METRICS_PATH
        try:
            res = await _fetch_probe(url, session)
            status = res["status"]
            if status in (401, 403):
                self.log_debug(f"{url} -> {status}（指标端点鉴权开启，不判未授权）")
                return
            if status != 200:
                return
            body = res["text"] if isinstance(res["text"], str) else ""
            head = body[:200].lower()
            if "<html" in head or "<!doctype" in head:
                self.log_debug(f"{url} -> 200 但返回 HTML（疑似 SPA 回退页），不判")
                return
            lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
            help_lines = [ln for ln in lines if ln.startswith("# HELP")]
            if len(help_lines) < 3:
                return
            control = [
                ln for ln in lines
                if not ln.startswith("#") and self._CONTROL_METRIC_RE.match(ln)
            ]
            if not control:
                return
            # 2026-11-19：与 `PrometheusMetricsExposureEngine` 分工 —— 通用 `/metrics` 暴露由那条线报，
            # 本引擎只在**确实看到控制面指标**（kube_ 前缀 ≥2 条）时才出声，否则同一 URL 会出两条
            # 类型不同的 finding（去重键不同 ⇒ 报告里看起来是两个问题，实际是一个）。
            kube_lines = [
                ln for ln in control if ln.startswith("kube_")
            ]
            if len(kube_lines) < 2:
                self.log_debug(
                    f"{url} -> 通用 Prometheus 指标（无 kube_ 控制面信号），交由 prometheus_metrics 引擎判定")
                return
            samples = sorted({re.split(r"[{ ]", ln, 1)[0] for ln in control})[:3]
            out.append(_make_finding(
                url=url, method="GET", path=self.METRICS_PATH,
                type_name="Prometheus 控制面指标端点暴露(/metrics)",
                severity="Medium", confidence="medium",
                evidence=(f"GET {url} -> 200；# HELP 行 {len(help_lines)} 条（≥3），指标名命中 "
                          f"prometheus_/kube_ 前缀: {samples} —— 控制面暴露，需人工确认鉴权"
                          "（指标含版本/路由/资源用量，可辅助内网拓扑推断）"),
                kinds=["http.status:200", "text.prometheus_help", "response_body"],
                status_code=200,
                recommendation="指标端点限内网或加鉴权；kube-state-metrics/kubelet metrics 不应直接对外",
            ))
        except Exception as exc:  # noqa: BLE001 - T15: 单探针异常不得中断其它探针
            self.log_debug(f"metrics 探针 {url} 异常: {exc}")

    # ---------------------------------------------------------------- 云元数据
    async def _probe_metadata(self, api_base, session, out):
        """目标自身即元数据代理/反代时按厂商结构化判定（判据见 _classify_metadata）。"""
        for path, vendor in self.METADATA_PATHS:
            url = api_base + path
            try:
                headers = dict(self.GCP_METADATA_HEADERS) if vendor == "gcp" else None
                res = await _fetch_probe(url, session, headers=headers, timeout=4)
                verdict = self._classify_metadata(vendor, res["status"], res["text"], res["sent"])
            except Exception as exc:  # noqa: BLE001 - T15: 单探针异常不得中断其它探针
                self.log_debug(f"元数据探针 {url} 异常: {exc}")
                continue
            if not verdict:
                continue
            severity, kinds, detail = verdict
            out.append(_make_finding(
                url=url, method="GET", path=path,
                type_name=f"云元数据直连暴露({vendor.upper()})",
                severity=severity, confidence="high",
                evidence=f"GET {url} -> {detail}",
                kinds=kinds, status_code=res["status"],
                recommendation=("目标自身提供云元数据服务：禁止对外/对不可信网络暴露元数据端点；"
                                "云侧强制 IMDSv2/token 鉴权并阻断 169.254.169.254 出站"),
            ))

    def _classify_metadata(self, vendor, status, text, sent=None):
        """元数据响应结构化判定：返回 (severity, evidence_kinds, detail) 或 None。

        每条判据都要求结构，不做子串匹配：
        - aws  : 200 且 body 是「一行一个名字」的目录清单，**精确行**命中 ami-id/instance-id
                 且至少 2 个已知元数据键；任一行带 `<`（HTML）直接排除。
        - gcp  : **必须先真带 Metadata-Flavor: Google**（`sent` 里查不到就不判），200 且
                 body 为 JSON 对象；或为全部以 / 结尾的目录清单且含精确行 instance/。
        - azure: 200 且 body 为 JSON 对象且含 compute 键。
        """
        try:
            code = int(status or 0)
        except (TypeError, ValueError):
            code = 0
        if code in (401, 403):
            return None  # 受控 ≠ 未授权
        if code != 200:
            return None
        body = text if isinstance(text, str) else ""
        if not body.strip():
            return None
        vendor = str(vendor or "").lower()

        if vendor == "aws":
            lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
            if not lines or len(lines) > 64:
                return None
            if any("<" in ln for ln in lines):
                return None
            present = set(lines)
            if not ({"ami-id", "instance-id"} & present):
                return None
            known = sorted(present & self.AWS_METADATA_KEYS)
            if len(known) < 2:
                return None
            return (
                "Critical",
                ["http.status:200", "text.aws_metadata_listing", "response_body"],
                (f"200 且 body 为纯文本元数据目录清单（{len(lines)} 行），精确行命中 {known[:6]}"
                 f"（含 ami-id/instance-id 之一）—— 目标自身即 IMDSv1 代理/反代，"
                 "可继续读取 iam/security-credentials 拿临时凭证"),
            )

        if vendor == "gcp":
            if _header_value(sent or {}, "metadata-flavor").lower() != "google":
                return None  # 没真带 Metadata-Flavor 头 ⇒ 不判（防 FP）
            data = _json_object(body)
            if isinstance(data, dict) and data:
                return (
                    "Critical",
                    ["http.status:200", "request_header:metadata-flavor=google", "json.body", "response_body"],
                    (f"200 且请求真带 Metadata-Flavor: Google；body 为 JSON 对象"
                     f"（键 {sorted(data)[:6]}）—— 目标自身即 GCP 元数据代理，可读取服务账号令牌"),
                )
            lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
            if lines and all(ln.endswith("/") for ln in lines) and "instance/" in lines:
                return (
                    "Critical",
                    ["http.status:200", "request_header:metadata-flavor=google", "text.gcp_listing"],
                    (f"200 且请求真带 Metadata-Flavor: Google；body 为目录清单（{len(lines)} 项，"
                     "含精确行 instance/）—— 目标自身即 GCP 元数据目录代理"),
                )
            return None

        if vendor == "azure":
            data = _json_object(body)
            if not isinstance(data, dict) or "compute" not in data:
                return None
            return (
                "Critical",
                ["http.status:200", "json.key:compute", "response_body"],
                (f"200 且 body 为 JSON 对象且含 compute 键（键 {sorted(data)[:6]}）—— "
                 "目标自身即 Azure 实例元数据代理，可读取 VM 身份/网络配置"),
            )
        return None

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs) -> Optional[Dict]:
        return None


__all__ = [
    'ShiroRememberMeEngine',
    'SpringCloudGatewayEngine',
    'ContainerPlatformExposureEngine',
    'AdminConsoleExposureEngine',
    'CloudAndContainerExposureEngine',
]