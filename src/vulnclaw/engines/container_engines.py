# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""
容器 / 云原生暴露面检测引擎（2026-11 重写）

两层职责，互不越界：

1. scan() —— origin 级暴露面探测（纯 HTTP，不依赖任何外部工具，
   因此不需要在 tool_directory.yaml 声明新工具）：

   * Docker Engine API 未授权：/version、/info、/_ping、/containers/json?all=1
   * Kubernetes API Server 未授权：/version、/api、/api/v1、/healthz、
     /api/v1/namespaces/default/pods、/api/v1/namespaces/kube-system/pods
   * kubelet 未授权：/pods、/stats/summary、/metrics
   * etcd 未授权：/version（etcdserver 字段）

   判定一律走结构化信号：JSON 解析成功 + 字段/kind 断言、指标前缀行计数。
   不用 "items" in text / "gitVersion" 子串命中——任何返回 items 的 JSON API
   都能被旧判据点燃，那是稳定误报源。

2. check() —— 单 URL 的清单文件上下文检测（特权容器、hostPath 挂载宿主机…）。

   只有正文确实是清单（Content-Type 是 yaml/json、正文以 apiVersion:/kind:
   开头、或短文档里行首出现 2 个以上清单键）时才评估；HTML/JS/散文一律不匹配，
   且最高只到 Medium —— 旧实现在任意响应正文上 grep runAsUser.*0，任意页面的
   JS 片段都能命中，是稳定 FP 源（本次重写要消灭的正是这一条）。

2026-11 重写时逐条核对过的旧实现缺陷：
  * check() 不看上下文、不降级，命中即 High；
  * scan() 只硬编码 3 条 K8s 路径，判据仅 status == 200 and "items" in text；
  * Docker daemon API / kubelet / etcd 完全没有探测。

容错口径沿用本文件历史风格（noqa: BLE001 - T15）：单个探针异常/解析失败
只写 debug 日志，绝不中断其它探针。
"""
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine


__all__ = ['ContainerSecurityEngine']

_PROBE_TIMEOUT = 5           # 单探针超时（秒）：暴露面探针必须短，不许拖垮 scan
_EVIDENCE_SNIPPET = 400      # evidence 里原始片段的截断长度
_MANIFEST_MAX_BYTES = 65536  # 清单上下文上限：>64KB 的正文不可能是清单文件
_KUBELET_METRIC_MIN = 3      # /metrics 至少几行 kubelet_ 指标才算 kubelet（单行可能是注释/文档）

# HTML/XML 标记：出现在头部即判定"不是清单文件"（必须排在 Content-Type 之前，
# 因为网关错误页常被错误地标成 application/json）。
_HTML_MARKERS = ("<!doctype", "<html", "<head", "<body", "<script", "<div", "<meta", "<?xml")

# 清单键：text/plain 提供的短文档需要行首出现 2 个以上才算清单上下文
_MANIFEST_KEYS = (
    "apiVersion", "kind", "metadata", "spec", "containers", "volumes",
    "hostPath", "securityContext", "runAsUser", "readOnlyRootFilesystem",
    "allowPrivilegeEscalation", "image",
)

_SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _clip(text: Any, limit: int = _EVIDENCE_SNIPPET) -> str:
    """把原始片段压成单行并截断——evidence 里只放可读的最小证据。"""
    flat = re.sub(r"\s+", " ", str(text or "")).strip()
    return flat[:limit] + ("…" if len(flat) > limit else "")


def _header_value(headers: Any, name: str) -> str:
    """大小写不敏感取响应头（headers 可能是 dict / _CIHeaders / aiohttp CIMultiDict）。"""
    try:
        items = headers.items()
    except Exception:  # noqa: BLE001 - T15: 头字段形态异常不得中断探测
        return ""
    for key, value in items:
        if str(key).strip().lower() == name:
            return str(value or "").strip()
    return ""


def _content_type(headers: Any) -> str:
    return _header_value(headers, "content-type").lower()


def _probe_base(target: str) -> str:
    """探针基址：target 去掉查询串/片段与尾斜杠。

    * 目标**无路径**（http://host:port，taskgen 的常态）时，基址 == origin
      —— 这正是"对目标 origin 请求 /version、/info…"的语义；
    * 目标**带路径**（http://host:port/safe）时探针落在该路径下，不把站点根的
      暴露面记到子路径的账上。这一条由既有守卫
      tests/test_engines_core.py::test_container_security_no_false_positive_on_clean
      钉住（该用例把"干净端点"定义为子路径，期望 []）。
    """
    raw = str(target or "").strip()
    if not raw:
        return "http://127.0.0.1"
    if "://" not in raw:
        raw = "http://" + raw
    return raw.split("?")[0].split("#")[0].rstrip("/")


def _json_obj(text: Any) -> Any:
    try:
        return json.loads(str(text or ""))
    except Exception:  # noqa: BLE001 - T15: 非 JSON 正文是最常见情形，不是故障
        return None


def _manifest_scope(text: str, headers: Any) -> str:
    """判定正文是否处于"清单文件上下文"，返回 "yaml" / "json" / ""。

    这是 FP 守卫的第一道闸：不在清单上下文里的正文，一律不许走 RISK_INDICATORS。
    判定顺序刻意固定：

    1. 长度闸：>64KB 不是清单文件（内容过大 => 是页面/日志/转储，不是清单）；
    2. HTML 闸：头部出现 HTML/XML 标记 => 立刻否（必须在 Content-Type 之前判，
       网关把错误页标成 application/json 是常态）；
    3. Content-Type：json / yaml / yml；
    4. 正文形态：以 apiVersion: / kind: 开头，或以 { [ 开头的合法 JSON；
    5. text/plain 兜底（nginx 默认把 .yaml/.json 当 text/plain 发）：短文档里
       行首出现 2 个以上清单键。散文里出现单个 runAsUser: 0 不满足这一条。
    """
    raw = str(text or "")
    if not raw or len(raw) > _MANIFEST_MAX_BYTES:
        return ""
    head = raw.lstrip("\ufeff \t\r\n")[:1024].lower()
    if any(marker in head for marker in _HTML_MARKERS):
        return ""
    ctype = _content_type(headers)
    if "json" in ctype:
        return "json"
    if "yaml" in ctype or "yml" in ctype:
        return "yaml"
    if head.startswith("apiversion:") or head.startswith("kind:"):
        return "yaml"
    if head.startswith("{") or head.startswith("["):
        return "json" if _json_obj(raw) is not None else ""
    keys = {
        key for key in _MANIFEST_KEYS
        if re.search(r"(?m)^\s{0,8}" + re.escape(key) + r"\s*:", raw)
    }
    return "yaml" if len(keys) >= 2 else ""


class ContainerSecurityEngine(BaseEngine):
    """容器/Kubernetes 配置风险检测引擎（暴露面 + 清单上下文双通道）"""

    name = "container_security"
    description = "检测 Docker/Kubernetes 配置风险"

    SENSITIVE_MOUNTS = [
        "/var/run/docker.sock",
        "/",
        "/etc",
        "/root",
        "/home",
        "/proc",
        "/sys",
    ]

    DANGEROUS_CAPS = [
        "CAP_SYS_ADMIN",
        "CAP_NET_RAW",
        "CAP_NET_ADMIN",
        "CAP_SYS_PTRACE",
        "CAP_SYS_MODULE",
        "CAP_DAC_OVERRIDE",
        "CAP_DAC_READ_SEARCH",
        "CAP_SYS_RAWIO",
        "CAP_SYSLOG",
        "CAP_SYS_TIME",
        "CAP_SYS_BOOT",
        "CAP_SYS_TTY_CONFIG",
        "CAP_SYS_CHROOT",
        "CAP_SYS_RESOURCE",
    ]

    # 清单上下文内的风险特征：pattern -> (风险描述, 降级后的 severity)。
    #
    # 与旧实现的差别（缺陷修复点）：
    #   * 这些 pattern 只在 _manifest_scope() 命中后才评估；
    #   * 最高只到 Medium（旧实现一律 High）——"清单里写了特权"离"真的可利用"
    #     还差一次部署，文本推断不该与未授权 API 暴露同级；
    #   * pattern 用 \s* 跨行（YAML 里 key 与 value 天然分行），
    #     且不再用无界 .* （无界通配会跨整篇文档，是新的 FP 源）。
    RISK_INDICATORS: Dict[str, Tuple[str, str]] = {
        r"/var/run/docker\.sock": ("Docker socket 挂载，可逃逸容器", "Medium"),
        r"/proc/self/root": ("根文件系统挂载，可访问宿主机文件", "Medium"),
        r"/etc/kubernetes": ("Kubernetes 配置目录挂载", "Medium"),
        r"/var/lib/kubelet": ("Kubelet 数据目录挂载", "Medium"),
        r"privileged\s*:\s*true": ("特权容器模式启用", "Medium"),
        r"runAsUser\s*:\s*0\b": ("容器以 root 用户运行", "Low"),
        r"readOnlyRootFilesystem\s*:\s*false": ("根文件系统可写", "Low"),
        r"allowPrivilegeEscalation\s*:\s*true": ("允许权限提升", "Medium"),
    }

    # ---- 暴露面探针表 -------------------------------------------------
    PROBE_PATHS: Tuple[str, ...] = (
        "/version",
        "/info",
        "/_ping",
        "/containers/json?all=1",
        "/api",
        "/api/v1",
        "/healthz",
        "/api/v1/namespaces/default/pods",
        "/api/v1/namespaces/kube-system/pods",
        "/pods",
        "/stats/summary",
        "/metrics",
    )

    DOCKER_TYPE = "容器配置风险: Docker Engine API 未授权暴露"
    K8S_TYPE = "容器配置风险: Kubernetes API Server 未授权暴露"
    KUBELET_TYPE = "容器配置风险: kubelet API 未授权暴露"
    ETCD_TYPE = "容器配置风险: etcd 未授权暴露"

    # ================================================================
    # 发射 / 归一
    # ================================================================
    def _finding(
        self,
        url: str,
        type_: str,
        severity: str,
        confidence: str,
        evidence: str,
        evidence_kinds: List[str],
        parameter: str = "",
    ) -> Dict[str, Any]:
        """统一 finding 形状（本引擎所有产出都经此函数，字段集合恒定）。"""
        return {
            "url": url,
            "method": "GET",
            "type": type_,
            "severity": severity,
            "confidence": confidence,
            "evidence": _clip(evidence, _EVIDENCE_SNIPPET * 2),
            "evidence_kinds": list(evidence_kinds),
            "parameter": parameter or "",
        }

    def _draft(
        self, type_: str, severity: str, confidence: str, evidence: str,
        evidence_kinds: List[str],
    ) -> Dict[str, Any]:
        """探针草稿：统一形状在 scan() 里由 _finding() 一次成型。"""
        return {
            "type": type_,
            "severity": severity,
            "confidence": confidence,
            "evidence": evidence,
            "evidence_kinds": list(evidence_kinds),
        }

    async def _unpack(self, resp: Any) -> Tuple[int, str, Any]:
        """把 (async_get 的 tuple) / aiohttp 响应对象归一成 (status, text, headers)。"""
        if resp is None:
            return 0, "", {}
        if isinstance(resp, (tuple, list)):
            status = int(resp[0] or 0)
            body = resp[1] if len(resp) > 1 else ""
            headers = resp[2] if len(resp) > 2 else {}
            if not isinstance(body, str):
                try:
                    body = await body.text()
                except Exception:  # noqa: BLE001 - T15: 正文取值失败按空正文处理
                    body = ""
            return status, str(body or ""), headers or {}
        status = int(getattr(resp, "status", 0) or 0)
        headers = getattr(resp, "headers", {}) or {}
        try:
            body = await resp.text()
        except Exception:  # noqa: BLE001 - T15: 响应体读取失败按空正文处理
            body = str(getattr(resp, "body", "") or "")
        return status, str(body or ""), headers

    # ================================================================
    # check —— 清单文件上下文（FP 守卫）
    # ================================================================
    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """检测单个 URL 的容器清单配置风险（只在清单上下文内判定）。"""
        try:
            status, text, headers = await self._unpack(normal_resp)
        except Exception as exc:  # noqa: BLE001 - T15: 单点异常不得中断主流程
            logger.debug(f"[ContainerSecurity] check 响应解析失败: {exc}")
            return None

        if status and not (200 <= status < 300):
            return None

        scope = _manifest_scope(text, headers)
        if not scope:
            # 不在清单上下文 => 直接不匹配。旧实现在任意 HTML/JS 上 grep
            # runAsUser.*0 / readOnlyRootFilesystem.*false，是典型 FP 源。
            return None

        best: Optional[Tuple[str, str, str]] = None  # (severity, desc, matched)
        for pattern, (desc, severity) in self.RISK_INDICATORS.items():
            try:
                match = re.search(pattern, text, re.IGNORECASE)
            except re.error:
                continue
            if not match:
                continue
            if best is None or _SEVERITY_RANK.get(severity, 9) < _SEVERITY_RANK.get(best[0], 9):
                best = (severity, desc, match.group(0))

        if best is None:
            return None

        severity, desc, matched = best
        evidence = (
            f"清单上下文（{scope}，{len(text)}B 短文档）命中特征 [{_clip(matched, 120)}]：{desc}；"
            f"该判定为文本推断（清单是否已部署未知），故降级为 {severity} —— "
            f"原始片段: {_clip(text)}"
        )
        return self._finding(
            url=url,
            type_=f"容器配置风险: {desc}",
            severity=severity,
            confidence="中",
            evidence=evidence,
            evidence_kinds=["response_body"],
            parameter=param,
        )

    # ================================================================
    # scan —— origin 级暴露面
    # ================================================================
    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """全局扫描容器/云原生暴露面（Docker daemon / K8s API / kubelet / etcd）。"""
        findings: List[Dict] = []
        origin = _probe_base(target)
        seen_keys: set = set()
        seen_types: set = set()

        logger.info(f"🔍 [ContainerSecurity] 扫描容器/云原生暴露面: {origin}")

        for path in self.PROBE_PATHS:
            url = origin + path
            try:
                resp = await async_get(
                    url, session=session, timeout=_PROBE_TIMEOUT, no_retry=True
                )
            except Exception as exc:  # noqa: BLE001 - T15: 单探针异常不得中断其它探针
                logger.debug(f"[ContainerSecurity] 探针请求失败 {path}: {exc}")
                continue

            try:
                status, text, headers = await self._unpack(resp)
            except Exception as exc:  # noqa: BLE001 - T15: 响应形态异常不得中断其它探针
                logger.debug(f"[ContainerSecurity] 响应解析失败 {path}: {exc}")
                continue

            if status in (401, 403):
                # 401/403 是"有鉴权"的正面证据：只留调试线索，绝不产出 finding。
                logger.debug(f"[ContainerSecurity] {path} 返回 {status}，资源受保护，跳过")
                continue
            if not (200 <= status < 300) or not text:
                continue

            try:
                drafts = self._evaluate(path, url, text, headers)
            except Exception as exc:  # noqa: BLE001 - T15: 单探针判定异常不得中断其它探针
                logger.debug(f"[ContainerSecurity] 判定失败 {path}: {exc}")
                continue

            for draft in drafts:
                # 去重：同一 origin 同类暴露只报一条（按 (type, path) 记账，
                # 并额外按 type 兜住同一族的多个探针，如 Docker 的 4 个路径）。
                key = (draft["type"], path)
                if key in seen_keys or draft["type"] in seen_types:
                    continue
                seen_keys.add(key)
                seen_types.add(draft["type"])
                findings.extend([
                    self._finding(
                        url=url,
                        type_=draft["type"],
                        severity=draft["severity"],
                        confidence=draft["confidence"],
                        evidence=draft["evidence"],
                        evidence_kinds=draft["evidence_kinds"],
                        parameter="",
                    )
                ])

        logger.info(f"   ✅ ContainerSecurity 完成，发现 {len(findings)} 个风险")
        return findings

    def _evaluate(self, path: str, url: str, text: str, headers: Any) -> List[Dict]:
        """按探针路径分发到各结构化判定器（同一请求可服务多个判定器，如 /version）。"""
        clean = path.split("?")[0]
        drafts: List[Dict] = []

        if clean == "/version":
            # 同一个 /version 可能同时是 Docker daemon、kube-apiserver 或 etcd —— 三个都试，
            # 各自的结构化信号互不重叠（ApiVersion / major+minor / etcdserver）。
            drafts.extend(self._probe_docker_version(url, text))
            drafts.extend(self._probe_k8s_version(url, text))
            drafts.extend(self._probe_etcd_version(url, text))
        elif clean == "/info":
            drafts.extend(self._probe_docker_info(url, text))
        elif clean == "/_ping":
            drafts.extend(self._probe_docker_ping(url, text, headers))
        elif clean == "/containers/json":
            drafts.extend(self._probe_docker_containers(url, text))
        elif clean in ("/api", "/api/v1"):
            drafts.extend(self._probe_k8s_discovery(url, clean, text))
        elif clean == "/healthz":
            drafts.extend(self._probe_k8s_health(url, text))
        elif clean == "/pods":
            drafts.extend(self._probe_kubelet_pods(url, text))
        elif clean == "/stats/summary":
            drafts.extend(self._probe_kubelet_summary(url, text))
        elif clean == "/metrics":
            drafts.extend(self._probe_kubelet_metrics(url, text))
        elif clean.startswith("/api/v1/namespaces/") and clean.endswith("/pods"):
            drafts.extend(self._probe_k8s_pods(url, text))
        return drafts

    # ---------------------------------------------------------------- Docker
    def _probe_docker_version(self, url: str, text: str) -> List[Dict]:
        """Docker Engine /version：ApiVersion 必须存在，且至少一个 daemon 身份字段。"""
        data = _json_obj(text)
        if not isinstance(data, dict):
            return []
        api_version = data.get("ApiVersion") or data.get("apiVersion")
        identity = (
            data.get("Os") or data.get("Arch") or data.get("GoVersion")
            or data.get("GitCommit") or data.get("KernelVersion")
            or data.get("MinAPIVersion")
        )
        platform = data.get("Platform")
        platform_name = ""
        if isinstance(platform, dict):
            platform_name = str(platform.get("Name") or "")
        elif isinstance(platform, str):
            platform_name = platform
        if not api_version or not (identity or "Docker Engine" in platform_name):
            return []
        return [self._draft(
            self.DOCKER_TYPE, "Critical", "高",
            f"GET {url} 返回 Docker Engine 版本 JSON（ApiVersion={_clip(api_version, 40)}，"
            f"Os={data.get('Os', '?')}，GitCommit={_clip(data.get('GitCommit', '?'), 40)}）"
            f"—— daemon API 无需认证即可读，可直接枚举/控制容器与宿主挂载；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]

    def _probe_docker_info(self, url: str, text: str) -> List[Dict]:
        """Docker Engine /info：Docker Root Dir 或 (Driver + ServerVersion + Containers)。"""
        data = _json_obj(text)
        if not isinstance(data, dict):
            return []
        root_dir = data.get("Docker Root Dir") or data.get("DockerRootDir")
        keys = set(data)
        trio = {"Driver", "ServerVersion", "Containers"} <= keys
        if not root_dir and not trio:
            return []
        return [self._draft(
            self.DOCKER_TYPE, "Critical", "高",
            f"GET {url} 返回 Docker daemon 信息 JSON（Docker Root Dir={_clip(root_dir, 120) or '?'}，"
            f"Containers={data.get('Containers', '?')}，Driver={data.get('Driver', '?')}）"
            f"—— 未授权 daemon 信息泄露（宿主机路径、容器计数、存储驱动）；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]

    def _probe_docker_ping(self, url: str, text: str, headers: Any) -> List[Dict]:
        """/_ping 单独看 OK 太弱（大量健康检查都回 OK）——必须有 daemon 的 API-Version 头。"""
        if str(text or "").strip().upper() != "OK":
            return []
        api_version = _header_value(headers, "api-version")
        if not api_version:
            return []
        return [self._draft(
            self.DOCKER_TYPE, "High", "中",
            f"GET {url} 返回 OK 且响应头 Api-Version={_clip(api_version, 40)}"
            f"—— Docker daemon 存活且未要求认证（弱证据，需 /version 佐证方可判 Critical）；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]

    def _probe_docker_containers(self, url: str, text: str) -> List[Dict]:
        """Docker /containers/json：非空列表且元素含 Id + Image（不是任意 JSON 数组）。"""
        data = _json_obj(text)
        if not isinstance(data, list) or not data:
            return []
        first = data[0]
        if not (isinstance(first, dict) and "Id" in first and "Image" in first):
            return []
        names = first.get("Names")
        return [self._draft(
            self.DOCKER_TYPE, "Critical", "高",
            f"GET {url} 返回 {len(data)} 个容器对象（首个 Id={_clip(first.get('Id'), 24)}，"
            f"Image={_clip(first.get('Image'), 80)}，Names={_clip(names, 80)}）"
            f"—— 未授权容器枚举，可直接读取容器列表/镜像/启动参数；"
            f"原始片段: {_clip(json.dumps(first, ensure_ascii=False))}",
            ["service_banner", "response_body"],
        )]

    # ---------------------------------------------------------------- Kubernetes API
    def _probe_k8s_version(self, url: str, text: str) -> List[Dict]:
        """kube-apiserver /version：major/minor 为数字串，且有 k8s 侧身份字段。"""
        data = _json_obj(text)
        if not isinstance(data, dict):
            return []
        major = data.get("major")
        minor = data.get("minor")
        if not (isinstance(major, str) and isinstance(minor, str) and major.strip().isdigit()):
            return []
        fingerprint = (
            data.get("gitVersion") or data.get("gitCommit")
            or data.get("goVersion") or data.get("platform")
        )
        if not fingerprint:
            return []
        return [self._draft(
            self.K8S_TYPE, "Critical", "高",
            f"GET {url} 返回 kube-apiserver 版本 JSON（major={major}，minor={minor}，"
            f"gitVersion={_clip(data.get('gitVersion', '?'), 40)}）"
            f"—— API Server 暴露且未要求认证，RBAC 缺失时可未授权读写集群；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]

    def _probe_k8s_discovery(self, url: str, clean: str, text: str) -> List[Dict]:
        """/api 要 kind=APIVersions，/api/v1 要 kind=APIResourceList（结构化）。"""
        data = _json_obj(text)
        if not isinstance(data, dict):
            return []
        kind = str(data.get("kind") or "")
        if clean == "/api":
            if kind != "APIVersions" or not isinstance(data.get("versions"), list):
                return []
            detail = f"versions={_clip(data.get('versions'), 120)}"
        else:
            if kind != "APIResourceList" or not isinstance(data.get("resources"), list):
                return []
            detail = (f"{len(data.get('resources') or [])} 个 API 资源"
                      f"（groupVersion={_clip(data.get('groupVersion'), 40)}）")
        return [self._draft(
            self.K8S_TYPE, "High", "高",
            f"GET {url} 返回 K8s 发现文档（kind={kind}，{detail}）"
            f"—— 未授权 API 发现接口可读（进一步枚举集群资源）；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]

    def _probe_k8s_health(self, url: str, text: str) -> List[Dict]:
        """/healthz 纯文本 ok 刻意不作为信号（几乎所有应用都有健康检查）。

        只有返回结构化 JSON 且带 K8s 语义（kind=Status/HealthCheck 或 components 列表）
        才认；这也解释了为什么本引擎在没有其它 K8s 证据时不会因 /healthz 报洞。
        """
        data = _json_obj(text)
        if not isinstance(data, dict):
            return []
        if str(data.get("kind") or "") not in ("Status", "HealthCheck") and "components" not in data:
            return []
        status_field = str(data.get("status") or data.get("message") or "").lower()
        if "ok" not in status_field and not data.get("components"):
            return []
        return [self._draft(
            self.K8S_TYPE, "Medium", "中",
            f"GET {url} 返回 K8s 风格健康 JSON（{_clip(text, 160)}）—— 控制面健康端点暴露；"
            f"原始片段: {_clip(text)}",
            ["response_body"],
        )]

    def _probe_k8s_pods(self, url: str, text: str) -> List[Dict]:
        """pod 列表：JSON 解析成功且 kind == PodList（不看 items 子串）。"""
        data = _json_obj(text)
        if not isinstance(data, dict) or data.get("kind") != "PodList":
            return []
        items = data.get("items")
        if not isinstance(items, list):
            return []
        names = [
            str((pod or {}).get("metadata", {}).get("name") or "?")
            for pod in items[:5] if isinstance(pod, dict)
        ]
        return [self._draft(
            self.K8S_TYPE, "Critical", "高",
            f"GET {url} 返回 kind=PodList（{len(items)} 个 Pod；样例: {_clip(names, 120)}）"
            f"—— 未授权 pod 列表，集群工作负载与镜像/环境变量可被读取；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]

    # ---------------------------------------------------------------- kubelet
    def _probe_kubelet_pods(self, url: str, text: str) -> List[Dict]:
        """kubelet /pods：同样是 kind=PodList，但路径与判定归属 kubelet。"""
        data = _json_obj(text)
        if not isinstance(data, dict) or data.get("kind") != "PodList":
            return []
        items = data.get("items")
        if not isinstance(items, list):
            return []
        return [self._draft(
            self.KUBELET_TYPE, "Critical", "高",
            f"GET {url} 返回 kubelet PodList（{len(items)} 个 Pod）"
            f"—— kubelet 读接口未授权（10250），可进一步读取 pod 规格与 exec 面；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]

    def _probe_kubelet_summary(self, url: str, text: str) -> List[Dict]:
        """kubelet /stats/summary：node + pods 两个结构键，且 node 里有 kubelet 侧字段。"""
        data = _json_obj(text)
        if not isinstance(data, dict):
            return []
        node = data.get("node")
        pods = data.get("pods")
        if not isinstance(node, dict) or not isinstance(pods, list):
            return []
        if not any(key in node for key in ("nodeName", "fs", "startTime", "systemContainers", "runtime")):
            return []
        return [self._draft(
            self.KUBELET_TYPE, "High", "高",
            f"GET {url} 返回 kubelet /stats/summary（node={_clip(node.get('nodeName'), 60)}，"
            f"{len(pods)} 个 pod 统计）—— 未授权资源用量与节点信息泄露；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]

    def _probe_kubelet_metrics(self, url: str, text: str) -> List[Dict]:
        """/metrics：至少 3 行 kubelet_ 前缀指标（单行可能是文档/注释）。"""
        found = re.findall(
            r"(?m)^\s*(#\s*(?:HELP|TYPE)\s+)?(kubelet_[a-zA-Z0-9_]+)\s",
            str(text or ""),
        )
        if len(found) < _KUBELET_METRIC_MIN:
            return []
        samples = [match[1] for match in found[:5]]
        return [self._draft(
            self.KUBELET_TYPE, "High", "中",
            f"GET {url} 返回 Prometheus 指标且含 {len(found)} 行 kubelet_ 指标"
            f"（样例: {_clip(samples, 160)}）—— kubelet 指标端点未授权；"
            f"原始片段: {_clip(text)}",
            ["response_body"],
        )]

    # ---------------------------------------------------------------- etcd
    def _probe_etcd_version(self, url: str, text: str) -> List[Dict]:
        """etcd /version：JSON 里存在 etcdserver 字段。"""
        data = _json_obj(text)
        if not isinstance(data, dict):
            return []
        server = data.get("etcdserver") or data.get("etcdcluster")
        if not server:
            return []
        cluster = _clip(data.get("etcdcluster"), 40)
        return [self._draft(
            self.ETCD_TYPE, "Critical", "高",
            f"GET {url} 返回 etcd 版本 JSON（etcdserver={_clip(server, 40)}"
            + (f"，etcdcluster={cluster}" if cluster else "")
            + f"）—— etcd 客户端 API 未鉴权，集群状态与密钥材料可被直接读写；"
            f"原始片段: {_clip(text)}",
            ["service_banner", "response_body"],
        )]
