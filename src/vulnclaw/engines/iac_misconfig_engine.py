# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""IaC / 配置审计引擎（`trivy config` 的引擎外壳，GAP_CLOSURE_PLAN P1-5）。

本文件**不含**任何扫描实现：底层适配器 `TrivyAdapter` 已经把
`trivy config --skip-check-update -q -f json --exit-code 0 <dir>` 这条命令、
严重性映射、CWE 抽取、异常转换全部做完了（见
`src/vulnclaw/code/engines/trivy_adapter.py`）。这里只做三件事：

  ① 把「本地目录样本」这一**引擎契约**声明清楚（`requires_artifact = True`），
     使 `phases_taskgen` 的 URL 兜底池不会拿扫描 URL 喂进来；
  ② 把适配器的标准化条目转成 `BaseEngine`/报告层认识的 finding 形状；
  ③ **让每一条「没扫成」都变成可见的**——这是本文件存在的首要理由。

为什么第 ③ 点值得单独写一个文件
--------------------------------
本项目的核心工程命题是「任何降级/跳过/缺失都必须可见，不能静默」。
IaC 审计最容易被静默掉，因为它有**五种**互不相同的「零产出」原因，而它们在
返回值上**长得一模一样**（都是 `[]`）：

  ① 没给目录          → 生产者漏填 `task["artifact"]`；
  ② 路径不是目录      → 操作者把 `--artifact` 指向了一个单文件或 URL；
  ③ trivy 二进制缺失  → `get_tool_path("trivy")` 为空（适配器 `_get_trivy_path` 硬失败）；
  ④ `ENABLE_SAST=0`   → 能力被关掉（适配器 `scan_report` 早退，**只打 INFO**）；
  ⑤ 扫了 0 个文件     → 目录里没有 trivy 认识的 IaC 类型（适配器会 WARNING，并在
                        `TrivyScanResult.scanned_files` 里如实给 0）。

其中 ①②③④ 仍然只能「WARNING + 返回 `[]`」：调用方看得到日志，但**返回值不可分辨**。
本文件如实保留这一现状，不把它们伪装成覆盖结论。第 ⑤ 类自 2026-11-19 起
**已可从返回值分辨**：适配器 `TrivyAdapter.scan_report()` 回传 `scanned_files`
（= trivy JSON `Results[]` 条目数，口径见适配器 `_coverage_of`），本引擎据此产出
两种 **`type` 与 `severity` 都不同**的覆盖结论：

  · `scanned_files > 0` 且 0 finding ⇒ `iac_scan_clean`（Info）
      evidence：「已扫描 N 个文件，未命中规则」
  · `scanned_files == 0` 且 0 finding ⇒ `iac_scan_empty`（Low）
      evidence：「未扫描到 trivy 可识别的 IaC 文件（Terraform/K8s/Dockerfile 等）」

两者文案 / `type` / `severity` 全不同 ⇒ 报告层不必再猜「这条空结果是扫过还是没扫」。
修复建议（trivy `Misconfigurations[].Resolution`）同理已可得：适配器把它放在与
findings **同序等长的并行列表** `TrivyScanResult.resolutions` 里（不塞进 13 字段契约，
理由见适配器 `_normalize` 的 docstring），本引擎按索引取回并填进 finding 的
`recommendation` / `remediation`（仓库既有口径，见
`engines/exposure_fingerprint_engine.py:181-182`）。**缺失就留空串**：绝不把
`rule_id` 拼一句「请按官方文档修复」冒充 trivy 的建议。

仍然存在的限制（诚实披露，不假装已解决）
----------------------------------------
· ①②③④ 仍然只能「WARNING + 返回 `[]`」：彻底消除需要调度器把「没执行」作为任务
  状态上报，不是本引擎单方面能决定的。
· 适配器 `executed=False`（stdout 空 / 非 JSON / 顶层非对象）同样按「没执行」处理
  （WARNING + `[]`）：它不是「扫了 0 个文件」，所以**不会**被记成 `iac_scan_empty`。
· `Resolution` 是 trivy 检查包自带的英文原文，本引擎**不翻译、不改写、不保证存在**
  （部分规则的 `Resolution` 就是空串，此时 finding 不带 `recommendation`）。
· `hit_count`（原始命中条目数）与归一后 findings 数可能不等（脏条目在归一化时被
  跳过）；覆盖结论只使用 `scanned_files`，不拿 `hit_count` 反推「扫得干不干净」。
"""

from __future__ import annotations

import io
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine

try:  # PyYAML 缺席时 compose 通道退化为最小文本规则（见模块 docstring「compose 原生规则通道」）
    import yaml as _yaml
except Exception:  # noqa: BLE001 - 可选依赖缺席必须降级可见，而不是炸掉整个引擎
    _yaml = None

__all__ = ["IacMisconfigEngine"]

_TRIVY_SEVERITY_TO_REPORT = {
    "ERROR": "High",
    "WARNING": "Medium",
    "INFO": "Low",
}

# ==========================================================================
# compose 原生规则通道（2026-11-24，CORPUS_VULHUB_DEPTH §7 建议②落地）
#
# 背景：trivy 0.74.0 config/fs 两口径均不识别 docker-compose.yml（对照实验见
# docs/reports/CORPUS_VULHUB_DEPTH.md §6），真实语料审计 46 条 FN 中 45 条是
# compose 载体。本通道是引擎的**第二判定源**：解析 compose（优先 PyYAML
# compose 节点树——每个键都带行号；PyYAML 缺席时退化为最小文本规则），按
# CM-0001..CM-0007 规则族产出 finding。规则 id 与评测真值表的 hint 注册
# （scripts/corpus_vulhub_eval.py::_COMPOSE_HINTS_BY_CAT）一一对应，可复核。
# ==========================================================================

_COMPOSE_FILE_NAMES = frozenset({
    "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
})
_COMPOSE_SCAN_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox",
})
_COMPOSE_FILE_CAP = 100  # 单次扫描 compose 文件数上限（触顶打 WARNING，可见降级）

_COMPOSE_YAML_MAP_TAG = "tag:yaml.org,2002:map"
_COMPOSE_YAML_SEQ_TAG = "tag:yaml.org,2002:seq"

_COMPOSE_HOST_NS_KEYS = ("network_mode", "pid", "uts", "ipc")

# 凭据类环境变量（大写比较）：后缀族 + 无后缀短名
_CRED_ENV_SUFFIXES = ("_PASSWORD", "_PASSWD", "_PASS", "_SECRET", "_TOKEN", "_PWD")
_CRED_ENV_EXACT = frozenset({"PASSWORD", "PASSWD", "PASS", "SECRET", "TOKEN", "PWD"})

# 公开弱/默认口令字面值（实验室语料与常见默认值；大小写不敏感）
_WEAK_CRED_VALUES = frozenset({
    "", "root", "toor", "admin", "admin123", "password", "password123", "passw0rd",
    "postgres", "mysql", "mongo", "redis", "oracle", "sa", "guest", "test", "example",
    "default", "changeme", "secret", "123456", "12345678", "123456789", "1234567890",
    "qwerty", "letmein", "abc123", "vulhub", "vulhub_secret",
})

# docker 远程 API 端口：无 TLS 即未授权控制面（CIS Docker Benchmark 口径）
_DANGEROUS_PUBLISH_PORTS = frozenset({2375, 2376, 2377})

# 敏感宿主根路径：挂入即容器逃逸/宿主窜改面（severity 提到 High）
_SENSITIVE_HOST_ROOTS = frozenset({
    "/", "/etc", "/var", "/var/run", "/run", "/proc", "/sys", "/boot", "/lib",
    "/usr", "/root", "/home",
})

_MYSQL_IMAGE_MARKERS = ("mysql", "mariadb")

# 规则注册表：cat → {rule_id, 默认 severity, title, remediation}。
# finding type 沿用引擎既有词汇：iac_misconfig_{rule_id}；remediation 同时写入
# resolution / remediation / recommendation（仓库既有口径）。
_COMPOSE_RULE_REGISTRY: Dict[str, Dict[str, str]] = {
    "compose_privileged": {
        "rule_id": "CM-0001",
        "severity": "High",
        "title": "privileged: true（容器获得宿主内核全部能力，等同宿主 root 面）",
        "remediation": "去掉 privileged: true；确需额外能力改用 cap_add 最小能力集并逐项评审",
    },
    "compose_host_namespace": {
        "rule_id": "CM-0002",
        "severity": "High",
        "title": "与宿主共享命名空间（network_mode/pid/uts/ipc: host）",
        "remediation": "去掉 *: host；network 用 bridge/自定义网络，pid/ipc/uts 保持默认 private",
    },
    "compose_sock_mount": {
        "rule_id": "CM-0003",
        "severity": "High",
        "title": "容器运行时控制 socket（docker.sock 等）挂入容器",
        "remediation": "移除 .sock 挂载；确需 docker-in-docker 用 rootless 方案或受控代理并限权",
    },
    "compose_host_mount": {
        "rule_id": "CM-0004",
        "severity": "Medium",
        "title": "宿主路径 bind mount（部署物/凭据/初始化脚本注入面）",
        "remediation": "改用命名卷；必须 bind 时加 :ro 并收敛宿主路径范围，敏感根目录禁止挂载",
    },
    "compose_weak_env_cred": {
        "rule_id": "CM-0005",
        "severity": "High",
        "title": "弱/默认/硬编码口令进入 compose 环境变量（或已知库镜像缺凭据变量）",
        "remediation": "改用 ${VAR} 从 .env/secret 管理注入；已知数据库镜像显式设置强口令变量",
    },
    "compose_port_published": {
        "rule_id": "CM-0006",
        "severity": "Medium",
        "title": "端口发布到宿主（0.0.0.0 暴露面）",
        "remediation": "仅内部访问用 expose；必须发布时绑定 127.0.0.1 或叠加认证/网络隔离",
    },
    "compose_floating_tag": {
        "rule_id": "CM-0007",
        "severity": "Medium",
        "title": "浮动镜像 tag（latest/缺省/仅大版本，不可复现）",
        "remediation": "固定到完整版本 tag 或 digest",
    },
    "add_remote_url": {
        # 2026-11-25：pro-iac-crosscheck 三方审计确认的唯一规则缺口（couchdb/CVE-2017-12635
        # 的 Dockerfile ADD 远程 URL 取物，Checkov CKV_DOCKER_4 与 KICS "Add Instead of
        # Copy" 双双命中，trivy DS-0005 家族只对本地 ADD 告警）。
        # severity 按真值表口径取 Medium（「构建不可复现」，与 CM-0007 同档）。
        "rule_id": "CM-0008",
        "severity": "Medium",
        "title": "Dockerfile ADD 远程 URL 取物（构建不可复现 + 供应链注入面）",
        "remediation": "把依赖物 vendoring 进仓库后用 COPY 固定来源；必须远程获取时改 RUN curl 并校验 checksum/digest 且钉版本",
    },
}

# compose 规则行：(cat, line, detail, service, severity_override)
_ComposeRule = Tuple[str, int, str, str, Optional[str]]

# PyYAML 缺席时的最小文本规则（best effort：行号=物理行，service 取不到记 ?）
_TEXT_RULE_PRIVILEGED = re.compile(
    r"^\s*privileged\s*:\s*[\"']?(true|yes|on|1)[\"']?\s*(#.*)?$", re.IGNORECASE)
_TEXT_RULE_HOST_NS = re.compile(
    r"^\s*(network_mode|pid|uts|ipc)\s*:\s*[\"']?host[\"']?\s*(#.*)?$", re.IGNORECASE)
_TEXT_RULE_PORT_PUBLISH = re.compile(
    r"^\s*-\s*[\"']?(?:\d{1,3}(?:\.\d{1,3}){3}:)?\d{2,5}:\d{2,5}")
_TEXT_RULE_IMAGE = re.compile(r"^\s*image\s*:\s*[\"']?(\S+?)[\"']?\s*(?:#.*)?$")
_TEXT_RULE_MOUNT = re.compile(
    r"^\s*-\s*[\"']?(?P<host>[^:\"\s]+):(?P<cont>/[^\s\"']+)")
_TEXT_RULE_ENV = re.compile(
    r"^\s*-?\s*([A-Za-z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|PWD)[A-Za-z0-9_]*)"
    r"\s*[:=]\s*(\S.*?)\s*$", re.IGNORECASE)


def _node_scalar(node: Any) -> str:
    """PyYAML compose 节点 → 原始标量字符串（bool/int/str 统一取 value 原文）。"""
    if node is None:
        return ""
    return str(getattr(node, "value", "") or "")


def _node_line(node: Any, fallback: int = 0) -> int:
    """节点 1-based 行号（start_mark.line 是 0-based；拿不到 mark 回退 fallback）。"""
    try:
        line = int(node.start_mark.line) + 1
    except Exception:  # noqa: BLE001 - mark 缺席不阻塞规则产出
        return fallback
    return line if line > 0 else fallback


def _iter_mapping(node: Any) -> List[Tuple[str, Any, Any]]:
    """MappingNode → [(key_str, key_node, value_node), ...]；非 mapping 返回 []。"""
    if node is None or getattr(node, "tag", "") != _COMPOSE_YAML_MAP_TAG:
        return []
    out: List[Tuple[str, Any, Any]] = []
    for pair in node.value or []:
        try:
            k_node, v_node = pair
        except Exception:  # noqa: BLE001 - 结构异常跳过该键，不炸引擎
            continue
        out.append((_node_scalar(k_node), k_node, v_node))
    return out


def _is_cred_env_key(key: str) -> bool:
    """环境变量名是否属于凭据族（PASSWORD/PASSWD/PASS/SECRET/TOKEN/PWD）。"""
    up = str(key or "").strip().upper()
    if not up:
        return False
    return up in _CRED_ENV_EXACT or any(up.endswith(sfx) for sfx in _CRED_ENV_SUFFIXES)


def _is_secret_reference(value: str) -> bool:
    """$VAR / ${VAR} 引用 = 口令走 secret 管理，不算硬编码。"""
    v = str(value or "").strip()
    if not v:
        return False
    return v.startswith("$") or "${" in v


def _is_floating_tag(image: str) -> bool:
    """镜像 tag 是否浮动：无 tag / latest / 仅大版本数字（mysql:5、nginx:1）。"""
    img = str(image or "").strip()
    if not img:
        return False  # build 服务无 image，不判
    seg = img.split("/")[-1]
    if "@" in seg:
        return False  # digest 引用 = 完全固定
    tag = seg.partition(":")[2]
    if not tag or tag.lower() == "latest":
        return True
    return bool(re.fullmatch(r"\d+", tag))


def _is_host_path(host: str) -> bool:
    """bind mount 首段是否宿主路径（区分命名卷）。"""
    h = str(host or "")
    if not h:
        return False
    if h in (".", "..") or h.startswith(("./", "../", "/", "~")):
        return True
    return bool(re.match(r"^[A-Za-z]:[\\/]", h))  # Windows 盘符路径


def _sensitive_mount_root(host_path: str) -> bool:
    """宿主路径是否命中敏感根（/、/etc、/var/run、/proc…）⇒ severity 提到 High。"""
    norm = str(host_path or "").replace("\\", "/").rstrip("/")
    if norm == "":
        norm = "/"
    return norm in _SENSITIVE_HOST_ROOTS


def _has_dangerous_port(spec: str) -> bool:
    """发布说明里是否出现 docker API 端口（2375/2376/2377）。"""
    for num in re.findall(r"\d+", str(spec or "")):
        try:
            if int(num) in _DANGEROUS_PUBLISH_PORTS:
                return True
        except ValueError:  # pragma: no cover - findall 只产数字
            continue
    return False


def _parse_ports_node(node: Any) -> List[Tuple[int, str, bool]]:
    """ports 节点 → [(行, 发布说明, 是否危险端口)]。

    短语法 "- 8080:80" / "- 127.0.0.1:8080:80" / "- 80"（随机宿主端口=仍暴露
    0.0.0.0）与长语法 "- published: 8080" 的映射形态都吃；回环绑定
    （127.0.0.1 / ::1 / localhost）不对宿主网络暴露，不产出。
    """
    out: List[Tuple[int, str, bool]] = []
    if node is None or getattr(node, "tag", "") != _COMPOSE_YAML_SEQ_TAG:
        return out
    loopback = ("127.0.0.1", "::1", "localhost")
    for item in node.value or []:
        line = _node_line(item)
        if getattr(item, "tag", "") == _COMPOSE_YAML_MAP_TAG:
            kv = {k: v for k, _kn, v in _iter_mapping(item)}
            published = _node_scalar(kv.get("published")).strip()
            if not published:
                continue  # 未显式 published = 仅容器内端口
            host_ip = _node_scalar(kv.get("host_ip")).strip()
            if host_ip in loopback:
                continue
            target = _node_scalar(kv.get("target")).strip()
            spec = published + (":" + target if target else "")
            out.append((line, spec, _has_dangerous_port(published)))
            continue
        s = _node_scalar(item).strip()
        if not s:
            continue
        head = s.partition("/")[0]  # 剥 /tcp /udp 后缀解析；evidence 保留原文
        parts = head.split(":")
        if len(parts) == 1:
            out.append((line, s, _has_dangerous_port(head)))
        elif len(parts) == 2:
            out.append((line, s, _has_dangerous_port(parts[0])))
        else:
            if parts[0].strip() in loopback:
                continue  # 回环绑定
            out.append((line, s, _has_dangerous_port(parts[1])))
    return out


def _parse_volumes_node(node: Any) -> List[Tuple[int, str, str]]:
    """volumes 节点 → [(行, 宿主路径, 容器路径)]；命名卷/匿名卷不产出。"""
    out: List[Tuple[int, str, str]] = []
    if node is None or getattr(node, "tag", "") != _COMPOSE_YAML_SEQ_TAG:
        return out
    for item in node.value or []:
        line = _node_line(item)
        if getattr(item, "tag", "") == _COMPOSE_YAML_MAP_TAG:
            kv = {k: v for k, _kn, v in _iter_mapping(item)}
            vtype = _node_scalar(kv.get("type")).strip()
            if vtype and vtype != "bind":
                continue  # named volume / tmpfs：不落宿主路径
            src = _node_scalar(kv.get("source")).strip()
            if src:
                out.append((line, src, _node_scalar(kv.get("target")).strip()))
            continue
        s = _node_scalar(item).strip()
        if not s or ":" not in s:
            continue  # 匿名卷（仅容器路径）
        parts = s.split(":")
        if len(parts) >= 3 and re.fullmatch(r"[A-Za-z]", parts[0]):
            host = parts[0] + ":" + parts[1]  # Windows 盘符路径 C:/x:/y
            container = parts[2]
        else:
            host = parts[0]
            container = parts[1] if len(parts) > 1 else ""
        if _is_host_path(host.strip()):
            out.append((line, host.strip(), container.strip()))
    return out


def _parse_environment_node(node: Any) -> List[Tuple[str, str, int]]:
    """environment 节点 → [(key, value, 行)]；mapping 与 "K=V" 列表两形态都吃。"""
    out: List[Tuple[str, str, int]] = []
    if node is None:
        return out
    if getattr(node, "tag", "") == _COMPOSE_YAML_MAP_TAG:
        for key, k_node, v in _iter_mapping(node):
            out.append((key, _node_scalar(v).strip(), _node_line(k_node)))
        return out
    if getattr(node, "tag", "") == _COMPOSE_YAML_SEQ_TAG:
        for item in node.value or []:
            line = _node_line(item)
            s = _node_scalar(item).strip()
            if "=" not in s:
                continue
            key, _, value = s.partition("=")
            out.append((key.strip(), value.strip(), line))
    return out


def _service_rules(service: str, body: Any, svc_line: int) -> List[_ComposeRule]:
    """单 service 节点 → 规则行列表（端口按 service 聚合一条，挂载/凭据逐条）。"""
    out: List[_ComposeRule] = []
    env_pairs: List[Tuple[str, str, int]] = []
    env_keys: set = set()
    ports: List[Tuple[int, str, bool]] = []
    mounts: List[Tuple[int, str, str]] = []
    image_val = ""
    image_line = 0
    for key, k_node, v in _iter_mapping(body):
        kline = _node_line(k_node)
        if key == "privileged":
            if _node_scalar(v).strip().lower() in ("true", "yes", "on", "1"):
                out.append(("compose_privileged", _node_line(v, kline),
                            "privileged: true（" + service + "）", service, None))
        elif key in _COMPOSE_HOST_NS_KEYS:
            if _node_scalar(v).strip().lower() == "host":
                out.append(("compose_host_namespace", _node_line(v, kline),
                            key + ": host（" + service + "）", service, None))
        elif key == "image":
            image_val = _node_scalar(v).strip()
            image_line = _node_line(v, kline)
        elif key == "ports":
            ports.extend(_parse_ports_node(v))
        elif key == "volumes":
            mounts.extend(_parse_volumes_node(v))
        elif key == "environment":
            for ek, ev, el in _parse_environment_node(v):
                env_keys.add(ek.strip().upper())
                env_pairs.append((ek, ev, el))
    # CM-0007 浮动 tag
    if image_val and _is_floating_tag(image_val):
        out.append(("compose_floating_tag", image_line,
                    "image=" + image_val + " 浮动 tag（" + service + "）", service, None))
    # CM-0006 端口发布（按 service 聚合一条；含 docker API 端口 ⇒ High）
    if ports:
        specs = ", ".join(spec for _l, spec, _d in ports)
        dangerous = any(d for _l, _s, d in ports)
        detail = "ports: " + specs + "（" + service + "）"
        if dangerous:
            detail += "；含 docker API 端口（无 TLS 即未授权控制面）"
        out.append(("compose_port_published", ports[0][0], detail, service,
                    "High" if dangerous else None))
    # CM-0003 / CM-0004 挂载（逐条）
    for line, host, container in mounts:
        low = host.lower()
        if "docker.sock" in low or low.endswith(".sock"):
            out.append(("compose_sock_mount", line,
                        host + " -> " + container + "（运行时控制 socket，" + service + "）",
                        service, None))
        elif _sensitive_mount_root(host):
            out.append(("compose_host_mount", line,
                        host + " -> " + container + "（敏感宿主根路径，" + service + "）",
                        service, "High"))
        else:
            out.append(("compose_host_mount", line,
                        host + " -> " + container + "（宿主 bind mount，" + service + "）",
                        service, None))
    # CM-0005 凭据 env（逐条；$VAR secret 引用不算硬编码）
    for ek, ev, el in env_pairs:
        if not _is_cred_env_key(ek):
            continue
        if _is_secret_reference(ev):
            continue
        v = str(ev).strip()
        if v.lower() in _WEAK_CRED_VALUES:
            shown = v if v else "（空值=镜像默认口令）"
            out.append(("compose_weak_env_cred", el,
                        "env " + ek + "=" + shown + "（弱/默认口令字面值，" + service + "）",
                        service, None))
        else:
            out.append(("compose_weak_env_cred", el,
                        "env " + ek + "=***（硬编码字面值已脱敏，len=" + str(len(v))
                        + "，非 ${VAR} 注入，" + service + "）", service, None))
    # CM-0005 已知库镜像缺凭据变量（MYSQL_ROOT_PASSWORD 未设 = 镜像默认空口令）
    image_seg = image_val.lower().split("/")[-1] if image_val else ""
    if any(mk in image_seg for mk in _MYSQL_IMAGE_MARKERS):
        if "MYSQL_ROOT_PASSWORD" not in env_keys and "MARIADB_ROOT_PASSWORD" not in env_keys:
            out.append(("compose_weak_env_cred", svc_line or image_line,
                        "image=" + image_val
                        + " 未设置 MYSQL_ROOT_PASSWORD/MARIADB_ROOT_PASSWORD"
                        + "（镜像默认空口令，" + service + "）", service, None))
    return out


def _analyze_compose_document(text: str) -> Tuple[List[_ComposeRule], str]:
    """PyYAML compose 节点树分析。返回 (规则行, 解析说明)；说明为空串=成功。"""
    if _yaml is None:  # 双保险：调用方已保证非 None
        return _compose_text_rules(text), ""
    try:
        root = _yaml.compose(io.StringIO(text))
    except Exception as exc:  # noqa: BLE001 - 坏 YAML 必须可见降级而不是炸引擎
        return [], "yaml 解析失败（" + type(exc).__name__ + ": " + str(exc)[:160] + "）"
    if root is None:
        return [], "空文档（无 YAML 节点）"
    if getattr(root, "tag", "") != _COMPOSE_YAML_MAP_TAG:
        return [], "顶层不是 mapping（tag=" + str(getattr(root, "tag", "?")) + "），不按 compose 语义分析"
    services_body = None
    for key, _kn, v in _iter_mapping(root):
        if key == "services":
            services_body = v
            break
    if services_body is None or getattr(services_body, "tag", "") != _COMPOSE_YAML_MAP_TAG:
        return [], ""  # 无 services 键：合法 YAML 但非 compose 语义 ⇒ 无规则、不算失败
    rules: List[_ComposeRule] = []
    for svc_name, svc_node, svc_body in _iter_mapping(services_body):
        if svc_body is None or getattr(svc_body, "tag", "") != _COMPOSE_YAML_MAP_TAG:
            continue  # service 值非 mapping（写坏的结构）跳过，不炸
        rules.extend(_service_rules(str(svc_name or "?"), svc_body, _node_line(svc_node)))
    return rules, ""


def _compose_text_rules(text: str) -> List[_ComposeRule]:
    """PyYAML 缺席时的最小文本规则（best effort：行号=物理行，service 记 ?）。"""
    out: List[_ComposeRule] = []
    images: set = set()
    cred_keys: set = set()
    for idx, raw in enumerate(str(text or "").splitlines(), 1):
        line = raw.rstrip()
        if _TEXT_RULE_PRIVILEGED.match(line):
            out.append(("compose_privileged", idx, "privileged: true（文本规则）", "?", None))
        elif _TEXT_RULE_HOST_NS.match(line):
            key = line.strip().split(":")[0].strip()
            out.append(("compose_host_namespace", idx, key + ": host（文本规则）", "?", None))
        m = _TEXT_RULE_MOUNT.match(line)
        if m:
            host, cont = m.group("host"), m.group("cont")
            if _is_host_path(host):
                if "docker.sock" in host.lower() or host.lower().endswith(".sock"):
                    out.append(("compose_sock_mount", idx,
                                host + " -> " + cont + "（运行时控制 socket，文本规则）", "?", None))
                else:
                    out.append(("compose_host_mount", idx,
                                host + " -> " + cont + "（宿主 bind mount，文本规则）", "?",
                                "High" if _sensitive_mount_root(host) else None))
        if _TEXT_RULE_PORT_PUBLISH.match(line):
            spec = line.strip().lstrip("-").strip().strip("\"'").strip()
            out.append(("compose_port_published", idx, "ports: " + spec + "（文本规则）", "?",
                        "High" if _has_dangerous_port(spec) else None))
        m = _TEXT_RULE_IMAGE.match(line)
        if m:
            img = m.group(1)
            if _is_floating_tag(img):
                out.append(("compose_floating_tag", idx,
                            "image=" + img + " 浮动 tag（文本规则）", "?", None))
            images.add(img.lower())
        m = _TEXT_RULE_ENV.match(line)
        if m and _is_cred_env_key(m.group(1)):
            key, val = m.group(1), m.group(2).strip().strip("\"'")
            cred_keys.add(key.upper())
            if _is_secret_reference(val):
                continue
            if val.lower() in _WEAK_CRED_VALUES:
                out.append(("compose_weak_env_cred", idx,
                            "env " + key + "=" + (val or "（空值）")
                            + "（弱/默认口令字面值，文本规则）", "?", None))
            else:
                out.append(("compose_weak_env_cred", idx,
                            "env " + key + "=***（硬编码字面值已脱敏，文本规则）", "?", None))
    for img in sorted(images):
        if any(mk in img.split("/")[-1] for mk in _MYSQL_IMAGE_MARKERS):
            if "MYSQL_ROOT_PASSWORD" not in cred_keys and "MARIADB_ROOT_PASSWORD" not in cred_keys:
                out.append(("compose_weak_env_cred", 1,
                            "image=" + img + " 未设置 MYSQL_ROOT_PASSWORD（镜像默认空口令，文本规则）",
                            "?", None))
    return out


def _compose_rules_for_file(path: Path) -> Tuple[List[_ComposeRule], str]:
    """单 compose 文件 → (规则行, 解析说明)；说明为空串 = 解析成功。"""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], "compose 文件不可读（" + type(exc).__name__ + ": " + str(exc) + "）"
    if _yaml is not None:
        rules, note = _analyze_compose_document(text)
        if note:
            return [], note
        return rules, ""
    return _compose_text_rules(text), ""  # PyYAML 缺席：最小文本规则兜底


# ==========================================================================
# Dockerfile 原生规则通道（2026-11-25，pro-iac-crosscheck 唯一遗留 FN 补口）
#
# 背景：trivy 0.74.0 的 DS-0005 家族只对**本地** ADD 告警；「ADD https:// 远程取物」
# （构建不可复现 + 供应链注入面，Checkov CKV_DOCKER_4 与 KICS "Add Instead of
# Copy" 双双命中）在本仓规则面恒为 FN（三方审计确认的唯一规则缺口）。本通道是引擎
# 的第三判定源：只认 Dockerfile 的 ADD 指令，任一源为 http(s):// 即命中（CM-0008），
# severity 按真值表口径取 Medium（与 CM-0007「不可复现」同档）。与 trivy 按
# (归一化文件, 行) 合并去重（trivy 优先），trivy 缺席时独立可用。
# ==========================================================================

_DOCKERFILE_FILE_CAP = 100  # 单次扫描 Dockerfile 数上限（触顶打 WARNING，可见降级）

# ADD 指令行（大小写不敏感；JSON 数组形态的源由 token 归一后统一判定）
_DOCKERFILE_ADD_RE = re.compile(r"^\s*ADD\s+(.+?)\s*$", re.IGNORECASE)
# 行首注释行不参与判定
_DOCKERFILE_COMMENT_RE = re.compile(r"^\s*#")
# 远程源判定：http:// / https:// 前缀
_REMOTE_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
# 续行符：物理行以反斜杠结尾 ⇒ ADD 参数跨行（行号取指令首物理行）
_DOCKERFILE_LINE_CONT_RE = re.compile(r"\\$")


def _extract_add_remote_urls(text: str) -> List[Tuple[int, List[str]]]:
    """Dockerfile 文本 → [(行号, 远程 URL 列表), ...]（仅 ADD 指令；续行归一）。

    行号 = ADD 指令首物理行（1-based）。多源 ADD（含 JSON 数组形态
    ADD ["https://a", "/dest"]）聚合为一条：与 compose 通道端口聚合同一口径
    ——一条指令一个检出点。本地源 ADD 不产出（那是 trivy DS-0005 的管辖面）。
    """
    out: List[Tuple[int, List[str]]] = []
    logical = ""       # 正在累积的逻辑行（续行符已剥）
    logical_line = 0   # 逻辑行首物理行号（0 = 无累积）

    def _judge() -> None:
        nonlocal logical, logical_line
        if logical_line and not _DOCKERFILE_COMMENT_RE.match(logical):
            m = _DOCKERFILE_ADD_RE.match(logical)
            if m:
                tokens = re.split(r"[\s\"',\[\]]+", m.group(1))
                remotes = [t for t in tokens if _REMOTE_URL_RE.match(t)]
                if remotes:
                    out.append((logical_line, remotes))
        logical = ""
        logical_line = 0

    for idx, raw in enumerate(str(text or "").splitlines(), 1):
        line = raw.rstrip()
        has_cont = line.endswith("\\")
        content = line[:-1].rstrip() if has_cont else line
        if logical_line:
            logical += " " + content.strip()
        else:
            logical = content
            logical_line = idx
        if has_cont:
            continue  # 续行未完，继续累积
        _judge()
    if logical_line:
        _judge()  # 文件以续行结尾（未闭合）：按已累积内容做最后一次判定
    return out


def _find_dockerfile_files(root: Path) -> List[Path]:
    """root 下找 Dockerfile（os.walk 剪枝噪音目录；文件名 dockerfile* 不分大小写；触顶可见降级）。"""
    found: List[Path] = []
    capped = False
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _COMPOSE_SCAN_SKIP_DIRS]
            for fn in filenames:
                if fn.lower().startswith("dockerfile"):
                    found.append(Path(dirpath) / fn)
                    if len(found) >= _DOCKERFILE_FILE_CAP:
                        capped = True
                        break
            if capped:
                break
    except OSError as exc:
        logger.warning(
            "iac_misconfig: Dockerfile 枚举失败（可见降级，不是「无风险」）: root=%s; error=%s",
            root, exc,
        )
    if capped:
        logger.warning(
            "iac_misconfig: Dockerfile 数达到上限 %d，超出部分本次不扫（可见降级）: root=%s",
            _DOCKERFILE_FILE_CAP, root,
        )
    return sorted(found, key=lambda p: p.as_posix())


def _dockerfile_finding(
    artifact_url: str, relpath: str, line: int, remotes: List[str],
) -> Dict[str, Any]:
    """ADD 远程 URL 规则行 → 引擎既有 finding 形状（type=iac_misconfig_CM-0008）。"""
    meta = _COMPOSE_RULE_REGISTRY["add_remote_url"]
    rule_id = meta["rule_id"]
    loc = relpath + ":" + str(line) if relpath else "(no file)"
    evidence = (
        "message=" + meta["title"] + "; rule_id=" + rule_id + "; source=dockerfile-native; "
        "file=" + relpath + "; line=" + str(line)
        + "; remote_urls=" + "|".join(remotes)
        + "; detail=ADD " + " ".join(remotes) + "（远程取物，构建不可复现）"
    )
    finding = IacMisconfigEngine._finding(
        artifact_url,
        "iac_misconfig_" + rule_id,
        loc,
        evidence,
        meta["severity"],
        rule_id=rule_id,
        misconfig_file=relpath,
        misconfig_line=line,
        resolution=meta["remediation"],
        remediation=meta["remediation"],
        recommendation=meta["remediation"],
        source_channel="dockerfile-native",
    )
    finding["template_id"] = rule_id
    return finding


def _compose_finding(
    artifact_url: str, relpath: str, cat: str, line: int, detail: str,
    service: str, severity: Optional[str] = None,
) -> Dict[str, Any]:
    """compose 规则行 → 引擎既有 finding 形状（type=iac_misconfig_{rule_id}）。"""
    meta = _COMPOSE_RULE_REGISTRY[cat]
    rule_id = meta["rule_id"]
    loc = relpath + ":" + str(line) if relpath else "(no file)"
    evidence = (
        "message=" + meta["title"] + "; rule_id=" + rule_id + "; source=compose-native; "
        "file=" + relpath + "; line=" + str(line) + "; service=" + (service or "?")
        + "; detail=" + detail
    )
    finding = IacMisconfigEngine._finding(
        artifact_url,
        "iac_misconfig_" + rule_id,
        loc,
        evidence,
        severity or meta["severity"],
        rule_id=rule_id,
        misconfig_file=relpath,
        misconfig_line=line,
        resolution=meta["remediation"],
        remediation=meta["remediation"],
        recommendation=meta["remediation"],
        source_channel="compose-native",
    )
    finding["template_id"] = rule_id
    return finding


def _find_compose_files(root: Path) -> List[Path]:
    """root 下找 compose 文件（os.walk 剪枝噪音目录；按路径排序；触顶可见降级）。"""
    found: List[Path] = []
    capped = False
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _COMPOSE_SCAN_SKIP_DIRS]
            for fn in filenames:
                if fn.lower() in _COMPOSE_FILE_NAMES:
                    found.append(Path(dirpath) / fn)
                    if len(found) >= _COMPOSE_FILE_CAP:
                        capped = True
                        break
            if capped:
                break
    except OSError as exc:
        logger.warning(
            "iac_misconfig: compose 文件枚举失败（可见降级，不是「无风险」）: root=%s; error=%s",
            root, exc,
        )
    if capped:
        logger.warning(
            "iac_misconfig: compose 文件数达到上限 %d，超出部分本次不扫（可见降级）: root=%s",
            _COMPOSE_FILE_CAP, root,
        )
    return sorted(found, key=lambda p: p.as_posix())


def _norm_compose_file_key(file_val: Any) -> str:
    """misconfig_file 归一化（跨 Windows/POSIX 路径分隔符与 ./ 前缀）。"""
    return str(file_val or "").replace("\\", "/").lower().lstrip("./")


def _merge_findings(
    trivy_findings: List[Dict[str, Any]],
    compose_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """合并两通道结果：同一 (归一化文件, 行) 已有 trivy finding 时丢弃 compose 侧重复项。

    口径：trivy 优先保留（工具判定 + 自带 Resolution）。trivy 0.74.0 对 compose
    零产出，本去重是前瞻契约（trivy 未来恢复 compose 识别时不双计，见
    CORPUS_VULHUB_DEPTH §7 建议①）。无文件定位的条目（metadata）不参与去重。
    """
    seen: set = set()
    for f in trivy_findings or []:
        if isinstance(f, dict):
            fk = _norm_compose_file_key(f.get("misconfig_file"))
            if fk:
                seen.add((fk, f.get("misconfig_line")))
    out: List[Dict[str, Any]] = list(trivy_findings or [])
    for f in compose_findings or []:
        if not isinstance(f, dict):
            continue
        fk = _norm_compose_file_key(f.get("misconfig_file"))
        if fk and (fk, f.get("misconfig_line")) in seen:
            logger.info(
                "iac_misconfig: compose 通道与 trivy 命中同位 "
                "(file=%s line=%s) ⇒ 保留 trivy 条目，去重 compose 侧",
                f.get("misconfig_file"), f.get("misconfig_line"),
            )
            continue
        out.append(f)
    return out


class IacMisconfigEngine(BaseEngine):
    """对**本地目录**做 IaC / 配置审计（Terraform / K8s manifest / Dockerfile 等）。"""

    name = "iac_misconfig"
    description = (
        "IaC configuration audit via trivy config "
        "(Terraform / Kubernetes manifests / Dockerfile / CloudFormation)"
    )
    requires_artifact = True
    priority_params: List[str] = []
    max_payloads = 0

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs,
    ) -> Optional[Dict]:
        """scan 型引擎：判定面是**文件**不是参数 ⇒ 单参数面无意义，恒返回 None。"""
        return None

    # ==========================================
    # ==========================================
    @staticmethod
    def _finding(
        url: str,
        kind: str,
        parameter: str,
        evidence: str,
        severity: str = "Info",
        **extra: Any,
    ) -> Dict[str, Any]:
        """统一 finding 形状。

        `method="STATIC"` 与 `re_static` / `mobile_static` 同口径：它们不是
        HTTP 交互，不存在 request method；`finding_dedup_key`
        （orchestrator.py:64-82）会把 method 纳入去重键四元组，值填
        `"unknown"` 会让本引擎的每条 finding 在去重阶段各自独立成键。
        """
        finding: Dict[str, Any] = {
            "url": url,
            "method": "STATIC",
            "type": kind,
            "parameter": parameter,
            "severity": severity,
            "confidence": "High",
            "evidence": evidence,
        }
        finding.update(extra)
        return finding

    @staticmethod
    def _report_severity(trivy_severity: str) -> str:
        """适配器归一后的 severity（ERROR/WARNING/INFO）→ 报告层口径。

        **不做静默兜底**：未知取值一律降为 `"Info"` 并**原样保留原值**在
        evidence 里（见 `_to_finding`），这样「适配器出了个新取值」在报告里
        是可见的，而不是被悄悄并进 Low 桶。
        """
        return _TRIVY_SEVERITY_TO_REPORT.get(str(trivy_severity or "").upper(), "Info")

    def _to_finding(
        self, raw: Dict[str, Any], artifact_url: str, resolution: str = ""
    ) -> Dict[str, Any]:
        """适配器的 13 字段标准化条目 → 本引擎的 finding。

        `resolution` 由调用方按索引从 `TrivyScanResult.resolutions` 取回（与 findings
        **同序**），**原样**透传；空串表示 trivy 没给建议 —— 此时不写
        `recommendation` / `remediation` 键，绝不自己拼一句建议。
        """
        rule_id = str(raw.get("rule_id") or "").strip()
        file_path = str(raw.get("file") or "").strip()
        message = str(raw.get("message") or "").strip()
        # One metadata finding with an explanation, not a 'unknown-rule'
        if not rule_id:
            logger.warning(
                "iac_misconfig: trivy 条目缺少规则标识（rule_id 为空）⇒ 以 metadata "
                "形式记录，不冒充某条具体规则: file=%s", file_path or "?",
            )
            return self._finding(
                artifact_url,
                "iac_misconfig_metadata",
                file_path or "(unknown)",
                f"trivy 返回了一条没有规则标识的条目（不是有效规则命中）; "
                f"message={message or '无'}; file={file_path or '未知'}",
                "Info",
            )

        line = raw.get("line") or 0
        severity_raw = str(raw.get("severity") or "")
        severity = self._report_severity(severity_raw)
        location = f"{file_path}:{line}" if file_path else "(no file)"

        evidence_parts = [
            f"rule_id={rule_id}",
            f"trivy_severity={severity_raw or 'UNKNOWN'}",
            f"file={file_path or '未知'}",
            f"line={line}",
        ]
        if raw.get("end_line") and raw.get("end_line") != line:
            evidence_parts.append(f"end_line={raw['end_line']}")
        if raw.get("cwe"):
            evidence_parts.append(f"cwe={raw['cwe']}")
        if raw.get("owasp"):
            evidence_parts.append(f"owasp={raw['owasp']}")
        if raw.get("code_snippet"):
            snippet = " ".join(str(raw["code_snippet"]).split())[:200]
            evidence_parts.append(f"code={snippet}")
        # Resolution 只在**确实拿到**时才进 evidence / 字段：为空就什么都不写。
        # 反例（本仓库底线问题）：拼一句「请按官方文档修复」冒充 trivy 的建议。
        if resolution:
            snippet = " ".join(str(resolution).split())[:200]
            evidence_parts.append(f"resolution={snippet}")

        extras: Dict[str, Any] = {
            "rule_id": rule_id,
            "misconfig_file": file_path,
            "misconfig_line": line,
            "resolution": resolution,
        }
        if resolution:
            # 仓库既有口径：`exposure_fingerprint_engine.py:181-182` 同时写这两个键。
            # 报告层 / 自动修复读 `remediation`（core/report_generator.py:904、
            # core/autofix.py:219）；AI 归因与合规分类读 `recommendation`
            # （core/finding_schema.py:951）。
            extras["remediation"] = resolution
            extras["recommendation"] = resolution

        return self._finding(
            artifact_url,
            f"iac_misconfig_{rule_id}",
            location,
            f"message={message or '（trivy 未提供 message）'}; " + "; ".join(evidence_parts),
            severity,
            **extras,
        )

    @staticmethod
    def _coverage_finding(
        path: Path, artifact_url: str, scanned_files: int,
        trivy_scanned: int = 0, compose_scanned: int = 0,
        dockerfile_scanned: int = 0,
        trivy_note: str = "", compose_notes: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """0 finding 时的**覆盖结论**：区分「扫过且干净」与「一个文件都没扫」。

        两种结论的 `type` / `severity` / evidence 全不同，报告层据此可分辨 ——
        **不允许**合并成一条含糊的 metadata（那等于把「没扫」洗成「扫干净了」）：

          · 合计扫过文件 > 0 ⇒ `iac_scan_clean`（Info）：确实扫了 N 个文件、没命中
            规则；evidence 区分 trivy_scanned / compose_scanned 两通道口径，并把
            trivy 未执行原因 / compose 降级说明原样带出（通道状态可见，不冒充干净）；
          · 合计为 0 ⇒ `iac_scan_empty`（Low）：trivy 认得的 IaC/配置文件一个没有、
            compose 文件也没有 ⇒ 结论为空是**覆盖缺失**而不是「没有风险」，给 Low。
        """
        files = int(scanned_files or 0)
        if files > 0:
            evidence = (
                f"已扫描 {files} 个文件，未命中规则; "
                f"trivy_scanned={int(trivy_scanned or 0)}; "
                f"compose_scanned={int(compose_scanned or 0)}; "
                f"dockerfile_scanned={int(dockerfile_scanned or 0)}"
            )
            if trivy_note:
                evidence += f"; trivy_note={trivy_note}"
            for note in (compose_notes or []):
                evidence += f"; compose_note={note}"
            evidence += f"; path={path}"
            return IacMisconfigEngine._finding(
                artifact_url,
                "iac_scan_clean",
                path.name or path.as_posix(),
                evidence,
                "Info",
            )
        return IacMisconfigEngine._finding(
            artifact_url,
            "iac_scan_empty",
            path.name or path.as_posix(),
            "未扫描到 trivy 可识别的 IaC 文件（Terraform/K8s/Dockerfile 等）; "
            "compose 文件=0; dockerfile 文件=0; "
            f"path={path}",
            "Low",
        )

    # ==========================================
    # ==========================================
    async def scan(self, target: str, session, **kwargs) -> List[Dict[str, Any]]:
        """对 `target` 指向的**本地目录**做 IaC 配置审计。

        Args:
            target: 本地目录路径（调度器保证 `task["target"] == task["artifact"]`）。
            session: 契约要求的形参 —— **本引擎全程不发任何网络请求**，故不使用。

        Returns:
            finding 列表 = compose 原生通道（CM-0001..0007）+ Dockerfile 原生通道
            （CM-0008：ADD 远程 URL；两通道均独立于 trivy）与 trivy 通道
            （iac_misconfig_{DS/AVD-*}）合并去重后的检出；零发现时返回一条可分辨的覆盖
            结论：两通道合计扫过文件 > 0 ⇒ `iac_scan_clean`（Info，扫过且干净，evidence
            区分 trivy_scanned / compose_scanned）；trivy 实跑但 0 文件识别且无 compose
            文件 ⇒ `iac_scan_empty`（Low，覆盖缺失）。trivy 未执行且无 compose 文件时
            返回 `[]` 并打 WARNING（「没执行」不等于「无风险」）；trivy 缺席/失败时
            compose 通道照常产出，trivy 状态写入 WARNING 与覆盖 evidence。
        """
        raw_target = str(target or "").strip()
        if not raw_target:
            logger.warning(
                "iac_misconfig: 未提供样本目录 ⇒ 未执行 IaC 配置审计（不是「无风险」）"
            )
            return []

        path = Path(os.fspath(raw_target)).expanduser()
        # ⚠️ The order of path determination is deliberately consistent with `re_static` / `mobile_static`
        if not path.exists():
            logger.warning(
                "iac_misconfig: 样本路径不存在 ⇒ 未执行 IaC 配置审计（不是「无风险」）: %s",
                path,
            )
            return []
        if not path.is_dir():
            logger.warning(
                "iac_misconfig: 样本路径不是目录（trivy config 需要一个目录，"
                "单文件请直接指向其所在目录）⇒ 未执行 IaC 配置审计（不是「无风险」）: %s",
                path,
            )
            return []

        artifact_url = f"artifact://iac/{path.name or path.as_posix()}"

        if not _sast_enabled():
            logger.warning(
                "iac_misconfig: 未执行（ENABLE_SAST=0，配置审计能力已关闭）"
                "⇒ 本次没有任何 IaC 文件被检查（不是「无风险」）: %s",
                path,
            )
            return []

        # ---- compose 原生规则通道（2026-11-24，CM-0001..0007）----
        # 与 trivy **完全独立**：trivy 缺席/失败/不识别 compose 都不影响本通道产出。
        (compose_findings, compose_parsed, compose_found,
         compose_notes) = self._scan_compose_files(path, artifact_url)

        # ---- Dockerfile 原生规则通道（2026-11-25，CM-0008：ADD 远程 URL）----
        # 与 trivy / compose 通道均独立：trivy DS-0005 家族只对本地 ADD 告警，
        # 远程取物变体（Checkov CKV_DOCKER_4 / KICS "Add Instead of Copy" 双命中）
        # 此前恒为 FN，本通道补口（pro-iac-crosscheck 三方审计唯一规则缺口）。
        (dockerfile_findings, dockerfile_parsed, dockerfile_found,
         dockerfile_notes) = self._scan_dockerfile_files(path, artifact_url)

        # ---- trivy 通道（既有语义：每个「没执行」都必须可见；不再因 trivy 失败吞掉 compose 产出）----
        trivy_findings: List[Dict[str, Any]] = []
        trivy_scanned = 0
        trivy_executed = False
        trivy_note = ""
        try:
            from vulnclaw.core.utils import get_tool_path
        except Exception as exc:  # noqa: BLE001 - Unavailable dependencies must be a visible failure
            trivy_note = f"vulnclaw.core.utils 导入失败: {exc}"
        else:
            trivy_bin = get_tool_path("trivy")
            if not trivy_bin:
                trivy_note = "trivy 未安装（get_tool_path('trivy') 为空）"
            else:
                try:
                    from vulnclaw.code.engines.trivy_adapter import TrivyAdapter
                except Exception as exc:  # noqa: BLE001 - Missing adapter = missing capability, must be visible
                    trivy_note = f"TrivyAdapter 导入失败: {exc}"
                else:
                    try:
                        adapter = TrivyAdapter(timeout=_trivy_timeout())
                        report = await adapter.scan_report(str(path))
                    except Exception as exc:  # noqa: BLE001 - Adapter may raise RuntimeError/TimeoutError/ValueError
                        trivy_note = f"IaC 配置审计执行失败: {exc}"
                    else:
                        if not report.executed:
                            trivy_note = (
                                "trivy 未产出可解析结果（executed=False）"
                                f"; note={report.note or '未说明'}"
                            )
                        else:
                            trivy_executed = True
                            trivy_scanned = int(report.scanned_files or 0)
                            resolutions = report.resolutions or []
                            # 索引对齐：适配器在同一次遍历里生成 findings 与 resolutions（同序等长）。
                            trivy_findings = [
                                self._to_finding(
                                    item,
                                    artifact_url,
                                    resolutions[index] if index < len(resolutions) else "",
                                )
                                for index, item in enumerate(report.findings or [])
                                if isinstance(item, dict)
                            ]
        if trivy_note:
            logger.warning(
                "iac_misconfig: trivy 通道未执行（compose 原生通道不受影响，不是「无风险」）: "
                "path=%s; reason=%s; compose_files=%d; compose_findings=%d",
                path,
                trivy_note,
                compose_found,
                len(compose_findings),
            )

        # ---- 合并去重（同一文件同一行不双计，trivy 优先保留）+ 出处标注 ----
        # trivy finding ⇒ judged_by="tool:trivy"（工具背书，见 tool_triage 口径）；
        # compose finding ⇒ judged_by="builtin:iac_misconfig"（自研判据，不冒充工具背书）。
        from vulnclaw.core.tool_triage import mark_builtin, mark_tool

        merged = _merge_findings(trivy_findings, compose_findings + dockerfile_findings)
        for _f in merged:
            if not isinstance(_f, dict):
                continue
            if _f.get("source_channel") in ("compose-native", "dockerfile-native"):
                mark_builtin(_f, self.name)
            else:
                _rid = str(_f.get("rule_id") or "").strip()
                mark_tool(_f, "trivy", template_id=_rid)

        if merged:
            return merged

        # ---- 覆盖结论（0 finding 才给；compose / trivy 两通道口径都进 evidence）----
        total_scanned = trivy_scanned + compose_parsed + dockerfile_parsed
        if total_scanned > 0:
            cov = self._coverage_finding(
                path, artifact_url, total_scanned,
                trivy_scanned=trivy_scanned, compose_scanned=compose_parsed,
                dockerfile_scanned=dockerfile_parsed,
                trivy_note=trivy_note, compose_notes=compose_notes + dockerfile_notes,
            )
            mark_builtin(cov, self.name)
            return [cov]
        if trivy_executed:
            # trivy 真跑了但 0 文件识别、且没有任何 compose 文件 ⇒ 覆盖缺失（Low）。
            cov = self._coverage_finding(path, artifact_url, 0)
            mark_builtin(cov, self.name)
            return [cov]
        # trivy 没执行 + 没有任何 compose 文件 ⇒ 与 ①②③④ 一样只能「WARNING + []」：
        # 「没执行」不许被洗成「扫了 0 个文件」（原语义保留，见模块 docstring）。
        return []

    # ==========================================
    # compose 原生规则通道（2026-11-24，CORPUS_VULHUB_DEPTH §7 建议②落地）
    # ==========================================
    def _scan_compose_files(
        self, path: Path, artifact_url: str,
    ) -> Tuple[List[Dict[str, Any]], int, int, List[str]]:
        """compose 原生规则通道：返回 (findings, 解析成功文件数, 发现文件数, 降级说明)。

        · 文件发现：os.walk 剪枝 + 文件名白名单 + 数量封顶（触顶 WARNING）；
        · 解析：PyYAML compose 节点树（带行号）；解析失败/不可读以 metadata finding
          可见降级，绝不静默；PyYAML 缺席时退化为最小文本规则（best effort）；
        · 规则：CM-0001..0007（见 _COMPOSE_RULE_REGISTRY），产出走引擎既有 finding
          形状（type=iac_misconfig_{rule_id}）。
        """
        notes: List[str] = []
        files = _find_compose_files(path)
        if not files:
            return [], 0, 0, notes
        out: List[Dict[str, Any]] = []
        parsed_ok = 0
        for p in files:
            try:
                relpath = p.relative_to(path).as_posix()
            except ValueError:
                relpath = p.as_posix()
            rules, note = _compose_rules_for_file(p)
            if note:
                notes.append(relpath + ": " + note)
                out.append(IacMisconfigEngine._finding(
                    artifact_url,
                    "iac_misconfig_metadata",
                    relpath,
                    "compose 文件未能按规则分析（可见降级，不是「无风险」）: "
                    + note + "; file=" + relpath,
                    "Info",
                ))
                continue
            parsed_ok += 1
            for cat, line, detail, service, sev_override in rules:
                out.append(_compose_finding(
                    artifact_url, relpath, cat, line, detail, service, sev_override,
                ))
        if _yaml is None:
            notes.append("PyYAML 缺席：compose 通道按最小文本规则运行（best effort）")
        return out, parsed_ok, len(files), notes

    # ==========================================
    # Dockerfile 原生规则通道（2026-11-25，CM-0008：ADD 远程 URL）
    # ==========================================
    def _scan_dockerfile_files(
        self, path: Path, artifact_url: str,
    ) -> Tuple[List[Dict[str, Any]], int, int, List[str]]:
        """Dockerfile 原生规则通道：返回 (findings, 解析成功文件数, 发现文件数, 降级说明)。

        · 文件发现：os.walk 剪枝 + 文件名白名单（dockerfile* 不分大小写）+ 数量封顶；
        · 规则：CM-0008（ADD 任一源为 http(s):// 即命中，行号=指令首物理行）；
        · 产出走引擎既有 finding 形状（type=iac_misconfig_CM-0008）；不可读文件以
          metadata finding 可见降级，绝不静默。
        """
        notes: List[str] = []
        files = _find_dockerfile_files(path)
        if not files:
            return [], 0, 0, notes
        out: List[Dict[str, Any]] = []
        parsed_ok = 0
        for p in files:
            try:
                relpath = p.relative_to(path).as_posix()
            except ValueError:
                relpath = p.as_posix()
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                notes.append(relpath + ": Dockerfile 不可读（"
                             + type(exc).__name__ + ": " + str(exc) + "）")
                out.append(IacMisconfigEngine._finding(
                    artifact_url,
                    "iac_misconfig_metadata",
                    relpath,
                    "Dockerfile 未能按规则分析（可见降级，不是「无风险」）: 不可读（"
                    + type(exc).__name__ + ": " + str(exc) + "）; file=" + relpath,
                    "Info",
                ))
                continue
            parsed_ok += 1
            for line, remotes in _extract_add_remote_urls(text):
                out.append(_dockerfile_finding(artifact_url, relpath, line, remotes))
        return out, parsed_ok, len(files), notes


def _sast_enabled() -> bool:
    """读 `ENABLE_SAST`。

    刻意**不用** `getattr(settings, "enable_sast", True)` 兜底：该字段已在
    `config/settings.py` 显式声明（alias `ENABLE_SAST`），走显式属性才能让
    「字段被误删/改名」当场炸出来；getattr 兜底会把真实缺陷变成静默无效
    （`tests/test_core_imports.py::TestNoNewGetattrSettingsFallback` 钉这条）。
    """
    from vulnclaw.core.settings import settings

    return bool(settings.enable_sast)


def _trivy_timeout() -> int:
    """trivy 扫描超时（秒）。

    用 300s：与既有两处调用点同口径（`runners/code_audit_runner.py:459`
    `TrivyAdapter(timeout=300)`、适配器自身 `__init__` 默认值 300）。
    """
    return 300
