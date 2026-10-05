# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 4: 分布式部署模块包。

包含 Redis 后端上下文、Master/Worker 架构、任务队列和故障转移。

协议契约（P2-19 编排端口协议）
------------------------------
Master 与 Worker 之间此前只有**隐式约定**：键名与字段散落在两侧实现里，
任一侧改字段都只能靠"跑一遍集群才发现问题"。这里集中定义信封 schema +
协议版本，供双方 import 校验，把"口头协议"变成"可断言的契约"。

三类信封：
- ``task``     任务信封：Master → Worker（投递 DAG 节点任务）
- ``heartbeat`` 心跳信封：Worker → Master（存活 + 负载）
- ``result``   结果信封：Worker → Master（执行回执）

设计取舍（前向兼容优先）：
- **必填缺失 → 判错**（ok=False，调用方应拒绝/告警）
- **未知字段 → 只告警不判错**（新版加字段时，旧节点不应直接炸）
- 版本不匹配 → 判错并回报双方版本，由调用方决定降级还是拒连

``validate_envelope`` 本模块只做**纯校验**，不含 IO、不抛异常、不阻断流程——是否 reject 由调用方决定。
**但"由调用方决定"不等于"调用方都选择了阻断"**（2026-10-03 安全加固）：
消费侧（``worker.pull_task``）此前只告警不阻断，等于"能连到 Redis 的一方可以投递任意任务"。
因此这里补上两个**可执行的 fail-closed 判据**，由消费侧强制调用：

- :func:`envelope_fatal_errors` —— 把 ``validate_envelope`` 的 errors 拆成**致命/告警**两类
  （``missing:`` / ``version_mismatch:`` / ``envelope_not_dict:`` / ``unknown_envelope_kind:`` 致命，
  ``unknown:`` 仍只是前向兼容告警）；
- :func:`task_scope_violations` —— 任务信封里的目标（``target`` 与 ``params.target/url/domain``）
  是否落在 ``allowed_scope`` 内。**未配置 scope 时恒不越界**（与 ``http_client.url_in_scope``
  同一口径，不凭空收紧默认行为）。

另附任务级 HMAC 签名（:func:`sign_task` / :func:`verify_task_signature`）：
**Redis 本身没有认证，任何能连上它的一方都能 xadd 任务**。配置 ``DISTRIBUTED_TASK_HMAC_KEY``
后投递方签名、消费方验签；**未配置时不静默**——:func:`warn_unsigned_transport` 会打显著告警，
但**不阻断**单机/本机 Redis 的默认分布式用法。
"""

import hashlib
import hmac
import json
import os
from typing import Any, Dict, Tuple

from vulnclaw.core.logger import logger

# 协议版本。破坏性变更（删必填字段/改语义）必须 +1。
PROTOCOL_VERSION = "1.0"

# --- 任务 HMAC 签名（2026-10-03）---
#
# Redis 默认无认证（`redis://localhost:6379/0` 连通即可 xadd）⇒"能连上 Redis 的人"
# 就能往队列里投任务。配置本环境变量后：投递方签名、消费方验签，伪造/篡改即拒。
# **刻意做成"可选"**：单机/本机 Redis 的默认用法不因缺 key 而失败（只打显著告警）。
TASK_HMAC_ENV = "DISTRIBUTED_TASK_HMAC_KEY"
SIGNATURE_FIELD = "signature"

# --- 信封 schema：kind → (必填字段, 可选字段) ---

TASK_REQUIRED = frozenset({"task_id", "type"})
TASK_OPTIONAL = frozenset({
    "params", "context", "ttl", "status",
    "submitted_at", "assigned_to", "assigned_at",
    "requeued_from", "requeued_at", "idempotency_key",
    # 2026-10-03：以下是任务信封实际一直在用的字段，此前被误报成 `unknown:` 告警
    # （不影响判定，但把真告警淹了）。
    "name", "target", "protocol_version", SIGNATURE_FIELD,
})

HEARTBEAT_REQUIRED = frozenset({"worker_id"})
HEARTBEAT_OPTIONAL = frozenset({
    "status", "last_heartbeat", "capabilities",
    "tasks_completed", "tasks_failed", "load",
})

RESULT_REQUIRED = frozenset({"task_id", "status"})
RESULT_OPTIONAL = frozenset({
    "result", "error", "retry_count", "completed_at", "worker_id",
})

_ENVELOPES: Dict[str, Tuple[frozenset, frozenset]] = {
    "task": (TASK_REQUIRED, TASK_OPTIONAL),
    "heartbeat": (HEARTBEAT_REQUIRED, HEARTBEAT_OPTIONAL),
    "result": (RESULT_REQUIRED, RESULT_OPTIONAL),
}

# 终态：进入后不再重试/重投递（故障转移时用于判定是否值得重入队）
TASK_TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled"})


def validate_envelope(
    kind: str,
    data: Any,
    version: str = PROTOCOL_VERSION,
) -> Tuple[bool, list]:
    """校验一个信封是否符合协议。

    纯函数：不抛异常、不做 IO、不修改入参。

    Args:
        kind: 信封类型，``task`` / ``heartbeat`` / ``result``。
        data: 待校验的信封（应为 dict）。
        version: 对端声明的协议版本，用于版本协商。

    Returns:
        ``(ok, errors)``：ok 为 True 表示必填齐备且版本一致；
        errors 为诊断信息列表，其中 ``missing:`` 前缀是致命错误，
        ``unknown:`` 前缀只是前向兼容告警（不计入 ok 判定）。
    """
    if version != PROTOCOL_VERSION:
        return (False, [f"version_mismatch: peer={version} local={PROTOCOL_VERSION}"])

    schema = _ENVELOPES.get(kind)
    if schema is None:
        return (False, [f"unknown_envelope_kind: {kind}"])

    if not isinstance(data, dict):
        return (False, [f"envelope_not_dict: {type(data).__name__}"])

    required, optional = schema
    errors = [f"missing:{f}" for f in sorted(required - set(data))]
    warnings = [f"unknown:{f}" for f in sorted(set(data) - required - optional)]
    return (not errors, errors + warnings)


def is_terminal(status: Any) -> bool:
    """任务状态是否为终态（终态不再重试/重投递）。"""
    return status in TASK_TERMINAL_STATUSES


def envelope_version_ok(version: str) -> bool:
    """对端协议版本是否与本端一致（用于建连时快速拒绝）。"""
    return version == PROTOCOL_VERSION


# ============================================================
# fail-closed 判据（2026-10-03 安全加固）
#
# 此前"是否阻断"完全交给调用方，而 Master/Worker 两侧都选了"只告警"⇒
# 一个能连上 Redis 的第三方可以投递 `{"type":"attack_engine","target":"http://任意主机"}`。
# 下面两个函数把"阻断"变成消费侧**可执行且有测试覆盖**的默认行为。
# ============================================================

#: 前向兼容告警前缀（命中它**不**算致命）
_ADVISORY_ERR_PREFIX = "unknown:"


def envelope_fatal_errors(
    kind: str,
    data: Any,
    version: str = PROTOCOL_VERSION,
) -> list:
    """把 :func:`validate_envelope` 的结果拆成**致命错误**列表（空 = 可放行）。

    致命 = 结构不合法 / 版本不匹配 / 信封类型不对（``missing:`` ``version_mismatch:``
    ``envelope_not_dict:`` ``unknown_envelope_kind:``）；
    ``unknown:`` 前缀是前向兼容告警，**不计入**（新版加字段不该让老节点拒收）。

    纯函数：不抛异常、不做 IO。
    """
    ok, errs = validate_envelope(kind, data, version)
    if ok:
        return []
    return [e for e in errs if not str(e).startswith(_ADVISORY_ERR_PREFIX)]


def _normalize_probe_url(value: Any) -> str:
    """把 ``example.com`` / ``example.com/a`` 补成可解析的 URL（``url_in_scope`` 吃 URL）。"""
    v = str(value or "").strip()
    if not v:
        return ""
    return v if "://" in v else "http://" + v.lstrip("/")


def task_scope_violations(task: Any) -> list:
    """任务信封里携带的目标是否**越界**（不在 ``allowed_scope`` 内）。

    检查 ``target`` 与 ``params`` 里的 ``target`` / ``url`` / ``domain``（执行器真正会
    拿去发请求的字段；``dag/executor.py`` 的节点闸门是同一份口径）。

    - ``allowed_scope`` **未配置**时恒返回 ``[]``（与 ``http_client.url_in_scope`` 一致，
      不凭空收紧单机默认用法）；
    - scope 判定本身抛异常 ⇒ **fail-closed**（返回一条致命错误，而不是静默放行）。
    """
    if not isinstance(task, dict):
        return []
    probes = []
    _t = str(task.get("target") or "").strip()
    if _t:
        probes.append(("target", _t))
    params = task.get("params")
    if isinstance(params, dict):
        for key in ("target", "url", "domain"):
            _v = str(params.get(key) or "").strip()
            if _v:
                probes.append((f"params.{key}", _v))
    if not probes:
        return []

    try:
        from vulnclaw.core.http_client import parse_scope, url_in_scope
        entries = parse_scope()
    except Exception as exc:  # noqa: BLE001 - 判定不可用时必须 fail-closed
        return [f"scope_check_unavailable:{exc}"]

    if not entries:
        return []  # 未配置 scope = 不越界（保持单机默认用法）

    bad = []
    for field, raw in probes:
        try:
            ok = url_in_scope(_normalize_probe_url(raw), entries)
        except Exception:  # noqa: BLE001 - 单条判定失败按越界处理
            ok = False
        if not ok:
            bad.append(f"out_of_scope:{field}={raw}")
    return bad


# ============================================================
# 任务 HMAC 签名（可选；未配置时显式告警但不阻断）
# ============================================================

#: 已经打过"未配置签名 key"告警的组件（避免刷屏）
_UNSIGNED_WARNED: set = set()


def task_hmac_key() -> str:
    """读取任务签名 key（空串 = 未配置）。"""
    return str(os.environ.get(TASK_HMAC_ENV, "") or "").strip()


def _canonical_payload(task: Dict[str, Any]) -> bytes:
    """待签名载荷：去掉 ``signature`` 本身后的**确定性** JSON 字节。"""
    body = {k: v for k, v in task.items() if k != SIGNATURE_FIELD}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, default=str,
    ).encode("utf-8")


def sign_task(task: Dict[str, Any], key: str = "") -> Dict[str, Any]:
    """给任务信封加 ``signature`` 字段（HMAC-SHA256，key 缺省取环境变量）。

    **未配置 key 时原样返回**（不写签名、不报错）⇒ 单机默认用法不受影响。
    """
    key = str(key or "").strip() or task_hmac_key()
    if not key or not isinstance(task, dict):
        return task
    task[SIGNATURE_FIELD] = hmac.new(
        key.encode("utf-8"), _canonical_payload(task), hashlib.sha256
    ).hexdigest()
    return task


def verify_task_signature(task: Any, key: str = "") -> bool:
    """校验任务签名。

    - **未配置 key** ⇒ True（显式的"不做校验"口径，由 :func:`warn_unsigned_transport` 告警）；
    - 配置了 key 但缺签名 / 签名不匹配 ⇒ False（fail-closed）。
    """
    key = str(key or "").strip() or task_hmac_key()
    if not key:
        return True
    if not isinstance(task, dict):
        return False
    got = str(task.get(SIGNATURE_FIELD) or "")
    if not got:
        return False
    expected = hmac.new(
        key.encode("utf-8"), _canonical_payload(task), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, got)


def warn_unsigned_transport(component: str = "worker") -> bool:
    """未配置 ``DISTRIBUTED_TASK_HMAC_KEY`` 时打**显著告警**（每组件只打一次）。

    返回是否已配置 key。刻意**不抛错、不阻断**：本机 localhost Redis 的默认分布式
    用法必须照旧可用（否则等于用安全名义破坏单机体验）。
    """
    if task_hmac_key():
        return True
    if component not in _UNSIGNED_WARNED:
        _UNSIGNED_WARNED.add(component)
        logger.warning(
            f"⚠️ [分布式/{component}] 未配置 {TASK_HMAC_ENV} ⇒ 任务信封**无签名校验**"
            f"（任何能连到本 Redis 的一方都可投递任务，worker 会执行；"
            f"未配 HMAC 时，能连 Redis 的一方可令 worker 扫描**任意目标**——"
            f"即把本扫描器当跳板对外发起扫描，存在被滥用的合规风险）。"
            f"当前仅适用于**可信网络**（本机 localhost / 受控内网）；"
            f"跨网部署请把该环境变量连同 master+worker 一起配好（deploy/k8s 与 helm "
            f"已支持从 Secret 注入），未配置不会导致启动失败。"
        )
    return False


__all__ = [
    "PROTOCOL_VERSION",
    "TASK_REQUIRED",
    "TASK_OPTIONAL",
    "HEARTBEAT_REQUIRED",
    "HEARTBEAT_OPTIONAL",
    "RESULT_REQUIRED",
    "RESULT_OPTIONAL",
    "TASK_TERMINAL_STATUSES",
    "TASK_HMAC_ENV",
    "SIGNATURE_FIELD",
    "validate_envelope",
    "envelope_fatal_errors",
    "task_scope_violations",
    "task_hmac_key",
    "sign_task",
    "verify_task_signature",
    "warn_unsigned_transport",
    "is_terminal",
    "envelope_version_ok",
]
