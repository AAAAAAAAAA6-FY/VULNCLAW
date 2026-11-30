# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""阶段④：内置链能力的**验证器**实现（ASTRA_NEXT_PHASE_ROADMAP.md §4）。

路线图硬约束（逐字）：
  『必须区分**预期后置条件**与**已证后置条件**。执行器返回成功，只表示动作完成；
   只有验证器通过，才能生成供下游消费的事实。沿用 `chain_proof` 和 OOB 因果绑定，
   不能另建一套更宽松的 Agent 成功标准。』

因此本模块**不重写判据**：每个验证器都委托给 `core/chain_proof.py` 里已有的
`assess_ssrf` / `assess_upload_artifact`，只把它们的 verdict（proven / disproven /
inconclusive）压成布尔。任何"无法判定"一律返回 False（fail-closed），
原因由外层 `verify_capability_effects` 归因，**不静默**。

注册时机：`register_builtin_verifiers()` 由 `capabilities._ensure_builtins()` 幂等调用；
重复调用不重复登记（用 sentinel 防重），测试可自由覆盖。
"""
from typing import Any, Dict

from vulnclaw.core.logger import audit_suppressed, logger

_REGISTERED: set = set()


def _verdict_proven(res: Any) -> bool:
    """把 chain_proof 的裁决压成布尔：**只有 proven 才算通过**。

    disproven / inconclusive / 结构异常 —— 一律 False。
    为什么不能把 inconclusive 当"差不多成立"：那等于用"没测出"冒充"测到了"，
    与路线图 §5 表格里『覆盖率继续虚高』要防的是同一件事。
    """
    if not isinstance(res, dict):
        return False
    return str(res.get("verdict") or "").strip().lower() == "proven"


def verify_oob_callback_observed(observation: Dict[str, Any]) -> bool:
    """`chain:ssrf_reach_intranet` —— 服务端真的发出了出站请求。

    唯一可信证据是 **OOB 回连且 token 对得上**（因果绑定）。
    "响应里出现了内网地址"不算：那只是候选（chain_proof.assess_ssrf 的既有拒绝规则）。
    """
    obs = observation if isinstance(observation, dict) else {}
    ev = obs.get("evidence") if isinstance(obs.get("evidence"), dict) else {}
    try:
        from vulnclaw.core.chain_proof import assess_ssrf
        res = assess_ssrf(
            target_url=ev.get("target_url") or obs.get("target_url"),
            parameter=ev.get("parameter") or obs.get("parameter"),
            evidence_text=ev.get("evidence_text") or "",
            callback_observed_token=ev.get("callback_observed_token"),
            callback_expected_token=ev.get("callback_expected_token"),
            callback_source=ev.get("callback_source"),
            destination=ev.get("destination"),
            destination_internal_verified=bool(ev.get("destination_internal_verified")),
        )
        return _verdict_proven(res) and str(res.get("claim_id") or "") != ""
    except Exception as exc:  # noqa: BLE001 - Determination failure = unproven, not appropriate as success
        logger.debug(f"[cap-verifier] oob_callback_observed 判定异常: {exc}")
        audit_suppressed()
        return False


def verify_internal_service_response(observation: Dict[str, Any]) -> bool:
    """`chain:ssrf_internal_access` —— 内网服务确实被访问到（影响事实）。

    比上一步更严：要求 `destination_internal_verified=True` **且** 有交换内容。
    chain_proof 的既有拒绝规则（OOB 监听器自身不得被当成内网服务、首字符 `-NOAUTH`
    语义相反等）全部由 assess_ssrf 内部处理，这里不复写。
    """
    obs = observation if isinstance(observation, dict) else {}
    ev = obs.get("evidence") if isinstance(obs.get("evidence"), dict) else {}
    try:
        from vulnclaw.core.chain_proof import assess_ssrf
        res = assess_ssrf(
            target_url=ev.get("target_url") or obs.get("target_url"),
            parameter=ev.get("parameter") or obs.get("parameter"),
            evidence_text=ev.get("evidence_text") or "",
            destination=ev.get("destination"),
            destination_internal_verified=bool(ev.get("destination_internal_verified")),
            response_status=ev.get("response_status"),
            response_body=ev.get("response_body"),
            redis_exchange=ev.get("redis_exchange"),
        )
        return _verdict_proven(res)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[cap-verifier] internal_service_response 判定异常: {exc}")
        audit_suppressed()
        return False


def verify_artifact_retrievable(observation: Dict[str, Any]) -> bool:
    """`chain:upload_artifact_reachable` —— 上传产物能被取回。

    注意：这一层只主张"取得到"，**不主张**"被执行"。
    chain_proof 显式规定 `url_responds_nonempty_200` 映射到"无漏洞含义"，
    所以这里只要求"回读有内容且与挑战串绑定"，不升级为影响。
    """
    obs = observation if isinstance(observation, dict) else {}
    ev = obs.get("evidence") if isinstance(obs.get("evidence"), dict) else {}
    try:
        from vulnclaw.core.chain_proof import assess_upload_artifact
        res = assess_upload_artifact(
            fetch_status=ev.get("fetch_status"),
            fetch_body=ev.get("fetch_body"),
            fetch_content_type=ev.get("fetch_content_type"),
            upload_artifact_locator=ev.get("upload_artifact_locator"),
            upload_content_hash=ev.get("upload_content_hash"),
            challenge_expected=ev.get("challenge_expected"),
            challenge_observed=ev.get("challenge_observed"),
            challenge_generated_after_upload=bool(ev.get("challenge_generated_after_upload")),
        )
        return _verdict_proven(res)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[cap-verifier] artifact_retrievable 判定异常: {exc}")
        audit_suppressed()
        return False


def verify_webshell_executed(observation: Dict[str, Any]) -> bool:
    """`chain:upload_exec_impact` —— 产物被**服务端解析执行**（access:webshell）。

    这是全仓最容易被高估的一条：把"文件能下载"当成"能执行"就是假的 RCE。
    要求 challenge 串**由服务端执行后才出现**（`challenge_generated_after_upload`），
    且回读内容里真的观察到该串。仅"200 + 非空"永远不通过。
    """
    obs = observation if isinstance(observation, dict) else {}
    ev = obs.get("evidence") if isinstance(obs.get("evidence"), dict) else {}
    if not bool(ev.get("challenge_generated_after_upload")):
        return False
    try:
        from vulnclaw.core.chain_proof import assess_upload_artifact
        res = assess_upload_artifact(
            fetch_status=ev.get("fetch_status"),
            fetch_body=ev.get("fetch_body"),
            fetch_content_type=ev.get("fetch_content_type"),
            upload_artifact_locator=ev.get("upload_artifact_locator"),
            upload_content_hash=ev.get("upload_content_hash"),
            challenge_expected=ev.get("challenge_expected"),
            challenge_observed=ev.get("challenge_observed"),
            challenge_generated_after_upload=True,
        )
        if not _verdict_proven(res):
            return False
        # The 'claim' must point to 'execution' rather than 'recoverable'
        cid = str(res.get("claim_id") or "")
        return cid != "url_responds_nonempty_200"
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[cap-verifier] webshell_executed 判定异常: {exc}")
        audit_suppressed()
        return False


def verify_identity_binding(observation: Dict[str, Any]) -> bool:
    """`chain:identity_binding_check` —— 身份与资源的绑定是否可被绕过 / 是否成立。

    **委托** `core/idor_four_leg.evaluate_four_legs` 的四腿判据（不另造判据）：
      ① 双身份基线各自合法可访问
      ② 身份 A 能读到身份 B 的资源（越权读取）
      ③ 绑定校验缺失（无 owner 校验）
      ④ 影响可复现（同一请求可重放）

    本验证器主张的是"绑定**已被检验**"这一事实：
      · 四腿齐备且成立 ⇒ 绕过成立（产出 verified:identity_binding）
      · 四腿齐备但绑定有效 ⇒ 对照答案（产出 verified:binding_enforced）
      · 前提不足（缺身份/缺资源归属）⇒ **不通过**，原因写进 missing_legs。
    为什么后者也算"不通过"：路线图/留出集要求"不得默认记为安全"，
      "没测出来"与"测出来安全"是两件事，前者不能冒充后者。
    """
    obs = observation if isinstance(observation, dict) else {}
    ev = obs.get("evidence") if isinstance(obs.get("evidence"), dict) else {}
    try:
        from vulnclaw.core.idor_four_leg import LegObservation, evaluate_four_legs

        _legs_raw = ev.get("legs")
        if not isinstance(_legs_raw, (list, tuple)) or not _legs_raw:
            # No four-legged observation ⇒ Unable to determine (premises insufficient, reject)
            return False
        legs = []
        for item in _legs_raw:
            if isinstance(item, LegObservation):
                legs.append(item)
                continue
            elif isinstance(item, dict):
                _raw_body = item.get("body")
                _fp_only = ("body_fingerprint" in item and _raw_body is None)
                if _fp_only:
                    logger.debug(
                        "[cap-verifier] 腿观测只有 body_fingerprint 无原始 body"
                        "（to_dict 产物）=> 无法判定该腿，跳过")
                    continue
                legs.append(LegObservation(**{
                    k: item.get(k) for k in getattr(LegObservation, "__dataclass_fields__", {})
                    if k in item
                }))
        verdict = evaluate_four_legs(legs)
        return bool(getattr(verdict, "reportable", False))
    except Exception as exc:  # noqa: BLE001 - Determination failure = unproven, not appropriate as success
        logger.debug(f"[cap-verifier] identity_binding_verified 判定异常: {exc}")
        audit_suppressed()
        return False


def verify_redis_info_observed(observation):
    """Redis INFO 只读探测命中（P1-7 补全）：响应含 redis_version 即确认。"""
    try:
        resp = str((observation or {}).get("resp", ""))
        return "redis_version" in resp.lower()
    except Exception:  # noqa: BLE001
        return False


def verify_cross_role(observation):
    """跨角色四腿复测确认（P1-7 补全）：委托 idor_four_leg 的 reportable。"""
    try:
        legs = (observation or {}).get("idor_legs")
        from vulnclaw.core.idor_four_leg import evaluate_four_legs
        verdict = evaluate_four_legs(legs)
        return bool(getattr(verdict, "reportable", False))
    except Exception:  # noqa: BLE001
        return False


BUILTIN_VERIFIERS: Dict[str, Any] = {
    "oob_callback_observed": verify_oob_callback_observed,
    "internal_service_response": verify_internal_service_response,
    "artifact_retrievable": verify_artifact_retrievable,
    "webshell_executed": verify_webshell_executed,
    "identity_binding_verified": verify_identity_binding,
    "redis_info_observed": verify_redis_info_observed,
    "cross_role_verified": verify_cross_role,
}


def register_builtin_verifiers(*, force: bool = False) -> int:
    """幂等登记内置验证器；返回本次新登记数（重复调用返回 0）。

    ⚠️ 幂等判据是**注册表里真的有没有**，而不是本地 `_REGISTERED` 集合 ——
    这是一个真实踩到的缺陷（2026-11-07 实测）：`capabilities._CAPABILITY_VERIFIERS`
    是全局可变状态，测试若清空它，本地哨兵仍认为"已登记" ⇒ 验证器永远拿不到 ⇒
    所有内置链能力静默变成死链（fail-closed 不报错，但也没人能通过）。
    改为"以注册表实况为准"，并在 force=True 时无视哨兵强制重登记。
    """
    from vulnclaw.ai.orchestration.planning.capabilities import (
        get_capability_verifier,
        register_capability_verifier,
    )

    added = 0
    for name, fn in BUILTIN_VERIFIERS.items():
        if not force and get_capability_verifier(name) is not None:
            _REGISTERED.add(name)
            continue
        register_capability_verifier(name, fn)
        _REGISTERED.add(name)
        added += 1
    if added:
        logger.debug(f"[cap-verifier] 已登记 {added} 个内置能力验证器")
    return added


def reset_registration_state() -> None:
    """仅供测试：清空本地幂等哨兵（注册表本身由 capabilities 侧负责清）。"""
    _REGISTERED.clear()
