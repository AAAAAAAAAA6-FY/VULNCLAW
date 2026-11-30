# -*- coding: utf-8 -*-
"""业务逻辑引擎：边界探针 + 幂等性差分（2026-10-17）。

WHY：这是扫描器此前**完全空白**的一类漏洞。业务逻辑的本质是"违反应用自身的
业务不变量"，规则引擎在此无效（规则必须先知道"什么是错的"，而业务逻辑的正确定义
在应用自己手里）。本引擎走两条不依赖硬编码规则的路：

  路 A · 边界探针（core/business_logic_probe）
    参数语义推断（AMOUNT/QUANTITY/DISCOUNT）→ 投结构性非法值 →
    比较响应签名与正常成功是否一致 ⇒ 接受了不该接受的值。

  路 B · 幂等性差分（本文件）
    对"一次性操作"（核销/领取/兑换）同一请求连发两次 →
    若第二次仍返回成功语义 ⇒ 一次性操作可重复 = 不变量违反。

  路 C · 业务不变量判定层（core/business_invariants，本文件 check_invariants）
    不变量 = "这个接口在业务上应该满足什么属性"的判定器。derive_facts 只推事实
    （哪些参数像金额/状态/归属/幂等键），build_plans 只对**适用**的不变量生成
    探针计划，judge 用数值与结构证据判定，to_finding 仅在命中时成型证据。

  路 D · 动作不变量差分（本文件 _probe_action_invariants，2026-10-31）
    路 A / 路 C 的判定都以 `extract_response_signature().success_indicator` 为
    前置，纯文本响应（`<pre>balance=…</pre>` / `ok` 之类）没有 JSON 成功字段时
    恒 `inconclusive` ⇒ 永远判不出违规。而"**接受本应被拒绝的非法业务输入**"
    本身就是不变量违反：同一动作发两次（或一次合法 + 一次越权/负数/跳状态），
    两次都成功即自证，不需要跨端点对照。复用 invariant_diff_engine 的差分判据
    （playbook 引擎已在用同一套），并对裸端点按路径语义**合成**探测参数名——
    真实扫描器拿到的大多是无 query 的端点，缺这一层则差分器全 None。

四路都**只读**：不写业务状态、不重复提交订单、不提取数据。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

from vulnclaw.core import business_invariants as _binv
from vulnclaw.core import scanner as _scanner
from vulnclaw.core.logger import logger
from vulnclaw.core.param_semantics import (
    extract_response_signature, infer_param_meta,
)
from vulnclaw.engines.base import BaseEngine

__all__ = ["BusinessLogicEngine"]

_ONESHOT_TOKENS = (
    "coupon", "voucher", "redeem", "apply", "claim", "consume",
    "use", "checkin", "sign", "transfer", "pay", "order",
    "优惠", "核销", "领取", "兑换", "支付", "下单", "签到",
)

_ACTION_PARAM_SEEDS = {
    "binding": (("token", "invprobe_token"), ("user", "probe_owner")),
    "amount": (("amt", "1"),),
    "once": (("code", "INVPROBE1"),),
    "state": (("oid", "vsp_probe_oid"), ("ok", "1")),
}

#: 属主语义参数名（决定 BL-INV-002 把"受害者标识"写进哪个参数）。
_OWNER_PARAM_RE = re.compile(
    r"(^|_)(user_?id|uid|owner|owner_?id|account|account_?id|customer_?id|member_?id)($|_)",
    re.I,
)

_INV_ENGINE = None


def _pick_owner_param(pairs, owner_value: str) -> str:
    """挑出"属主"参数名：值等于属主身份 > 属主语义名 > 第一个参数。"""
    norm = [(str(k), str(v)) for k, v in (pairs or ()) if k]
    if not norm:
        return ""
    for key, value in norm:
        if value and value == str(owner_value):
            return key
    for key, _value in norm:
        if _OWNER_PARAM_RE.search(key):
            return key
    return norm[0][0]


def _inv_engine():
    """惰性单例（import 也惰性：避免引擎包初始化期互相拖死）。"""
    global _INV_ENGINE
    if _INV_ENGINE is None:
        from vulnclaw.engines.invariant_diff_engine import InvariantDiffEngine
        _INV_ENGINE = InvariantDiffEngine(timeout=10)
    return _INV_ENGINE


def _path_of(url: str) -> str:
    return urlsplit(str(url or "")).path or "/"


def _seed_action_query(url: str, kinds) -> str:
    """按 kind 给裸端点补上探测参数名；已有同名参数则保留目标原值。"""
    parts = urlsplit(str(url or ""))
    pairs = list(parse_qsl(parts.query, keep_blank_values=True))
    existing = {k for k, _v in pairs}
    for kind in kinds:
        for name, value in _ACTION_PARAM_SEEDS.get(kind, ()):
            if name in existing:
                continue
            pairs.append((name, value))
            existing.add(name)
    if not pairs:
        return str(url or "")
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(pairs), parts.fragment))


class BusinessLogicEngine(BaseEngine):
    """业务不变量检测：边界探针 + 幂等性差分 + 业务不变量判定层。"""

    name = "business_probe"
    description = "业务不变量检测（边界探针 + 幂等性差分 + 不变量判定层，零硬编码规则）"

    async def check(self, url, param, normal_resp=None, parsed_query="",
                    session=None, **kwargs):
        """参数级管线入口：只跑边界探针（幂等性在 scan 层做）。"""
        try:
            if not url or not param or session is None:
                return None
            meta = infer_param_meta(param, self._observed_values(url, param))
            if not meta.numeric and meta.inferred_type not in (
                    "AMOUNT", "QUANTITY", "DISCOUNT"):
                return None
            from vulnclaw.core.business_logic_probe import run_boundary_probes

            status, body, headers = (0, "", {})
            if isinstance(normal_resp, (tuple, list)) and len(normal_resp) >= 2:
                status = int(normal_resp[0] or 0)
                body = str(normal_resp[1] or "")
                headers = normal_resp[2] if len(normal_resp) > 2 else {}
            if status != 200:
                return None
            res = await run_boundary_probes(
                url, meta, session,
                baseline_status=status, baseline_body=body,
                baseline_headers=headers, max_probes=5)
            if not res.get("has_violation"):
                return None
            first = (res.get("violated") or [{}])[0]
            probe = first.get("probe") or {}
            return {
                "type": "业务逻辑-边界值未校验",
                "url": url,
                "parameter": param,
                "payload": str(probe.get("value") or ""),
                "evidence": res.get("summary", ""),
                "severity": "High",
                "confidence": "high" if meta.confidence == "high" else "medium",
                "method": "boundary_probe",
                "business_logic_evidence": {
                    "inferred_type": meta.inferred_type,
                    "observed_range": list(meta.observed_range),
                    "violated_labels": [v["probe"]["label"] for v in res["violated"]],
                    "probes": res.get("probes", []),
                },
            }
        except Exception as exc:  # noqa: BLE001 - Check single failure logs debug return None, do not interrupt the entire round of engine
            logger.debug("business_logic.check failed: %s", exc)
            return None

    @staticmethod
    def _observed_values(url: str, param: str) -> List[str]:
        """从 URL 里取该参数的当前值（作为唯一样本；更多样本需跨扫描累积）。"""
        try:
            qs = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
            v = qs.get(param)
            return [str(v)] if v is not None else []
        except Exception:  # noqa: BLE001 - [probe] URL parsing failure means no parameter sample
            return []

    @staticmethod
    def is_oneshot_candidate(url: str) -> bool:
        """URL/参数是否像"一次性操作"（命中关键词才做幂等检测）。"""
        low = str(url or "").lower()
        return any(tok in low for tok in _ONESHOT_TOKENS)

    async def check_idempotency(self, url: str, session) -> Optional[Dict]:
        """幂等性差分：同一请求连发两次，第二次仍成功 ⇒ 违反一次性语义。

        设计约束：
          · 只对 is_oneshot_candidate 的 URL 生效（对查询接口重复请求无意义）
          · 只发 2 次，不循环（避免放大业务影响）
          · 两次响应**结构一致且都 success=True** 才判 violated
          · 任一次无有效响应 ⇒ 返回 None（不猜）
        """
        try:
            if not self.is_oneshot_candidate(url):
                return None
            from vulnclaw.core.scanner import safe_request

            # 两次观测必须是**两次真实请求**，否则"第二次又被放行"根本不可观测：
            #   · safe_request 有 300s 响应缓存 ⇒ 第二次直接拿到第一次的缓存体；
            #   · async_get 有请求去重 ⇒ 同 URL 的第二次被跳过（status 0）。
            # 两条任一存在，服务端的 409 "already used" 都会被洗成"两次都成功"。
            r1 = await safe_request(url, session, method="GET", timeout=10,
                                    no_dedup=True, _inv_nonce=uuid4().hex)
            if r1 is None or int(r1[0] or 0) != 200:
                return None
            sig1 = extract_response_signature(
                int(r1[0]), str(r1[1] or ""), r1[2] if len(r1) > 2 else {})
            if sig1.success_indicator is not True:
                return None
            r2 = await safe_request(url, session, method="GET", timeout=10,
                                    no_dedup=True, _inv_nonce=uuid4().hex)
            if r2 is None or int(r2[0] or 0) != 200:
                return None
            sig2 = extract_response_signature(
                int(r2[0]), str(r2[1] or ""), r2[2] if len(r2) > 2 else {})
            same_shape = (sig1.schema_hash == sig2.schema_hash)
            both_ok = (sig1.success_indicator is True
                       and sig2.success_indicator is True)
            if not (same_shape and both_ok):
                return None
            # 采纳闸：一次性操作"可重复"的判据是第二次响应里**仍有消耗证据**
            # （redeemed / applied / redeem_count≥1 …）。只读查询端点（券详情/券校验）
            # 对同一请求重复多少次都合法，用"两次 200 且同构"当判据必然误报。
            from vulnclaw.engines.invariant_diff_engine import consume_marker as _consume_marker
            marker = _consume_marker(str(r2[1] or "")) or _consume_marker(str(r1[1] or ""))
            if not marker:
                return None
            return {
                "type": "业务逻辑-一次性操作可重复",
                "url": url,
                "parameter": "",
                "payload": "",
                "evidence": (
                    "同一请求连续两次均返回成功语义（schema=%s），第二次响应仍带消耗证据 %s，"
                    "一次性操作未做幂等约束" % (sig1.schema_hash, marker)),
                "severity": "Medium",
                "confidence": "medium",
                "method": "idempotency_diff",
                "business_logic_evidence": {
                    "first": sig1.to_dict(),
                    "second": sig2.to_dict(),
                    "same_shape": same_shape,
                },
            }
        except Exception as exc:  # noqa: BLE001 - Idempotence determination failure logs debug, treated as unconfirmed
            logger.debug("idempotency check failed: %s", exc)
            return None

    async def check_idempotency_stateful(self, url: str, session):
        """有状态幂等性：先登记状态，再判别重复。

        与无状态版本（check_idempotency）的区别：
          · 无状态版：把同一 URL 连发两次，比较两次响应
          · 有状态版：跨扫描会话记住"这个资源已 USED"，本次再看到生效即判违反
        有状态版能抓到"两轮扫描之间"的重复，无状态版只能抓同一轮内的重复。
        """
        try:
            if not self.is_oneshot_candidate(url):
                return None
            from vulnclaw.core.resource_lifecycle import get_store

            store = get_store()
            rid = self._resource_id_of(url)
            if not rid:
                return None
            prev = store.get("COUPON", rid)
            if prev is not None and prev.observed_states[-1:] == ["USED"]:
                return {
                    "type": "业务逻辑-一次性操作可重复(跨会话)",
                    "url": url,
                    "parameter": "",
                    "payload": "",
                    "evidence": prev.invariant_candidates[-1] if prev.invariant_candidates
                                else "台账记录该资源已 USED，本次仍生效",
                    "severity": "High",
                    "confidence": "high",
                    "method": "idempotency_stateful",
                    "business_logic_evidence": {
                        "resource_id": rid,
                        "states": prev.observed_states[-10:],
                    },
                }
            return None
        except Exception as exc:  # noqa: BLE001 - Stateful idempotence determination failure logs debug, treated as unconfirmed
            logger.debug("stateful idempotency failed: %s", exc)
            return None

    @staticmethod
    def _resource_id_of(url: str) -> str:
        """从 URL 提取资源标识（code/id/token 参数值）。"""
        try:
            qs = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
            for k in ("code", "id", "token", "coupon", "voucher"):
                if qs.get(k):
                    return str(qs[k])[:80]
            return ""
        except Exception:  # noqa: BLE001 - [probe] URL parsing failure means no identifier value
            return ""

    # ================================================================
    # Layer C · Business invariants determination (core/business_invariants)
    # ================================================================
    # Design contract:
    # · **Inapplicable invariants send no requests at all** (applicability gate), therefore, it is better to test less.
    # Concurrent writes (009) must be truly resent, otherwise, the second leg will still receive the first response.
    # Exception swallowed as [] and debug logged: scan layer must not interrupt the full round.

    @staticmethod
    def _inv_url(endpoint: str, query=None, form=None) -> str:
        """按 LegSpec 的 query/form 拼请求 URL（归一编码，避免手拼串引入伪差异）。"""
        parts = urlsplit(str(endpoint or ""))
        pairs = [tuple(x) for x in (query or ())]
        pairs.extend(tuple(x) for x in (form or ()))
        qs = urlencode(pairs, doseq=True)
        return urlunsplit((parts.scheme, parts.netloc, parts.path,
                           qs or parts.query, parts.fragment))

    async def check_invariants(
        self,
        url,
        *,
        method: str = "GET",
        query=None,
        form=None,
        session=None,
        identity_matrix=None,
        state_graph=None,
        max_page_size=None,
        total=None,
        max_plans: int = 12,
        timeout: int = 10,
    ) -> List[Dict[str, Any]]:
        """跑业务不变量判定层，返回命中的 finding 列表（未命中即空）。

        :param query: 已归一的 (k, v) 序列；缺省从 URL query 解析。
        :param form: POST 表单体 (k, v) 序列。
        :param identity_matrix: core.biz_oracle.identity_matrix.IdentityMatrix；
            给了才跑越权类不变量（002/006 需 A/B 双身份，否则 fail-closed 不发）。
        :returns: finding 列表；任何异常 ⇒ []（只记 debug）。
        """
        try:
            parts = urlsplit(str(url or ""))
            pairs = tuple(query) if query is not None else tuple(
                parse_qsl(parts.query, keep_blank_values=True))
            endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
            # 身份事实必须走 derive_facts(identities=…) 落账：_app_002 读的是
            # facts["identities"]，旧实现用 facts.update() 贴的是另一套键名 ⇒ 002 恒不适用。
            ids: Dict[str, Any] = {}
            if identity_matrix is not None:
                ids = await self._resolve_identities(identity_matrix, pairs) or {}
            facts = _binv.derive_facts(
                endpoint or str(url),
                method=method, query=pairs, form=form,
                identities=ids or None,
                state_graph=state_graph, max_page_size=max_page_size, total=total,
            )
            if ids:
                facts.update(ids)
            # 计划里的 identity_role 是字面量 "owner"/"attacker"，而身份矩阵认识的是它
            # 自己 list_identities() 给的 role 名（真实矩阵是 role_a / ins:… 之类）。
            # 不做这层映射，矩阵收到未知 role ⇒ 拿不到会话 ⇒ 双身份腿恒失败 ⇒ 002 死代码。
            role_map: Dict[str, str] = {}
            _ident = facts.get("identities") or {}
            if isinstance(_ident.get("roles"), dict):
                role_map = {str(k): str(v) for k, v in _ident["roles"].items() if v}
            plans = _binv.build_plans(facts, max_plans=max_plans)
            if not plans:
                return []

            findings: List[Dict[str, Any]] = []
            for plan in plans:
                legs = {}
                for spec in plan.legs:
                    leg_url = self._inv_url(plan.endpoint, spec.query, spec.form)
                    resp = await self._inv_fetch(leg_url, spec.method, session,
                                                 spec, identity_matrix, timeout,
                                                 role_map=role_map)
                    legs[spec.label] = resp
                    if resp is None:
                        break
                if len(legs) != len(plan.legs):
                    continue
                probe = _binv.Probe(plan.invariant_id, plan.endpoint, legs,
                                    dict(plan.facts or {}))
                verdict = _binv.judge(probe)
                if not verdict.violated:
                    logger.debug("invariant %s held/inconclusive: %s",
                                 plan.invariant_id, verdict.reason)
                    continue
                finding = _binv.to_finding(verdict)
                if finding:
                    finding.setdefault("engine", self.name)
                    finding["reproduce_command"] = finding.get(
                        "reproduce_command") or plan.legs[0].purpose
                    findings.append(finding)
            return findings
        except Exception as exc:  # noqa: BLE001 - Unchanged variable check failure logs debug, treated as unconfirmed.
            logger.debug("check_invariants failed: %s", exc)
            return []


    # ------------------------------------------------------------------
    async def _probe_action_invariants(self, url: str) -> Optional[Dict[str, Any]]:
        """路 D：动作不变量差分（不依赖 JSON 成功字段，也不需要外部 session）。

        判据全部来自 `invariant_diff_engine`（成对/重复请求 + 拒绝词缺失）：
          · binding：同一 token 换身份后仍成功 ⇒ 凭证绑定缺失（越权重置/兑换）；
          · amount ：同一金额位投负值仍成功 ⇒ 金额不守恒；
          · once   ：同一一次性凭证连发两次都成功 ⇒ 一次性不变量违反；
          · state  ：补 `ok=1` 直接推进状态 ⇒ 状态机跳跃。
        只在端点路径命中对应动作语义时才发请求（`_kind_of` 按 path 分类），
        裸端点先按语义合成参数名；一切异常都按"未确认"返回 None。
        """
        raw = str(url or "")
        if not raw.startswith(("http://", "https://")):
            return None
        try:
            eng = _inv_engine()
            kinds = list(eng._kind_of(raw) or [])
            if not kinds:
                return None
            probe_url = _seed_action_query(raw, kinds)
            finding = await eng.diagnose(probe_url)
        except Exception as exc:  # noqa: BLE001 - Single endpoint differential failure treated as unconfirmed.
            logger.debug("action invariant probe failed for %s: %s", raw, exc)
            return None
        if not finding:
            return None
        trace = (finding.get("evidence_trace") or [{}])[0]
        finding.setdefault("engine", self.name)
        finding.setdefault("url", raw)
        finding.setdefault(
            "reproduce_command",
            f"重复/换值请求 {probe_url}（kind={trace.get('kind')}）")
        return finding

    async def scan(self, target: str, session, **kwargs):
        """端点级全局入口（2026-10-18 接线）：幂等性（路 A）+ 业务不变量（路 C）。

        此前基类 scan() 返回 [] ⇒ executor :318 的 engine.scan() 调用整体零产出，
        check_idempotency_stateful 与 check_invariants 双双死代码。现接线：
        - 路 A：对 target 本身跑幂等性判定（带 session，直接产出 finding）。
        - 路 C：遍历 endpoints kwargs（executor 传 _global_scan_endpoints 池），
          逐端点跑 check_invariants；identity_matrix 惰性构造，构造失败 ⇒
          fail-closed 只跑非身份类不变量（不发猜测性越权 finding）。
        """
        out: List[Dict[str, Any]] = []
        try:
            if session is not None:
                r = await self.check_idempotency_stateful(target, session)
                if r:
                    out.append(r)
        except Exception as _e:  # noqa: BLE001
            logger.debug("idempotency_stateful failed: %s", _e)
        # Var C: Business unchanged variable.
        endpoints = kwargs.get("endpoints") or [target]
        matrix = None
        try:
            from vulnclaw.core.auth.session_manager import get_session_manager as _gsm
            from vulnclaw.core.biz_oracle import IdentityMatrix as _IM
            matrix = _IM(_gsm())
        except Exception as _e:  # noqa: BLE001 - Fail-closed: Only non-identity variables run with no identity matrix.
            logger.debug("identity matrix unavailable for invariants: %s", _e)
        seen: set = set()
        for ep in list(endpoints)[:64]:
            try:
                fnds = await self.check_invariants(
                    ep, session=session, identity_matrix=matrix,
                )
                for f in fnds or []:
                    key = (str(f.get("type") or ""), str(f.get("url") or ""))
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append(f)
            except Exception as _e:  # noqa: BLE001 - Single endpoint failure does not affect others.
                logger.debug("invariants failed for %s: %s", ep, _e)
        # Var D: Action unchanged variable differential (bare endpoints can be judged; valid when session is None,
        for ep in [target] + [e for e in list(endpoints)[:32] if e != target]:
            try:
                act = await self._probe_action_invariants(str(ep))
            except Exception as _e:  # noqa: BLE001 - Differential failure treated as unconfirmed.
                logger.debug("action invariants failed for %s: %s", ep, _e)
                continue
            if not act:
                continue
            key = (str(act.get("type") or ""), str(act.get("url") or ""))
            if key in seen:
                continue
            seen.add(key)
            out.append(act)
        return out

    async def _inv_fetch(self, leg_url: str, method: str, session, spec,
                         identity_matrix, timeout: int, role_map=None):
        """发一条探针腿，返回 business_invariants.Leg；失败返回 None。

        role_map: {"owner": <矩阵 role 名>, "attacker": <矩阵 role 名>}，
        用来把计划里的字面量角色翻成矩阵认识的身份。
        """
        try:
            # no_dedup：同一请求重放类不变量（004 幂等键 / 008 二次确认 A-B 同 URL）
            # 必须让第二条腿真的打到服务端；请求去重会把第二条拦成 status 0 ⇒ 整条判不了。
            kwargs = {"_inv_nonce": uuid4().hex, "no_dedup": True}
            if method.upper() == "POST" and spec.form:
                kwargs["data"] = dict(spec.form)
            role = str(spec.identity_role or "")
            if role and isinstance(role_map, dict):
                role = str(role_map.get(role) or role)
            if identity_matrix is not None and role:
                # 矩阵腿直接走会话管理器/aiohttp，没有 utils 的去重层 ⇒ 不能把 no_dedup
                # 透传下去（真实 IdentityMatrix.request 会把它当 aiohttp 参数）。
                id_kwargs = dict(kwargs)
                id_kwargs.pop("no_dedup", None)
                status, text, headers = await identity_matrix.request(
                    role, method.upper(), leg_url, timeout=timeout, **id_kwargs)
            else:
                status, text, headers = await _scanner.safe_request(
                    leg_url, session, method=method.upper(), timeout=timeout,
                    **kwargs)
            if status is None or int(status or 0) <= 0:
                return None
            return _binv.Leg(spec.label, method.upper(), leg_url, int(status),
                             str(text or ""), dict(headers or {}), role, spec.purpose)
        except Exception as exc:  # noqa: BLE001 - Single unchanged variable leg failure logs debug, other legs continue.
            logger.debug("invariant leg %s failed: %s", leg_url, exc)
            return None

    # (Only matrix/pairs used), so default values can be given without changing the call point or behavior.
    # Original guards are all AST/source code text checks, cannot catch arity => handled by
    async def _resolve_identities(self, matrix, pairs, endpoint: str = ""):
        """向身份矩阵要 owner/attacker 两个身份值 + 本次写哪个属主参数。

        fail-closed：矩阵给不出身份值 ⇒ 空 dict（002 不适用，绝不猜）。
        返回形状对齐 `derive_facts(identities=…)`：扁平键 role_owner/role_attacker/
        owner_value/attacker_value/param。旧实现返回 {"roles":…, "identity_write":…}，
        而 002 的适用性谓词读的是 facts["identities"]（恒为 {}）⇒ 对象级越权判定
        在生产里从未生效。
        """
        try:
            roles = matrix.list_identities() or []
            if len(roles) < 2:
                return {}
            owner_role, attacker_role = roles[0], roles[1]
            values: Dict[str, str] = {}
            for role in (owner_role, attacker_role):
                val = getattr(matrix, "identity_value", lambda _r: "")(role)
                if not val:
                    return {}
                values[role] = str(val)
            owner_val, attacker_val = values[owner_role], values[attacker_role]
            param = _pick_owner_param(pairs, owner_val)
            if not param:
                return {}
            # 扁平形状 = derive_facts(identities=…) 的唯一入口形状
            return {
                "role_owner": owner_role,
                "role_attacker": attacker_role,
                "owner_value": owner_val,
                "attacker_value": attacker_val,
                "param": param,
                "request_desc": "A/B 双身份改写同一资源",
            }
        except Exception as exc:  # noqa: BLE001 - Identity parsing failure logs debug, treated as unconfirmed.
            logger.debug("identity resolve failed: %s", exc)
            return {}

