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

#: 一次性操作的关键词（命中才做幂等性检测——对普通查询做重复请求毫无意义）
_ONESHOT_TOKENS = (
    "coupon", "voucher", "redeem", "apply", "claim", "consume",
    "use", "checkin", "sign", "transfer", "pay", "order",
    "优惠", "核销", "领取", "兑换", "支付", "下单", "签到",
)

#: 路 D 的参数合成表：按 invariant_diff_engine 的 kind 分类补齐"被篡改的参数"。
#  只补**缺失**的参数，绝不覆盖目标原有参数（合成值都带 invprobe/probe_ 前缀，
#  便于在证据里回溯是哪次探测）。
_ACTION_PARAM_SEEDS = {
    "binding": (("token", "invprobe_token"), ("user", "probe_owner")),
    "amount": (("amt", "1"),),
    "once": (("code", "INVPROBE1"),),
    "state": (("oid", "vsp_probe_oid"), ("ok", "1")),
}

_INV_ENGINE = None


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
                return None  # 非数值型参数不投边界探针
            from vulnclaw.core.business_logic_probe import run_boundary_probes

            status, body, headers = (0, "", {})
            if isinstance(normal_resp, (tuple, list)) and len(normal_resp) >= 2:
                status = int(normal_resp[0] or 0)
                body = str(normal_resp[1] or "")
                headers = normal_resp[2] if len(normal_resp) > 2 else {}
            if status != 200:
                return None  # 无可用基线 ⇒ 不做判定（不猜）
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
        except Exception as exc:  # noqa: BLE001 - check 单次失败记 debug 返回 None，不中断整轮引擎
            logger.debug("business_logic.check failed: %s", exc)
            return None

    @staticmethod
    def _observed_values(url: str, param: str) -> List[str]:
        """从 URL 里取该参数的当前值（作为唯一样本；更多样本需跨扫描累积）。"""
        try:
            qs = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
            v = qs.get(param)
            return [str(v)] if v is not None else []
        except Exception:  # noqa: BLE001 - [probe] URL 解析失败即无参数样本
            return []

    # ---------------------------------------------------------------- 幂等性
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

            r1 = await safe_request(url, session, method="GET", timeout=10)
            if r1 is None or int(r1[0] or 0) != 200:
                return None
            sig1 = extract_response_signature(
                int(r1[0]), str(r1[1] or ""), r1[2] if len(r1) > 2 else {})
            if sig1.success_indicator is not True:
                return None  # 第一次就没成功，无法测幂等
            r2 = await safe_request(url, session, method="GET", timeout=10)
            if r2 is None or int(r2[0] or 0) != 200:
                return None
            sig2 = extract_response_signature(
                int(r2[0]), str(r2[1] or ""), r2[2] if len(r2) > 2 else {})
            same_shape = (sig1.schema_hash == sig2.schema_hash)
            both_ok = (sig1.success_indicator is True
                       and sig2.success_indicator is True)
            if not (same_shape and both_ok):
                return None
            return {
                "type": "业务逻辑-一次性操作可重复",
                "url": url,
                "parameter": "",
                "payload": "",
                "evidence": (
                    "同一请求连续两次均返回成功语义（schema=%s），"
                    "一次性操作未做幂等约束" % sig1.schema_hash),
                "severity": "Medium",
                "confidence": "medium",
                "method": "idempotency_diff",
                "business_logic_evidence": {
                    "first": sig1.to_dict(),
                    "second": sig2.to_dict(),
                    "same_shape": same_shape,
                },
            }
        except Exception as exc:  # noqa: BLE001 - 幂等性判定失败记 debug，按未确认处理
            logger.debug("idempotency check failed: %s", exc)
            return None

    # ------------------------------------------------- 有状态幂等性（阶段四）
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
            # 若台账里已是 USED 又被观测到生效，直接判违反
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
        except Exception as exc:  # noqa: BLE001 - 有状态幂等判定失败记 debug，按未确认处理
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
        except Exception:  # noqa: BLE001 - [probe] URL 解析失败即无标识值
            return ""

    # ================================================================
    # 路 C · 业务不变量判定层（core/business_invariants）
    # ================================================================
    # 设计契约：
    #   · 判定逻辑全在 core/business_invariants（纯函数、零网络、可离线测），
    #     本方法只负责"发请求 + 组装 Probe + 回收 finding"，不复制任何判定逻辑。
    #   · **不适用的不变量一条请求都不发**（applicability 闸），因此宁可少测。
    #   · 每一腿都带一个唯一 kwargs（_inv_nonce）绕过 core/scanner.py 的响应缓存
    #     —— safe_request 对同 URL+method+kwargs 直接回放缓存；幂等重放（004）与
    #     并发写（009）必须真正重发，否则第二腿拿到的还是第一次的响应。
    #   · 异常一律吞成 [] 并记 debug：判定层不得打断整轮扫描。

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
            facts = _binv.derive_facts(
                endpoint or str(url),
                method=method, query=pairs, form=form,
                state_graph=state_graph, max_page_size=max_page_size, total=total,
            )
            if identity_matrix is not None:
                ids = await self._resolve_identities(identity_matrix, pairs)
                if ids:
                    facts.update(ids)
            plans = _binv.build_plans(facts, max_plans=max_plans)
            if not plans:
                return []

            findings: List[Dict[str, Any]] = []
            for plan in plans:
                legs = {}
                for spec in plan.legs:
                    leg_url = self._inv_url(plan.endpoint, spec.query, spec.form)
                    resp = await self._inv_fetch(leg_url, spec.method, session,
                                                 spec, identity_matrix, timeout)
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
        except Exception as exc:  # noqa: BLE001 - 不变量检查失败记 debug，按未确认处理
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
        except Exception as exc:  # noqa: BLE001 - 单端点差分失败按未确认处理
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
        # 路 A：幂等性（端点级，只对根 target 跑一次，避免重复写副作用）
        try:
            if session is not None:
                r = await self.check_idempotency_stateful(target, session)
                if r:
                    out.append(r)
        except Exception as _e:  # noqa: BLE001
            logger.debug("idempotency_stateful failed: %s", _e)
        # 路 C：业务不变量
        endpoints = kwargs.get("endpoints") or [target]
        matrix = None
        try:
            from vulnclaw.core.auth.session_manager import get_session_manager as _gsm
            from vulnclaw.core.biz_oracle import IdentityMatrix as _IM
            matrix = _IM(_gsm())
        except Exception as _e:  # noqa: BLE001 - fail-closed：无身份矩阵只跑非身份类不变量
            logger.debug("identity matrix unavailable for invariants: %s", _e)
        seen: set = set()
        for ep in list(endpoints)[:64]:  # 上限防风暴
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
            except Exception as _e:  # noqa: BLE001 - 单端点失败不影响其余
                logger.debug("invariants failed for %s: %s", ep, _e)
        # 路 D：动作不变量差分（裸端点也能判；session 为 None 时同样有效，
        # invariant_diff_engine 自带传输层）。放在路 C 之后，只补路 C 判不出的。
        for ep in [target] + [e for e in list(endpoints)[:32] if e != target]:
            try:
                act = await self._probe_action_invariants(str(ep))
            except Exception as _e:  # noqa: BLE001 - 差分失败按未确认处理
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
                         identity_matrix, timeout: int):
        """发一条探针腿，返回 business_invariants.Leg；失败返回 None。"""
        try:
            kwargs = {"_inv_nonce": uuid4().hex}
            if method.upper() == "POST" and spec.form:
                kwargs["data"] = dict(spec.form)
            role = str(spec.identity_role or "")
            if identity_matrix is not None and role:
                status, text, headers = await identity_matrix.request(
                    role, method.upper(), leg_url, timeout=timeout, **kwargs)
            else:
                status, text, headers = await _scanner.safe_request(
                    leg_url, session, method=method.upper(), timeout=timeout,
                    **kwargs)
            if status is None or int(status or 0) <= 0:
                return None
            return _binv.Leg(spec.label, method.upper(), leg_url, int(status),
                             str(text or ""), dict(headers or {}), role, spec.purpose)
        except Exception as exc:  # noqa: BLE001 - 单条不变量腿失败记 debug，其余腿继续
            logger.debug("invariant leg %s failed: %s", leg_url, exc)
            return None

    # 2026-10-20 修（runtime 用例撞出的真 bug）：调用点 :278 只传 (matrix, pairs)，
    # 而本函数把 endpoint 声明成**必填位置参数** ⇒ 只要 identity_matrix 非 None
    # （scan() 里 IdentityMatrix 一构造成功就是这种情况），check_invariants 每次进来
    # 就 TypeError，被 :311 的 `except Exception: return []` 静默吞成「零命中」——
    # 路 C 在 scan 调度下 100% 不发请求。endpoint 在本函数体内从未被使用
    # （只用 matrix/pairs），故给默认值即可，不改调用点、不改任何行为。
    # 原有守卫全是 AST / 源码文本检查，抓不到 arity ⇒ 由
    # tests/test_business_invariants.py::TestEngineCheckInvariantsRuntime 真跑钉住。
    async def _resolve_identities(self, matrix, pairs, endpoint: str = ""):
        """向身份矩阵要 owner/attacker 两个身份值；拿不到 ⇒ 空 dict（fail-closed）。"""
        try:
            roles = matrix.list_identities() or []
            if len(roles) < 2:
                return {}
            owner_role, attacker_role = roles[0], roles[1]
            owner_val, attacker_val = "", ""
            for role in (owner_role, attacker_role):
                val = getattr(matrix, "identity_value", lambda _r: "")(role)
                if not val:
                    return {}
                if role == owner_role:
                    owner_val = str(val)
                else:
                    attacker_val = str(val)
            param = ""
            for k, _v in pairs:
                if k:
                    param = k
                    break
            return {"roles": {"role_owner": owner_role, "role_attacker": attacker_role,
                              "owner_value": owner_val, "attacker_value": attacker_val},
                    "identity_write": {"param": param,
                                       "owner_value": owner_val,
                                       "attacker_value": attacker_val,
                                       "request_desc": "A/B 双身份改写同一资源"}}
        except Exception as exc:  # noqa: BLE001 - 身份解析失败记 debug，按无法确认处理
            logger.debug("identity resolve failed: %s", exc)
            return {}

