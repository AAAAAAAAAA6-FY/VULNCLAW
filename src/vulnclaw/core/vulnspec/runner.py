# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""声明执行器：按 VulnSpec 声明驱动探测（一套代码跑所有声明）。

流程：
    请求 spec -> 枚举可控点 -> (声明 × 点 × payload) -> 渲染注入 -> 发送 -> oracle 判定

关键：执行器**不认识任何具体漏洞类型**，它只认识四类 oracle
（regex / reflect / time / diff）。漏洞知识全在声明里。
"""
from __future__ import annotations

from dataclasses import replace

import asyncio
import difflib
import json
import random
import re
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit
from typing import Any, Callable, Dict, List, Optional, Tuple

from vulnclaw.core.attack_surface import enumerate_points, render, spec_from_url
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post

from .builtin import BUILTIN_SPECS
from .model import (DETECT_BIZ, DETECT_COMPONENT, DETECT_DIFF, DETECT_DOM, DETECT_FLOW,
                    DETECT_HEADER, DETECT_IDOR, DETECT_OOB, DETECT_REFLECT, DETECT_REGEX,
                    DETECT_TIME, VulnSpec)


def _set_query_value(url: str, name: str, value: str) -> str:
    """把 url 的 query 参数 name 置为 value（不存在则追加），其余参数原样保留。"""
    parts = urlsplit(str(url or ""))
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


def _path_of_url(url: str) -> str:
    try:
        return urlsplit(str(url or "")).path or "/"
    except Exception:  # noqa: BLE001 - 解析失败不能阻断探测
        return ""


def _pick_query_name(url: str, pattern) -> str:
    """在 URL 现有参数里挑出语义匹配的那个；挑不到返回空串。"""
    try:
        pairs = parse_qsl(urlsplit(str(url or "")).query, keep_blank_values=True)
    except Exception:  # noqa: BLE001 - query 解析失败按"无参数"处理
        return ""
    for name, _value in pairs:
        if pattern.search(name or ""):
            return name
    return ""


#: 严重级排序（与 `scripts/eval_prf.py` 的 `_SEV_RANK` 同口径，小写键）。
#  用途：component 型判定可能同时命中多条依赖，取**最严重的那条**作为本次 finding 的
#  严重级 —— 报 CVE-2021-44228（log4j JNDI RCE）时不能被同页面的 npm:debug ReDoS 拉低。
_SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
#: 严重级 → CVSS 基准分（v3.1 各档中位）。finding 里 severity 被 per-hit 覆盖时，
#  cvss 必须跟着走，否则同一份报告出现 severity=Critical / cvss=6.1 的自相矛盾。
_SEV_CVSS = {"info": 0.0, "low": 3.1, "medium": 6.1, "high": 8.1, "critical": 9.8}


def _sev_rank(value) -> int:
    """严重级 → 序号；未知/空返回 -1（调用方据此回落到声明级）。"""
    return _SEV_ORDER.get(str(value or "").strip().lower(), -1)


#: 凭证消费类动作的路径语义（重置 / 找回 / 激活 / 邀请 / 解锁 / 确认 / 验证）。
#  写法上刻意用宽口径：真实目标的路径命名很杂，漏判比宽判代价大得多，真正的
#  收敛靠下面的"凭证绑定差分"四条判据，而不是靠路径白名单。
_CRED_CONSUME_RE = re.compile(
    r"reset|forgot|recover|password|passwd|activate|invite|unlock|"
    r"token|confirm|verify|找回|重置|激活|邀请|解锁|验证", re.IGNORECASE)
#: 凭证被拒的措辞：两次提交里任一次出现即说明服务端做过绑定校验，不判越权。
_CRED_REJECT_RE = re.compile(
    r"not\s+bound|not\s+allowed|forbidden|denied|invalid|expired|mismatch|wrong|"
    r"reject|unauthori[sz]ed|失败|非法|无效|不匹配|无权|拒绝", re.IGNORECASE)
#: 凭证类参数的常见命名（token / code / key / ticket / nonce / otp）。
_TOKEN_PARAM_RE = re.compile(r"^(?:token|code|t|key|ticket|nonce|otp)$", re.IGNORECASE)
#: 身份类参数的常见命名（user / uid / email / account / login / name）。
_IDENT_PARAM_RE = re.compile(r"^(?:user|username|uid|email|account|login|name)$", re.IGNORECASE)


class SpecRunner:
    """声明驱动执行器。"""

    def __init__(
        self,
        specs: Optional[List[VulnSpec]] = None,
        session=None,
        requester: Optional[Callable[..., Any]] = None,
        timeout: int = 10,
    ):
        self.specs = list(specs) if specs is not None else list(BUILTIN_SPECS)
        self.session = session
        self.requester = requester
        self.timeout = timeout
        # 请求层失败计数（状态 0 = 未拿到响应）。**必须对外可读**：
        # 否则"网络/代理故障"与"目标确实干净"在结果里无法区分——真实目标上会静默全漏。
        self.request_errors = 0

    # ------------------------------------------------------------------
    async def run(
        self,
        spec,
        points=None,
        specs: Optional[List[VulnSpec]] = None,
        budget: Optional[int] = None,
    ) -> List[Dict]:
        """对一个请求的所有可控点执行声明，返回 findings。"""
        if points is None:
            points = enumerate_points(spec)
        points = list(points)
        max_requests = int(
            budget or settings.vulnspec_request_budget or 60
        )
        # 有状态 oracle（idor_multisession / flow）：需多次请求或跨身份，单请求循环表达不了 → 单独处理
        idor_out: List[Dict] = []
        for _d in (specs or self.specs):
            _t = getattr(_d.detect, "type", "")
            if not _d.enabled:
                continue
            if _t == DETECT_IDOR:
                _f = await self._probe_idor(spec, _d)
                if not _f:
                    _f = await self._probe_credential_binding(spec, _d)
            elif _t == DETECT_FLOW:
                _f = await self._probe_flow(spec, _d)
            elif _t == DETECT_DOM:
                _f = await self._probe_dom_xss(spec, _d)
            elif _t == DETECT_BIZ:
                _f = await self._probe_biz(spec, _d)
            elif _t == DETECT_OOB:
                _f = await self._probe_oob(spec, _d)
            else:
                continue
            if _f:
                idor_out.append(_f)

        if not points:
            # 无可控点端点：仍有声明级 request_headers 的 oracle（CORS / Host 头等）需要探测
            _hdr = await self._probe_header_only(spec, specs=specs, budget=max_requests)
            # 另有"服务端自证"型声明（ssi / el）：端点无参数却对无害请求直接吐解析器
            # 内部错误，证据只在裸响应里，必须单独开一条通道（声明须显式 opt-in）。
            _self = await self._probe_no_point_self(spec, specs=specs, budget=max_requests)
            return idor_out + _hdr + _self
        used = 0

        base_resp, base_elapsed = await self._send(spec)
        used += 1
        baseline = (base_resp[0] if isinstance(base_resp, tuple) else 0,
                    base_resp[1] if isinstance(base_resp, tuple) else "")

        out: List[Dict] = []
        seen = set()
        # time 型参照耗时：**不能用 spec 自带的 base_elapsed**——spec.url 往往已经
        # 包含攻击载荷（如 /api/sleep?q=SLEEP(3)、/api/log?msg=jndi:...），基线阶段
        # 就先睡满了，攻击腿再睡一次也抵不出差值 → 真漏洞恒判阴性。改为每个点先发
        # 一次无害值请求取参照（8791 靶场实测 FN）。
        _time_ref: Dict[Tuple, float] = {}
        # body 字段型 header-oracle（如开放重定向把目标塞进 JSON `location`）的无害值
        # 基线：同样不能用 spec.url 自带响应——那里已含注入值，单看"响应里有载荷"会恒真。
        _benign_body: Dict[Tuple, str] = {}
        for decl in (specs or self.specs):
            if not decl.enabled or used >= max_requests:
                continue
            _dtype = getattr(decl.detect, "type", "")
            if _dtype in (DETECT_IDOR, DETECT_FLOW, DETECT_DOM, DETECT_BIZ, DETECT_OOB):
                continue  # 已由 _probe_* 处理
            for point in points:
                if used >= max_requests:
                    break
                loc = getattr(getattr(point, "location", None), "value",
                              str(getattr(point, "location", "")))
                if not decl.applies_to(loc, str(point.name)):
                    continue
                for payload in list(decl.payloads)[: decl.max_payloads]:
                    if used >= max_requests:
                        break
                    mutated = render(spec, point, payload)
                    if decl.request_headers:
                        hdrs = dict(mutated.headers)
                        hdrs.update(dict(decl.request_headers))
                        mutated = replace(mutated, headers=hdrs)

                    _dt_ref = base_elapsed
                    if _dtype == DETECT_TIME:
                        _pk = point.key
                        if _pk not in _time_ref:
                            _r0, _e0 = await self._send(render(spec, point, "1"))
                            used += 1
                            # 参照耗时取"最快的一次观测"：spec.url 自带载荷时 base_elapsed
                            # 已被睡满（8791 /api/sleep?q=SLEEP(3)），只有无害值实测才是真基线；
                            # 反过来基线本来快、无害值偶发抖动时，base_elapsed 才是真基线。
                            # 取 min 两种情况都对，取任一侧都会各有反例。
                            _time_ref[_pk] = min(_e0, base_elapsed)
                        _dt_ref = _time_ref.get(_pk, base_elapsed)

                    _benign_text = None
                    if _dtype == DETECT_HEADER and (decl.detect.extra or {}).get("body_field"):
                        _pk = point.key
                        if _pk not in _benign_body:
                            _r1, _e1 = await self._send(render(spec, point, "1"))
                            used += 1
                            _benign_body[_pk] = (_r1[1] if isinstance(_r1, tuple) and len(_r1) > 1
                                                 else "")
                        _benign_text = _benign_body.get(_pk)

                    resp, elapsed = await self._send(mutated)
                    used += 1
                    if not isinstance(resp, tuple) or len(resp) < 2:
                        continue
                    status, text = resp[0], resp[1] or ""
                    resp_headers = resp[2] if len(resp) > 2 and isinstance(resp[2], dict) else {}
                    hit, evidence = self._judge(decl, payload, (status, text),
                                                baseline, elapsed - _dt_ref,
                                                resp_headers,
                                                benign_text=_benign_text)
                    # 时间型 oracle 在**真实网络**上单次极易误判：远端抖动/首个慢响应
                    # 就能凑出 ≥2s 的"延时"，而真盲注/真 RCE 的延时是确定性的。
                    # 因此要求原地复测一次仍达阈值才认（真实目标实测暴露：2.74s 抖动被当成 Log4Shell）。
                    if hit and _dtype == DETECT_TIME:
                        resp2, elapsed2 = await self._send(mutated)
                        used += 1
                        if not isinstance(resp2, tuple) or len(resp2) < 2:
                            hit = False
                        else:
                            hit, evidence = self._judge(
                                decl, payload, (resp2[0], resp2[1] or ""), baseline,
                                elapsed2 - _dt_ref,
                                resp2[2] if len(resp2) > 2 and isinstance(resp2[2], dict) else {})
                    if not hit:
                        continue
                    key = (decl.id, point.label())
                    if key in seen:
                        break
                    seen.add(key)
                    # component 型：本次命中的最严重依赖可能比声明级更重/更轻
                    # （log4j2 RCE 是 Critical，npm:debug ReDoS 是 Low，同一条声明）。
                    _hit_sev = None
                    if _dtype == DETECT_COMPONENT:
                        _top = self._component_top_hit(decl.detect, text)
                        if _top and len(_top) > 3 and str(_top[3] or "").strip():
                            _hit_sev = str(_top[3]).strip()
                    out.append(self._finding(decl, point, payload, mutated,
                                             status, evidence, loc,
                                             severity=_hit_sev))
                    break  # 该点已命中，换下一个点
        return out + idor_out

    async def _probe_header_only(self, spec, specs=None, budget: int = 60) -> List[Dict]:
        """无可控点端点的 header-oracle 探测（声明级 request_headers，如 CORS / Host 头注入）。"""
        decls = [d for d in (specs or self.specs) if getattr(d, "request_headers", None)]
        if not decls:
            return []
        base_resp, base_elapsed = await self._send(spec)
        baseline = (base_resp[0] if isinstance(base_resp, tuple) else 0,
                    base_resp[1] if isinstance(base_resp, tuple) else "")
        out: List[Dict] = []
        used = 0
        for decl in decls:
            if not decl.enabled or used >= budget:
                continue
            hdrs = dict(spec.headers)
            hdrs.update(dict(decl.request_headers))
            mutated = replace(spec, headers=hdrs)
            resp, elapsed = await self._send(mutated)
            used += 1
            if not isinstance(resp, tuple) or len(resp) < 2:
                continue
            status, text = resp[0], resp[1] or ""
            resp_headers = resp[2] if len(resp) > 2 and isinstance(resp[2], dict) else {}
            hit, evidence = self._judge(decl, "", (status, text), baseline,
                                        elapsed - base_elapsed, resp_headers)
            if hit:
                out.append(self._finding(decl, None, "", mutated, status,
                                         evidence, "<header-oracle>"))
        return out

    async def _probe_no_point_self(self, spec, specs=None, budget: int = 60) -> List[Dict]:
        """无可控点端点的「服务端自证」探测。

        有一类漏洞的证据**不在注入结果里，而在端点对无害请求的反应里**：SSI / EL
        这类模板解析器，端点本身没参数却无条件解析请求，解析失败就把内部错误页
        （`[an error occurred while processing this directive]`、`javax.el.ELException`）
        直接吐给客户端。这类端点没有可控点，主循环与 header-oracle 都轮不到它。

        必须**显式 opt-in**（声明里写 `extra.no_point_self = True`）：否则任何页面
        只要响应里出现过某个特征串就会被判成漏洞——那是把"服务器会报错"当成漏洞。
        另外要求 `status >= 400`：服务端必须真的报错，200 的软错误不算。
        """
        decls = [d for d in (specs or self.specs)
                 if (getattr(d.detect, "extra", None) or {}).get("no_point_self")]
        if not decls:
            return []
        resp, _elapsed = await self._send(spec)
        if not isinstance(resp, tuple) or len(resp) < 2:
            return []
        status, text = resp[0], resp[1] or ""
        if not isinstance(status, int) or status < 400:
            return []
        resp_headers = resp[2] if len(resp) > 2 and isinstance(resp[2], dict) else {}
        out: List[Dict] = []
        used = 1
        for decl in decls:
            if not decl.enabled or used >= budget:
                continue
            hit, evidence = self._judge(decl, "", (status, text), (0, ""), 0.0, resp_headers)
            if not hit:
                continue
            out.append(self._finding(
                decl, None, "", spec, status,
                f"无参端点在无害请求上即返回解析器内部错误（{evidence}）",
                "<no-point-self>"))
            break  # 同一端点只报一次（多个特征命中同一处报错页是同一事实）
        return out

    # ------------------------------------------------------------------
    async def _probe_idor(self, spec, decl: VulnSpec) -> Optional[Dict]:
        """多身份对比证实对象级越权（IDOR）。

        同一资源分别用"属主"与"非属主"两种身份请求：
          1) 属主身份能读到属主数据 → 确认该资源/数据确实存在；
          2) 非属主身份**也能**读到同一属主数据 → 越权成立（IDOR 证实）。
        只报"两身份都读到属主数据"，天然排除"公开数据"（本就人人可读）与
        "属主都读不到"（数据不存在）两类假象——结论从"单请求线索"升级为"证实"。

        匿名差分（anon_probe）：很多靶场没有会话概念，身份只体现在 query / 路径段 /
        请求头里。此时用"属主 uid 的匿名请求"当基线，再用"他人 uid 的匿名请求"
        探测——读到他人数据即证实越权。形状允许**列表**（端点可能同时支持多种载体）。
        """
        ex = decl.detect.extra or {}

        # ---- 匿名差分（anon_probe）：逐形状各做一次基线对照 ----
        _anons = ex.get("anon_probe") or None
        if _anons:
            if isinstance(_anons, dict):
                # 主形状仍写成 dict（守卫按 dict 取四键），附加形状收在 extra_shapes 里；
                # 两种写法等价，统一摊平成"形状列表"再逐个跑。
                _extra = _anons.get("extra_shapes") or []
                _primary = {k: v for k, v in _anons.items() if k != "extra_shapes"}
                _anons = [_primary] + [s for s in _extra if isinstance(s, dict)]
            _su = urlparse(spec.url)
            _cur_path = _su.path or ""
            _origin = f"{_su.scheme}://{_su.netloc}"
            for shape in (_anons or []):
                if not isinstance(shape, dict):
                    continue
                tmpl = str(shape.get("path_template") or "")
                q_param = str(shape.get("param") or "")
                h_name = str(shape.get("header") or "")
                base_uid = str(shape.get("baseline_uid") or "")
                probe_uids = [str(u) for u in (shape.get("probe_uids") or [])]
                a_marker = str(shape.get("anon_marker") or "")
                if not base_uid or not probe_uids or not a_marker:
                    continue

                # 形状 ↔ 端点匹配：`{uid}` 当通配符，其余必须与当前路径完全一致。
                # 否则形状会被套到别的端点上（实测：/api/profile/1002 被套上
                # /profile 的 query 形状，虽然也读出数据，但证据里的载体是错的）。
                if tmpl:
                    _pat = "^" + re.escape(tmpl).replace(re.escape("{uid}"), r"[^/]+") + "$"
                    if not re.match(_pat, _cur_path):
                        continue
                elif q_param:
                    continue  # 纯 query 形状必须靠 path_template 指定端点

                def _shape_url(uid: str, _q=q_param, _t=tmpl) -> str:
                    """把身份 uid 写进该形状对应的位置（路径段 / query 参数）。"""
                    if _q:
                        return _set_query_value(spec.url, _q, uid)
                    if _t:
                        # 模板是**裸路径**，必须补回 scheme://netloc 才是可请求的 URL
                        # （实测：直接塞 /idor/profile/1001 给 async_get 会得到
                        #  `[REQUEST-FAILED] Network error: /idor/profile/1001`）。
                        return _origin + _t.replace("{uid}", uid)
                    return re.sub(r"/\d+(?=[/?#]|$)", f"/{uid}", spec.url, count=1)

                def _shape_spec(uid: str, _h=h_name):
                    _u = _shape_url(uid)
                    if _h:
                        _hdrs = dict(getattr(spec, "headers", {}) or {})
                        _hdrs[_h] = uid
                        return replace(spec, url=_u, headers=_hdrs)
                    return replace(spec, url=_u)

                # 1) 属主基线：匿名拿属主 uid，若响应已含隐私标记 ⇒ 该数据本就公开，跳过
                b_spec = _shape_spec(base_uid)
                b_resp, _ = await self._send(b_spec)
                b_text = b_resp[1] if isinstance(b_resp, tuple) and len(b_resp) > 1 else ""
                if re.search(a_marker, b_text or "", re.IGNORECASE):
                    continue
                # 2) 换成他人 uid：仍读到隐私标记 ⇒ 匿名越权证实
                for uid in probe_uids:
                    p_spec = _shape_spec(uid)
                    if not h_name and p_spec.url == b_spec.url:
                        continue  # 该端点不含此形状（无该路径数字 / 无该参数）→ 跳过
                    p_resp, _ = await self._send(p_spec)
                    p_text = p_resp[1] if isinstance(p_resp, tuple) and len(p_resp) > 1 else ""
                    if not re.search(a_marker, p_text or "", re.IGNORECASE):
                        continue
                    status = p_resp[0] if isinstance(p_resp, tuple) else 0
                    where = h_name or q_param or "路径段"
                    ev = (f"匿名差分：无凭据 {base_uid}（属主基线）不含隐私标记 {a_marker!r}，"
                          f"而 {where}={uid} 读到他人数据 → 对象级越权（IDOR）证实（anon_probe）")
                    return self._finding(decl, None, uid, p_spec, status, ev, "<idor-anon-probe>")

        # ---- 多会话双身份（owner / attacker） ----
        owner_h = dict(ex.get("owner_headers") or {})
        attacker_h = dict(ex.get("attacker_headers") or {})
        marker = str(ex.get("owner_marker") or "")
        if not marker:
            return None
        base_hdrs = dict(getattr(spec, "headers", {}) or {})
        # 1) 属主身份：确认属主数据存在
        o_spec = replace(spec, headers={**base_hdrs, **owner_h})
        o_resp, _ = await self._send(o_spec)
        o_text = o_resp[1] if isinstance(o_resp, tuple) and len(o_resp) > 1 else ""
        if not re.search(marker, o_text or "", re.IGNORECASE):
            return None
        # 2) 非属主身份：访问同一资源，若仍读到属主数据 → IDOR 证实
        a_spec = replace(spec, headers={**base_hdrs, **attacker_h})
        a_resp, _ = await self._send(a_spec)
        a_text = a_resp[1] if isinstance(a_resp, tuple) and len(a_resp) > 1 else ""
        if re.search(marker, a_text or "", re.IGNORECASE):
            status = a_resp[0] if isinstance(a_resp, tuple) else 0
            ev = (f"多会话比对：属主（{owner_h}）与非属主（{attacker_h}）两种身份均读到"
                  f"属主数据（标记 {marker!r}）→ 对象级越权（IDOR）证实")
            return self._finding(decl, None, "", a_spec, status, ev, "<idor-multisession>")
        return None

    async def _probe_credential_binding(self, spec, decl: VulnSpec) -> Optional[Dict]:
        """凭证绑定差分：同一枚凭证配不同身份提交，两次都被接受 ⇒ 凭证未与账号绑定。

        典型危害面：重置口令 / 找回 / 激活 / 邀请 类接口把 token 直接当"通行证"，
        但不校验 token 属于哪个账号——拿到任意一枚有效凭证即可改掉任何人的密码。

        四条判据缺一不可（缺任一条都会退化成误报）：
          1) 路径语义像凭证消费动作；
          2) 两次提交都落在 2xx/3xx；
          3) 两次响应都不含拒绝措辞；
          4) **各自按所给身份生效**（ident_a 出现在 A 的响应里、ident_b 出现在 B 的
             响应里）——这条挡住了"服务端回了个固定页"的假阳性。
        """
        if not _CRED_CONSUME_RE.search(_path_of_url(spec.url)):
            return None
        token = "vulnclaw_binding_probe_tok"
        ident_a, ident_b = "vulnclaw_probe_owner", "vulnclaw_probe_other"
        tok_name = _pick_query_name(spec.url, _TOKEN_PARAM_RE) or "token"
        id_name = _pick_query_name(spec.url, _IDENT_PARAM_RE) or "user"

        def _shape(ident: str):
            url = _set_query_value(spec.url, tok_name, token)
            url = _set_query_value(url, id_name, ident)
            return replace(spec, url=url)

        spec_a, spec_b = _shape(ident_a), _shape(ident_b)
        if spec_a.url == spec_b.url:
            return None  # 该端点不含身份参数（追加后仍相同）→ 不适用
        resp_a, _ = await self._send(spec_a)
        resp_b, _ = await self._send(spec_b)
        st_a = resp_a[0] if isinstance(resp_a, tuple) else 0
        st_b = resp_b[0] if isinstance(resp_b, tuple) else 0
        text_a = resp_a[1] if isinstance(resp_a, tuple) and len(resp_a) > 1 else ""
        text_b = resp_b[1] if isinstance(resp_b, tuple) and len(resp_b) > 1 else ""
        if not (200 <= int(st_a or 0) < 400) or not (200 <= int(st_b or 0) < 400):
            return None
        if _CRED_REJECT_RE.search(text_a or "") or _CRED_REJECT_RE.search(text_b or ""):
            return None
        if ident_a not in (text_a or "") or ident_b not in (text_b or ""):
            return None
        ev = (f"凭证绑定差分：同一枚凭证 {tok_name}={token!r} 分别以 {id_name}={ident_a!r} 与 "
              f"{id_name}={ident_b!r} 提交，两次均被接受（{st_a}/{st_b}）且各自按所给身份生效 "
              f"→ 凭证未与账号绑定，可用他人凭证重置/激活任意账号（越权）")
        return self._finding(decl, None, "", spec_b, st_b, ev, "<idor-credential-binding>")

    # ------------------------------------------------------------------
    async def _probe_flow(self, spec, decl: VulnSpec) -> Optional[Dict]:
        """多请求流程 oracle（有状态）：先按声明把 payload 写入一个可控点，再回读另一端点，
        对**回读响应**做断言。用于单请求看不见的存储型/二次漏洞：
          · mode=unescaped_reflect：回读响应中 payload 未被 HTML 转义 → 存储型 XSS 证实；
          · mode=regex：回读响应命中特征（如 SQL 报错）→ 二次注入证实。
        只有"写进去 & 读出来还在"才算，天然排除"未真正存储"的假象。"""
        ex = decl.detect.extra or {}
        fl = ex.get("flow") or {}
        w = fl.get("write") or {}
        r = fl.get("read") or {}
        ast = fl.get("assert") or {}
        w_path, r_path = w.get("path"), r.get("path")
        if not w_path or not r_path:
            return None
        from urllib.parse import urlencode, urlparse
        _u = urlparse(spec.url)
        if _u.path not in (w_path, r_path):
            return None  # 只在自身流程端点触发，避免在无关端点写入而误报
        base = f"{_u.scheme}://{_u.netloc}"
        read_url = base + r_path
        mode = str(ast.get("mode") or "unescaped_reflect")
        pats = [re.compile(p, re.IGNORECASE) for p in (ast.get("patterns") or [])]
        for payload in list(decl.payloads)[: decl.max_payloads]:
            w_url = base + w_path + "?" + urlencode({str(w.get("param") or "q"): payload})
            await self._send(spec_from_url(w_url, str(w.get("method") or "GET")))  # 写入
            r_spec = spec_from_url(read_url, "GET")
            resp, _ = await self._send(r_spec)  # 回读
            if not isinstance(resp, tuple) or len(resp) < 2:
                continue
            status, text = resp[0], resp[1] or ""
            if mode == "unescaped_reflect":
                if payload and payload in text and not self._is_html_escaped(payload, text):
                    ev = (f"流程型：写入 {w_path} 后回读 {r_path}，payload {payload!r} 未被转义"
                          f"（可执行）→ 存储型 XSS 证实")
                    return self._finding(decl, None, payload, r_spec, status, ev, "<flow-stored-xss>")
            else:
                for pat in pats:
                    if pat.search(text):
                        ev = (f"流程型：写入 {w_path} 后回读 {r_path} 命中 {pat.pattern!r}"
                              f"（payload {payload!r}）→ 二次注入证实")
                        return self._finding(decl, None, payload, r_spec, status, ev,
                                             "<flow-second-order>")
        return None

    # ------------------------------------------------------------------
    async def _probe_dom_xss(self, spec, decl: VulnSpec) -> Optional[Dict]:
        """浏览器执行 oracle（DOM 型 XSS）：经渲染会话打开带 payload 的 URL，监听 dialog(alert)。

        **只有真的弹出 dialog 才算命中**——渲染不可用/未触发一律不报，避免把"渲染失败"
        伪装成漏洞；且仅在声明自身端点触发，防止在无关端点空跑浏览器。"""
        from urllib.parse import quote, urlparse
        ex = decl.detect.extra or {}
        dom_path = str(ex.get("path") or "")
        if not dom_path or urlparse(spec.url).path != dom_path:
            return None
        try:
            from vulnclaw.core.render_session import RenderSession, render_available
        except Exception:  # noqa: BLE001
            return None
        if not render_available():
            return None  # 无浏览器后端 → 不报（宁可漏报，不可误报）
        base = spec.url.split("#")[0]
        inject = str(ex.get("inject") or "hash")
        param = str(ex.get("param") or "q")
        async with RenderSession() as rs:
            if rs is None:
                return None
            for payload in list(decl.payloads)[: decl.max_payloads]:
                if inject == "hash":
                    url = base + "#" + payload
                else:
                    sep = "&" if "?" in base else "?"
                    url = base + sep + param + "=" + quote(payload)
                res = await rs.render_for_dialog_ex(url)
                if res is not None:
                    dialog_hit, runtime_hits = res
                    if dialog_hit:
                        ev = (f"浏览器执行：{inject} 注入 payload {payload!r} 后触发 alert → "
                              f"DOM sink 可执行，DOM 型 XSS 证实")
                        return self._finding(decl, None, payload, spec, 200, ev, "<dom-xss>")
                    # P3-10：静默 DOM XSS（无弹窗）——但**必须确认是 payload 到达了 sink**：
                    # 页面自身 JS 初始化也会调用 innerHTML 等，若不关联 payload 会全站误报。
                    if runtime_hits:
                        _core = (payload.replace('<', '').replace('>', '')
                                 .replace('"', '').replace("'", "").strip()[:24])
                        _hit_by_payload = [
                            h for h in runtime_hits
                            if _core and _core.lower() in str(h.get("detail", "")).lower()
                        ]
                        if _hit_by_payload:
                            from vulnclaw.core.js_hooks import summarize_hits
                            sinks = summarize_hits(_hit_by_payload) or "unknown sink"
                            ev = (f"浏览器运行时监控：payload {payload!r} 数据流到达 [{sinks}] → "
                                  f"静默 DOM 型 XSS（无弹窗）证实")
                            return self._finding(decl, None, payload, spec, 200, ev, "<dom-xss>")
        return None

    # ------------------------------------------------------------------
    async def _probe_biz(self, spec, decl: VulnSpec) -> Optional[Dict]:
        """业务逻辑 oracle（不变量断言）：不看注入语法，而看**业务规则是否被遵守**。

          · mode=violation：把非法业务值（负数/零/超限）发给下单/计价点，
            若服务端接受并回显异常结果 → 业务校验缺失（不变量被破坏）；
          · mode=repeatable：把一次性操作（领券/核销）连续发两次，两次都成功
            → 可重复使用（不变量被破坏）。
        只在声明自身端点触发，避免在无关端点误判。

        载体（2026-10-31）：path / param / value 都是**列表**，一份声明要覆盖多个
        靶场的不同形态；`logic.json` 声明"该路径用 JSON body 承载"（按 path 门控），
        `logic.echo_keys` 声明"这些响应键若原样回显提交值，即视为客户端金额采信"
        （服务端没有重算，只把客户端的数字抄回来）。
        """
        from urllib.parse import urlencode, urlparse
        ex = decl.detect.extra or {}
        lg = ex.get("logic") or {}

        def _as_list(v) -> List[str]:
            if isinstance(v, (list, tuple)):
                return [str(x) for x in v if str(x)]
            if v is None or v == "":
                return []
            return [str(v)]

        _u = urlparse(spec.url)
        cur_path = _u.path or ""
        paths = _as_list(lg.get("path"))
        if not paths or cur_path not in paths:
            return None
        path = cur_path
        base = f"{_u.scheme}://{_u.netloc}"
        method = str(lg.get("method") or "GET")
        params = _as_list(lg.get("param")) or ["q"]
        mode = str(lg.get("mode") or "violation")
        tpl_cfg = lg.get("json") or {}

        def _url(value: str, param: str) -> str:
            return base + path + "?" + urlencode({param: value})

        def _json_body(value: str):
            """按 path 门控的 JSON body 模板；模板里的 `{value}` 递归替换成待提交值。"""
            if not isinstance(tpl_cfg, dict) or not tpl_cfg:
                return None
            if str(tpl_cfg.get("path") or "") != path:
                return None
            template = tpl_cfg.get("template")
            if template is None:
                return None

            def _sub(node):
                if isinstance(node, str):
                    return node.replace("{value}", value)
                if isinstance(node, list):
                    return [_sub(x) for x in node]
                if isinstance(node, dict):
                    return {k: _sub(v) for k, v in node.items()}
                return node

            body = _sub(template)
            return body if isinstance(body, dict) else None

        def _attempts(value: str, param: str) -> List[Any]:
            """该值在这条路径上的所有可选载体：JSON body（若模板声明了）+ query/form。

            两种形态都要试，不是二选一：同名路径在不同实现里承载方式不同——
            8090 的 /api/order 只读 query，8791 的 /api/order 只读 JSON body。
            只发其中一种就是把另一种形态的漏洞整体让掉（实测：只发 body 时
            8090 /api/order?price=100 由 TP 变 FN）。
            """
            out_specs: List[Any] = []
            body = _json_body(value)
            if body is not None:
                out_specs.append(spec_from_url(base + path, "POST", json_obj=body))
            out_specs.append(spec_from_url(_url(value, param), method))
            return out_specs

        def _echo_hit(text: str, value: str) -> str:
            keys = _as_list(lg.get("echo_keys"))
            if not keys or not text:
                return ""
            try:
                obj = json.loads(text)
            except Exception:  # noqa: BLE001 - 非 JSON 响应不算回显证据
                return ""
            if not isinstance(obj, dict):
                return ""
            for k in keys:
                if k in obj and obj.get(k) is not None:
                    if str(obj.get(k)).strip() == str(value).strip():
                        return k
            return ""

        if mode == "repeatable":
            _vals = _as_list(lg.get("value")) or [""]
            succ = [re.compile(p, re.IGNORECASE) for p in (lg.get("success_patterns") or [])]
            for _i, param in enumerate(params):
                value = _vals[_i % len(_vals)]
                for attempt in _attempts(value, param):
                    hits = 0
                    for _ in range(2):  # 同一一次性操作连发两次
                        resp, _el = await self._send(attempt)
                        if not isinstance(resp, tuple) or len(resp) < 2:
                            continue
                        text = resp[1] or ""
                        if succ:
                            _ok = any(p.search(text) for p in succ)
                        else:
                            _ok = 200 <= int(resp[0] or 0) < 400
                        if _ok:
                            hits += 1
                    if hits >= 2:
                        ev = (f"业务不变量：一次性操作 {value!r} 连续两次均成功"
                              f"（{path} 参数 {param}）→ 可重复使用，业务逻辑漏洞证实")
                        return self._finding(decl, None, value, spec, 200, ev,
                                             "<biz-repeatable>")
            return None

        viol = [re.compile(p, re.IGNORECASE)
                for p in ((lg.get("violation") or {}).get("patterns") or [])]
        for payload in list(decl.payloads)[: decl.max_payloads]:
            for param in params:
                for attempt in _attempts(payload, param):
                    resp, _el = await self._send(attempt)
                    if not isinstance(resp, tuple) or len(resp) < 2:
                        continue
                    text = resp[1] or ""
                    for pat in viol:
                        if pat.search(text):
                            ev = (f"业务不变量：非法业务值 {payload!r} 被服务端接受"
                                  f"（{path} 命中 {pat.pattern!r}）→ 业务校验缺失")
                            return self._finding(decl, None, payload, spec, resp[0], ev,
                                                 "<biz-violation>")
                    _k = _echo_hit(text, payload)
                    if _k:
                        ev = (f"业务不变量：客户端金额采信 —— 服务端未重算，把提交的 {_k}={payload!r} "
                              f"原样接受并回显（{path}）→ 价格/数量可被客户端篡改")
                        return self._finding(decl, None, payload, spec, resp[0], ev,
                                             "<biz-violation>")
        return None

    # ------------------------------------------------------------------
    @staticmethod
    def _component_top_hit(rule, text: str):
        """在 component 型命中里挑**最严重的那条**（找不到命中返回 None）。

        为什么不能像以前那样直接取 `hits[0]`：一条 `dependency_manifest` 声明要同时
        覆盖整类依赖清单，同一个页面里可能既有 `log4j-core 2.14.1`（CVE-2021-44228，
        JNDI RCE，Critical）又有 `npm:debug 2.6.8`（CVE-2017-16137，正则 ReDoS，Low）。
        签名在 `_BUILTIN` 里的书写顺序决定 `hits[0]` 是谁 —— 让顺序决定告警级别，
        等于把「这页最严重能被打成什么样」交给一个无关的排版细节。

        签名未声明 `severity`（第 4 元素为空串）时按 -1 排序，此时回落到 `hits[0]`
        保持改造前行为 —— 没定级的签名不该被别的签名的定级影响。
        """
        hits = rule.component_hits(text or "")
        if not hits:
            return None
        best = hits[0]
        best_rank = _sev_rank(best[3] if len(best) > 3 else "")
        for hit in hits[1:]:
            rank = _sev_rank(hit[3] if len(hit) > 3 else "")
            if rank > best_rank:
                best, best_rank = hit, rank
        return best

    def _judge(
        self,
        decl: VulnSpec,
        payload: str,
        resp: Tuple[int, str],
        baseline: Tuple[int, str],
        delta_t: float,
        headers: Optional[Dict] = None,
        benign_text: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """按声明的 oracle 判定（执行器唯一"认识"漏洞语义的地方，且是通用四类）。

        `benign_text`：同一可控点用**无害值**请求得到的响应体。为什么需要它——
        调用方传进来的 `spec.url` 往往已经把攻击载荷写进去了（评测器按 GT 端点造
        spec），于是"响应里出现了载荷"这条判据恒真。拿无害值的响应做对照，才能
        区分"服务端采信了注入值"与"它只是把我发的东西原样回显"。
        """
        rule = decl.detect
        status, text = resp
        kind = rule.type

        # 上下文约束：如 XSS 要求 HTML 响应（JSON 回显不执行，判了就是误报）
        if rule.require_content_type:
            ctype = ""
            for k, v in (headers or {}).items():
                if str(k).lower() == "content-type":
                    ctype = str(v)
                    break
            if rule.require_content_type.lower() not in ctype.lower():
                return False, ""

        if kind == DETECT_REGEX:
            for pat in rule.compiled():
                m = pat.search(text or "")
                if bool(m) != bool(rule.negative):
                    if rule.negative:
                        return False, ""
                    snippet = (text[max(0, m.start() - 30): m.end() + 30]).replace("\n", " ")
                    return True, f"响应命中特征 {pat.pattern!r}: ...{snippet}..."
            return rule.negative, ("（未命中负向特征）" if rule.negative else "")

        if kind == DETECT_COMPONENT:
            top = self._component_top_hit(rule, text or "")
            if top:
                return True, top[2]
            return False, ""

        if kind == DETECT_REFLECT:
            core = str(rule.extra.get("core") or payload)
            base_text = baseline[1] or ""
            # 基线里已存在的字符串不算反射（避免把正常回显当漏洞）
            if core in (text or "") and core not in base_text:
                # 转义检查：core 虽出现，但 HTML 元字符已被转义 -> 不可执行，不算漏洞
                if self._is_html_escaped(payload, text):
                    return False, ""
                return True, f"载荷核心 {core!r} 出现在响应中（基线中不存在）"
            return False, ""

        if kind == DETECT_TIME:
            if delta_t >= rule.threshold:
                return True, f"相对基线延时 {delta_t:.2f}s >= 阈值 {rule.threshold}s"
            return False, ""

        if kind == DETECT_DIFF:
            ratio = self._diff_ratio(baseline[1] or "", text or "")
            if ratio >= (rule.threshold or 0.3):
                return True, f"响应与基线差异 {ratio:.0%} >= 阈值 {rule.threshold or 0.3:.0%}"
            return False, ""

        if kind == DETECT_HEADER:
            def _hval(name: str) -> str:
                for k, v in (headers or {}).items():
                    if str(k).lower() == name.lower():
                        return str(v)
                return ""

            if rule.header_absent:
                if status == 0 and not headers:
                    return False, ""  # 请求失败/无响应 → 不判（避免把"没拿到响应"当成"缺头"）
                if rule.header_name and not _hval(rule.header_name):
                    return True, f"响应缺失安全头 {rule.header_name}"
                return False, ""
            target = (_hval(rule.header_name) if rule.header_name
                      else "\n".join(f"{k}: {v}" for k, v in (headers or {}).items()))
            for pat in rule.compiled():
                if pat.search(target or ""):
                    return True, (f"响应头 {rule.header_name or '*'} 命中 {pat.pattern!r}"
                                  f"：{target[:60]}")

            # 结构化 body 字段形态：部分实现不发 3xx + Location，而把跳转目标塞进
            # JSON 字段（8791 /api/redirect 的 `location`）。只look响应头会整体判 FN。
            _bf = str((rule.extra or {}).get("body_field") or "")
            if _bf:
                def _field(raw: Optional[str]):
                    if not raw:
                        return None
                    try:
                        obj = json.loads(raw)
                    except Exception:  # noqa: BLE001 - 非 JSON 响应无字段可比
                        return None
                    if isinstance(obj, dict) and _bf in obj:
                        return obj.get(_bf)
                    return None

                _val = _field(text)
                _bval = _field(benign_text)
                # 没有无害基线就无法排除"恒真回显"，一律不判（宁可漏报）
                if _val is not None and _bval is not None and str(_val) != str(_bval):
                    _sval = str(_val)
                    for pat in rule.compiled():
                        if pat.search(_sval):
                            return True, (f"响应体字段 {_bf} 采信了注入值并被服务端接受"
                                          f"（{_sval[:60]}，命中 {pat.pattern!r}）")
            return False, ""

        return False, ""

    # ------------------------------------------------------------------
    async def _probe_oob(self, spec, decl: VulnSpec) -> Optional[Dict]:
        """带外回连（OOB）：注入回调地址 → 目标侧主动回连 → 证实**盲**漏洞（盲 SSRF/RCE/XXE）。

        与其它 oracle 的根本区别：**证据不在响应里**，而在"目标是否回连了我们"。
        两个前提缺一不可，否则一律不探测（fail-closed：宁可漏报，绝不误报）：
          1) settings.oob_base_url   回调基址（注入到载荷里）
          2) settings.oob_hits_file  命中通道（监听器把每次回调的路径逐行写入）
        仅对 extra.path 指定的端点触发，避免对无关端点空跑等待。
        """
        ex = decl.detect.extra or {}
        want_path = str(ex.get("path") or "")
        if want_path and urlparse(spec.url).path != want_path:
            return None
        base = str(settings.oob_base_url or "").strip().rstrip("/")
        hits_file = str(settings.oob_hits_file or "").strip()
        if not base or not hits_file:
            return None
        wait_s = float(settings.oob_wait_seconds or 6.0)
        token = f"vlc{int(time.time() * 1000)}{random.randint(1000, 9999)}"
        payload = f"{base}/{token}"

        point = mutated = None
        for p in enumerate_points(spec):
            loc = getattr(getattr(p, "location", None), "value", str(getattr(p, "location", "")))
            if not decl.applies_to(loc, str(p.name)):
                continue
            point = p
            mutated = render(spec, point, payload)
            await self._send(mutated)  # 注入：让目标去取该地址（响应内容无关）
            break
        if point is None or mutated is None:
            return None

        loc = getattr(getattr(point, "location", None), "value", str(getattr(point, "location", "")))
        deadline = time.time() + wait_s
        while time.time() < deadline:
            if self._oob_token_seen(hits_file, token):
                return self._finding(
                    decl, point, payload, mutated, 200,
                    f"目标侧主动回连 {base}/{token}（带外证据：响应中无任何痕迹）", loc)
            await asyncio.sleep(0.5)
        return None

    @staticmethod
    def _oob_token_seen(hits_file: str, token: str) -> bool:
        """轮询命中通道（文件）里是否出现本次回调 token。"""
        try:
            with open(hits_file, "r", encoding="utf-8", errors="ignore") as fh:
                return token in fh.read()
        except OSError:
            return False

    # ------------------------------------------------------------------
    async def _send(self, spec) -> Tuple[Any, float]:
        """发送请求并测量耗时（供 time 型 oracle 使用）。"""
        start = time.perf_counter()
        try:
            if self.requester is not None:
                resp = await self.requester(spec)
            else:
                kw = dict(spec.to_send_kwargs())
                # `allow_redirects=False`：开放重定向的证据只在 3xx 的 Location 头里，
                # 跟随跳转就等于把证据扔掉（hard_lab /open_redirect 恒 FN 的根因）。
                kw.setdefault("allow_redirects", False)
                # `no_dedup=True`：同一 URL 反复请求是差分判据的本体（身份/载荷变体），
                # 被去重层回放首次响应会让"两侧响应相同"恒成立（/api/me 恒 FN 的根因）。
                kw["no_dedup"] = True
                if str(spec.method).upper() == "GET":
                    resp = await async_get(spec.url, session=self.session,
                                           headers=kw.get("headers"),
                                           timeout=self.timeout, no_retry=True,
                                           allow_redirects=False, no_dedup=True)
                else:
                    resp = await async_post(spec.url, session=self.session,
                                            timeout=self.timeout, no_retry=True, **kw)
        except Exception as exc:  # noqa: BLE001 - 单请求失败不阻断
            logger.debug(f"vulnspec 请求失败: {exc}")
            resp = (0, "", {})
        # 归一化：任何"非规范响应"（自定义 requester 可能返回 None / 2-tuple；
        # 或响应头不是 dict）一律视作请求失败并告警——否则 run() 会静默 continue
        # （request_errors 仍为 0 却判不出），把"没拿到响应"伪装成"目标干净/未命中"。
        if not (isinstance(resp, tuple) and len(resp) == 3):
            logger.warning("vulnspec 响应非 3-tuple，按请求失败处理: %r", resp)
            resp = (0, "", {})
        elif not isinstance(resp[2], dict):
            logger.warning("vulnspec 响应头非 dict(%s)，按缺响应头处理",
                           type(resp[2]).__name__)
            resp = (0, resp[1], {})
        if isinstance(resp, tuple) and resp and resp[0] == 0:
            # 状态 0 = 根本没拿到响应（网络/代理/DNS）。计数以便上层把"执行失败"
            # 与"目标干净"区分开；不阻断探测本身。
            self.request_errors += 1
        return resp, time.perf_counter() - start

    @staticmethod
    def _is_html_escaped(payload: str, text: str) -> bool:
        """判断反射内容是否已被 HTML 转义（转义后不可执行，不算漏洞）。

        典型误报：站点正确地把 `<` 转成 `&lt;`，响应里仍能搜到 payload 的"核心词"，
        但它不会被执行——此时若只做字符串匹配就会误报 XSS。
        """
        if not payload or not text:
            return False
        metas = [ch for ch in ("<", ">", '"', "'") if ch in payload]
        if not metas:
            return False  # 载荷本身不含 HTML 元字符，无需转义判断
        low = text.lower()
        # payload 原样出现 -> 未被转义（可执行）
        if payload.lower() in low:
            return False
        # 转义实体版本出现 -> 已转义（不可执行）。
        # 见 docs/records/incidents/2026-09-12-vulnspec-external-fp.md —— 早期漏替换单引号
        #   `'` → `&#39;`，于是 `'><svg/onload=alert(1)>` 这类载荷明明被转义却被判
        #   "未转义"而误报 XSS。
        escaped_variant = (payload.replace("&", "&amp;").replace("<", "&lt;")
                                  .replace(">", "&gt;").replace('"', "&quot;")
                                  .replace("'", "&#39;"))
        if escaped_variant.lower() in low:
            return True
        # 容错：部分实现把单引号转成命名实体 &apos; / &quot; 混用
        for alt in (escaped_variant.replace("&#39;", "&apos;"),
                    escaped_variant.replace("&#39;", "&quot;")):
            if alt.lower() in low:
                return True
        # 兜底：payload 的每个元字符都能在响应中找到实体形式（原样形式已排除）
        for ch, ent in (("<", "&lt;"), (">", "&gt;"), ('"', "&quot;")):
            if ch in payload and ent not in low:
                return False
        if "'" in payload and not ("&#39;" in low or "&apos;" in low):
            return False
        return True

    @staticmethod
    def _diff_ratio(a: str, b: str) -> float:
        if not a and not b:
            return 0.0
        la, lb = max(1, len(a)), max(1, len(b))
        length_part = abs(lb - la) / la * 0.35
        if la > 50 and lb > 50:
            wa, wb = set(a.split()), set(b.split())
            content = 0.0
            if wa and wb:
                union = wa | wb
                if union:
                    content = 1 - len(wa & wb) / len(union)
        else:
            content = 1.0 - difflib.SequenceMatcher(None, a, b).ratio()
        return min(1.0, length_part + content * 0.6)

    @staticmethod
    def _finding(decl, point, payload, mutated_spec, status, evidence, loc,
                 severity: Optional[str] = None,
                 cvss: Optional[float] = None) -> Dict:
        """把一次 oracle 命中转成 finding。

        `severity` / `cvss` 是**本次命中的**覆盖值（默认 None = 沿用声明级）：
        同一条声明可能被不同严重度的具体命中触发（component 型最典型 —— 一个页面
        同时命中 log4j2 RCE 与 debug ReDoS），声明级只能填一个值。给了 `severity`
        却没给 `cvss` 时按档位中位补齐，否则报告里会出现
        "severity=Critical / cvss=6.1" 这种自相矛盾。
        """
        _sev = str(severity or decl.severity or "")
        if cvss is not None:
            _cvss = cvss
        elif severity:
            _cvss = _SEV_CVSS.get(_sev.strip().lower(), decl.cvss)
        else:
            _cvss = decl.cvss
        # `mutated_spec` 正常情况下是 RequestSpec（带 .url）；severity 通道的单元
        # 守卫直接传声明本体来验证 override↔cvss 联动。用 getattr 兜底，避免
        # "为测一处定级而被迫先造一个完整请求"；真实链路行为不变（RequestSpec 必带 url）。
        return {
            "url": str(getattr(mutated_spec, "url", "") or ""),
            "type": decl.id,
            "title": decl.name,
            "category": decl.category,
            "severity": _sev,
            "cvss": _cvss,
            "confidence": decl.confidence,
            "parameter": point.label() if point else "<header-oracle>",
            "payload": payload,
            "evidence": (f"{point.label()} 注入 {payload!r} -> HTTP {status}；{evidence}" if point else f"注入声明级头 -> HTTP {status}；{evidence}"),
            "description": (
                f"按声明 `{decl.id}`（{decl.name}）在可控点 `{point.label() if point else '<header-oracle>'}` 注入载荷后，"
                f"oracle 判定命中：{evidence}"
            ),
            "remediation": decl.remediation,
            "recommendation": decl.recommendation,
            "method": f"vulnspec:{decl.id}",
            "point_location": loc,
        }


__all__ = ["SpecRunner"]
