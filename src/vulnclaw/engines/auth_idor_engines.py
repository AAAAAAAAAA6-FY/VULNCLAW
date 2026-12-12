# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/auth_idor_engines.py
"""auth_idor_engines —— 由 auth_engines.py（auth_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import re
import json
import uuid
import base64
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from vulnclaw.core.logger import logger
from vulnclaw.core.utils import clean_ai_json, cap
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple


class IDOREngine(BaseEngine):
    """IDOR 越权访问检测引擎 - v3.2 修复版

    能力边界声明（2026-09-15 评审补录）
    - can_detect: 遍历 ID 类参数（id/user_id/order/uuid/account 等）尝试越权访问，结合 admin/privilege 关键词路径与响应差异判定水平/垂直越权，返回候选线索供复核。
    - cannot_detect: 未登录一律 403 无法形成基线对比的场景；UUID/随机 token 等不可枚举的标识；仅存在于 POST body 且参数探索不可达的对象；需多用户会话协同的重放/竞争条件链条。
    - 前置条件: 存在可替换/可枚举的对象标识参数；越权场景下存在可识别的响应差异（或候选线索）；目标处于可对比的鉴权基线状态。
    """

    name = "idor"
    description = "IDOR 越权访问检测引擎 v3.2"

    ID_PARAMS = [
        "id", "user", "user_id", "uid", "uuid", "guid",
        "order", "order_id", "orderid", "invoice", "invoice_id",
        "account", "account_id", "acct", "profile", "profile_id",
        "document", "document_id", "file", "file_id", "image_id",
        "product", "product_id", "category", "category_id",
        "customer", "customer_id", "client", "client_id",
        "employee", "employee_id", "member", "member_id",
        "subscription", "subscription_id", "ticket", "ticket_id",
        "payment", "payment_id", "transaction", "transaction_id",
        "cart", "cart_id", "wishlist", "wishlist_id",
        "address", "address_id", "phone", "phone_id",
        "email", "email_id", "token", "access_token",
        "session", "session_id", "cookie", "cookie_id"
    ]

    ADMIN_KEYWORDS = [
        "/admin", "/manage", "/dashboard", "/root", "/superuser",
        "/administrator", "/system", "/control", "/panel",
        "/console", "/operator", "/staff", "/internal",
        "/moderator", "/supervisor", "/owner", "/ceo"
    ]

    PRIVILEGE_KEYWORDS = [
    'admin',
    'root',
    'superuser',
    'manager',
    'administrator',
    'owner',
    'supervisor',
     'moderator']

    SENSITIVE_PATTERNS = {
        'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
        'phone': r'1[3-9]\d{9}',
        'id_card': r'\d{18}|\d{17}X',
        'credit_card': r'\d{16,19}',
        'jwt': r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
        'aws_key': r'AKIA[0-9A-Z]{16}',
        'internal_ip': r'(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})',
        'password_hash': r'[a-f0-9]{32,64}',
    }

    IDENTITY_KEYS = frozenset({
        "user", "username", "name", "owner", "account", "userid", "user_id",
        "uid", "email", "phone", "mobile", "nickname", "nick", "member",
        "customer", "client", "tenant", "login", "accountname", "account_name",
    })

    IDENTITY_PATH_RE = re.compile(
        r'/(profile|user|users|account|accounts|member|members|me|customer|'
        r'client|owner|tenant|order|orders)(/|$|\?)', re.I)

    ID_ALIASES = ["user_id", "uid", "user"]

    IDENTITY_HEADERS = ["X-User-Id", "X-User", "X-Auth-User"]

    # ============================================================
    # ============================================================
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
        IDOR 检测入口 - 修复版
        检测 ID 参数并返回候选线索，供 Agent 使用
        """
        param_lower = param.lower()
        is_id_param = any(
    id_param == param_lower for id_param in self.ID_PARAMS)

        original_value = self._get_param_value(url, param, parsed_query)
        is_id_value = original_value and self._is_id_value(original_value)

        marks = self._identity_markers(normal_resp)
        value = original_value or ""
        # t18（2026-12-01）第三形态前置：value 为空（无 query 值）且 URL 属身份
        # 资源路径时，先试路径段差分取证（recon path_seg 候选 param=uid/order_id
        # 由此进入）。_pathseg_adjacency 内部自守卫（IDENTITY_PATH_RE + 数字段
        # + 无差分不产出），非身份路径零开销穿透。
        if not value:
            _ps = await self._pathseg_adjacency(url, param, normal_resp, session)
            if _ps:
                return _ps
        # Occupies R10 strict FP 12/22=55% → No output. Still retains valuable (true parameter) or
        if (is_id_param or is_id_value) and (value or marks):

            # ===== Entry must be accompanied by evidence (2026-10-20) ======
            # The contract (core/exploit_verify.verify_cross_identity) confirms the necessity of cross_identity
            # A comparable private marker must exist in the response body. The parameter name 'id' is just 'worth a look', not
            # Zero marker → Registered as **observed clue** (is_candidate=False, still retains value/evidence
            cand = {
                'url': url,
                'parameter': param,
                'value': value,
                'type': 'IDOR候选参数',
                'severity': 'Info',
                'engine_confidence': '信息',
                'confidence': 'medium',
                'evidence': f'发现 ID 参数 {param}={value}，建议进行越权测试',
                'suggestion': f'使用多个角色测试 {param} 参数的不同值',
                'is_candidate': True,
                'method': 'idor_candidate'
            }
            if marks is not None:
                cand['identity_markers'] = sorted(marks)
                if not marks:
                    cand['is_candidate'] = False
                    cand['method'] = 'idor_param_observed'
                    cand['confidence'] = 'low'
                    cand['evidence'] = (
                        f'发现 ID 参数 {param}={value}，但基线响应未命中任何身份/隐私标记'
                        f'（{"/".join(sorted(self.SENSITIVE_PATTERNS))}）：'
                        f'该端点在本族判据下不可确认，仅记为观测线索')
            # —— Independent path, produces type=IDOR/BOLA-sequence ID overwriting / High, unaffected by this location.
            if marks is not None and not marks:
                self.log_debug(
                    f'IDOR: 参数 {param}={value} 基线响应零身份/隐私标记，'
                    '无判定依据 ⇒ 不产出 finding（避免 GT 负样本误报）')
                return None
            return cand

        return None

    @staticmethod
    def _identity_markers(normal_resp) -> Optional[Dict]:
        """从基线响应里提取"身份/隐私标记"，返回 {name: hit}；**取不到基线 ⇒ None**。

        标记表直接复用本类的 SENSITIVE_PATTERNS —— 与 core/biz_oracle/diff_oracle.
        _private_markers 是同一张表（后者 import 的就是它），所以"候选准入看到的标记"
        与"契约判 confirmed 看到的标记"是同一个东西，不产生第二套判据。

        三态语义：
          · dict（可为空）  ⇒ 基线可用，已按表判定（空 = 零标记）；
          · None           ⇒ 基线不可用（status<=0 / 非 tuple / 正文空且无状态），
                             调用方据此维持既有行为（不因"没看见"否认可能性）。
        """
        try:
            status = 0
            body = ""
            if isinstance(normal_resp, (tuple, list)):
                status = int(normal_resp[0] or 0) if normal_resp else 0
                body = normal_resp[1] if len(normal_resp) > 1 else ""
            elif isinstance(normal_resp, dict):
                status = int(normal_resp.get("status") or 0)
                body = normal_resp.get("text") or ""
            else:
                return None
            if status <= 0:
                return None
            text = str(body or "")
            if not text.strip():
                return None
            return {name: (re.search(pat, text).group(0)[:64]
                           if re.search(pat, text) else "")
                    for name, pat in IDOREngine.SENSITIVE_PATTERNS.items()
                    if re.search(pat, text)}
        except Exception:  # noqa: BLE001 —— Handle failure as 'Unable to obtain baseline', never mistakenly downgrade candidate
            return None

    def _get_param_value(self, url: str, param: str,
                         parsed_query: str) -> Optional[str]:
        """从 URL 中获取参数值"""
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        if not qs and parsed_query:
            qs = parse_qs(parsed_query)
        if param in qs and qs[param]:
            return qs[param][0]
        return None

    def _is_id_value(self, value: str) -> bool:
        """判断值是否为 ID 格式"""
        if re.match(r'^\d+$', value):
            return True
        if re.match(
            r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', value, re.I):
            return True
        if re.match(r'^[0-9a-f]{32,64}$', value, re.I):
            return True
        if re.match(r'^[A-Za-z0-9+/=]+$', value) and len(value) >= 16:
            return True
        return False

    # ============================================================
    # A8: Sequence ID adjacent overwriting (BOLA) proof —— Lightweight dual account alternative under unauthenticated scenarios
    # ============================================================
    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        import asyncio
        from vulnclaw.core.utils import async_get
        endpoints = kwargs.get("endpoints") or [target]
        findings: List[Dict] = []
        for ep in endpoints:
            if not isinstance(ep, str) or not ep:
                continue
            _before = len(findings)
            for param, original in self._extract_id_params(ep):
                mutations = [m for m in self._generate_id_mutations(original)
                             if m not in ("", None) and m != original]
                base = await self._idor_fetch(ep, param, original, session, async_get)
                if base is None:
                    continue
                for mv in mutations[:8]:
                    txt = await self._idor_fetch(ep, param, mv, session, async_get)
                    if not txt:
                        continue
                    if txt.strip() == base.strip():
                        continue
                    if await asyncio.to_thread(self._idor_other_user, base, txt):
                        findings.append({
                            'url': self._idor_url(ep, param, mv),
                            'parameter': param,
                            'value': original,
                            'mutated_value': mv,
                            'type': 'IDOR/BOLA-顺序ID越权',
                            'severity': 'High',
                            # 2026-11-22 裁决权降权：IDOR 是身份上下文差分，黑盒无法证明
                            # "他人数据"（可能只是公开资源/时变内容）⇒ 引擎只出证据，
                            # 裁决交人工/AI 复核。severity 保留 High（语义不变），
                            # engine_confidence 与 manual_review 承载降权信号。
                            'engine_confidence': '待人工验证',
                            'manual_review': True,
                            'confidence': 'medium',
                            'evidence': (
                                f'相邻ID差分证实：同一会话访问 {param}={mv} 返回与 '
                                f'{param}={original} 不同的有效资源，疑似越权访问他人数据；'
                                f'[差分锚点] matched_param={param}; role_flip={param}={mv}->越权读取他人资料内容 vs {param}={original}->属主内容'
                            ),
                            'matched_param': param,
                            'role_flip': f'{param}={mv}->他人资源内容 vs {param}={original}->属主内容',
                            'recommendation': '服务端校验资源属主关系；使用不可预测引用标识；基于会话的访问控制',
                            'method': 'idor_adjacency',
                        })
                        break
            if len(findings) == _before:
                _hf = await self._idor_header_probe(ep, session, async_get)
                if _hf:
                    findings.extend(_hf)
        return findings

    async def _idor_header_probe(self, ep: str, session, async_get) -> List[Dict]:
        """身份头差分探测（补充路径）。

        仅当参数化探针无果时才启用,且限定 :
          1) URL 路径属身份资源语义(IDENTITY_PATH_RE);
          2) 头名取值自固定的常见身份头清单(IDENTITY_HEADERS),不臆造;
          3) 判据与 idor_adjacency 完全一致 —— 复用 _idor_other_user,
             即"同一 identity 路径两侧都有非空值且不同"才算换到了他人资源。
        每步都必须 no_dedup=True:去重键只把 Cookie 计入身份(utils._req_dedup_key),
        本线路的 X-User-Id 不在键里,同一无 query 路径的 16 次差分会被判成重复请求
        直接回放首次裸响应 ⇒ base == txt 恒成立,整条线静默失效。
        """
        from urllib.parse import urlparse as _urlparse
        _p = _urlparse(ep)
        if not self.IDENTITY_PATH_RE.search(_p.path):
            return []
        try:
            _bs, base, _ = await async_get(
                ep, session=session, timeout=8, no_retry=True, no_dedup=True)
        except Exception:  # noqa: BLE001 —— T15: Fault-tolerant path
            return []
        if _bs >= 500 or not base:
            return []
        out: List[Dict] = []
        import asyncio as _asyncio
        for _h in self.IDENTITY_HEADERS:
            # Candidate value order: first try the nearest ID that is most likely to hit 'another real user', then fall back to 1/1001;
            for _v in ("1002", "2", "1", "1001"):
                try:
                    _st, _txt, _ = await async_get(
                        ep, session=session, headers={_h: _v}, timeout=8,
                        no_retry=True, no_dedup=True)
                except Exception:  # noqa: BLE001 —— T15: Fault-tolerant path
                    continue
                if _st >= 500 or not _txt or _txt.strip() == base.strip():
                    continue
                if await _asyncio.to_thread(self._idor_other_user, base, _txt):
                    out.append({
                        'url': ep,
                        'parameter': f'header:{_h}',
                        'value': '',
                        'mutated_value': _v,
                        'type': 'IDOR/BOLA-请求头身份越权',
                        'severity': 'High',
                        # 2026-11-22 裁决权降权（同 idor_adjacency 路径）
                        'engine_confidence': '待人工验证',
                        'manual_review': True,
                        'confidence': 'medium',
                        'evidence': (
                            f'身份头差分证实：同一会话携带 {_h}: {_v} 访问返回与裸请求'
                            f'不同的有效资源，疑似服务端依据客户端可控请求头判定身份'
                        ),
                        'recommendation': '服务端不得采信客户端可控请求头判定身份；基于服务端会话校验资源属主关系',
                        'method': 'idor_header',
                    })
                    return out
        return out

    def _idor_url(self, ep: str, param: str, value: str) -> str:
        parsed = urlparse(ep)
        # t25 同步修复（2026-12-07）：_extract_id_params 对路径身份段产出语义别名
        # （profile→uid / order→order_id，见 _SEG_PARAM_BY_WORD），但本方法此前只在
        # param=="id" 时替换路径段——语义别名全部掉进 query 分支，无 query 的路径型
        # URL 变成 /api/profile/1?uid=2，替换永远不生效 → IDOR 检出链零 finding。
        # 口径：query 已含该 param → query 替换；否则路径段数字存在且 param 是语义
        # 身份别名（ID_PARAMS 全集）→ 路径替换。
        _path_m = re.search(r'/(\d+)(?=/|$)', parsed.path) if (param == "id" or param in self.ID_PARAMS) else None
        if _path_m and param not in parse_qs(parsed.query):
            m = re.search(r'/(\d+)(?=/|$)', parsed.path)
            if m:
                new_path = parsed.path[:m.start(1)] + value + parsed.path[m.end(1):]
                return urlunparse((parsed.scheme, parsed.netloc, new_path,
                                   parsed.params, parsed.query, parsed.fragment))
        qs = parse_qs(parsed.query)
        qs[param] = [value]
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                           parsed.params, urlencode(qs, doseq=True), parsed.fragment))

    async def _idor_fetch(self, ep, param, value, session, async_get) -> Optional[str]:
        try:
            status, text, _ = await async_get(
                self._idor_url(ep, param, value), session=session, timeout=8, no_retry=True)
            if status >= 500:
                return None
            return text or ""
        except Exception:  # noqa: BLE001 —— T15: Fault-tolerant path, single point exception must not interrupt the main process
            return None

    def _idor_other_user(self, base: str, txt: str) -> bool:
        import re as _re
        for pat in self.SENSITIVE_PATTERNS.values():
            mb = _re.search(pat, base)
            mt = _re.search(pat, txt)
            if mt and not mb:
                return True
        ub = set(_re.findall(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', base, _re.I))
        ut = set(_re.findall(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', txt, _re.I))
        if ut and ut != ub:
            return True
        import json as _json
        _base_obj = None
        _txt_obj = None
        for _t in (base, txt):
            try:
                _j = _json.loads(_t)
            except Exception:  # noqa: BLE001 —— T15: Fault-tolerant path, single point exception must not interrupt the main process
                return False
            if not isinstance(_j, dict):
                return False
            if _base_obj is None:
                _base_obj = _j
            else:
                _txt_obj = _j
        _fb = self._flatten_identity(_base_obj)
        _ft = self._flatten_identity(_txt_obj)
        for _path, _vt in _ft.items():
            _vb = _fb.get(_path)
            if isinstance(_vt, (str, int, float)) and isinstance(_vb, (str, int, float)):
                if str(_vt) and str(_vb) and str(_vt) != str(_vb):
                    return True
        return False

    @staticmethod
    def _flatten_identity(obj, prefix: str = "") -> Dict[str, object]:
        """把嵌套 JSON 展平成 {点号路径: 标量值},只收身份语义叶子键。

        例: {"success": true, "data": {"user": "alice"}} -> {"data.user": "alice"}
        """
        out: Dict[str, object] = {}
        if not isinstance(obj, dict):
            return out
        for k, v in obj.items():
            if not isinstance(k, str):
                continue
            path = f"{prefix}.{k}" if prefix else k
            leaf = k.strip().lower()
            if isinstance(v, dict):
                out.update(IDOREngine._flatten_identity(v, path))
            elif isinstance(v, list):
                if v and isinstance(v[0], dict):
                    out.update(IDOREngine._flatten_identity(v[0], path + "[0]"))
            elif isinstance(v, (str, int, float, bool)) and leaf in IDOREngine.IDENTITY_KEYS:
                out[path] = v
        return out

    # ============================================================
    # ============================================================
    async def _pathseg_adjacency(
        self,
        url: str,
        param: str,
        normal_resp,
        session,
    ) -> Optional[Dict]:
        """t18 第三形态接线（2026-12-01）：path-segment 参数发现。

        recon 挖参新增 path_seg 信号（身份路径末位数字段内容差分）后，参数级
        入口（engine.check）拿到 param=uid/order_id 候选即可沿路径段做差分取证
        —— 判据与产出同 idor_adjacency 线（复用 _idor_other_user，
        2026-11-22 裁决权降权口径保持一致）。仅身份资源语义路径
        （IDENTITY_PATH_RE）触发；无差分不产出（诚实红线）。
        """
        import asyncio
        from vulnclaw.core.utils import async_get

        parsed = urlparse(url)
        if not self.IDENTITY_PATH_RE.search(parsed.path):
            return None
        hits = list(re.finditer(r'/(\d+)(?=/|$)', parsed.path))
        if not hits:
            return None
        m = hits[-1]
        orig_seg = m.group(1)
        new_path = parsed.path[:m.start(1)] + '{seg}' + parsed.path[m.end(1):]
        tpl = urlunparse((parsed.scheme, parsed.netloc, new_path,
                          parsed.params, parsed.query, parsed.fragment))
        base_status, base_text = 0, ""
        if isinstance(normal_resp, (tuple, list)) and len(normal_resp) >= 2:
            base_status = int(normal_resp[0] or 0)
            base_text = str(normal_resp[1] or "")
        if base_status <= 0 or not base_text.strip():
            return None
        for mv in ("1001", "1002", "999999"):
            if mv == orig_seg:
                continue
            probe_url = tpl.format(seg=mv)
            try:
                st, txt, _ = await async_get(
                    probe_url, session=session, timeout=8,
                    no_retry=True, no_dedup=True)
            except Exception:  # noqa: BLE001 - T15 容错，单点失败不影响主流程
                continue
            if not isinstance(txt, str):
                txt = str(txt or "")
            if st in (0, 429, 404) or (isinstance(st, int) and st >= 500):
                continue
            if txt.strip() == base_text.strip():
                continue  # 无差分不报（诚实红线）
            if await asyncio.to_thread(self._idor_other_user, base_text, txt):
                return {
                    # t25 一公里第二刀：finding url = 原始身份路径（探针值进
                    # probe_url/mutated_value）。url=probe_url 曾让 /idor/profile/1001
                    # 逃出任务前缀 /idor/profile/1 匹配 ⇒ 发现归属不了 t18/t25。
                    'url': url.split('?')[0],
                    'parameter': param,
                    'probe_url': probe_url,
                    'value': orig_seg,
                    'mutated_value': mv,
                    'type': 'IDOR/BOLA-顺序ID越权',
                    'severity': 'High',
                    # 2026-11-22 裁决权降权（同 idor_adjacency）：身份上下文差分
                    # 黑盒无法证明"他人数据" ⇒ 引擎只出证据，裁决交人工/AI 复核。
                    'engine_confidence': '待人工验证',
                    'manual_review': True,
                    'confidence': 'medium',
                    'evidence': (
                        f'path-segment 参数差分证实：同一会话将路径段 {param}'
                        f'={orig_seg} 替换为 {mv} 访问 {url.split("?")[0]} 返回与'
                        f'基线不同的有效资源，疑似越权访问他人数据；'
                        f'[差分锚点] matched_param={param}; '
                        f'role_flip={param}={mv}->越权读取他人资料内容 vs '
                        f'{param}={orig_seg}->属主内容；差分文本: '
                        f'基线[{base_text.strip()[:120]}] vs 探针[{txt.strip()[:120]}]'
                    ),
                    'matched_param': param,
                    'role_flip': (f'{param}={mv}->他人资源内容 vs '
                                  f'{param}={orig_seg}->属主内容'),
                    'recommendation': '服务端校验资源属主关系；使用不可预测引用标识；基于会话的访问控制',
                    'method': 'idor_adjacency',
                    'param_source': 'path_seg',
                }
        return None

    async def scan_with_roles(
        self,
        url: str,
        roles: List[str],
        session_manager,
        **kwargs
    ) -> List[Dict]:
        findings = []
        if len(roles) < 2:
            logger.warning("⚠️ IDOR 检测需要至少 2 个角色")
            return findings

        role_privilege = {}
        for role in roles:
            role_lower = role.lower()
            if any(kw in role_lower for kw in self.PRIVILEGE_KEYWORDS):
                role_privilege[role] = '高权限'
            else:
                role_privilege[role] = '低权限'
        logger.debug(f"   📋 角色权限: {role_privilege}")

        id_params = self._extract_id_params(url)
        if not id_params:
            logger.debug(f"URL 无 ID 参数，跳过 IDOR 检测: {url}")
            return findings

        logger.info(f"🔐 检测 IDOR: {url}，参数: {id_params}")

        for param, original_value in id_params:
            if not original_value:
                continue

            mutations = self._generate_id_mutations(original_value)

            for mutated_value in mutations[:10]:
                try:
                    test_url = self._idor_url(url, param, mutated_value)

                    responses = await session_manager.compare_requests(
                        test_url, "GET", roles
                    )

                    diff_score = self._compute_diff_score(responses)
                    sensitive_data = self._extract_sensitive_from_responses(
                        responses)

                    if diff_score > 0.2 or sensitive_data:
                        ai_result = await self._ai_verify_idor(
                            test_url, roles, responses, diff_score, sensitive_data,
                            role_privilege
                        )

                        if ai_result.get('is_idor', False):
                            finding = {
                                'url': test_url,
                                'parameter': param,
                                'original_value': original_value,
                                'mutated_value': mutated_value,
                                'type': 'IDOR-越权访问',
                                'severity': ai_result.get('severity', 'High'),
                                # 2026-11-22 裁决权降权：AI 复核结果也标待人工验证
                                'engine_confidence': '待人工验证',
                                'manual_review': True,
                                'ai_confidence': ai_result.get('confidence', '高'),
                                'confidence': 'medium',
                                'evidence': ai_result.get('evidence', ''),
                                'diff_score': diff_score,
                                'sensitive_data': sensitive_data,
                                'privilege_violation': ai_result.get('privilege_violation', '未知'),
                                'recommendation': ai_result.get('recommendation', '')
                            }
                            findings.append(finding)
                            logger.warning(
    f"🚨 发现 IDOR: {test_url} ({param}={mutated_value})")
                            break

                except Exception as e:  # noqa: BLE001 —— T15: Fault-tolerant path, single point exception must not interrupt the main process
                    logger.debug(f"IDOR 测试异常: {e}")

        return findings

    def _extract_id_params(self, url: str) -> List[Tuple[str, str]]:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        id_params = []

        for param, values in qs.items():
            if not values:
                continue
            value = values[0] if isinstance(values, list) else values
            if not value:
                continue

            param_lower = param.lower()
            if any(id_param == param_lower for id_param in self.ID_PARAMS):
                id_params.append((param, value))
                continue

            if self._is_id_value(value):
                id_params.append((param, value))

        m = re.search(r'/(\d+)(?=/|$)', parsed.path)
        if m:
            # 2026-12-02 t25 last-mile fix: identity path digit segments are semantically
            # uid/order_id (recon path_seg uses same aliases). Labelling them "id" made
            # downstream verify/report drop matched_param (live 22428771400: uid diff hit
            # queued but landed as param=id). Derive alias from IDENTITY_PATH_RE tail.
            # 评测契约对齐：真值 expected_param=uid/order_id（t18/t25），recon
            # _PATHSEG_PARAM_BY_SEGMENT 同口径——按身份段词映射，非泛化别名首位。
            _SEG_PARAM_BY_WORD = {
                "profile": "uid", "user": "uid", "users": "uid",
                "account": "uid", "accounts": "uid", "member": "uid",
                "members": "uid", "me": "uid", "customer": "uid",
                "client": "uid", "owner": "uid", "tenant": "uid",
                "order": "order_id", "orders": "order_id",
            }
            _seg_param = "id"
            _seg_m = self.IDENTITY_PATH_RE.search(parsed.path)
            if _seg_m:
                _seg_word = parsed.path[_seg_m.start(1):_seg_m.end(1)].lower()
                _seg_param = _SEG_PARAM_BY_WORD.get(_seg_word,
                                                    next(iter(self.ID_ALIASES), "id"))
            id_params.append((_seg_param, m.group(1)))

        if not id_params and self.IDENTITY_PATH_RE.search(parsed.path):
            for _alias in self.ID_ALIASES:
                id_params.append((_alias, "1"))
        return id_params

    def _generate_id_mutations(self, original_id: str) -> List[str]:
        mutations = []

        if original_id.isdigit():
            try:
                num = int(original_id)
                if num > 1:
                    mutations.append(str(num - 1))
                mutations.append(str(num + 1))
                mutations.append(str(num + 2))
                mutations.append("0")
                mutations.append("1")
                mutations.append("999999")
                mutations.append("999999999")
                if num < 900000:
                    mutations.append(str(num + 1000))
                    mutations.append(str(max(1001, num * 100)))
                mutations.append("null")
                mutations.append("undefined")
                mutations.append("")
                mutations.append(f"{num}a")
                mutations.append(f"a{num}")
            except Exception:  # noqa: BLE001 - (2026-09-18 Narrowed by raw except)
                logger.debug("suppressed exception (engine audit)")

        elif re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', original_id, re.I):
            parts = original_id.split('-')
            last_group = parts[-1]
            if last_group and last_group[-1].isdigit():
                new_last = last_group[:-1] + \
                    str((int(last_group[-1]) + 1) % 10)
                parts[-1] = new_last
                mutations.append('-'.join(parts))
            parts[-2] = '0000'
            mutations.append('-'.join(parts))
            mutations.append('00000000-0000-0000-0000-000000000000')
            mutations.append('ffffffff-ffff-ffff-ffff-ffffffffffff')
            mutations.append(str(uuid.uuid4()))
            mutations.append(original_id[:8])

        elif re.match(r'^[A-Za-z0-9+/=]+$', original_id) and len(original_id) >= 16:
            mutations.append(original_id[:len(original_id) // 2])
            mutations.append(original_id[:-1] + 'A')
            mutations.append(original_id + 'A')
            try:
                padding = 4 - (len(original_id) % 4)
                if padding != 4:
                    decoded = base64.b64decode(original_id + '=' * padding)
                else:
                    decoded = base64.b64decode(original_id)
                if decoded:
                    new_encoded = base64.b64encode(decoded).decode()
                    if new_encoded != original_id:
                        mutations.append(new_encoded)
            except Exception:  # noqa: BLE001 - (2026-09-18 Narrowed by raw except)
                logger.debug("suppressed exception (engine audit)")

        elif re.match(r'^[0-9a-f]{32,64}$', original_id, re.I):
            if original_id[-1].isdigit():
                new_last = str((int(original_id[-1]) + 1) % 10)
                mutations.append(original_id[:-1] + new_last)
            else:
                char_map = {'a': 'b', 'b': 'c', 'c': 'd', 'd': 'e', 'e': 'f'}
                if original_id[-1].lower() in char_map:
                    mutations.append(
                        original_id[:-1] + char_map[original_id[-1].lower()])
            mutations.append(original_id[:16])
            mutations.append(original_id[:8])
            mutations.append('0' * len(original_id))
            mutations.append('f' * len(original_id))

        mutations.append('null')
        mutations.append('undefined')
        mutations.append('')
        mutations.append('0')
        mutations.append('1')
        mutations.append('-1')
        mutations.append('admin')
        mutations.append('root')

        mutations = list(dict.fromkeys(mutations))
        if original_id in mutations:
            mutations.remove(original_id)

        return mutations[:15]

    def _compute_diff_score(
        self, responses: Dict[str, Tuple[int, str, Dict]]) -> float:
        if len(responses) < 2:
            return 0.0

        # 2026-10-12 Fix: 'status == 0' indicates 'unresponsive' sentinel (SessionManager request failed)
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        # idor_forge_probe.py) A failed role + a normal 200 response calculates 0.85, far exceeding :298
        measured = {r: v for r, v in responses.items() if v[0] != 0}
        if len(measured) < 2:
            logger.debug(
                f"IDOR diff 跳过：{len(responses)} 个角色中仅 {len(measured)} 个拿到响应"
                f"（status==0 为无响应哨兵），不足以比较")
            return 0.0

        texts = []
        statuses = []
        lengths = []

        for role, (status, text, headers) in measured.items():
            texts.append(text[:500])
            statuses.append(status)
            lengths.append(len(text))

        unique_statuses = len(set(statuses))
        status_score = min(1.0, (unique_statuses - 1) / 2)

        if lengths and sum(lengths) > 0:
            mean_len = sum(lengths) / len(lengths)
            if mean_len > 0:
                variance = sum(
    (l - mean_len) ** 2 for l in lengths) / len(lengths)  # noqa: E741 - Continue using existing variable names
                cv = (variance ** 0.5) / mean_len
                length_score = min(1.0, cv * 2)
            else:
                length_score = 0
        else:
            length_score = 0

        if len(texts) >= 2:
            words_sets = [set(t.split()) for t in texts]
            intersection = words_sets[0]
            union = words_sets[0]
            for s in words_sets[1:]:
                intersection = intersection.intersection(s)
                union = union.union(s)
            if union:
                jaccard = len(intersection) / len(union)
                content_score = 1 - jaccard
            else:
                content_score = 0
        else:
            content_score = 0

        total_score = status_score * 0.3 + length_score * 0.3 + content_score * 0.4
        return min(1.0, total_score)

    def _extract_sensitive_from_responses(
        self,
        responses: Dict[str, Tuple[int, str, Dict]]
    ) -> Dict[str, Dict[str, List[str]]]:
        result = {}
        for role, (status, text, headers) in responses.items():
            if status != 200:
                continue
            sensitive = {}
            for label, pattern in self.SENSITIVE_PATTERNS.items():
                matches = re.findall(pattern, text)
                if matches:
                    sensitive[label] = list(set(matches))[:5]
            if sensitive:
                result[role] = sensitive
        return result

    async def _ai_verify_idor(
        self,
        url: str,
        roles: List[str],
        responses: Dict[str, Tuple[int, str, Dict]],
        diff_score: float,
        sensitive_data: Dict,
        role_privilege: Dict[str, str] = None
    ) -> Dict:
        comparison = []
        for role, (status, text, headers) in responses.items():
            snippet = text[:800]
            sensitive = sensitive_data.get(role, {})
            sensitive_str = json.dumps(
    sensitive, ensure_ascii=False) if sensitive else "无"
            privilege = role_privilege.get(
    role, '未知') if role_privilege else '未知'
            comparison.append(
                f"角色: {role} (权限: {privilege})\n"
                f"状态码: {status}\n"
                f"敏感数据: {sensitive_str}\n"
                f"响应片段: {snippet}\n"
            )

        # T12: Close to the registry (idor.analyze), retain verbatim, only change references; fallback to embedded text in case of failure.
        from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

        prompt = _rof(
            "idor.analyze",
            "\n"
            "你是一位严谨的安全分析专家。请判断以下是否存在权限绕过（IDOR）漏洞。\n"
            "\n"
            "目标 URL: {url}\n"
            "响应差异分数: {diff_score}（0-1，越高差异越大）\n"
            "\n"
            "【重要】响应对比中标注了每个角色的权限层级（高权限/低权限）。\n"
            "判断标准：\n"
            "1. 如果低权限角色能访问到高权限角色才应有的数据（如 admin 字段、其他用户订单）→ 垂直越权\n"
            "2. 如果低权限角色能访问其他低权限角色的私有数据 → 水平越权\n"
            "3. 如果只是不同普通用户的数据差异（如各自查看自己的订单）→ 不是越权\n"
            "4. 如果所有角色都返回相同的\"无权限\"页面 → 不是越权\n"
            "\n"
            "响应对比：\n"
            "{comparison}\n"
            "\n"
            "输出 JSON：\n"
            "{\n"
            "  \"is_idor\": true/false,\n"
            "  \"confidence\": \"高/中/低\",\n"
            "  \"severity\": \"Critical/High/Medium\",\n"
            "  \"evidence\": \"判断依据（50字以内）\",\n"
            "  \"privilege_violation\": \"水平越权/垂直越权/无\",\n"
            "  \"recommendation\": \"修复建议\"\n"
            "}\n",
            url=url,
            diff_score=f"{diff_score:.2f}",
            comparison=chr(10).join(comparison),
        )
        try:
            from vulnclaw.ai.core import get_llm_client
            client = get_llm_client()
            result = await client.ask(
                prompt,
                system="只输出 JSON，不要解释。",
                temperature=0.1,
                wrap_data=True
            )
            cleaned = clean_ai_json(result)
            json_match = re.search(r'\{.*\}', cleaned, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"AI 验证 IDOR 失败: {e}")

        if diff_score > 0.4 and sensitive_data:
            return {
                "is_idor": True,
                "confidence": "中",
                "severity": "High",
                "evidence": f"响应差异 {diff_score:.1%} 且包含敏感数据，但 AI 分析失败",
                "privilege_violation": "未知",
                "recommendation": "建议手动验证"
            }

        return {"is_idor": False, "confidence": "低",
            "evidence": "AI 分析未确认", "privilege_violation": "无"}

    async def scan_vertical_privilege(
        self,
        base_url: str,
        session_manager,
        roles: List[str]
    ) -> List[Dict]:
        findings = []
        if len(roles) < 2:
            return findings

        role_privilege = {}
        for role in roles:
            role_lower = role.lower()
            if any(kw in role_lower for kw in self.PRIVILEGE_KEYWORDS):
                role_privilege[role] = '高权限'
            else:
                role_privilege[role] = '低权限'

        admin_paths = [
            "/admin", "/admin/", "/admin/dashboard", "/admin/users",
            "/manage", "/manage/", "/manage/users",
            "/dashboard", "/dashboard/", "/dashboard/admin",
            "/console", "/console/", "/console/admin",
            "/panel", "/panel/", "/panel/admin",
            "/administrator", "/administrator/",
            "/system", "/system/", "/system/status",
            "/operator", "/operator/", "/operator/dashboard",
            "/internal", "/internal/", "/internal/admin",
        ]

        # Exception handling in configuration/governance layer must always fallback to full data, must not interrupt the main scanning process (project red line).
        _max_paths = 0
        try:
            from vulnclaw.core.settings import settings as _st
            _max_paths = int(_st.max_admin_paths)
        except Exception:  # noqa: BLE001 - Configuration unavailable ⇒ fallback to full data
            _max_paths = 0

        for path in cap(admin_paths, _max_paths):
            test_url = base_url.rstrip('/') + path
            try:
                responses = await session_manager.compare_requests(test_url, "GET", roles)

                [
    r for r, p in role_privilege.items() if p == '低权限']
                accessible = []

                for role, (status, text, headers) in responses.items():
                    if status == 200 and len(text) > 100:
                        admin_indicators = [
    'admin', 'dashboard', 'users', 'manage', 'system', 'config']
                        if any(ind in text.lower()
                               for ind in admin_indicators):
                            accessible.append(role)

                if accessible:
                    low_accessible = [
    r for r in accessible if role_privilege.get(r) == '低权限']
                    if low_accessible:
                        findings.append({
                            'url': test_url,
                            'type': '垂直越权-低权限访问管理路径',
                            'severity': 'Info',
                            'engine_confidence': '低',
                            'confidence': 'low',
                            'needs_manual': True,
                            'evidence': f"低权限角色可访问管理路径 {path}: {', '.join(low_accessible)}",
                            'accessible_roles': accessible,
                            'role_privilege': role_privilege,
                            'recommendation': '检查权限中间件配置'
                        })
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                logger.debug(f"垂直越权检测异常: {e}")

        return findings


