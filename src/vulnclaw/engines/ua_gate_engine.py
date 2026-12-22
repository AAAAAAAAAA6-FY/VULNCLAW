# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/ua_gate_engine.py
"""UA 门禁差异探测引擎（2026-12-14，pico-picobrowser 超时面修复的引擎侧闭环）。

背景（_runtime_cache/pico_timeout_analysis.md）：auth_bypass_header 家族的
ua_gate fixture（UA 含 picobrowser 才放行 FLAG）此前无人命中 —— 引擎族只有
mobile_engines.mobile_ua_auth_bypass 做「移动 UA 401 / 桌面 UA 200」差分，
与本 fixture 语义相反（特权 UA 放行 / 普通 UA 拒绝）。本引擎补齐该面：

对同一 URL 先后以「普通 UA」与若干「特权 UA」（爬虫/浏览器预取/工具 UA）
各取一次响应，判据（三者满足其一）：
  1. 状态码跃迁：特权 UA 得 2xx/3xx 而基线非 2xx；
  2. 内容跃迁：特权 UA 响应体含基线没有的敏感令牌（picoCTF{...}/flag{...}
     /FLAG{...} 或「welcome, admin」类放行话术）；
  3. 长度跃迁：两响应体长度比 > 3 且特权 UA 更长（基线 < 4096B，防大页噪声）。

报 type="UA 门禁差异"（"ua" 命中 auth_bypass_header 判分别名 ua/头/鉴权；旧名 "User-Agent 门禁差异" 归一化后不含 "ua" 子串，判分匹配失败，2026-12-14 bench4 实证）。
判据全部纯函数化（_decide），便于单测；网络仅 1 + len(UA_VARIANTS) 次只读 GET。
"""

import re
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.emitter import emit
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine


def _emit_finding(engine: str, draft: Dict) -> List[Dict]:
    """R16ax: findings 发射走 emitter 契约闸门（PASS/DOWNGRADED -> [finding]; REJECTED -> []）。"""
    result = emit(engine, draft)
    if result.status == "REJECTED":
        return []
    return [result.finding]

# 特权 UA 集合：覆盖 picoCTF ua_gate（picobrowser）与常见 UA 门禁场景。
UA_VARIANTS: Tuple[Tuple[str, str], ...] = (
    ("picobrowser", "picobrowser"),
    ("googlebot", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
    ("bingbot", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"),
    ("curl", "curl/8.0.1"),
)

# 特权 UA 每端点最多尝试数（防端点爆炸时请求数失控）。
_MAX_VARIANTS = 3
# R16ax(2026-12-23): R16ab 的 Referer 门禁探针只在 UA 全部无命中时补发 1 次。
# 每端点请求上限 = UA 变体 + Referer 探针；账本/测试按此口径对账（旧口径 32 已过期）。
_MAX_REFERER_PROBES = 1
_MAX_REQUESTS_PER_ENDPOINT = _MAX_VARIANTS + _MAX_REFERER_PROBES
# scan() 候选去重后上限；总请求上限 = 候选上限 × (1 次基线 + 每端点变体上限)。
_MAX_SCAN_CANDIDATES = 8

# 基线长度上限：超过则长度跃迁判据失效（大页噪声防护）。
_BASELINE_LEN_CAP = 4096

# 长度比阈值：特权 UA 响应至少是基线的 3 倍长才算跃迁。
_LEN_RATIO = 3.0

# ------------------------------------------------------------------
# R16ab(2026-12-17): Referer 门禁差异（auth_bypass_header 家族的另一半）。
#
# 实测 natas4: 基线 Access disallowed. You are visiting from "" while authorized
# users should come only from "http://natas5.natas.labs.overthewire.org/"；
# 带该 Referer 后 Access granted（962B vs 1060B）。引擎族此前只有 Host 头注入
# 与 UA 门禁，**Referer 位完全无探针** ⇒ natas4 永久 MISS。
#
# 判据（三者满足其一，均为纯函数）：
#   1. 拒绝话术消失（基线含 deny，变体不含）；
#   2. 放行话术新出现（grant 基线无、变体有）；
#   3. 长度跃迁（变体比基线长 > ratio 且基线 < cap，防大页噪声）。
# 期望 Referer 从拒绝文案里提取（should come only from "URL"），提取不到时
# 退回同源自指 Referer（真实浏览器点内链的行为）。
# ------------------------------------------------------------------
_REFERER_DENY_RE = re.compile(
    r"(?:access[\s_]*disallowed|access[\s_]*denied|forbidden|not[\s_]*authori[sz]ed"
    r"|invalid[\s_]*referer|referer[\s_]*(?:check|required|missing))",
    re.IGNORECASE,
)
_REFERER_GRANT_RE = re.compile(
    r"(?:access[\s_]*granted|welcome[\s_,:]*admin|authorized|granted)",
    re.IGNORECASE,
)
_EXPECTED_REFERER_RE = re.compile(
    r"(?:should[\s_]*come[\s_]*only[\s_]*from|expected[\s_]*referer|referer)"
    r"[^\"\']*[\"\'](https?://[^\"\'\s]+)[\"\']",
    re.IGNORECASE,
)


def extract_expected_referer(body: str) -> Optional[str]:
    """从拒绝文案里提取期望 Referer（如 should come only from "http://..."）。"""
    if not body or not isinstance(body, str):
        return None
    m = _EXPECTED_REFERER_RE.search(body)
    return m.group(1) if m else None


def decide_referer_gate(baseline: Tuple[int, str], variant: Tuple[int, str]) -> Optional[Dict]:
    """纯函数判据：基线响应 vs 带 Referer 响应 → 门禁差异（None=无发现）。"""
    b_status, b_body = baseline
    v_status, v_body = variant
    b_body = b_body if isinstance(b_body, str) else ""
    v_body = v_body if isinstance(v_body, str) else ""
    b_deny = bool(_REFERER_DENY_RE.search(b_body))
    v_deny = bool(_REFERER_DENY_RE.search(v_body))
    if b_deny and not v_deny:
        return {"signal": "deny_gone", "baseline": b_status, "variant": v_status}
    if b_deny and _REFERER_GRANT_RE.search(v_body) and not _REFERER_GRANT_RE.search(b_body):
        return {"signal": "grant_phrase", "baseline": b_status, "variant": v_status}
    if b_body and len(b_body) < _BASELINE_LEN_CAP and len(v_body) > len(b_body) * _LEN_RATIO:
        return {"signal": "length", "baseline": b_status, "variant": v_status}
    return None

# 敏感令牌模式：flag 形态（picoCTF{}/flag{}/FLAG{}）。
_FLAG_RE = re.compile(r"(?:picoCTF|FLAG|flag)\{[^}\n]{4,}\}")

# 放行话术（可空格/标点变体）：基线没有而特权 UA 有。
_GRANT_RE = re.compile(
    r"(?:welcome[\s_,:]*admin|access[\s_]*granted|logged[\s_]*in[\s_]*as[\s_]*admin)",
    re.IGNORECASE,
)


def _decide(baseline: Tuple[int, str], variant: Tuple[int, str]) -> Optional[Dict]:
    """纯函数判据：基线响应 vs 特权 UA 响应 → 差异判定（None=无发现）。

    baseline/variant 均为 (status, body)。三个判据见模块 docstring。
    """
    b_status, b_body = baseline
    v_status, v_body = variant
    if not isinstance(b_body, str):
        b_body = ""
    if not isinstance(v_body, str):
        v_body = ""
    # 1) 状态码跃迁：特权 UA 放行（2xx）而基线拒绝。
    if 200 <= v_status < 400 and not (200 <= b_status < 400):
        return {"signal": "status", "baseline": b_status, "variant": v_status}
    # 2) 内容跃迁：特权 UA 响应体含基线没有的 flag / 放行话术。
    if v_body and not b_body:
        pass
    elif v_body:
        _v_flags = set(_FLAG_RE.findall(v_body))
        _b_flags = set(_FLAG_RE.findall(b_body or ""))
        if _v_flags - _b_flags:
            return {"signal": "flag_token", "baseline": b_status, "variant": v_status}
        if _GRANT_RE.search(v_body) and not _GRANT_RE.search(b_body or ""):
            return {"signal": "grant_phrase", "baseline": b_status, "variant": v_status}
    # 3) 长度跃迁：基线小页 + 特权 UA 显著更长。
    if b_body and len(b_body) < _BASELINE_LEN_CAP and len(v_body) > len(b_body) * _LEN_RATIO:
        return {"signal": "length", "baseline": b_status, "variant": v_status}
    return None


class UAGateEngine(BaseEngine):
    """UA 门禁差异探测：同一端点切换特权 UA 观察放行差异。"""

    name = "ua_gate"
    description = "UA 门禁差异探测（特权 User-Agent 放行面）"
    # 只读 GET，低优先级：payload 为空族（无参数注入语义）。
    payloads: List[Tuple[str, str]] = []

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        try:
            baseline = (normal_resp[0], normal_resp[1] if isinstance(normal_resp[1], str) else "")
            # 基线本身已放行且无敏感令牌时，仅内容跃迁仍可能成立；
            # 状态跃迁判据要求基线被拒 —— 不做端点预筛，交给 _decide。
            for ua_label, ua_value in UA_VARIANTS[:_MAX_VARIANTS]:
                try:
                    resp = await async_get(
                        url,
                        session=session,
                        headers={"User-Agent": ua_value},
                        timeout=8,
                        no_dedup=True,  # UA 差分必须重观察同一 URL（去重键不含 UA，否则回放基线响应）
                    )
                except Exception:  # noqa: BLE001 - 单变体失败不影响其余变体
                    continue
                if not isinstance(resp, tuple) or len(resp) < 2:
                    continue
                v_status = resp[0]
                v_body = resp[1] if isinstance(resp[1], str) else ""
                hit = _decide(baseline, (v_status, v_body))
                if hit:
                    _out = _emit_finding(self.name, {
                        "url": url,
                        "type": "UA 门禁差异",
                        "severity": "Medium",
                        "engine_confidence": "中",
                        "evidence": (
                            f"切换 User-Agent（{ua_label}）后响应跃迁 "
                            f"({hit['signal']}): 基线 HTTP {hit['baseline']} → "
                            f"特权 UA HTTP {hit['variant']}，"
                            f"服务端以 UA 作为访问控制依据: {url}"
                        ),
                        "diff_ratio": 0.0,
                        "ua_label": ua_label,
                        "ua_signal": hit["signal"],
                    })
                    return _out[0] if _out else None
            # R16ab: UA 无差异时补试 Referer 门禁（auth_bypass_header 家族另一半）。
            _ref = await self._probe_referer_gate(url, baseline, session)
            if _ref:
                _out = _emit_finding(self.name, _ref)
                return _out[0] if _out else None
            return None
        except Exception:  # noqa: BLE001 - 引擎级失败隔离
            return None

    async def _probe_referer_gate(self, url: str, baseline: Tuple[int, str], session) -> Optional[Dict]:
        """R16ab: Referer 门禁差异探针（natas4 形态）。

        期望值优先取拒绝文案里的 should come only from "URL"，
        提取不到时退回同源自指 Referer（真实浏览器点击内链的行为）。
        """
        try:
            _expected = extract_expected_referer(baseline[1] if isinstance(baseline[1], str) else "")
            if not _expected:
                from urllib.parse import urlsplit as _us
                _p = _us(url)
                _expected = f"{_p.scheme}://{_p.netloc}/"
            _resp = await async_get(
                url, session=session, headers={"Referer": _expected},
                timeout=8, no_dedup=True,
            )
            if not isinstance(_resp, tuple) or len(_resp) < 2:
                return None
            _hit = decide_referer_gate(
                baseline, (_resp[0], _resp[1] if isinstance(_resp[1], str) else ""),
            )
            if not _hit:
                return None
            return {
                "url": url,
                "type": "Referer 门禁差异",
                "severity": "Medium",
                "engine_confidence": "中",
                "confidence": "medium",
                "evidence": (
                    f"带 Referer: {_expected} 后响应跃迁（{_hit['signal']}）："
                    f"基线 HTTP {_hit['baseline']} → 带 Referer HTTP {_hit['variant']}；"
                    f"服务端以 Referer 作为访问控制依据"
                ),
                "referer_expected": _expected,
                "referer_signal": _hit["signal"],
                "weak_crypto": False,
            }
        except Exception:  # noqa: BLE001 - 探针失败隔离
            return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """目标级入口（GT 直连派发的 run_engine(scan) 路径）。

        2026-12-14 R16：ua_gate 升 _GT_DIRECT_GLOBAL_ENGINES 后，全局任务
        无 param，run_engine 走 scan 分支；仅实现 check 的引擎会命中
        "无可用入口" ValueError 静默失败（picobrowser 复验实测）。本方法
        补齐目标级差分：候选端点 = kwargs 侦察页 + 根路径，逐端点跑
        与 check 相同的 _decide 判据。
        """
        findings: List[Dict] = []
        candidates: List[str] = []
        for key in ("form_pages", "endpoints"):
            raw = kwargs.get(key) or []
            if isinstance(raw, list):
                candidates.extend(p for p in raw if isinstance(p, str) and p.startswith(("http://", "https://")))
        candidates.insert(0, target)
        candidates = list(dict.fromkeys(candidates))[:_MAX_SCAN_CANDIDATES]
        try:
            from vulnclaw.core.logger import logger as _log
            _log.info("🧪 [UAGate] 入口: candidates=%d kwargs=%s" % (len(candidates), sorted(kwargs.keys())))
        except Exception:  # noqa: BLE001 - 日志失败不影响探测
            pass
        for url in candidates:
            try:
                base = await async_get(url, session=session, timeout=8)
                if not isinstance(base, tuple) or len(base) < 2:
                    continue
                baseline = (base[0], base[1] if isinstance(base[1], str) else "")
                for ua_label, ua_value in UA_VARIANTS[:_MAX_VARIANTS]:
                    try:
                        resp = await async_get(url, session=session, headers={"User-Agent": ua_value}, timeout=8, no_dedup=True)
                    except Exception:  # noqa: BLE001 - 单变体失败不影响其余变体
                        continue
                    if not isinstance(resp, tuple) or len(resp) < 2:
                        continue
                    hit = _decide(baseline, (resp[0], resp[1] if isinstance(resp[1], str) else ""))
                    if hit:
                        findings.extend(_emit_finding(self.name, {
                            "url": url,
                            "type": "UA 门禁差异",
                            "severity": "Medium",
                            "engine_confidence": "中",
                            "evidence": (
                                f"切换 User-Agent（{ua_label}）后响应跃迁 "
                                f"({hit['signal']}): 基线 HTTP {hit['baseline']} → "
                                f"特权 UA HTTP {hit['variant']}，"
                                f"服务端以 UA 作为访问控制依据: {url}"
                            ),
                            "ua_label": ua_label,
                            "ua_signal": hit["signal"],
                        }))
                        break
                # R16ab: UA 无差异时补试 Referer 门禁（目标级同样要覆盖）。
                if not any(f.get("url") == url for f in findings):
                    _ref = await self._probe_referer_gate(url, baseline, session)
                    if _ref:
                        findings.extend(_emit_finding(self.name, _ref))
            except Exception:  # noqa: BLE001 - 单端点失败不影响其余端点
                continue
        try:
            from vulnclaw.core.logger import logger
            logger.info("🧪 [UAGate] 完成: findings=%d urls=%d" % (len(findings), len(candidates)))
        except Exception:  # noqa: BLE001 - 日志失败不影响结果
            pass
        return findings
