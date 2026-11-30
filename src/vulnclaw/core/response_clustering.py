# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/response_clustering.py
"""响应模板聚类：把「同一份模板的不同实例」折叠成同一个 `template_id`。

## 为什么需要这一层（2026-11-01 真实站点实测的账）

对 example.com 做 Host 头探测时，30 个候选虚拟主机的请求**全部拿到了同一份
Cloudflare 错误页**。如果每份响应都单独喂给 LLM 判断「这是谁生成的」，就是 30 次
重复付费；先做模板聚类 ⇒ 同一模板只判一次，其余复用结论（见
`docs/design/RESPONSE_PROVENANCE_CONTRACT.md` 里 `template_id` 字段，以及
「A 可以调用 B、B 不得依赖 A」的依赖方向）。

同一批实测还暴露了一个更严重的缺陷：`_probe_virtual_hosts` 对「任意 Host 都返回
同一页」的目标 30 条全误报 —— 根因不是阈值写错，而是**没有识别出这些响应其实
是同一份**。换句话说：识别"同模板"这件事本身就是一条事实，不该由每个引擎各自猜。

## 设计目标（两个方向都必须成立，但权重刻意不对称）

- **应当同簇**：同一份模板的不同实例。实例变量（Cloudflare Ray ID、回显的 host 名、
  时间戳、纯数字串、IP、URL query、端口、会话/CSRF 令牌）不同，**模板骨架**相同。
- **不应同簇**：真正的不同模板。典型反例是「Cloudflare 的 409」vs「自建反代的 409」——
  状态码一样、骨架完全不同，必须分开。

⚠️ 不对称是刻意的：**漏聚只多花一次 LLM 的钱；错聚会把「这份响应是谁生成的」结论
错误复用 ⇒ 直接产生误报/漏报**。所以归一化只抹「实例变量」，任何拿不准的差异一律
保留为分簇依据 —— **宁可拆，不可错并**。

## 确定性契约（见契约文档「确定性要求（可回归）」）

- 纯函数：无随机、无时间依赖、不发网络请求、不读写全局可变状态；
- **不用内置 `hash()`**：它受 `PYTHONHASHSEED` 影响，同一输入在不同进程里结果不同，
  会让 `benchmark.py` 的 368 TP / 25 FN / 0 FP 基线无法复现。这里取 SHA256 前 16 位；
- 本模块**不 import** `core/response_origin.py`（依赖方向是 A→B，B 不得反向依赖）。
  注意：契约文件名仍是 `RESPONSE_PROVENANCE_CONTRACT.md`（历史命名，内文已统一为
  `ResponseOrigin` / `origin` 语义），模块名则是 `response_origin`。

本模块只算 `template_id`，**不**做「edge / application / generic_error」的归因判断
（那是 provenance 层的职责）。

## 缓存边界

`TemplateCluster` 是有界 LRU（默认 512 簇）+ `threading.RLock`（项目有并发扫描）。
缓存里**只存指纹与命中次数，不存响应正文**：内存上界 = capacity × 常数，
不会随扫描的响应数量增长。
"""
from __future__ import annotations

import hashlib
import re
import threading
from collections import OrderedDict
from typing import Any, Dict, Optional

__all__ = ["template_id", "normalize_body", "TemplateCluster"]

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Order is semantics: Each must balance between 'erasing instance variables' and 'keeping the template skeleton'.
#

_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")

# Must wipe this string as it changes with each template request.
_DATETIME_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:z|[+-]\d{2}:?\d{2})?\b"
)
_DATE_RE = re.compile(r"\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b")
_MONTHDAY_RE = re.compile(
    r"\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)
_TIME_RE = re.compile(r"\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,6})?\b")

_EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b")

_URL_RE = re.compile(r"\b(?:https?|ftp):\/\/[^\s\"'<>]+")

# `host:port` must include a dot to avoid mistaking plain text like `note:1234` as <host>:<port>.
#
# note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
_PORT_RE = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+:\d{2,5}\b")

_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b")

#
# "Echo host must be in the same cluster" is indistinguishable at the text level (the same string could be an echo or a template constant).
# According to the "prefer to split" principle, it should be retained here, but retention would make the 30-vhost scenario completely ineffective — this is the module's nature.
#
# But the filename is not the hostname: `index.php` / `style.css` / `app.js` must be retained as is, otherwise...
_TLD_NOT_HOST = frozenset(
    "css js php html htm xml json txt asp aspx jsp jspx phtml cgi pl py rb do png jpg "
    "jpeg gif svg ico woff woff2 ttf eot map gz zip tar pdf md sh bat ps1 ini conf "
    "config log bak sql yml yaml csv".split()
)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,24})\b")

_HEX_RE = re.compile(r"\b0x[0-9a-f]{4,}\b|\b[0-9a-f]{8,}\b")

_BLOB_RE = re.compile(r"\b(?:[a-z0-9+/]{24,}|[a-z0-9_-]{32,})\b")

# Key-value pairs in the form of `name=value` / `Ray ID: ***`. The key name is retained (it is part of the template skeleton).
_VOLATILE_KV_RE = re.compile(
    r"((?:ray[ _-]?id|csrf[ _-]?token|authenticity[ _-]?token|session[ _-]?id|"
    r"request[ _-]?id|trace[ _-]?id|span[ _-]?id|nonce)\s*[=:]\s*[\"']?)"
    r"([a-z0-9._~+/=-]{6,})"
)


_QUERY_RE = re.compile(r"\?[^\s\"'<>]{3,}")

#
# ⇒ The entire rule match fails ⇒ The original time remains in the skeleton ⇒ A new fingerprint for each template request.
# ② Must reject the second segment of the dotted version number: otherwise `nginx/1.18.0` would be cut into `nginx/<num>.0`
_FLOAT_RE = re.compile(r"\b\d+\.\d{2,}(?!\d)(?!\.\d)")

_NUM_RE = re.compile(r"\b\d{4,}\b")

_WS_RE = re.compile(r"\s+")

_MAX_BODY_CHARS = 512 * 1024

# note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
# ① Date must come before numbers: `_NUM_RE` is ≥4 digits, if the year of `2026-11-01` is taken first by it...
# ② Domain must come before numbers: `reflection-test-123456.com` would be changed to if it is first changed by the number rule...
_MASK_RULES = (
    (_UUID_RE, "<uuid>"),
    (_DATETIME_RE, "<ts>"),
    (_DATE_RE, "<date>"),
    (_MONTHDAY_RE, "<ts>"),
    (_TIME_RE, "<time>"),
    (_EMAIL_RE, "<email>"),
    (_URL_RE, "<url>"),
    (_PORT_RE, "<host>"),
    (_IPV4_RE, "<ip>"),
    (_IPV6_RE, "<ip>"),
    (_HEX_RE, "<hex>"),
    (_BLOB_RE, "<blob>"),
    (_QUERY_RE, "?<query>"),
)


def _mask_domain(match: "re.Match[str]") -> str:
    """域名抹除的判定体：文件名（`index.php`/`style.css`）保留，主机名换成 `<host>`。

    为什么不用纯正则一次做完：排除清单是**语义**（哪些 TLD 其实是常见文件扩展名），
    写进 lookahead 会变成一坨没人敢改的正则；放在这里可以被测试逐条钉住。
    """
    tld = match.group(1)
    if tld in _TLD_NOT_HOST:
        return match.group(0)
    return "<host>"


def _mask_volatile_kv(match: "re.Match[str]") -> str:
    """`Ray ID: abcdef` → `Ray ID: <v>`：键名是骨架，值是实例变量。"""
    return match.group(1) + "<v>"


def normalize_body(text: Any) -> str:
    """把一份响应正文归一化成「模板骨架」，供指纹使用。

    输入容忍 `bytes` / 非 str（引擎侧拿到的东西形态不统一：`catch_all` 会先
    `str(...).encode()`，`utils.async_get` 返回元组里的 text 是 str，测试里可能给 bytes）。
    任何异常都退化成"原样小写 + 折叠空白"：指纹**永不抛异常**，否则调用方（provenance 层）
    会因为一份畸形响应整条链路失败。
    """
    try:
        if text is None:
            return ""
        if isinstance(text, (bytes, bytearray)):
            raw = bytes(text).decode("utf-8", "replace")
        else:
            raw = str(text)
        if len(raw) > _MAX_BODY_CHARS:
            raw = raw[:_MAX_BODY_CHARS]
        s = raw.lower()
        for pattern, repl in _MASK_RULES:
            s = pattern.sub(repl, s)
        # Must be after stage 1 and before the number wipe — the reason for the order is above in _MASK_RULES.
        s = _DOMAIN_RE.sub(_mask_domain, s)
        s = _VOLATILE_KV_RE.sub(_mask_volatile_kv, s)
        # Length threshold mistakenly wounding into `<num>` (3 digits are default retained, see _NUM_RE).
        s = _FLOAT_RE.sub("<num>", s)
        s = _NUM_RE.sub("<num>", s)
        return _WS_RE.sub(" ", s).strip()
    except Exception:  # noqa: BLE001 - Fingerprint is a bypass fact; failure can only be degraded, not interrupt the main process.
        try:
            return _WS_RE.sub(" ", str(text or "")).strip().lower()
        except Exception:  # noqa: BLE001 - If even degrading fails, return an empty string (equivalent to "not clustered").
            return ""


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _status_parts(status: Any) -> "tuple[str, str]":
    """把状态码拆成 `(档位, 精确码)`。

    为什么两段都留：
      · **档位**（2xx/3xx/4xx/5xx）是需求里的粗分门槛 —— 200 正常页与 500 错误页
        即使正文完全相同（有些反代会把同一份壳子套在不同状态上）也必须分簇；
      · **精确码**是比档位更严的细化 —— 404 与 409 的正文若恰好同构（真实见过
        "统一错误壳 + 改数字"的反代），按精确码切开只会多判一次，按档位合并会错聚。
        宁可拆，不可错并。
    非法/缺失状态（连接失败回来的 0、None、空串、脏字符串）统一落到 `other`，
    并把原始值清洗成 ≤16 字符的标记 —— 保证 `template_id` 对任何输入都不抛异常。
    """
    try:
        code = int(status)
    except (TypeError, ValueError):
        raw = re.sub(r"[^0-9a-z]", "", str(status or "").lower())[:16]
        return "other", raw or "unknown"
    if 100 <= code <= 599:
        return "%dxx" % (code // 100), str(code)
    return "other", str(code)


def _header_value(headers: Any, name: str) -> str:
    """大小写无关地取一个响应头值；支持 dict / 元组列表 / 类 headers 对象。"""
    try:
        items = headers.items() if hasattr(headers, "items") else headers
        for key, value in items:
            if str(key).strip().lower() == name:
                return str(value)
    except Exception:  # noqa: BLE001 - Untrusted header form; treat as none if not accessible
        return ""
    return ""


_STABLE_HEADERS = ("server", "content-type", "x-powered-by")


def _header_token(headers: Optional[Any]) -> str:
    """把稳定响应头拼成指纹的一小段。

    `content-type` 只取 media type：`multipart/form-data; boundary=----abc123`
    的 boundary 每个请求都换（真实踩过），拼整串等于放弃聚类。
    `server` / `x-powered-by` 保留版本号：同一模板同一中间件版本时它们恒定，
    而不同版本通常意味着不同的错误页实现 —— 拆开比并掉安全。
    """
    if not headers:
        return ""
    parts = []
    for name in _STABLE_HEADERS:
        value = _header_value(headers, name)
        if not value:
            continue
        value = value.split(";", 1)[0] if name == "content-type" else value
        value = _WS_RE.sub(" ", value).strip().lower()
        if value:
            parts.append("%s=%s" % (name, value))
    return "|".join(parts)


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def template_id(status: Any, text: Any, headers: Optional[Any] = None) -> str:
    """返回模板指纹：`<档位>-<sha256 前 16 位>`。

    同一 `(status, text, headers)` 输入 ⇒ 同一输出，**跨进程稳定**（不用内置 `hash()`，
    见契约「确定性要求」）。不同进程、不同 PYTHONHASHSEED、不同机器都给同一串。

    返回形态 `4xx-9f3a...`（而非裸哈希）是为了排障：日志里一眼能看出"这是同一档位的
    哪一簇"，而档位本身就参与了哈希输入（改档位必然改指纹）。
    """
    bucket, code = _status_parts(status)
    body = normalize_body(text)
    header_token = _header_token(headers)
    # \x1f (unit separator) as field delimiter: it cannot appear in the plain text, to avoid "field boundary misalignment" causing collisions.
    payload = "\x1f".join((bucket, code, header_token, body))
    digest = hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()[:16]
    return "%s-%s" % (bucket, digest)


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
class TemplateCluster:
    """有界、线程安全的模板聚类器。

    语义：`add()` 返回的 `template_id` **就是簇键**（内容寻址）——
      · 同名模板的 N 个实例 ⇒ 同一个 id（第一次见到时才是一个新 id）；
      · `same_as(a, b)` 判断两个 id 是否同簇。

    为什么还要 `same_as` 而不让调用方直接 `==`：
      将来若要引入"近似合并"（例如骨架相似度 ≥ 阈值再归并），只需扩展本方法，
      所有调用点（provenance 层 / 引擎）都不必改。当前实现里它等价于字符串相等，
      这不是偷懒，是"接口先冻结、实现按需演进"。

    有界性：内部是 `OrderedDict` 的 LRU，超过 `capacity` 就淘汰最久未用的簇。
    **只存指纹与命中次数，不存正文**：内存上界与扫描到的响应数量无关（并发扫描安全）。
    淘汰会让 `clusters` 偏小、`dedup_ratio` 偏大（见 `stats()` 的说明），这是有界缓存的
    固有代价，不掩饰。
    """

    def __init__(self, capacity: int = 512) -> None:
        try:
            cap = int(capacity)
        except (TypeError, ValueError):
            cap = 512
        if cap < 1:
            raise ValueError("capacity 必须 ≥ 1（0 容量等于永不聚类）")
        self._capacity = cap
        self._lock = threading.RLock()
        self._registry: "OrderedDict[str, int]" = OrderedDict()
        self._seen = 0
        self._evicted = 0

    @property
    def capacity(self) -> int:
        """缓存上限（簇数）。"""
        return self._capacity

    def add(self, status: Any, text: Any, headers: Optional[Any] = None) -> str:
        """记录一份响应，返回它的 `template_id`（首次见到的模板返回新 id）。"""
        tid = template_id(status, text, headers)
        with self._lock:
            self._seen += 1
            if tid in self._registry:
                self._registry[tid] += 1
                self._registry.move_to_end(tid)
            else:
                self._registry[tid] = 1
                while len(self._registry) > self._capacity:
                    self._registry.popitem(last=False)
                    self._evicted += 1
        return tid

    def same_as(self, tid_a: str, tid_b: str) -> bool:
        """两个 `template_id` 是否同簇。空/非字符串一律 False（"未聚类"不与任何簇同簇）。"""
        if not isinstance(tid_a, str) or not isinstance(tid_b, str):
            return False
        left, right = tid_a.strip(), tid_b.strip()
        if not left or not right:
            return False
        return left == right

    def stats(self) -> Dict[str, Any]:
        """聚类统计。

        `dedup_ratio = seen / clusters`，即「平均每簇被见到多少次」——
        30 条同一模板 ⇒ 1 簇 / seen=30 ⇒ 30.0，直接对应"省掉了 29 次 LLM 调用"。

        ⚠️ 淘汰发生后 `clusters` 只剩当前驻留数，ratio 会被高估（分母变小）。
        想要精确的"复用次数"，请用 `seen - evicted ... ` 的原始计数自行推算；
        这里不做加权，是因为 `stats()` 的第一用途是**是否值得上缓存**的粗判，
        不是审计数字。`capacity` / `evicted` 一并给出来，让调用方知道这个数字的来源。
        """
        with self._lock:
            clusters = len(self._registry)
            seen = self._seen
            ratio = 0.0 if seen == 0 else round(seen / max(1, clusters), 4)
            return {
                "clusters": clusters,
                "seen": seen,
                "dedup_ratio": ratio,
                "capacity": self._capacity,
                "evicted": self._evicted,
            }

    def clear(self) -> None:
        """清空缓存与计数（测试隔离用；生产里换目标时也可以调）。"""
        with self._lock:
            self._registry.clear()
            self._seen = 0
            self._evicted = 0

    def __len__(self) -> int:
        """当前驻留的簇数（≤ capacity）。"""
        with self._lock:
            return len(self._registry)
