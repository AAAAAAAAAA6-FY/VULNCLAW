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
# 一、实例变量的抹除规则
# ---------------------------------------------------------------------------
# 顺序即语义：每一条都必须在"抹掉实例变量"与"保住模板骨架"之间取平衡。
# 规则一律作用于**已小写化**的文本，因此这里不需要 re.I（少一层编译开销）。
#
# ⚠️ 为什么不直接"去掉所有数字/所有单词"：
#   那样会把 Cloudflare 的 409 与自建反代的 409 抹成同一串 ⇒ 错聚 ⇒ 违背上面那条
#   权重不对称的原则。所以每条规则都只针对**已知会随实例变化的形态**。

# UUID（含版本位与 12 位尾段）：会话 ID / 请求 ID / Ray ID 的常见形态之一。
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")

# ISO / 日志时间戳：`2026-11-01T02:24:07.123Z`、`2026-11-01 02:24:07+08:00`。
# 同一模板在不同时刻被请求，只有这一串会变 —— 必须抹。
_DATETIME_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:z|[+-]\d{2}:?\d{2})?\b"
)
# 纯日期（`2026-11-01` / `2026/11/01`）。
_DATE_RE = re.compile(r"\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b")
# Apache/Nginx 访问日志形态：`Nov  1 02:24:07`（月份缩写 + 日 + 时刻）。
_MONTHDAY_RE = re.compile(
    r"\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)
# 裸时刻 `02:24:07`（误差消息、耗时统计里很常见）。
_TIME_RE = re.compile(r"\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,6})?\b")

# 邮箱（错误页里的 support@ / abuse@ 是模板的一部分，但**留言者/被回显的邮箱**是实例变量；
# 二者不可区分，按"宁可拆"的反面处理——邮箱在模板里通常固定，抹掉只损失"同一份模板
# 的不同站点各自回显自己邮箱"这一种复用，代价可接受）。
_EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b")

# 完整 URL：`https://host:8443/path?q=1`。scheme+host+端口+path+query 全是实例变量
# （Host 头探测时这几段本来就随探测变化）。
_URL_RE = re.compile(r"\b(?:https?|ftp):\/\/[^\s\"'<>]+")

# `host:port`（必须带点，避免把 `note:1234` 这类正文误抹成 <host>:<port>）。
#
# ⚠️ 2026-11-02 首轮测试抓到的真缺陷：原先替换成 `<host>:<port>`，导致
# 「回显 `x.com`」与「回显 `x.com:8443`」得到两份不同骨架（`<host>` vs `<host>:<port>`）
# ⇒ 同一份边缘错误页因为**端口存在与否**被拆成两簇。端口本来就是实例变量的一部分，
# 而 `<host>` 已经是一个抹除标记，再保留 `<port>` 只是无意义的差异源 ⇒ 统一抹成 `<host>`。
_PORT_RE = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+:\d{2,5}\b")

# IPv4 / IPv6：负载均衡后端的回显、X-Forwarded-For 透出、错误页 debug 信息。
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b")

# 域名 / 主机名 —— 这一条是「30 个 vhost 拿到同一页」能聚成一簇的关键：
# Cloudflare 错误页会把请求的 Host 原样写进 <title>（`Error | xxx | Cloudflare`）。
# 不抹掉，30 份响应就是 30 个指纹。
#
# ⚠️ 副作用（已知且接受）：连模板里自带的厂商域名（cloudflare.com）也一起被抹。
#    因此"仿冒 Cloudflare 错误页、只改了厂商域名"这种差异会被并簇。这与
#    "回显 host 必须同簇"在文本层不可区分（同一串既可能是回显、也可能是模板常量），
#    按"宁可拆"的原则这里本应保留，但保留就会让 30-vhost 场景彻底失效 —— 这是本模块
#    最明确的取舍点，写在报告「最薄弱环节」里。
#
# 但**文件名不是主机名**：`index.php` / `style.css` / `app.js` 必须原样保留，否则
# "Not Found: /index.php" 与 "Not Found: /admin.php" 会被错并成一簇（真实误报源）。
_TLD_NOT_HOST = frozenset(
    "css js php html htm xml json txt asp aspx jsp jspx phtml cgi pl py rb do png jpg "
    "jpeg gif svg ico woff woff2 ttf eot map gz zip tar pdf md sh bat ps1 ini conf "
    "config log bak sql yml yaml csv".split()
)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,24})\b")

# 十六进制串 ≥8（Ray ID 16 位、MD5 32 位、sha1 40 位、`0x` 前缀的内存地址）。
_HEX_RE = re.compile(r"\b0x[0-9a-f]{4,}\b|\b[0-9a-f]{8,}\b")

# 长随机令牌 ≥24（base64 会话、JWT 片段、nonce）。阈值取 24 是为了不误伤正常英文长词
# （英文单词很少 24 字符且同时混有数字/大写，小写化后更难命中）。
_BLOB_RE = re.compile(r"\b(?:[a-z0-9+/]{24,}|[a-z0-9_-]{32,})\b")

# `name=value` / `Ray ID: xxx` 形态的易变键值对。键名保留（它是模板骨架的一部分），
# 只抹值。⚠️ 刻意不含 `state` / `etag`：`state: active` 这类是正文语义，不是令牌。
_VOLATILE_KV_RE = re.compile(
    r"((?:ray[ _-]?id|csrf[ _-]?token|authenticity[ _-]?token|session[ _-]?id|"
    r"request[ _-]?id|trace[ _-]?id|span[ _-]?id|nonce)\s*[=:]\s*[\"']?)"
    r"([a-z0-9._~+/=-]{6,})"
)

# 点分版本号**特意不抹**（`1.18.0` / `2.4.41`）——它是模板骨架（来自服务端配置，
# 不随请求变化），抹掉等于把"这是哪个实现的 404 页"这一条骨架信息扔掉。
# 要保住它，只需要让下面的小数规则**不去切它**（见 _FLOAT_RE 的两个 lookaround）。

# 查询串（正文里回显的 `?debug=1` / `?id=42`）。
_QUERY_RE = re.compile(r"\?[^\s\"'<>]{3,}")

# 小数（`0.0123s`、`99.9%`）。
#
# 两个 lookaround 都是 2026-11-02 首轮实测抓出来的真缺陷，理由分别如下：
#   ① 尾界不能用 `\b`：`0.0123s` 里 `3` 与 `s` 都是单词字符 ⇒ `\b` 在它们之间**不存在**
#      ⇒ 整条规则匹配失败 ⇒ 耗时原样留在骨架里 ⇒ 同一模板每次请求一个新指纹。
#      改用 `(?!\d)`（只要求后面不再是数字），`s` / `%` / `,` 都能正常收尾。
#   ② 必须拒绝"点分版本号的第二段"：否则 `nginx/1.18.0` 被切成 `nginx/<num>.0`
#      ⇒ `1.25.3` 变成 `<num>.3` ⇒ 半抹状态，两份同模板因**残留尾段**被拆簇。
#      `(?!\.\d)` 让 `1.18` 这一段在发现后面还有 `.0` 时直接放弃匹配。
_FLOAT_RE = re.compile(r"\b\d+\.\d{2,}(?!\d)(?!\.\d)")

# 纯数字串 ≥4（长度、字节数、耗时、ID）。**阈值 4 是刻意的**：`404` / `200` / `500`
# 常驻正文（"404 Not Found"），按 3 位切会把状态语义从骨架里抹掉。
_NUM_RE = re.compile(r"\b\d{4,}\b")

_WS_RE = re.compile(r"\s+")

# 正文上限：单份响应超过这个长度只取前 512K 参与指纹。
# 取舍：截断会让"前 512K 完全相同、之后才分岔"的两份模板并成一簇。现实里这种页面
# （同模板同前缀、超长分岔）几乎不存在，而一份 10MB 的响应做十几条正则链更贵。
_MAX_BODY_CHARS = 512 * 1024

# 抹除规则顺序即执行顺序，顺序错了会互相破坏。两条实测出来的顺序约束：
#   ① 日期必须先于数字：`_NUM_RE` 是 ≥4 位数字，`2026-11-01` 的年份先被它吃掉的话，
#      日期规则再也认不出整段 ⇒ 一份带"生成于 2026-11-01"的错误页每天换一次指纹。
#   ② 域名必须先于数字：`reflection-test-123456.com` 若先被数字规则改成
#      `reflection-test-<num>.com`，域名规则就认不出来了 ⇒ 回显 host 又变回实例变量
#      ⇒ 30-vhost 场景整条失效（这正是本模块存在的理由）。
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
        # 阶段 1：形态明确的结构化实例变量（UUID / 时间 / URL / IP / 十六进制 / 查询串）。
        for pattern, repl in _MASK_RULES:
            s = pattern.sub(repl, s)
        # 阶段 2：域名／主机名（带文件名豁免，见 _mask_domain）。
        #   必须在阶段 1 之后、数字抹除之前 —— 顺序理由见 _MASK_RULES 上方那两条约束。
        s = _DOMAIN_RE.sub(_mask_domain, s)
        # 阶段 3：`Ray ID: xxx` 这类"键是骨架、值是变量"的键值对。
        s = _VOLATILE_KV_RE.sub(_mask_volatile_kv, s)
        # 阶段 4：纯量（小数 / 整数）。放在最后，保证标题里的 `404`／`500` 不被
        #         长度阈值误伤成 `<num>`（3 位数默认保留，见 _NUM_RE）。
        s = _FLOAT_RE.sub("<num>", s)
        s = _NUM_RE.sub("<num>", s)
        return _WS_RE.sub(" ", s).strip()
    except Exception:  # noqa: BLE001 - 指纹是旁路事实，失败也只能降级不能中断主流程
        try:
            return _WS_RE.sub(" ", str(text or "")).strip().lower()
        except Exception:  # noqa: BLE001 - 连降级都失败就返回空串（等价"未聚类"）
            return ""


# ---------------------------------------------------------------------------
# 二、状态码与稳定响应头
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
    except Exception:  # noqa: BLE001 - 头部形态不可信，取不到就当没有
        return ""
    return ""


# 只取**稳定**响应头。白名单而非黑名单：`date` / `cf-ray` / `set-cookie` / `x-request-id`
# 天然是实例变量，一旦进指纹就会让同一份模板每请求一个新 id（正是要消灭的问题）。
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
# 三、对外主函数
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
    # \x1f（单元分隔符）做字段分隔：正文里不可能出现它，避免"字段边界错位"导致碰撞
    # （例如 header_token 以 "|" 结尾、body 以 "|" 开头时拼出来的串与另一种切分相同）。
    payload = "\x1f".join((bucket, code, header_token, body))
    digest = hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()[:16]
    return "%s-%s" % (bucket, digest)


# ---------------------------------------------------------------------------
# 四、有界线程安全聚类器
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
        # 指纹 -> 命中次数（LRU：move_to_end 表示"最近用过"）
        self._registry: "OrderedDict[str, int]" = OrderedDict()
        self._seen = 0
        self._evicted = 0

    # -- 只读属性 ----------------------------------------------------------
    @property
    def capacity(self) -> int:
        """缓存上限（簇数）。"""
        return self._capacity

    # -- 主流程 ------------------------------------------------------------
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
