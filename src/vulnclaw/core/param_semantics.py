"""参数语义识别 + 响应签名（业务逻辑检测阶段一，2026-10-17）。

WHY（依据 Opus 咨询）：业务逻辑漏洞的本质是"违反应用自身的业务不变量"。
不硬编码规则也能发现它，前提是扫描器能回答两个问题：
  1. 这个参数**在语义上是什么**（金额？数量？ID？）—— ParamMeta
  2. 这个接口**正常成功时长什么样**（结构指纹）—— ResponseSignature
有了这两者，后续才能构造边界探针并判断"接受了异常值却返回成功语义"。

本模块**只做识别与建模，不发请求、不做判定**。判定在阶段二（探针引擎）。
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

__all__ = [
    "ParamMeta", "ResponseSignature",
    "infer_param_meta", "extract_response_signature", "infer_from_response",
]

# ---- 参数语义推断 ----------------------------------------------------------
# 只做**保守推断**：名字匹配不上、响应也无法反推时，标记 UNKNOWN 而不是猜。
# 猜错会让阶段二对普通文本参数投放金额边界值，制造大量噪音。

_TYPE_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("AMOUNT", ("price", "amount", "total", "cost", "fee", "salary", "balance",
                "金额", "价格", "费用")),
    ("QUANTITY", ("qty", "quantity", "count", "num", "quantity", "数量", "件数")),
    ("DISCOUNT", ("discount", "coupon", "voucher", "promo", "折扣", "优惠")),
    ("ID", ("id", "uid", "user_id", "order_id", "item_id", "编号", "标识")),
    ("TIMESTAMP", ("time", "date", "ts", "created_at", "expire", "时间", "日期")),
    ("FLAG", ("flag", "enable", "active", "is_", "has_", "开关")),
    ("TOKEN", ("token", "key", "secret", "sign", "hash", "签名", "令牌")),
)

_NUMERIC_RE = re.compile(r"^-?\d+(\.\d+)?$")


@dataclass
class ParamMeta:
    """单个参数的语义画像。"""

    name: str
    inferred_type: str = "UNKNOWN"      # AMOUNT/QUANTITY/DISCOUNT/ID/TIMESTAMP/FLAG/TOKEN/TEXT/UNKNOWN
    semantic_role: str = ""             # PRICE/COUNT/OWNER/... 更细的业务角色（可为空）
    observed_values: List[str] = field(default_factory=list)
    observed_range: Tuple[Optional[float], Optional[float]] = (None, None)
    numeric: bool = False
    confidence: str = "low"             # low/medium/high —— 推断可信度，阶段二据此决定是否投探针
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["observed_range"] = list(self.observed_range)
        return d


def infer_param_meta(name: str, values: Optional[List[Any]] = None) -> ParamMeta:
    """按名字 + 观测值推断参数语义。

    判定顺序：名字关键词（高置信）→ 观测值形态（中置信）→ UNKNOWN。
    "名字优先"是因为业务语义由开发者命名表达；值形态只用于佐证。
    """
    nm = str(name or "").strip()
    low = nm.lower()
    vals = [str(v) for v in (values or [])]
    meta = ParamMeta(name=nm, observed_values=vals[:20])

    # 1) 名字关键词
    for ptype, keys in _TYPE_PATTERNS:
        if any(k in low for k in keys):
            meta.inferred_type = ptype
            meta.confidence = "high"
            meta.reason = f"名称含关键词 {next(k for k in keys if k in low)!r}"
            break

    # 2) 观测值形态（仅当名字没命中时）
    if meta.inferred_type == "UNKNOWN" and vals:
        numeric_vals = [v for v in vals if _NUMERIC_RE.match(v)]
        if numeric_vals and len(numeric_vals) == len(vals):
            meta.inferred_type = "NUMBER"
            meta.confidence = "medium"
            meta.reason = "全部观测值为数值形态"
        elif all(len(v) <= 64 for v in vals):
            meta.inferred_type = "TEXT"
            meta.confidence = "low"
            meta.reason = "非数值短文本"

    # 3) 数值范围
    nums = []
    for v in vals:
        if _NUMERIC_RE.match(v):
            try:
                nums.append(float(v))
            except ValueError:
                pass
    if nums:
        meta.numeric = True
        meta.observed_range = (min(nums), max(nums))

    return meta


# ---- 响应签名 --------------------------------------------------------------

_SUCCESS_KEYS = ("success", "ok", "status", "code", "result")
_CREATED_KEYS = ("id", "order_id", "uuid", "token", "created")


@dataclass
class ResponseSignature:
    """响应结构指纹（忽略具体值，只看形态）。

    WHY：判断"接受异常值"时不能比内容，要比**语义形态**——
    负金额下单若返回 {"success":true,"order_id":...}，形态与正常下单完全一致，
    这才是"接受"的证据；若返回 {"error":"invalid amount"}，形态就变了。
    """

    status: int = 0
    content_type: str = ""
    is_json: bool = False
    success_indicator: Optional[bool] = None   # True/False/None(无法判定)
    resource_created: bool = False
    error_code: str = ""
    schema_hash: str = ""                      # 键结构指纹（不含值）
    body_len: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _schema_of(obj: Any, depth: int = 0) -> Any:
    """递归提取 JSON 的**键结构**（值替换成类型名），用于稳定指纹。"""
    if depth > 4:
        return "..."
    if isinstance(obj, dict):
        return {k: _schema_of(v, depth + 1) for k, v in sorted(obj.items())[:40]}
    if isinstance(obj, list):
        return ["list"] if not obj else [_schema_of(obj[0], depth + 1)]
    if isinstance(obj, bool):
        return "bool"
    if isinstance(obj, (int, float)):
        return "number"
    if obj is None:
        return "null"
    return "string"


def extract_response_signature(status: int, body: str,
                               headers: Optional[Dict[str, Any]] = None) -> ResponseSignature:
    """从一次响应提取结构签名。绝不抛异常（坏输入返回空签名）。"""
    sig = ResponseSignature(status=int(status or 0), body_len=len(body or ""))
    try:
        hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        sig.content_type = hdrs.get("content-type", "")[:80]
        text = body or ""
        parsed = None
        if "json" in sig.content_type or text.lstrip()[:1] in ("{", "["):
            try:
                parsed = json.loads(text)
                sig.is_json = True
            except Exception:  # noqa: BLE001 - [parse_toler] JSON 解析失败按非 JSON 处理
                parsed = None
        if parsed is not None:
            schema = _schema_of(parsed)
            sig.schema_hash = hashlib.sha256(
                json.dumps(schema, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()[:16]
            if isinstance(parsed, dict):
                low = {str(k).lower(): v for k, v in parsed.items()}
                for k in _SUCCESS_KEYS:
                    if k in low:
                        v = low[k]
                        if isinstance(v, bool):
                            sig.success_indicator = v
                        elif isinstance(v, (int, float)):
                            sig.success_indicator = v in (0, 200, 201)
                        elif isinstance(v, str):
                            # 2026-10-17: 业务接口的"成功"常用状态词而非布尔。
                            # 实测靶场返回 {"status":"created"}，旧词表只认 ok/success/true，
                            # 会把成功的下单判成 success=False ⇒ 阶段二无法区分
                            # "接受了负数"与"拒绝了负数"（两者都 False），判定失效。
                            sig.success_indicator = v.lower() in (
                                "ok", "success", "true", "0", "200",
                                "created", "accepted", "applied", "done", "completed",
                            )
                        break
                if any(k in low for k in _CREATED_KEYS):
                    sig.resource_created = True
                for k in ("error", "error_code", "errno", "code"):
                    if k in low and isinstance(low[k], str):
                        sig.error_code = str(low[k])[:80]
                        break
    except Exception:  # noqa: BLE001 - [parse_toler] 参数语义解析失败返回已积累的部分签名
        pass
    return sig


def infer_from_response(param_names: List[str], body: str,
                        headers: Optional[Dict[str, Any]] = None) -> Dict[str, ParamMeta]:
    """用响应结构反推参数语义（Opus 提的"响应体结构推断"）。

    规则：响应里出现与参数名相关的键（如参数 price → 响应 total_price），
    说明该参数参与数值运算 ⇒ 提升为 AMOUNT 并记 medium 置信。
    """
    out: Dict[str, ParamMeta] = {}
    try:
        parsed = json.loads(body or "")
    except Exception:  # noqa: BLE001 - [parse_toler] JSON 解析失败按非 JSON 处理
        parsed = None
    keys: List[str] = []
    if isinstance(parsed, dict):
        keys = [str(k).lower() for k in parsed.keys()]
    for name in param_names:
        meta = infer_param_meta(name)
        low = str(name).lower()
        related = [k for k in keys if low and low in k]
        if related and meta.inferred_type in ("UNKNOWN", "NUMBER", "TEXT"):
            meta.inferred_type = "AMOUNT"
            meta.confidence = "medium"
            meta.reason = f"响应含相关键 {related[:3]}，疑似参与数值运算"
        out[name] = meta
    return out
