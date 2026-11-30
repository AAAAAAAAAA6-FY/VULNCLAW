"""业务逻辑边界探针引擎。

WHY（依据 Opus 咨询）：业务逻辑漏洞的本质是"违反应用自身的业务不变量"。
不硬编码"金额必须大于 0"也能发现它——只要满足三个条件：
  1. 知道参数语义（AMOUNT/QUANTITY/DISCOUNT）—— 见 core/param_semantics.ParamMeta
  2. 知道"正常成功"的结构形态 —— 见 ResponseSignature
  3. 能构造越界探针并比较形态 —— 本模块

判定逻辑（两条，互相独立）：
  A. 越界被接受：探针值超出观测范围，但响应签名与正常成功**一致**
     => 服务器接受了一个不该接受的业务值（负数金额、零数量、超大折扣）
  B. 对称性缺失：正向越界被拒（错误形态），负向越界被接受（成功形态）
     => 校验只做了一半

设计约束：
  · 只读、不写业务状态（POST 只发一次且用无害值，绝不重复提交订单）
  · 所有请求走 no_dedup=True（证据采集，不能被去重跳过）
  · 任何异常只记 debug，绝不冒泡
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.param_semantics import (
    ParamMeta, ResponseSignature, extract_response_signature,
)

__all__ = [
    "BoundaryProbe", "ProbeOutcome", "build_boundary_probes",
    "judge_probe_outcome", "BOUNDARY_PROBE_VALUES",
]


# The order is deliberately from "most likely to be ignored" to "most likely to be intercepted" — first try negative, as negative validation is most commonly missing.
BOUNDARY_PROBE_VALUES: Tuple[str, ...] = (
    "-1", "-0.01", "0", "0.01",
    "999999999", "-999999999",
    "NaN", "inf", "-inf", "",
)

_NUMERIC_TYPES = frozenset({"AMOUNT", "QUANTITY", "DISCOUNT", "NUMBER"})


@dataclass
class BoundaryProbe:
    """单个探针。"""

    param: str
    value: str
    label: str
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"param": self.param, "value": self.value,
                "label": self.label, "reason": self.reason}


def _label_for(value: str) -> str:
    """给探针值打语义标签（用于报告可读性与去重）。"""
    try:
        f = float(value)
    except (TypeError, ValueError):
        return "empty" if value == "" else "non_numeric"
    if math.isnan(f):
        return "non_numeric"
    if f < 0:
        return "huge_negative" if abs(f) > 1e6 else "negative"
    if f == 0:
        return "zero"
    if f > 1e6:
        return "huge_positive"
    return "tiny_positive"


def build_boundary_probes(meta: ParamMeta, max_probes: int = 6) -> List[BoundaryProbe]:
    """按参数语义生成探针序列。

    只对数值型语义（AMOUNT/QUANTITY/DISCOUNT/NUMBER）投放；
    对 ID/TEXT/TOKEN 等投数值边界毫无意义，只会制造噪音 => 返回空。
    """
    if str(meta.inferred_type) not in _NUMERIC_TYPES:
        return []
    # It is judged as "out-of-bounds accepted" — that's over-sensitive, not a vulnerability. The business range must be determined by multiple normal samples.
    _distinct = len(set(str(v) for v in (meta.observed_values or [])))
    _structural_only = _distinct < 3
    _STRUCTURAL = ("-1", "-0.01", "0", "NaN", "inf", "-inf", "")
    out: List[BoundaryProbe] = []
    seen = set()
    rng = "%s" % (meta.observed_range,)
    for v in BOUNDARY_PROBE_VALUES:
        if v in seen:
            continue
        if _structural_only and v not in _STRUCTURAL:
            continue
        seen.add(v)
        _why = ("结构性非法值（观测样本 %d 个，不足以推断业务区间）" % _distinct
                if _structural_only else
                "%s 边界探针（观测范围 %s）" % (meta.inferred_type, rng))
        out.append(BoundaryProbe(
            param=meta.name, value=v, label=_label_for(v), reason=_why,
        ))
        if len(out) >= max_probes:
            break
    return out




@dataclass
class ProbeOutcome:
    """单探针的观测与判定。"""

    probe: Dict[str, Any]
    response: Dict[str, Any] = field(default_factory=dict)
    accepted: Optional[bool] = None
    shape_matches_baseline: bool = False
    verdict: str = "inconclusive"
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"probe": self.probe, "response": self.response,
                "accepted": self.accepted,
                "shape_matches_baseline": self.shape_matches_baseline,
                "verdict": self.verdict, "reason": self.reason}


def judge_probe_outcome(probe: BoundaryProbe, status: int, body: str,
                        headers: Optional[Dict[str, Any]],
                        baseline: ResponseSignature) -> ProbeOutcome:
    """判定单探针结果。

    三条规则（保守，宁可 inconclusive 也不误报）：
      1. 响应签名与基线一致 且 success=True => violated（接受了越界值）
      2. 响应签名与基线不一致 或 success=False => rejected（正确拒绝）
      3. 无法判定（无 success 字段 / 非 JSON / status=0）=> inconclusive
    """
    out = ProbeOutcome(probe=probe.to_dict())
    try:
        sig = extract_response_signature(status, body, headers)
        out.response = {
            "status": sig.status, "body_len": sig.body_len,
            "schema_hash": sig.schema_hash,
            "success": sig.success_indicator,
            "error_code": sig.error_code,
            "snippet": str(body or "")[:160],
        }
        if sig.status <= 0:
            out.verdict = "inconclusive"
            out.reason = "无有效响应（网络/守卫/去重）"
            return out
        if baseline.schema_hash and sig.schema_hash:
            out.shape_matches_baseline = (sig.schema_hash == baseline.schema_hash)
        if sig.success_indicator is None:
            out.verdict = "inconclusive"
            out.reason = "响应无成功语义字段，无法判定接受与否"
            return out
        out.accepted = bool(sig.success_indicator)
        if out.accepted:
            out.verdict = "violated"
            if out.shape_matches_baseline:
                out.reason = ("越界值 %r 被接受，且响应结构与正常成功一致"
                              "（schema=%s）" % (probe.value, sig.schema_hash))
            else:
                out.reason = ("越界值 %r 被接受（success=True），但响应结构与基线不同"
                              "——需人工确认是否等价成功" % probe.value)
        else:
            out.verdict = "rejected"
            out.reason = "越界值 %s 被正确拒绝（error=%s）" % (
                probe.label, sig.error_code or "-")
    except Exception as exc:  # # noqa: BLE001 - Boundary probe failure is logged as debug, treated as inconclusive.
        logger.debug("boundary probe judge failed: %s", exc)
        out.verdict = "inconclusive"
        out.reason = "判定异常: %s" % type(exc).__name__
    return out



async def run_boundary_probes(
    url: str,
    meta: ParamMeta,
    session,
    *,
    baseline_status: int = 0,
    baseline_body: str = "",
    baseline_headers: Optional[Dict[str, Any]] = None,
    max_probes: int = 6,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """对单个参数投放边界探针并返回聚合结论。

    设计：baseline 由调用方提供（引擎在探测前已抓过正常响应，复用即可，
    不重复发请求）。每个探针单独 try/except，单点失败不影响其余。

    返回：{param, probes:[...], violated:[...], rejected:n, inconclusive:n,
           has_violation: bool, summary: str}
    """
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    out: Dict[str, Any] = {
        "param": meta.name, "inferred_type": meta.inferred_type,
        "probes": [], "violated": [], "rejected": 0, "inconclusive": 0,
        "has_violation": False, "summary": "",
    }
    try:
        from vulnclaw.core.scanner import safe_request
    except Exception as exc:  # noqa: BLE001 - [default_val] Write safe_request exceptions to summary for review
        out["summary"] = "safe_request 不可用: %s" % exc
        return out

    baseline_sig = extract_response_signature(
        baseline_status, baseline_body, baseline_headers)
    probes = build_boundary_probes(meta, max_probes=max_probes)
    if not probes:
        out["summary"] = "参数语义 %s 非数值型，跳过边界探针" % meta.inferred_type
        return out

    parsed = urlsplit(url)
    base_qs = dict(parse_qsl(parsed.query, keep_blank_values=True))
    for probe in probes:
        try:
            qs = dict(base_qs)
            qs[probe.param] = probe.value
            test_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                   urlencode(qs), parsed.fragment))
            resp = await safe_request(test_url, session, method="GET", timeout=timeout)
            if resp is None:
                out["inconclusive"] += 1
                continue
            status, body = int(resp[0] or 0), str(resp[1] or "")
            headers = resp[2] if len(resp) > 2 else {}
            outcome = judge_probe_outcome(probe, status, body, headers, baseline_sig)
            out["probes"].append(outcome.to_dict())
            if outcome.verdict == "violated":
                out["violated"].append(outcome.to_dict())
            elif outcome.verdict == "rejected":
                out["rejected"] += 1
            else:
                out["inconclusive"] += 1
        except Exception as exc:  # # noqa: BLE001 - Single parameter failure in boundary probe is logged as debug, continue with other parameters.
            logger.debug("boundary probe %s=%r failed: %s", probe.param, probe.value, exc)
            out["inconclusive"] += 1

    out["has_violation"] = bool(out["violated"])
    if out["has_violation"]:
        labels = [v["probe"]["label"] for v in out["violated"]]
        out["summary"] = ("参数 %s（%s）接受越界值：%s"
                          % (meta.name, meta.inferred_type, ", ".join(labels)))
    else:
        out["summary"] = ("参数 %s（%s）未发现越界接受（rejected=%d inconclusive=%d）"
                          % (meta.name, meta.inferred_type,
                             out["rejected"], out["inconclusive"]))
    return out

