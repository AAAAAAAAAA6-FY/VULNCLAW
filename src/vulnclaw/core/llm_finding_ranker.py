"""LLM 影子排序解释层（T9，2026-11-03）。

为什么需要
----------
报告里的 finding 顺序由 ``report_generator.normalize_vulns`` 的确定性排序键
（KEV → severity → -cvss）决定，这是**唯一权威**。人工复核时真正稀缺的信息不是
"再排一次序"，而是"为什么这条该先看"——上下文耦合（例如 Host 头注入 + 缓存投毒
成链）、跨引擎证据互补关系，确定性排序键表达不了。

本模块因此只做**两件**事，且都不改变结论：

1. **提建议顺序**（proposal-only）：给人类一个可比较的阅读顺序；
2. **给解释**：每条 finding 一句话说明"为什么值得先看"。

它**不做**判定，也**不能**做判定。依据 ``core/model_disclosure.py`` 的
``never_delegated`` 边界：*结论落库与报告排序永不委托模型*。所以本层：

* 是**显式可选**的 shadow 接口，生产报告的排序路径（``normalize_vulns``）**一行不改**；
* 输出的重排列表只用于展示对比，落库/报告仍走确定性排序；
* 模型文本只能进 ``reason`` 字段，**任何** finding 字段（type/severity/url/…）都不可能被写回。

四条硬不变量（违反即整批拒绝，回退原序并降级）
----------------------------------------------
1. **ID 100% 保留**：输出 ID 集合必须与输入严格相等（不漏、不多、不重）。
2. **禁改字段**：重排后的元素必须是**输入对象的同一引用**（identity 相等），
   因此 severity / type 等字段在物理上不可能被模型修改。
3. **异常原序**：模型调用失败、返回非 JSON、schema 不符、ID 集合不符 —— 一律
   返回**输入原序**并带 ``degraded_reason``，绝不抛给上层。
4. **整批拒绝**：任何一条 proposal 缺 ``finding_id`` / ``reason`` 不合法，整批作废，
   **不做部分采纳**——部分采纳会让顺序既非确定性也非模型建议，无法解释。

可复现（离线确定性）
--------------------
``llm_call`` 是注入点：测试注入确定性的假调用即可完全离线。缓存/回放键由
:func:`cache_key` 给出（模型档位 + prompt 哈希 + 输入哈希三段），实测需要时
可据此固定模型决策，而不是依赖 ``temperature=0``。

NDCG 口径
---------
:func:`evaluate_ranking` 只在标注样本 ≥ :data:`MIN_LABELED_FOR_NDCG` 时给数值，
否则显式返回 ``ndcg=None`` + 原因——小样本 NDCG 的数值是噪声，不给假结论。
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

__all__ = [
    "MAX_ITEMS",
    "MAX_REASON_CHARS",
    "MIN_LABELED_FOR_NDCG",
    "MODE_PROPOSAL_ONLY",
    "RankProposal",
    "ShadowRankResult",
    "apply_proposal",
    "build_prompt",
    "cache_key",
    "evaluate_ranking",
    "finding_id_of",
    "parse_proposal",
    "rank_findings_shadow",
]

#: Also reduce the signal-to-noise ratio of 'order' itself to an extent that it cannot be explained.
MAX_ITEMS = 60

#: Maximum length for a single explanation (characters). Truncate instead of discarding: the truncation still retains the key point of 'why to look first'.
MAX_REASON_CHARS = 300

MIN_LABELED_FOR_NDCG = 50

MODE_PROPOSAL_ONLY = "proposal_only"

_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


@dataclass(frozen=True)
class RankProposal:
    """模型对**单条** finding 的建议顺序与解释（不含任何判定字段）。"""

    finding_id: str
    position: int
    reason: str = ""


@dataclass(frozen=True)
class ShadowRankResult:
    """影子排序结果。

    ``applied=False`` 时 ``ranked`` **就是输入原序**（长度、顺序、对象引用全同），
    ``degraded_reason`` 说明降级的**具体**原因（不是"出错了"这种无用话）。
    """

    ranked: List[Any] = field(default_factory=list)
    explanations: Dict[str, str] = field(default_factory=dict)
    applied: bool = False
    degraded_reason: str = ""
    mode: str = MODE_PROPOSAL_ONLY
    retention: float = 1.0
    cache_key: str = ""

    def is_degraded(self) -> bool:
        return not self.applied


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def finding_id_of(finding: Any) -> str:
    """取 finding 的稳定身份；取不到返回空串（**不编造**）。

    优先既有 ``finding_id``，其次 ``id``，最后交给
    ``core.finding_schema.compute_finding_id`` 按 (url, method, type, parameter)
    算确定性哈希。全失败返回空串 —— 空身份无法锚定解释，调用方据此整批降级。
    """
    if not isinstance(finding, dict):
        return ""
    for key in ("finding_id", "finding_uid", "id"):
        raw = finding.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    try:
        from vulnclaw.core.finding_schema import compute_finding_id

        return str(compute_finding_id(finding) or "").strip()
    except Exception as exc:  # # noqa: BLE001 - Do not sort if identity cannot be calculated, never affect the main process
        logger.debug(f"[T9] finding_id 计算失败，按无身份处理: {exc}")
        return ""


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def build_prompt(findings: Sequence[Any], max_items: int = MAX_ITEMS) -> str:
    """构造**只够排序**的提示词。

    刻意只给模型 ``finding_id`` + ``type`` + ``severity`` + ``url`` + 证据摘要：
    * 给证据是为了让它能判断"哪条更值得先看"（上下文耦合需要证据）；
    * 不给 ``confirmed`` / ``response_origin`` 等判定字段的**可写**入口，
      因为输出 schema 里根本没有这些字段的位置（见 :func:`parse_proposal`）。
    """
    items = list(findings or [])[: max(0, int(max_items))]
    lines: List[str] = []
    for f in items:
        fid = finding_id_of(f)
        if not isinstance(f, dict):
            lines.append(json.dumps({"finding_id": fid, "type": "<非字典条目>"}, ensure_ascii=False))
            continue
        evidence = str(f.get("evidence") or f.get("response_evidence") or "")
        lines.append(
            json.dumps(
                {
                    "finding_id": fid,
                    "type": str(f.get("type") or ""),
                    "severity": str(f.get("severity") or ""),
                    "url": str(f.get("url") or ""),
                    "parameter": str(f.get("parameter") or ""),
                    "evidence": evidence[:400],
                },
                ensure_ascii=False,
            )
        )
    body = "\n".join(lines)
    return (
        "你在做**阅读顺序建议**，不是漏洞判定。禁止改变任何结论。\n"
        "任务：给定若干已确认的 finding，给出人工复核的建议顺序，并给每条一句话理由。\n"
        "硬要求：\n"
        "1. 必须原样返回**全部** finding_id，一个不漏、一个不多、不重复；\n"
        "2. 只输出 JSON 数组，元素形如 {\"finding_id\": \"...\", \"reason\": \"...\"}；\n"
        "3. 除了 finding_id 和 reason，**不要**输出任何其他字段（不接受 type/severity/结论）；\n"
        "4. reason 一句话，说明「为什么这条更值得先看」，不要复述标题。\n\n"
        f"finding 列表（共 {len(items)} 条）：\n{body}\n"
    )


def cache_key(prompt: str, findings: Sequence[Any], model: str = "") -> str:
    """可回放的确定性键：模型档位 + prompt 哈希 + 输入哈希。

    三段分开拼（而不是一个大哈希），是为了回放排查时能看出**是哪一段变了**。

    输入段**含顺序**：顺序不同的输入是不同的请求，回放时必须分键
    （首版测试曾断言"顺序无关"，那是错的——prompt 里 finding 的排列本身
    会改变模型输出，键相同就等于允许回放出别的顺序）。
    """
    input_hash = hashlib.sha256(
        json.dumps([finding_id_of(f) for f in (findings or [])], ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]
    prompt_hash = hashlib.sha256(str(prompt or "").encode("utf-8")).hexdigest()[:16]
    return f"{(model or 'default').strip()}|{prompt_hash}|{input_hash}"


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _strip_fence(text: str) -> str:
    """去掉 ```json ... ``` 围栏（模型很爱加，但这不是 schema 错误）。"""
    s = str(text or "").strip()
    if s.startswith("```"):
        s = re.sub(r"^```[A-Za-z0-9_-]*\s*", "", s)
        s = re.sub(r"\s*```$", "", s)
    return s.strip()


def _clamp_reason(text: Any) -> str:
    reason = str(text if text is not None else "").strip()
    reason = _CTRL_RE.sub(" ", reason)
    reason = " ".join(reason.split())
    if len(reason) > MAX_REASON_CHARS:
        reason = reason[:MAX_REASON_CHARS].rstrip() + "…"
    return reason


def parse_proposal(
    raw: Any, expected_ids: Sequence[str]
) -> Tuple[List[RankProposal], str]:
    """解析并**严格校验**模型输出。

    返回 ``(proposals, reject_reason)``：``reject_reason`` 非空表示整批拒绝，
    ``proposals`` 必为空列表。校验项与顺序（先便宜后昂贵）：

    1. 非空字符串；
    2. 是合法 JSON 数组；
    3. 长度与输入相同；
    4. 每元素是 dict 且含合法的 ``finding_id``（非空字符串）与 ``reason``；
    5. ID 无重复；
    6. ID 集合与输入**严格相等**（100% 保留硬门槛）。
    """
    expected = [str(x).strip() for x in (expected_ids or [])]
    if not expected:
        return [], "输入没有可锚定的 finding_id"

    text = _strip_fence(raw if isinstance(raw, str) else "")
    if not text:
        return [], "模型返回空内容"

    try:
        data = json.loads(text)
    except Exception as exc:  # noqa: BLE001 - Downgrade on parsing failure, do not throw upwards
        return [], f"模型返回不是合法 JSON：{type(exc).__name__}"

    if not isinstance(data, list):
        return [], f"模型返回顶层不是数组（{type(data).__name__}）"
    if len(data) != len(expected):
        return [], f"条目数不符：期望 {len(expected)} 实得 {len(data)}"

    proposals: List[RankProposal] = []
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            return [], f"第 {idx + 1} 条不是对象（{type(item).__name__}）"
        fid = item.get("finding_id")
        if not isinstance(fid, str) or not fid.strip():
            return [], f"第 {idx + 1} 条缺合法 finding_id"
        reason = item.get("reason", "")
        if reason is not None and not isinstance(reason, (str, int, float)):
            return [], f"第 {idx + 1} 条 reason 类型非法（{type(reason).__name__}）"
        proposals.append(
            RankProposal(finding_id=fid.strip(), position=idx + 1, reason=_clamp_reason(reason))
        )

    got = [p.finding_id for p in proposals]
    if len(set(got)) != len(got):
        return [], "模型输出存在重复 finding_id"
    missing = [x for x in expected if x not in set(got)]
    extra = [x for x in got if x not in set(expected)]
    if missing or extra:
        return [], (
            f"ID 集合不符：漏 {len(missing)} 条、多 {len(extra)} 条"
            f"（漏例 {missing[:2]}，多例 {extra[:2]}）"
        )
    return proposals, ""


def apply_proposal(findings: Sequence[Any], proposals: Sequence[RankProposal]) -> List[Any]:
    """按建议顺序重排**输入对象本身**（不复制、不改字段）。

    用 identity 重排而非构造新 dict，是「禁改字段」这条不变量的**物理保证**：
    重排后的元素就是输入对象，模型文本无处可写。

    缺 proposal 的条目按原序追加在末尾（调用方应先过 :func:`parse_proposal`，
    正常情况下不会发生；这里的容错只为函数自身健壮）。
    """
    source = list(findings or [])
    by_id: Dict[str, Any] = {}
    leftovers: List[Any] = []
    for f in source:
        fid = finding_id_of(f)
        if fid and fid not in by_id:
            by_id[fid] = f
        else:
            leftovers.append(f)
    out: List[Any] = []
    used: set = set()
    for p in proposals:
        obj = by_id.get(p.finding_id)
        if obj is None or p.finding_id in used:
            continue
        used.add(p.finding_id)
        out.append(obj)
    for f in source:
        fid = finding_id_of(f)
        if fid and fid in used:
            continue
        if any(f is x for x in out):
            continue
        out.append(f)
    return out


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _degraded(findings: Sequence[Any], reason: str, key: str = "") -> ShadowRankResult:
    source = list(findings or [])
    return ShadowRankResult(
        ranked=source,
        explanations={},
        applied=False,
        degraded_reason=reason,
        retention=1.0,
        cache_key=key,
    )


async def rank_findings_shadow(
    findings: Sequence[Any],
    *,
    llm_call: Optional[Callable[[str], Any]] = None,
    model: str = "",
    max_items: int = MAX_ITEMS,
    task_type: str = "finding_ranking",
) -> ShadowRankResult:
    """影子排序主入口：**永不抛异常**，失败即返回输入原序 + 降级原因。

    ``llm_call`` 注入点：接收 prompt 返回文本（可为协程）。不传时使用
    ``ai.core.LLMClient.ask``；无 API Key 时它会抛 ``ValueError``，
    本函数捕获后按「模型不可用」降级——离线/无 key 环境的行为是确定的。
    """
    source = list(findings or [])
    if not source:
        return ShadowRankResult(ranked=[], explanations={}, applied=False,
                                degraded_reason="输入为空", retention=1.0)
    if len(source) > max_items:
        return _degraded(source, f"条目数 {len(source)} 超过上限 {max_items}（不送模型）")

    ids = [finding_id_of(f) for f in source]
    if any(not i for i in ids):
        return _degraded(source, "存在无法锚定身份的 finding（缺 finding_id 且无法计算哈希）")
    if len(set(ids)) != len(ids):
        return _degraded(source, "输入存在重复 finding_id（顺序无定义）")

    prompt = build_prompt(source, max_items=max_items)
    key = cache_key(prompt, source, model)

    try:
        if llm_call is None:
            from vulnclaw.ai.core import LLMClient

            client = LLMClient()
            raw = await client.ask(
                prompt,
                system="你只做阅读顺序建议与解释，不做漏洞判定。严格按要求输出 JSON 数组。",
                temperature=0.0,
                max_tokens=2048,
                task_type=task_type,
                force_json=True,
                usage_site="t9_shadow_ranker",
            )
        else:
            raw = llm_call(prompt)
            if hasattr(raw, "__await__"):
                raw = await raw
    except Exception as exc:  # noqa: BLE001 - Downgrade if the model is unavailable, timed out, or budget exhausted
        return _degraded(source, f"模型调用失败：{type(exc).__name__}: {str(exc)[:160]}", key)

    proposals, reject = parse_proposal(raw, ids)
    if reject:
        return _degraded(source, f"整批拒绝：{reject}", key)

    ranked = apply_proposal(source, proposals)
    # 100% retained **last gate**: Not looking at what the model says, but only the set of objects in the sorted result.
    if len(ranked) != len(source) or any(
        not any(f is g for g in source) for f in ranked
    ):
        return _degraded(source, "重排后对象集合与输入不一致（整批拒绝）", key)

    explanations = {p.finding_id: p.reason for p in proposals if p.reason}
    covered = len({finding_id_of(f) for f in ranked} & set(ids))
    retention = covered / len(ids) if ids else 1.0
    if retention < 1.0:
        return _degraded(source, f"ID 保留率 {retention:.2%} < 100%（整批拒绝）", key)

    logger.info(
        f"[T9] 影子排序建议已生成：{len(ranked)} 条，解释 {len(explanations)} 条，"
        f"cache_key={key}（仅供对比，生产排序未改变）"
    )
    return ShadowRankResult(
        ranked=ranked,
        explanations=explanations,
        applied=True,
        degraded_reason="",
        retention=retention,
        cache_key=key,
    )


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _dcg(gains: Sequence[float], k: int) -> float:
    import math

    total = 0.0
    for i, g in enumerate(list(gains)[: max(0, k)], start=1):
        total += (2.0 ** float(g) - 1.0) / math.log2(i + 1.0)
    return total


def evaluate_ranking(
    ranked_ids: Sequence[str],
    relevance: Dict[str, float],
    k: int = 10,
    min_labeled: int = MIN_LABELED_FOR_NDCG,
) -> Dict[str, Any]:
    """算 NDCG@k，但**样本不足时不给数值**。

    ``relevance`` 是人工标注的相关度（通常 3=必看 / 2=值得看 / 1=参考 / 0=无关）。
    标注量 < ``min_labeled`` 时返回 ``{"ndcg": None, "reason": ...}``——
    小样本 NDCG 是噪声，拿它当"排序变好了"的证据就是假结论。
    """
    labels = {str(kk): float(vv) for kk, vv in (relevance or {}).items()}
    if len(labels) < max(1, int(min_labeled)):
        return {
            "ndcg": None,
            "k": int(k),
            "labeled": len(labels),
            "reason": f"标注样本 {len(labels)} < {int(min_labeled)}，样本不足不下结论",
        }
    order = [str(x) for x in (ranked_ids or [])]
    gains = [labels.get(fid, 0.0) for fid in order]
    ideal = sorted(labels.values(), reverse=True)
    dcg = _dcg(gains, k)
    idcg = _dcg(ideal, k)
    ndcg = (dcg / idcg) if idcg > 0 else None
    return {
        "ndcg": ndcg,
        "k": int(k),
        "labeled": len(labels),
        "dcg": dcg,
        "idcg": idcg,
        "reason": "" if ndcg is not None else "理想 DCG 为 0（标注全 0 分），无法归一",
        "ordered_hits": sum(1 for g in gains[: max(0, int(k))] if g > 0),
    }
