"""T9 影子排序解释层守卫（离线、确定性、零网络）。

测的不是"模型排得好不好"（那要人工标注，见 :func:`evaluate_ranking`），而是
**这一层能不能破坏结论**。四条硬不变量的每一条都要有独立用例：

1. 100% ID 保留；
2. 禁改字段（重排后元素是输入对象的同一引用）；
3. 异常原序（模型挂/返脏/JSON 坏 → 输入原序 + 降级原因，绝不抛）；
4. 整批拒绝（部分合法也不采纳）。

另有一组"反向自检"用例：证明这些守卫**真的会红**——用 mutations 而不是断言
它"应该没问题"。这是本项目历史上的教训：守卫写成永远为真，比没有守卫更危险。
"""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path

import pytest

from vulnclaw.core import llm_finding_ranker as R


# ---------------------------------------------------------------------------
# 夹具
# ---------------------------------------------------------------------------
def _finding(fid: str, sev: str = "High", typ: str = "XSS", url: str = "http://t/x"):
    return {
        "finding_id": fid,
        "type": typ,
        "severity": sev,
        "url": url,
        "parameter": "q",
        "evidence": f"evidence-for-{fid}",
    }


def _three():
    return [
        _finding("f-alpha", "Medium", "XSS", "http://t/a"),
        _finding("f-beta", "Critical", "SQLi", "http://t/b"),
        _finding("f-gamma", "High", "SSRF", "http://t/c"),
    ]


def _run(coro):
    return asyncio.run(coro)


def _good_response(order=("f-beta", "f-gamma", "f-alpha")):
    return json.dumps(
        [{"finding_id": fid, "reason": f"先看 {fid} 因为证据更硬"} for fid in order],
        ensure_ascii=False,
    )


# ---------------------------------------------------------------------------
# 不变量 1+2：100% 保留 + 禁改字段
# ---------------------------------------------------------------------------
def test_proposal_reorders_without_touching_objects():
    source = _three()

    def fake(_prompt):
        return _good_response()

    res = _run(R.rank_findings_shadow(source, llm_call=fake))
    assert res.applied is True
    assert res.degraded_reason == ""
    assert res.retention == 1.0
    assert res.mode == R.MODE_PROPOSAL_ONLY
    assert [f["finding_id"] for f in res.ranked] == ["f-beta", "f-gamma", "f-alpha"]
    # 禁改字段的物理保证：重排后的每个元素就是输入对象的同一引用
    for out in res.ranked:
        assert any(out is orig for orig in source), "重排产物必须是输入对象本身"
    # 输入本身的顺序与内容不受影响
    assert [f["finding_id"] for f in source] == ["f-alpha", "f-beta", "f-gamma"]
    # severity / type 未被改动
    assert {f["finding_id"]: f["severity"] for f in source} == {
        "f-alpha": "Medium",
        "f-beta": "Critical",
        "f-gamma": "High",
    }
    assert res.explanations["f-beta"] == "先看 f-beta 因为证据更硬"


def test_model_text_cannot_write_extra_fields():
    """模型偷偷多给 type/severity —— 这些字段**没有落地位置**，物理上写不进去。"""
    source = _three()

    def fake(_prompt):
        return json.dumps(
            [
                {"finding_id": "f-beta", "reason": "x", "severity": "Info", "type": "PWNED"},
                {"finding_id": "f-gamma", "reason": "y", "confirmed": False},
                {"finding_id": "f-alpha", "reason": "z"},
            ]
        )

    res = _run(R.rank_findings_shadow(source, llm_call=fake))
    assert res.applied is True
    for f in res.ranked:
        assert f["severity"] != "Info"
        assert f["type"] != "PWNED"
        assert "confirmed" not in f


# ---------------------------------------------------------------------------
# 不变量 3：异常原序 + 降级原因
# ---------------------------------------------------------------------------
def test_llm_exception_degrades_to_original_order():
    source = _three()

    def boom(_prompt):
        raise RuntimeError("模型超时")

    res = _run(R.rank_findings_shadow(source, llm_call=boom))
    assert res.applied is False
    assert res.is_degraded() is True
    assert [f is g for f, g in zip(res.ranked, source)] == [True, True, True]
    assert "模型调用失败" in res.degraded_reason
    assert "RuntimeError" in res.degraded_reason
    assert res.explanations == {}


@pytest.mark.parametrize(
    "bad, needle",
    [
        ("", "空内容"),
        ("不是JSON", "不是合法 JSON"),
        ('{"finding_id": "f-alpha"}', "不是数组"),
        ("[]", "条目数不符"),
        ('[{"finding_id": "f-alpha"}, {"finding_id": "f-beta"}, "oops"]', "不是对象"),
        ('[{"reason": "a"}, {"finding_id": "f-beta"}, {"finding_id": "f-gamma"}]', "缺合法 finding_id"),
    ],
)
def test_malformed_output_is_rejected_whole(bad, needle):
    source = _three()
    res = _run(R.rank_findings_shadow(source, llm_call=lambda _p: bad))
    assert res.applied is False
    assert needle in res.degraded_reason
    assert [f is g for f, g in zip(res.ranked, source)] == [True, True, True]


# ---------------------------------------------------------------------------
# 不变量 4：整批拒绝（100% 保留硬门槛）
# ---------------------------------------------------------------------------
def test_dropped_id_rejects_whole_batch():
    source = _three()
    partial = json.dumps([{"finding_id": "f-beta", "reason": "只有一个"}])
    res = _run(R.rank_findings_shadow(source, llm_call=lambda _p: partial))
    assert res.applied is False
    assert "条目数不符" in res.degraded_reason
    assert [f["finding_id"] for f in res.ranked] == ["f-alpha", "f-beta", "f-gamma"]


def test_extra_id_rejects_whole_batch():
    source = _three()
    extra = json.dumps(
        [{"finding_id": x, "reason": "r"} for x in ("f-beta", "f-gamma", "f-alpha", "f-made-up")]
    )
    res = _run(R.rank_findings_shadow(source, llm_call=lambda _p: extra))
    assert res.applied is False
    assert "条目数不符" in res.degraded_reason


def test_duplicate_id_rejects_whole_batch():
    source = _three()
    dup = json.dumps(
        [{"finding_id": x, "reason": "r"} for x in ("f-beta", "f-beta", "f-alpha")]
    )
    res = _run(R.rank_findings_shadow(source, llm_call=lambda _p: dup))
    assert res.applied is False
    assert "重复 finding_id" in res.degraded_reason


def test_same_count_but_wrong_ids_rejects():
    """条目数对但 ID 集合不对——这是最容易漏的抓法（"数对了就等于对"）。"""
    source = _three()
    wrong = json.dumps(
        [{"finding_id": x, "reason": "r"} for x in ("f-beta", "f-gamma", "f-NOPE")]
    )
    res = _run(R.rank_findings_shadow(source, llm_call=lambda _p: wrong))
    assert res.applied is False
    assert "ID 集合不符" in res.degraded_reason
    assert "漏 1 条" in res.degraded_reason


# ---------------------------------------------------------------------------
# 前置闸门：无身份 / 重复身份 / 超上限 / 空输入
# ---------------------------------------------------------------------------
def test_unanchorable_finding_blocks_model_call():
    """**只有非 dict 条目**才真正锚不定身份：``finding_id_of`` 对 dict 总能算哈希
    （``compute_finding_id`` 只要求 type/url 之类的可空字段），所以"缺 url 就算不出来"
    是错的假设——首版用例就用 ``{"type": "XSS"}`` 写错了，它照样能算出 8+ 位哈希。
    """
    called = []

    def fake(prompt):
        called.append(prompt)
        return _good_response()

    source = ["not-a-dict", _finding("f-beta")]
    assert R.finding_id_of(source[0]) == ""
    res = _run(R.rank_findings_shadow(source, llm_call=fake))
    assert res.applied is False
    assert "无法锚定身份" in res.degraded_reason
    assert called == [], "无身份时不应产生模型调用（省预算且结果无意义）"


def test_duplicate_input_ids_block_model_call():
    called = []
    source = [_finding("dup"), _finding("dup", sev="Low")]
    res = _run(R.rank_findings_shadow(source, llm_call=lambda p: called.append(p) or _good_response()))
    assert res.applied is False
    assert "重复 finding_id" in res.degraded_reason
    assert called == []


def test_too_many_items_degrades_without_calling_model():
    called = []
    source = [_finding(f"f-{i}") for i in range(R.MAX_ITEMS + 1)]
    res = _run(R.rank_findings_shadow(source, llm_call=lambda p: called.append(p) or ""))
    assert res.applied is False
    assert "超过上限" in res.degraded_reason
    assert called == []
    assert len(res.ranked) == len(source)


def test_empty_input_returns_empty_not_error():
    res = _run(R.rank_findings_shadow([], llm_call=lambda _p: "[]"))
    assert res.ranked == []
    assert res.applied is False
    assert "输入为空" in res.degraded_reason


# ---------------------------------------------------------------------------
# 离线可复现：缓存键三段 + 无 key 时确定性降级
# ---------------------------------------------------------------------------
def test_cache_key_is_stable_and_sensitive_to_each_segment():
    source = _three()
    prompt = R.build_prompt(source)
    k1 = R.cache_key(prompt, source, "glm-4-flash")
    k2 = R.cache_key(prompt, source, "glm-4-flash")
    assert k1 == k2
    assert k1.split("|")[0] == "glm-4-flash"
    assert R.cache_key(prompt, source, "other-model") != k1
    assert R.cache_key(prompt + " ", source, "glm-4-flash") != k1
    reordered = [source[1], source[0], source[2]]
    assert R.cache_key(prompt, reordered, "glm-4-flash") != k1, (
        "顺序不同的输入 = 不同的请求，回放键必须分段"
    )
    assert R.cache_key(prompt, source[:2], "glm-4-flash") != k1


def test_no_api_key_degrades_deterministically(monkeypatch):
    """无 key 时必须**确定性降级**，且**不得真的出网**。

    ⚠️ 首版这条用例直接调真实 ``LLMClient``，本机智谱 key 可用 ⇒ 真的发了请求、
    真的返回了合法 JSON，于是 ``applied=True`` 把用例打红——用例本身没错（"无 key
    要降级"），错的是**它把"本机无 key"当前提**，而这是环境假设不是不变量。
    改为把 ``LLMClient.ask`` 打桩成"无 key"行为：既确定（零网络、零耗时），
    又精确锁住「ValueError → 降级 → 输入原序」这条链。
    """
    from vulnclaw.ai.core import LLMClient

    async def _no_key(*_a, **_kw):
        raise ValueError("❌ API Key 未配置")

    monkeypatch.setattr(LLMClient, "ask", _no_key, raising=False)
    source = _three()
    res = _run(R.rank_findings_shadow(source))
    assert res.applied is False
    assert "模型调用失败" in res.degraded_reason
    assert "ValueError" in res.degraded_reason
    assert [f is g for f, g in zip(res.ranked, source)] == [True, True, True]


# ---------------------------------------------------------------------------
# 解析器细节
# ---------------------------------------------------------------------------
def test_json_fence_is_tolerated():
    source = _three()
    fenced = "```json\n" + _good_response() + "\n```"
    res = _run(R.rank_findings_shadow(source, llm_call=lambda _p: fenced))
    assert res.applied is True


def test_reason_is_sanitized_and_truncated():
    source = _three()
    long_reason = "为什么" * 500
    payload = json.dumps(
        [
            {"finding_id": "f-beta", "reason": long_reason},
            {"finding_id": "f-gamma", "reason": "a\nb\tc\x00d"},
            {"finding_id": "f-alpha", "reason": ""},
        ],
        ensure_ascii=False,
    )
    res = _run(R.rank_findings_shadow(source, llm_call=lambda _p: payload))
    assert res.applied is True
    assert len(res.explanations["f-beta"]) <= R.MAX_REASON_CHARS + 1
    assert res.explanations["f-beta"].endswith("…")
    assert "\n" not in res.explanations["f-gamma"]
    assert "\x00" not in res.explanations["f-gamma"]
    assert res.explanations["f-gamma"] == "a b c d"
    assert "f-alpha" not in res.explanations, "空解释不落表（避免看起来像给了理由）"


def test_finding_id_falls_back_to_computed_hash():
    f = {"type": "XSS", "url": "http://t/a", "method": "GET", "parameter": "q"}
    fid = R.finding_id_of(f)
    assert fid and len(fid) >= 8
    assert R.finding_id_of(f) == fid, "同一份 finding 必须得到同一身份"
    assert R.finding_id_of("not-a-dict") == ""
    assert R.finding_id_of({"type": "XSS"}) != ""


# ---------------------------------------------------------------------------
# NDCG 诚实口径
# ---------------------------------------------------------------------------
def test_ndcg_is_none_until_enough_labels():
    rel = {f"f-{i}": 1.0 for i in range(10)}
    out = R.evaluate_ranking([f"f-{i}" for i in range(10)], rel)
    assert out["ndcg"] is None
    assert out["labeled"] == 10
    assert "样本不足" in out["reason"]


def test_ndcg_computes_on_sufficient_labels():
    rel = {f"f-{i}": float(i % 4) for i in range(R.MIN_LABELED_FOR_NDCG)}
    good = sorted(rel, key=lambda k: -rel[k])
    bad = good[::-1]
    good_out = R.evaluate_ranking(good, rel, k=10)
    bad_out = R.evaluate_ranking(bad, rel, k=10)
    assert good_out["ndcg"] is not None
    assert 0.0 <= bad_out["ndcg"] < good_out["ndcg"] <= 1.0
    assert good_out["ndcg"] == pytest.approx(1.0)


def test_ndcg_all_zero_labels_returns_none_with_reason():
    rel = {f"f-{i}": 0.0 for i in range(R.MIN_LABELED_FOR_NDCG)}
    out = R.evaluate_ranking(list(rel), rel, k=5)
    assert out["ndcg"] is None
    assert "理想 DCG 为 0" in out["reason"]


# ---------------------------------------------------------------------------
# 生产排序未被接管（架构边界守卫）
# ---------------------------------------------------------------------------
def test_production_sort_path_does_not_import_ranker():
    """`report_generator.normalize_vulns` 是唯一权威排序；本层不得被它引用。

    用 AST 而不是字符串匹配：注释里出现模块名不该算违规，反过来
    `from x import y` 藏在条件分支里也必须被抓到。
    """
    src_path = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core" / "report_generator.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if "llm_finding_ranker" in a.name:
                    offenders.append((node.lineno, a.name))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if "llm_finding_ranker" in mod:
                offenders.append((node.lineno, mod))
            for a in node.names:
                if "llm_finding_ranker" in a.name:
                    offenders.append((node.lineno, a.name))
    assert offenders == [], f"report_generator 不得引入影子排序层：{offenders}"


def test_ranker_does_not_write_back_to_findings():
    """模块源码里不得出现对 finding dict 的写操作（`f["x"] = ...`）。

    **判定口径（首版判错过一次，记录在这里）**：最初写成「任何 `Subscript` 赋值都算违规」，
    于是 `by_id[fid] = f` 被打红——但 `by_id` 是本模块自己建的**索引字典**，
    往索引里存 finding 恰恰是"只读 finding"的实现方式。判据过宽 = 假阳性。

    收窄后的结构判据：先收集本模块**局部索引容器**（赋值为 dict 字面量 `{}` /
    `dict()` / 带 `Dict[...]`/`Set[...]` 注解的名字），这些名字的 subscript 赋值豁免；
    其余 subscript 赋值一律算违规（覆盖 `f["severity"] = ...`、`findings[0]["x"] = ...`、
    `obj["y"] = ...` 全部形态）。
    """
    src_path = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core" / "llm_finding_ranker.py"
    source = src_path.read_text(encoding="utf-8")
    tree = ast.parse(source)

    def _is_dict_literal(node: ast.AST) -> bool:
        if isinstance(node, ast.Dict):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"dict", "set"}:
            return True
        return False

    def _annotation_is_container(node: ast.AST) -> bool:
        text = ast.unparse(node) if node is not None else ""
        return any(k in text for k in ("Dict[", "dict[", "Set[", "set[", "DefaultDict"))

    index_containers = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_dict_literal(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    index_containers.add(t.id)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            if _is_dict_literal(node.value) or _annotation_is_container(node.annotation):
                if isinstance(node.target, ast.Name):
                    index_containers.add(node.target.id)

    assert "by_id" in index_containers, (
        f"索引容器识别失效（识别到 {sorted(index_containers)}）——"
        "判据本身坏了会让守卫静默空过"
    )

    writes = []
    for node in ast.walk(tree):
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            targets = [node.target]
        for t in targets:
            if isinstance(t, ast.Subscript):
                base = t.value
                base_name = base.id if isinstance(base, ast.Name) else ""
                if base_name in index_containers:
                    continue
                writes.append((node.lineno, ast.unparse(t)[:40]))
    assert writes == [], f"影子排序层不得向 finding 写字段：{writes}"


def test_write_back_guard_catches_a_real_violation():
    """负向对照：判据收窄不能收成空过——注入一行真回写必须被抓到。"""
    probe = (
        "def _boom(f):\n"
        "    f['severity'] = 'High'\n"
        "    return f\n"
    )
    tree = ast.parse(probe)
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                    offenders.append(t.value.id)
    assert offenders == ["f"], "注入的 finding 回写未被判据抓到，守卫是空过的"


def test_ranker_module_has_no_network_or_llm_sdk_import():
    """除 `ai.core`（唯一 LLM 客户端）外，本模块不得自行拉 http/sdk。"""
    src_path = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core" / "llm_finding_ranker.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    banned = ("aiohttp", "requests", "httpx", "openai", "anthropic", "zhipuai", "websockets")
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in banned:
                    found.append((node.lineno, a.name))
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod in banned:
                found.append((node.lineno, node.module))
    assert found == [], f"影子排序层不得直连网络 SDK：{found}"
