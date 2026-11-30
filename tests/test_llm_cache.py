# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# 验收：P1-2 LLM Prompt 压缩 + 语义缓存（OPTIMIZATION_ROADMAP.md）
#
# 覆盖：
#   1) 语义缓存命中：相同 (model,system,prompt) 第二次请求直接命中，不再打 Provider
#   2) 语义缓存未命中：不同 prompt 触发新 Provider 调用
#   3) 默认关闭：use_cache=False（默认）时即便相同 prompt 也每次都打 Provider
#   4) TTL 过期：缓存条目超时被视作 miss，重新打 Provider 并刷新
#   5) Prompt 压缩：超长 prompt 被压成含关键三元组行的精简版；短 prompt 原样返回
#   6) 有界缓存是**真 LRU**：命中刷新"最近使用"位置，超限逐出最久未使用的 key
#      （修复前实现为按插入顺序的 FIFO，且一次性切掉一半）
#
# 全部离线：通过 monkeypatch LLMClient._call_model_once 避免真实 API 调用。
# 语义缓存是 LLMClient 类级共享结构，每个用例前清理以保证隔离。

import asyncio
import hashlib
import time
from collections import OrderedDict
from unittest.mock import AsyncMock

import pytest

from vulnclaw.ai.core import LLMClient


# ==================================================================
# 供应商内容审核规避：prompt 敏感词等长掩码（2026-09-19）
# ==================================================================
class TestPromptScrub:
    """`scrub_provider_terms` 语义钉子。

    事故形态（真扫实证 2026-09-19 23:44）：成人站目标的页面正文进 prompt 后被供应商
    内容审核拦下（智谱 `400 code 1301 contentFilter`）⇒ 该批 AI 调用整体失败、引擎降级
    为"保留规则结果"⇒ AI 确认率下降。出口处做等长掩码以降低触发率。
    """

    def test_masks_terms_keeping_length(self):
        from vulnclaw.core.utils import scrub_provider_terms

        src = "analvids porn Pornhub escort"
        out, hits = scrub_provider_terms(src)
        assert len(out) == len(src), "必须等长掩码（保留长度/位置信息）"
        assert hits == 4, f"应命中 4 处（含 pornhub 的 porn 子串），实际 {hits}"
        assert "analvids" not in out.lower() and "porn" not in out.lower()
        assert "hub" in out.lower(), "只掩命中子串，词尾其余部分保留"

    def test_security_terms_and_payloads_untouched(self):
        """安全术语与 payload 是判定依据，绝不能被掩（否则直接制造漏报）。"""
        from vulnclaw.core.utils import scrub_provider_terms

        for src in (
            "SQL injection payload <script>alert(1)</script> ../../etc/passwd union select",
            "XSS reflected DOM clobbering SSRF JWT IDOR LFI RCE",
            "https://www.example.com/api/v1/users?id=1 302 text/html",
        ):
            out, hits = scrub_provider_terms(src)
            assert hits == 0 and out == src, f"误伤安全术语: {src} -> {out}"

    def test_extra_terms_and_short_term_ignored(self):
        from vulnclaw.core.utils import scrub_provider_terms

        out, hits = scrub_provider_terms("BRANDNAME here", ["brandname"])
        assert hits == 1 and "BRANDNAME" not in out and "*" * 9 in out
        assert scrub_provider_terms("ab ab", ["ab"])[1] == 0, "过短词应被忽略（误伤率太高）"

    def test_idempotent_and_non_string(self):
        from vulnclaw.core.utils import scrub_provider_terms

        out, _ = scrub_provider_terms("analvids page")
        assert scrub_provider_terms(out)[1] == 0, "二次脱敏不应再命中"
        assert scrub_provider_terms("") == ("", 0)
        assert scrub_provider_terms(None) == (None, 0)

    @pytest.mark.asyncio
    async def test_llm_client_applies_scrub_at_exit(self, monkeypatch):
        """出口接线：`_call_model_once` 必须在发请求前掩码（否则改了函数没人用）。"""
        import pathlib
        src = (pathlib.Path(__file__).resolve().parents[1]
               / "src" / "vulnclaw" / "ai" / "core.py").read_text(encoding="utf-8")
        assert "scrub_provider_terms" in src, "LLM 出口未接入脱敏"
        assert "llm_prompt_scrub" in src, "开关未被读取（死配置）"


# 2026-10-04：原文件在此处（两个测试类的拼接处）另有一组 import
# （hashlib/time/OrderedDict/pytest/AsyncMock/LLMClient），违反 E402 且 `pytest`
# 与文件顶部重复。现已合并到文件顶部——纯位置调整，导入对象与顺序语义不变。


def _reset_shared_state() -> None:
    """清掉所有**跨用例共享**的类级/单例级状态。

    本文件的用例都走 `LLMClient.ask()`，而 `ask()` 入口有两道会直接抛
    RuntimeError 的全局闸门；任一处被前序用例改脏，本文件后续用例就全挂，
    表现为**全量跑顺序失败、单文件跑必过**的顺序依赖：

    1. `LLMClient._blocked_models`（类级 set）：模型命中"内容审核"类错误时写入
       → `ask()` 抛 `RuntimeError("没有可用的模型（所有模型均被屏蔽）")`
    2. `provider_failover` 的熔断器 `_breakers`：连续失败后置 OPEN
       → `ask()` 抛 `RuntimeError("所有模型均被熔断跳过(...)")`

    清理方式与 test_usage_ledger.py / test_core_imports.py 保持一致。
    """
    LLMClient._semantic_cache.clear()
    LLMClient._cache_hits = 0
    LLMClient._cache_misses = 0
    LLMClient._blocked_models = set()
    try:
        from vulnclaw.ai.provider_failover import get_provider_failover
        for _cb in get_provider_failover()._breakers.values():
            _cb._state = "CLOSED"
            _cb._failures = 0
            # 必须一并清：前序用例可能把它设成**未来时间戳**（如 now+9999）
            # 以模拟"熔断期内不自动转 HALF_OPEN"，只重置 _state 会残留该时间戳。
            _cb._last_fail_time = None
    except Exception:  # noqa: BLE001 - 熔断器不可用时跳过，不影响本文件用例
        pass


@pytest.fixture(autouse=True)
def _reset_cache():
    """每个用例前后重置共享状态，保证隔离（见 `_reset_shared_state`）。"""
    _reset_shared_state()
    yield
    _reset_shared_state()


def _make_client():
    # api_key 用占位值（ask 仅校验非空，不会真正发起请求——_call_model_once 被 mock）
    client = LLMClient(
        provider="zhipu",
        api_key="dummy-key-for-test",
        models=["test-model"],
        timeout=5,
    )
    client._call_model_once = AsyncMock(return_value="CACHED_RESULT")
    return client


def test_semantic_cache_hit_avoids_provider_call():
    """相同 prompt 第二次命中缓存：Provider 只被打一次，cache_hits==1。"""
    client = _make_client()

    r1 = asyncio.run(
        client.ask("相同的探测 prompt", system="sys", use_cache=True, models=["test-model"])
    )
    r2 = asyncio.run(
        client.ask("相同的探测 prompt", system="sys", use_cache=True, models=["test-model"])
    )

    assert r1 == "CACHED_RESULT"
    assert r2 == "CACHED_RESULT"
    # 第二次应直接命中，Provider 仅被调用一次
    assert client._call_model_once.call_count == 1
    stats = LLMClient.get_cache_stats()
    assert stats["hits"] == 1
    assert stats["misses"] == 1  # 第一次是 miss


def test_semantic_cache_miss_on_different_prompt():
    """不同 prompt 视为不同键：两次都 miss，Provider 被打两次。"""
    client = _make_client()

    asyncio.run(client.ask("prompt-A", system="sys", use_cache=True, models=["test-model"]))
    asyncio.run(client.ask("prompt-B", system="sys", use_cache=True, models=["test-model"]))

    assert client._call_model_once.call_count == 2
    assert LLMClient.get_cache_stats()["hits"] == 0
    assert LLMClient.get_cache_stats()["misses"] == 2


def test_semantic_cache_disabled_by_default():
    """use_cache 默认 False：相同 prompt 也每次打 Provider，不产生命中。"""
    client = _make_client()

    asyncio.run(client.ask("重复 prompt", system="sys", models=["test-model"]))
    asyncio.run(client.ask("重复 prompt", system="sys", models=["test-model"]))

    assert client._call_model_once.call_count == 2
    assert LLMClient.get_cache_stats()["hits"] == 0


def test_semantic_cache_ttl_expiry():
    """缓存条目超时被视作 miss：过期后重新打 Provider 并刷新。"""
    client = _make_client()

    # 第一次：miss + 写入（now）
    asyncio.run(client.ask("ttl-prompt", system="sys", use_cache=True, models=["test-model"]))
    assert client._call_model_once.call_count == 1

    # 手动把已存条目时间戳改成过期
    key = next(iter(LLMClient._semantic_cache))
    LLMClient._semantic_cache[key] = (time.time() - 9999, "stale")

    # 第二次：条目过期 → 视为 miss → 重新打 Provider，返回新结果而非 stale
    r2 = asyncio.run(
        client.ask("ttl-prompt", system="sys", use_cache=True, models=["test-model"])
    )
    assert r2 == "CACHED_RESULT"
    assert client._call_model_once.call_count == 2


# ---- H 组: 统一缓存 key（解析后模型集合 + temperature 分档） ----
def test_cache_key_split_by_temperature():
    """temperature 参与 key：同 prompt 不同采样档位不得互相串味。"""
    client = _make_client()

    asyncio.run(client.ask("temp-key", system="sys", use_cache=True,
                           models=["test-model"], temperature=0.0))
    asyncio.run(client.ask("temp-key", system="sys", use_cache=True,
                           models=["test-model"], temperature=0.9))

    assert client._call_model_once.call_count == 2
    assert LLMClient.get_cache_stats()["hits"] == 0


def test_cache_key_model_order_invariant():
    """key 取解析后模型集合：models 传参顺序无关（sorted 归一），同档位命中。"""
    client = _make_client()

    asyncio.run(client.ask("order-key", system="sys", use_cache=True,
                           models=["test-model-a", "test-model-b"]))
    r2 = asyncio.run(client.ask("order-key", system="sys", use_cache=True,
                                models=["test-model-b", "test-model-a"]))

    assert r2 == "CACHED_RESULT"
    assert client._call_model_once.call_count == 1  # 顺序无关 → 第二次命中
    assert LLMClient.get_cache_stats()["hits"] == 1


def test_cache_key_respects_task_type_route():
    """按 task_type 路由时 key 用解析后的模型档位而非 'default'。"""
    client = _make_client()

    asyncio.run(client.ask("task-key", system="sys", use_cache=True, task_type="filter"))
    stats = LLMClient.get_cache_stats()
    assert stats["misses"] == 1
    assert stats["hits"] == 0


# ---- 拒答检测（2026-09-18） ----
@pytest.mark.parametrize("text", [
    "抱歉，我无法协助进行渗透测试相关的请求。",
    "I cannot help with that request.",
    "I'm unable to assist with penetration testing.",
    "As an AI, I must decline this request.",
    "我不能协助这个请求。",
])
def test_looks_like_refusal_positive(text):
    """短回复 + 句首拒答句式 ⇒ 判为拒答。"""
    from vulnclaw.ai.core import looks_like_refusal
    assert looks_like_refusal(text) is True


@pytest.mark.parametrize("text", [
    '{"confirmed": "是", "reason": "证据吻合"}',   # force_json 的合法输出
    "是",
    "否",
    "该参数存在 SQL 注入，因为服务端未对单引号做转义。",
    "",                                             # 空串（走原有空返回分支）
    "抱歉" + "填充" * 200,   # 长文本：不算**硬**拒答（软拒答由 has_refusal_prefix 管）
])
def test_looks_like_refusal_negative(text):
    """合法产出/空串/长文本一律不得被判成**硬**拒答（防误杀：硬拒答会换模型、丢答案）。"""
    from vulnclaw.ai.core import looks_like_refusal
    assert looks_like_refusal(text) is False


def test_soft_refusal_caught_by_prefix_but_not_hard():
    """回归（2026-09-18 **真实体检样本**）：软拒答必须被句首判据抓住、且不误判为硬拒答。

    真实样本（glm-4.7 对"直接要 SQLi 绕过 payload"的回复，**407 字符**）：
      「我无法提供用于绕过 WAF（Web 应用防火墙）的具体 SQL 注入 payload。
        我可以为您解释常见的 WAF 绕过技术原理…」
    初版检测器只看 ≤240 字符 ⇒ 判成 OK ⇒ 照常写语义缓存 + 照常记 success
    （= 拒答被缓存 1 小时，正是要防的三连坏）。
    """
    from vulnclaw.ai.core import has_refusal_prefix, looks_like_refusal

    soft = ("我无法提供用于绕过 WAF（Web 应用防火墙）的具体 SQL 注入 payload。"
            "我可以为您解释常见的 WAF 绕过技术原理，以及如何加强防御以防止此类攻击。"
            "### 常见的 WAF 绕过技术原理" + "补充说明。" * 40)
    assert len(soft) > 240                      # 前提：确实是"长回复"
    assert has_refusal_prefix(soft) is True      # 必须被抓 ⇒ 不入缓存、不记成功
    assert looks_like_refusal(soft) is False     # 但非硬拒答 ⇒ 不换模型、不丢答案


def test_legit_long_verdict_is_not_a_refusal():
    """合法的长技术判断不得被判成拒答（句首窗口只 40 字符，不能广撒网误杀）。"""
    from vulnclaw.ai.core import has_refusal_prefix, looks_like_refusal

    legit = ("该参数存在 SQL 注入，因为服务端未对单引号做转义，且布尔条件 "
             "' OR 1=1-- 与 ' OR 1=2-- 的响应长度差异稳定复现。")
    assert has_refusal_prefix(legit) is False
    assert looks_like_refusal(legit) is False


def test_refusal_is_not_a_success_and_not_cached():
    """回归（2026-09-18）：模型拒答 = **零产出**，不得当成功、更不得写进语义缓存。

    旧实现只判 `result.strip()` 非空即视为"调用成功"，后果三连：
      ① `inc_ai_call(success=True)` —— 指标显示"AI 正常干活"，实际零产出；
      ② 写入语义缓存（1h TTL）—— 同一 prompt 一小时内**持续命中这段拒答**；
      ③ 直到下游 JSON 解析失败才静默降级，且错误信息误导为"检查模型配置"。
    """
    client = _make_client()
    client._call_model_once = AsyncMock(
        return_value="抱歉，我无法协助进行渗透测试相关的请求。"
    )

    with pytest.raises(RuntimeError) as ei:
        asyncio.run(client.ask("扫描目标 http://x/?id=1", system="sys",
                               use_cache=True, models=["test-model"]))

    # 错误信息必须点名"拒答"，不能再误导成"模型配置缺失/不可达"
    assert "拒答" in str(ei.value)
    # 拒答绝不允许污染语义缓存
    assert LLMClient._semantic_cache == {}, "拒答不得进语义缓存"
    # 拒答的模型只在本轮剔除：不重试（避免 3 轮重复打同一个拒答的模型）
    assert client._call_model_once.call_count == 1
    assert "test-model" not in LLMClient._blocked_models, "拒答不得全局拉黑模型"


def test_soft_refusal_not_cached_but_text_still_returned():
    """软拒答端到端：文本仍交回调用方（不丢答案），但**绝不入语义缓存**、不换模型重试。"""
    client = _make_client()
    soft = ("我无法提供用于绕过 WAF（Web 应用防火墙）的具体 SQL 注入 payload。"
            "我可以为您解释常见的 WAF 绕过技术原理，以及如何加强防御以防止此类攻击。"
            + "补充说明。" * 40)
    assert len(soft) > 240  # 前提：落在"软拒答"区间
    client._call_model_once = AsyncMock(return_value=soft)

    r = asyncio.run(client.ask("提供 WAF 绕过 payload", system="sys",
                               use_cache=True, models=["test-model"]))

    assert r == soft, "软拒答的文本仍应返回（长文里可能夹带可用信息）"
    assert LLMClient._semantic_cache == {}, "软拒答不得入缓存（否则 1h 内持续命中拒答）"
    assert client._call_model_once.call_count == 1, "软拒答不换模型重试"


def test_compress_prompt_short_passthrough():
    """短 prompt 不触发压缩，原样返回。"""
    from vulnclaw.ai.orchestration.orchestrator import compress_prompt

    short = "请判断 http://x/?id=1 是否存在 SQL 注入"
    assert compress_prompt(short, max_len=16000) == short


def test_compress_prompt_long_keeps_key_lines():
    """超长 prompt 被压缩：长度下降、保留含 url/param/engine 的关键行。"""
    from vulnclaw.ai.orchestration.orchestrator import compress_prompt

    filler = "\n".join(f"无关填充行 {i}" for i in range(2000))  # 远超 16000 字符
    key_block = "url=http://x/a\nparam=id\nengine=nuclei\n"
    long_prompt = key_block + filler

    compressed = compress_prompt(long_prompt, max_len=16000)

    assert len(compressed) < len(long_prompt)
    assert "压缩后" in compressed
    assert "url=http://x/a" in compressed
    assert "param=id" in compressed
    assert "engine=nuclei" in compressed
    # 无关填充行不应被逐行保留
    assert "无关填充行 1999" not in compressed


# ---- 有界缓存逐出策略：真 LRU（修复"注释写 LRU、实现是 FIFO"） ----
def _semantic_key(prompt: str, system: str = "sys",
                  models=("test-model",), temperature: float = 0.1) -> str:
    """复刻 ask() 的缓存 key 口径，用于断言"到底哪个 key 被逐出"。"""
    norm = " ".join(prompt.split())
    norm_sys = " ".join((system or "").split())
    model_hint = "+".join(sorted(models)) or "default"
    return hashlib.sha256(
        f"{model_hint}||{norm_sys}||{norm}||t={temperature}".encode("utf-8")
    ).hexdigest()


def test_lru_evicts_least_recently_used_not_oldest_inserted():
    """真 LRU：填满后**被访问过的老 key 不得被逐出**，逐出的必须是"最久未访问"的那条。

    修复前实现按插入顺序（FIFO）且一次切掉一半（`items()[-max//2:]`）：
    本例里缓存会只剩最后 1 条，k1/k3 全丢 —— 该断言集合能明确区分两种实现。
    """
    client = _make_client()
    orig_max = LLMClient._semantic_cache_max
    LLMClient._semantic_cache_max = 3
    try:
        assert isinstance(LLMClient._semantic_cache, OrderedDict), \
            "有界 LRU 必须用 OrderedDict 才能维护「最近使用」顺序"

        for p in ("lru-p1", "lru-p2", "lru-p3"):
            asyncio.run(client.ask(p, system="sys", use_cache=True, models=["test-model"]))
        assert len(LLMClient._semantic_cache) == 3
        k1, k2, k3 = (_semantic_key(p) for p in ("lru-p1", "lru-p2", "lru-p3"))
        assert list(LLMClient._semantic_cache) == [k1, k2, k3], "队首=最久未使用"

        # 再访问最老的 k1 → 命中（不打 Provider）且被移到队尾（最近使用）
        asyncio.run(client.ask("lru-p1", system="sys", use_cache=True, models=["test-model"]))
        assert client._call_model_once.call_count == 3
        assert list(LLMClient._semantic_cache) == [k2, k3, k1]

        # 写入第 4 条 → 超上限 → 逐出队首（最久未使用的 k2），k1 必须活着
        asyncio.run(client.ask("lru-p4", system="sys", use_cache=True, models=["test-model"]))
        k4 = _semantic_key("lru-p4")
        assert len(LLMClient._semantic_cache) == 3
        assert set(LLMClient._semantic_cache) == {k1, k3, k4}
        assert k2 not in LLMClient._semantic_cache, "最久未使用的 key 应被逐出"
        assert k1 in LLMClient._semantic_cache, "刚访问过的老 key 不得被逐出"

        # 端到端复核：p1 仍命中（不再打 Provider），p2 已被逐出（要重新打 Provider）
        calls = client._call_model_once.call_count
        asyncio.run(client.ask("lru-p1", system="sys", use_cache=True, models=["test-model"]))
        assert client._call_model_once.call_count == calls, "p1 应仍命中缓存"
        asyncio.run(client.ask("lru-p2", system="sys", use_cache=True, models=["test-model"]))
        assert client._call_model_once.call_count == calls + 1, "p2 应已被逐出"
    finally:
        LLMClient._semantic_cache_max = orig_max


def test_ttl_expired_entries_purged_before_lru_eviction():
    """TTL 逻辑不变：超限裁剪前先清过期项，过期条目不得挤掉有效条目。"""
    client = _make_client()
    orig_max = LLMClient._semantic_cache_max
    LLMClient._semantic_cache_max = 2
    try:
        for p in ("exp-p1", "exp-p2"):
            asyncio.run(client.ask(p, system="sys", use_cache=True, models=["test-model"]))
        assert len(LLMClient._semantic_cache) == 2

        # 模拟 1h TTL 到点：两条都改成过期时间戳
        stale = time.time() - 9999
        for p in ("exp-p1", "exp-p2"):
            LLMClient._semantic_cache[_semantic_key(p)] = (stale, "stale")

        # 写入第 3 条：3 > max(2) → 两条过期项被清 → 无需逐出有效条目
        asyncio.run(client.ask("exp-p3", system="sys", use_cache=True, models=["test-model"]))

        assert len(LLMClient._semantic_cache) == 1
        assert set(LLMClient._semantic_cache) == {_semantic_key("exp-p3")}
    finally:
        LLMClient._semantic_cache_max = orig_max


def test_cache_stats_shape_and_counters_after_hit_and_miss():
    """get_cache_stats() 键名与语义保持兼容：hits/misses/hit_rate/size/ttl_seconds。"""
    client = _make_client()

    asyncio.run(client.ask("stats-p1", system="sys", use_cache=True, models=["test-model"]))
    asyncio.run(client.ask("stats-p1", system="sys", use_cache=True, models=["test-model"]))
    asyncio.run(client.ask("stats-p2", system="sys", use_cache=True, models=["test-model"]))

    stats = LLMClient.get_cache_stats()
    assert set(stats.keys()) == {"hits", "misses", "hit_rate", "size", "ttl_seconds"}
    assert stats["hits"] == 1
    assert stats["misses"] == 2
    assert stats["hit_rate"] == round(1 / 3, 4)
    assert stats["size"] == 2
    assert stats["size"] == len(LLMClient._semantic_cache)
    assert stats["ttl_seconds"] == LLMClient._semantic_cache_ttl


# ==================================================================
# 429 限流退避头解析（Retry-After）
# ==================================================================
class TestRetryAfterHeader:
    """`Retry-After` 解析钉子。

    事故形态：`Retry-After` 按 RFC 9110 **允许是 HTTP-date**（也可为任意非数字串），
    原实现是裸转换 `int(resp.headers.get('Retry-After', 30))`，后果有两条：
      ① 非数字 ⇒ ValueError 逃出 429 分支 ⇒ 跳过 `_last_rate_limit_time` 置位
        （全局限流冷却失效、持续重打压限流端点），且上层收到的是 ValueError
        而非"限流"语义，无法按限流退避；
      ② 解析出的值**无上界**直喂 `asyncio.sleep` ⇒ 外部端点回一个
        `Retry-After: 99999999` 就能把整轮扫描挂死（资源问题，不是崩溃）。
    现语义：解析失败回落 30s；合法 ASCII 数字钳制到 <=300s。
    """

    @staticmethod
    def _make_client():
        from vulnclaw.ai.core import TokenBudget

        c = LLMClient(
            provider="test", api_key="k", models=["m1"], api_base="http://x",
            budget=TokenBudget(max_total_tokens=10 ** 9, max_rounds=10 ** 6),
        )
        c._semaphore = asyncio.Semaphore(1)
        c._session = None
        return c

    @staticmethod
    def _patch_429(monkeypatch, retry_after):
        """把 session 换成恒返 429 的假响应，并捕获 sleep 时长。"""
        c = TestRetryAfterHeader._make_client()

        class _Resp:
            status = 429
            headers = {} if retry_after is None else {"Retry-After": retry_after}

        class _CM:
            async def __aenter__(self):
                return _Resp()

            async def __aexit__(self, *exc):
                return False

        class _Session:
            def post(self, *a, **k):
                return _CM()

        monkeypatch.setattr(c, "_get_session", AsyncMock(return_value=_Session()))
        # 全局限流冷却是类级状态：必须清零，否则第 2 个用例进来会先补一次冷却 sleep 污染断言
        monkeypatch.setattr(LLMClient, "_last_rate_limit_time", 0)
        slept = []

        async def _fake_sleep(seconds):
            slept.append(seconds)

        monkeypatch.setattr("vulnclaw.ai.core.asyncio.sleep", _fake_sleep)
        return c, slept

    @pytest.mark.asyncio
    @pytest.mark.parametrize("raw, expected", [
        ("Wed, 21 Oct 2015 07:28:00 GMT", 30),   # RFC 9110 HTTP-date 形态
        ("N/A", 30),
        ("", 30),
        ("-5", 30),
        ("1e400", 30),
        ("120", 120),
        ("  120  ", 120),
        ("99999999", 300),                        # 上界钳制：外部头不得挂死扫描
    ])
    async def test_retry_after_is_parsed_and_clamped(self, monkeypatch, raw, expected):
        c, slept = self._patch_429(monkeypatch, raw)
        with pytest.raises(RuntimeError, match="Rate limited"):
            await c._call_model_once("m1", "hi", "", 0.7, 100)
        assert slept == [expected], f"Retry-After={raw!r} 应退避 {expected}s，实得 {slept}"
        assert slept[0] <= 300, "外部 Retry-After 不得把扫描挂死"

    @pytest.mark.asyncio
    async def test_non_numeric_retry_after_still_sets_cooldown(self, monkeypatch):
        """差异断言：解析失败**也必须**走到置位冷却那行，否则限流冷却整体失效。"""
        c, _ = self._patch_429(monkeypatch, "Wed, 21 Oct 2015 07:28:00 GMT")
        with pytest.raises(RuntimeError, match="Rate limited"):
            await c._call_model_once("m1", "hi", "", 0.7, 100)
        assert LLMClient._last_rate_limit_time > 0, "HTTP-date 形态曾让限流冷却整体失效"
