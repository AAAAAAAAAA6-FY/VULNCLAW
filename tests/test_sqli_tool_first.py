# -*- coding: utf-8 -*-
"""tests/test_sqli_tool_first.py —— sqlmap 工具优先基础层的离线守卫。

守四件事（全部离线，不需要 sqlmap API）：
  ① `executed=False` 一律 unknown ⇒ 查询是 None，**不能**变成"跑过且干净"；
  ② 干净必须**肯定式**：没有 `do not appear to be injectable` 的输出是 clean_unproven，不是 clean；
  ③ 结论按 (url, param) 隔离：别的参数/别的 URL 跑过，不许被读成这个参数干净；
  ④ 命中带 `judged_by=tool:sqlmap` 与 `template_id=sqlmap/<param>/<tech>`，参数名不被覆写成 URL。
"""
import pytest

from vulnclaw.core import sqli_tool_first as st
from vulnclaw.core import tool_hit_index as ix


@pytest.fixture(autouse=True)
def _clean():
    ix.reset()
    yield
    ix.reset()


URL = "http://h:8080/item?id=1"


def test_not_executed_is_unknown_even_with_empty_dict():
    kind, rows, reason = st.classify_sqlmap_payload({}, {"executed": False, "reason": "timeout"})
    assert (kind, rows, reason) == ("unknown", [], "timeout")


def test_clean_requires_affirmative_statement():
    data = {"success": True, "data": [{"type": 1, "value": "connection timed out to the target"}]}
    kind, _, reason = st.classify_sqlmap_payload(data, {"executed": True, "reason": ""})
    assert kind == "unknown" and reason == "clean_unproven"


def test_affirmative_clean_is_clean():
    data = {"success": True, "data": [
        {"type": 1, "value": "all tested parameters do not appear to be injectable"}]}
    kind, rows, _ = st.classify_sqlmap_payload(data, {"executed": True, "reason": ""})
    assert kind == "clean" and rows == []


def test_injectable_output_is_hit_and_param_extracted():
    value = "Parameter 'id' (GET) is vulnerable"
    data = {"success": True, "data": [{"type": 1, "value": value}]}
    kind, rows, _ = st.classify_sqlmap_payload(data, {"executed": True, "reason": ""})
    assert kind == "hit" and rows == [value]
    assert st.extract_param(value) == "id"


def test_verdict_none_when_tool_never_ran():
    assert st.sqlmap_verdict(URL, "id") is None


def test_clean_verdict_is_empty_list_not_none():
    st.record_url_verdicts(URL, ("id",), (), kind="clean")
    assert st.sqlmap_verdict(URL, "id") == []


def test_hit_verdict_carries_sqlmap_provenance():
    item = st.sqlmap_item("Parameter 'id' (GET) is vulnerable", url=URL)
    assert st.record_url_verdicts(URL, ("id",), [item], kind="hit") == 1
    rows = st.sqlmap_verdict(URL, "id")
    assert rows and len(rows) == 1
    f = st.sqlmap_finding(rows[0], URL, "id")
    assert f["judged_by"] == "tool:sqlmap"
    assert f["template_id"] == "sqlmap/id/unknown"
    assert f["parameter"] == "id"


def test_param_and_url_isolation():
    other_url = "http://h:8080/other?q=1"
    st.record_url_verdicts(URL, ("id",), (), kind="clean")
    # 同一 origin 的另一个参数、另一个 URL 都必须是 None（没覆盖），不是 []
    assert st.sqlmap_verdict(URL, "q") is None
    assert st.sqlmap_verdict(other_url, "id") is None


def test_unknown_kind_writes_nothing():
    assert st.record_url_verdicts(URL, ("id",), [], kind="unknown") == 0
    assert ix.tool_ran(st.TOOL, URL) is False


class _FakeClient:
    """替身 sqlmap API 客户端：可编程返回 (data, status)，并记调用次数。"""

    def __init__(self, data, status, delay=0.0):
        self.data, self.status, self.delay = data, status, delay
        self.calls = 0

    async def run_with_status(self, url, options, timeout=300):
        import asyncio
        self.calls += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.data, self.status


def _run(coro):
    import asyncio
    return asyncio.run(coro)


def test_prefetch_unreachable_writes_nothing():
    """API 不可达 ⇒ 一条都不落库（lookup 必须是 None，不许是 []）。"""
    st.reset_sqli_tool_budget()
    client = _FakeClient({}, {"executed": False, "reason": "no_task"})
    stats = _run(st.prefetch_sqli_verdicts(
        [(URL, "id")], client_factory=lambda: client,
        budget=st.SqliToolBudget(max_runs_per_origin=1)))
    assert stats["runs_unknown"] == 1 and stats["runs_ok"] == 0
    assert ix.tool_ran(st.TOOL, URL) is False
    assert st.sqlmap_verdict(URL, "id") is None


def test_prefetch_budget_exhausted_does_not_fake_coverage():
    """预算用尽 ⇒ 第二个 URL 不跑、不落库（不能冒充工具说干净）。"""
    st.reset_sqli_tool_budget()
    client = _FakeClient({"success": True, "data": [
        {"value": "all tested parameters do not appear to be injectable"}]},
        {"executed": True, "reason": ""})
    second = "http://h:8080/other?q=1"
    _run(st.prefetch_sqli_verdicts(
        [(URL, "id"), (second, "q")], client_factory=lambda: client,
        budget=st.SqliToolBudget(max_runs_per_origin=1)))
    assert client.calls == 1
    assert st.sqlmap_verdict(URL, "id") == []
    assert st.sqlmap_verdict(second, "q") is None


def test_prefetch_hit_lands_and_single_flight():
    """命中落库（带 sqlmap 出处）；并发同一 URL 只跑一次。"""
    st.reset_sqli_tool_budget()
    client = _FakeClient({"success": True, "data": [
        {"value": "Parameter 'id' (GET) is vulnerable"}]},
        {"executed": True, "reason": ""}, delay=0.05)

    async def _two():
        import asyncio
        return await asyncio.gather(
            st.prefetch_sqli_verdicts([(URL, "id")], client_factory=lambda: client),
            st.prefetch_sqli_verdicts([(URL, "id")], client_factory=lambda: client),
        )
    _run(_two())
    assert client.calls == 1, "同一 URL 必须单飞（否则 N 个 worker 起 N 次 sqlmap）"
    rows = st.sqlmap_verdict(URL, "id")
    assert rows and len(rows) == 1
    f = st.sqlmap_finding(rows[0], URL, "id")
    assert f["judged_by"] == "tool:sqlmap"


def test_producer_query_url_matches_consumer_path_url():
    """生产写带 query 的端点 URL、消费拿 path-only ⇒ 必须能对上（否则接线静默失效）。

    生产侧 _check_only_global_pairs 给带 query 的端点；消费侧拿到的是
    task[target] / split('?')[0] / signed_url 替换串 ⇒ 字面量必然不同。
    归一做在判据层（端点身份），所以两侧都能命中；但**不同 path 仍然不许互相冒充**。
    """
    st.reset_sqli_tool_budget()
    st.record_url_verdicts("http://h:8080/item?id=1", ("id",), (), kind="clean")
    assert st.sqlmap_verdict("http://h:8080/item", "id") == []              # path-only 能读到
    assert st.sqlmap_verdict("http://h:8080/item?sign=x&ts=1", "id") == []  # 签名参数不影响
    assert st.sqlmap_verdict("http://h:8080/other", "id") is None            # 不同 path 仍未知


def test_circuit_breaker_is_tool_level_across_origins():
    """熔断是**工具级**的：跨 origin 累计连续失败，达上限后不再发起任何 run_with_status。

    实测背景：per-origin 计数让 5 个不同 origin 各试一次（每个都只 fail 1 次），
    熔断从不触发 ⇒ API 离线时照样把预算烧光。熔断的本意是工具级事实。
    """
    st.reset_sqli_tool_budget()
    client = _FakeClient({}, {"executed": False, "reason": "no_task"})
    urls = [("https://a.example.com/item?id=1", "id"),
            ("https://b.example.com/item?id=2", "id"),
            ("https://c.example.com/item?id=3", "id")]
    stats = _run(st.prefetch_sqli_verdicts(
        urls, client_factory=lambda: client,
        budget=st.SqliToolBudget(max_consecutive_failures=2)))
    assert client.calls == 2, f"第 3 个 URL 不应再发起（工具级熔断）: calls={client.calls}"
    assert stats["runs_unknown"] == 2 and stats["runs_ok"] == 0
    for u, p in urls:
        assert st.sqlmap_verdict(u, p) is None   # 一条都没落库


# ============================================================
# 2026-11-22：sqlmap 真实数据形状的两条修复守卫
#   ① 命中在 data 表的 TECHNIQUES 行（value 是 list[dict]），不在 str 型 value 里；
#   ② 肯定式"干净"只在 logs 表（/scan/<id>/log），data 表没有。
# ============================================================

def _techniques_payload(parameter="id", technique="boolean-based blind", place="GET"):
    """按 sqlmap api.py:_assembleData 的真实形状造一条 TECHNIQUES 命中行。"""
    return {"success": True, "data": [{
        "status": 1,
        "type": 1,
        "type_name": "TECHNIQUES",
        "value": [{"parameter": parameter, "place": place,
                   "data": [{"technique": technique}]}],
    }]}


def test_techniques_row_is_hit_and_param_extracted():
    """命中载体是 TECHNIQUES 行（value=list[dict]）⇒ 必须判 hit 并取出参数名。

    旧实现只收 isinstance(v, str) 的 value ⇒ 整行被丢弃 ⇒ producer 永远落不了 hit。
    """
    data = _techniques_payload()
    kind, rows, reason = st.classify_sqlmap_payload(data, {"executed": True, "reason": ""})
    assert kind == "hit", (kind, rows, reason)
    assert rows and "parameter 'id'" in rows[0]
    assert st.extract_param(rows[0]) == "id"
    item = st.sqlmap_item(rows[0], url=URL)
    assert item["template_id"] == "sqlmap/id/boolean-blind", item["template_id"]


def test_techniques_row_without_type_name_is_still_hit():
    """没有 type_name 时，value 是 list[dict] 也按 TECHNIQUES 行处理（兜底判定）。"""
    data = {"success": True, "data": [{
        "type": 1,
        "value": [{"parameter": "id", "place": "GET",
                   "data": [{"technique": "UNION query"}]}],
    }]}
    kind, rows, _ = st.classify_sqlmap_payload(data, {"executed": True, "reason": ""})
    assert kind == "hit" and rows
    assert st.sqlmap_item(rows[0], url=URL)["template_id"] == "sqlmap/id/union"


def test_clean_from_logs_affirmative_statement():
    """肯定式"干净"只在 logs 表 ⇒ 判 clean 必须看 logs。"""
    data = {"success": True, "data": [], "_logs": [
        {"time": "10:00:00", "level": "WARNING",
         "message": "parameter 'id' does not seem to be injectable"}]}
    kind, rows, reason = st.classify_sqlmap_payload(data, {"executed": True, "reason": ""})
    assert kind == "clean" and rows == [], (kind, rows, reason)


def test_global_clean_statement_in_logs_is_clean():
    data = {"success": True, "data": [], "_logs": [
        {"time": "10:00:00", "level": "CRITICAL",
         "message": "all tested parameters do not appear to be injectable."}]}
    kind, rows, _ = st.classify_sqlmap_payload(data, {"executed": True, "reason": ""})
    assert kind == "clean" and rows == []


def test_logs_injectable_line_alone_is_not_a_hit():
    """logs 里的"appears to be 'X' injectable"**不能**单独当命中。

    checks.py 的这条 INFO 之后可能被 WAF/IPS 误报守卫推翻 ⇒ 命中只认 TECHNIQUES
    结构化行；无肯定式干净 ⇒ unknown（不是 hit，也不是 clean）。
    """
    data = {"success": True, "data": [], "_logs": [
        {"time": "10:00:00", "level": "INFO",
         "message": "parameter 'id' appears to be 'boolean-based' injectable"}]}
    kind, rows, reason = st.classify_sqlmap_payload(data, {"executed": True, "reason": ""})
    assert kind == "unknown" and rows == [] and reason == "clean_unproven"


def test_prefetch_techniques_hit_lands_and_carries_param():
    """生产者：TECHNIQUES 命中行 ⇒ 落库 ⇒ 消费侧能读到带参数名的命中。"""
    st.reset_sqli_tool_budget()
    client = _FakeClient(_techniques_payload(), {"executed": True, "reason": ""})
    stats = _run(st.prefetch_sqli_verdicts(
        [(URL, "id")], client_factory=lambda: client,
        budget=st.SqliToolBudget(max_runs_per_origin=1)))
    assert stats["runs_ok"] == 1 and stats["runs_unknown"] == 0
    rows = st.sqlmap_verdict(URL, "id")
    assert rows, "命中必须落库（否则工具优先永远读不到 hit）"
    f = st.sqlmap_finding(rows[0], URL, "id")
    assert f["judged_by"] == "tool:sqlmap"
    assert f["parameter"] == "id"
    assert f["template_id"] == "sqlmap/id/boolean-blind", f["template_id"]


def test_prefetch_hit_does_not_cover_other_params():
    """命中只覆盖**被证明可注入**的参数：同 URL 其它参数仍是未知（None），不是 []。"""
    st.reset_sqli_tool_budget()
    client = _FakeClient(_techniques_payload(), {"executed": True, "reason": ""})
    _run(st.prefetch_sqli_verdicts(
        [(URL, "id"), (URL, "q")], client_factory=lambda: client,
        budget=st.SqliToolBudget(max_runs_per_origin=1)))
    assert st.sqlmap_verdict(URL, "id"), "命中参数必须能读到"
    assert st.sqlmap_verdict(URL, "q") is None, "没命中的参数不许被当成干净"

