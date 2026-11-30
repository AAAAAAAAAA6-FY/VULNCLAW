# -*- coding: utf-8 -*-
"""check()-only 引擎全局路径兜底守卫（2026-10-19）。

## 缺陷本体

SSTI/SQLi/CMDI/NoSQL/RFI 等注入族引擎只实现了 `check()`（参数级范式），
未覆写 `scan` ⇒ 全局路径 `_execute_global_scan` 调 `engine.scan` 命中
`BaseEngine.scan` 的 `return []` ⇒ **恒零产出**。

## 修复

`_execute_global_scan` 加兜底分支：引擎未覆写 `scan`（沿 MRO 判定）且有
`check` ⇒ 遍历 `_check_only_global_pairs` 的 (url, param) 对逐个
`engine.check(...)`（wait_for 120），记账对齐 `_execute_engine_check` 口径。

本文件用**不打网络**的替身引擎驱动**真的** `_execute_global_scan` 覆盖：
无覆写走兜底 / 有覆写行为不变 / 端点与参数上限生效 / 无 query 跳过 / 记账对齐。
"""
from __future__ import annotations

import asyncio
import pathlib
import sys


_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

from vulnclaw.engines.base import BaseEngine  # noqa: E402 - 需先补 src 路径

_TARGET = "https://fb.example.com/"
_ENGINE = "fake_check_only_engine"

_URL_WITH_QUERY = _TARGET + "search?q=1&page=2"
_URL_NO_QUERY = _TARGET + "about"


class _StubOrch:
    """最小替身 orchestrator：只提供 _execute_global_scan 会碰到的属性。"""

    def __init__(self, target, brief):
        self.target = target
        self.targets = [target]
        self.session = None
        self._recon_brief = brief
        self._incremental_scanned = set()
        self._resume_skip_done = False
        self._checkpoint = None
        self._seen_ut = set()
        self._findings = []
        self._business_findings = 0
        self._api_version_findings = 0
        self._smuggling_findings = 0
        self._http2_ws_findings = 0
        self._cache_poison_findings = 0
        self._total_engine_calls = 0
        self.metrics = []
        self.funnel = []
        # P0-1 守卫用：真实 orchestrator 有这两个成员（orchestrator.py:222 的
        # `_pending_verify`、orchestrator_stream.py:114 的 `_stream_notify_pending`）。
        # 替身缺它们会让实现的 try/except 静默吞掉「入队失败」⇒ 新用例无从断言。
        self._pending_verify = []
        self._notify_calls = []

    def _dedup_key(self, r):
        return (r.get("url"), r.get("type"))

    def _add_finding(self, r, engine_name=None):
        self._findings.append((engine_name, r))

    async def _stream_notify_pending(self, just_added: int = 1) -> None:
        self._notify_calls.append(just_added)

    def _funnel_bump(self, *args, **kwargs):
        self.funnel.append((args, kwargs))

    def _record_engine_metric(self, engine_name, elapsed, hit=False, error=False):
        self.metrics.append((engine_name, bool(hit), bool(error)))


class _FakeLedger:
    def __init__(self):
        self.runs = []
        self.failed = []
        self.skipped = []

    def record_run(self, target, engine, findings=0, duration=0.0):
        self.runs.append((target, engine, findings))

    def record_failed(self, target, engine, reason):
        self.failed.append((target, engine, reason))

    def record_skipped(self, target, engine, reason):
        self.skipped.append((target, engine, reason))


def _drive(monkeypatch, *, engine_cls, brief, settings_overrides=None, orch_cls=_StubOrch):
    """用真的 _execute_global_scan 跑一轮；替换外部依赖，不打网络。"""
    from vulnclaw.ai.orchestration.phases import phases_executor as ex
    from vulnclaw.config.settings import settings

    for k, v in (settings_overrides or {}).items():
        monkeypatch.setattr(settings, k, v, raising=False)

    orch = orch_cls(_TARGET, brief)
    ledger = _FakeLedger()
    calls = []

    engine = engine_cls(calls)
    monkeypatch.setattr(ex, "get_engine_by_name", lambda name: engine)
    # 基线请求：直接抛 ⇒ _fetch_normal_response 返回 (0,"",{})（不碰网络）
    async def _no_network(*a, **kw):
        raise RuntimeError("test: no network")
    monkeypatch.setattr(ex, "safe_request", _no_network, raising=False)
    monkeypatch.setattr("vulnclaw.core.coverage.get_coverage_ledger",
                        lambda target=None: ledger)

    asyncio.run(ex._execute_global_scan(orch, {"engine": _ENGINE, "target": _TARGET}))
    return orch, ledger, calls


class _CheckOnlyEngine(BaseEngine):
    """只覆写 check() 的替身引擎：与真实注入族引擎同构
    （直接继承 BaseEngine，scan 沿 MRO 只在 BaseEngine ⇒ 走兜底）。"""

    def __init__(self, calls):
        super().__init__()
        self._calls = calls

    async def check(self, *, url, param, normal_resp=None, parsed_query="", session=None):
        self._calls.append(("check", url, param))
        return {"url": url, "type": "fb_probe", "parameter": param,
                "engine": _ENGINE, "evidence": "stub"}


class _ScanOverrideEngine(BaseEngine):
    """覆写了 scan 的替身引擎：行为必须与修复前完全一致。"""

    def __init__(self, calls):
        super().__init__()
        self._calls = calls

    async def check(self, **kw):  # noqa: ANN001,ANN003 - 抽象方法空实现（本替身走 scan 分支）
        return None

    async def scan(self, target, session=None, **kwargs):
        self._calls.append(("scan", target))
        return [{"url": str(target), "type": "scan_probe", "engine": _ENGINE}]


class _CheckAlwaysFailEngine(_CheckOnlyEngine):
    async def check(self, **kw):
        self._calls.append(("check", kw.get("url"), kw.get("param")))
        raise RuntimeError("stub check failure")


class TestCheckOnlyFallback:
    """核心交付：无 scan 覆写 + 有 check ⇒ 兜底逐 (url,param) 调 check。"""

    def test_no_override_goes_through_fallback(self, monkeypatch):
        brief = {"crawled_endpoints": [_URL_WITH_QUERY]}
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)

        assert calls == [("check", _URL_WITH_QUERY, "q"),
                         ("check", _URL_WITH_QUERY, "page")], \
            f"兜底必须逐 (url,param) 调 check，实收 {calls}"
        assert orch._total_engine_calls == 2, \
            f"记账必须对齐 _execute_engine_check 口径（_total_engine_calls += 1/次），实收 {orch._total_engine_calls}"
        # 两个参数都命中 ⇒ 2 条 finding 入库
        assert [f[1]["parameter"] for f in orch._findings] == ["q", "page"], \
            f"check 返回的 finding 必须入库，实收 {orch._findings}"
        # 每次成功 check 一条 hit=True 的 metric
        assert orch.metrics == [(_ENGINE, True, False), (_ENGINE, True, False)], \
            f"逐 (url,param) 记 metric，实收 {orch.metrics}"
        # ledger 仍汇总记一次 record_run
        assert ledger.runs == [(_TARGET, _ENGINE, 2)], f"实收 {ledger.runs}"
        assert ledger.failed == [], f"成功路径不得记失败：{ledger.failed}"

    def test_scan_override_behavior_unchanged(self, monkeypatch):
        """有 scan 覆写的引擎：绝不走兜底，行为与修复前一致。"""
        brief = {"crawled_endpoints": [_URL_WITH_QUERY]}
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_ScanOverrideEngine, brief=brief)

        assert calls == [("scan", _TARGET)], \
            f"有覆写的引擎必须走 scan 且只调一次，实收 {calls}"
        assert [f[1]["type"] for f in orch._findings] == ["scan_probe"]
        assert ledger.runs == [(_TARGET, _ENGINE, 1)]

    def test_per_pair_failure_does_not_kill_batch(self, monkeypatch):
        """单个 (url,param) 的 check 抛异常：记 error metric、不中断整批。"""
        brief = {"crawled_endpoints": [_URL_WITH_QUERY]}
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_CheckAlwaysFailEngine, brief=brief)

        assert len(calls) == 2, f"失败不中断，两个参数都要尝试，实收 {calls}"
        assert orch._findings == [], "失败不得产出 finding"
        assert orch.metrics == [(_ENGINE, False, True), (_ENGINE, False, True)], \
            f"失败逐次记 hit=False/error=True，实收 {orch.metrics}"
        assert ledger.failed == [], \
            f"check 异常被兜底逐对吸收 ⇒ 整批 scan 语义成功 ⇒ record_run 而非 record_failed，实收 {ledger.failed}"
        assert ledger.runs == [(_TARGET, _ENGINE, 0)], \
            f"整批无产出（全部失败）仍须记 record_run(findings=0)，实收 {ledger.runs}"

    def test_out_of_range_params_dropped(self, monkeypatch):
        """check 抛出的异常必须被兜底吸收（外层不炸 ⇒ 走 record_run 而非 record_failed）。"""
        brief = {"crawled_endpoints": [_URL_WITH_QUERY]}
        _, ledger, _ = _drive(monkeypatch, engine_cls=_CheckAlwaysFailEngine, brief=brief)
        assert ledger.failed == [], f"异常逐对吸收 ⇒ 不走外层 record_failed，实收 {ledger.failed}"
        assert ledger.runs == [(_TARGET, _ENGINE, 0)], \
            f"全部失败 ⇒ record_run(findings=0)，实收 {ledger.runs}"


class TestLimits:
    """防风暴上限：端点数 / 每端点参数数。"""

    def test_endpoint_cap(self, monkeypatch):
        urls = [f"https://fb.example.com/p{i}?q=1" for i in range(8)]
        brief = {"crawled_endpoints": urls}
        orch, _, calls = _drive(
            monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief,
            settings_overrides={"global_check_max_endpoints": 3,
                                "global_check_max_params_per_endpoint": 4},
        )
        hit_urls = {c[1] for c in calls}
        assert len(hit_urls) == 3, f"端点数必须截到上限 3，实收 {sorted(hit_urls)}"
        assert orch._total_engine_calls == 3

    def test_param_cap_per_endpoint(self, monkeypatch):
        query = "&".join(f"p{i}=1" for i in range(10))
        brief = {"crawled_endpoints": [_TARGET + "x?" + query]}
        orch, _, calls = _drive(
            monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief,
            settings_overrides={"global_check_max_endpoints": 50,
                                "global_check_max_params_per_endpoint": 4},
        )
        params = [c[2] for c in calls]
        assert params == ["p0", "p1", "p2", "p3"], \
            f"每端点参数必须截到上限 4（按 URL 出现顺序），实收 {params}"
        assert orch._total_engine_calls == 4


class TestNoQuerySkipped:
    """铁律：无 query 参数的端点直接跳过，绝不猜参数。"""

    def test_no_query_endpoint_skipped(self, monkeypatch):
        brief = {"crawled_endpoints": [_URL_NO_QUERY, _URL_WITH_QUERY]}
        orch, _, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)

        assert all(c[1] != _URL_NO_QUERY for c in calls), \
            f"无 query 端点不得出现在 check 调用里，实收 {calls}"
        assert [c[1] for c in calls] == [_URL_WITH_QUERY, _URL_WITH_QUERY]

    def test_only_no_query_endpoints_zero_calls(self, monkeypatch):
        brief = {"crawled_endpoints": [_URL_NO_QUERY, _TARGET + "x"]}
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)

        assert calls == [], f"全部端点无 query ⇒ 零 check 调用，实收 {calls}"
        assert orch._findings == []
        assert ledger.runs == [(_TARGET, _ENGINE, 0)], \
            f"引擎仍算成功跑过（空产出），ledger 照记，实收 {ledger.runs}"

    def test_param_name_dedup(self, monkeypatch):
        brief = {"crawled_endpoints": [_TARGET + "x?a=1&a=2&a=3"]}
        _, _, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)
        assert [c[2] for c in calls] == ["a"], f"同名参数去重，实收 {calls}"


class TestMultipleSources:
    """多来源端点合并 + dict 形态 + / 前缀拼 base。"""

    def test_relative_path_gets_base_prefix(self, monkeypatch):
        brief = {"js_endpoints": [{"url": "/api/item?id=7"}]}
        _, _, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)
        assert calls == [("check", _TARGET + "api/item?id=7", "id")], f"实收 {calls}"

class TestDictParamsPreserved:
    """2026-10-20 修复：端点池 dict 的 `params` 名单必须参与兜底配对。

    ## 缺陷本体（实测坐实）

    `_check_only_global_pairs` 原实现只看 URL 的 query：

        if isinstance(u, dict):
            u = u.get("url") or ""          # ← params 被丢弃
        ...
        if not _sp.query:
            continue                        # ← 无 query 就跳过

    而端点池的**权威形态**是 `merge_endpoints()` 产出的 `{"url": ..., "params": [...]}`
    （core/utils.py:4712），且 `merge_endpoints` 明确允许"URL 不带 query 但 params 有值"
    （url 常已 `split('?')`；R6 报告里 `{"url": ".../go.mod", "params": []}` 就是同一形态）。

    后果：check()-only 引擎（ssti/sqli/cmdi/nosql/struts2_ognl/ssrf）在全局路径上
    拿到 **0 个 (url,param) 对** ⇒ 兜底分支"进了、但一次 check 都没调" ⇒
    仍 record_run(findings=0) ⇒ 覆盖账本读作「查过、无漏洞」。

    判据保持铁律：**只接受池里显式声明的 params**，绝不由路径猜参数名。
    """

    def test_dict_params_used_when_url_has_no_query(self, monkeypatch):
        """dict 带 params 而 URL 无 query ⇒ 必须配对（修复前实测返回 []）。"""
        brief = {"crawled_endpoints": [
            {"url": _TARGET + "ssti", "params": ["name"]},
        ]}
        _, _, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)
        assert calls == [("check", _TARGET + "ssti", "name")], \
            f"dict 的 params 必须进配对（URL 无 query 时尤其），实收 {calls}"

    def test_dict_params_merged_with_query_params(self, monkeypatch):
        """URL 自带 query + dict params 同时存在 ⇒ 并集，query 在前保序。"""
        brief = {"crawled_endpoints": [
            {"url": _TARGET + "x?a=1", "params": ["a", "b"]},
        ]}
        _, _, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)
        assert [c[2] for c in calls] == ["a", "b"], \
            f"query 与 params 并集去重，实收 {[c[2] for c in calls]}"

    def test_params_still_capped(self, monkeypatch):
        """新增来源同样受 global_check_max_params_per_endpoint 约束（防风暴）。"""
        brief = {"crawled_endpoints": [
            {"url": _TARGET + "x", "params": ["p0", "p1", "p2", "p3", "p4"]},
        ]}
        _, _, calls = _drive(
            monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief,
            settings_overrides={"global_check_max_endpoints": 50,
                                "global_check_max_params_per_endpoint": 3},
        )
        assert [c[2] for c in calls] == ["p0", "p1", "p2"], \
            f"params 来源必须同样截到上限 3，实收 {[c[2] for c in calls]}"

    def test_non_string_params_tolerated(self, monkeypatch):
        """池里的脏 params（None/数字/空串）不得让整批配对崩掉。"""
        brief = {"crawled_endpoints": [
            {"url": _TARGET + "y", "params": [None, "", 7, "ok"]},
        ]}
        _, _, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)
        assert [c[2] for c in calls] == ["ok"], \
            f"非字符串/空参数名必须过滤，实收 {[c[2] for c in calls]}"

    def test_empty_dict_params_still_skip(self, monkeypatch):
        """铁律不动：params=[] 且 URL 无 query ⇒ 仍然一个都不猜。"""
        brief = {"crawled_endpoints": [{"url": _TARGET + "go.mod", "params": []}]}
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine, brief=brief)
        assert calls == [], f"无任何显式参数 ⇒ 不得猜参数，实收 {calls}"
        assert ledger.runs == [(_TARGET, _ENGINE, 0)]


class TestEvidenceStarveAccounting:
    """D 类『证据饥饿』记账守卫（2026-10-20）：控制平面拦下的执行不得记成 ran。

    ## 缺陷本体（第六轮 8090 实测）

    per-host HTTP 预算 2500 于 16:41:13 耗尽后，`safe_request` 一律被
    `core/utils.py:_http_request` 短路成 `status=0` + `[REQUEST-BUDGET] ...` 哨兵正文；
    引擎全部零证据，收尾处却仍 `record_run(findings=0)` ⇒ coverage 账本读作
    『查过、无漏洞』，报告整族 MISS。

    ## 守卫的不变式

    ① 饥饿 ⇒ **绝不** `record_run`（假绿的唯一入口）；
    ② 饥饿 ⇒ `record_skipped`，reason 含 `evidence_starved`；
    ③ 健康 ⇒ `record_run`，findings 计数正确、不记 skipped；
    ④ 判据表只认主机级/URL 级确定性拦截，**故意不认** `[REQUEST-DEDUPLICATED]`
       （去重是『相同请求』的 TTL 跳过，攻击载荷本身互不相同，盲注仍可能命中）。

    全部用 monkeypatch 替身驱动：零网络、零 8090、零真实 sleep。
    """

    # 与 core/utils.py:2716 / :2708 的真实哨兵同形
    _BUDGET_SENTINEL = "[REQUEST-BUDGET] 127.0.0.1 已达单目标请求预算上限 2500，跳过"
    _DEDUP_SENTINEL = "[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过"

    @staticmethod
    def _executor():
        from vulnclaw.ai.orchestration.phases import phases_executor as ex
        return ex

    def _healthy_judge(self, monkeypatch):
        """把判据的**外部输入**钉成健康（预算未耗尽、无熔断）；判据本体仍是真的。"""
        ex = self._executor()
        monkeypatch.setattr(ex, "http_budget_exhausted", lambda _u: False)
        monkeypatch.setattr(ex, "http_breaker_tripped", lambda _u: False)

    def test_budget_exhausted_records_skipped_and_never_run(self, monkeypatch):
        """预算耗尽（真实判据 + 预算探针 True）⇒ skipped；record_run 一次都不许有。"""
        ex = self._executor()
        monkeypatch.setattr(ex, "http_budget_exhausted", lambda _u: True)
        brief = {"crawled_endpoints": [_URL_WITH_QUERY]}

        orch, ledger, calls = _drive(monkeypatch, engine_cls=_ScanOverrideEngine, brief=brief)

        assert calls == [("scan", _TARGET)], \
            f"饥饿只改记账，引擎本身照跑，实收 {calls}"
        assert ledger.runs == [], \
            f"饥饿绝不得记 ran（假绿的唯一入口），实收 {ledger.runs}"
        assert ledger.skipped == [(_TARGET, _ENGINE, "evidence_starved:budget")], \
            f"必须记 skipped 且 reason 精确为 budget，实收 {ledger.skipped}"
        assert ledger.failed == [], f"饥饿不是失败（下轮可重试），实收 {ledger.failed}"
        assert [f[1]["type"] for f in orch._findings] == ["scan_probe"], \
            f"饥饿记账不得吞掉已产出的 finding，实收 {orch._findings}"

    def test_starve_judgement_is_wired_into_ledger(self, monkeypatch):
        """收尾处必须真的调用判据（替身返回什么，账本就记什么）。"""
        ex = self._executor()
        seen = []

        def _judge(target, normal_resp=None):
            seen.append((str(target), normal_resp))
            return "evidence_starved:budget"

        monkeypatch.setattr(ex, "_evidence_starve_reason", _judge)
        _, ledger, _ = _drive(monkeypatch, engine_cls=_ScanOverrideEngine,
                              brief={"crawled_endpoints": [_URL_WITH_QUERY]})

        assert [t for t, _ in seen] == [_TARGET], \
            f"判据必须以 target 调用一次，实收 {seen}"
        assert seen[0][1] is None, \
            f"全局收尾只按 target 判（不带基线），实收 normal_resp={seen[0][1]!r}"
        assert ledger.runs == [], f"饥饿绝不得记 ran，实收 {ledger.runs}"
        assert ledger.skipped == [(_TARGET, _ENGINE, "evidence_starved:budget")], \
            f"实收 {ledger.skipped}"

    def test_healthy_records_run_with_findings_count(self, monkeypatch):
        """健康（判据返回 ""）⇒ record_run，findings 计数对齐，不记 skipped。"""
        self._healthy_judge(monkeypatch)
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine,
                                     brief={"crawled_endpoints": [_URL_WITH_QUERY]})

        assert len(calls) == 2, f"两个参数都要 check，实收 {calls}"
        assert ledger.runs == [(_TARGET, _ENGINE, 2)], \
            f"健康时必须记 ran 且 findings=命中数 2，实收 {ledger.runs}"
        assert ledger.skipped == [], f"健康路径不得记 skipped，实收 {ledger.skipped}"
        assert ledger.failed == [], f"实收 {ledger.failed}"

    def test_healthy_scan_override_records_run(self, monkeypatch):
        """健康 + 非兜底（scan 覆写）路径同样记 ran，findings 计数正确。"""
        self._healthy_judge(monkeypatch)
        _, ledger, _ = _drive(monkeypatch, engine_cls=_ScanOverrideEngine,
                              brief={"crawled_endpoints": [_URL_WITH_QUERY]})

        assert ledger.runs == [(_TARGET, _ENGINE, 1)], f"实收 {ledger.runs}"
        assert ledger.skipped == [], f"实收 {ledger.skipped}"

    def test_fallback_path_never_records_run_when_starved(self, monkeypatch):
        """兜底路径（_fallback_used=True）饥饿时不得在收尾处**重复**记 skipped。

        按实际实现钉住（phases_executor.py:2576 的 `and not _fallback_used`）：
        兜底路径既不记 skipped 也不记 run ⇒ 账本无行（读作 never_ran，下轮重跑）。
        这是**静默空洞**而非假绿 —— 底线『绝不 record_run』必须守住；
        skipped 的粒度归 `_execute_engine_check`，本兜底循环不走那条路。
        """
        ex = self._executor()
        monkeypatch.setattr(ex, "http_budget_exhausted", lambda _u: True)

        orch, ledger, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine,
                                     brief={"crawled_endpoints": [_URL_WITH_QUERY]})

        assert len(calls) == 2, f"逐对 check 照跑，实收 {calls}"
        assert ledger.skipped == [], \
            f"兜底路径不得在收尾处重复记 skipped，实收 {ledger.skipped}"
        assert ledger.runs == [], \
            f"饥饿时绝不得记 ran（假绿），实收 {ledger.runs}"
        assert ledger.failed == [], f"实收 {ledger.failed}"

    def test_prefix_table_classifies_budget_sentinel(self, monkeypatch):
        """判据表：真实 `[REQUEST-BUDGET] ... 2500，跳过` 哨兵必须判 budget。"""
        self._healthy_judge(monkeypatch)
        ex = self._executor()

        reason = ex._evidence_starve_reason(_TARGET, (0, self._BUDGET_SENTINEL, {}))

        assert reason == "evidence_starved:budget", \
            f"预算哨兵必须判 budget（实测 {len(self._BUDGET_SENTINEL.encode())} 字节），实收 {reason!r}"

    def test_prefix_table_rejects_deduplicated_sentinel(self, monkeypatch):
        """判据表**故意**不认 `[REQUEST-DEDUPLICATED]`：去重 ≠ 饥饿（防误杀盲注）。"""
        self._healthy_judge(monkeypatch)
        ex = self._executor()

        reason = ex._evidence_starve_reason(_TARGET, (0, self._DEDUP_SENTINEL, {}))

        assert reason == "", \
            ("去重哨兵必须返回健康（攻击载荷互不相同，盲注仍可能命中），"
             f"实测 {len(self._DEDUP_SENTINEL.encode())} 字节，实收 {reason!r}")

    def test_prefix_table_egress_and_plain_body(self, monkeypatch):
        """判据表其余两态：egress 前缀 ⇒ egress；普通正文 ⇒ 健康。"""
        self._healthy_judge(monkeypatch)
        ex = self._executor()

        assert ex._evidence_starve_reason(
            _TARGET, (0, "Blocked by egress/proxy: 10.0.0.1:7890", {})) == "evidence_starved:egress"
        assert ex._evidence_starve_reason(
            _TARGET, (200, "<html><body>ok</body></html>", {})) == "", \
            "正常正文绝不得判饥饿（否则整站被误记 skipped）"

# =============================================================================
# 2026-10-20（子代理 C）：预算耗尽即收尾 + 报告如实标注 coverage gaps
#
# 缺陷（只读审计已定位）：`_STARVE_BUDGET` 命中后只 record_skipped 单任务 + return None，
# 派发循环继续把剩余 (engine,url,param) 全跑完，每个拿 (0,哨兵) 基线照常
# record_run(findings=0) ⇒ 整族静默 MISS，而报告里
# confirmation_funnel_summary.failure_reasons.budget_exhausted 恒为 0（完全不可见）。
#
# 期望：① 全局 per-host 预算耗尽 ⇒ 置实例标志、派发循环下一轮 break、
#      剩余任务 record_skipped(reason 含 budget_exhausted)；
#      ② dedup/breaker/killswitch 属瞬时拦截 ⇒ **不得**触发全局收尾（防误收尾）；
#      ③ 报告新增 coverage_gaps，并把 budget_exhausted 如实累加进 funnel。
# =============================================================================


class _FakeQueue:
    """SmartTaskQueue 的最小替身：够 `_execute_with_limiting` 跑完一轮派发。"""

    def __init__(self, tasks):
        self._items = list(tasks)
        self.completed = []
        self.production_done = False

    def pending_count(self):
        return len(self._items)

    async def get_next_full(self):
        if not self._items:
            if self.production_done:
                return "__done__", {"__done_sentinel__": True}
            return None
        return self._items.pop(0)

    async def complete_task(self, task_id, success=True):
        self.completed.append((task_id, success))

    async def is_drained(self):
        return not self._items

    async def mark_production_done(self, num_consumers=1):
        self.production_done = True

    async def fail_all_pending(self, reason="deadline", protect=False):
        n = len(self._items)
        self._items = []
        return n

    def protected_pending_count(self):
        return 0


class _DispatchStub:
    """只提供 `_execute_with_limiting` 真会读的属性；方法用生产同一套函数绑定。"""

    def __init__(self, queue, on_task):
        self.task_queue = queue
        self.rate_limiter = None
        self.scan_concurrency = 1
        self.scan_adaptive = False
        self._phase_budgets = {}
        self._dbg_workers = {}
        self._ai_reshuffle_enabled = False
        self._on_task = on_task

    async def _run_one_task(self, task, task_id, execute_semaphore):
        if self._on_task is None:
            return None
        return await self._on_task(self, task, task_id)

    def _record_engine_metric(self, *a, **kw):
        return None


def _bind_wrap_up(orch):
    """按生产路径（phases/__init__.py::bind_phase_methods）把新方法绑到替身上。"""
    from types import MethodType

    from vulnclaw.ai.orchestration.phases import phases_executor as ex

    for _name in ("_mark_budget_exhausted", "_sweep_budget_exhausted_tasks"):
        setattr(orch, _name, MethodType(getattr(ex, _name), orch))
    return orch


class TestBudgetExhaustedWrapUp:
    """命中 _STARVE_BUDGET ⇒ 提前收尾；瞬时哨兵 ⇒ 照常派发。"""

    def _ex(self):
        from vulnclaw.ai.orchestration.phases import phases_executor as ex

        return ex

    def _patch(self, monkeypatch):
        """关掉作用域闸门 / 背压，并把容量探测与账本换成替身（绝不起真线程）。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.core import target_capacity_probe as tcp

        monkeypatch.setattr(settings, "engine_target_scope_enforce", False, raising=False)
        monkeypatch.setattr(settings, "backpressure_enabled", False, raising=False)
        monkeypatch.setattr(tcp, "get_safe_concurrency", lambda *a, **kw: 1)
        monkeypatch.setattr(tcp, "compute_adaptive_budget", lambda *a, **kw: 300.0)
        monkeypatch.setattr(tcp, "get_capacity", lambda *a, **kw: None)
        ledger = _FakeLedger()
        monkeypatch.setattr("vulnclaw.core.coverage.get_coverage_ledger",
                            lambda target=None: ledger)
        return ledger

    def _dispatch(self, monkeypatch, on_task, n=4):
        ex = self._ex()
        ledger = self._patch(monkeypatch)
        tasks = [(f"t{i}", {"engine": "eng_a", "target": f"{_TARGET}p{i}"})
                 for i in range(n)]
        queue = _FakeQueue(tasks)
        ran = []

        async def _on(orch, task, task_id):
            ran.append(task_id)
            return await on_task(orch, task, task_id)

        orch = _bind_wrap_up(_DispatchStub(queue, _on))
        asyncio.run(ex._execute_with_limiting(orch))
        return orch, queue, ledger, ran

    def test_budget_sentinel_sets_global_flag(self):
        """`_STARVE_BUDGET` ⇒ 置 _budget_exhausted_global（且幂等）。"""
        ex = self._ex()
        orch = _bind_wrap_up(_DispatchStub(_FakeQueue([]), None))

        assert getattr(orch, "_budget_exhausted_global", False) is False
        assert orch._mark_budget_exhausted(ex._STARVE_BUDGET) is True, \
            "全局 per-host 预算耗尽必须置收尾标志（否则派发循环继续跑出整族静默 MISS）"
        assert orch._budget_exhausted_global is True
        assert orch._mark_budget_exhausted(ex._STARVE_BUDGET) is False, "重复命中须幂等"

    def test_transient_sentinels_never_wrap_up(self, monkeypatch):
        """dedup/breaker/killswitch/egress 属瞬时拦截 ⇒ 不得当收尾条件（防误收尾）。"""
        ex = self._ex()
        for _r in (ex._STARVE_BREAKER, ex._STARVE_KILLSWITCH, ex._STARVE_EGRESS,
                   "", "dedup:same-param"):
            orch = _bind_wrap_up(_DispatchStub(_FakeQueue([]), None))
            assert orch._mark_budget_exhausted(_r) is False, f"{_r!r} 不得触发全局收尾"
            assert getattr(orch, "_budget_exhausted_global", False) is False, _r

    def test_wrap_up_helpers_are_wired(self):
        """注册 ≠ 接线：不进 __all__ ⇒ bind_phase_methods 不绑定 ⇒ self.xxx 不存在。"""
        ex = self._ex()
        for _name in ("_mark_budget_exhausted", "_sweep_budget_exhausted_tasks"):
            assert _name in ex.__all__, f"{_name} 未登记 __all__（生产上会 AttributeError）"

    def test_dispatch_loop_breaks_and_sweeps_remaining(self, monkeypatch):
        """预算耗尽 ⇒ 只跑 1 个任务即退出，剩余全部 record_skipped(budget_exhausted)。"""
        ex = self._ex()

        async def _on(orch, task, task_id):
            orch._mark_budget_exhausted(ex._STARVE_BUDGET)
            return None

        orch, queue, ledger, ran = self._dispatch(monkeypatch, _on, n=4)

        assert orch._budget_exhausted_global is True
        assert len(ran) == 1, f"预算耗尽后仍继续派发剩余任务（实跑 {ran}）"
        assert queue._items == [], f"剩余任务必须出队，实收 {queue._items}"
        _budget_skips = [s for s in ledger.skipped if "budget" in str(s[2]).lower()]
        assert len(_budget_skips) == 3, \
            f"剩余 3 个任务必须记 skipped(budget_exhausted)，实收 {ledger.skipped}"

    def test_transient_sentinel_keeps_dispatching(self, monkeypatch):
        """breaker 命中 ⇒ 4 个任务照常派发、零 skipped（不得提前收尾）。"""
        ex = self._ex()

        async def _on(orch, task, task_id):
            orch._mark_budget_exhausted(ex._STARVE_BREAKER)
            return None

        orch, queue, ledger, ran = self._dispatch(monkeypatch, _on, n=4)

        assert len(ran) == 4, f"breaker 是瞬时拦截，不得提前收尾（实跑 {ran}）"
        assert getattr(orch, "_budget_exhausted_global", False) is False
        assert ledger.skipped == [], f"breaker 不得写 skipped，实收 {ledger.skipped}"

    def test_sweep_is_idempotent(self, monkeypatch):
        """多个 worker 同时命中标志 ⇒ 只扫一次，不重复记账。"""
        ledger = self._patch(monkeypatch)
        queue = _FakeQueue([("t1", {"engine": "eng_a", "target": _TARGET})])
        orch = _bind_wrap_up(_DispatchStub(queue, None))

        n1 = asyncio.run(orch._sweep_budget_exhausted_tasks())
        n2 = asyncio.run(orch._sweep_budget_exhausted_tasks())

        assert (n1, n2) == (1, 0), f"幂等扫描失败：{n1} / {n2}"
        assert len(ledger.skipped) == 1, ledger.skipped
        assert "budget" in str(ledger.skipped[0][2]).lower(), ledger.skipped




class TestCoverageGapsReport:
    """报告侧：账本里的 budget 型 skipped ⇒ coverage_gaps + funnel.budget_exhausted。"""

    def _rows(self):
        return [
            {"asset": _TARGET, "engine": "sqli", "status": "skipped",
             "reason": "budget_exhausted:per_host_http_budget", "findings": 0},
            {"asset": _TARGET, "engine": "xss", "status": "skipped",
             "reason": "budget_exhausted:per_host_http_budget", "findings": 0},
            {"asset": _TARGET, "engine": "lfi", "status": "skipped",
             "reason": "evidence_starved:breaker", "findings": 0},
            {"asset": _TARGET, "engine": "ssrf", "status": "ran",
             "reason": "", "findings": 0},
        ]

    def _sr(self):
        from vulnclaw.runners import scan_runner as sr

        return sr

    def test_gaps_count_only_budget_skips(self):
        g = self._sr()._coverage_gaps_from_rows(self._rows())

        assert g["exhausted"] is True
        assert g["skipped_task_count"] == 2, f"只认 budget 型 skipped，实收 {g}"
        assert g["engines"] == ["sqli", "xss"], g
        assert g["reason_counts"] == {"budget_exhausted:per_host_http_budget": 2}, g

    def test_gaps_empty_when_no_budget_skip(self):
        g = self._sr()._coverage_gaps_from_rows([
            {"engine": "sqli", "status": "ran"},
            {"engine": "lfi", "status": "skipped", "reason": "evidence_starved:breaker"},
        ])

        assert g["exhausted"] is False
        assert g["skipped_task_count"] == 0
        assert g["engines"] == []

    def test_gaps_tolerate_garbage_rows(self):
        g = self._sr()._coverage_gaps_from_rows(
            [None, "x", {}, {"status": None}, {"status": "skipped"}])

        assert g["exhausted"] is False and g["skipped_task_count"] == 0

    def test_apply_writes_report_and_accumulates_funnel(self):
        """如实累加进 funnel（现在是恒 0），且不动既有原因计数。"""
        report = {"confirmation_funnel_summary": {
            "failure_reasons": {"budget_exhausted": 0, "dedup": 3}}}

        self._sr()._apply_coverage_gaps(report, self._rows())

        assert report["coverage_gaps"]["exhausted"] is True
        assert report["coverage_gaps"]["skipped_task_count"] == 2
        _fr = report["confirmation_funnel_summary"]["failure_reasons"]
        assert _fr["budget_exhausted"] == 2, f"funnel 必须如实累加，实收 {_fr}"
        assert _fr["dedup"] == 3, "既有原因计数不得被覆盖"

    def test_apply_is_backward_compatible(self):
        """老报告没有 funnel 键 ⇒ 只加 coverage_gaps，不得抛异常。"""
        report = {}

        g = self._sr()._apply_coverage_gaps(report, [])

        assert g["exhausted"] is False
        assert report["coverage_gaps"]["skipped_task_count"] == 0
        assert "confirmation_funnel_summary" not in report


class _NotifyRaisingOrch(_StubOrch):
    """notify 抛异常：验证扫描不中断、finding 仍入库、队列已收下（容错守卫）。"""

    async def _stream_notify_pending(self, just_added: int = 1) -> None:
        self._notify_calls.append(just_added)
        raise RuntimeError("stub notify failure")


class TestGlobalScanVerifyQueue:
    """P0-1 守卫：全局扫描产出的 finding 必须进验证队列（2026-10-2x）。

    ## 缺陷本体

    `_execute_global_scan` 的 `if results:` 分支只调 `_add_finding`（入库）就结束，
    **不** append 到 `_pending_verify`、**不**通知流式验证器。而 AI 验证只遍历
    `_pending_verify`（phases_verify.py:1544）⇒ 这些 finding 永远没有 `ai_verdict`
    ⇒ 终稿门 `phases_verify.py:2700-2701` 必判存疑 → `pending_review`。
    实测 pending_review 占 findings ≈100%（21/19、67/67、60/57）。

    ## 修复

    在 `_add_finding` **之后** append + `_stream_notify_pending(1)`，与
    `_execute_engine_check` 的 :3017-3023 同形；整段 try/except，异常不中断扫描。

    ## 不变式

    ① 健康 ⇒ 每条 finding 恰好入队一次（同一引用）、notify 一次、ledger 记账不变；
    ② notify 抛异常 ⇒ 扫描不中断、finding 仍入库、队列已收下（append 在 notify 之前）；
    ③ 证据饥饿 ⇒ finding 仍入库（既有不变式），但**不得**入队（饥饿证据不具证据效力）；
    ④ check()-only 兜底路径（注入族引擎的真实主路径）同样入队。
    """

    @staticmethod
    def _healthy(monkeypatch):
        """把饥饿判据的外部输入钉成健康；判据本体仍是真的。"""
        from vulnclaw.ai.orchestration.phases import phases_executor as ex
        monkeypatch.setattr(ex, "http_budget_exhausted", lambda _u: False)
        monkeypatch.setattr(ex, "http_breaker_tripped", lambda _u: False)

    def test_scan_finding_is_queued_once(self, monkeypatch):
        """scan 覆写路径产出 1 条 ⇒ 队列恰好收下同一对象，notify 一次，记账不变。"""
        self._healthy(monkeypatch)
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_ScanOverrideEngine,
                                     brief={"crawled_endpoints": [_URL_WITH_QUERY]})

        assert [f[1]["type"] for f in orch._findings] == ["scan_probe"], \
            f"前置：finding 必须已入库，实收 {orch._findings}"
        assert len(orch._pending_verify) == 1, \
            f"全局路径的 finding 必须进验证队列（否则永远没有 ai_verdict ⇒ pending_review），" \
            f"实收 {orch._pending_verify}"
        assert orch._pending_verify[0] is orch._findings[0][1], \
            "入队必须是同一对象（不得复制/重造，否则 stream 与收尾各验一次）"
        assert orch._notify_calls == [1], \
            f"notify 必须按 just_added=1 调用一次（与 :3020 同形），实收 {orch._notify_calls}"
        assert ledger.runs == [(_TARGET, _ENGINE, 1)], \
            f"入队不得影响 coverage 记账，实收 {ledger.runs}"

    def test_fallback_path_findings_are_queued(self, monkeypatch):
        """check()-only 兜底路径（注入族真实主路径）两条产出同样逐条入队。"""
        self._healthy(monkeypatch)
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_CheckOnlyEngine,
                                     brief={"crawled_endpoints": [_URL_WITH_QUERY]})

        assert len(orch._findings) == 2, f"两个参数各一条，实收 {orch._findings}"
        assert len(orch._pending_verify) == 2, \
            f"兜底路径的产出也必须逐条入队，实收 {orch._pending_verify}"
        assert orch._notify_calls == [1, 1], f"每条入队各通知一次，实收 {orch._notify_calls}"
        assert ledger.runs == [(_TARGET, _ENGINE, 2)], f"实收 {ledger.runs}"

    def test_notify_failure_keeps_finding_and_scan(self, monkeypatch):
        """notify 抛异常 ⇒ 扫描不中断、finding 仍入库、队列已收下（容错）。"""
        self._healthy(monkeypatch)
        orch, ledger, calls = _drive(monkeypatch, engine_cls=_ScanOverrideEngine,
                                     brief={"crawled_endpoints": [_URL_WITH_QUERY]},
                                     orch_cls=_NotifyRaisingOrch)

        assert calls == [("scan", _TARGET)], f"notify 异常不得中断扫描，实收 {calls}"
        assert [f[1]["type"] for f in orch._findings] == ["scan_probe"], \
            f"notify 异常不得吞掉 finding，实收 {orch._findings}"
        assert len(orch._pending_verify) == 1, \
            f"append 在 notify 之前 ⇒ 队列必须已收下，实收 {orch._pending_verify}"
        assert orch._notify_calls == [1], f"确实试过 notify，实收 {orch._notify_calls}"
        assert ledger.runs == [(_TARGET, _ENGINE, 1)], f"记账照旧，实收 {ledger.runs}"

    def test_starved_scan_never_queues(self, monkeypatch):
        """证据饥饿 ⇒ finding 仍入库（既有不变式），但不得入队、不得通知。"""
        from vulnclaw.ai.orchestration.phases import phases_executor as ex
        monkeypatch.setattr(ex, "http_budget_exhausted", lambda _u: True)

        orch, ledger, calls = _drive(monkeypatch, engine_cls=_ScanOverrideEngine,
                                     brief={"crawled_endpoints": [_URL_WITH_QUERY]})

        assert [f[1]["type"] for f in orch._findings] == ["scan_probe"], \
            f"饥饿记账不得吞掉已产出的 finding，实收 {orch._findings}"
        assert orch._pending_verify == [], \
            f"饥饿证据（基线=控制面哨兵正文）不具证据效力 ⇒ 不得入队，实收 {orch._pending_verify}"
        assert orch._notify_calls == [], f"未入队就不得通知验证器，实收 {orch._notify_calls}"
        assert ledger.skipped == [(_TARGET, _ENGINE, "evidence_starved:budget")], \
            f"饥饿仍须记 skipped（下轮重扫），实收 {ledger.skipped}"
def test_tool_first_producer_is_wired_before_workers():
    """sqlmap 工具优先生产者：门控 → try/except → reset < prefetch < workers。

    为什么用 AST 而不是真跑：_execute_with_limiting 一起来就要 task_queue / rate_limiter /
    自适应并发探测，真跑等于把整个攻击阶段搬进单测；而这类缺陷的历史形态恰恰是
    "顺序错了但日志干净"（接线了却从未生效）。静态锚点 + 顺序断言正好钉住它。
    """
    import ast
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent
    src = (root / "src" / "vulnclaw" / "ai" / "orchestration" / "phases"
           / "phases_executor.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "_execute_with_limiting")

    calls = {}
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
            if name:
                calls.setdefault(name, []).append(node)

    assert "reset_sqli_tool_budget" in calls, "缺生产者：每轮起点没 reset（预算/锁跨轮复用）"
    assert "prefetch_sqli_verdicts" in calls, "缺生产者：worker 创建前没有 URL 级预取"

    reset_node = calls["reset_sqli_tool_budget"][0]
    pref_node = calls["prefetch_sqli_verdicts"][0]
    workers_line = None
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and isinstance(node.value, (ast.ListComp, ast.List)):
            if any(isinstance(tg, ast.Name) and tg.id == "workers" for tg in node.targets):
                workers_line = node.lineno
    assert workers_line, "workers 创建行未找到（锚点漂移，请同步本守卫）"
    assert reset_node.lineno < pref_node.lineno < workers_line, (
        "顺序错：reset@%s prefetch@%s workers@%s —— reset 必须先于预取（否则清掉本轮已用预算），"
        "预取必须先于 worker（否则消费者全部 None = 功能静默失效）"
        % (reset_node.lineno, pref_node.lineno, workers_line))

    for label, node in (("reset", reset_node), ("prefetch", pref_node)):
        try_node = None
        gate_texts = []
        for cand in ast.walk(fn):
            if node not in list(ast.walk(cand)):
                continue
            if isinstance(cand, ast.Try) and cand.handlers:
                if try_node is None or cand.lineno > try_node.lineno:
                    try_node = cand
            if isinstance(cand, ast.If):
                gate_texts.append(ast.unparse(cand.test))
        assert try_node is not None, f"{label} 未被 try/except 包住：异常会中断整个攻击阶段"
        # 允许嵌套 if（外层是 settings.sqli_tool_first，内层是"有 pairs 且上限>0"）
        assert any("sqli_tool_first" in x for x in gate_texts), (
            f"{label} 未受 settings.sqli_tool_first 门控（默认必须关闭，生产行为不变）；"
            f"包住它的 if 条件: {gate_texts}")





