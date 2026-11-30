# -*- coding: utf-8 -*-
"""tests/test_execution_depth_marking.py —— 主链路 execution_depth 打标（回归护栏）

缺陷（2026-11-07 复核修）
-----------------------
`execution_depth` 全仓 41 处引用只落在 finding_schema / verification_gateway /
adjudication；`ai/orchestration` 下**零**引用 ⇒ 主扫描链路的 finding 从来没有这个键。
后果被限定在人工裁决侧（不是"报告被污染"）：`adjudication._execution_depth_gate`
只在 `record_adjudication` 生效，`_resolve_execution_depth` 缺键时 fail-safe 落 static，
于是**所有 Medium+ 条目在裁决时都被降级成 suspected**，理由却写"证据只来自纯静态模板匹配"
—— 对一次真实 HTTP 探测出来的 SQLi 是假陈述。

本文件钉住三件事
----------------
1. 判据只认**可核验事实**：OOB 实锤 / 引擎 requires_artifact / 已注册引擎 —— 推不出来就**不写**。
2. `source=""` 且无引擎名时**绝不**打 live（那是把猜测写成事实）。
3. `_enrich_finding` 真的把标打进 finding（接线 = 收口点有消费，不是只加函数）。
"""

import io
import contextlib

import pytest

from vulnclaw.ai.orchestration.orchestrator_findings import (
    infer_execution_depth,
    _HTTP_PIPELINE_SOURCES,
)


def _quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        return fn(*a, **k)


def test_sample_engine_marked_static():
    """样本型引擎（requires_artifact=True）吃本地样本、从不发包 ⇒ static。"""
    assert infer_execution_depth({"url": "a.bin", "type": "x", "engine": "re_static"}) == "static"
    assert infer_execution_depth({"url": "a.apk", "type": "x", "engine": "mobile_static"}) == "static"


def test_http_engine_marked_live():
    """已注册的 HTTP 引擎在真实目标上跑出来 ⇒ live（注册表可查的事实，不是猜测）。"""
    assert infer_execution_depth({"url": "http://t/", "type": "SQLi", "engine": "sqli"}) == "live"
    # _execute_global_scan 把引擎名写进 source：这条分支必须同样认得
    assert infer_execution_depth({"url": "http://t/", "type": "SQLi", "source": "sqli"}) == "live"


def test_oob_callback_wins_over_everything():
    """OOB 回调是外部系统真的回连证据，优先级最高。"""
    f = {"url": "http://t/", "type": "SSRF", "source": "sqli", "oob_confirmed": True}
    assert infer_execution_depth(f) == "live"
    f2 = {"url": "http://t/", "type": "SSRF", "oob_evidence": {"token": "abc"}}
    assert infer_execution_depth(f2) == "live"


def test_unknown_source_is_not_guessed():
    """**核心不变量**：推不出深度就返回 None，绝不把猜测写成 live。"""
    assert infer_execution_depth({"url": "http://t/", "type": "x"}) is None
    assert infer_execution_depth({"url": "http://t/", "type": "x", "source": "???"}) is None
    assert "" not in _HTTP_PIPELINE_SOURCES, (
        "空 source 不能进 HTTP 流水线白名单 —— 那等于对一条来源不明的 finding 断言 live")


def test_non_dict_is_safe():
    """非 dict 输入不得抛（收口点在异常路径上也要能跑）。"""
    assert infer_execution_depth(None) is None
    assert infer_execution_depth([]) is None


@pytest.mark.parametrize("payload,expect", [
    ({"url": "http://t/", "type": "SQLi", "engine": "sqli"}, "live"),
    ({"url": "a.bin", "type": "x", "engine": "re_static"}, "static"),
    ({"url": "http://t/", "type": "x"}, None),
])
def test_mark_reaches_the_finding(payload, expect):
    """接线验证：_enrich_finding 必须真的写入（不是只加了个没人调的函数）。"""
    from vulnclaw.ai.orchestration.orchestrator_findings import FindingEvidenceMixin

    class _F(FindingEvidenceMixin):
        _REPRO_EXPECTATION = {}

        def _build_repro_url(self, f):
            return str(f.get("url") or "")

        def _build_curl_command(self, f, u):
            return "curl " + str(u)

        def _expected_observation(self, f):
            return "see response diff"

    finding = dict(payload)
    _quiet(lambda: _F()._enrich_finding(finding))
    if expect is None:
        assert "execution_depth" not in finding, "推不出深度时不得凭空写入"
    else:
        assert finding.get("execution_depth") == expect
