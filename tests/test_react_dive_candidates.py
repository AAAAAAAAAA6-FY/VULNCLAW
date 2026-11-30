# -*- coding: utf-8 -*-
"""tests/test_react_dive_candidates.py —— ReAct 深挖候选收集（A2 回归护栏）

背景（2026-11-07，A2）
----------------------
`docs/reports/AGENT_FUNNEL.md` §4 用**真实扫描日志**定位到主断点在 INPUT 级：
`param_has_strong` 把引擎判出 high/critical 的参数从深挖候选里排除 ⇒ 候选常空 ⇒
报告 source=react_agent 0 条（settings.py:374 自证"agent 线零产出、零审计"）。
语义上更说不通：深挖的价值就是在高危参数上追利用链（SSRF→内网、上传→RCE），
把最该深挖的对象排除是"反向激励"。

本文件钉住
----------
1. **只清 `param_has_strong` 不够**：第 1 支的 `all_low`、第 2 支的 `_is_candidate_signal`
   仍会把 High/Critical 挡在外面（实测形态：去掉排除后候选取到 `[q, safe]`，id/url 缺席）。
2. Critical/High 参数必须进候选，且因 consequence 档位（4.0/3.0）**排在普通参数前面**。
3. 成本闸仍在：`react_dive_max_params` 截断由调用方负责，这里只保证产出序正确。
4. `react_dive_on_candidates=False` 时**逐字节保留**旧口径（不收集强信号）。
"""

import logging

import pytest

import vulnclaw.ai.orchestration.phases.phases_executor as pe

logging.disable(logging.INFO)


class _Orch:
    """最小桩：只提供 `_collect_react_candidates` 用到的字段。"""

    target = "http://t.example/"

    def __init__(self, findings, bundle):
        self.findings = findings
        self._bundle_results = bundle


@pytest.fixture(autouse=True)
def _fresh_settings(monkeypatch):
    """每个用例都在"新口径开启 / force 关闭"的默认态下跑。"""
    monkeypatch.setattr(pe.settings, "react_dive_on_candidates", True, raising=False)
    monkeypatch.setattr(pe.settings, "react_dive_force", False, raising=False)


def _orch():
    findings = [
        {"parameter": "id", "severity": "High", "type": "SQLi", "evidence": "x", "payload": "1"},
        {"parameter": "url", "severity": "Critical", "type": "SSRF", "evidence": "y"},
        {"parameter": "q", "severity": "Low", "type": "cand_xss"},
    ]
    bundle = {
        "id": [{"severity": "High"}],
        "url": [{"severity": "Critical"}],
        "q": [{"severity": "Low"}],
        "safe": [{"severity": "Info"}],
    }
    return _Orch(findings, bundle)


def test_strong_params_are_collected():
    """A2 核心：引擎已判 high/critical 的参数**必须**进候选。"""
    c = pe._collect_react_candidates(_orch())
    assert "id" in c, "High 参数被排除 = AGENT_FUNNEL 主断点复发"
    assert "url" in c, "Critical 参数被排除 = AGENT_FUNNEL 主断点复发"


def test_strong_params_rank_first():
    """consequence 档位（critical 4.0 / high 3.0）应让强信号排在普通参数之前。"""
    c = pe._collect_react_candidates(_orch())
    assert c.index("url") < c.index("q"), "Critical 必须排在 Low 候选之前"
    assert c.index("id") < c.index("q"), "High 必须排在 Low 候选之前"


def test_exploratory_params_still_collected():
    """旧口径的探索性参数（bundle 结果全 low/info）不得因 A2 而丢失。"""
    c = pe._collect_react_candidates(_orch())
    assert "safe" in c


def test_no_bundle_results_yields_empty():
    """bundle 未执行 **且 recon 也没有任何观测** ⇒ 仍返回空（宁可少也不臆造）。

    注意：P1 任务 B 之后，"bundle 空"本身不再等于"候选空"——见下面
    `test_bundle_empty_falls_back_to_recon_params`。本条钉的是**三源全空**的情形。
    """
    class _Bare:
        target = "http://t.example/"
        findings: list = []
        _bundle_results: dict = {}
        _recon_brief: dict = {}

    assert pe._collect_react_candidates(_Bare()) == []


def test_bundle_empty_falls_back_to_recon_params():
    """P1 任务 B：bundle 结果为空时，用 recon 已观测的参数兜底，不再直接空转。

    兜底三源（全部是**已观测事实**，不臆造）：finding 参数 → url_params/forms →
    路径语义补参。顺序即优先序。
    """

    class _Fallback:
        target = "http://t.example/"
        findings = [{"parameter": "search", "severity": "Medium", "type": "XSS"}]
        _bundle_results: dict = {}
        _recon_brief = {
            "url_params": ["id", "page"],
            "forms": ["user"],
            "crawled_endpoints": [
                {"url": "http://t/a?id=5", "params": ["extra"]},
                {"url": "http://t/sqli-blind"},
            ],
        }

    # 生产环境靠 bind_phase_methods 把本方法挂到实例上；桩对象需显式绑定，
    # 才能测到"兜底逻辑本身"，而不是测到"桩没绑方法"（那是另一条守卫的事）。
    _inst = _Fallback()
    _inst._react_fallback_params = pe._react_fallback_params.__get__(_inst, _Fallback)
    c = pe._collect_react_candidates(_inst)
    assert c == ["search", "id", "page", "user", "extra"], (
        f"兜底顺序必须是 finding -> recon 参数名 -> 端点参数，实测 {c}")


def test_fallback_keeps_empty_when_nothing_observed():
    """三源全空 ⇒ []（不硬凑参数名，否则就是凭空造请求）。"""

    class _Empty:
        target = "http://t.example/"
        findings: list = []
        _bundle_results: dict = {}
        _recon_brief: dict = {}

    assert pe._react_fallback_params(_Empty()) == []


def test_fallback_method_is_bound_into_all():
    """接线守卫：`_react_fallback_params` 必须在 `__all__` 里，否则 bind_phase_methods
    不会把它挂到 orchestrator 上 ⇒ `self._react_fallback_params()`  AttributeError。

    这正是本项目历史上的"漏绑定"事故形态（rest.vulnweb.com 首扫 extras 块整块炸掉），
    本次实现时**真实踩到过一次**。
    """
    assert "_react_fallback_params" in pe.__all__
    assert callable(getattr(pe, "_react_fallback_params", None))


def test_legacy_mode_unchanged(monkeypatch):
    """`react_dive_on_candidates=False` ⇒ 旧口径逐字节保留：强信号参数仍被排除。"""
    monkeypatch.setattr(pe.settings, "react_dive_on_candidates", False, raising=False)
    c = pe._collect_react_candidates(_orch())
    assert "id" not in c, "旧口径必须保持排除语义（否则等于偷偷改了兼容行为）"
    assert "url" not in c
    assert "safe" in c


def test_force_mode_returns_all(monkeypatch):
    """`react_dive_force=True` 是超控开关：所有已执行参数直接交深挖。"""
    monkeypatch.setattr(pe.settings, "react_dive_force", True, raising=False)
    c = pe._collect_react_candidates(_orch())
    assert set(c) == {"id", "url", "q", "safe"}


# ---------------------------------------------------------------------------
# 真实扫描形态回归（2026-11-07，A2 收尾）
# ---------------------------------------------------------------------------
# 上面几个用例是**最小桩**；本条用"真实扫描结束后的 orchestrator 状态形态"
# （多条 finding + bundle 结果 + recon_brief 齐备）验证派生效果，
# 并明确记录修复前后的差异 —— 这是 AGENT_FUNNEL.md 主断点的直接对照。


class _RealisticOrch:
    """模拟一次真实扫描跑完后的状态（字段取自 phases_executor 实际读写）。"""

    target = "http://127.0.0.1:8092"
    findings = [
        {"parameter": "id", "severity": "High", "type": "SQL注入",
         "url": "http://127.0.0.1:8092/sqli?id=1", "evidence": "bool diff", "payload": "1'"},
        {"parameter": "cmd", "severity": "Critical", "type": "命令注入",
         "url": "http://127.0.0.1:8092/cmdi?cmd=", "evidence": "echo", "payload": "id"},
        {"parameter": "url", "severity": "Medium", "type": "SSRF",
         "url": "http://127.0.0.1:8092/ssrf?url=", "evidence": "oob"},
    ]
    _bundle_results = {
        "id": [{"severity": "High"}],
        "cmd": [{"severity": "Critical"}],
        "url": [{"severity": "Medium"}],
        "q": [{"severity": "Low"}],
    }
    _recon_brief = {"url_params": ["id", "cmd", "url", "q"],
                    "forms": [], "crawled_endpoints": []}


def test_realistic_scan_state_yields_high_value_candidates():
    """真实扫描形态下，high/critical 参数必须进候选且排前。

    修复前（`param_has_strong` 硬剔除 + 两处隐含挡板）该状态只会产出低价值参数，
    这正是 `AGENT_FUNNEL.md` 记的「候选常空 ⇒ source=react_agent 0 条」。
    """
    c = pe._collect_react_candidates(_RealisticOrch())
    assert "id" in c, "High 参数缺席 ⇒ AGENT_FUNNEL 主断点复发"
    assert "cmd" in c, "Critical 参数缺席 ⇒ AGENT_FUNNEL 主断点复发"
    assert "url" in c, "Medium 参数缺席"
    # 排序：Critical 应最前，High 次之（consequence 4.0 / 3.0）
    assert c.index("cmd") < c.index("id"), f"Critical 应排在 High 之前，实测 {c}"
    assert c.index("id") < c.index("q"), f"High 应排在 Low 之前，实测 {c}"
