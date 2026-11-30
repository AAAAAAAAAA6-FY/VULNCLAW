# -*- coding: utf-8 -*-
"""AI 计划 skip「真删」+ DOM 型 XSS 静态接线 测试（2026-09-17）。

背景（两项都是"已有能力未真正生效"）
----------------------------------
1. **`skip_engines` 只降分不删**：`_ai_tactical_assessment` 原实现执行
   `engine_priority[eng] = max(1, priority - 5)`，只是把分数压低；但引擎全集由硬编码表
   决定、`top-3 + 轮换`算法仍会把它选进来 → **AI 实际无权删引擎**。
   改为真删后必须有保护，否则 AI 一次误判就直接变成漏报。
2. **`detect_dom_xss` 全项目零调用点**：DOM 型 XSS 长期零覆盖。
   接线后必须防止"静态特征"被当成实锤（那是误报源）。

本测试钉死的不变量
------------------
- `_apply_ai_skip`：**P0 核心引擎永不删**；**单次删除比例有上限**；未知/非法输入忽略；
  返回被删清单（可审计）；ratio 非法时安全回退到默认值。
- `_maybe_dom_xss`：命中必须**降级为 Medium + confidence=low** 并注明"静态特征/需人工复核"；
  同一 URL **只分析一次**；非 HTML / 过短 body / 开关关闭 → 跳过；异常 fail-open。

注意（踩坑记录）
----------------
断言里选的"非 P0 引擎"必须**真的不在** `PRIORITY_P0` 里。初版我用 `ssti` 当非 P0 样本，
结果被 P0 保护拒掉、测试失败 —— 那其实是**保护在正常工作**，是断言写错了。
本文件统一用 `graphql` / `swagger_api_doc` 这类确定不在 P0 的引擎。
"""
import pytest

from vulnclaw.ai.orchestration.phases.phases_taskgen import _apply_ai_skip
from vulnclaw.engines.web_engines import XSSEngine

#: 与生产同源：P0 由 `core.scan_profiles.PRIORITY_P0` 定义（测试里显式列几个代表项，
#: 避免依赖 import 顺序；`ssti` 确实属于 P0，勿当非 P0 样本用）
_P0 = ("sqli", "xss", "cmdi", "lfi", "ssrf", "ssti", "deserialization", "idor", "jwt", "file_upload")
#: 确定不属于 P0 的引擎（用作"应被删除"的阳性样本）
_NON_P0 = ("graphql", "swagger_api_doc", "prometheus_metrics")


class TestApplyAiSkip:
    """AI 的 skip 清单必须被**真正执行**，且有两条保护。"""

    def test_drops_engine_for_real(self):
        """核心语义：真删（改造前这里是'只降分'）。"""
        ep = {"graphql": 8, "swagger_api_doc": 5}
        dropped = _apply_ai_skip(ep, ["graphql"], p0_guard=_P0, max_ratio=0.5)
        assert dropped == ["graphql"]
        assert "graphql" not in ep, "必须真删：只降分的话 AI 实际无权删引擎"

    def test_p0_core_engine_is_never_dropped(self):
        """P0 保护：AI 只看得到前 20 个引擎，最容易误判的正是这些高频核心项。"""
        ep = {"sqli": 9, "ssti": 8}
        assert _apply_ai_skip(ep, ["sqli", "ssti"], p0_guard=_P0, max_ratio=1.0) == []
        assert "sqli" in ep and "ssti" in ep

    def test_ratio_cap_limits_deletions(self):
        """比例上限：AI 若把看得到的引擎全判 skip，覆盖面会崩塌。"""
        ep = {f"e{i}": 5 for i in range(10)}
        dropped = _apply_ai_skip(ep, [f"e{i}" for i in range(10)], p0_guard=(), max_ratio=0.3)
        assert len(dropped) == 3, f"上限应为 10*0.3=3，实际 {len(dropped)}"
        assert len(ep) == 7

    def test_zero_ratio_still_allows_one(self):
        """ratio=0 时仍允许删 1 个 —— 否则配置成 0 会静默禁用整条能力。"""
        ep = {"a": 1, "b": 2}
        assert len(_apply_ai_skip(ep, ["a", "b"], p0_guard=(), max_ratio=0.0)) == 1

    def test_unknown_and_invalid_entries_ignored(self):
        ep = {"graphql": 1}
        assert _apply_ai_skip(ep, ["ghost", None, 42, ""], max_ratio=1.0) == []
        assert "graphql" in ep, "非引擎名/不存在的名字不得影响任何引擎"

    def test_empty_or_none_skip(self):
        ep = {"graphql": 1}
        assert _apply_ai_skip(ep, [], max_ratio=1.0) == []
        assert _apply_ai_skip(ep, None, max_ratio=1.0) == []
        assert "graphql" in ep

    def test_invalid_ratio_falls_back_to_default(self):
        """ratio 传了垃圾字符串 → 回退默认 0.3，绝不抛。"""
        ep = {f"e{i}": 1 for i in range(10)}
        assert len(_apply_ai_skip(ep, [f"e{i}" for i in range(10)], max_ratio="oops")) == 3

    def test_p0_guard_not_blocking_others(self):
        """P0 被拒后，剩余配额仍应给其它引擎（不能因一条被拒就整体失效）。"""
        ep = {"sqli": 9, "graphql": 8}
        dropped = _apply_ai_skip(ep, ["sqli", "graphql"], p0_guard=_P0, max_ratio=1.0)
        assert dropped == ["graphql"]
        assert "sqli" in ep

    def test_non_p0_samples_really_are_non_p0(self):
        """自检：本文件选作'阳性样本'的引擎确实不在生产 P0 清单里。

        这是为了避免初版那类错误（把 P0 引擎当样本 → 保护正常工作却被误判成 bug）。
        """
        from vulnclaw.core.scan_profiles import PRIORITY_P0

        p0 = set(PRIORITY_P0)
        for name in _NON_P0:
            assert name not in p0, f"{name} 实际属于 P0，不能当'应被删除'的样本"
        # 反向确认 P0 样本确实在册（否则保护形同虚设）
        for name in ("sqli", "ssti"):
            assert name in p0, f"{name} 应在 PRIORITY_P0 中"


class TestMaybeDomXss:
    """DOM 型 XSS 静态线索：必须降级上报，且不得重复分析同一页面。"""

    _HTML = "<html><body><script>eval(location.hash)</script>" + "x" * 300 + "</body></html>"

    @pytest.mark.asyncio
    async def test_hit_is_downgraded_to_medium_clue(self):
        """静态特征不得当 High 实锤 —— 这是接线后最重要的一条防误报设计。"""
        e = XSSEngine()
        f = await e._maybe_dom_xss(
            "http://t/p", "q", (200, self._HTML, {"Content-Type": "text/html"})
        )
        assert f is not None
        assert f["severity"] == "Medium", "静态匹配无法区分'真接外部输入'与'恰好有个 eval'"
        assert f["confidence"] == "low"
        assert "静态特征" in f["evidence"] and "人工复核" in f["evidence"]
        assert f.get("remediation")

    @pytest.mark.asyncio
    async def test_same_url_analyzed_only_once(self):
        """一个页面 N 个参数时静态结论相同 → 只分析一次（省算力、避免刷屏）。"""
        e = XSSEngine()
        r = (200, self._HTML, {"Content-Type": "text/html"})
        assert await e._maybe_dom_xss("http://t/p", "q", r) is not None
        assert await e._maybe_dom_xss("http://t/p", "q2", r) is None, "同一 URL 应只分析一次"

    @pytest.mark.asyncio
    async def test_non_html_content_type_skipped(self):
        e = XSSEngine()
        assert await e._maybe_dom_xss(
            "http://t/a", "q", (200, self._HTML, {"Content-Type": "application/json"})
        ) is None

    @pytest.mark.asyncio
    async def test_short_body_skipped(self):
        e = XSSEngine()
        short = "<script>eval(location.hash)</script>"
        assert await e._maybe_dom_xss("http://t/b", "q", (200, short, {})) is None

    @pytest.mark.asyncio
    async def test_disabled_switch_skips(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.engines.web_engines.settings.xss_dom_static_scan", False, raising=False
        )
        e = XSSEngine()
        assert await e._maybe_dom_xss("http://t/c", "q", (200, self._HTML, {})) is None

    @pytest.mark.asyncio
    async def test_no_dangerous_sink_returns_none(self):
        e = XSSEngine()
        plain = "<html><body><p>hello world</p>" + "y" * 400 + "</body></html>"
        assert await e._maybe_dom_xss("http://t/d", "q", (200, plain, {})) is None

    @pytest.mark.asyncio
    async def test_fail_open_on_bad_input(self):
        """异常/畸形输入一律返回 None，绝不抛（引擎链路上不能因它中断）。"""
        e = XSSEngine()
        assert await e._maybe_dom_xss("http://t/e", "q", None) is None
        assert await e._maybe_dom_xss("", "q", (200, self._HTML, {})) is None
        assert await e._maybe_dom_xss("http://t/f", "q", (200,)) is None
