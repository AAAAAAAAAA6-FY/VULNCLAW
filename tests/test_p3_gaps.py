# -*- coding: utf-8 -*-
"""P3 零散缺口补齐测试（2026-09-17）：postMessage 检测 + Chain/Report Agent 角色。

背景（两项都是查证实证的真空）
----------------------------
1. **postMessage 零覆盖**：全项目搜索 `postMessage`/`onmessage` **0 命中**。
   本轮补三连判定（有监听 + 无 origin 校验 + 数据流入危险 sink），**缺一不报**。
2. **Agent 角色只有 4 个**：`AGENT_ROLES` 只有 recon/analysis/exploit/verify；
   `chain`（链式利用）与 `report`（报告撰写）在项目里只以"阶段/能力函数"形式存在
   （`phases_report.py`、`chain_verifier`），没有专业 Agent 与窄 prompt。

本测试钉死的不变量
------------------
- postMessage：**单独有监听不得报**（合法跨窗口通信到处都是）；有 origin 校验不得报；
  只有"三连同时成立"才算线索。
- AGENT_ROLES：新增两角色必须有 system prompt 且禁止臆造；`report` **刻意不配 tools**
  （保持全量，避免误配成空集让 Agent 无工具可用）；`STAGE_TO_ROLE` 映射可查表；
  原有 4 个角色不得因改动而缩水。
"""
import pytest

from vulnclaw.ai.dispatcher import AGENT_ROLES, STAGE_TO_ROLE, stage_tool_keys
from vulnclaw.engines.web_engines import XSSEngine


class TestPostMessageDetection:
    """postMessage 三连判定：缺一不报（防把合法用法当漏洞）。"""

    def test_all_three_conditions_reports(self):
        js = ("window.addEventListener('message', e => { "
              "document.getElementById('x').innerHTML = e.data; });")
        assert XSSEngine()._has_unsafe_postmessage(js) is True

    def test_origin_check_makes_it_safe(self):
        """**核心防误报**：有 origin 白名单校验 → 视为安全实现，不报。"""
        js = ("window.addEventListener('message', e => { "
              "if (e.origin !== 'https://trusted.example') return; "
              "document.getElementById('x').innerHTML = e.data; });")
        assert XSSEngine()._has_unsafe_postmessage(js) is False

    def test_origin_check_via_indexof_is_recognized(self):
        js = ("addEventListener('message', e => { "
              "if (e.origin.indexOf('https://ok') !== 0) return; el.innerHTML = e.data; });")
        assert XSSEngine()._has_unsafe_postmessage(js) is False

    def test_listener_without_sink_is_not_reported(self):
        """只监听不用数据（例如仅做埋点）→ 不构成 XSS → 不报。"""
        js = "window.addEventListener('message', e => { console.log('got', e.data); });"
        assert XSSEngine()._has_unsafe_postmessage(js) is False

    def test_no_listener_is_not_reported(self):
        js = "document.getElementById('x').innerHTML = location.hash;"
        assert XSSEngine()._has_unsafe_postmessage(js) is False

    def test_onmessage_property_form(self):
        js = "window.onmessage = function(e) { document.write(e.data); };"
        assert XSSEngine()._has_unsafe_postmessage(js) is True

    def test_empty_and_plain_js_safe(self):
        e = XSSEngine()
        assert e._has_unsafe_postmessage("") is False
        assert e._has_unsafe_postmessage("var a = 1;") is False

    @pytest.mark.asyncio
    async def test_detect_dom_xss_emits_postmessage_finding(self):
        """端到端：静态分析应产出 postMessage 类型的 finding。"""
        html = ("<html><body><script>window.addEventListener('message', function(e){"
                "document.getElementById('d').innerHTML = e.data;});</script>"
                + "z" * 200 + "</body></html>")
        hits = await XSSEngine().detect_dom_xss("http://t/p", html, None)
        assert any("postMessage" in str(h.get("type", "")) for h in hits), \
            "postMessage 缺陷未被检出"


class TestAgentRoles:
    """Chain / Report 专业角色（原先只有 4 个）。"""

    def test_chain_and_report_roles_exist(self):
        assert "chain" in AGENT_ROLES, "缺少链式利用专业 Agent"
        assert "report" in AGENT_ROLES, "缺少报告撰写专业 Agent"

    def test_roles_have_meaningful_system_prompt(self):
        for role in ("chain", "report"):
            prompt = str(AGENT_ROLES[role].get("system") or "")
            assert len(prompt) > 20, f"{role} 角色的 system prompt 缺失或过短"
        assert "不臆造" in AGENT_ROLES["chain"]["system"], "链角色必须明确禁止臆造"
        assert "业务语言" in AGENT_ROLES["report"]["system"]

    def test_report_role_keeps_full_toolset(self):
        """`report` 刻意不配 tools。

        代码逻辑：`role_tools = role_cfg.get("tools")` → `if role_tools:` 为假则不裁剪工具集。
        若误配成**填了不存在工具名的列表**，会被过滤成空集 → Agent 拿不到任何工具。
        """
        tools = AGENT_ROLES["report"].get("tools")
        assert not tools, "report 角色不应配置工具白名单（应保持全量工具集）"

    def test_stage_mapping_resolves(self):
        assert STAGE_TO_ROLE.get("chain_router") == "chain"
        assert STAGE_TO_ROLE.get("report") == "report"
        keys = stage_tool_keys("chain_router")
        assert keys and "ssrf" in keys, "chain 阶段的工具白名单应可查表"

    def test_existing_roles_not_broken(self):
        """回归：原有角色必须保持存在（改动不得让既有能力缩水）。"""
        for role in ("recon", "analysis", "exploit", "verify"):
            assert role in AGENT_ROLES, f"原有角色 {role} 丢失"
            assert AGENT_ROLES[role].get("system")

    def test_chain_tools_are_existing_engine_names(self):
        """chain 角色的工具名必须是真实引擎名（错名字会被过滤成空集）。"""
        from vulnclaw.engines import ENGINE_REGISTRY

        for name in AGENT_ROLES["chain"].get("tools") or []:
            assert name in ENGINE_REGISTRY, (
                f"chain 角色配置了不存在的引擎 {name}（会被静默过滤）"
            )
