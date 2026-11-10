# Agent 决策漏斗审计（ASTRA①-2，脚本生成）

生成脚本：`scripts/react_funnel_audit.py`（重跑覆盖本文件）。

## 1. 开关状态表（settings 当前值）

| 配置项 | 当前值 | 漏斗角色 |
|---|---|---|
| enable_react_dive | `True` | GATE-0 阶段总开关 |
| react_dive_force | `False` | INPUT-0 候选放宽（验收用） |
| react_dive_max_params | `3` | - |
| react_dive_max_iterations | `5` | - |
| react_dive_budget | `150.0` | - |
| react_funnel_trace | `True` | 观测 漏斗计数开关（本任务新增） |
| react_tool_loop | `False` | OUTPUT 工具循环 |
| enable_clue_engine | `True` | INPUT-3 线索生成 |
| enable_agent_roles | `True` | ROUTE 单/多智能体分流 |
| agent_coordinator_enabled | `True` | ROUTE-2 协调器并行 |
| dual_agent_parallel | `True` | ROUTE-3 双智能体并行 |
| react_dive_on_candidates | `True` | INPUT-1 候选口径 |
| react_dive_candidate_severities | `medium,low,中,低` | INPUT-2 候选严重度信号 |
| hypothesis_ledger_enabled | `False` | OUTPUT 台账落账 |

## 2. 漏斗门卫链（静态核对源码）

漏斗模型：`candidates → (ROUTE 分流) → agents run → reports → conflict resolve → merged(source=react_agent)`

### orchestrator.py 侧命中

- `danger_guard` @ orchestrator.py:1509：`from vulnclaw.core.danger_guard import compliance_blocks`
- `danger_guard` @ orchestrator.py:2512：`S1.2：agent 执行前过 danger_guard——deep 深挖属探测级；danger 放行配置缺失`
- `danger_guard` @ orchestrator.py:2514：`跳过 LLM 多轮深挖，但绝不中断扫描（复用 danger_guard 默认 deny=步骤跳过、`
- `danger_guard` @ orchestrator.py:2550：`"[S1] 深度挖掘 danger_guard 未放行，降级为本地确定性兜底（扫描继续，不启用 LLM 深挖）"`
- `danger_guard` @ orchestrator.py:2554：`logger.info("[ASTRA①-2] ReAct 漏斗: 出口=danger_guard 未放行（降级本地兜底） %s", funnel)`
- `danger_guard` @ orchestrator.py:2564：`——danger_guard 对非危险操作恒放行并保留审计；guard 异常时仍按 deny`
- `_run_react_gated_deep_dive` @ orchestrator.py:2507：`async def _run_react_gated_deep_dive(self) -> None:`
- `_run_react_gated_deep_dive` @ orchestrator.py:3052：`self._run_phase_timeboxed("react_deep_dive", self._run_react_gated_deep_dive()))`
- `enable_react_dive` @ orchestrator.py:2510：`S1.1：deep 开启（settings.enable_react_dive，由 --deep / ENABLE_REACT_DIVE 触发）时，`
- `enable_react_dive` @ orchestrator.py:2524：`"enable_react_dive": bool(settings.enable_react_dive),`
- `enable_react_dive` @ orchestrator.py:2539：`funnel["enable_react_dive"] = bool(settings.enable_react_dive)`
- `enable_react_dive` @ orchestrator.py:2541：`if not settings.enable_react_dive:`
- `enable_react_dive` @ orchestrator.py:2543：`logger.info("[ASTRA①-2] ReAct 漏斗: 出口=enable_react_dive=False（阶段整体关闭）")`
- `enable_react_dive` @ orchestrator.py:2730：`return bool(settings.enable_react_dive)`
- `react_funnel_trace` @ orchestrator.py:2520：`# ASTRA①-2: 决策漏斗计数（加性观测，零行为变更；settings.react_funnel_trace 控制）`
- `react_funnel_trace` @ orchestrator.py:2522：`if funnel is None and settings.react_funnel_trace:`
- `_react_funnel` @ orchestrator.py:2521：`funnel = getattr(self, "_react_funnel", None)`
- `_react_funnel` @ orchestrator.py:2537：`self._react_funnel = funnel`
- `_react_funnel` @ orchestrator.py:2783：`funnel = getattr(self, "_react_funnel", None)`
- `_deep_dive_danger_allowed` @ orchestrator.py:2548：`if not self._deep_dive_danger_allowed():`
- `_deep_dive_danger_allowed` @ orchestrator.py:2558：`def _deep_dive_danger_allowed(self) -> bool:`

### phases_executor.py 侧命中

- `bundle_results` @ phases_executor.py:1466：`bundle_results = [item["result"] for item in local_results]`
- `bundle_results` @ phases_executor.py:1471：`bucket = getattr(self, "_bundle_results", None)`
- `bundle_results` @ phases_executor.py:1474：`self._bundle_results = bucket`
- `bundle_results` @ phases_executor.py:1475：`bucket.setdefault(param_key, []).extend(bundle_results)`
- `bundle_results` @ phases_executor.py:1483：`"results": len(bundle_results)})`
- `bundle_results` @ phases_executor.py:1488：`"results": bundle_results,`
- `_bundle_results` @ phases_executor.py:1471：`bucket = getattr(self, "_bundle_results", None)`
- `_bundle_results` @ phases_executor.py:1474：`self._bundle_results = bucket`
- `_bundle_results` @ phases_executor.py:1598：`bundle_results = getattr(self, "_bundle_results", None) or {}`
- `_run_react_deep_dive` @ phases_executor.py:1495：`async def _run_react_deep_dive(self):`
- `_run_react_deep_dive` @ phases_executor.py:3573：`__all__ = ['_cache_normal_response', '_ai_reshuffle_engines', '_run_business_logic_scan', '_execute_batch', '_run_api_version_scan', '_run_smuggling_scan', '_ru`
- `_ai_enabled` @ phases_executor.py:1502：`if not getattr(self, "_ai_enabled", True):`
- `_ai_enabled` @ phases_executor.py:2285：`if not getattr(self, "_ai_enabled", True):`
- `get_configured_ai_models` @ phases_executor.py:1511：`from vulnclaw.ai.core import get_configured_ai_models as _ReactGetModels`
- `enable_agent_roles` @ phases_executor.py:1524：`if settings.enable_agent_roles:`
- `_run_multi_agent_dive` @ phases_executor.py:1525：`await self._run_multi_agent_dive()`
- `_run_multi_agent_dive` @ phases_executor.py:2278：`async def _run_multi_agent_dive(self):`
- `_run_multi_agent_dive` @ phases_executor.py:3573：`__all__ = ['_cache_normal_response', '_ai_reshuffle_engines', '_run_business_logic_scan', '_execute_batch', '_run_api_version_scan', '_run_smuggling_scan', '_ru`
- `_collect_react_candidates` @ phases_executor.py:1527：`candidates = self._collect_react_candidates()`
- `_collect_react_candidates` @ phases_executor.py:1580：`def _collect_react_candidates(self) -> List[str]:`
- `_collect_react_candidates` @ phases_executor.py:2288：`candidates = self._collect_react_candidates()`
- `_collect_react_candidates` @ phases_executor.py:3573：`__all__ = ['_cache_normal_response', '_ai_reshuffle_engines', '_run_business_logic_scan', '_execute_batch', '_run_api_version_scan', '_run_smuggling_scan', '_ru`
- `ClueEngine` @ phases_executor.py:1540：`# S3.2: 唤醒 ClueEngine——用 recon 发现的 URL 预生成线索并注入 Agent 决策候选`
- `ClueEngine` @ phases_executor.py:1544：`from vulnclaw.ai.core import ClueEngine`
- `ClueEngine` @ phases_executor.py:1545：`clue_engine = ClueEngine(self.session, self.target)`
- `ClueEngine` @ phases_executor.py:1548：`logger.debug(f"[ClueEngine] 预生成线索失败（继续深挖）: {_ce}")`
- `ClueEngine` @ phases_executor.py:1554：`# S3.2: 注入 ClueEngine，使 _decide_action 读取上下文线索`
- `ClueEngine` @ phases_executor.py:2214：`"""S3.2: 深挖前用 recon 发现的 URL 预生成 ClueEngine 线索（写入扫描上下文）。`
- `enable_clue_engine` @ phases_executor.py:1542：`if settings.enable_clue_engine:`
- `ReActAgent(` @ phases_executor.py:1553：`agent = ReActAgent(self.target, self.session, max_iterations=max_iters, focus_param=param, stage="execute")`
- `ReActAgent(` @ phases_executor.py:2309：`ReActAgent(self.target, self.session, max_iterations=max_iters,`
- `_merge_react_findings` @ phases_executor.py:1561：`total_merged += self._merge_react_findings(report, param)`
- `_merge_react_findings` @ phases_executor.py:1741：`def _merge_react_findings(self, report: Dict, param: str) -> int:`
- `_merge_react_findings` @ phases_executor.py:2346：`total_merged += self._merge_react_findings({"vulnerabilities": merged_findings}, param)`
- `_merge_react_findings` @ phases_executor.py:3573：`__all__ = ['_cache_normal_response', '_ai_reshuffle_engines', '_run_business_logic_scan', '_execute_batch', '_run_api_version_scan', '_run_smuggling_scan', '_ru`
- `react_timeout` @ phases_executor.py:1567：`detail={"reason": "react_timeout", "kind": "react_dive",`
- `param_has_strong` @ phases_executor.py:1612：`param_has_strong = set()`
- `param_has_strong` @ phases_executor.py:1617：`param_has_strong.add(p)`
- `param_has_strong` @ phases_executor.py:1620：`if param in param_has_strong:`
- `param_has_strong` @ phases_executor.py:1645：`param_has_strong = {`
- `param_has_strong` @ phases_executor.py:1717：`if not param or param in param_has_strong:`
- `param_has_strong` @ phases_executor.py:1728：`if not param or param in param_has_strong:`

## 3. 历史证据

- 扫描报告数：0（最近 10 份），source=react_agent 合计 0 条，clue 关键词出现 0 次
- 日志佐证行（9 条，截取前 20）：

```text
all.log:11361: [2026-11-03 04:33:17] [INFO] [pentest_agent] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
scanner_stdout.log:494: [03:17:06] [INFO] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
scanner_stdout.log:758: [04:27:30] [INFO] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
scanner_stdout.log:847: [11:39:08] [INFO] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
scanner_stdout.log:1155: [04:06:51] [INFO] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
scanner_stdout.log:1132: [03:57:42] [INFO] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
scanner_stdout.log:1009: [04:47:10] [INFO] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
scanner_stdout.log:264: [04:21:11] [INFO] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
_r10_all.log:2574: [2026-10-20 03:52:46] [INFO] [pentest_agent] ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖
```

## 4. 结论：断点定位与证据

断点主要在 **INPUT（候选生成）级** 与 **GATE-1（LLM 可用性）级**，两者叠加：

1. **INPUT 级（主断点）**：`react_dive_force=False`（默认）时 `_collect_react_candidates`
   只收『无 strong finding 且 bundle 空/全 low-info』或带候选级信号的参数；
   引擎判出 high/critical 的参数被 `param_has_strong` 排除，bundle 未执行时
   `_bundle_results` 为空 → 候选常空。settings.py:374 验收注释自证：
   「正常扫描下引擎判出高危的参数会被排除，深挖候选常为空 → agent 线零产出、零审计」。
2. **GATE-1 级（次断点）**：`_run_react_deep_dive` 门卫② 对
   `get_configured_ai_models`（排除 blocked）做可用性探测，全部不可用
   （本会话 zhipu/aliyun 无 API key）→ warning + return，深挖整段跳过。
3. **ROUTE 级（形态，非断点）**：`enable_agent_roles=True`（默认）时单 Agent 路径
   被分流到 `_run_multi_agent_dive`；merge 语义一致（source=react_agent），不是消失点。
4. **OUTPUT 级（观测盲区）**：`hypothesis_ledger_enabled=False`、
   `react_tool_loop=False`（默认）→ 即便跑完深挖也无台账/工具痕迹，报告只有
   merged 后的 source=react_agent 条目——与『历史仅 3 条、报告无 clue 痕迹』吻合。

每个未产生结果的任务可归入：GATE-0 关 / GATE-1 无 LLM / INPUT-0 候选空 /
ROUTE 分流（仍会 merge）/ OUTPUT 无台账（观测缺失，非产出缺失）。

---
*本文件由脚本生成，手工修改会被下次运行覆盖。*
