# 设计草案待办（已合并）

> 本文件合并了两份零散草案：`design_chain_of_thought.md`（452 B）、
> `design_mcp_server.md`（614 B）。原件已删除。
>
> ⚠️ **两份均为「草案」状态 —— 未实施、未验证、引用的路径可能已过时。**
> 合并目的不是存档，而是让它们**不再散落成裸文件**；实施前必须重新核实路径。

---

## 草案 1：思维链导出模块
> ✅ 2026-10-16：MCP Server 已实现（`core/mcp_server.py`，19+ 工具，stdio）；思维链见 `prompt_versions` 字段。本草案已过时，保留仅作历史。

**目标**：把 ReAct Agent 的 Thought / Action / Observation 导出为可审计报告。

- **数据来源**：`ai/dispatcher.py` 的 `ReActAgent.history`
- **输出格式**：Markdown（人类可读）+ JSON（机器可读）
- **输出位置**：`_runtime_cache/reports/chain_of_thought_{target}_{timestamp}.md`
- **实施步骤**
  1. 在 `ReActAgent.run()` 结束时导出
  2. 生成 Markdown + JSON 双格式

⚠️ **实施前必须核实**
- `ai/dispatcher.py` 是否仍存在、`ReActAgent` 是否仍是当前实现
- `_runtime_cache/reports/` 是否仍是可写位置
  （⚠️ 已知坑：`_runtime_cache` **根目录**的散落文件会被 `core/utils.py` 的过程文件
  归档收走 —— 见 `docs/reports/REGRESSION_CREDENTIAL_20261011_002843.md` 末尾的事故说明。
  ⇒ 输出位置应改到 `_runtime_cache` 的**子目录**）

---

## 草案 2：MCP Server 适配器
> ✅ 2026-10-16：MCP Server 已实现（`core/mcp_server.py`，19+ 工具，stdio）；思维链见 `prompt_versions` 字段。本草案已过时，保留仅作历史。

**目标**：把 VULNCLAW 的 tool_registry 暴露为 MCP 服务。

- **架构**：Claude Desktop / Cursor → MCP Server（`core/mcp_server.py`）→
  tool_registry → 引擎
- **技术选型**：MCP（Model Context Protocol）；mcp Python SDK；stdio（本地）/ SSE（远程）
- **接口设计**：遍历 Registry 所有引擎自动注册为 MCP Tools，每个引擎一个 Tool
- **实施步骤**
  1. 安装 mcp SDK
  2. 实现 `core/mcp_server.py`
  3. 注册所有引擎为 MCP Tools
  4. 测试 Claude Desktop 连接

🔴 **实施前必须核实（草案原文已过时）**
- 草案写的是 `core/registry.py`，**当前实际文件名是 `core/tool_registry.py`**
  （改名过，详见 `docs/records/incidents/` 里的相关事故档案）
- 「遍历所有引擎自动注册为 MCP Tools」= **当前 91 个引擎全暴露**
  ⇒ 与本仓的安全闸门（`danger_guard` / `is_danger_allowed`）**冲突**。
  实施前必须先定义：MCP 通道走哪个危险等级？默认 deny 还是 read？
- `ENGINE_REGISTRY` 实测 **91** 个引擎（2026-10-11），不是草案撰写时的数量

---

## 状态

> ⚠️ **2026-10-23 更正**：上一版状态表把两份都记成「未实施」，与正文两处
> `✅ 2026-10-16：MCP Server 已实现（core/mcp_server.py，19+ 工具，stdio）` 自相矛盾。
> 已按实测结论更正。「已实现」指**代码在位**，`✅` 行同步保留了这一点。

| 草案 | 代码现状 | 仍未闭环的部分 |
|---|---|---|
| 思维链导出 | **已实现（2026-10-16）**：思维链见 `prompt_versions` 字段 | 独立 Markdown+JSON 导出文件未做；输出位置须落在 `_runtime_cache` 的**子目录**（根目录散落文件会被过程归档收走） |
| MCP Server 适配器 | **已实现（2026-10-16）**：`core/mcp_server.py`（实测 148,394 B），19+ 工具，stdio | 未做「全部引擎自动注册」；且**不应做**——与本仓 `danger_guard` / `is_danger_allowed` 安全闸门冲突。MCP 通道的危险等级策略仍未定义 |

**核对来源**（2026-10-23 实测）：
- `src/vulnclaw/core/mcp_server.py` 存在（148,394 B）；`core/registry.py` 现存文件名为 `core/tool_registry.py`（71,569 B，草案原文过时）。
- 两份草案**原始目标里**的「独立导出文件」与「全引擎自动注册」确实未被任何任务书点名
  （`_runtime_cache/handoffs/CODEBUDDY_BACKLOG.md` 的 A/B/C/D 批次里都没有）⇒ 若要推进，需先立项。
