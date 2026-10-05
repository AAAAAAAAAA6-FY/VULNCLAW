# 2026-09-17 chain / report 两阶段「有阶段、无角色」

本文件合并**同一事故**的两处注释：`ai/dispatcher.py:119`（`AGENT_ROLES`）与 `:155`（`STAGE_TO_ROLE`）。

- **原始位置**：`src/vulnclaw/ai/dispatcher.py:119`、`:155`
- **结论（半句"为什么"）**：`chain_router` / `report` 两个扫描阶段在项目里**只有"阶段"或"能力函数"**（`phases_report.py`、`chain_verifier`），`AGENT_ROLES` 里**没有对应角色** ⇒ `STAGE_TO_ROLE` 的映射**指向空**，`stage_tool_keys()` 拿不到白名单、`AgentCoordinator` 也派不出这两个专业节点，A5.6 的「阶段化工具裁剪」在这两个阶段**静默失效**。

## 现象

- `AGENT_ROLES` 只有 4 个角色（recon / analysis / exploit / verify）；
- `STAGE_TO_ROLE` 却要映射 6 个阶段，其中 `chain_router`、`report` 无角色可指。

## 根因

角色表与阶段表是**两张独立维护的表**：阶段在 `phases_*.py` 里以「阶段/能力函数」形式先落地，
角色表（窄 system prompt + 窄工具集）是后加的 A5.6 机制。两表**没有一致性校验**，
阶段新增时不会报错，只是悄悄拿不到裁剪白名单。

## 反例 / 不这么做会怎样

- 只加 `STAGE_TO_ROLE` 映射、不加角色 ⇒ `stage_tool_keys` 返回 `None`（未映射阶段=全量），
  表面"没报错"，实则该阶段**拿着全量工具集**跑，与"窄工具集降本/降噪"的设计意图相反；
- 只加角色、不接映射 ⇒ 角色永远不会被选中，等于死代码。
- **必须两处同改**（这也是本事故由两处注释共同记录的原因）。

## 修法

1. `AGENT_ROLES` 补 `chain`（链式利用 Agent）与 `report`（报告 Agent）两个角色，各带窄 prompt；
2. `STAGE_TO_ROLE` 补 `"chain_router": "chain"`、`"report": "report"` 两条映射；
3. `report` 环节**刻意不设 `tools` 键**：按现有逻辑 `role_tools = role_cfg.get("tools")`，
   `if role_tools:` 为假 ⇒ 保持全量工具集。若误配成空列表或错名字，Agent 会**拿不到任何工具**。

## 为什么这样修

- 角色 = 「窄 prompt + 窄工具集」是 A5.6 的成本/降噪手段；阶段只是调度单位。二者必须显式对齐，
  靠"阶段存在"推导不出"角色存在"。
- `report` 不设 `tools` 是利用现有「未裁剪=全量」语义，而不是新增一条特殊分支 —— 少一条分支就少一处
  未来不一致的入口。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/dispatcher.py:119`：

```python
    # 2026-09-17 补齐：原先只有 4 个角色，`chain`（链式利用）与 `report`（报告撰写）
    # 在项目里只以"阶段/能力函数"形式存在（`phases_report.py`、`chain_verifier`），
    # 没有专业 Agent 与窄 prompt。补上后 `STAGE_TO_ROLE` 的 chain_router/report 映射
    # 才有对应角色，AgentCoordinator 也能显式派生这两个专业节点。
```

`src/vulnclaw/ai/dispatcher.py:155`：

```python
    # 2026-09-17 补齐：原先只有 4 个角色，`chain`（链式利用）与 `report`（报告撰写）
    # 在项目里**只有"阶段"或"能力函数"**（`phases_report.py`、`chain_verifier`），
    # 没有对应的专业 Agent 与窄 prompt/窄工具集。两阶段映射对齐后，
    # `stage_tool_keys("chain_router")` / `("report")` 才有正确的白名单。
```
