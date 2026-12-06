# G6 设计：idor_matrix confirmed 行 → ReAct deep_dive logic 模式（2026-12-06）

## 目标
让 idor_matrix（G3）双向对称确认的 horizontal_leak 行能够进入 deep_dive（ReAct 深挖），
由 agent 做漏洞利用级验证（数据回读、影响面、payload 变体），而不是只停留在矩阵台账。

## 现状坐标（勘察能力链）
- 触发判据: `deep_dive.py:193 should_trigger` — 拒绝疑似/待确认行；要求 HARD_PROOF_KEYS
  (`deep_dive.py:56-65`: exploited/auth_bypass/technical_confirmed/browser_verified/oob_confirmed/oob_success/cross_confirmed/rule_hit) 之一为真。
- 唯一调用点: `phases_verify.py:2683` — verify 通过的 CONFIRMED finding 才可 dive
  (`deep_dive_trigger_enabled` settings.py:209 默认 False)。
- 缺口 1: `_run_idor_matrix_line`（phases_taskgen.py:2010-2050）只统计 made=len(confirmed)
  并落台账，confirmed MatrixRow **从不变成 pipeline finding** ⇒ deep_dive 永远看不到它。
- 缺口 2: 无 logic 模式 backend prompt — dive 拿到 finding 后按注入/CVE 模板跑，不匹配 IDOR 语义。

## 设计（两段式，与既有契约零冲突）

### 第一段：matrix finding 落 finding 管线（G6a，无新依赖）
在 `_run_idor_matrix_line` 中，对 rec.confirmed 行构造 finding dict（schema 对齐
`biz_oracle_engines.py:211-243` diagnose 产物），关键差异：
- `technical_confirmed: True` — 双向对称命中是引擎级硬证据（A/B 双会话对称读他人资源 + 正控通过），
  满足 HARD_PROOF_KEYS，deep_dive 判据天然放行，**无需改 should_trigger**。
- `method: "idor_matrix"`、`oracle_diff: row.sig`、`identity_pair: [row.owner, 对侧]`。
- ``four_leg_verdict` 不注入——矩阵线自带双向对称判据，比四条腿更强；四腿门卫仅用于单侧线。
- 经 `self._add_finding(f)` 入正常 verify 管线 ⇒ 报告/台账/SARIF 全链路复用。
- 判据纪律：confirmed（双向对称）才进管线；candidate 单向命中仍只进 pending_review（现状保持）。

### 第二段：backend prompt 的 logic 模式（G6b）
`deep_dive.py` run_task 的任务书（task brief）按 finding.method 分流：
- `idor_matrix` / `idor_dual_session` ⇒ 附加 logic 模式指令块：
  1) 以低权身份重放读请求，确认 200+属主数据回读（截图/响应摘录）；
  2) 尝试写操作变体（若端点 write 类）验证影响升级空间；
  3) 枚举同族资源 ID（有限 5 个）确认可枚举性 ⇒ 影响 CVSS PR 向量；
  4) 输出复现步骤 + 影响叙述（H1 报告口径，英文）。
- 其余 finding 走现有模板不变。

### 开关与预算
- 复用 `deep_dive_trigger_enabled`（默认 False）+ `deep_dive_enabled`；不新增 settings 键
  （守卫防死配置纪律：新键必须被读）。
- BudgetState 现有 max_calls/max_usd 天然限流；矩阵 confirmed 行通常 0-3 条，预算内。

## 实施顺序
1. G6a（~2h）：_run_idor_matrix_line 构造 finding + _add_finding + 守卫
   （tests/test_idor_matrix_wiring.py 加 2 例：confirmed→finding 入管线带 technical_confirmed；
   candidate 不入管线）。
2. G6b（~3h）：deep_dive 任务书 method 分流 + prompt 块；守卫：任务书内容断言。

## 明确不做
- 不改 should_trigger 判据（technical_confirmed 已是合法键，放宽判据=制造预算泄漏口）。
- 不把 candidate/anon_hits 送 dive（便宜且引擎可复测，符合 trigger policy 注释的设计意图）。
- 不新增 settings 键。
