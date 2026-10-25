# 验收报告 — 2026-10-25（lead 独立复核）

> 验收原则：**不采信对方声称，只认独立复算。** 本文每条结论都有可重跑的命令或文件锚点。

## 一、总判定

| 任务 | 声称 | 实测 | 判定 |
|---|---|---|---|
| 路 1 建账本 | ALL PASS | I1~I7 七条全 PASS，两轮真实扫描 | ✅ **达成** |
| 路 1 子项（失败即失败/预算预留） | 未声称 | `circuit_open`/`reserved` 零命中 | ❌ **未做** |
| 路 2 lab 常量外置 | 已分离开关 | 开关生效，150→129 条可控 | ✅ **达成** |
| 路 2 测试参数化 | 未声称 | `127.0.0.1:8090` 硬编码 **173 处 / 45 文件** | ❌ **未做** |
| 路 3 AI 规则沉淀 | 已接线 | `evidence_rules.py` 502 行，6 条规则，`phases_verify.py:290` 真实调用，22 测试过 | ✅ **达成** |
| 额外：工具链 | 5 项清单 | `tool_directory.yaml` +191 行，ToolSelector 影子模式，决策落账本 | ✅ **达成** |

## 二、路 1 账本：这是真货

**对账器 7 条恒等式 ALL PASS（R34 与 R35 两轮均通过）**：

```
[PASS] I1  136 == 136  (enqueued vs dispatched+dropped(派发前)+skipped(派发前))
[PASS] I2  136 == 136  (派发: dispatched vs started+dropped/skipped(派发后))
[PASS] I3  136 == 136  (任务去重: started vs 各终态，残差为负=重复终态, 正=漏终态)
[PASS] I4  178 == 178  (落地闭合: landed{178} vs included∪pending∪dropped{178}, 残差 0 凭证 0)
[PASS] I5  NO_TASK_ID 1109 全为设计协议事件（finding/verify 轨）
[PASS] I6  零未知事件
[PASS] I7  无孤儿 landed
```

**为什么这算达成**：上一轮（2026-10-24 交接时）漏斗账本残差是 **−100**（`engine_hits 1034 - report_findings 202 = 832` vs `Σdropped = 932`）。
现在 I4 残差 **0**、凭证 **0**。这是从「账本对不上」到「账本闭合」的实质跃迁。

**必须如实记录的边界**：`NO_TASK_ID` 1109 条（64.8%）覆盖 `landed/verify_pending/report_pending/report_included/dropped/verify_passed` 六种事件。
对方在记忆里写明这是**主动选择不编造 id**（finding 维度 orchestrator 未 stash），对账器 I5 将其作为「设计协议」豁免。
⇒ **「按 task_id 全链对账」这个原始目标只达成了一半**：任务轨（enqueued→finished）全链可追，finding 轨（verify→land→report）只有聚合数，无法逐条追到源任务。

## 三、路 2：实验设计严谨，但工程量只做了三分之一

### 3.1 达成的部分：单变量对照实验

| 轮次 | lab-hinted | 账本 | 检出率（独立复算） |
|---|---|---|---|
| R34 | 开（150 条） | I1~I7 ALL PASS | **TP72/FN0/100%/FP0** |
| R35 | 关（129 条） | I1~I7 ALL PASS | **TP59/FN13/81.9%/FP0** |

- 唯一变量：隐藏路径候选 150 → 129（去掉 21 条 lab 命名）
- **差值 18.1 个百分点**，与对方提交 `a2cd85a` 声称完全吻合
- 我独立复算 R34 = 100%（报告 `20261024_151543`，1,999,526 B），R35 = 81.9%（`20261024_155536`，1,757,120 B）
- 13 条 FN 全部是 lab 命名端点：`/xss-attr /sqli-blind /ssrf /xxe /idor /deser-dotnet /deser-php /deser-pickle /dom-xss /xss-filter /ssrf-blind /cmdi-blind /sqli-db2`

**这组数据的价值**：第一次量化了「靠靶场命名知识 vs 靠真实触点发现」的差距 = **18.1 个百分点**。
之前文档里的 55/72=76.4% 是**静态模拟**，这次是**真跑**。

### 3.2 未做的部分：测试参数化

- `127.0.0.1:8090` 硬编码：**173 处 / 45 个文件**（上轮交接时 291 处 / 37 文件）
- 数字反增，说明本轮新增测试没做参数化
- 这是路 2 的**核心工程量**（文档原估 291 处断言最难拆），**未动**

## 四、路 3：接线了，而且自己抓出一个缺陷

- `src/vulnclaw/core/evidence_rules.py`：**502 行 / 20,806 B**，6 条规则（xss 2 / sqli 2 / 其余 2）
- 真实调用点：`phases_verify.py:290` `from vulnclaw.core.evidence_rules import match_rules`
- 调用逻辑严谨：有 verified 规则命中→True；negate 规则→False；无匹配→**返回 None 回落旧关键词分支**（行为零变化）
- 冲突处理：正负规则同时命中时**不裁决**，记 warning 回落旧逻辑（符合「冲突显式化，不静默择一」）
- **自抓缺陷并堵住**：`_type_key` 返回空串时会跳过类型过滤，导致 `xss.dom_sink_static.v1` 误命中 headers 类 finding。已加保护「类型不可归一 ⇒ 规则库不参与判定」
- `tests/test_evidence_rules.py` **22 passed**

## 五、额外任务（工具链 5 项）

| 提交 | 内容 |
|---|---|
| `0536c39` | 工具自描述元数据 + ToolSelector 影子模式（清单 1/2） |
| `4f97d9c` | side_effect 字段接入验证门卫 + 恢复 ysoserial/zap 声明 |
| `967e50a` | 工具选择决策落账本（清单第 5 项） |
| `5d3147a` | secret_scan/dir_brute 补第二工具占位 + mitmdump 补声明（清单第 3 项） |

`tool_directory.yaml` **+191 行 / -4 行**。`capability_dispatch.py:260/301` 有 ToolSelector 影子模式（**只记录，不决策**）。

## 六、必须点出的问题

### 6.1 路 1 只做了一半
`失败即失败` 与 `预算预留` 两项**零落地**：
- `circuit_open` / `DEGRADED` / `FAILED` 在 `ai/core.py` 与 `phases_executor.py` **零命中**
- `smart_queue.py` 里 `reserved` **零命中**

这两项是路 1 的核心价值之一（让「未执行/失败/无漏洞」三态可区分）。账本只解决了「记录」，没解决「语义」。

### 6.2 报告会被归档脚本搬走，导致对账误判
`reports/` 目录里 `report_*.json` 数量为 **0**，全部在 `reports_archive.zip`（259 个）。
任何 `--no-scan` 对账都会报「未找到报告」或误用旧报告。
**这是复现坑**：对账前必须先确认报告在 `reports/` 而非归档里。

### 6.3 24 项未提交改动
含 `phases_recon.py` / `phases_taskgen.py` / `task_ledger.py` / `tool_directory.yaml` 等关键文件。
对方在提取 `_KNOWN_UNSCHEDULED_ENGINES` 与 `_ensure_all_engines_reachable` 时被切断，**工作区处于半完成状态**。

### 6.4 对方会话仍在进行中
会话记录最后一条（09:37）是「提取这段为模块级函数，并加一个行为驱动的守卫」——**任务未完，被切断**。

## 七、验收命令（可重跑）

```bash
# 1. 账本对账
venv/Scripts/python.exe -P scripts/ledger_reconcile.py --ledger _runtime_cache/ledger_r34/task_events.jsonl
venv/Scripts/python.exe -P scripts/ledger_reconcile.py --ledger _runtime_cache/ledger_r35/task_events.jsonl

# 2. 检出率对账（先把报告从 archive 取出放 reports/）
unzip -o -j _runtime_cache/reports/reports_archive.zip "report_http___127_0_0_1_8090_20261024_151543_11888053500.json" -d _runtime_cache/reports/
venv/Scripts/python.exe -P scripts/detect_regression.py --no-scan   # 应得 100%

# 3. 路 3 规则库测试
venv/Scripts/python.exe -P -m pytest tests/test_evidence_rules.py -o addopts="" -q

# 4. 全量测试
venv/Scripts/python.exe -P -m pytest tests/ -o addopts="" -q --tb=line -rfE
```
