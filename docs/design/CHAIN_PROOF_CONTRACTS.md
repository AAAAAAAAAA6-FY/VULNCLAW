# 攻击链判据契约（CHAIN PROOF CONTRACTS）

> 文档类型：设计文档（docs/design/）
> 编写日期：2026-10-27
> 范围：实测缺陷取证 + 与 gpt-6-astra 的三轮设计讨论 + 已落地的实现（非提案）。
> 实现：`src/vulnclaw/core/chain_proof.py`
> 守卫：`tests/test_chain_proof.py`（54 例）、`tests/test_chain_no_dead_branch.py`（28 例）

---

## ① 结论先行

攻击链此前有 **两处恒真判据**，把普通页面报成高危漏洞。它们不是"判据偏松"，
而是**判据与命题不对应** —— 用"URL 返回了 200"去证明"文件被服务端执行"。

| 缺陷 | 实测规模 | 根因 | 现状 |
|---|---|---|---|
| `_chain_upload` 谓词恒真 | 91 份真实报告里 **31 条** High 误报 | `bool(text) and (not ctype or "text/html" in ctype or "text/plain" in ctype)` 只排除空 body | 已重建为分层命题 |
| `_chain_ssrf` 判据错位 | **2 条**（payload 是我们自己的 OOB 端口） | 私网正则无法区分"目标内网服务"与"本进程 OOB 监听器"；`-NOAUTH` 命中 `^[+\-$*:]` 被判"未授权" | 已重建 + 端点身份表 |

**Astra 的原话**（Q1）：

> "只观测一次 GET 得到 200，上传产物被服务端执行这一命题根本不可证。"
> "把本地 OOB 监听端口直接当成'内网目标'，属于判据错误。"
> "`-NOAUTH` 恰好说明要求认证，不能报未授权。"

---

## ② 实测取证（不是推测）

### 2.1 上传判据的 RED 对照

旧谓词喂 6 个场景：

| 场景 | body | Content-Type | 旧判定 |
|---|---|---|---|
| 普通首页 | `<html><body>hello</body></html>` | text/html; charset=utf-8 | **True（可执行）** |
| 404 页 | `<html>not found</html>` | text/html | **True（可执行）** |
| 无 Content-Type | `anything` | （空） | **True（可执行）** |
| 纯文本 | `plain` | text/plain | **True（可执行）** |
| 疑似 shell 输出 | `uid=33(www-data)` | text/html | **True（可执行）** |
| 空 body | `` | image/png | False |

**唯一为 False 的是空 body** ⇒ 该谓词只排除空响应体，不区分任何上传产物。

### 2.2 SSRF 判据的错位

2 条真实产出的 finding：

- `payload = http://127.0.0.1:62314/sr429418/`（本轮进程的 OOB 监听端口）
- `evidence = "SSRF 通过 url 参数访问内网 http://127.0.0.1:62314/sr429418/，状态 200"`

即：扫到的是**我们自己的回调接收器**，却被命名为"内网探测"并按 High 输出。

### 2.3 报告可信度口径

单份样本报告（196 findings）：

| verdict | 条数 |
|---|---|
| `pending_review` | **172** |
| `suspicious` | 20 |
| `confirm` | **4** |

`verified=True` 仅 **5** 条；`chain_of` 非空 **0** 条。

---

## ③ 判据重建：按命题分层

核心不变量：**每条命题必须有它自己的观测，禁止用弱层证据支持强层命题。**

### 3.1 上传（`assess_upload_artifact`）

| 层 | 命题 | 必需观测 | 漏洞含义 |
|---|---|---|---|
| 0 | `url_responds_nonempty_200` | 实际状态码 + body 非空 | **无**（纯观测） |
| 1 | `uploaded_artifact_retrievable` | 上传回执绑定该 URL **且** 取回内容哈希 == 本次上传内容哈希 | 可能 |
| 2 | `uploaded_code_executed` | 产物绑定 + **上传后生成**的随机挑战被算出 + 排除静态回显 | 是（RCE） |

关键拒绝分支：

- 取回内容哈希与上传内容**不一致** ⇒ `disproven`（该 URL 未承载本次产物），不是"疑似"；
- 挑战是**上传前**生成的 ⇒ 可能预埋，不算执行证据；
- 期望值**原样出现在响应体** ⇒ 服务端只是回显，没有执行。

> 当前 `file_upload` 引擎只产出「端点发现」（Info），**不提供上传回执**，
> 因此第 1/2 层在本路径下不可达 —— 如实记为 `inconclusive`。
> 这正是旧实现 31 条误报的来源：它用第 0 层观测去声称第 2 层的结论。

### 3.2 SSRF（`assess_ssrf`）

| 层 | 命题 | 必需观测 |
|---|---|---|
| 1 | `server_side_callback_observed` | 本次输入携带唯一关联标记；可信接收端记录到对应请求；能排除扫描器直连/浏览器访问 |
| 2 | `internal_service_reached` | 上述因果成立 **且** 目的地内网属性被可信证据绑定 |
| 3 | `internal_redis_unauthenticated` | 经 SSRF 通道完成有效 RESP 协议交互 + 无预先认证下观察到明确允许的操作结果 |

关键拒绝分支：

- 目的地是本进程/历史进程的 OOB 监听器 ⇒ **只**证明服务端出站，
  **绝不**授予内网可达或 Redis 未授权；
- `callback_source` 为 `scanner`/`self`/`relay`/`browser` ⇒ `disproven`；
- Redis 返回 `-NOAUTH`/`-WRONGPASS` ⇒ `disproven`（**要求认证** ≠ 未授权）；
- evidence 文本里的私网地址只是**候选**，不是目的地身份。

### 3.3 端点身份表（跨进程）

`selfhost_authorities()` 只看**本进程**监听器。判据层可能在别的进程跑
（报告后处理 / 独立复核 / 离线重算），此时会把自己的 OOB 端口误判成内网服务。
故新增 `oob_channel.register_scanner_own_endpoint()`，把真实监听成功的
authority 持久化到 `_runtime_cache/audit/scanner_own_endpoints.jsonl`。

安全约束：**只登记本进程真实监听成功的端口**，不接受调用方凭空传入的地址 ——
否则这张表会变成"想排除谁就排除谁"的后门。

---

## ④ 证据强度三档

| 档位 | 机械判据 | 不满足时 |
|---|---|---|
| `executed_reproducible` | ≥2 次**独立**完整见证 `W`（新 run_id、新挑战、重建产物） | 只有 1 次 ⇒ 降为 `executed_once` |
| `executed_once` | ≥1 次完整见证 `W` | 没有完整 `W` ⇒ 降为 `static_only` |
| `static_only` | 零次 `W`（含静态推断、部分执行、只有请求记录、边未证实） | 用 `claim_status` + `reason_codes` 标明具体原因 |

**完整见证 `W` 的定义**（五条全满足才算一次）：

1. 所有必需步骤在同一次链执行中完成，各自 `support == pass`；
2. 所有必需边的绑定谓词通过（后步确实消费了前步的产物/权限）；
3. 终点效果谓词通过，且随机挑战、阴性对照、目标身份校验全部通过；
4. 原始证据可读取、哈希一致、来源属受信采集器；
5. 无未满足前置、缺失观察或矛盾证据。

### 整链降级（`aggregate_chain_strength`）

整链档位 = 必需步骤与必需边的**最低**强度，**且必须存在完整执行见证** ——
不能拼接不同执行中的成功片段。

| 情况 | 整链档位 | reason_code |
|---|---|---|
| 任一必需步骤未 proven | `static_only` | `REQUIRED_STEP_UNPROVEN` |
| 各步 proven 但 run_id 不一致/缺失 | `static_only` | `NO_COMPLETE_WITNESS` |
| 同一执行，1 次见证 | `executed_once` | — |
| 同一执行，≥2 次见证 | `executed_reproducible` | — |

---

## ⑤ 死分支守卫（本仓库的历史病）

实测到 2 例"写得很好、测试全绿、生产零调用"：

1. **`ai/orchestration/correlate.py::correlate_findings`** —— AI 语义关联层，300+ 行，
   自带 `tests/test_correlate.py`（6 例全绿），但 `src/` 内除自身 `__all__` 与
   `def` 外**零引用**。已于 2026-10-27 接线到 orchestrator 的 `chain_router` 阶段。
2. **`planning/chain_verifier.execute_chain`** —— 真执行通路，只被
   `planning/__init__.py` 再导出，无生产调用。**已知未接线**（见白名单理由）。

### 为什么单元测试发现不了

单元测试直接 import 并调用目标函数，**恰好绕过了"生产入口是否接线"这个唯一
重要的问题**。Astra 的原话：

> "禁止以直接调用 `_chain_upload` 等单元测试替代这项守卫。"

### 守卫口径（`tests/test_chain_no_dead_branch.py`）

- 只认 `src/` 下的引用（`tests/` 引用不算 —— 那正是漏检来源）；
- 排除 `__all__` 条目、`def`/`class` 定义行、注释行、**docstring 行**；
- 同模块内的**字符串派发表**引用算接线（`getattr(self, _CHAIN_EXECUTORS[goal])`
  靠它解析），误排除会假红；
- 排除 orchestrator **自身类里定义**的方法（它们不走 `bind_phase_methods`）；
- 内部辅助函数（`parse_chains`/`build_chain_finding`）不得被模块外直接调用，
  避免长出平行通路。

### 接线口径（保守，与 chain_planner 同一纪律）

`correlate` 产出的是**语义聚合的推理陈述**（`verdict="likely"` + `chain_of` 溯源），
**不是执行证据**。因此：

- **绝不** `_add_finding` 计入已验证漏洞；
- 走统一待复核台账 `reason="ai_correlate_likely"`（已在 `pending_review.REASONS` 登记）；
- 由验证层/人工确认后再升级。

---

## ⑥ 已落地的守卫与 RED 对照

| 守卫 | 断言 | RED 对照结果 |
|---|---|---|
| 上传判据非恒真 | 6 场景（含普通首页/404/无ctype/纯文本）无回执时**全部** `!= proven` | 注入旧谓词 ⇒ **9 例失败** |
| Redis 语义 | `-NOAUTH`/`-WRONGPASS` ⇒ `disproven`；`+OK`/RESP bulk/关键词 ⇒ 不证明 | 注入首字符猜测 ⇒ **9 例失败** |
| 自家 OOB 非内网 | 登记端口 ⇒ 连探测都不发，且只给 `server_side_callback_observed` | 移除排除分支 ⇒ 失败 |
| 死分支可达性 | 每个链入口符号必须有活调用点或写明理由的白名单 | 完全切断 correlate ⇒ 失败 |
| 产线方法绑定 | orchestrator 调用的 `_run_*` 必须在 phases `__all__` 或自身类中 | 从 `__all__` 移除 ⇒ **2 例失败** |

---

## ⑦ 已补充完成（2026-10-28）

### 7.1 `plan_chains` 纳入 `CHAIN_CAPABILITIES`（第 2 例死分支的结构根因）

**实测缺陷**：`build_capabilities` 只从 IR endpoints / IR transitions / findings
构建，**从不合并** `CHAIN_CAPABILITIES`；那 4 条 `chain:*` 能力**只**在
`_step_pool()` 里被 `parse_chain_paths` 合并 ⇒ **后向搜索规划器完全看不见它们**。

后果：`run_chain_planner_line` 规划出的链里**永远不会出现任何 `chain:*` 步骤**，
只能拼出"访问某端点"这类与攻击链无关的序列 —— 即 astra 说的
"跑得通但产出与链无关"。

**修复**：`build_capabilities(..., include_chain_capabilities=True)`（默认 True，
并入顺序在 `extra` 之前 ⇒ 调用方仍可覆盖同名 id）。

**RED 对照**（同一输入）：

| | 可行链 | 步骤 |
|---|---|---|
| 旧（不并入） | `feasible=False` | `blocked=无从获得的目标事实: access:internal_service` |
| 新（并入） | `feasible=True` | `chain:ssrf_reach_intranet → chain:ssrf_internal_access` |

### 7.2 `execute_chain` 真执行通路接线

**实测缺陷**：`chain_verifier.execute_chain` 零生产调用点（只被
`planning/__init__.py` 再导出）⇒ 真执行通路从未跑过。

**修复**（`planning/line.py`）：闭合链之后按 `settings.chain_planner_allow_real`
决定是否真执行；执行产出**必须**经 `core/chain_proof` 聚合裁决。

**三重闸**（缺一不可）：

1. 链 pre/post 闭合（`verify_chain`）
2. `CHAIN_PLANNER_ALLOW_REAL`（**默认 False** ⇒ 行为与接线前逐字一致）
3. `danger_guard.require_approval("exploit_chain")`（默认 deny，需 `--dangerous`；
   合规模式硬上限一律拒绝）

**核心不变量**：**执行过 ≠ 证明成立**。只有整链 `proven`（各步同一次执行、
有完整见证）才配谈入报告；未 proven 一律走待复核台账。

**fail-closed 验证**（`_runtime_cache/_exec_wiring.txt`）：

| 场景 | 结果 |
|---|---|
| 中间步无执行器 | `executed=False, reason=no_executor_for_step`（**不假装成功**） |
| 未执行 | `static_only / inconclusive / NOT_EXECUTED` ⇒ **不入报告** |
| 全步成功且同 run_id | `executed_once / proven` |
| 单步报错 | `!= proven`，该步进 `failed_steps` |

**执行器注册表**（`_registered_step_executors`）当前只有 2 条末步：
`chain:ssrf_internal_access`、`chain:upload_exec_impact`。
**中间步刻意没有执行器** —— 它们的效果目前无法被独立观测证明。
给中间步随便挂一个"发个请求就算成功"的执行器，会让整条链看起来 proven
而实际什么都没证明。缺执行器 ⇒ 该步记 `not_run` ⇒ 整链
按 `REQUIRED_STEP_UNPROVEN` 降级为 `static_only` ⇒ **不入报告**。

## ⑧ 上传执行探针已实现（2026-10-28）

此前判为"能力缺口"的那一块已补上：`src/vulnclaw/core/upload_probe.py`。

| 组件 | 作用 |
|---|---|
| `build_multipart()` | 用 `aiohttp.FormData`（手拼 boundary 会在非 ASCII 出错；CL/boundary 不一致会让目标 400，被误读成"端点不存在"） |
| `run_upload_probe()` | 真实 multipart → 定位产物 URL → 取回，返回**观测**（不产 verdict） |
| `chain_proof.build_upload_probe()` | 探针内容**不含答案**（含答案则原样回显即可骗过执行判定） |
| `chain_proof.extract_artifact_url()` | 相对路径拼 **origin** |

**三条铁律**（模块 docstring 已写明）：
1. 主动动作必须显式放行（`danger_guard.require_approval("upload_probe")`）
2. 挑战必须**上传后**确定（预埋固定输出会被回显骗过）
3. 拿不到就说不确定（解析不回 URL / 内容不匹配 ⇒ `inconclusive`）

**明确不做**：不生成语言特化 payload（猜错语言会让探针必然失败，
且会让"没执行"被误读成"不存在漏洞"）；不做 WAF 绕过/编码变形。

### 真实端到端验证（本地靶场实测）

```
uploaded: True,  upload_status: 200
artifact_url: http://127.0.0.1:8090/uploads/test.txt
fetched: True,   fetch_status: 200
=> 判据：disproven（取回内容哈希 != 上传内容 ⇒ 该 URL 未承载本次产物）
```

靶场是**假上传**（回固定文案、取回的是上传表单页），判据层准确识别 —
**没有假装成功**，这正是 fail-closed 的正确行为。

### 实测抓到并修掉一个自己写的 bug

`artifact_url` 曾拼成 `http://h:8080/upload/uploads/test.txt`（把完整
`base_url` 当 base）⇒ 多一层 `/upload` ⇒ 取回的是表单页。
**这会让"路径拼错"伪装成"产物取不回"** —— 工程 bug 被误报成安全结论。
改用 **origin** 拼接后正确，守卫
`test_relative_path_uses_origin_not_full_path` 钉住。

## ⑧之二、两套口径的映射层（`core/evidence_scale.py`，2026-10-28）

仓库有**两套**描述可信度的口径，此前各写各的：

| 口径 | 模块 | 维度 | 取值 |
|---|---|---|---|
| 检测等级 | `finding_schema` | 正向累积，只升不降 | `candidate/suspected/verified/reproduced/oob_confirmed` + 5 个治理态 |
| 证据强度+裁决 | `chain_proof` | 可正可负 | `executed_reproducible/executed_once/static_only`；`proven/disproven/inconclusive` |

**它们不是替代关系而是互补**：前者答"检测到哪一级"，后者答"命题是否被证明"。

### 为什么不合并成一套

astra Q3 要求"strength 与 claim_status 必须分开"——
`static_only` 不能把"未执行""执行受阻""验证失败"混成一种状态。
而 `finding_schema` 的 10 态里**没有"自动否证"维度**
（`false_positive` 是**人工治理态**，不是机器判定的否证）。
强行合并会丢掉"被证伪"这一档 —— 而"能证否"正是判据层的核心价值。

⇒ 做法：**保留两套 + 建映射表 + 守卫钉住一致性**，不制造一个大枚举。

### 映射规则（单向、单值）

| 证据强度 | 允许达到的**最高**检测等级 |
|---|---|
| `executed_reproducible` | `reproduced` |
| `executed_once` | `verified` |
| `static_only` | `suspected` |
| （未知） | `candidate`（最保守） |

为什么不给到 `oob_confirmed`：那是"带外回调实锤"这条**独立**通道的事，
判据强度只能给上界，不能替代别的通道。

| 裁决 | 天花板 | 需人工治理 |
|---|---|---|
| `proven` | 不额外封顶 | 否 |
| `inconclusive` | `suspected` | 否 |
| `disproven` | — | **是**（`finding_schema` 无自动否证态） |

### 一致性账已接线

`report_generator.build_evidence_scale_ledger()` 写进
`report_data["evidence_scale_ledger"]`（与 `dual_ledger`/`scope_ledger`
同一治理纪律：**真的写进报告**，不做"声明≠接线"）。

账本**只读**：只让矛盾可见，**不改写 `status`**
（`disproven` 必须走人工治理流程）。

**不误报的两条**（守卫已钉）：
- 治理态（`accepted/closed/false_positive/fixed/reopened`）**不参与**高低比较；
- 缺 `chain_proof` 信息 ⇒ 跳过检查，不把"没数据"当"违规"。

守卫 `tests/test_evidence_scale.py`（40 项）。
RED：破坏单调性 + 去掉治理豁免 ⇒ **7 项失败**。

## ⑨ 未做（如实记录）

1. **中间步执行器**未实现 —— 真执行通路已接线，但中间步无可执行动作，
   故当前开启 `CHAIN_PLANNER_ALLOW_REAL` 也不会有链被 proved（fail-closed 生效）。
   原因是**能力缺口**：中间步（如 `chain:ssrf_reach_intranet`）的效果
   目前无法被独立观测证明，随便挂一个"发请求就算成功"的执行器
   会让整条链看起来 proved 而实际什么都没证明。
2. **EvidenceLedger 持久化**未建 —— Astra Q2 建议的唯一事实源。
   当前 `chain_proof` 是**纯函数判据层**；假设侧已有 append-only 事件流
   （`core/hypothesis.py`），但 `chain_proof` 的观测尚未汇入同一份台账。
3. ~~`chain_proof` 与 `finding_schema` 两套口径未统一~~ —— **已建映射层**
   （`core/evidence_scale.py`，2026-10-28）。见下节。
4. **`HypothesisLedger` 已建但影子默认关闭** —— 见
   `HOLMES_HYPOTHESIS_LEDGER.md`（不再是"本体未建"）。
