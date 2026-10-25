# 工具链策略：AI 选择性调用 / 多工具互补 / REA 借鉴（双模型讨论结论）

> 2026-10-25｜参与：gpt-6-astra（22.8s）+ claude-opus-5-5（46.6s）
> 讨论原文：_runtime_cache/tmp/toolchain_{gpt-6-astra,claude-opus-5-5}.md
> 触发问题：用户三问（AI 能否选工具 / 多工具是否加快推理 / 学 REA 对不对）

## 零、实测基线（判断的事实基础）

工具治理权威清单 `tool_directory.yaml`：**33 工具 / 20 能力**
- 多工具能力 **6 个**：endpoint_discovery(5) / sast(4) / port_scan(4) / subdomain_enum(2) / web_probe(2) / fingerprint(2)
- 单工具能力 **14 个**：java_deser_payload / web_scan / http_capture / template_scan / liveness / oob / dir_brute / secret_scan …

调度现状：`capability_dispatch.dispatch()` 唯一真实调用点，
**16 条能力链里只有 port_scan 真被调度**，其余是 YAML 里的死数据。

扫描耗时（72端点靶场/1448s）：recon组1 **599.5s(41%)** / attack 378s(26%) / verify+report 360s(25%)。

## 一、问题一：AI 能否在多个同类工具里选 1 个或多个？

### 结论：成立，但 **AI 只做「白名单内排序 + 截断」，不做开放式选择**
（两个模型独立收敛到同一判断）

**选择判据（按优先级，来自 Opus）**：
1. **目标特征匹配** —— Java 指纹命中 → 优先 ysoserial 路径；CDN 命中 → 跳过部分主动扫描
2. **耗时** —— 快工具优先
3. **增量覆盖** —— 与前序工具 TP 集合重叠度低者优先
4. **证据互补性** —— 能产出不同 evidence_shape 者优先

**必须的确定性护栏（两模型一致）**：
| 风险 | 护栏 |
|---|---|
| **幻觉性排除**（AI 错判某工具不适用 → 制造漏洞面盲区） | 白名单内选择；排除必须给**可验证理由**并落账本 |
| 不可复现 | 选择决策落 `task_events.jsonl`（detail: tool_chosen/rejected + reason + selector_version） |
| 无上限 | 单能力工具数硬上限（默认 2，可配） |

**比"AI 选工具"更优的做法（两模型都指出）**：
- **fast-fail-first 确定性规则**：`port_scan` 里 naabu 作主扫描器，仅当 naabu miss 且目标有特定特征时升级到 nmap/rustscan
- **「命中即停」只适合确认存在性**（GPT 补充），不适合覆盖类能力

**最小可行设计**（Opus 给的落点）：
在 `capability_dispatch.py` 的 `dispatch()` 里插入 `ToolSelector` 子模块，
输入 `{target_fingerprint, time_budget, capability}`，输出 `{primary, fallbacks[], skipped[]}`。
**AI 只产生 candidates 排序，最终由确定性代码按预算截断。**

## 二、问题二：更多工具能扩大消息面、加快推理吗？

### 结论：**一般不成立**（GPT 明确否掉，Opus 加了条件）

**成立的条件（Opus 量化）**：
新工具的 TP 集合与现有工具重叠度 **< 40%**（真正互补）时才成立。

**反向条件**：
同类工具输出格式不同 → 解析成本上升；噪声叠加 → 误报连锁；信息过载 → AI 判断质量下降。

**工具价值密度的可操作指标（两模型各给一个，都可用）**：
- GPT：`(新增、去重、经验证的发现) ÷ (新增墙钟秒 + 模型费用)`，分别衡量
- Opus：`unique_TP_rate = 该工具独有发现数 / (扫描耗时 × FP率)`
- **验收方式**：同一靶场 A/B，对比"加工具前后"的独有发现数与耗时

### 14 个单工具能力的补第二工具 ROI 排序

**我原来的判断（oob/dir_brute/nuclei 优先）被两模型纠正**：

| 优先级 | 能力 | 现工具 | 建议补 | 理由（Opus/GPT） |
|---|---|---|---|---|
| **P0** | secret_scan | gitleaks | **trufflehog** | 正则引擎不同，覆盖不同 secret 模式，互补性最高，且扫描本身快 |
| **P0** | dir_brute | ffuf | **feroxbuster** | ferox 自带递归+自适应过滤，ffuf 扁平快速；组合覆盖层级目录 |
| **P1** | web_scan | zap | 轻量启发式（如 Wapiti） | ZAP 全量慢，加快速前置过滤可缩减 ZAP 的输入 |
| P2 | liveness | httpx | — | htpx 已足够全面，ROI 低 |
| P2 | oob | interactsh | — | 不是当前瓶颈，ROI 低 |

## 三、问题三：学 REA 的工具集成方式对不对？

### 结论：**对，但只学「自描述元数据」，不学「自主执行权」**（两模型一致）

**可迁移**：
- `evidence_shape`（这个工具产出什么形状的证据）
- `when_to_use`（什么条件下该用它）
- `limitations`（它测不到什么）

**不可迁移**：
- 完全自主的工具链（黑盒扫描有目标范围、副作用、预算约束，不能放任 AI 自由调用）

**第一步（两模型都指向同一处）**：
在 `tool_directory.yaml` 每个工具条目补三个字段 + **副作用等级**（destructive/write/read），
然后**先对 port_scan 做影子模式验证**（AI 排序 vs 现有确定性路由，对比命中率与耗时）。

**共存方案（Opus 明确）**：
**能力级确定性路由 + 工具级 AI 辅助选择**，两层隔离：
- `capability_dispatch` 继续决定"调用哪个能力"（不变）
- 新增的 ToolSelector 只在"该能力下多个工具"时介入，且输出必须被确定性代码裁决

## 四、可落地清单（按 ROI 排序）

| # | 动作 | 落点 | 验收 |
|---|---|---|---|
| 1 | YAML 补 4 字段（evidence_shape/when_to_use/limitations/side_effect） | tool_directory.yaml | 33 个工具全覆盖；守卫断言字段非空 |
| 2 | ToolSelector 影子模式（只记录不决策） | capability_dispatch.py | 跑一轮扫描，对比 AI 排序 vs 现状，落 ledger |
| 3 | 补 2 个互补工具（trufflehog + feroxbuster） | tool_directory.yaml + 接线 | A/B 对比独有发现数 |
| 4 | 打通剩余 15 条能力链 | recon.py:1691 等 | 16/16 真被调度 |
| 5 | 选择决策落账本 | task_events.jsonl | detail 带 selector_version + reason |

## 五、两模型的关键分歧（如实记录）

| 议题 | GPT | Opus |
|---|---|---|
| 命中即停 | 只适合确认存在性 | fast-fail-first 可更广泛用 |
| 补工具优先 | web_scan 引入 Wapiti 优先 | secret_scan / dir_brute 优先 |

**裁决**：采纳 Opus 的顺序（secret_scan/dir_brute 更快、互补性更硬），
但保留 GPT 对"命中即停适用范围"的限定。
