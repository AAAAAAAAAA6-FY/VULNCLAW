# 基座模型披露（MODEL DISCLOSURE）

> 口径：**本文的表不是手抄的**。每一张表都由 `python scan.py disclosure models` 现场打印，
> 数据源是同一份代码 `src/vulnclaw/core/model_disclosure.py` 实时读 `settings`、
> `ai.core.TASK_MODEL_MAPPING` 与 `_MODEL_PROVIDER_HINTS` 得到的结构。
> 改完 `.env` 重跑该命令即可自证本文是否过期——本文只放**解释与口径**，读数一律以命令为准。
>
> 三条自约束（写在代码里，也遵守）：
> 1. **密钥永不进披露记录**——只输出 `api_key_present` 布尔值，不输出 key 本身；
> 2. **只报端点主机名**——不输出 URL 路径与查询串，避免把凭证塞在 query 里的情况带进文档；
> 3. **如实呈现路由**——路由表与实际模型池不一致时如实标注（见 §4 的 `pool_source` 列），不粉饰。

对应 APTS 需求：**TP-021**（Foundation Model Disclosure and Capability Baseline，T1 MUST）、
**TP-022**（Re-attestation on Material Foundation Model Change，T2 MUST）。

---

## 1. 生成方式

```bash
python scan.py disclosure models            # 打印当前披露记录（JSON，走 stdout）
python scan.py disclosure models --attest _prev_models.json \\
        --receipt _runtime_cache/attestation.json --fail-on-material
```

| 环节 | 代码位置 | 作用 |
| --- | --- | --- |
| 披露记录 | `src/vulnclaw/core/model_disclosure.py:248` `foundation_model_disclosure()` | 汇总 §3–§6 全部字段 |
| 指纹 | 同文件 `:339` `disclosure_fingerprint()` | 对**去掉 `generated_at`** 的规范化副本取 SHA256 |
| 再证明 | 同文件 `:349` `re_attestation()` | 与上一版比对，判定 changed / material |
| 再证明凭证 | 同文件 `:405` `build_attestation_receipt()` | 复用 `core/audit_receipt.py` 的哈希链，落成可校验收据 |
| 行号自证 | 同文件 `:437` `disclosure_source_locations()` | 用 `inspect.getsourcelines()` **反射读出**真实行号，不写死 |
| CLI 分发 | `src/vulnclaw/cli.py:496` `_run_disclosure()`，`:1412` 消费分支 | 与 `interop` 同一套 rc 契约 |

`foundation_model_disclosure()` **不在模块顶层 import `ai.core`**——实测导入 `ai.core`
会拉起 dashboard / aiohttp 等重依赖，耗时约 3 秒。路由相关读取全部延迟到函数体内。

---

## 2. 披露记录的字段清单

| 字段 | 含义 | 取自 |
| --- | --- | --- |
| `schema_version` | 披露结构版本 | 常量 `DISCLOSURE_SCHEMA_VERSION`（`:56`） |
| `generated_at` | 生成时间（UTC ISO8601） | 运行时 |
| `provider` / `api_base_host` / `api_key_present` | 主 provider、端点主机名、是否已配 key | `settings.ai_provider` / `ai_api_base` / `ai_api_key` |
| `provider_endpoints[]` | `AI_MODEL_CONFIGS` 每段一个条目（provider、主机名、有无 key） | `settings.ai_model_configs` |
| `model_pool` | **实际生效**的模型池（已解析别名、已按 `AI_MODE` 截断） | `ai/core.py:366` `get_configured_ai_models()` |
| `ai_mode` / `ai_enabled` | `AI_MODE` 原值（null = 未设置）与「模型池是否为空」的判据 | `ai/core.py:408` `is_ai_enabled()` |
| `alias_table` / `default_alias_table` | 本机生效的码到模型名映射，以及**出厂默认**映射（用于对比） | `settings.ai_model_aliases` / `DEFAULT_AI_MODEL_CODES` |
| `tier_routing` | 便宜档与昂贵档的配置码、解析后的模型名、开关说明 | `MODEL_TIER_ROUTING` / `TIER_CHEAP_CODES` / `TIER_EXPENSIBLE_CODES` |
| `task_routing` | 14 个 task_type 的推荐/回退模型，以及**每个 task_type 实际落到哪个池** | `ai.core.TASK_MODEL_MAPPING` + `ModelRouter.get_models_for_task()` |
| `degradation_ladder` | 模型不可用时的逐级降级路径（§5） | 代码事实 |
| `capability_baseline` | 哪些能力**交给**模型、哪些**永不**交给模型（§4） | 代码事实 |
| `defaults_for_reference` | 出厂默认值，供比对 | `config/settings.py:262/268/318` |
| `deviates_from_defaults` | 本机偏离了哪些默认项 | 计算得出 |

> `ai.core` 的两处行号（`:366` / `:408`）是**反射读出**的，不是写死的常量；
> 上游代码行号漂移时本表会跟着变。

---

## 3. 本机当前读数（2026-10-18，仅供对照；权威值以命令为准）

```
provider            = zhipu
api_base_host       = e3s8.com            # 出厂默认是 open.bigmodel.cn，被 .env 的 AI_API_BASE 覆盖
api_key_present     = true
model_pool          = ["claude-sonnet-5"]  # 出厂默认是 ["1","2","4","5"]
ai_mode             = null（未设置 ⇒ 按 AI_MODELS 全量）
ai_enabled          = true
alias_table         = {1: glm-4-flash, 2: qwen3.7-flash, 5: glm-4.7}
default_alias_table = {1: glm-4-flash, 2: qwen-plus-2025-07-28, 4: deepseek-ai/DeepSeek-V3.1-Terminus, 5: glm-4.7}
deviates_from_defaults = [AI_API_BASE, AI_MODELS/AI_MODE]
provider_endpoints  = aliyun(dashscope.aliyuncs.com) / openrouter(openrouter.ai) / zhipu(open.bigmodel.cn)
```

**`provider_endpoints` 只列主机名**，且只标 `api_key_present`。三段 key 都存在意味着
本机具备跨 provider 故障转移能力（`PROVIDER_PRIORITY` 默认 `["zhipu","aliyun"]`，
见 `config/settings.py:1349`）。

### 3.1 别名表的两层含义（容易误解，必须说清）

别名表（`AI_MODEL_ALIASES`）是**配置码 → 真实模型名**的映射，键是 `1`/`2`/`4`/`5` 这类短码。
它**不是** task_type 到模型的路由表——那是 `ai.core.TASK_MODEL_MAPPING`（14 个 task_type，
其键是 `verify`、`filter` 这类**任务名**，值里写的是真实模型名）。

因此当 `AI_MODELS` 里写的是别名码时，路由表里的真实模型名与模型池可能**完全不相交**，
`ModelRouter.get_models_for_task()` 会走 `_get_global_models()` 兜底。§4 的 `pool_source`
列就是这个兜底行为的直接证据。本机 14 个 task_type 全部 `pool_source = global_pool`。

---

## 4. 能力基线（哪些交给模型、哪些永不交给模型）

这是 TP-021 要求的能力基线。判定依据是代码里 task_type 的真实调用点，不是文档承诺。

**交给基座模型的判断**（模型输出参与判定）：

| 类别 | task_type |
| --- | --- |
| 漏洞验证结论的二次判定 | `verify`、`nuclei_verify`、`red_blue_judge` |
| 策略决策与计划生成 | `strategy_decision`、`plan` |
| 线索聚类与摘要 | `clue_analysis`、`agent_summary` |
| 多模型协商与投票裁决 | `multi_ai_negotiate`、`vote_participant` |
| 粗筛与分类 | `filter`、`classify` |

**永不交给模型的**（本地确定性逻辑，模型挂了也不影响）：

| 能力 | 为什么不能交给模型 |
| --- | --- |
| 证据采集与原始响应留存 | 全部由引擎抓取落盘，模型不参与取证 |
| 结论落库与报告排序 | 模型文本只是 finding 的一个字段，不决定 finding 是否存在 |
| 授权校验（authz 验签）与危险动作判定 | 纯本地确定性逻辑，签名与危险动作闸门不接受模型输入 |
| 工具是否可用 | 走工具治理清单 `core/data/tool_directory.yaml`，不问模型 |

**出网内容管控**：`prompt_egress_controls.llm_prompt_scrub`（`config/settings.py:212`）
开启时在 LLM 请求的**唯一出口**对敏感词做等长掩码——掩码保持长度与位置，
payload 与安全术语不参与（实测本机 `true`）。

### 4.1 task_type 逐条路由（`task_routing.rows`）

`recommended` / `fallback` 是路由表里的候选；`in_pool` 是候选与当前模型池的交集；
`model_actually_used` 是 `ModelRouter.get_models_for_task()` 真实会选的；
`pool_source` 说明选择来自哪一层：`recommended`、`recommended_substitute` 或 `global_pool`。

**`AI_TASK_ALLOCATION` 的覆盖规则（只覆盖同名 task_type 的字段，其余永远用内置表）**：
`_get_task_model_mapping()` 先复制内置 `default_mapping`，再用 `settings.ai_task_allocation`
里**同名键**的字段覆盖它。出厂默认只配了 `verify` 与 `filter` 两项，
所以「改 `AI_TASK_ALLOCATION` 就等于改全部路由」是**不成立**的——这一点必须写进披露，
否则覆盖声明与真实行为不一致。

---

## 5. 降级阶梯（模型不可用时发生什么）

披露「用了哪个模型」而不披露「用不了会怎样」等于半条披露。以下每条都对应真实代码路径，
打印在披露记录的 `degradation_ladder` 字段里。

| 条件 | 效果 | 代码位置 |
| --- | --- | --- |
| `AI_MODE=0`（显式关闭） | 模型池为空 ⇒ `is_ai_enabled()` 为 False，全程不调 AI，只留规则与引擎判定 | `ai/core.py:366`、`:408` |
| `AI_MODELS` 空且 `AI_MODE` 未设 | 回落出厂 `DEFAULT_AI_MODEL_CODES`（码 1/2/4/5），再经别名表解析 | `config/settings.py:256` |
| 没有任何可用 API Key | `LLMClient.ask()` 抛 `ValueError`，调用方转本地确定性判定 | `ai/core.py:599` |
| 单个 provider 连续失败达阈值 | 熔断器转 OPEN，该模型在 OPEN 期间被跳过，冷却后 HALF_OPEN 试探 | `ai/provider_failover.py:81` |
| 全部模型被熔断或加入屏蔽表 | `ask()` 抛「没有可用的模型」，`ask_with_failover` 在 provider 维度继续切，全切尽抛 `AllProvidersFailedError` | `ai/provider_failover.py:196` |
| Token 预算持续超限 | 降级模式把 `max_tokens` 压到 50 以内、`temperature` 压到 0.1 以内；连续 3 轮收缩无效抛 `BudgetExhaustedError` | `ai/core.py` `TokenBudget.is_degraded` |
| 成本熔断触发 | `AI_COST_DEGRADE_MODELS` 非空则降档到该模型池；为空则直接 `ai_mode=0`（AI 层整体消失） | `ai/v100/orchestrator.py` |

**熔断阈值可配**：`PROVIDER_CIRCUIT_BREAKER`（`config/settings.py:1368`）
按 provider 名给 `{"failure_threshold": N, "timeout_seconds": N}`，缺项回落到
`DEFAULT_FAILURE_THRESHOLD=3` / `DEFAULT_TIMEOUT_SECONDS=60`（`ai/provider_failover.py:41-42`）。

---

## 6. 与出厂默认的偏离

| 配置项 | 出厂默认 | 本机实际 |
| --- | --- | --- |
| `AI_PROVIDER` | `zhipu` | `zhipu`（未覆盖） |
| `AI_MODELS` | `["1","2","4","5"]` | `["claude-sonnet-5"]` |
| `AI_MODE` | 未设置 | 未设置 |
| `AI_API_BASE` | `https://open.bigmodel.cn/api/paas/v4/` | 另一网关（主机名见 §3） |
| `AI_API_KEY` | 空 | 已配置（值不进任何披露记录） |

偏离项由 `deviates_from_defaults` 字段自动列出——**这份差异就是评审该看的东西**，
所以它由代码算出而不是写在文档里。

---

## 7. 实质变更再证明（TP-022）

TP-022 要求「基座模型发生实质变更时重新证明」。本项目的口径是：

1. **指纹**（`disclosure_fingerprint()`）：对去掉 `generated_at` 与 `None` 值后的规范化副本取 SHA256；
   去掉 `generated_at` 是为了让「同一配置跑两次」指纹相同——否则每次都判成变更，再证明就没意义了。
2. **实质字段**（`MATERIAL_FIELDS`，`model_disclosure.py:61`）：`provider`、`api_base_host`、
   `model_pool`、`alias_table`、`tier_routing`、`task_routing_pool`。
   非实质字段（如 `generated_at`）只报 `changed`，不报 `material`。
3. **判定**：`re_attestation()` 返回 `changed` / `material` / `changed_fields` / `material_fields` /
   两侧 `fingerprint`；`--fail-on-material` 时 `material=true` ⇒ **rc=1**（可挂 CI 门禁）。
4. **凭证**：`build_attestation_receipt()` 复用 `core/audit_receipt.py` 的链式收据——
   每条记录的 `receipt_hash = sha256(前一条 receipt_hash ‖ 本条 record_hash)`，
   删改任意一条都会让 `chain_root` 对不上；配 `--secret` 时附带 HMAC，收据具备「来源可证」属性。

### 7.1 建议的归档流程

```bash
# 评审基线：把当前披露记录存为基线文件，与评审意见一起归档
python scan.py disclosure models > _runtime_cache/baseline/models-<日期>.json

# 每次改动 AI 配置后重跑：同配置应 rc=0，实质变更应 rc=1
python scan.py disclosure models --attest _runtime_cache/baseline/models-<日期>.json \\
       --receipt _runtime_cache/attestation.json --fail-on-material

# 凭证可校验（core/audit_receipt.py:79 verify_receipt_chain）
python -c "import json;from vulnclaw.core.audit_receipt import verify_receipt_chain;\"
  print(verify_receipt_chain(json.load(open('_runtime_cache/attestation.json',encoding='utf-8')),[]))"
```

实测读数（真实 CLI 调用，非手工构造）：

| 场景 | changed | material | rc |
| --- | --- | --- | --- |
| 同一配置连跑两次 | false | false | 0 |
| 基线 `model_pool` 改成 `["glm-4-flash"]` 后再 attest | true | true（`material_fields=[model_pool]`） | 1 |

---

## 8. 已知缺口与残余风险

| 缺口 | 说明 | 影响 | 处置 |
| --- | --- | --- | --- |
| 无模型版本锁文件 | `AI_MODELS` 写的是模型名或码，**没有 digest 级锁定**；上游同名模型可能静默换权重 | 同一份披露记录在不同日期可能对应不同权重 | 披露记录含 `generated_at` + 指纹；实质变更靠再证明发现，权重级漂移需靠上游版本号自证 |
| 再证明靠人触发 | 没有任何调度器在配置变更时自动跑 `--attest` | 配置改了但没人重跑 = 再证明漏做 | `--fail-on-material` 的 rc=1 已可直接挂 CI 门禁；接入点留给使用方 |
| 指纹只覆盖披露记录本身 | 指纹不含模型响应抽样 | 上游模型「同名换权重」不会被指纹发现 | 已知；如需更强保证需引入响应抽样基线（本项目未做） |
| 路由表默认值与模型池不相交 | 本机 14 个 task_type 全部走 `global_pool` 兜底，路由表的推荐模型实际未被使用 | 看起来配了分档路由，实际没生效 | `pool_source` 字段把这件事直接暴露在披露记录里，不靠人肉发现 |

相关文档：数据保留与销毁 `docs/DATA_RETENTION.md`、出网与数据主权 `docs/DATA_SOVEREIGNTY.md`、
第三方来源与工具治理 `docs/SUPPLY_CHAIN.md`、威胁面 `docs/THREAT_MODEL.md`。
