# 2026-10-05 分档路由**从未生效** —— 「验证/计划用大模型」是空声明

- **原始位置**：`src/vulnclaw/ai/v100/provider_balancer.py:40-85`（硬编码 provider 池）、
  `:199`（`_providers_for_codes`）、`:210`（`get_client_for_tier`）；
  配置侧 `src/vulnclaw/config/settings.py:306-307`（`TIER_CHEAP_CODES` / `TIER_EXPENSIVE_CODES`）
- **结论（半句"为什么"）**：provider 池是**硬编码**的"一个 provider 一个模型"
  （`glm-4-flash` / `qwen-plus-2025-07-28` / `nvidia/nemotron-...:free`），
  而档位码经 `AI_MODEL_ALIASES` 解析出 `glm-4-flash` / `qwen3.7-flash` / **`glm-4.7`**
  ⇒ **贵档匹配恒为空** ⇒ `get_client_for_tier('expensive')` 走"无匹配供应商 → 回退全量池"，
  而**池里根本没有 `glm-4.7`** ⇒ 「验证/计划用大模型」这一声明**从未生效过**（铁律 15）。

## 现象（实测，非推断）

```
档位 cheap      codes=['1','2']  ->  匹配 ['zhipu']        ✅
档位 expensive  codes=['4','5']  ->  匹配 []               ❌ 空
                                     -> 回退全量池
池中模型: ['glm-4-flash', 'qwen-plus-2025-07-28', 'nvidia/nemotron-3-super-120b-a12b:free']
```

**账本佐证**（`_runtime_cache/metrics/usage.jsonl`，534 次调用）：
`glm-4-flash` 369 次 / `glm-4.7` **仅 6 次**。

⇒ **判断"真漏洞 vs 误报"这个最需要判断力的环节，一直在便宜模型上跑。**
这是"能力一般"的直接可测原因。

## 根因

**数据模型表达力不足**：`self.providers` 每个条目只有**一个** `model` 字段，
于是"同一家 provider 的便宜档与贵档"**无法同时存在**。

叠加两个放大因素：
1. 池是**硬编码**的，与 `.env` 的 `AI_MODELS` / `AI_MODEL_ALIASES` **完全脱节**
   （硬编码内容还是 siliconflow 下线时代的产物）；
2. 匹配失败是 **`logger.debug` 级静默回退** ⇒ 这个断线**潜伏了很久没人发现**。

## 反例 / 不这么做会怎样

- **只把 `glm-4.7` 补进硬编码池**：治标。下次换模型（如 `glm-5.3`）同一处再断——
  病根是"配置与硬编码各存一份"。
- **把"回退全量池"改成直接抛错**：过度反应，档位路由是**优化而非必需**，
  匹配失败不该让扫描挂掉；正确做法是**回退但响亮告警**。
- **改 `TIER_EXPENSIVE_CODES` 去迁就硬编码池**：那是让配置去适配 bug。

## 修法

1. **池按已启用模型增量扩展**（`_expand_enabled_models`）：
   遍历 `settings.ai_models`，经 `ai_model_aliases` 解析为模型名，
   用 `_provider_key_for_model`（① 已有条目精确匹配 → ② 前缀提示
   `glm*`→zhipu / `qwen*`→aliyun → ③ 含 `/` 的第三方命名 → openrouter）判定归属，
   新增 **`"<provider>::<model>"`** 条目并各自持有独立 client。
   **原 3 个 key 原样保留**（向后兼容）。
2. **判定不出归属时告警**（不静默跳过）。
3. **匹配为空时从 `logger.debug` 改为 `logger.warning`**，并带出档位、码、池中模型
   —— 这条断线必须一眼可见。

修后实测：

```
providers: ..., 'aliyun::qwen3.7-flash'(qwen3.7-flash), 'zhipu::glm-4.7'(glm-4.7)
档位 cheap     -> ['zhipu', 'aliyun::qwen3.7-flash']
档位 expensive -> ['zhipu::glm-4.7']        ← 强模型终于进路由
```

## 为什么这样修（而不是别的写法）

- **增量而非重写**：`self.providers` 的 key 被 `get_client` / `_record_*` /
  `get_stats` 等多处使用，重写 keying 风险远大于收益；新增 `provider::model` 语义清晰。
- **归属判定不猜**：三种判据都失败就告警并跳过，**绝不把模型塞给错误的厂商接口**
  （那是 `2026-09-27-model-provider-routing.md` 已经踩过的坑）。

## 守卫（两条，成对）

- `test_tier_codes_resolve_to_real_providers` —— 每个档位的码必须匹配到 provider
  （即"档位语义不得丢失"）；
- `test_every_enabled_model_is_in_provider_pool` —— **更强**：在"配置启用"与
  "路由可见"之间建等式，任一边新增模型而另一边没跟上就红。

变异验证 **3/3 KILLED**：关掉扩展 / 去掉 `glm` 前缀提示 / 让匹配恒空
（最后一条正是**复现原缺陷**），守卫全部变红。

## 与既有档案的关系（不是重报）

`2026-09-27-model-provider-routing.md` 记的是**另一个缺陷**：
`core.py::_resolve_provider_for_models` **只取第一个 provider**（模型被送到错误厂商），已修。
本条是 `provider_balancer` 的**池与配置脱节**，两者函数不同、机制不同、影响面不同。
