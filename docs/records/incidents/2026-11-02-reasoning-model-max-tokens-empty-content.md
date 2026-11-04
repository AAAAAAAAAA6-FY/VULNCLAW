# 事故档案：换用推理模型（glm-5.3-flash/flashx）会让 93 处 AI 调用点全数判空失败

- **日期**：2026-11-02
- **发现方式**：用户提供新智谱 key 并要求接入 `glm-5.3-flashx` / `glm-5.3-flash`
- **影响范围**：**93 处调用点**（`prompt_registry.py` 的 `max_tokens=10/64/128/200/300`、
  `cve_ingest.py:64`、`attack_graph.py:128`、`engines/base.py:400`、`bases/...` 等）
- **状态**：已修（解析层识别推理截断 + 外层放大重试）

---

## 1. 症状

把 `AI_MODELS` 从 `glm-4-flash` 换成推理模型（`glm-5.3-flashx` / `glm-5.3-flash`）后，
**所有用小 `max_tokens` 的调用点都会抛 `ValueError("模型返回空内容")`**，
表现成「AI 完全没反应」——既不报模型不可用，也不报限流，日志只有一句
`⚠️ 模型 X 返回空内容 (finish_reason: length)`。

## 2. 根因（实测数据）

`glm-5.3-flash` / `glm-5.3-flashx` 是**推理模型**：先输出 `reasoning_content`（思考），
再输出 `content`（正文），**两者共享同一个 `max_tokens` 预算**。

实测（智谱 `open.bigmodel.cn`，同一 prompt 只改 `max_tokens`）：

| max_tokens | glm-5.3-flash | glm-5.3-flashx | 说明 |
|---|---|---|---|
| 10 | `content=''` `finish=length` reasoning=9 | `content=''` reasoning=9 | 思考吃光 |
| 64 | `content=''` reasoning=59 | `content=''` reasoning=60 | 思考吃光 |
| 128 | `content=''` reasoning=125 | `content=''` reasoning=127 | 思考吃光 |
| 200 | `content=''` reasoning=195 | `content=''` reasoning=199 | 思考吃光 |
| 300 | `content='YES'` OK reasoning=214 | `content='YES'` OK reasoning=206 | 刚好够 |
| 500 | **`content=''`** reasoning=497 | `content='YES'` reasoning=115 | **又空了** |
| 900 | `content='YES'` reasoning=575 | `content='YES'` reasoning=252 | OK |
| 2048 | `content='YES'` reasoning=195 | `content='YES'` reasoning=231 | 稳定 |

**关键结论：思考 token 长度随机波动**（同一问题 500 档用了 497、900 档用了 575），
⇒ **不存在"给够某固定值就安全"的档位**。300 档能过、500 档反而不能过。

## 3. 旧实现的两个缺陷

`src/vulnclaw/ai/core.py`（原第 1075-1084 行）：

```python
content = data['choices'][0]['message']['content']
finish_reason = data['choices'][0].get('finish_reason', '')
if not content or not content.strip():
    logger.warning(f"⚠️ 模型 {model} 返回空内容 (finish_reason: {finish_reason})")
    raise ValueError("模型返回空内容")     # ← 与"真·空回复"混为一谈
```

① **完全不读 `reasoning_content`**，把"预算不够"判成"模型没产出"；
② **`completion_tokens` 含 `reasoning_tokens`** ⇒ 成本约是正文的 2 倍，
而预算记账直接用它 ⇒ budget 严重低估。

## 4. 修法

### 4.1 新增 `ReasoningTruncated` 异常（`ai/core.py`）

```python
class ReasoningTruncated(RuntimeError):
    """推理模型把 max_tokens 全用在思考上，content 为空、finish_reason='length'。"""
```

**为什么单独一个异常类型**：两者归因完全不同 —— 推理截断是「预算不够，放大就能拿到答案」，
真·空回复是「模型没产出」。混在一起调用方无法选择正确处置。

### 4.2 解析层识别（`_call_model_once`）

```python
_msg = _choice.get('message') or {}
content = _msg.get('content')
reasoning = _msg.get('reasoning_content') or _msg.get('reasoning') or ""
...
if (not content or not str(content).strip()) and finish_reason == 'length' \
        and str(reasoning).strip():
    raise ReasoningTruncated(...)     # 推理截断
if not content or not str(content).strip():
    raise ValueError("模型返回空内容")  # 真·空回复，语义不变
```

**边界处理**：有正文但 `finish_reason='length'` ⇒ 正常返回（截断是调用方预期内的）。

### 4.3 外层放大重试（新增 `_call_model_with_reasoning_retry`）

```python
_reasoning_retry_cap = 2048      # 实测此档稳定

async def _call_model_with_reasoning_retry(self, model, prompt, system, temperature, max_tokens, usage_site=None):
    try:
        return await self._call_model_once(...)          # 原档位
    except ReasoningTruncated as exc:
        _retry = max(int(max_tokens) * 4, self._reasoning_retry_cap)
        logger.warning(f"🔁 推理模型 {model} 思考耗尽 max_tokens={max_tokens} ⇒ 放大到 {_retry} 重试一次")
        return await self._call_model_once(..., max_tokens=_retry)
```

`ask()` 的调用点从 `_call_model_once` 改为 `_call_model_with_reasoning_retry`。

**为什么不预先放大所有调用点的 `max_tokens`**：会让 93 处调用的 token 成本无条件翻倍
（推理 token 计入 `completion_tokens`）。只在**确实被思考吃空**时才放大，成本只落在需要的点上。

**为什么不改调用点的 `max_tokens`**：调用点语义是「我要多长的答案」，不该被迫理解
「推理模型还要额外预算」；把它收敛到唯一入口，93 处不用动。

## 5. 验证

| 项 | 结果 |
|---|---|
| 解析层单测（FakeSession） | ① 小档位 + 推理截断 ⇒ 抛 `ReasoningTruncated` ✓ ② 包装层放大 64→2048 并成功 ✓ ③ 无 reasoning 的空回复仍抛 `ValueError` ✓ |
| 端到端（项目真实 `LLMClient`） | `glm-4-flash` / `glm-5.3-flashx` / `glm-5.3-flash` 三个模型**故意用 `max_tokens=64`** 全部返回 `'在线'`（靠放大重试救回） |
| 完整 `ask()` 链路（含 failover/熔断/语义缓存/拒答判定） | 通过 |
| `tests/test_env_selfcheck.py` | 34 passed |
| `tests/test_core_imports.py` | 45 passed |
| `tests/test_llm_cache.py` | 41 passed |
| `tests/test_ai_degradation_gate.py` | 26 passed |
| `tests/test_sprint1.py` | 通过（2 skipped） |

## 6. `.env` 配置变更

| 项 | 旧 | 新 | 理由 |
|---|---|---|---|
| `AI_MODELS` | `["glm-4-flash","qwen-plus"]` | `["glm-4-flash","glm-5.3-flashx","glm-5.3-flash"]` | `qwen-plus` 免费额度耗尽（HTTP403）；`glm-4-flash` 按用户要求保留在池首 |
| `TIER_EXPENSIVE_CODES` | `["glm-4-flash","qwen-plus"]` | 同 `AI_MODELS` | 档位码必须命中真实模型，否则 expensive 档语义丢失 |
| `AI_MODEL_ALIASES` | `{"1":"glm-4-flash","2":"qwen-plus","5":"qwen-plus"}` | `{"1":"glm-4-flash","2":"glm-5.3-flashx","5":"glm-5.3-flash"}` | 旧 alias 指向已死模型 |
| `AI_MODEL_CONFIGS.zhipu.api_key` | `8ac71245...`（**401 已失效**） | `631578fe...`（新 key） | 旧 key 实测身份验证失败 |

**注意**：`AI_API_KEY` / `AI_API_BASE`（`e3s8` 网关）**未改动** —— 它服务于
`REMOTE_AGENTS` 里的 claude 通道，与 zhipu 走 `AI_MODEL_CONFIGS` 是两条独立路径。

**新 key 实测可跑的模型**（同一个 key）：`glm-4-flash` ✓ `glm-4.7` ✓ `glm-5.3-flashx` ✓ `glm-5.3-flash` ✓
⇒ 「旧的 4 保持不动，用完自动换 5.3」在当前配置下成立。

## 7. 教训

1. **推理模型的 `max_tokens` 语义变了**。对非推理模型它是「答案长度上限」；
   对推理模型它是「思考 + 答案」共享预算，且思考长度**不可预测**。
   ⇒ 「给个保守的小值」在推理模型上等于**必然空回复**。
2. **`content` 为空有两种成因，必须区分**：预算耗尽（可救）vs 模型没产出（不可救）。
   混在一起会让"可修的失败"看起来像"模型坏了"。
3. **`completion_tokens` 含思考 token** ⇒ 成本约翻倍，预算记账不能直接用原始值。
4. **换模型前必须先测「最小 `max_tokens` 档位」**。这次是用旧池的
   `glm-4-flash`（无思考）对数，换 `glm-5.3` 后 93 处小档位全废。
5. **验证要覆盖真实调用链**，不能只 ping。本次用 `max_tokens=64` 打真实 `LLMClient`，
   才同时验证了「解析层识别」+「放大重试」+「配置路由」三段。
