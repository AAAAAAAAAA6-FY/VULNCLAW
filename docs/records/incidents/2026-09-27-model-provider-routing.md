# 2026-09-27 多厂商模型配置形同虚设（只取第一个 provider）

- **原始位置**：`src/vulnclaw/ai/core.py:934`（`_resolve_provider_for_models`）
- **结论（半句"为什么"）**：旧实现只取 `AI_MODEL_CONFIGS` 的**第一个** provider ⇒ aliyun / openrouter 的模型全被送到智谱接口 ⇒ **必然失败**，多厂商配置写在配置里却从不生效。

## 现象

配置了多家厂商（智谱 / 阿里 / siliconflow / OpenRouter）的模型，但**只有第一个 provider 的模型能跑通**；
换用其它厂商模型时请求仍然打到第一个 provider 的 `api_base`。

## 根因

`_resolve_provider_for_models` 未按模型名判定归属，而是**顺序取配置里的第一项**：

```python
# 原实现（示意）
first = list(configs.items())[0]
return first            # 不管请求的是什么模型
```

`AI_MODEL_CONFIGS` 是 dict，配置顺序决定一切 ⇒ 模型名与厂商**完全解耦**，配置形同装饰。

## 反例 / 不这么做会怎样

- 用"任一匹配"（列表里任一模型命中就用该厂商）解析：混合列表（如 `["qwen-plus", "glm-4"]`）会把
  qwen 模型误送到 OpenRouter 接口 —— 一个 `LLMClient` 只能对应**一个**厂商接口，
  混合列表必须按**主模型**判定，不能按"任一匹配"。
- 只按名称前缀、不处理 OpenRouter：形如 `nvidia/xxx:free` 的模型名不含任何已知前缀 ⇒ 落到"无法判定"。

## 修法

判定顺序（返回 `(provider_key, api_base, api_key)`，无法判定返回 `(None, "", "")`）：

1. **OpenRouter**：模型名含 `/`（`vendor/model` 形态）或带 `:free` 后缀；
2. **名称前缀**（`_MODEL_PROVIDER_HINTS`）：`glm` → 智谱、`qwen` → 阿里云、`deepseek` → siliconflow；
3. 都不中 ⇒ 返回空，交由上层既有降级逻辑处理。

且只按**主模型（列表第一个）**判定。

## 为什么这样修

- 前缀表是**显式可维护**的：新增厂商只需往 `_MODEL_PROVIDER_HINTS` 加一行，不需要改判定逻辑。
- OpenRouter 优先于前缀匹配：OpenRouter 的模型名自带 `vendor/` 形态，是最强的归属信号；
  若先跑前缀匹配，`meta-llama/...` 这类名字可能误中某个前缀。
- 只看主模型是**接口约束**倒推的正确选择，不是为了省事。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/core.py:934`：

```python
    """按请求的模型名判定应使用 AI_MODEL_CONFIGS 里的哪个 provider。

    背景（2026-09-27 修复）：旧实现只取 `AI_MODEL_CONFIGS` 的**第一个** provider，
    于是 aliyun / openrouter 的模型全被送到智谱接口 ⇒ 必然失败（多厂商配置形同虚设）。

    判定顺序：OpenRouter（vendor/model 形式或 :free 后缀）→ 名称前缀（glm/qwen/deepseek）。
    返回 (provider_key, api_base, api_key)；无法判定时返回 (None, "", "")。
    """
```
