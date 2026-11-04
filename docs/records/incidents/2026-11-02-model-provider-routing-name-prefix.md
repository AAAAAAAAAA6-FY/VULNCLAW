# 事故档案：模型路由只看名称前缀 ⇒ 阿里代售的 deepseek/glm/kimi 全部错路由

- **日期**：2026-11-02
- **发现方式**：接入阿里 dashscope 的 10 个模型时，端到端验证暴露
- **影响范围**：`_get_model_provider()` 的全部调用路径（`_call_model_once` 取 base_url/api_key、
  `ai/v100/orchestrator.py`、`cost_router.py` 等）
- **状态**：已修（配置清单优先 + 名称兜底）

---

## 1. 症状

阿里 dashscope 平台上**同时托管第三方模型**（代售）：`deepseek-v4.1-flash`、`glm-5.3`、
`glm-5.3-prime`、`kimi-k3` 都在阿里这边可用。把这些模型配进 `AI_MODELS` 后：

| 模型 | 旧行为（按名称路由） | 后果 |
|---|---|---|
| `deepseek-v4.1-flash` | `deepseek` → `siliconflow` | 该 provider **无配置** ⇒ 回落到 `e3s8.com` ⇒ `Cannot connect to host e3s8.com:443` |
| `glm-5.3-prime` | `glm` → `zhipu` | 智谱没有这个模型 ⇒ `HTTP400 code=1211 "模型不存在，请检查模型代码。"` |
| `kimi-k3` | 无规则 → 兜底 `zhipu` | 智谱没有 ⇒ 失败 |

**共同特征：错误信息只说「模型不存在 / 连不上」，完全看不出是路由错了。**
这是「声明≠接线」的变体 —— 配置里明明写了 base_url，代码却因为名称前缀把请求送去别处。

## 2. 根因

`src/vulnclaw/ai/core.py::_get_model_provider()` 旧实现是**纯名称前缀匹配**：

```python
if "glm" in mn or "zhipu" in mn:   return "zhipu"
if "qwen" in mn or "tongyi" in mn: return "aliyun"
if "deepseek" in mn:               return "siliconflow"
return "zhipu"                      # 未知一律归 zhipu
```

前提假设是「一个模型名只属于一个厂商」。**这在代售平台上不成立**：
同一个 `deepseek-*` 既能走 siliconflow、也能走阿里代售；`glm-*` 既在智谱、也在阿里。

**只看名字无法判定归属**，唯一可靠依据是「用户把它配在哪里」。

## 3. 修法（`src/vulnclaw/ai/core.py`）

### 3.1 新增 `_declared_provider_for(model_name)`

按 `AI_MODEL_CONFIGS[provider].models` 清单反查。判定顺序改为：

```
① 显式清单命中 ⇒ 归该 provider（唯一权威）
② 名称前缀兜底（保持既有行为）
③ 未知归 zhipu
```

### 3.2 一个坑：`models` 必须是 JSON **字符串**

`config/settings.py:272` 的类型是 `Dict[str, Dict[str, str]]` —— **所有 value 被强制成 str**。
所以 `.env` 里写 `"models": ["a","b"]` 会被 Pydantic 拒绝：

```
pydantic ValidationError: AI_MODEL_CONFIGS.zhipu.models
  Input should be a valid string [type=string_type, input_value=['glm-4-flash', ...]]
```

**只能用 `"models": "[\"a\", \"b\"]"`（JSON 字符串）**，所以 `_declared_provider_for`
必须把字符串解析回 list：

```python
if isinstance(declared, str):
    _s = declared.strip()
    if _s.startswith("["):
        try:
            declared = json.loads(_s)
        except Exception:
            declared = [m.strip().strip('"').strip("'") for m in _s.strip("[]").split(",") if m.strip()]
    else:
        declared = [declared]
```

**这一步漏了等于没修** —— 清单永远匹配不上，`_declared_provider_for` 恒返回 `None`，
路由退化回名称前缀。（首版实现就漏了这个，验证时 13 个模型「声明=None」全部退化。）

### 3.3 `kimi-k3` 温度适配

阿里代售的 `kimi-k3` **拒绝任意 temperature**：

```
<400> InternalError.Algo.InvalidParameter:
  Parameter 'temperature'=0.1 is not supported for kimi-k3 model.
```

若不处理，该模型 100% 400，且错误只出现在日志里 ⇒ 上层误判成 provider 故障
⇒ 可能把**健康**的 aliyun 熔断（与 2026-10-05「拒答把 provider 熔断」同型）。

修法：按模型名归一化 temperature（清单式显式声明，不做模糊猜测）：

```python
_fixed_temp_models = ("kimi-k3", "kimi/kimi-k3", "kimi-k2.5", "kimi-k2.6",
                      "kimi-k2.7-code", "kimi-k2.8-preview")
if any(mm in str(model).lower() for mm in _fixed_temp_models):
    if float(payload.get("temperature") or 0) != 1.0:
        payload["temperature"] = 1.0
```

## 4. 验证

| 项 | 结果 |
|---|---|
| 路由（13 个模型逐个） | **全部 `声明=<provider>` 命中**，无一个退化到名称兜底 |
| `deepseek-v4.1-flash` | 从 `siliconflow`（无配置）→ `aliyun` ✓ |
| `glm-5.3-prime` | 从 `zhipu`（400 模型不存在）→ `aliyun` ✓ |
| `kimi-k3` | temperature 归一化后可用 ✓ |
| 端到端真实调用（`max_tokens=64` 故意小档位） | 12/13 OK（唯一 FAIL 见下） |
| 守卫 | `test_env_selfcheck`(34) / `test_core_imports`(45) / `test_llm_cache`(41) / `test_ai_degradation_gate`(26) / `test_sprint1` 全过 |

**唯一 FAIL：`qwen-deep-search-planning`** —— 稳定返回 `content=''`（消耗 374 token，
`finish_reason='stop'`，`reasoning_content` 也为空）⇒ **该模型不适合通用调用**，
已用 `qwen-plus-2025-11-05`（非推理、实测可用）替换。

## 5. 后续：阿里 workspace 额度问题（未解决，非代码问题）

全量扫描 143 个模型后，阿里侧**全部转为 `HTTP400 Arrearage`**：

```json
{"error":{"message":"Access denied, please make sure your account is in good standing.",
 "type":"Arrearage","code":"Arrearage"}}
```

**对照实验定性**：

| 端点 | 结果 |
|---|---|
| `/models` | HTTP 200，返回 184 个模型 ⇒ **key 有效、鉴权通过** |
| `/chat/completions` | HTTP 400 Arrearage ⇒ **计费校验失败** |

⇒ **鉴权通过但计费失败** = 问题在**该 key 所属的工作空间（workspace）**，不是主账号欠费。

**关键线索**：key 前缀 `sk-ws-` ⇒ 这是 **workspace key**（子工作空间），
其额度与主账号独立计算。用户截图显示主账号有 88 个模型有免费额度，
但该 workspace 的计数器是另一套。

**已采取的措施**：`AI_MODELS` 暂时只留智谱 3 个（`glm-4-flash` / `glm-5.3-flashx` /
`glm-5.3-flash`），阿里 10 个模型的清单保留在 `AI_MODEL_CONFIGS.aliyun.models` 里，
额度恢复后加回 `AI_MODELS` 即可 —— 改动可逆、无需改代码。

**待用户处理**：去控制台确认该 `sk-ws-` key 属于哪个 workspace，以及那个 workspace 的额度
（或改用主账号级 key，不带 `ws-` 前缀）。

## 6. 教训

1. **「模型名 → provider」的映射不能只靠名称前缀**。代售平台让一个模型名可以有多个归属，
   唯一可靠依据是配置里声明的清单。**让配置说话，别让命名约定说话。**
2. **配置值的类型约束会改变你的写法**。`Dict[str, Dict[str, str]]` 逼得 `models` 只能写成
   JSON 字符串；漏了解析这一步，功能"看起来接了"其实一点没生效（本次实测：13 个全部 `声明=None`）。
3. **第三方模型的参数兼容性要逐个实测**。`kimi-k3` 不接受 `temperature=0.1` 这类约束
   不在文档显眼处，只有真调才知道；不处理会误判成 provider 故障并把它熔断。
4. **「鉴权通过 + 计费失败」要能一眼分清**。同一 key 打两个端点做对照（`/models` vs `/chat`），
   就能立刻区分「key 坏了 / 额度没了 / 权限没了」，比单看一条报错省时间。
5. **`sk-ws-` 前缀就是 workspace key 的信号**。遇到「主账号没欠费但报 Arrearage」时，
   第一件事是看 key 属于哪个 workspace，而不是怀疑代码。
