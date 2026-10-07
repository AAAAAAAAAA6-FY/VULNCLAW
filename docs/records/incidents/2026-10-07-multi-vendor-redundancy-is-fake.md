# 多厂商 LLM 冗余是「假冗余」（2026-10-07 诊断，**未修**）

> 状态：**已诊断，未修**（修复涉及选型策略，属产品决策）
> 依据：真实报告 `performance.balancer` 实测值+ 离线故障注入验证

---

## 一、实测现象

真实报告里：

```
zhipu.success           = 43
zhipu::glm-4.7.success  = 27
aliyun                  = 0     ← 完全未参与
openrouter              = 0     ← 完全未参与
qwen3.7-flash           = 0     ← 完全未参与
rate_limiter.failures   = 全 0
```

⇒ **备用厂商在生产里从未参与过一次调用。**
今天写的「vendor 级连坐」「档位路由」代码是**对的，但实战未验**。

> 🔴 **阅读前先看 §二.3 的更正（2026-10-07 实测推翻）**：
> 本文初判"跨厂商冗余不存在"**过严**。实测cheap 档**确实会跨厂商切换**
> （`zhipu` → `openrouter`）。**仍成立**的核心结论只有两条：
> ① 备用厂商属**冷备**（平时不参与，故计数为 0）；
> ② **expensive 档结构性单厂商、零冗余**。

---

## 二、根因（**两个独立原因**，都不是"主厂商一直健康"）

### 根因 1：负载均衡**平票退化**（这才是 aliyun/openrouter 恒为 0 的原因）

`provider_balancer._select_client` 按 `current_qps / weight` 最小者胜出。
但 QPS 统计窗口只有 **1 秒**，而**每次 LLM 调用耗时数秒**：

⇒ 下次选择时，历史队列**必然已清空** ⇒ 所有候选 `current_qps` **恒为 0**
⇒ `min()` 在**全平票**时**恒定返回 dict 迭代序第一个** = `zhipu`。

```
20 次真实节奏选择: {'zhipu': 20}
cheap 档候选顺序 : ['zhipu', 'aliyun', 'openrouter', 'aliyun::qwen3.7-flash', 'zhipu::glm-4.7']
min() 实际选中   : zhipu
```

⚠️ 权重归一化救不回来（分母为 0）。

⇒ **备用厂商不是"没机会切"，而是平时就拿不到流量。**

### 根因 2：`expensive` 档**结构性单厂商**

```
TIER_EXPENSIVE_CODES = ['4', '5']
别名表只有 1/2/5 ⇒ resolve_model_aliases(['4','5']) -> ['4', 'glm-4.7']
exp 档 provider keys: ['zhipu::glm-4.7'] ⇒ 可达厂商 = {zhipu}
```

⚠️ **`test_sp23_tier_router` 的 tier 内故障转移用例会通过**，
是因为它在**同一厂商的两个条目**间切换（vendor 级连坐语义），
**不是跨厂商**。⇒ 该测试**不能证明**跨厂商冗余存在。

### 🔴 2026-10-07 更正：上面这段结论**已被实测推翻**（DSH 初判有误）

> 原写"该测试不能证明跨厂商冗余存在"。**错。**
> 子代理实跑 + 我独立复现均证明 **cheap 档确实会跨厂商切换**。

独立复现（`get_client_for_tier('cheap')`，全部候选注入 3 次失败）：

```
cheap 档候选: ['zhipu', 'aliyun::qwen3.7-flash']   ← **两个不同厂商**
切换前            -> zhipu| glm-4-flash
各候选失败 3 次后  -> openrouter | nvidia/nemotron-3-super-120b-a12b:free
是否跨厂商: True
```

⚠️ 另外本轮T1-3 修复时**顺带实测到**：`cheap` 两候选全冷却后，
`:332` 的分支**确实会触发**（原先只有 `logger.debug` ⇒ 控制台不可见）：

```
⚠️ [tier-router] 档位 cheap 的供应商**全部不可用**（冷却中或未就绪），
   已回退全量池（该档位语义丢失）。候选: {
     'zhipu': {'available': False, 'cooldown_remaining': 60.0},
     'aliyun::qwen3.7-flash': {'available': False, 'cooldown_remaining': 60.0}}
```

⇒ **修正后的结论**：
- ✅ cheap 档**确实具备跨厂商冗余**（实测切换成功，且有可见告警）
- ⚠️ 但"平时不参与"这一条**仍然成立** ⇒ 它是**冷备**（故障才上场），
  不是负载分担。**这一点没有被推翻。**
- ❌ expensive 档**结构性单厂商**这一条**仍然成立**（`'4'` 解析不出来），
  ⇒ **零冗余的判断只对 expensive 档成立**，不是"全档位都假"。

---

## 三、故障注入验证（离线，零付费调用）

替换唯一会触网的 `_call_model_once`，其余走真实 `LLMClient.__init__` 装配：

| 场景 | 结果 |
|---|---|
| A. 主厂商 zhipu 全挂 | ✅ 切到 `qwen3.7-flash`(aliyun)；`calls={'glm-4-flash':1,'glm-4.7':1,'qwen3.7-flash':1}` |
| A2. 单模型挂 | ✅ 切到 aliyun，zhipu `failures=1` |
| B. `record_result(zhipu,False)` ×3 | ✅ `available=False` + 告警「智谱 连续失败 3 次，进入冷却 60s」；后续 6 次选择 **100% 落到 aliyun** |
| C. `ask_with_failover` 直调 | ✅ 序列 `['zhipu','aliyun']`，但**生产未接线** |

**告警可见**：B 路径有 `logger.warning`（厂商名/失败次数/恢复时刻）；
A 路径有 `[Failover] zhipu 失败(1/3)`。
**计数可见**：落在 `breaker.failures` 与 `balancer.get_stats()`，
正是报告 `performance.balancer` 的数据源。

---

## 四、结论：是假冗余，但要**分场景**（别一句"全是假的"盖过）

| 档位 | 判定 |
|---|---|
| **cheap**（glm-4-flash / qwen3.7-flash） | 机制**能**跨厂商切走（实测有效），但平时 100% 流量压智谱 ⇒ 属**"平时不参与、故障时才上场"的冷备**，不是负载分担 |
| **expensive**（verify / planning） | **结构性单厂商，零冗余** ⇒ 而这恰恰是**最该冗余**的一档（智谱一挂，验证/计划能力整体失效） |

⇒ 准确表述：**「多厂商冗余」只在 cheap 档、且只在故障后的 60s 冷却窗口内真实存在。**

---

## 五、结构发现：生产实际走的不是"显式切换"

| 机制 | 位置 | 是否生产使用 |
|---|---|---|
| `ProviderBalancer._select_client` | `provider_balancer.py:211` | ✅ 在用（但平票退化） |
| `CircuitBreaker`（失败 3 次 OPEN→跳过） | `core.py:764-770` `ask()` 内层 | ✅ **实际生效的**是它 |
| `ProviderFailover.ask_with_failover()` | `core.py:196` | ⛔ **生产零调用**（仅 `tests/test_sprint1.py` 用） |

⇒ 唯一**显式按厂商切换**的方法**没被接线**；
生产靠熔断器的"跳过"语义。**这是"声明≠执行"的又一例。**

---

## 六、⚠️ 未验证（本结论的最大残余风险）

1. **未做真机验证**（全程 mock，无真实 key / 无真实 5xx）。
   真实厂商错误形态（智谱 `200 + error.code` 业务错误体 **vs** HTTP 503）
   是否都落进 `_looks_like_provider_error` / `_call_model_once` 的 raise 路径
   **未验证** ⇒ **若真实错误不走 raise，`on_failure` 就不记账，
   真机上可能连熔断都触发不了。**
2. **A2 未验证熔断真被触发**：单轮注入只到 `failures=1`，
   未攒够 3 次看到 `OPEN` 跳过。`OPEN` 跳过逻辑只有 `test_sprint1.py` 覆盖。
3. **未跑真实端到端**（全部组件级注入）。
4. **根因 1 的修复未实施**（平票退化、`'4'` 别名缺失）。
   涉及是否改用轮询/加权轮询 ⇒ **属产品决策，未擅动**。
5. 未验证 `_select_client` 的「所有供应商不可用，强制恢复」分支
   在真机上会不会掩盖长期故障。

---

## 七、建议方向（待决策）

- **根因 2 优先**（改动小、风险低）：把 `'4'` 补进别名表，
  让 expensive 档至少有两个厂商可选。
- **根因 1 需产品决策**：QPS 窗口 1s→覆盖单次调用时长，
  或引入轮询/加权轮询打破平票。
- **接线 `ask_with_failover`**：让"显式切换"真正在生产路径上生效。