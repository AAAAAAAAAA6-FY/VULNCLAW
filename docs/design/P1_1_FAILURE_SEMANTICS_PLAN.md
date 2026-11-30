# P1-1「失败即失败」落点定位与最小改动方案

> 状态：**设计（只读调研产物，未改任何源码/测试/脚本）**
> 基线：`git rev-parse --short HEAD` = `ceda2de`（`feat(P1-1): 工具执行三态判定 + 降级落账本`）
> 基线指纹（本文件所有行号均基于此；实施时请用「锚点文本」grep 复核，行号会随编辑漂移）：
>
> | 文件 | md5 | 行数 |
> |---|---|---|
> | `src/vulnclaw/ai/core.py` | `7298660d389a95c396a7d68304492c48` | 3205 |
> | `src/vulnclaw/ai/orchestration/phases/phases_executor.py` | `c8f5268042706d7a1cddcab5af3f4944` | 3594 |
> | `src/vulnclaw/ai/orchestration/phases/phases_verify.py` | `f96d41d8e7db518c1af9fde5c0660c16` | 3483 |
> | `src/vulnclaw/core/tool_registry.py` | `1c0aadabc48f1ae9490a3fcbe1cf7a28` | 1552 |
> | `src/vulnclaw/core/task_ledger.py` | `b474722ad55da000f541dcb4e9198479` | 113 |
> | `src/vulnclaw/ai/orchestration/orchestrator.py` | `d925c6d0feff7546f1af65317f3d537a` | 3204 |

## 0. 已核实的缺口（本轮起点）

| 核实项 | 命令 | 结果 |
|---|---|---|
| 熔断/降级无结构化状态 | `grep -n "circuit_open\|DEGRADED\|FAILED" src/vulnclaw/ai/core.py src/vulnclaw/ai/orchestration/phases/phases_executor.py` | **零命中**（退出码 0、无输出） |
| `verify_entered` 事件 | `grep -rn "verify_entered" .` | 仅 `task_ledger.py:14`（docstring）与 `scripts/ledger_reconcile.py:63`（KNOWN_EVENTS），**零 emit 点** |
| rc==0 空输出判成功 | `tool_registry.py:1076-1088` | 默认判据仍是 `return (returncode == 0), ""`，**不看输出** |
| 三态字段是否被消费 | `grep -n "outcome" src/vulnclaw/core/tool_registry.py` | 仅 `_raw_command`(:690-695) 与 `_run_passthrough`(:1195-1199) 写入；`_run_tool_impl`(:1470-1478) **不消费** |

**一句话**：账本已经能回答「丢了多少」，本轮要让它能回答「这条到底是没跑、跑了但失败、还是跑了且真的没漏洞」。

---

## 1. 落点精确定位（13 处待改 + 2 处已修参照）

分类计数：

| 类别 | 处数 | 含义 |
|---|---|---|
| **A 类：熔断/降级无结构化状态** | 5 | 「跳过了」在账本里没有形状，只能看日志 |
| **B 类：失败降级为「空」/假成功** | 5 | 异常/无产出被吞成 `None`，上层仍记 `finished` |
| **C 类：rc==0 判据** | 2（+2 已修参照） | rc==0 且零输出仍算 success |
| **D 类：降级判定入口无三态输出** | 1 | 档位只回 bool，不落任何事件 |
| **合计** | **13** | 另有 2 处（`_raw_command` / `_run_passthrough`）已落地，作为套用范本 |

---

### A 类：熔断/降级无结构化状态

#### A1. `src/vulnclaw/ai/core.py:769-775` —— 熔断跳过只 `continue`，只留一行 info 日志

当前代码（`ask()` 内层模型循环）：

```python
                if self._failover:
                    provider = self._breaker_group(model)
                    breaker = self._failover.breaker_for(provider)
                    if breaker.state == "OPEN":
                        logger.info(f"🔌 [Failover] {provider} 熔断中，跳过模型 {model}")
                        breaker_skipped.add(model)
                        continue
```

**为什么要改**：`breaker_skipped`（:757 定义）是**局部变量**，函数结束即销毁；`ask()` 是**全项目唯一的模型调用入口**（`core.py:722-724` 注释自陈），它被熔断跳过这件事，下游（引擎 / verify / 阶段汇总 / 报告）**没有任何结构化信号**可消费。日志级别是 `info`，默认配置下不可见，于是「LLM 全程熔断」这一轮的产出与「扫完没漏洞」在报告里**逐字相同**。

**改法（不改控制流）**：`continue` 原样保留；把结构化信号**带出函数**而不是落账本（`ask()` 拿不到 `task_id`，此处落账本会造无主事件 ⇒ I5 报警）：

```python
                if self._failover:
                    provider = self._breaker_group(model)
                    breaker = self._failover.breaker_for(provider)
                    if breaker.state == "OPEN":
                        logger.warning(  # info → warning：熔断跳过必须是可见事件，不是调试噪音
                            f"🔌 [Failover] {provider} 熔断中，跳过模型 {model}")
                        breaker_skipped.add(model)
                        # P1-1：把「被跳过」变成可传递的状态，供调用点归因（不改控制流）
                        self.last_skip_reason = "circuit_open"
                        self.last_skipped_models = sorted(breaker_skipped)
                        continue
```

配套：`ask()` 入口（:618 附近）先置 `self.last_skip_reason = None` / `self.last_skipped_models = []`，避免读到上一轮残留。

#### A2. `src/vulnclaw/ai/core.py:916-921` —— 全模型熔断时抛的是「无类型」RuntimeError

当前代码：

```python
        if not attempted and breaker_skipped:
            raise RuntimeError(
                f"所有模型均被熔断跳过（{sorted(breaker_skipped)}），未发起任何请求——"
                "对应 Provider 此前连续失败已达熔断阈值，请检查 API Key/网络可达性；"
                "或等待熔断超时后自动恢复（测试/纯引擎环境可设置 AI_MODE=0 或隔离故障转移状态）"
            )
```

**为什么要改**：调用点只能靠**中文子串**猜这是熔断还是真失败（`phases_executor.py:103-116` 的 `_PROVIDER_HINT_TOKENS` 就是这么干的，而且它把熔断也归进「供应商错误」）。没有稳定 token，就无法把「熔断跳过」与「失败」分开记账 —— 这正是三态分不清的**根**。

**改法**：加一个**稳定的机器 token**，文案逐字保留（`tests/test_usage_ledger.py:259-260` 断言 `"熔断" in msg` 且 `"均失败: None" not in msg`，两者都不动）：

```python
# 模块级常量（core.py 顶部，与 BudgetExhaustedError(:89) 同级）
_AI_CIRCUIT_OPEN_TOKEN = "AI_CIRCUIT_OPEN"  # P1-1：熔断跳过的稳定机器 token（供调用点归因）

        if not attempted and breaker_skipped:
            raise RuntimeError(
                f"{_AI_CIRCUIT_OPEN_TOKEN}: 所有模型均被熔断跳过（{sorted(breaker_skipped)}），未发起任何请求——"
                "对应 Provider 此前连续失败已达熔断阈值，请检查 API Key/网络可达性；"
                "或等待熔断超时后自动恢复（测试/纯引擎环境可设置 AI_MODE=0 或隔离故障转移状态）"
            )
```

#### A3. `src/vulnclaw/ai/orchestration/orchestrator.py:2380-2391` —— 熔断期的 `_ask_ai` 桩只抛裸 RuntimeError

当前代码：

```python
            async def _ai_unavailable_batch_stub(*args, **kwargs):
                logger.debug("   [AI 熔断] 批量 AI 粗判已跳过（本轮 AI 整体不可用）")
                return None

            async def _ai_unavailable_ask_stub(*args, **kwargs):
                raise RuntimeError(
                    "本轮 AI 整体不可用（全部供应商冷却中），已跳过该次 LLM 调用"
                    "（不静默降级：见日志 [AI 熔断] 与待复核台账 ai_unavailable_for_round）"
                )

            self._verify_cross_batch = _ai_unavailable_batch_stub
            self._ask_ai = _ai_unavailable_ask_stub
```

**为什么要改**：这里是「本轮 AI 整体不可用」的**唯一收口点**（`_maybe_trip_ai_unavailable_breaker`，:2260 起），但两个桩都没有机器 token：`_ai_unavailable_batch_stub` 返回 `None`（与「批量判定无结论」不可区分），`_ai_unavailable_ask_stub` 抛裸 `RuntimeError`。下游 `phases_executor.py:1463-1467` / `:1744-1749` 只能 `except Exception` 一把吞掉。

**改法**：桩里补 token（`return None` 保持 —— `_verify_cross_batch` 的 `None` 是既有契约，见 `phases_verify.py:2420-2421`）：

```python
            async def _ai_unavailable_ask_stub(*args, **kwargs):
                raise RuntimeError(
                    f"{_AI_CIRCUIT_OPEN_TOKEN}: 本轮 AI 整体不可用（全部供应商冷却中），已跳过该次 LLM 调用"
                    "（不静默降级：见日志 [AI 熔断] 与待复核台账 ai_unavailable_for_round）"
                )
```

（`_AI_CIRCUIT_OPEN_TOKEN` 从 `vulnclaw.ai.core` 导入。）

#### A4. `src/vulnclaw/ai/orchestration/phases/phases_verify.py:89-105` —— `_llm_degraded()` 只返回 bool

当前代码（:97-105）：

```python
    try:
        threshold = float(settings.verify_fallback_qps_threshold)
        rl = getattr(self, "rate_limiter", None)
        if rl is None:
            return False
        qps = float(getattr(rl, "current_qps", threshold + 1.0))
        return qps < threshold
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return False
```

**为什么要改**：`_llm_degraded()` 是**阶段降级判据的现成入口**（`docs/design/SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md:169` 明确点名 `phases_verify.py:67` 的 `_llm_degraded` 是现成判据入口），但它只回 `bool`，不回**为什么降级**（QPS 低 / 全熔断 / 预算满）。调用点 `:2183` 拿到 `True` 后只能打一条 `local_fallback` 日志，阶段汇总无从判断「本轮 verify 是 DEGRADED 还是 OK」。

**改法**：签名与返回类型**不动**（`tests/test_verify_phase_no_skip.py:133` 直接持有 `pv._llm_degraded` 引用），只加旁路只读字段：

```python
    try:
        threshold = float(settings.verify_fallback_qps_threshold)
        rl = getattr(self, "rate_limiter", None)
        if rl is None:
            return False
        qps = float(getattr(rl, "current_qps", threshold + 1.0))
        _deg = qps < threshold
        # P1-1：判据的「为什么」必须可读（不改返回值/签名）
        self._last_degrade_reason = "qps_low" if _deg else ""
        self._last_degrade_qps = qps
        return _deg
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return False
```

#### A5. `src/vulnclaw/ai/orchestration/phases/phases_verify.py:2208-2220` —— `budget_fallback` 分支**零事件**

当前代码：

```python
            elif gate is not None and not gate.consume():
                # A4.4: verify 档调用次数超预算 → 本地规则/技术验证兜底（0 LLM 成本）
                budget_exhausted = True
                logger.warning(
                    f"   [A4.4] verify 预算已满（{gate.max_calls} 次调用），"
                    f"转本地规则/技术验证: {vuln.get('type', '未知')}"
                )
                ai_result = {
                    "confirmed": False, "confidence": "low", "votes": [],
                    "verification_method": "budget_fallback",
                }
```

**为什么要改**：**同一函数内另外两个降级分支都打了账本** —— `:2204` 的 `local_fallback` 打了 `verify_pending(reason="ai_unavailable")`，`:2241` 的 `degrade_exit` 也打了 `verify_pending(reason="ai_unavailable", degrade_exit=True)`，**唯独 `budget_fallback` 什么都没打**。于是「验证预算满导致这条 finding 没被 LLM 看过」在账本里完全不存在，I4 对账时表现为「landed 凭空出现」（`ledger_reconcile.py:361` 的 `_ghost`）。

**改法**：补一条同族事件（不发明新事件名）：

```python
                ai_result = {
                    "confirmed": False, "confidence": "low", "votes": [],
                    "verification_method": "budget_fallback",
                }
                # P1-1：与 :2204 / :2241 同口径补账（此前该分支零事件 ⇒ I4 残差）
                ledger_emit("verify_pending", task_id=None,
                            detail={"reason": "verify_budget_exhausted",
                                    "gate_max_calls": int(getattr(gate, "max_calls", 0) or 0)},
                            **_verify_ledger_fields(vuln))
```

---