# 2026-09-30 超时是「返回 status=0」而非抛异常 ⇒ 时间盲注静默漏检

本文件合并**同一根因**的六处注释，横跨 SQLi 与 CMDI 两个引擎：
`engines/web_injection_engines.py:442`、`:572`、`:637`、`:1010`、`:1195`、`:1324`。

- **原始位置**：`src/vulnclaw/engines/web_injection_engines.py:442,572,637,1010,1195,1324`
- **结论（半句"为什么"）**：`async_get` 超时时是**返回 `status=0`**、**不是抛异常** ⇒ 原 `except asyncio.TimeoutError` **恒不可达**；而下方「状态码 0 就跳过（不稳定响应）」会把时间盲注的**最强信号（请求被 `SLEEP` 挂住）**当成"响应不稳定"直接丢弃 ⇒ 目标挂死时**时间盲注 SQLi / CMDI 静默漏检**。

## 现象

- SQLi：探针阶段"全无信号" ⇒ 快失败 `return None` ⇒ 全量检测永不执行；
- CMDI：同理，时间型命令注入静默漏检；
- 且 `except asyncio.TimeoutError` 分支写了但**从来没进过**（死代码）。

## 根因（两层叠加）

1. **异常语义误解**：`async_get` 的超时契约是"返回 `status=0`"，而代码按"抛 `TimeoutError`"来接
   ⇒ 兜底分支恒不可达，超时响应落进正常处理流；
2. **0 被当成"不稳定"**：`if _p_status in (0, 429) or _p_status >= 500: continue`
   把 `status=0`（=超时=被 SLEEP 挂住）与 `429`（限流）同等对待 ⇒ **把最强信号当噪声丢掉**。

时间盲注的判定依据恰恰是"请求变慢/挂住" —— 这一条被丢掉，时间盲注就**没有任何剩余判据**。

## 反例 / 不这么做会怎样

- 只把 `except asyncio.TimeoutError` 删掉、不补判定：超时响应继续走"0 ⇒ continue"，漏检依旧。
- 只在 `continue` 之前加"含 SQL 报错特征才放行"：时间型探针的响应体是空/挂死的，
  **没有报错特征** ⇒ 仍然漏（这正是 637 那处注释描述的形态）。
- 把 status=0 一律当命中：连接失败、DNS 失败也是 0 ⇒ 大面积误报。

⇒ 正解：**在跳过之前显式判定超时**，且只在"该 payload 是时间型"时才把它当命中。

## 修法

1. 语义上移到循环开头统一判定：`if is_timeout_result(resp): ...`（`status=0` 即超时）；
2. 时间型 payload 超时 ⇒ **直接产出 finding**（elapsed 已由挂钟测得，超时本身就是"延迟 ≥ 阈值"的最强信号）；
3. 探针阶段的例外②：`if _is_time_probe and _probe_elapsed >= 1.5: _any_signal = True` ⇒ 不让快失败吃掉它；
4. 原 `except asyncio.TimeoutError` 分支标注 `[DELETE]` 并说明语义已上移。

## 为什么这样修

- 判定前置到"跳过之前"是唯一可行的位置：一旦走了 `continue`，`_probe_elapsed` 就再也不会被评估。
- 用 `is_timeout_result()` 这个**具名判定**而不是散落的 `status == 0`：把"0 = 超时"这条隐式契约
  变成显式函数，SQLi / CMDI 两条链路共用同一口径。
- 只在时间型 payload 上把超时当命中：非时间型的 0 仍是"连接失败"，保持继续跳过。
- 同一个根因在**两个引擎、六处注释**出现，说明"超时返回 0"这条契约极易被误解
  ⇒ 必须靠具名函数收口，而不是靠每处各写一遍注释。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/web_injection_engines.py:442`：

```python
            # 超时是**返回值** status=0 而非异常：显式判定，保留原「截断观测：超时≈很慢」语义
            # （改前的 `except asyncio.TimeoutError` 恒不可达，2026-09-30 修）。
```

`src/vulnclaw/engines/web_injection_engines.py:572`：

```python
                        # 例外②（2026-09-30 修，时间盲注漏检的最后一环）：**时间型探针超时**。
                        # async_get 超时是**返回 status=0** 而非抛异常 ⇒ 若在此直接 continue，
                        # 下方 `_is_time_probe and _probe_elapsed >= 1.5` 永远评估不到该探针，
                        # 于是"探针全无信号" ⇒ 快失败 return None ⇒ **全量检测永不执行、时间盲注
                        # 静默漏检**。超时本身就是"延迟≥阈值"的最强信号（elapsed 已由挂钟测得）。
```

`src/vulnclaw/engines/web_injection_engines.py:637`：

```python
                # 超时判定（2026-09-30 修）：async_get 超时时是**返回 status=0**、而非抛异常
                # ⇒ 原 `except asyncio.TimeoutError` 恒不可达；而下面「状态码 0 就跳过」只在
                # 响应含 SQL 报错特征时才放行 ⇒ 时间盲注的**最强信号（请求被 SLEEP 挂住）**
                # 会被当成"攻击响应不稳定"直接丢弃 ⇒ **目标挂死时时间盲注 SQLi 静默漏检**。
                # 故必须在跳过之前显式判定。
```

`src/vulnclaw/engines/web_injection_engines.py:1010`：

```python
            # [DELETE 2026-09-30] 原 `except asyncio.TimeoutError` 恒不可达（async_get 超时是
            # **返回值** status=0 而非异常）；其语义已上移到本循环开头的 `is_timeout_result` 判定。
```

`src/vulnclaw/engines/web_injection_engines.py:1195`：

```python
                # 超时判定（2026-09-30 修）：async_get 超时时是**返回 status=0**、而非抛异常
                # ⇒ 原 `except asyncio.TimeoutError` 恒不可达；更糟的是下面「状态码 0 就跳过」
                # 会把时间盲注的**最强信号（请求被 SLEEP 挂住）**当成"响应不稳定"直接丢弃
                # ⇒ **目标挂死时时间盲注类命令注入静默漏检**。故必须在跳过之前显式判定。
```

`src/vulnclaw/engines/web_injection_engines.py:1324`：

```python
            # [DELETE 2026-09-30] 原 `except asyncio.TimeoutError` 恒不可达（async_get 超时
            # 是**返回值** status=0 而非异常）；其语义已上移到本循环开头的 `is_timeout_result` 判定。
```
