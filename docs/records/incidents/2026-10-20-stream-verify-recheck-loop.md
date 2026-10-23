# 2026-10-20 StreamVerify 重验**无界** —— R12 空转 36 分钟，5 条 finding 被验 817 次

- **原始位置**：`src/vulnclaw/ai/v100/orchestrator.py:1282`（`_stream_verify_batch` finally 块的 Fix-3a 回写）、
  `:1258-1260`（`_stream_flush_pending` 收批次时塞 touched）、`:1293`（验证前先摘掉）；
  配置侧新增 `src/vulnclaw/config/settings.py:840`（`STREAM_VERIFY_MAX_RECHECK`）；
  `_ai_degraded` 唯一源头 `src/vulnclaw/ai/v100/phases/phases_verify.py:394`
- **结论（半句「为什么」）**：Fix-3a 让「AI 未表态」的批次**不写** `_stream_touched_keys`（本意：别让它永远不再被重验），
  而 LLM 长时间不可用时 `_ai_degraded` **恒**为真（无回显证据）⇒ touched 永不回写 ⇒
  同一批 finding 被每一轮 flush 反复捞出。**全仓无任何重验次数计数器**，
  `_stream_budget()`(`:1125`) / `_stream_verify_loop`(`:1214`) / `_stream_flush_pending`(`:1244`) 三处也均无总预算熔断 ⇒ **空转可以无限持续**。

## 现象（实测，非推断）

R12 = `scan.py scan -t http://127.0.0.1:8090 --profile standard --no-proxy --dangerous`，
05:17:48 启动，05:53:00 进入 verify，06:31 人工 kill 仍无报告（3660s+）。日志 `_runtime_cache/tmp/r12_standard.log`：

```
增量批次                     95 个
  #93 / #94 / #95 三批内容完全相同（同样 64 条），间隔恰为 10s
[验证计划]                 1098 次
安全验证(exploit_verify.py:1011)   922 次
去重后唯一 finding            5 个
  xss跨站脚本(参数 name)      被验证 264 次
  xss跨站脚本(参数 cmd)       被验证 171 次
  敏感信息泄露(参数 id)        被验证 136 次
  xss跨站脚本(参数 id)        被验证 131 次
  xss跨站脚本(参数 s)         被验证 115 次
                              ------
                              817 次
同期 LLM                     智谱 连续失败 781 次，进入冷却 60s（全轮 2035 次）
```

连带成本：`metrics/all.jsonl` 里 sqli `calls=25 timeouts=0 errors=0 total_time=1720.31s`，
与「18×90s + 7×14s」严丝合缝 ⇒ **27 分钟纯等待被丢弃**；并拖出滞留任务
（`🧹 [D1.3] 强制回收 1 个滞留任务(>300s)`，stale=322s:task_9）。

⇒ **判断「真漏洞 vs 误报」这个最需要判断力的环节，在 36 分钟里只做了 5 件事。**
扫描阶段的全部数据已取完，剩下的时间 100% 是空转。

## 根因

三段因果，每段都可单独验证：

1. **Fix-3a（此前 shipped，修的是真缺陷）**：
   `if _batch_ok and not _recheck_needed: self._stream_touched_keys |= batch_keys`，
   其中 `_recheck_needed = any(bool(v.get("_ai_degraded")) or bool(v.get("_verify_failed")) for v in batch)`。
   语义正确：AI 没表态的 finding 不算「验证过」，收尾阶段不会被 touched 过滤掉 ⇒ 不会**静默**空转。
2. **触发前提**：`_ai_degraded` 由 `phases_verify.py:394` 设定，判据
   `no_evidence = (http_status in (None,"",0)) or (echo is False)`。
   LLM 挂掉 ⇒ 无投票 ⇒ 恒真。
3. **缺失的有界性**：修「会重验」的同时没修「重验多少次」。
   队列 + 无计数器 + 无熔断 = 无限循环。

## 触发前提是**环境级**，不是代码 bug

这一步容易误判成代码缺陷，必须记录判据：

```
nslookup e3s8.com                  => 23.225.71.64          # DNS 正常
/dev/tcp/23.225.71.64/443           => tcp443_open           # 端口可达
curl https://www.baidu.com          => 200                   # 本机网络正常
curl https://e3s8.com/v1/models     => curl: (35) Recv failure: Connection was reset
```

即 `.env` 的 `AI_API_BASE=https://e3s8.com/v1` 在**本机**被上游重置连接。

**教训**：recall 类回归里出现「AI 全程不可用」时，先 `curl` 一次端点，
别直接判成代码缺陷 —— 否则会用「把 AI 关掉」来掩盖真正的无界重试缺陷。

## 反例 / 不这么做会怎样

- **删掉 Fix-3a**（恢复无条件回写 touched）：治标且倒退。
  它修的是「AI 未表态 ⇒ finding 永远不再被验 ⇒ 静默空转」的真缺陷；
  删掉后 verify 快，但那些 finding 会带着「未验证」状态直接进报告，且**无人知晓**。
- **只抬 `ENGINE_TASK_TIMEOUT_S` 或调大批次预算**：无关。空转是**次数**问题不是单次耗时问题。
- **把 AI 关掉 / 降级为不投票**：同样是用掩盖代替修复，
  且会让「LLM 恢复后重验」这条正路也一起消失。
- **只加总预算熔断、不按 key 计数**：一个慢 finding 就能耗尽全轮预算，
  把其余 finding 一起饿死。按 key 计数才能精准点名「放弃哪几条」。

## 修法（Fix-3b）

原则：**保留 Fix-3a 的语义，只给「重验」加硬上界，且熔断绝不静默。**

1. `src/vulnclaw/config/settings.py:840` 新增
   `stream_verify_max_recheck: int = Field(3, alias="STREAM_VERIFY_MAX_RECHECK")`。
2. `src/vulnclaw/ai/v100/orchestrator.py:293` 新增状态
   `self._stream_recheck_counts: Dict[tuple, int] = {}`（键 = dedup key，与 touched 同口径）。
3. 同文件 `:1316-1323` finally 块拆两支：
   - 正常完成（`_batch_ok and not _recheck_needed`）⇒ 回写 touched **+ 清零计数**；
   - 降级（`_batch_ok and _recheck_needed`）⇒ 走 `_stream_apply_recheck_bound(batch_keys)`。
4. 同文件 `:1345-1390` 三个新方法：
   - `_stream_max_recheck()`：读 `int(settings.stream_verify_max_recheck)`，
     **`<=0` 时回落 3**（避免配置写 0 变成「一次都不重验」，即退回 Fix-3a 之前的静默空转）；
   - `_stream_reset_recheck_counts(keys)`：逐个 `pop`；
   - `_stream_apply_recheck_bound(keys)`：计数 +1；达上界的 key 强制写回 touched、
     `pop` 计数，并发**一条** `logger.warning`，点明上界、放弃条数、以及前 5 个 key。

验证（红态自证缺陷为真）：

```
红  FFFF.                                            [100%]  EXIT=1
    AssertionError: 重验无界：12 轮里验证了 12 次（每轮 [1,1,1,1,1,1,1,1,1,1,1,1]）
                     —— 复现 R12 的 817 次空转
绿  .....                                            [100%]  EXIT=0
回归 tests/test_core_imports.py + tests/test_tool_wiring_regressions.py
                                                183 passed   EXIT=0
相邻面 5 文件同跑                                    35 passed   EXIT=0
```

## 遗留 / 后续

- `src/vulnclaw/ai/v100/orchestrator_stream.py:198` / `:228` 是 Fix-3a 的**死副本**
  （`V100Orchestrator.__mro__` 不含 `StreamVerifyMixin`，无人调用），本次**刻意未同步** Fix-3b，
  留作历史对照。改动它只会制造第二份需要同步的真相。
- 熔断后被放弃的 finding 只是回写 touched，语义是「等 AI 恢复后由新扫描覆盖」；
  未建 deferred 队列。若日后要跨轮重试，那是另一个设计题。
- **教训（建议固化成守卫）**：任何「失败就重新入队」的逻辑必须有**次数上界**，
  且熔断必须**留痕**。本项目历史上「静默空转」与「静默丢弃」都出现过，
  守卫见 `tests/test_stream_verify_recheck_bound.py`（红态断言即「重验无界」）。
- R13 全量扫描因此轮被推迟；修完后须复验 verify 阶段不再出现「连续三批同样内容」。