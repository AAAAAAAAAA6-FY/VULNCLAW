# 2026-09-22 StreamVerify 增量批次**从未真正验证**

- **原始位置**：`src/vulnclaw/ai/v100/orchestrator.py:1042`（`_stream_verify_batch`；同函数内 `:1051`、`:1067` 为同事故的后续补丁）
- **结论（半句"为什么"）**：`_stream_flush_pending` 在**收集批次时**就已把条目加进 `_stream_touched_keys`，而 `_verify_all_findings` 会**跳过 touched 条目** ⇒ 增量批次从未被真正验证，finding 全部丢失。

## 现象

日志形态（*）出现"增量批次"却**没有**对应的验证结果：

```text
🧪 [StreamVerify] 增量批次 #N: X 条 (force_all=False, final=False)
收尾阶段跳过 X 条
```

`_stream_processed_count` 正常增长（"看起来在处理"），但 finding **一条都没进最终报告**。

## 根因

`_stream_touched_keys` 的语义是"已流过增量 verify 或被放入批量队列的条目指纹（去重 key）"——设计目的是让**收尾阶段**不要重复处理。

调用顺序出错：

1. `_stream_flush_pending` 在 lock 下收集 fresh 批次，**同时**把 key 加入 `_stream_touched_keys`；
2. 紧接着调用 `_stream_verify_batch(batch)` → 内部走 `_verify_all_findings()`；
3. `_verify_all_findings` 看到 key 已在 touched 集合 ⇒ **全部跳过**。

即：**用来"防止二次处理"的标记，把第一次处理也挡住了。**

## 反例 / 不这么做会怎样

- 若直接删掉 touched 判定：收尾阶段会与增量批次重复验证同一条 finding（重复 HTTP、重复 LLM 调用）。
- 若改成"收尾阶段不查 touched"：同样重复。
- 因此必须**临时摘除 + 恢复**，而不能去掉机制本身。

## 修法（三段式，均在 `_stream_verify_batch` 内）

### ① 时序：验证前摘除 batch keys，验证后恢复

```python
batch_keys = {self._finding_verify_key(v) for v in batch}
...
self._stream_touched_keys -= batch_keys      # 摘除
await self._verify_all_findings()
...
if _batch_ok:
    self._stream_touched_keys |= batch_keys  # 恢复
```

- 只在**成功**时恢复（`_batch_ok`）——失败时应保持摘除，让收尾阶段有机会重试。

### ② 进度行口径保真（2026-09-22 补丁）

摘取期间 `_pending_verify` 被临时替换成 `list(batch)` ⇒ 进度行口径（`findings + pending_verify`）在摘取瞬间"跳水"（**实测 110 → 49**），日志严重误导。修法：记下摘取前数量 `self._verify_inflight = len(saved_pending)`，进度行加回。

### ③ 合并去重（漏检根因补丁）

验证期间 `phases_executor` 会**无锁 append** 新 finding 到那个被临时替换的 `list(batch)` 上。若 finally 里只重建 `saved_pending`，这些新条目会被**静默丢弃**（实测：SQLi 在批次验证窗口排队 → 重建后条目标记丢失 → 不进最终报告）。

修法：先取回临时 list 的当前内容，再与 `saved_pending` / `batch` **合并去重**。

## 为什么这样修

- ①是"时序"问题，必须靠**显式摘除/恢复**而不是放松判据（放松判据会把收尾阶段一起放松）；
- ②是"可观测性"问题，属于**同一改动的必然后果**——只修 ① 会引入一条误导日志，所以必须一起修；
- ③是"并发写 + 临时替换"的经典陷阱（**替换一个共享 list 期间，其它协程仍会往原引用写**），不合并就会丢数据。三条缺一不可。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/orchestrator.py:1042`：

```python
        # 保存 & 替换：让 _verify_all_findings 只处理这批增量。
        # 修复：_stream_flush_pending 在收集批次时就已把条目加入 _stream_touched_keys，
        # 而 _verify_all_findings 会跳过 touched 条目 → stream 批次从未真正验证
        # （表现为"增量批次 #N: X 条"后紧跟"收尾阶段跳过 X 条"，finding 全部丢失）。
        # 验证前临时摘除 batch keys，验证后恢复，收尾阶段仍不会重复处理。
```

`src/vulnclaw/ai/v100/orchestrator.py:1051`：

```python
            # 2026-09-22（全流程排查修复6）：摘取期间进度行口径保真 —— 进度行口径为
            # findings+pending_verify，摘取瞬间 pending 只剩本批次 ⇒ "发现"数字跳水
            # （实测 110→49），日志严重误导。记下摘取前数量供进度行加回。
            self._verify_inflight = len(saved_pending)
```

`src/vulnclaw/ai/v100/orchestrator.py:1067`：

```python
                # 合并回：保留原始 pending 的顺序（因为我们不会从中删 touched，只是为了未来 debug 完整）。
                # 注意：_verify_all_findings 内部不会清空 _pending_verify，因此这里简单 restore 即可。
                # 关键修复（漏检根因）：验证期间 phases_executor 会无锁 append 新 finding 到
                # 临时替换的 list(batch) 上，若仅重建 saved_pending 会把这些新条目静默丢弃
                # （SQLi 在批次验证窗口排队 → finally 重建后条目标记丢失 → 不进最终报告）。
                # 因此先取回临时 list 的当前内容，与 saved_pending / batch 合并去重。
```
