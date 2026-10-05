# 2026-09-20 / 2026-09-29 Burp issue 收割漏收（`burp_findings=0`）与外站污染

本文件合并两处同源注释：**收割通道漏收**（`ai/burp.py:686`，2026-09-29 修）与**收割缺 scope 门**（`ai/burp.py:1282`，2026-09-20 修）。

- **原始位置**：`src/vulnclaw/ai/burp.py:686`、`src/vulnclaw/ai/burp.py:1282`
- **结论（半句"为什么"）**：两个根因都**不是合规过滤**（该过滤器默认关）——① `_read_new_lines` 的 offset 是**单消费者**语义；② 收割带 `since` 时间窗，而 Burp 后台 crawl+audit 在本轮结束后仍在产出，这些 issue 落在"**轮次与轮次之间的死区**"，永远没人收。

## 现象

- run5 报告 `burp_findings=0`，而桥 `audit_issues.jsonl` 里**本目标有 584 条**；
- 584 条里**415 条**属于"轮次间死区"（上一轮已结束、无读取者；下一轮时间窗又太新）；
- 另一路：ddfcontent 一轮 21 条里有 **13 条是用户自己浏览外站产生的**（实测 google.com / fonts.googleapis.com / 第三方 CDN）。

## 根因

### ① 漏收（2026-09-29）

```text
extras 阶段先读走 → 报告前的延迟收割只能读到 0 条
（`_read_new_lines` 的 offset 是单消费者语义；与 history_tail 注释里记的坑同源）
```

- **单消费者 offset**：第一个消费者推进 offset 后，第二个消费者读到 0 条；
- **`since=self._start_time` 时间窗**：Burp 后台 crawl+audit 持续产出的 issue 落在轮次之间的死区 ⇒ 上一轮不收、下一轮时间窗太新 ⇒ **永久丢失**。

### ② 外站污染（2026-09-20）

用户在同一个 Burp 里会手动浏览别的站点，扩展桥把这些 issue 也写进 `audit_issues.jsonl`；`scan_and_collect` 按 `since_epoch` 时间窗收割时**不判 scope** ⇒ 把它们混进本轮报告。

## 反例 / 不这么做会怎样

- 只看"报告 0 条"会误判为"Burp 没发现"或"合规过滤器挡掉了"——两条都是错误方向（过滤器默认关）。
- 若把收割窗口从"本轮"放宽为"全量"，则会把历史轮次的 issue 反复计入（重复报）。

## 修法

### ① 持久化水位（**勿回退**）

- **水位持久化到桥目录**（跨进程 / 跨轮次续收）：`<桥目录>/.burp_ingest_state.json`；
- 读**文件尾部全量**而非进程内 offset；
- 增量判据：`ts > 水位`；
- 去重：`name|base_url` 去重集合兜边界；
- **收完立即落盘**（临时文件 + `os.replace` 原子写）。

**纪律**：别手删水位文件、别预置水位；统计先过 scope 门。

### ② scope 门

`_issue_in_scope(url, scope_hint)` 判据：

1. `host == 目标主域或其子域` → 收；
2. 否则看 `ALLOWED_SCOPE` 白名单（**注意**：`allowed_scope` 为空时 `url_in_scope` 默认放行，此时**不能**拿它当"在范围内"的证明）；
3. 无 host（相对 URL / 空）→ 无法判定，**保守保留**；
4. 给了本次扫描目标（`scope_hint`）时它就是**权威判据**：既非目标域/子域、又不在白名单 ⇒ 越界；`scope_hint` 为空时无从判定，退回放行（旧行为）；
5. 任何异常 → **放行**（不阻断收割）。

## 为什么这样修

- 水位**持久化**而非进程内：因为"死区"问题的本质是**读取者的生命周期短于生产者**，只有把水位落盘才能跨轮次续收。
- 去重键选 `name|base_url`：Burp issue 没有稳定全局 id，而"同一条 issue 被多轮重复收割"是主要风险。
- scope 门"保守保留 + 异常放行"：收割通道的价值在于**不漏**（Burp 是外部审计结果的唯一入口），误收一条可在报告层过滤，漏收则不可恢复。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/burp.py`（水位收割）：

```python
    # ---- 持久化水位收割（2026-09-29：修「平台报告漏掉 Burp 的发现」）----
    # 事故：run5 报告 `burp_findings=0`，而桥 audit_issues.jsonl 里本目标有 584 条。
    # 两个根因（都不是合规过滤——该过滤器默认关）：
    #   ① `_read_new_lines` 的 offset 是**单消费者**语义：extras 阶段先读走，报告前的
    #      延迟收割就只能读到 0 条（与 history_tail 注释里记的坑同源）；
    #   ② 收割带 `since=self._start_time` 时间窗：Burp 后台 crawl+audit 在本轮结束后仍
    #      继续产出，这些 issue 落在「轮次与轮次之间的死区」——上一轮已结束（无读取者）、
    #      下一轮时间窗又太新，**永远没人收**（实测 584 条里 415 条如此）。
    # 修法：水位持久化到桥目录（跨进程/跨轮次续收），读**文件尾部全量**而非进程内 offset，
    # 按 `ts > 水位` 增量 + `name|base_url` 去重集合兜边界，收完立即落盘。
```

`src/vulnclaw/ai/burp.py`（scope 门）：

```python
    @staticmethod
    def _issue_in_scope(url: str, scope_hint: str = "") -> bool:
        """桥/REST 收割来的 issue 是否落在**扫描目标范围**内（2026-09-20 修复）。

        事故：用户在同一个 Burp 里会手动浏览别的站点（实测 google.com / fonts.googleapis.com /
        第三方 CDN），扩展桥把这些 issue 也写进 `audit_issues.jsonl`；`scan_and_collect`
        按 `since_epoch` 时间窗收割时**不判 scope** ⇒ 把它们混进本轮报告
        （ddfcontent 一轮 21 条里 13 条是用户自己浏览产生的）。
        判据：host == 目标主域或其子域 → 收；否则再看 ALLOWED_SCOPE 白名单；
        无 host（相对 URL/空）→ 无法判定，保守保留。任何异常 → 放行（不阻断收割）。
        """
```
