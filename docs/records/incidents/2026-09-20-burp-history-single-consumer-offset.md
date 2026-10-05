# 2026-09-20 Burp 代理历史「单消费者 offset」⇒ 端点池 0 入池

- **原始位置**：`src/vulnclaw/ai/burp.py:504`（`history_tail`）
- **结论（半句"为什么"）**：`_read_new_lines` 的 offset 是**单消费者语义** —— 同一进程内 `live_intake` 的被动采集先读走一次，随后 `_fetch_from_burp` 再读就只能拿到 **0 条** ⇒ 日志里出现 `扩展桥被动采集到 268 条流量` 而端点池 `端点入池 +0`，"桥历史 → 端点池"这条修复**形同虚设**。

> 与 `2026-09-20-burp-issue-ingestion-gap.md` **同根因不同通道**：那条是 `audit_issues.jsonl` 的
> 收割漏收，本条是 `proxy_history.jsonl` 的读取被抢占；两者都是"增量 offset 只能被一个消费者用"。

## 现象

- 日志：`🌉 扩展桥被动采集到 268 条流量`（说明文件里有数据、且已被读过一次）；
- 紧接着：`端点入池 +0`（端点池侧一无所获）。

## 根因

`_read_new_lines` 把"上次读到哪"记在**实例/进程级** offset 上。同一轮扫描里：

1. `live_intake` 的被动采集先调一次 → offset 推进到文件尾；
2. `_fetch_from_burp`（端点池）再调 → 从新 offset 起读 ⇒ 0 条。

增量 offset 假设"只有一个消费者"，而桥文件（本地流量金矿）天然有**多个消费者**
（端点池 / 被动采集 / issue 收割）。

## 反例 / 不这么做会怎样

- 改成"每次都读全量"：文件可达数 MB 且只增不减 ⇒ 每轮重复解析，成本随轮次线性上升。
- 改成"每个消费者各自记 offset"：要为每个消费者落盘水位，且新增消费者时容易漏登记
  （`2026-09-20-burp-issue-ingestion-gap.md` 里已经踩过一次"水位语义不清"）。

## 修法

新增 `history_tail(limit, max_bytes)`：**不依赖增量 offset**，直接按
「文件尾部 `max_bytes` 内的最后 `limit` 条」独立读取：

- `start = max(0, size - max_bytes)`；`seek(start)` 后先 `readline()` 丢弃可能被截断的半行；
- 逐行 `json.loads`，坏行跳过。

这样端点池**一定能拿到素材**，与被动采集互不干扰。

## 为什么这样修

- 端点池要的是"最近的全量快照"，不是"增量" —— 尾部读取**语义更贴合**，且天然幂等、可重复调用。
- 用 `max_bytes` 而不是"读全文件"设上界：桥历史可到 4MB+，尾部窗口把成本固定住。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/burp.py:504`：

```python
        """直接读桥 `proxy_history.jsonl` 的**文件尾部**（不依赖增量 offset）。

        2026-09-20 新增（实测踩坑）：`_read_new_lines` 的 offset 是**单消费者语义**——
        同一进程内 live_intake 的被动采集先调用一次（日志：`扩展桥被动采集到 268 条流量`），
        随后 `_fetch_from_burp` 再读就只能拿到 0 条 ⇒ 端点池 `端点入池 +0`（修复形同虚设）。
        这里按"文件尾部最多 max_bytes 内的最后 limit 条"独立读取，保证端点池拿得到素材。
        """
```
