# 2026-09-21 Burp 端点池被整体覆盖

本文件合并**同一事故**的 4 处注释（散落在 3 个文件、4 条不同路径上）。

- **原始位置**：
  - `src/vulnclaw/ai/v100/phases/phases_recon.py:274`（同源爬虫写入点）
  - `src/vulnclaw/ai/v100/phases/phases_recon.py:293`（爬虫失败分支）
  - `src/vulnclaw/ai/v100/phases/phases_taskgen.py:1405`（裸会话补爬回填）
  - `src/vulnclaw/engines/playbook_engine.py:209`（消费方：形态不统一）
- **结论（半句"为什么"）**：`_fetch_from_burp` 已把 Burp 桥/REST 历史的端点写进 `brief["crawled_endpoints"]`，而下游的"同源爬虫 / 裸会话补爬"用**整体赋值**回填同一 key ⇒ **同源爬虫一跑就把 Burp 的端点全部丢掉**；爬虫失败分支更直接赋值 `[]`。

## 现象（实测）

- `端点入池 +117`（Burp 侧刚吸收的端点）在爬虫跑完后**凭空消失**；
- 只认 `str` 的消费方（IDOR / 不变量 / 竞态 / 探针 / playbook）随即**全拿 0 候选**；
- 爬虫失败时会连带把 Burp 已入池的端点一起丢掉。

## 根因（三层叠加）

### ① 整体赋值覆盖

```python
brief["crawled_endpoints"] = _eps        # 原实现
```

`_fetch_from_burp`（同函数上方）刚写过同一个 key，`= _eps` 直接把它替换掉。

### ② 失败路径清空

```python
brief["crawled_endpoints"] = []          # 原实现
```

"我们的爬虫一失败，就顺手把 Burp 已入池的端点也扔掉"——与 ① 同源。

### ③ 元素形态不统一

- 同源爬虫写**字典**形态 `{"url": u, "params": p}`；
- Burp 写**裸字符串**；
- playbook 侧原本"只认裸字符串" ⇒ 在"有爬虫结果"时种子端点**恒为空**。

## 反例 / 不这么做会怎样

- 若只修 ① 而不统一形态：`merge_endpoints` 合并后字典与字符串混存，消费方仍会拿到 0 候选（问题从"覆盖"变成"读不到"）。
- 若只修消费方（让它同时认两种形态）：写入侧仍会覆盖，**下一轮依旧丢**。
- 因此三处必须一起修：**写入（合并）+ 失败路径（不清空）+ 形态（统一为字典）**。

## 修法

统一走 `merge_endpoints(existing, new)`：

- **去重合并**；
- **保序**（前序来源优先 —— Burp 历史在前，爬虫结果在后）；
- **参数取并集**；
- **形态统一为字典**。

失败分支改为"只告警、不动已有素材"；消费方统一走 `endpoint_url()` 取 URL（兼容两种形态）。

## 为什么这样修

- `merge_endpoints` 是正确的抽象层：把"多来源写同一个池"的语义收口到一个函数，而不是让每个写入点自己判断要不要合并。
- **保序 = 前序来源优先**：Burp 历史是**带参数的真实流量**（Burp Scanner 的价值所在），价值高于爬虫发现的裸 URL，因此不能被后写的覆盖掉。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/v100/phases/phases_recon.py:274`：

```python
            # 2026-09-21 修复（**"Burp 端点池被整体覆盖"事故**）：原为 `= _eps` 整体赋值，
            # 而 `_fetch_from_burp`（本函数上方）已把 Burp 桥/REST 历史的端点写进同一 key
            # （实测 `端点入池 +117`）⇒ 同源爬虫一跑就把它们**全部丢掉**；且爬虫写字典形态、
            # Burp 写裸字符串，只认 str 的消费方（IDOR/不变量/竞态/探针/playbook）随即全拿 0 候选。
            # 改为 merge_endpoints：去重合并、保序（前序来源优先）、参数取并集、形态统一为字典。
```

`src/vulnclaw/ai/v100/phases/phases_recon.py:293`：

```python
        # 2026-09-21 修复：原来这里 `brief["crawled_endpoints"] = []` —— "我们的爬虫一失败，
        # 就顺手把 Burp 已入池的端点也扔掉"（与上面覆盖事故同源）。改为只告警、不动已有素材。
```

`src/vulnclaw/ai/v100/phases/phases_taskgen.py:1405`：

```python
                # 2026-09-21：原为**整体赋值**回填 —— 会把 Burp 历史吸收（recon 阶段）已入池的
                # 端点整个覆盖掉（与 `_recon` 同源爬虫那处同源事故）。改为合并回填。
```

`src/vulnclaw/engines/playbook_engine.py:209`：

```python
        # 2026-09-21：统一走 `endpoint_url` 取 URL（兼容 `{"url","params"}` 字典形态）。
        # 原来只认裸字符串，而 recon 同源爬虫 / deep-recon 合流写入的是字典
        # ⇒ playbook 的种子端点在"有爬虫结果"时恒为空（同端点池形态事故）。
```
