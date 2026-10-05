# 2026-09-27 两处硬编码上限：爬虫完整度 / AI 验证截断

本文件合并**同一天、同一类问题**（"硬编码上限卡死能力"）的两处注释：`config/settings.py:547`、`:556`。

- **原始位置**：`src/vulnclaw/config/settings.py:547`（`crawl_max_depth` / `crawl_max_urls`）、`:556`（`ai_verify_*_chars`）
- **结论（半句"为什么"）**：爬虫把 `max_depth=2` / `max_urls=80` 硬编码在**函数签名**里 ⇒ 对 SPA 大站（5 万+ 场景页）覆盖率极低、**大量端点从未被发现**；AI 验证把输入截断成 请求 `[:300]` / 响应 `1500` 字符，而 SPA 页面可达 **24 万字符** ⇒ AI 只看到约**千分之一**的片段，「AI 看不出来」由此而来。

## 现象

- 端点池长期偏小 ⇒ 后续所有引擎"无米下锅"；
- AI 验证对 SPA 目标频繁给出"未确认"，而证据其实就在被截掉的正文里。

## 根因（两处共通的形态）

**能力上限被写成常量，而不是配置**：

| 位置 | 原硬编码 | 后果 |
|---|---|---|
| `recon.crawl_same_origin` 函数签名 | `max_depth=2` / `max_urls=80` | SPA 大站覆盖率极低 |
| AI 验证输入 | 请求 `[:300]` / 响应 `1500` 字符 | AI 只看 ~0.1% 的响应 |

两者的共同点是：**上限值来自"当年在站上试出来的手感"**，没有随目标类型（SPA）更新，
且因为写在签名/字面量里，**没人会想到去调**。

## 反例 / 不这么做会怎样

- 一上来就取消上限：爬虫会失控（时间/内存），AI 调用会爆 token（成本）。
- 只调大常量、不 env 化：下一个目标又不合适，且每次调整都要改代码 + 发版。
- 截断时"从中间截"或"随机截"：AI 看到的片段不具代表性，比截头部更糟
  （漏洞证据常在特定位置，截头部至少保留了响应起始的状态行/首屏特征）。

## 修法

两处都改成**可配置字段**并放大默认值（追求"尽量爬全 / 尽量看全"）：

```python
crawl_max_depth: int = Field(4, alias="CRAWL_MAX_DEPTH")
crawl_max_urls: int = Field(1500, alias="CRAWL_MAX_URLS")
...
ai_verify_request_chars: int = Field(1500, alias="AI_VERIFY_REQUEST_CHARS")
ai_verify_response_chars: int = Field(4000, alias="AI_VERIFY_RESPONSE_CHARS")
ai_verify_batch_request_chars: int = Field(800, alias="AI_VERIFY_BATCH_REQUEST_CHARS")
ai_verify_batch_response_chars: int = Field(1500, alias="AI_VERIFY_BATCH_RESPONSE_CHARS")
```

## 为什么这样修

- **env 化 + 放大默认值**两步一起做：只 env 化不放大，默认值仍是旧手感；只放大不 env 化，
  仍要改代码才能调。
- 批量验证档位（`*_batch_*`）比单条档位更严：批量调用的成本是**条数 × 长度**，
  单条才能放宽到 4000。
- 端点数量是**整个平台的检出率瓶颈**（见 `2026-09-21-nuclei-deep-recon-throughput.md` 里
  "本轮只有 2 个唯一端点"）—— 所以爬虫完整度优先级高于单点检测深度。

## 原文摘录（迁移前逐字）

`src/vulnclaw/config/settings.py:547`：

```python
    # 2026-09-27：爬虫**完整度**参数。原实现把 max_depth=2 / max_urls=80 硬编码在函数
    # 签名里（recon.crawl_same_origin），对 SPA 大站（5 万+ 场景页）覆盖率极低 ⇒
    # 大量端点从未被发现。改为可配置并放大默认值，追求"尽量爬全"。
    crawl_max_depth: int = Field(4, alias="CRAWL_MAX_DEPTH")
    crawl_max_urls: int = Field(1500, alias="CRAWL_MAX_URLS")
```

`src/vulnclaw/config/settings.py:556`：

```python
    # AI 验证输入截断上限（2026-09-27）：原硬编码 请求[:300] / 响应 1500 字符，
    # 而 SPA 页面可达 24 万字符 ⇒ AI 只看到约千分之一的片段，"AI 看不出来"由此而来。
    ai_verify_request_chars: int = Field(1500, alias="AI_VERIFY_REQUEST_CHARS")
    ai_verify_response_chars: int = Field(4000, alias="AI_VERIFY_RESPONSE_CHARS")
```
