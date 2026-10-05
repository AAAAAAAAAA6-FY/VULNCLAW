# 2026-09-27 AI 验证响应截断硬编码 1500 字符 vs SPA 24 万字符

- **原始位置**：`src/vulnclaw/modules/vuln_scanner/verify_ai.py:254`
- **结论（半句"为什么"）**：截断上限硬编码 1500 字符，而 SPA 页面可达 **24 万字符** ⇒ AI 只看到约**千分之一**的片段，"看不出来"相当一部分源于此，而不是模型能力问题。

## 现象

AI 验证（漏洞二次判定）在 SPA 大站上判定质量明显下降；排查发现送进 prompt 的响应体只有前 1500 字符 —— 对 24 万字符的页面，等于给模型看了 0.6%。

## 根因

截断上限是一个随手写死的常量，没有随"输入侧页面有多大"一起演进；SPA 普及后页面体积量级变了，常量没变。

## 反例 / 不这么做会怎样

- 直接把常量改成一个更大的固定值（如 20000）⇒ 小响应场景白白多烧 token，且不同模型上下文窗口不同，仍会失衡；
- 不截断全量送 ⇒ 成本和超时都失控，且超出上下文窗口会被静默丢弃（同样是"看不到"，只是更难排查）。

## 修法

截断上限改为可配置：`limit_response_size(response, int(getattr(settings, 'ai_verify_response_chars', 4000) or 4000))`。

## 为什么这样修

- 可配置项 + 合理默认（4000）⇒ 既不改模型、也不改 prompt 结构，只把"看多少"这件事从代码常量挪到配置；
- 保留降级：未配置 AI 模型时走 `_rule_based_verify`，截断与模型链路互不耦合。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/vuln_scanner/verify_ai.py`：

```python
    # 2026-09-27：截断上限改为可配置。原硬编码 1500 字符，而 SPA 页面可达 24 万字符
    # ⇒ AI 只看到约千分之一的片段，"看不出来"多源于此。
    compressed = limit_response_size(
        response, int(getattr(settings, 'ai_verify_response_chars', 4000) or 4000))
```
