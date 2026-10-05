# 2026-09-16 HPP finding 漏 `severity` ⇒ 被静默压到最低档

- **原始位置**：`src/vulnclaw/engines/input_header_engines.py:909`（`_hpp_finding`）
- **结论（半句"为什么"）**：原实现漏了 `severity` 字段 ⇒ 落到报告里为**空**，并会被验证分档判进**最低档**（Low/Info）⇒ 静默跳过 HTTP 验证 / exploit 环节。

## 现象

HPP（HTTP 参数污染）finding 在报告里**没有严重级别**，且从不进入后续的验证与利用环节。

## 根因

`severity` 是下游**分流判据**（进不进验证、要不要 exploit）的输入，不是展示字段。
构造 finding 的字典里漏了它 ⇒ 下游读到 `None`/空 ⇒ 按最保守档处理 ⇒ 该 finding 事实上被降级为"不用管"。

## 反例 / 不这么做会怎样

- 下游改成"severity 缺失时按 Medium 处理"：等于让**每一处**遗漏都悄悄变成 Medium，
  掩盖真正该定 High / Low 的差异，且掩盖"构造点漏字段"这个缺陷本身。
- 只在报告渲染时补默认值：为时已晚 —— 验证/exploit 的分流**发生在报告之前**。

⇒ 必须在**构造点**就带上。

## 修法

```python
'severity': 'Medium',
```

与 `ai_verdict` / `confidence` / `evidence` / `semantic` / `description` / `remediation` 一起写全。

## 为什么这样修

- 定 `Medium` 而不是 High/Low：HPP 的危害取决于**后端是否做规范化**，
  单凭"接受同名多值"只能证明"未规范化"，利用路径（绕过 WAF/校验/拼接查询）需要进一步证实
  ⇒ 与 `confidence` 分档（`'高（后端接受同名多值）'` / `'中（响应异常）'`）配套。
- 这一族的通用纪律：**finding 构造点必须写全分流所需字段**，否则缺陷会以"静默降级"的形式出现，
  而不是以报错的形式出现 —— 后者好查，前者不会有人发现。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/input_header_engines.py:909`：

```python
            # 2026-09-16 修复：原实现漏了 severity 字段 → 落到报告里为空，
            # 并会被验证分档判进最低档（Low/Info）从而静默跳过 HTTP 验证/exploit。
            'severity': 'Medium',
```
