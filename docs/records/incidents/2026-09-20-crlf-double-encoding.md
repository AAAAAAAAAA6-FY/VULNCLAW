# 2026-09-20 / 21 CRLF payload 双重编码 ⇒ 真实 CRLF 从未被测试过

本文件合并**同一事故**的两处注释：`engines/input_header_engines.py:514`（编码修复）与 `:528`（finding 存值形态）。

- **原始位置**：`src/vulnclaw/engines/input_header_engines.py:514`、`:528`
- **结论（半句"为什么"）**：payload 表里的载荷是**已百分号编码**形态（`%0d%0aSet-Cookie: token=evil%0d%0a`），而 `build_attack_url` 内部还会 urlencode 一次 ⇒ 线上实际发出的是**字面量** `%0d%0a`（URL 里成 `%250d%250a`）⇒ **真实 CRLF 从未被测试过**，产出的 finding **全部不可复现**（复现 URL 自相矛盾）。

## 现象（人工复核实证）

报告里的 CRLF finding 照抄复现命令**打不出真 CRLF** —— 因为复现 URL 里是 `%250d%250a`。

## 根因

**编码责任划分不清**：payload 表存的是"人读的编码形态"，而 `build_attack_url` 又假定收到的是"原始语义载荷"。
两次编码叠加 ⇒ `%` 本身被编码成 `%25`。

⇒ 目标侧收到的是字符串 `%0d%0a`，不是换行符。

## 反例 / 不这么做会怎样

- 只改"发送时"（不 unquote）：仍是双重编码，修了个寂寞。
- 改成"payload 表存原始载荷、发送时不编码"：`build_attack_url` 还得处理 `&`/`=` 等分隔符，
  风险外溢到**所有**引擎的 URL 拼装。
- 只改发送、不改 finding 存值（2026-09-21 那处）：报告里的 payload 是**表里的人读形态**，
  人工照抄会被**再编码一次**，又变回 `%250d%250a` ⇒ **复现仍然失败**。

⇒ **发送形态与报告存值必须同时改成"实际发送形态"**。

## 修法

1. 发送前先 `unquote` 还原语义载荷，再由 `build_attack_url` **单次**编码：

```python
from urllib.parse import unquote as _unquote_payload
...
_sent_payload = _unquote_payload(payload)
attack_url = build_attack_url(url, param, _sent_payload, parsed_query)
```

2. finding 里的 `payload` 存**实际发送形态**（即 `_sent_payload`）。

"双重编码 / 三重编码"条目经 unquote 一次再编码后，仍保持各自的多重编码**意图**（语义不变）。

## 为什么这样修

- 把"编码"这件事的**唯一责任方**定为 `build_attack_url`：payload 表只管语义，
  URL 拼装只管编码 —— 单一职责后不可能再叠加。
- finding 存"实际发出去的东西"是**证据链**要求：报告的价值在于可复现，
  存"人读形态"等于存了一个需要读者再做一次转换的东西，而这次转换正是出事的那一环。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/input_header_engines.py:514`：

```python
        # 2026-09-20 修复（双重编码 bug，人工复核实证）：payload 表里的载荷是**已百分号编码**
        # 的形态（如 `%0d%0aSet-Cookie: token=evil%0d%0a`），而 build_attack_url 内部还会
        # urlencode 一次 ⇒ 线上实际发出的是字面量 `%0d%0a`（URL 里成 `%250d%250a`），
        # **真实 CRLF 从未被测试过**，产出的 finding 全部不可复现（复现 URL 自相矛盾）。
        # 现：先 unquote 还原语义载荷，再由 build_attack_url 单次编码 ⇒ `%0d%0a` 变成真 CRLF；
        # 而"双重编码/三重编码"条目经 unquote 一次再编码，仍保持各自的多重编码意图（语义不变）。
```

`src/vulnclaw/engines/input_header_engines.py:528`：

```python
            # `payload` 是 payload 表里的**编码形态**（人读用）；线上真正发出的是"解码后再单次
            # 编码"的形态。finding 里的 payload 必须存**实际发送形态**，否则报告/复现命令会再被
            # 编码一次变回 `%250d%250a`，人工照抄复现不出真 CRLF（2026-09-21 实测确认）。
```
