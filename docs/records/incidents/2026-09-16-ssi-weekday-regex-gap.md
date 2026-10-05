# 2026-09-16 SSI 星期正则漏 `Wednesday`（漏报）

- **原始位置**：`src/vulnclaw/engines/web_advanced_engines.py:158`（`DATE_LOCAL_RE`）
- **结论（半句"为什么"）**：原 `[a-z]{2,5}` 既漏 `Wednesday`（`nesday` 为 6 字母），也不支持标准缩写形式 `Wed,` ⇒ 两者都会把**真实的 SSI `DATE_LOCAL` 回显判成无回显**（漏报）。

## 现象

目标确实开启了 SSI、`<!--#echo var="DATE_LOCAL"-->` 确实回显了日期，但引擎判"无回显" ⇒ 不产出 finding。

## 根因

星期名的字母数**不是** 2~5：

| 星期 | 缩写 | 全名后缀 | 长度 |
|---|---|---|---|
| Mon / Tue / Wed / Thu / Fri / Sat / Sun | 3 | — | — |
| Monday | Mon | `day` | 3 |
| Tuesday | Tue | `sday` | 4 |
| **Wednesday** | Wed | **`nesday`** | **6** ← 超出 `{2,5}` |
| Thursday | Thu | `rsday` | 5 |
| Friday | Fri | `day` | 3 |
| Saturday | Sat | `urday` | 5 |

且原正则要求完整星期名，**不接受 `Wed,` 这种标准缩写形式**。

## 反例 / 不这么做会怎样

- 把上限放大到 `{2,7}` 了事：会引入**跨词误匹配**（把相邻内容吞进"星期名"），
  且仍然没有解决"缩写形式不接受"的第二个缺口。
- 只补缩写、不补全名：反向漏报。

⇒ 正解是**逐项枚举后缀**，而不是放宽字符类长度。

## 修法

```python
DATE_LOCAL_RE = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)(?:day|sday|nesday|rsday|urday)?, "
    r"\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}",
    re.I,
)
```

- 星期名用**交替枚举**（不是字符类 + 长度）；
- 全名后缀用**可选非捕获组** `(?:day|sday|nesday|rsday|urday)?` ⇒ **缩写与全名都接受**。

## 为什么这样修

- 枚举而非长度通配：星期名是**封闭集合**（7 个），封闭集合就该穷举 ——
  穷举既精确又可自我解释，长度通配在这个场景下只会两头不讨好。
- 后缀可选组一次解决两个缺口（全名 + 缩写），不需要两条正则。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/web_advanced_engines.py:158`：

```python
    # 2026-09-16 修复：原 `[a-z]{2,5}` 既漏 `Wednesday`（`nesday` 为 6 字母），
    # 也不支持标准缩写形式 `Wed,`——两者都会把真实 SSI DATE_LOCAL 回显判成无回显（漏报）。
```
