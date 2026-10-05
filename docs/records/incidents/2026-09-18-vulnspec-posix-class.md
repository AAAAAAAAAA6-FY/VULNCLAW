# 2026-09-18 外部规则集的 POSIX 字符类在 Python `re` 下静默失配

- **原始位置**：`core/vulnspec/model.py:83`
- **结论（半句"为什么"）**：外部规则集（gitleaks 等）是 **Go/PCRE 语法**、用 `[[:alnum:]]` 这类 POSIX 字符类，而 Python `re` **不支持** ⇒ 被当成"含 `[ : a l n u m ]` 这些字面字符"的字符类，**不报错、不抛异常，只静默失配**。

## 现象（外部验收暴露）

`secret_leak` 声明里 gitleaks 的：

```
pat[[:alnum:]]{14}\.[a-f0-9]{64}
```

匹配**不到**真实 Airtable token —— 规则在、数据在、结果没有。

## 根因

Python `re` 不支持 POSIX 字符类，且**只在 3.12+ 给一条 FutureWarning**（本项目实测未注意到）⇒
缺陷完全静默：既不抛异常，也不产出错配告警，只是永远匹配不上。

## 修法

翻译 POSIX 类为等价的显式字符类：

```python
_POSIX_CLASSES = {
    "alnum": "[A-Za-z0-9]", "alpha": "[A-Za-z]", "digit": "[0-9]",
    "xdigit": "[0-9A-Fa-f]", "space": r"\s", "blank": r"[ \t]",
    "upper": "[A-Z]", "lower": "[a-z]", "word": r"\w", "ascii": r"[\x00-\x7F]",
}
_POSIX_RE = re.compile(r"\[\[:([a-z]+):\]\]")
```

关键细节：POSIX 类在正则里的实际写法是 **`[[:xxx:]]`**（外层方括号 + 内层的类），
必须**连外层一起吃掉**，否则会产出 `[[A-Za-z0-9]]` 这种嵌套类（语义又错了）。

## 为什么这样修

- 不改成换正则引擎：`re` 已是全项目标准，换引擎的面远大于"翻译一层"；
- 翻译放在**规则载入**环节：外部规则集进来时即刻归一化，后续所有匹配逻辑无需感知来源语法。

## 反例 / 不这么做会怎样

只替换内层 `[:alnum:]` 而留外层方括号 ⇒ 得到 `[[A-Za-z0-9]]`：外层字符类变成"含 `[`、
`A-Z`…、`]` 的字符集" ⇒ 匹配结果与 Go 语义**又不一样**，且同样**不报错**。

## 原文摘录（迁移前逐字）

`core/vulnspec/model.py:80-84`：

```python
# 为什么必须翻译：外部规则集（gitleaks 等）是 **Go/PCRE 语法**，用 POSIX 字符类；
# Python 的 `re` **不支持**，会把 `[[:alnum:]]` 当成"含 [ : a l n u m ] 这些字面字符"
# 的字符类 ⇒ **不报错、不抛异常，但静默失配**（只在 3.12+ 给一条 FutureWarning）。
# 实测（2026-09-18 外部验收暴露）：secret_leak 声明里 gitleaks 的
# `pat[[:alnum:]]{14}\.[a-f0-9]{64}` 匹配不到真实 Airtable token。
```
