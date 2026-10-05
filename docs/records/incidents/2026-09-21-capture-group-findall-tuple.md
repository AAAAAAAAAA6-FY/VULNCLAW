# 2026-09-21 正则捕获组 ⇒ `re.findall` 返回元组 ⇒ 整条路径检测被跳过

本文件合并**同一事故**的两处注释：`engines/input_content_engines.py:1045`（模式定义）与 `:1061`（防御注释）。

- **原始位置**：`src/vulnclaw/engines/input_content_engines.py:1045`、`:1061`
- **结论（半句"为什么"）**：原写法 `172\.(1[6-9]|...)` 带**捕获组** ⇒ `re.findall` 对该模式返回**元组列表**，而 `for m in set(matches)` 会把元组直接喂给 `re.match(pattern, m)` ⇒ `TypeError: expected string or bytes-like object, got 'tuple'`；该异常发生在 `.git`/`.env`/备份/日志/robots 等分支**之前**的 `except: continue` ⇒ **正文里只要出现内网 IP 样式字符串，整条路径的所有检测就被跳过（漏报）**。

## 现象

正文含内网 IP 样式的目标，敏感信息泄露检测（`.git` / `.env` / 备份 / 日志 / robots / JWT / 各类 key）
**整条路径静默不产出**，且日志里看不到任何错误。

## 根因（三连）

1. 正则里用了**捕获组** `(1[6-9]|2[0-9]|3[0-1])`；
2. `re.findall` 在有捕获组时返回**元组**（每组一个元素），不是字符串；
3. 消费侧 `set(matches)` → `re.match(pattern, m)` 的字符串假设被打破；
4. 异常被**路径级** `except: continue` 吞掉 ⇒ **吞掉的是整条路径**，不是一个模式。

## 反例 / 不这么做会怎样

- 只把捕获组改掉、不加消费侧防御：将来有人再加一个带捕获组的模式（很自然，
  比如 `(mysql|postgres|mongodb)` 这种就需要分组）⇒ **事故原样重现**。
- 只在消费侧加 `isinstance(m, str)` 过滤、不改模式：内网 IP 这个模式的所有匹配都变成元组
  ⇒ 被过滤掉 ⇒ 内网 IP 检测**恒不产出**（另一种漏报）。

⇒ **必须两侧都改**：模式侧用非捕获组保证语义正确，消费侧保留过滤保证未来安全。

## 修法

1. 模式改为**非捕获组**：

```python
'internal_ip': r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})',
```

2. 消费侧保留防御注释（见原文摘录 `:1061`），提示后来者"带捕获组的模式会让 findall 返回元组"。

## 为什么这样修

- `(?:...)` 是**零成本**修正：语义完全不变，只是不再让 `findall` 改变返回类型。
- 保留消费侧注释而不是删掉：这是**唯一能拦住未来复发**的东西（模式表是会被持续扩充的）。
- 本缺陷是被"真 .env 泄露必须仍报"的**反向守卫测试**逼出来的 —— 说明"整条路径被跳过"
  这类失败在没有反向守卫时**不会**被普通用例发现。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/input_content_engines.py:1045`：

```python
            # 2026-09-21 修复：内层分组改成**非捕获组**（(?:...)）。
            # 原写法 `172\.(1[6-9]|...)` 带捕获组 ⇒ `re.findall` 对该模式返回**元组**列表，
            # 而下方 `for m in set(matches)` 会把元组直接喂给 `re.match(pattern, m)` ⇒
            # `TypeError: expected string or bytes-like object, got 'tuple'`。
            # 该异常发生在 .git/.env/备份/日志/robots 等分支**之前**的 `except: continue`，
            # 于是"正文里出现内网 IP 样式字符串"就会让**整条路径的所有检测被跳过**（漏报，
            # 本轮由"真 .env 泄露必须仍报"的反向守卫测试逼出来的真实缺陷）。
```

`src/vulnclaw/engines/input_content_engines.py:1061`：

```python
                    # 2026-09-21 防御：带捕获组的模式会让 re.findall 返回**元组**，
                    # 直接喂给 re.match 会 TypeError（并让整条路径检测被 except 跳过 ⇒ 漏报）。
```
