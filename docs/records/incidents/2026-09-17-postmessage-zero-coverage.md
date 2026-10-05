# 2026-09-17 postMessage 漏洞零覆盖 + origin 校验正则漏判

本文件合并**同一条能力线**的两处注释：`engines/web_xss_engines.py:612`（判据与正则设计）与 `:687`（调用点判定）。

- **原始位置**：`src/vulnclaw/engines/web_xss_engines.py:612`、`:687`
- **结论（半句"为什么"）**：全项目搜索 `postMessage` / `onmessage` **0 命中** ⇒ 这一类漏洞**完全零覆盖**；补上后初版又把 `e.origin.indexOf('https://ok')` 这种**属性访问**形态漏判成"未校验" ⇒ 把**安全实现**报成 postMessage 漏洞。

## 现象

1. 补线前：postMessage 类 DOM XSS 一条都报不出（零覆盖）；
2. 补线后初版：写了 origin 校验的站点被误报。

## 根因

### ① 零覆盖

DOM XSS 检测此前只覆盖 `location/hash/Storage` 等来源，没有 `message` 事件监听这一路。

### ② 初版正则漏判「属性访问」形态

```python
# 初版（错）：origin 后只允许空白
origin\s*(?:...|indexOf)
```

真实代码是 `e.origin.indexOf(...)` —— `origin` 与方法名之间有 **`.`**，
该 `.` 让正则整体失配 ⇒ "有校验"被判成"无校验"。

## 反例 / 不这么做会怎样

- **只凭"存在 message 监听"就报**：大量站点合法使用跨窗口通信 ⇒ 大面积误报。
  故判据设计为**三连、缺一不报**：① 有监听 + ② 无 origin 校验 + ③ 数据流入危险 sink。
- **正则限定变量名**（如只认 `e.origin`）：真实写法有 `evt.origin` / `event.originalEvent.origin`，
  会被漏判 ⇒ 同样把安全实现报成漏洞。
- **只要求 `origin` 出现**：`location.origin`（读值、非校验）会被误判成"已校验" ⇒ **漏报**。
  故要求 `origin` 后**紧跟** `.方法` 或比较符。

## 修法

`_ORIGIN_CHECK_RE` 覆盖三种常见校验形态：

| 形态 | 示例 |
|---|---|
| ① 属性访问（初版漏判的形态） | `e.origin.indexOf('https://ok')` |
| ② 直接比较 | `e.origin === 'https://ok'` / `!==` |
| ③ 字面量在左 | `'https://ok' === e.origin` |

## 为什么这样修

- 三连判据（监听 + 无校验 + 危险 sink）取自**可利用性**而非"特征存在性"：
  单有监听不是漏洞 —— **很多站点合法使用 postMessage**。
- 正则"不限变量名、但要求 origin 后紧跟 `.方法` 或比较符"是**在两种误判之间取平衡**：
  放宽变量名以覆盖真实写法（避免把安全实现误报），收紧后续字符以排除读值（避免漏报）。
- 两类误判方向相反，所以必须**同时**列出三种形态 —— 缺一即漏判。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/web_xss_engines.py:612`：

```python
    # ---------------- postMessage 漏洞组合判据（2026-09-17 补齐） ----------------
    # 查证背景：全项目搜索 `postMessage`/`onmessage` **0 命中** —— 这一类漏洞完全零覆盖。
    # 判据设计（**三连，缺一不报**）：单有消息监听**不是**漏洞，很多站点合法使用；
    # 只有"监听 + 无 origin 校验 + 数据流入危险 sink"三者同时成立才构成可利用条件。
    _MSG_LISTEN_RE = re.compile(
        r"addEventListener\s*\(\s*['\"]message['\"]|\.onmessage\s*=", re.I
    )
    #: origin 校验的常见写法（三种形态，缺一即漏判，务必都覆盖）：
    #:   ① `e.origin.indexOf('https://ok')` —— **属性访问**：`origin` 后是 `.` 再跟方法名。
    #:      ⚠️ 这是初版漏判的形态：写成 `origin\s*(?:...|indexOf)` 只允许空白，
    #:      而真实代码是 `origin.indexOf`，中间的 `.` 让正则整体失配 →
    #:      "有校验"被误判成"无校验"，进而把这个**安全实现**报成 postMessage 漏洞。
    #:   ② `e.origin === 'https://ok'` / `!==` —— 直接比较。
    #:   ③ `'https://ok' === e.origin` —— 字面量在左。
    #: 设计取舍：不限定变量名（`evt.origin`/`event.originalEvent.origin` 写法各异），
    #: 但要求 `origin` 后**紧跟** `.方法` 或比较符 —— 这样 `location.origin`（读值、
    #: 非校验）不会被误判成"已校验"。
```

`src/vulnclaw/engines/web_xss_engines.py:687`：

```python
        # postMessage 漏洞（2026-09-17 补齐 —— 此前全项目 `postMessage` 搜索 0 命中）。
        # 三连判定（有监听 + 无 origin 校验 + 数据流入危险 sink），**缺一不报**：
        # 仅凭"存在 message 监听"报关会把大量合法跨窗口通信误报成漏洞。
```
