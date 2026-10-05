# 2026-09-08 SPA 外壳关键词误判（假 404 / XSS 层 3）

本文件合并**同一根因**的两处注释：`engines/auxiliary_engines.py:127`（`is_fake_404`）与
`engines/web_xss_engines.py:470`（`_is_xss_reflected` 层 3）。

- **原始位置**：
  - `src/vulnclaw/engines/auxiliary_engines.py:127`（含 `:137` 的基线量级门限）
  - `src/vulnclaw/engines/web_xss_engines.py:470`
- **结论（半句"为什么"）**：SPA 大站的**软 404 外壳 / 外壳 JS** 里天然含有 `login`、`home`、`index`、`dashboard`、`admin`、`alert`、`script`、`eval` 这类宽泛词 ⇒ 任何基于"关键词命中"的判据在 SPA 上**结构性不可靠**，此前 Audible 软 404 外壳必含 `login/home` ⇒ **全站误判**。

## 现象

- `is_fake_404`：Audible 的软 404 外壳被判成"假 404 且包含正常内容" ⇒ 触发**消极区/退避**，
  整站探测被压住；
- XSS 层 3：payload 完全未回显时，裸词 `alert/script/eval` 命中 ⇒ 全站误报 XSS。

## 根因

两类判据都把"**页面里出现了某词**"当成"**发生了某语义**"：

| 判据 | 原写法的问题 |
|---|---|
| `is_fake_404` 的 `content_indicators` | 含 `home` / `index` / `dashboard` / `admin` —— 任意 SPA 外壳都有 |
| XSS 层 3 | 未回显时接受裸词 `alert` / `script` / `eval` —— SPA 外壳 JS 必含 |

## 反例 / 不这么做会怎样

- 只删关键词、不加替代判据：真 404 页里带正常内容的情形（真"假 404"）就漏了。
- 用"响应长度"一刀切：不同站点的外壳大小差异巨大，无法定阈值。

## 修法

### ① `is_fake_404`：改用**基线量级门限** + 收窄词表

```python
_peak = int(getattr(_bl, "sample_max_len", 0) or 0)
if _peak > 0 and n >= int(_peak * 0.8):     # 与限流判定同口径：采样峰值 x 0.8
    return False, ""
```

即：响应与正常页**同量级** ⇒ 视为 SPA 软 404 外壳（正常现象），**不判假 404**。
同时 `content_indicators` 收窄为**强登录信号词**，去掉 `home/index/dashboard/admin`。

### ② XSS 层 3：只接受"事件处理器=形态"

payload 完全未回显时，**仅接受 `onerror=` 这类"事件处理器=形态"的注入痕迹**；
裸词（`alert` / `script` / `eval`）不再构成命中。

## 为什么这样修

- 基线量级是**相对判据**：不需要为每个站点定绝对阈值，自适应目标自身规模，
  且与限流判定共用 0.8 这个口径（减少第二套魔法数）。
- `onerror=` 是**形态**不是**关键词**：它描述的是"注入点落在事件处理器属性上"这一结构事实，
  而 `alert` 只是字符串巧合 —— 结构信号在 SPA 上可靠，关键词不可靠。
- 与 `2026-09-21-info-leak-spa-catch-all.md` / `2026-09-21-oauth-false-positives.md`
  同一族问题：SPA 兜底页让"路径猜测 + 200 + 关键词"类判据集体失效。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/auxiliary_engines.py:127`：

```python
        """检测是否为假 404

        2026-09-08 修复（SPA 大站免误判）：
        - 若目标基线已学：响应与正常页同量级（>= 基线 min_text x 0.7）视为
          SPA 软404 外壳（正常现象），不再判假404。此前 Audible 软404 外壳
          必含 login/home 词 → 全站误判"假404包含正常内容" → 消极区/退避。
        - content_indicators 收窄为强登录信号词，去掉 home/index/dashboard/admin
          这类任意 SPA 外壳都含的宽泛词。
        """
```

`src/vulnclaw/engines/auxiliary_engines.py:137`：

```python
        # 2026-09-08: 基线量级门限（与限流判定同口径：采样峰值 x 0.8）。
        # SPA 软404 外壳 = 完整 UI 外壳，与正常页同量级 => 视为正常现象，不判假404。
        # 此前 Audible 软404 外壳必含 home/login 词 -> 全站误判 -> 消极区/退避。
```

`src/vulnclaw/engines/web_xss_engines.py:470`（`_is_xss_reflected` docstring 节选）：

```python
        层 3：payload 完全未回显时，仅接受"事件处理器=形态"（onerror=）的
              注入痕迹；裸词（alert/script/eval）不再构成命中——SPA 大站
              外壳 JS 必含这些词（2026-09-08 修复过一次全站误报，此处收紧
              残余面）。
```
