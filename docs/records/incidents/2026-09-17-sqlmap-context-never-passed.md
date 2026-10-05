# 2026-09-17 sqlmap：74 个 tamper 脚本与 `check_waf` 全是从未被调用的死代码，recon 指纹也从不传

- **原始位置**：
  - `src/vulnclaw/deepsec/sqlmap_wrapper.py:293`（`_WAF_TAMPER_MAP` / WAF → tamper 选型）
  - `src/vulnclaw/deepsec/sqlmap_wrapper.py:372`（recon / WAF 上下文 → 收敛型参数）
  - `src/vulnclaw/deepsec/sqlmap_wrapper.py:873`（recon 指纹 → `--dbms`）
- **结论（半句"为什么"）**：`thirdparty/sqlmap/tamper/` 有 74 个脚本，但全项目**从未传过 `--tamper`**；`check_waf()` 能识别 WAF 类型却**没有任何调用者** —— "知道有 WAF"这件事从未转化为任何检测能力，导致**有 WAF 的站 SQLi 基本哑火**；同理 recon 指纹从不传给 sqlmap ⇒ 它只能对所有方言盲试。

## 现象

- WAF 识别结果一直停留在"日志里说有 WAF"，检测侧毫无反应；
- sqlmap 每轮都对全方言盲试 ⇒ 请求更多、命中更慢；
- 有 WAF 的目标上 SQLi 检测几乎无产出。

## 根因

三处都是"**能力写好了但没有调用者**"：

| 资产 | 状态 |
|---|---|
| `check_waf()` | 能识别 cloudflare / safedog / 宝塔 / 阿里云 …，**零调用者**（死代码） |
| `tamper/` 74 个脚本 | 从不传给 `--tamper` |
| recon 指纹 → `--dbms` | 从不传，sqlmap 只能盲试所有方言 |

## 反例 / 不这么做会怎样

- 直接启用全部 74 个 tamper ⇒ 其中含 RCE / 文件读写 / 堆叠注入类脚本，会把"检测"变成"利用"，越过危险动作红线；
- 不区分 WAF 类型固定用一套 tamper ⇒ 对不匹配的 WAF 无效甚至更容易被拦；
- 把 recon 指纹传给 sqlmap 的同时也接上 `--os-shell` 等攻击类参数 ⇒ 直接违反 `core/danger_guard` 的黑名单纪律。

## 修法

- **激活 `check_waf`**：识别到 WAF 才启用对应的 tamper（本地存在性已校验 —— 名字写错会让 sqlmap 直接失败）；
- **安全边界（重要）**：tamper 表只选**纯语法混淆类**（注释替空格 / 大小写随机 / 字符编码 / 关键字版本化拼接），**不含任何 RCE、文件读写、堆叠注入类脚本** —— 用途是让 SQLi **检测**在 WAF 下能打进去，不是"利用"；
- **传入 `--dbms`**：由 recon 指纹限定方言，既省请求也更准；
- 设计取舍明确写死：只接"缩小尝试范围 / 提升注入可达性"的参数（dbms / technique / threads / tamper），**不接** `--os-shell` / `--file-read` / `--sql-query` 等攻击类参数。

## 为什么这样修

- 激活的是**已有死代码**而不是新增能力 ⇒ 能力面收敛（检测能力↑、利用能力不变）；
- tamper 白名单按"语法混淆"这一条线划界 ⇒ 与 `core/danger_guard` 的参数黑名单口径一致（另见 `2026-09-17-danger-param-gate-gap.md`）；
- `--dbms` 只缩小搜索空间，不改变注入语义 ⇒ 零新增风险。

## 原文摘录（迁移前逐字）

`src/vulnclaw/deepsec/sqlmap_wrapper.py`：

```python
    # ============================================================
    # WAF → tamper 选型（2026-09-17：激活此前**从未被调用**的 check_waf）
    # ============================================================
    # 实测背景：`thirdparty/sqlmap/tamper/` 有 74 个脚本，但全项目**从未传过 `--tamper`**；
    # `check_waf()` 能识别 WAF 类型（cloudflare/safedog/宝塔/阿里云…），却**没有任何调用者**
    # —— 属死代码。"知道有 WAF"这件事从未转化为任何检测能力，导致有 WAF 的站 SQLi 基本哑火。
    #
    # 安全边界（重要）：本表只选**纯语法混淆类** tamper
    # （注释替空格 / 大小写随机 / 字符编码 / 关键字版本化拼接），
    # **不含任何 RCE、文件读写、堆叠注入类脚本** —— 用途是让 SQLi **检测**在 WAF 下能打进去，
    # 不是"利用"。
    _WAF_TAMPER_MAP: Dict[str, List[str]] = {
```

```python
        # 2026-09-17：把 recon / WAF 上下文转成 sqlmap 的**收敛型**参数。
        # 设计取舍：这里只接"缩小尝试范围 / 提升注入可达性"的参数
        # （dbms / technique / threads / tamper 语法混淆），
        # **不接** --os-shell / --file-read / --sql-query 等攻击类参数 ——
        # 后者在 core/danger_guard 的黑名单里，必须显式放行才可用（本轮已补齐盲区）。
```

```python
        # 2026-09-17：recon 指纹 → `--dbms`。实测原先**从不把指纹传给 sqlmap**，
        # 于是它只能对所有方言盲试（请求更多、命中更慢）。限定方言既省请求也更准。
        if dbms:
            cmd.extend(["--dbms", str(dbms)])
```
