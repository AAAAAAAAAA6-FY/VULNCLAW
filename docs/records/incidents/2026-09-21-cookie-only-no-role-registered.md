# 2026-09-21 纯 Cookie 凭证不注册角色 ⇒ 整条认证态检测线瘫痪

- **原始位置**：
  - `src/vulnclaw/core/auth/session_manager.py:982`（`load_from_burp_plugin` 角色注册）
  - `src/vulnclaw/core/biz_oracle/identity_matrix.py:166`（`ensure_second_identity` 修复① 诊断信息误导）
- **结论（半句"为什么"）**：原实现**只有 `tokens` 非空时才 `add_session` 注册角色**，而 Burp 插件导出的**绝大多数就是纯 Cookie** ⇒ 凭证写进了 cookie_manager，但 `self.sessions` 始终为空 ⇒ `get_roles()` 返回 `[]` ⇒ 依赖"至少两个角色"的差分线（IDOR 双会话 / 越权 / 业务逻辑）**一条都没跑**。

## 现象

实测（13:47 那轮）：

```
load_from_burp_plugin 返回 3        ← 3 个域名凭证"加载成功"
日志：从Burp加载了 3 个角色的凭证   ← 看起来完全正常
get_roles() → []                    ← 实际一个角色都没有
IdentityMatrix.ensure_second_identity → 无主身份会话，差分无意义（跳过）
[IDOR] skipped: at least two roles are required
```

结果：**3 个可用身份白装，一条越权检测都没跑**，而报告上没有任何异常提示。

## 根因

角色注册的条件写成了 `if tokens:`（只看 token），而凭证分类逻辑把 `authorization` / `x-api-key` / `x-auth-token` / `api-key` 之外的**全部**归为 `cookies`。两类凭证只有一类会触发注册。

第二个放大器是**诊断信息误导**：`identity_matrix` 对"没有主身份"与"没有第二身份"打的是**同一条**「无可用第二身份」，排查时被这句话带偏过一次 —— 真凶其实是**角色表为空**，跟"有没有第二身份"无关。

## 反例 / 不这么做会怎样

- 只修注册条件、不修诊断文案 ⇒ 下次同类问题（例如角色名冲突）仍会被同一句误导；
- 只在 `load_from_burp_plugin` 返回值上做文章 ⇒ 返回值本来就是对的（3），问题在注册分支，改返回值会掩盖真相。

## 修法

- **只要有 Cookie 或 Token 就注册角色**（`if cookies or tokens:`），角色名 `burp_<host>`；
- 注册后打日志 `已注册角色 {role_name}（cookies=N tokens=M）` ⇒ 角色表是否为空变得可观测；
- `identity_matrix` 把"空角色表"单独说明，与"没有第二身份"区分开。

## 为什么这样修

- 注册是**幂等**的（`add_session` 按 role 覆盖），放宽条件不会重复造角色；
- 不改凭证分类逻辑（token 仍单独存 `token_dict`）⇒ 下游按 token 取值的路径零变更。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/auth/session_manager.py`：

```python
                    # 2026-09-21 修复（一处让整条认证态检测线瘫痪的静默缺陷）：
                    # 原实现**只有 `tokens` 非空时才 `add_session` 注册角色** ⇒ 纯 Cookie 凭证
                    # （Burp 插件导出的绝大多数就是纯 Cookie）只写进 cookie_manager，
                    # `self.sessions` 始终为空。后果链路：
                    #   `load_from_burp_plugin` 仍返回 3（域名数）→ 打印"从Burp加载了 3 个角色的凭证"
                    #   → 但 `get_roles()` 返回 `[]` → `IdentityMatrix.ensure_second_identity`
                    #   走到 `无主身份会话，差分无意义（跳过）` → 「IDOR-双会话」差分线被跳过，
                    #   经典 IDOR 引擎也打印 `[IDOR] skipped: at least two roles are required`。
                    #   实测（13:47 那轮）：3 个域名凭证加载成功，却一条越权检测都没跑。
                    # 现在：**只要有 Cookie 或 Token 就注册角色**（角色名 `burp_<host>`），
                    # 让 `get_roles()`/多角色路由/身份矩阵真正拿得到身份。
                    if cookies or tokens:
```

`src/vulnclaw/core/biz_oracle/identity_matrix.py`：

```python
        # 2026-09-21 修复①（诊断信息误导）：原实现对"没有主身份"与"没有第二身份"打同一条
        # 「无可用第二身份」，实测真凶其实是**角色注册为空**（cookie-only 凭证不注册角色，
        # 见 session_manager.load_from_burp_plugin 的修复）—— 排查时被这句话带偏过一次，
        # 所以把"空角色表"单独说明。
```
