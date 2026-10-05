# 2026-09-17 危险工具参数闸门盲区（sqlmap）

- **原始位置**：`src/vulnclaw/core/danger_guard.py:41`（`DANGEROUS_TOOL_PARAMS`）
- **结论（半句"为什么"）**：`--file-read` 的读取能力与 `--file-write` **同级**（"读凭据再横向"是常见攻击链前半段），`--sql-query` 是"改数据"而非只读，`--os-cmd` 与 `--os-shell` 同类——三条此前**全不在黑名单**，等于审批闸门漏了一条高危通道。

## 现象

实测发现（审计工具级危险参数注册表时）`DANGEROUS_TOOL_PARAMS["sqlmap"]` 只挡了 `--os-shell` / `--os-pwn` / `--priv-esc` / `--file-write` / `--file-dest`，**同一危害等级的其它参数可直接通过**。

## 根因

黑名单是"按名字举例"写成的，而不是"按能力分类"：

| 参数 | 实际能力 | 为什么危险 |
|---|---|---|
| `--file-read` | 读取目标任意文件 | 可读 `/etc/shadow`、应用配置里的数据库口令、云厂商 AK/SK |
| `--sql-query` | 执行任意 SQL（含 `UPDATE`/`DELETE`/堆叠） | 是"改数据"，不是只读 |
| `--os-cmd` | 单命令执行 | 与 `--os-shell` 同类，此前只挡了 shell |

## 反例 / 不这么做会怎样

- 只挡 `--os-shell` 会给人一种"已经挡住了命令执行"的错觉，而 `--os-cmd` 是等价通道。
- 只挡 `--file-write` 会漏掉 `--file-read`——**读**才是"拿到凭据再横向"的第一步，破坏性更隐蔽（不留写痕迹）。

## 修法

把 sqlmap 的黑名单补齐为按能力覆盖：

```python
"sqlmap": (
    "--os-shell", "--os-cmd", "--os-pwn", "--priv-esc",
    "--file-write", "--file-dest", "--file-read", "--sql-query",
),
```

命中即默认拒绝；仍可由 `DANGEROUS_ALLOW="sqlmap:--file-read"` 按**既有粒度**显式放行。

## 为什么这样修

- 保持"工具 + 参数"的审批粒度不变（`"tool:param"` 形态），只补条目 —— 零新增机制、零行为变更（除被多挡的三条）。
- 与 E5.2 联动：`--dangerous` / `DANGEROUS_ALLOW` 仍是**显式退出**通道，闸门本身只负责"默认拒绝"。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/danger_guard.py`：

```python
DANGEROUS_TOOL_PARAMS: Dict[str, tuple] = {
    # 2026-09-17 补齐（实测发现的**闸门盲区**）：
    #   --file-read ：读取目标任意文件 —— 可读 /etc/shadow、应用配置里的数据库口令、
    #                 云厂商 AK/SK。危害与 --file-write 同级（"读凭据再横向"是常见攻击链
    #                 前半段），但此前**不在黑名单**，等于闸门漏了一条；
    #   --sql-query ：执行任意 SQL 语句（含 UPDATE/DELETE/堆叠），是"改数据"而非"只读"；
    #   --os-cmd    ：与 --os-shell 同类（单命令执行），原先只挡了 shell 没挡它。
    # 仍可由 `DANGEROUS_ALLOW="sqlmap:--file-read"` 按既有粒度显式放行。
    "sqlmap": (
        "--os-shell", "--os-cmd", "--os-pwn", "--priv-esc",
        "--file-write", "--file-dest", "--file-read", "--sql-query",
    ),
```
