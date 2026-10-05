# 2026-09-30 JS 沙箱：mkstemp 在 try 之外 ⇒ B 路静默降级 C 路

- **原始位置**：`src/vulnclaw/ai/js_retriever/triage.py:265`（`_sandbox_execute`）
- **结论（半句"为什么"）**：原实现把 `mkstemp` 放在 `try` **之外** ⇒ 临时目录/句柄异常会**穿透本函数"返回 dict + reason"的契约**、直接冒到 `triage()` 的兜底 ⇒ **B 路静默降级 C 路**，与"沙箱压根没跑起来"在结果里**无法区分**。

## 现象（2026-09-30 全量跑捕获）

```
exec = {'ok': False, 'safe': True, 'reason': 'exec_exception'}
```

而脱离 pytest 裸压 `_sandbox_execute` **20/20 全 `exec_ok`**
⇒ 失败确实发生在**临时文件层**，而不是 node 缺失或判据问题。

## 根因

函数的**契约**是"无论怎样都返回 `{"ok": ..., "safe": ..., "reason": ...}`"，
但创建临时文件这一步在 `try` 之外 ⇒ 它是唯一一个能**抛出去**的步骤，
异常冒到上层 `triage()` 的兜底 `except`，被统一记成 `exec_exception`。

⇒ 上层无法区分：
- 沙箱没跑起来（环境问题）；
- 沙箱跑起来但 JS 判定为不安全（确定性结论）；
- 临时文件瞬时故障（Windows 偶发 `OSError: [WinError 6] 句柄无效`）。

## 反例 / 不这么做会怎样

- 把所有异常都塞进"有界重试一次"：安全与**确定性**结论（unsafe / timeout / exec_error）
  重试只是浪费时间，且放大对目标的副作用。
- 把 mkstemp 挪进 try、但不在结果里区分原因：仍然无法把"瞬时故障"和"确定性失败"分开
  ⇒ 重试策略没有依据。
- 上层兜底保持原样：即便下层修好，上层仍会把一切失败压成同一个 `reason` ⇒ 可观测性依旧为零。

## 修法

1. `mkstemp` 移进 `try`（守住"返回 dict + reason"的契约）；
2. **有界重试一次，且只对 `exec_exception`**（瞬时故障：Windows 偶发 `WinError 6`，
   长会话 / 外部清理钩子叠加时更易现）；
3. 安全与确定性结论**一律不重试**：`unsafe_features_blocked` 已在上方直接返回；
   `timeout` / `exec_error` 是确定性结果。重试幂等（每次新建临时文件）。

## 为什么这样修

- 重试条件收窄到"瞬时故障"一个原因：重试的价值只在于对抗**非确定性**失败，
  对确定性结论重试是纯浪费（也违反"不做无收益的重复动作"）。
- 契约优先：一个函数对外承诺"返回 dict"，那么**任何**内部步骤都不该把异常抛出去
  —— 否则调用方的分支判断全部失效。
- 保留 `reason` 区分度：上层要能分辨"没跑"与"跑了但判否"，否则 B/C 两路的产出无法归因，
  报告里的"降级"会被误读成"没做"。

## 原文摘录（迁移前逐字）

`src/vulnclaw/ai/js_retriever/triage.py:265`：

```python
        # ⚠️ mkstemp 必须在 try 之内（2026-09-30 修）：原实现把它放在 try 之外，于是
        # 临时目录/句柄异常会**穿透本函数"返回 dict + reason"的契约**、直接冒到 triage()
        # 的兜底 ⇒ B 路静默降级 C，与"沙箱压根没跑起来"在结果里无法区分。
        # 实证（2026-09-30 全量跑捕获）：`exec={'ok': False, 'safe': True,
        # 'reason': 'exec_exception'}` —— 失败确在**临时文件层**而非 node/判据
        # （脱离 pytest 裸压 `_sandbox_execute` 20/20 全 exec_ok）。
        #
        # 有界重试一次，**只对 exec_exception**（瞬时故障：Windows 偶发
        # `OSError: [WinError 6] 句柄无效`，长会话/外部清理钩子叠加时更易现）。
        # 安全与确定性结论一律不重试：unsafe_features_blocked 已在上方直接返回；
        # timeout / exec_error 是确定性结果，重试只浪费时间。重试幂等（每次新临时...
```
