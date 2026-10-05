# 2026-09-19 工具孤儿进程：超时只取消等待、扫描被强杀时 finally 根本不执行

- **原始位置**：
  - `src/vulnclaw/core/tool_registry.py:558`（`_kill_process_tree`）
  - `src/vulnclaw/core/tool_registry.py:256`（`reap_orphan_tools` 背景与匹配判据二次修正）
- **结论（半句"为什么"）**：超时路径只 `asyncio.wait_for` 取消等待、**从不终止子进程** ⇒ katana/nuclei/ffuf 继续在后台跑（实测残留 3 个 katana 孤儿）；更狠的是**扫描进程被强杀**时 Python 的 `finally` 根本不执行 ⇒ 连 `_kill_process_tree` 都没机会跑，只能靠启动期兜底。

## 现象

- 任务管理器可见：超时/取消后 katana / nuclei 仍在跑；
- 强杀扫描进程后，下次启动仍能看到上一轮的工具进程（累积吃 CPU / 内存 / 连接数）。

## 根因

两层缺口：

1. **取消 ≠ 终止**：`asyncio.wait_for` 只让等待方抛 `TimeoutError`，子进程句柄没人动；
2. **强杀绕过 finally**：`finally` 依赖解释器正常展开，被 TerminateProcess / 崩溃打断时不会执行 ⇒ 需要**启动期清扫**这一独立机制。

`reap_orphan_tools` 首版还有第三个坑：匹配判据写成"exe 路径在 `thirdparty/` 下" ⇒ 漏掉装在别处的工具（**实测 katana 实际位于 `C:\Users\<u>\go\bin\katana.exe`，不在 thirdparty**）⇒ 首版清理返回 0 个。

## 反例 / 不这么做会怎样

- 只杀本体不杀子孙 ⇒ 工具自己 spawn 的子进程（nuclei 的模板加载器、katana 的浏览器）仍在跑；
- 清理判据放宽成"任何非系统进程" ⇒ 误杀用户其它程序（不可接受）；
- 只清理"父进程不存在的" ⇒ 这个条件其实是**必须**的：父进程仍活着说明归属某个正在跑的扫描，跳过才不会打断并发扫描。

## 修法

- `_kill_process_tree`：先杀**子孙**（`psutil.children(recursive=True)`，覆盖孙进程），再杀本体；psutil 不可用时退回 Windows `taskkill /F /T`。清理失败**绝不影响**异常语义（调用方仍收到 `TimeoutError`）；
- `reap_orphan_tools`：启动期调用一次，匹配判据改为**按"本项目已声明工具的可执行文件名"**（`tools.yaml` / `tools_auto.yaml` 的工具名及其解析出的 exe 名）；
- 安全边界（绝不误杀）：只处理**已声明工具**的进程名；只处理**父进程不存在**的进程。

## 为什么这样修

- 三层清理（超时 → 强杀 → 启动期兜底）覆盖进程生命周期的三个断点，缺一层就会漏一种场景；
- 匹配判据从"路径"改成"已声明工具名" ⇒ 与治理清单同源，装在哪都能认出来。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/tool_registry.py`：

```python
async def _kill_process_tree(proc, tool_name: str = "") -> None:
    """杀掉工具子进程的**整棵进程树**（2026-09-19 修复孤儿进程泄漏）。

    为什么必须做：`_sandbox_local` 原实现超时时只用 `asyncio.wait_for` 取消等待，
    **从不终止子进程** ⇒ 工具超时/任务取消后 katana/nuclei/ffuf 继续在后台跑
    （任务管理器可见，实测残留 3 个 katana 孤儿；累积会吃 CPU/内存/连接数）。
    先杀子孙（psutil.children(recursive=True)，覆盖工具自己 spawn 的孙进程），再杀本体；
    psutil 不可用时退回 Windows `taskkill /F /T`。清理失败**绝不影响**异常语义（调用方仍收到 TimeoutError）。
    """
```

```python
def reap_orphan_tools() -> int:
    """清理"父进程已消失"的工具残留进程；扫描启动时调用一次。

    背景（2026-09-19 实测定案）：工具超时/取消路径的泄漏已由 `_kill_process_tree` 堵住，
    但**扫描进程被强杀**（任务管理器 / 外部 Terminate / 崩溃）时 Python 的 finally 根本
    不执行 ⇒ 子工具成为孤儿继续跑（实测残留 katana/nuclei 等，累积吃 CPU/内存/连接数）。
    本函数做启动期兜底清理。

    匹配判据（2026-09-19 二次修正）：**按"本项目已声明工具的可执行文件名"匹配**，
    而不是"exe 路径在 thirdparty/ 下"——后者会漏掉装在别处的工具（实测 katana 实际位于
    `C:\\Users\\<u>\\go\\bin\\katana.exe`，不在 thirdparty，导致首版清理返回 0 个）。
    安全边界（绝不误杀）：
      - 只处理**已声明工具**的进程名（`tools.yaml` / `tools_auto.yaml` 的工具名及其解析出的 exe 名），
        系统进程、其它程序一律不碰；
      - 只处理**父进程不存在**的进程——父进程仍活着说明归属某个正在跑的扫描，跳过。
    """
```
