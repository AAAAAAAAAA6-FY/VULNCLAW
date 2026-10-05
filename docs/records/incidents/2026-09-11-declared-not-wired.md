# 2026-09-11 声明 ≠ 接线：`param_discovery: [arjun]` 长期空转

- **原始位置**：`src/vulnclaw/core/data/tool_directory.yaml:192`（纪律条款）、`src/vulnclaw/modules/recon.py:111`（`run_ehole_finger_async` docstring 内的同源纪律）
- **结论（半句"为什么"）**：把工具写进治理清单**只是声明**，不等于它会被调用——本案由 5 处串联缺陷造成，工具"已声明但一次都没执行过"。

## 现象

`tool_directory.yaml` 的能力链 `param_discovery: candidates: [arjun]` 长期"已声明"，但 arjun **实际一次都没执行过**（全程空转，无报错、无日志、无告警）。

## 根因（5 处串联缺陷）

1. 可用性判定用 `shutil.which` 误判门禁（arjun 在 `thirdparty/` 子目录，`which` 找不到）；
2. 传了非法旗标 `--timeout`；
3. `default_args` 里带了非法旗标 `--silent`；
4. `run_tool` 按**裸可执行名**解析不到子目录下的可执行文件；
5. 结果 JSON 的键名认错。

五处**任何一处单独存在都只是"不生效"**，叠加起来就是"声明了但静默永不执行"——没有任何异常抛出，因此不会被发现。

## 反例 / 不这么做会怎样

- 同型缺陷在本项目**反复出现**（后来 EHole、waybackurls、nuclei 都中过同一类招），所以本条被提升为**大写纪律**而不是单点修复。
- 危害不是"少一个工具"，而是**能力矩阵失真**：报表/能力候选链声称具备的能力与实际执行不一致 ⇒ 覆盖度结论不可信。

## 修法（纪律条文）

把某工具写进 `tool_directory.yaml` 后，**必须同时确认**：

1. 可用性判定走 `core.tool_registry.tool_available`（**禁止 `shutil.which`**）；
2. 调用旗标与该工具 `-h` 的**实际输出**一致；
3. 结果解析对得上该工具**真实输出结构**。

回归守卫：`tests/test_tool_wiring_regressions.py`（工具声明 ↔ 调用点必须对得上，且各清单与治理目录一致）。

## 为什么这样修

- 这三条正好对应上面 5 处缺陷的抽象：**门禁 / 参数 / 解析**。缺任何一条都会退回"静默空转"。
- 用**机械守卫**代替人工 review：本项目历史上多个"测试全绿但功能从未生效"的缺陷，都是靠这类守卫才暴露出来。

## 同源纪律（挂在 `modules/recon.py` 的 EHole 上）

`run_ehole_finger_async` 是这套纪律的一个样板实现，包含"实测旗标"与"无命中不落盘"两个具体事实。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/data/tool_directory.yaml`：

```yaml
# ⚠️ 声明 ≠ 接线（大写纪律，源于实测事故 2026-09-11）：
#   `param_discovery: candidates: [arjun]` 曾长期"已声明但全程空转"——arjun 实际
#   一次都没执行过，由 5 处串联缺陷造成（shutil.which 误判门禁 / --timeout 非法旗标 /
#   default_args 里 --silent 非法 / run_tool 按裸可执行名解析不到子目录 / 结果 JSON 键名
#   认错）。教训：把某工具写进本文件后，必须同时确认
#     ① 可用性判定走 core.tool_registry.tool_available（禁止 shutil.which）
#     ② 调用旗标与该工具 `-h` 实际输出一致
#     ③ 结果解析对得上该工具真实输出结构
#   回归测试见 tests/test_tool_wiring_regressions.py。
```

`src/vulnclaw/modules/recon.py`（`run_ehole_finger_async` docstring）：

```
接线纪律（源于 2026-09-11 事故）：
  · 可用性判定走 core.tool_registry.tool_available（禁止 shutil.which）
  · 旗标对齐 `EHole finger -h` 实测：`-l <文件>`、`-o <file.json>`、`-t <线程>`
  · 结果解析：EHole **无命中时不落盘**，因此读不到文件按"无指纹"处理（不是失败）
```
