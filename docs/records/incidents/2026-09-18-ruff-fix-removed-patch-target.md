# 2026-09-18 `ruff --fix` 按 F401 删掉了测试的 monkeypatch 目标

- **原始位置**：`src/vulnclaw/modules/vuln_scanner/cross_verify.py:27`
- **结论（半句"为什么"）**：`import shutil` 在本模块里"看起来没用"（真正的用途是**作为测试的 monkeypatch 目标**），一次 `ruff --fix` 按 F401 把它删掉 ⇒ `tests/test_plan_e.py` 与 `test_cross_biz_rules_run_no_tool` 因 `AttributeError` 全红。

## 现象

`monkeypatch.setattr("vulnclaw.modules.vuln_scanner.cross_verify.shutil", fake_sh)` 依赖模块命名空间里**存在** `shutil` 这个名字。删掉 import 后：

```
AttributeError: <module '...cross_verify'> has no attribute 'shutil'
```

## 根因

静态检查（F401 = 导入未使用）看不到"运行时按字符串路径注入"这类**间接使用**：测试替换的是模块属性名，而该属性名恰好由一条 import 语句创建。删 import 在静态视角下完全正确，在动态视角下是删掉了一个接口。

## 反例 / 不这么做会怎样

- 只加 `# noqa: F401` 不写说明 ⇒ 下一个接手人（或下一次 `ruff --fix`）照样会删，因为注释没说清"为什么必须留"；
- 改成测试里 `import shutil` 再 patch 全局 ⇒ 失去了"只影响本模块"的隔离性，且 fake 会污染其它模块。

## 修法

保留 import 并写明用途：

```python
import shutil  # noqa: F401 - 看似未使用，实为测试的 monkeypatch 目标（勿删）
# ⚠️ 上面这行 import 不要删：tests/test_plan_e.py 通过字符串路径
#     monkeypatch.setattr("vulnclaw.modules.vuln_scanner.cross_verify.shutil", fake_sh)
# 替换本模块的 shutil 以模拟"工具缺失"分支。
```

## 为什么这样修

- `# noqa: F401` 让静态检查闭嘴，紧跟的两行注释让**人**闭嘴 —— 两者缺一都会复发；
- 不改测试、不改 patch 方式 ⇒ 零行为变更。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/vuln_scanner/cross_verify.py`：

```python
import shutil  # noqa: F401 - 看似未使用，实为测试的 monkeypatch 目标（勿删）
# ⚠️ 上面这行 import 不要删：tests/test_plan_e.py 通过字符串路径
#     monkeypatch.setattr("vulnclaw.modules.vuln_scanner.cross_verify.shutil", fake_sh)
# 替换本模块的 shutil 以模拟"工具缺失"分支。2026-09-18 一次 `ruff --fix` 曾按 F401
# 把它删掉，导致该测试与 test_cross_biz_rules_run_no_tool 报 AttributeError。
```
