# 2026-09-18 PROJECT_ROOT 只上溯 3 级 ⇒ 实际指向 `<项目>/src`

- **原始位置**：`src/vulnclaw/core/logger.py:25`
- **结论（半句"为什么"）**：`src/vulnclaw/core/logger.py` 上溯 **4** 级才是项目根（`core → vulnclaw → src → <项目根>`），此前只上溯 3 级 ⇒ `PROJECT_ROOT` 实为 `<项目>/src` ⇒ `LOG_DIR` 落到 `src/_runtime_cache/logs/` —— **不在 `.gitignore` 内（污染仓库）**，且与 `paths.PROJECT_CACHE_DIR` 指向的目录不一致，**日志/审计被写到两个地方**。

## 现象

- 仓库里出现 `src/_runtime_cache/` 这个本该被忽略的目录；
- 同一轮扫描的日志分散在两个目录，排查时按 `paths.PROJECT_CACHE_DIR` 去找会找不到。

## 根因

层级推导写死成 3 级，而 src-layout（`src/vulnclaw/core/`）需要 4 级。这类常量在"目录结构调整后"不会报错，只会静默指错地方。

## 反例 / 不这么做会怎样

- 改成 `from ...paths import PROJECT_CACHE_DIR` ⇒ `core/logger.py` 是**底层模块**，引入 paths 会造成循环依赖（logger 被几乎所有模块 import）；
- 用 `os.getcwd()` ⇒ 工作目录不等于包位置（CLI 可从任意目录启动），更不可靠。

## 修法

按 **4 级**推导，并在注释里写明层级链：

```python
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))
```

刻意**不 import paths**（避免底层模块引入循环依赖）。

## 为什么这样修

- `__file__` 推导与工作目录无关，是包布局的唯一真相来源；
- 保持 `core/logger.py` 零内部依赖这一既有约束不动。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/logger.py`：

```python
# ===== 获取项目根目录 =====
# src/vulnclaw/core/logger.py → 上溯 **4** 级才是项目根：
#   core → vulnclaw → src → <项目根>
# ⚠️ 2026-09-18 修正：此前只上溯 3 级 ⇒ PROJECT_ROOT 实际为 `<项目>/src`
#   ⇒ LOG_DIR 落到 `src/_runtime_cache/logs/`（**不在 .gitignore 内，污染仓库**，
#   且与 paths.PROJECT_CACHE_DIR 指向的目录不一致，日志/审计被写到两个地方）。
#   此处不再 import paths（避免底层模块引入循环依赖），直接按 4 级推导。
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))
```
