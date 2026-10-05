# 2026-09-17 `core.biz_oracle` 循环导入（eager import 把包初始化卡死）

- **原始位置**：`src/vulnclaw/core/biz_oracle/__init__.py:12`（懒导出）
- **结论（半句"为什么"）**：包初始化时 **eager import** `diff_oracle`，而 `diff_oracle` 顶层反向依赖 engines 层、engines 又反向依赖 `diff_oracle` ⇒ 形成环；触发面极广 —— **任何** `import vulnclaw.core.biz_oracle.identity_matrix` 的代码都会先执行 `__init__`，从而踏进这个循环。

## 现象

```
ImportError: cannot import name 'dual_session_probe' from partially initialized
module 'vulnclaw.core.biz_oracle.diff_oracle' (most likely due to a circular import)
```

调用链：

```
core.biz_oracle.__init__
  → diff_oracle
    → engines.auth_engines
      → engines.biz_oracle_engines
        → core.biz_oracle.diff_oracle   ← 仍是"部分初始化"的模块 ✗
```

## 根因

包的 `__all__` 承诺了 `dual_session_probe` / `oracle_verdict`，于是实现上就在 `__init__` 里直接 import 来满足这个承诺 —— **导出面与初始化期被绑死**。而依赖图本身是有环的，只要初始化期去走这条边就必然炸。

## 反例 / 不这么做会怎样

- 把 `__init__` 的 `__all__` 砍掉（只导出 `IdentityMatrix`）⇒ 破坏 `from vulnclaw.core.biz_oracle import dual_session_probe` 这类既有写法，改动面扩散到所有调用方；
- 改 `diff_oracle` 的 import 位置（函数内延迟 import）⇒ 要动实现模块，且 engines 侧的反向依赖仍在，容易按下葫芦浮起瓢。

## 修法

**保留** `from vulnclaw.core.biz_oracle import X` 的用法**完全不变**，但把 `diff_oracle` 的两个符号改为**按需加载**（PEP 562 模块级 `__getattr__`）：只有真正取用符号时才 import，从而打破初始化期的环。取到后写入 `globals()` 缓存，后续访问零开销。

## 为什么这样修

- PEP 562 是**语言级**支持的延迟导出机制 ⇒ 不需要动 `diff_oracle` / engines 的依赖结构，治的是"初始化期走了这条边"而不是"这条边存在"；
- 导出面一字不改 ⇒ 零调用方变更。

## 原文摘录（迁移前逐字）

`src/vulnclaw/core/biz_oracle/__init__.py`：

```python
懒导出（2026-09-17 修复循环导入）
--------------------------------
原实现在包初始化时 **eager import** `diff_oracle`；而 `diff_oracle` 顶层依赖
`engines.auth_engines`，engines 层又反向依赖 `core.biz_oracle.diff_oracle`，形成：

    core.biz_oracle.__init__
      → diff_oracle
        → engines.auth_engines
          → engines.biz_oracle_engines
            → core.biz_oracle.diff_oracle   ← 仍是"部分初始化"的模块 ✗

实测报错：

    ImportError: cannot import name 'dual_session_probe' from partially initialized
    module 'vulnclaw.core.biz_oracle.diff_oracle' (most likely due to a circular import)

触发面很广：**任何** `import vulnclaw.core.biz_oracle.identity_matrix` 的代码
（例如新增的多角色身份枚举测试）都会先执行本 `__init__`，从而踏进这个循环。

解法：保留 `from vulnclaw.core.biz_oracle import X` 的用法**完全不变**，
但把 `diff_oracle` 的两个符号改为**按需加载**（PEP 562 `__getattr__`）——
只有真正取用符号时才 import，从而打破初始化期的循环依赖。
```
