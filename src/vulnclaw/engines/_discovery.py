# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""引擎目录自动发现（平台扩展点，2026-10-14）。

## 为什么要这个模块（真实事故族）

本仓历史上**两套**引擎注册机制并存，各自独立维护：

  ① `vulnclaw/engines/__init__.py` —— 手写 import 清单（30 相对 + 10 绝对），
     末尾用 `globals()` 汇总成 `ENGINE_REGISTRY`。**新增引擎必须手改本文件**，
     否则「注册表里不存在」；
  ② `vulnclaw/core/scanner.py::_do_load_engines` —— 真·目录发现
     （`glob(...)` + `importlib` + `inspect.getmembers`）。

`__init__.py:229-232` 自己写着这条风险：「新增引擎若忘了进池，会"注册但不跑"」。
2026-09-16 真的发生过（运行时 86 vs 注册表 83）。
实测（2026-10-14）：两套口径当前**恰好等价**（94 = 94，双向差集为空），
但这份等价完全靠人工同步维持 —— 这是**扩展性缺陷**，不是正确性问题。

## 本模块的契约

`discover_engine_modules()`   → 引擎目录下应被加载的模块名（有序、去重）
`discover_engine_classes()`   → 模块名 → {引擎名: 引擎类}（含 abstract 标记）

**只做发现，不做实例化** —— 实例化与 `on_load()` 副作用仍归 `core/scanner.py`
（那条路径有预算、有日志、有失败隔离）。本模块纯 stdlib，不 import 任何
`vulnclaw.core.*`，因此可被 `engines/__init__.py` 在最早期安全调用（无环）。

## 稳定性约定（改这里前先读）

· 任何单模块 import 失败 ⇒ **只记 warning 并继续**，绝不让一个坏引擎拖垮全包；
· 目录顺序固定（`sorted`），保证注册表在不同机器/不同次运行**完全一致**；
· `base.py` / `__init__.py` 永不作为引擎模块加载（前者是基类，后者是本包本身）；
· 抽象类不视为「已注册引擎」，但会出现在 `abstract` 里供自检报告。
"""

from __future__ import annotations

import glob
import importlib
import inspect
import os
from typing import Any, Dict, List, Optional, Tuple

#: 引擎包目录的绝对路径（本文件所在目录）
ENGINES_DIR = os.path.dirname(os.path.abspath(__file__))

#: 永不作为引擎模块加载的文件（基类定义 / 包自身）
_SKIP_MODULES = frozenset({"__init__.py", "base.py"})

#: 本模块自身也不该被当引擎模块
_SKIP_STEMS = frozenset({"_discovery"})


def engine_module_names(engines_dir: Optional[str] = None) -> List[str]:
    """返回引擎目录下**应被加载**的模块名（有序、去重、不含包名前缀）。

    稳定性：只读目录列表，不 import 任何东西 —— 可在包加载最早期调用。
    """
    root = engines_dir or ENGINES_DIR
    names: List[str] = []
    for path in sorted(glob.glob(os.path.join(root, "*.py"))):
        base = os.path.basename(path)
        if base in _SKIP_MODULES:
            continue
        stem = base[:-3]
        if stem in _SKIP_STEMS:
            continue
        names.append(stem)
    return names


def discover_engine_classes(
    base_cls: Any,
    engines_dir: Optional[str] = None,
    package: str = "vulnclaw.engines",
    logger: Any = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """发现全部引擎类。

    返回 `(registered, report)`：

      · `registered` —— `{引擎name: 引擎类}`，**只含可实例化的具体引擎**
        （抽象类不入表，与 `ENGINE_REGISTRY` 既有语义一致）；
      · `report`     —— `{"discovered": [...], "abstract": [{name, class}],
                          "failed": [{module, error}]}`，供可达性自检与报告使用。

    判定规则与 `core/scanner.py::_do_load_engines` **逐条对齐**（同一份语义，
    避免两套口径再次漂移）：
      1. 类定义在**该模块自身**（`__module__ == 模块名`）—— 排除 import 进来的；
      2. 是 `base_cls` 的真子类（不是基类本身）；
      3. 有 `name` 属性；
      4. `inspect.isabstract` 为真 ⇒ 记入 abstract，不进注册表。
    """
    registered: Dict[str, Any] = {}
    discovered: List[str] = []
    abstract: List[Dict[str, str]] = []
    failed: List[Dict[str, str]] = []

    for stem in engine_module_names(engines_dir):
        mod_name = f"{package}.{stem}"
        try:
            module = importlib.import_module(mod_name)
        except Exception as exc:  # noqa: BLE001 - 单模块失败绝不影响整包
            failed.append({"module": stem, "error": f"{type(exc).__name__}: {exc}"})
            if logger is not None:
                logger.warning(f"⚠️ 引擎模块加载失败 {stem}.py: {exc}")
            continue

        for _, cls in inspect.getmembers(module, inspect.isclass):
            if cls is base_cls:
                continue
            if getattr(cls, "__module__", None) != module.__name__:
                continue
            try:
                if not issubclass(cls, base_cls):
                    continue
            except TypeError:
                continue
            if not hasattr(cls, "name"):
                continue
            ename = str(getattr(cls, "name", cls.__name__))
            discovered.append(ename)
            if inspect.isabstract(cls):
                abstract.append({"name": ename, "class": cls.__name__})
                continue
            # 同名冲突：先到者胜（目录序固定 ⇒ 结果可复现），并告警
            if ename in registered and registered[ename] is not cls:
                if logger is not None:
                    logger.warning(
                        f"⚠️ 引擎名重复 '{ename}'：{registered[ename].__module__} "
                        f"与 {cls.__module__} 同名，保留先发现者")
                continue
            registered[ename] = cls

    report: Dict[str, Any] = {
        "discovered": discovered,
        "abstract": abstract,
        "failed": failed,
    }
    return registered, report


__all__ = ["ENGINES_DIR", "engine_module_names", "discover_engine_classes"]
