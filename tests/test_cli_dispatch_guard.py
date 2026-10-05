# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""CLI 子命令**可达性**守卫：`add_parser` 名字集合 == 分发白名单成员集合。

## 为什么要有这条守卫

`cli.py` 的顶层分发是**两段式**的（`main()` 开头）：

    if not argv or argv[0] in ("-h", "--help"):  ...
    elif argv[0] == "resume":            _run_scan_main(["--resume", *argv[1:]]); return
    elif argv[0] not in ("scan", "code", ...):   # ← 白名单
        _run_scan_main(argv); return             # ← 落到这里 = 被当成旧 scan.py 风格转发

于是产生一个**与"参数有没有被读"完全无关**的失效模式：
**`add_parser` 定义了子命令，但名字没进白名单 ⇒ 永远走不到那个 subparser**，
而是被转发给 `scan_main` 的 argparse（既无该位置参数也无对应 flag）⇒ **必然报错**。

实例（2026-10-04 修）：`autofix` 子命令有 parser（`cli.py` 的 `autofix_parser`）、
有消费分支（`elif args.command == "autofix"`）、有 `core/autofix.py::main` 入口，
**唯独漏进白名单** ⇒ `vulnclaw autofix --report x.json` 直接 argparse 报错。
静态扫"dest 有没有读取点"**看不见这类 bug**（它不是死参数，是死子命令），
但集合比较能**零误报**地拦住它：新加 `add_parser` 忘了进白名单 ⇒ 两侧不等 ⇒ 红。

## 为什么**不做**"每个 `add_argument` 的 dest 必须有 ≥1 读取点"守卫

这一条本轮**评估后否决**（team-lead 2026-10-04 拍板），因为它**必然误报**，
而**一个会误报的守卫比没有守卫更糟**——它会被加白名单绕过，或培养出
"这条又误报了"的忽略习惯，于是真缺陷也一并被忽略。

误报来源是**同名 dest 跨 parser 复用**：argparse 的 dest 只是 Namespace 属性名，
`--target` 可以同时是 `scan` 和 `baseline save` 的 dest。全仓按 dest 聚合读取点时，
`baseline save --target` 会因为 `args.target` **在 scan 分支被读**而判成"有读取"，
但 `baseline save` 的消费分支**一个都没读**——静态匹配漏判 ⇒ 反过来，机械守卫也会
在另一侧（把真有消费的当死、或把 A parser 的消费算给 B parser）乱报。

正确做法（人工、本轮已做）：**静态匹配只用来产出候选清单，
每个 parser 的消费分支必须逐个人工读一遍**。

## 这条方法论适用于所有"静态扫描配置项"的场景

不是 CLI 独有。踩过的同型坑：
- `settings` 扫描漏 `getattr(settings, f"phase_timeout_{name}_s")` 这类**动态访问族**
  （⇒ 该族只能整体进 `_KNOWN_DEAD` 豁免，而不是声称"看得见"）；
- `X = COOKIE_DIR` 这类"引用别处定义"**不产生本模块消费点**；
- 拿 `__all__` 当判据会把整文件跳过。

**判据**：凡是需要"跨作用域对齐名字"的机械统计，输出都只是**候选**，
必须有人工复核环节兜底；否则宁可退化成集合/签名这类**零误报**的断言。

（本守卫为纯 AST 静态检查：不 import `vulnclaw`，因此不写 `__pycache__`。）
"""
from __future__ import annotations

import ast
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI_PY = os.path.join(ROOT, "src", "vulnclaw", "cli.py")


def _load_tree() -> ast.Module:
    with open(CLI_PY, "r", encoding="utf-8") as fh:
        return ast.parse(fh.read(), filename=CLI_PY)


def _dispatch_whitelist(tree: ast.Module) -> set[str]:
    """取 `elif argv[0] not in (...)` 里的字符串元组 = 顶层子命令白名单。

    用**左操作数形状**（`argv[0]` 下标）定位，而不是"找任意 not in 元组"——
    `cli.py` 里还有 `if r.get("status") not in ("ok", "absent", ...)`
    这类同形比较，只按 not in + 字符串元组会误取。
    """
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        if not isinstance(node.ops[0], ast.NotIn) or len(node.comparators) != 1:
            continue
        left = node.left
        if not (isinstance(left, ast.Subscript)
                and isinstance(left.value, ast.Name) and left.value.id == "argv"
                and isinstance(left.slice, ast.Constant) and left.slice.value == 0):
            continue
        cmp = node.comparators[0]
        if isinstance(cmp, ast.Tuple) and cmp.elts and all(
            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in cmp.elts
        ):
            return {e.value for e in cmp.elts}
    raise AssertionError("cli.py 里没找到 `argv[0] not in (...)` 分发白名单——"
                         "分发逻辑被重构了，请同步本守卫的定位方式")


def _top_level_subparser_var(tree: ast.Module) -> str:
    """返回绑定 `parser.add_subparsers(dest="command", ...)` 结果的变量名。

    只认 `dest="command"`：mcp/tools/baseline/interop 还有一层层嵌套的
    `add_subparsers(dest="mcp_command")` 等，它们是**子命令的下级**，
    本就不该出现在顶层白名单里。
    """
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)):
            continue
        fn = node.value.func
        if not (isinstance(fn, ast.Attribute) and fn.attr == "add_subparsers"):
            continue
        dest = next((k.value for k in node.value.keywords if k.arg == "dest"), None)
        if isinstance(dest, ast.Constant) and dest.value == "command":
            tgt = node.targets[0]
            if isinstance(tgt, ast.Name):
                return tgt.id
    raise AssertionError("cli.py 里没找到 add_subparsers(dest='command')——"
                         "顶层子命令注册方式变了，请同步本守卫")


def _top_level_commands(tree: ast.Module) -> set[str]:
    var = _top_level_subparser_var(tree)
    names = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_parser"
                and isinstance(node.func.value, ast.Name) and node.func.value.id == var):
            continue
        first = node.args[0] if node.args else None
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            names.add(first.value)
    return names


def test_subcommands_match_dispatch_whitelist():
    """顶层 `add_parser` 名字集合 == 分发白名单成员集合（双向）。

    漏进白名单 ⇒ 死参数；多进白名单 ⇒ 转发给 scan_main 后必然 argparse 报错。
    两侧都断言，才能同时挡住"新增子命令忘进白名单"与"白名单写了不存在的子命令"。
    """
    tree = _load_tree()
    declared = _top_level_commands(tree)
    whitelist = _dispatch_whitelist(tree)

    # 守卫自身有效性：任一侧解析为空都说明定位失效，必须红而不是静默通过。
    assert declared, "未解析到任何顶层 add_parser——守卫定位失效"
    assert whitelist, "未解析到分发白名单——守卫定位失效"

    missing = sorted(declared - whitelist)
    extra = sorted(whitelist - declared)
    assert not missing, (
        "已定义 add_parser 但未进 cli.py 分发白名单 ⇒ 该子命令不可达："
        "vulnclaw <cmd> 会被转发给 scan_main 的 argparse 并必然报错。"
        "修法：把名字加进 main() 里 `argv[0] not in (...)` 元组。漏加=%r" % (missing,))
    assert not extra, (
        "分发白名单里的名字没有对应的顶层 add_parser ⇒ 转发给 scan_main 后必然"
        "argparse 报错（或是已删除子命令的残留）。请从元组里移除：%r" % (extra,))
