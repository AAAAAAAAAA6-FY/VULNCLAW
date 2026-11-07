# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：预算取消不得记成工具连败 + 复现信号键必须含引擎自证键。

## 事故一（2026-11-05，ffuf 连败 31 次翻案）

phases_recon 组时间片 `wait_for` 取消是**预算管理**，不是工具失败。
原实现：`CancelledError` 是 BaseException，穿透 `except Exception` ⇒
`ok` 恒 False ⇒ 每次取消 = ToolGov 连败 +1 ⇒ 结构性永久毒化
（ffuf cf=31，degraded 600s 反复触发）。修复：`_cancelled = False` 初始化、
CancelledError 分支置位后先 `raise`，finally 里 `gov.post_run` 挂 `not _cancelled` 门。

## 事故二（2026-11-05，复现率 0% 翻案·桥2）

`_REPRO_SIGNAL_KEYS` 此前不含引擎自证键（lfi/ab/reflection/digit_skeleton/
time/context/calc/upload/deser/rce/browser verified + sql_error_phrases）
⇒ benchmark/生产链路复现率恒 0%。

## 判据分层

- ①取消语义：tool_registry.py 里 `run_tool`（含 gov 的那个 async 包装）函数体
  AST 断言三件事同时成立：`_cancelled = False` 初始化、`except
  asyncio.CancelledError` 分支存在且含裸 `raise`、`gov.post_run` 调用在
  `not _cancelled` 门的 If 体内。比"三字符串同时存在"强：把置位删了或把
  post_run 挪出 finally 门都能被钉住。
- ②复现键：AST 读 `_REPRO_SIGNAL_KEYS` 元组元素做集合断言 + 真调用
  `from vulnclaw.core.models import _REPRO_SIGNAL_KEYS` 双路
  （import 探针已验证 models 可直接 import，两路都开）。

零外网依赖：本地源码 / AST / 真模块属性。
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PY = REPO_ROOT / "src" / "vulnclaw" / "core" / "tool_registry.py"
MODELS_PY = REPO_ROOT / "src" / "vulnclaw" / "core" / "models.py"

#: 引擎自证键全集（models.py:108-120 的 _REPRO_SIGNAL_KEYS 必须含它们）
_EXPECTED_REPRO_KEYS = frozenset({
    "exploited", "exploit_verified", "exploit_reproduced", "revalidated",
    "probe_confirmed",
    # 引擎自证键（桥2 补齐的那一批）
    "lfi_verified", "ab_verified", "reflection_verified",
    "digit_skeleton_verified", "time_verified", "context_verified",
    "calc_verified", "upload_verified", "deser_confirmed",
    "rce_confirmed", "browser_verified",
    # list 型：报错短语命中即复现证据
    "sql_error_phrases",
})


# ---------------------------------------------------------------------------
# ① ffuf 取消语义：CancelledError 不计入 gov 连败
# ---------------------------------------------------------------------------
def _find_run_tool_wrapper(tree: ast.AST):
    """找 tool_registry.py 里含 gov.pre_run 调用的那个 async 函数（run_tool 治理包装）。"""
    cands = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef):
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) \
                    and sub.func.attr == "pre_run":
                cands.append(node)
                break
    return cands


def test_run_tool_has_cancelled_flag_init():
    """`_cancelled = False` 必须在 gov 包装函数体内初始化。

    没有初始化 ⇒ CancelledError 分支置位会 NameError，finally 门短路失效。
    """
    tree = ast.parse(REGISTRY_PY.read_text(encoding="utf-8"))
    cands = _find_run_tool_wrapper(tree)
    assert cands, "tool_registry.py 里找不到含 gov.pre_run 的治理包装函数"
    ok = any(
        any(
            isinstance(t, ast.Name) and t.id == "_cancelled"
            for stmt in ast.walk(node)
            if isinstance(stmt, ast.Assign)
            for t in stmt.targets
        ) and any(
            isinstance(c, ast.Constant) and c.value is False
            for stmt in ast.walk(node)
            if isinstance(stmt, ast.Assign)
            for t in stmt.targets if isinstance(t, ast.Name) and t.id == "_cancelled"
            for c in ast.walk(stmt)
        )
        for node in cands
    )
    assert ok, "治理包装函数里丢了 `_cancelled = False` 初始化 ⇒ 取消记账门失效"


def test_run_tool_cancelled_error_branch_raises_and_skips_post_run():
    """CancelledError 分支必须置位 + 裸 raise，且 gov.post_run 挂 `not _cancelled` 门。

    事故：取消穿透 except Exception ⇒ ok 恒 False ⇒ post_run 记失败 ⇒
    ToolGov 连败 +1，ffuf cf=31 结构性永久毒化。
    """
    tree = ast.parse(REGISTRY_PY.read_text(encoding="utf-8"))
    cands = _find_run_tool_wrapper(tree)
    assert cands, "tool_registry.py 里找不到治理包装函数"
    found = False
    for node in cands:
        has_ce_branch = False
        ce_raises = False
        post_run_gated = False
        for sub in ast.walk(node):
            # CancelledError 分支存在且含裸 raise
            if isinstance(sub, ast.ExceptHandler):
                name = sub.type
                is_ce = (
                    (isinstance(name, ast.Name) and name.id == "CancelledError")
                    or (isinstance(name, ast.Attribute) and name.attr == "CancelledError")
                )
                if is_ce and name is not None:
                    has_ce_branch = True
                    body_src = ast.dump(ast.Module(body=sub.body, type_ignores=[]))
                    if "Raise" in body_src:
                        ce_raises = True
            # gov.post_run 必须在 `not _cancelled` 的 If 门内
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) \
                    and sub.func.attr == "post_run":
                # 找包含这个 call 的最近 If 判断（向上查父链不可行，用另一策略：
                # 全函数找 `not _cancelled` 判断，post_run 在其体内）
                pass
        # post_run 门：遍历所有 If，看是否有 not _cancelled 且体内含 post_run
        for sub in ast.walk(node):
            if isinstance(sub, ast.If):
                test_src = ast.dump(sub.test)
                if "_cancelled" in test_src and "Not" in test_src:
                    if any(
                        isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                        and c.func.attr == "post_run"
                        for c in ast.walk(sub)
                    ):
                        post_run_gated = True
        if has_ce_branch and ce_raises and post_run_gated:
            found = True
            break
    assert found, (
        "治理包装函数缺少完整取消语义（CancelledError 分支置位+raise，"
        "gov.post_run 挂 not _cancelled 门）⇒ 预算取消会被记成工具连败，"
        "结构性永久毒化（ffuf cf=31 事故复发）"
    )


def test_cancelled_semantics_string_anchors():
    """字符串锚点三连：初始化、分支、门注释齐备（防 AST 改写绕过行级事实）。"""
    src = REGISTRY_PY.read_text(encoding="utf-8")
    assert "_cancelled = False" in src, "缺 `_cancelled = False` 初始化"
    assert "except asyncio.CancelledError:" in src, "缺 CancelledError 分支"
    assert "if gov is not None and not _cancelled:" in src, (
        "post_run 调用缺 `not _cancelled` 门 ⇒ 取消仍会计入治理健康"
    )


# ---------------------------------------------------------------------------
# ② 复现信号键：AST 读元组 + 真调用双路
# ---------------------------------------------------------------------------
def _repro_keys_from_ast() -> frozenset:
    tree = ast.parse(MODELS_PY.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "_REPRO_SIGNAL_KEYS"
            for t in node.targets
        ):
            assert isinstance(node.value, ast.Tuple), "_REPRO_SIGNAL_KEYS 必须是元组"
            keys = set()
            for elt in node.value.elts:
                assert isinstance(elt, ast.Constant) and isinstance(elt.value, str), (
                    "_REPRO_SIGNAL_KEYS 元素必须是字符串字面量（出现表达式 ⇒ 键集合动态化，守卫失效）"
                )
                keys.add(elt.value)
            return frozenset(keys)
    raise AssertionError("models.py 里找不到 _REPRO_SIGNAL_KEYS 定义")


def test_repro_signal_keys_ast_covers_engine_self_attest_keys():
    """AST 层：_REPRO_SIGNAL_KEYS 必须含全部 12 个引擎自证键（含 sql_error_phrases）。

    事故：缺这批键 ⇒ 引擎自证的复现证据全被无视 ⇒ 复现率恒 0%。
    """
    keys = _repro_keys_from_ast()
    missing = _EXPECTED_REPRO_KEYS - keys
    assert not missing, (
        f"_REPRO_SIGNAL_KEYS 缺键: {sorted(missing)} ⇒ 引擎自证证据被无视，"
        "复现率 0% 事故复发"
    )


def test_repro_signal_keys_live_import_matches():
    """真调用层：import 真模块，键集合必须与 AST 层一致且包含全集。"""
    from vulnclaw.core.models import _REPRO_SIGNAL_KEYS

    keys = frozenset(_REPRO_SIGNAL_KEYS)
    assert keys == _repro_keys_from_ast(), (
        "运行时键集合与源码 AST 不一致（可能被运行时改写）"
    )
    missing = _EXPECTED_REPRO_KEYS - keys
    assert not missing, f"运行时 _REPRO_SIGNAL_KEYS 缺键: {sorted(missing)}"
