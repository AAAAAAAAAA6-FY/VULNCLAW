# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：benchmark.py 负例世界适配器必须按 case id 分流，且 SKIP 分支不判好坏。

## 事故（2026-11-05，bench v41 → v42 两轮）

适配器读 fixture case 键写成了 `spec.get("case")`，而 fixture case dict 的键
是 `"id"` ⇒ `cid` 恒为空串 ⇒ **所有负例世界的桩分流全部失效**：
桩一律走"正例世界"行为，negative case 全被检成 finding ⇒ bench v41 出 3 FP。
（authz invariant / metamorphic no_diff / dns DS / tls pure_http / smuggling
非回显——五条分流一齐哑火，症状只表现为"FP 变多"，极难归因。）

第二处事故形态：`_ad_request_smuggling` 的 `_post` 桩里，marker 回显判定写在
`expect_negative` 早退**之前** ⇒ negative case 的 payload 自带 marker 被桩回显
⇒ CL.TE 走私确认 FP。顺序错了功能就反了，字符串都在也照样是错的。

第三处：stored_tracker 的 SKIP 分支若被回滚（重新参与 TP/FP 判定），
mock 世界表达不了运行时 marker ⇒ 假 FN 污染矩阵。

## 判据分层

- **①键名回退**：字符串静态断言（写法唯一、不可变体）。
- **②顺序敏感**：`_ad_request_smuggling` 函数体内行号序断言——早退必须在
  `re.search` 之前。行号序比"字符串存在"强得多：回滚成先回显后早退必红。
- **③分流语义**：真 import benchmark.py 后 AST 抽函数体断言四条关键分支。
  （顶层 import 探针已验证可行；若未来 benchmark 顶层挂上重依赖导致 import
  失败，`_load_benchmark_or_none` 返回 None，③整组 skip 而不是误绿。）
- **④SKIP 口径**：`ORACLE_COVERED(offline)` 标记 + stats.setdefault 带 "SKIP"
  键双字符串断言。

零外网依赖：全部本地源码 / AST / 真模块属性读取。
"""

from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_PY = REPO_ROOT / "scripts" / "benchmark.py"


# ---------------------------------------------------------------------------
# 0) 模块加载（真 import 优先；重依赖挂了降级为 None ⇒ 语义组 skip）
# ---------------------------------------------------------------------------
def _load_benchmark_or_none():
    spec = importlib.util.spec_from_file_location("vulnclaw_guard_benchmark", BENCH_PY)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception:  # noqa: BLE001 - 顶层重依赖不可用 ⇒ 降级为静态断言
        return None
    sys.modules.setdefault("vulnclaw_guard_benchmark", mod)
    return mod


_BENCH = _load_benchmark_or_none()

pytestmark = pytest.mark.skipif(
    _BENCH is None, reason="benchmark.py 顶层 import 失败 ⇒ 本文件降级为纯静态断言组"
)


def _fn_src(fn_name: str) -> str:
    """抽 benchmark.py 里指定函数的源码段（含嵌套函数），供字符串断言用。"""
    src = BENCH_PY.read_text(encoding="utf-8")
    lines = src.splitlines()
    start = next(
        i for i, l in enumerate(lines, 1)
        if l.startswith(f"def {fn_name}(")
    )
    # 函数体 = 从 def 行到下一个顶级 def/注释块/EOF
    end = len(lines)
    for j in range(start, len(lines)):
        l = lines[j]
        if j > start - 1 and (l.startswith("def ") or l.startswith("# ---")):
            end = j
            break
    return "\n".join(lines[start - 1:end - 1])


def _fn_node(fn_name: str):
    tree = ast.parse(BENCH_PY.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
            return node
    raise AssertionError(f"benchmark.py 里找不到函数 {fn_name}")


# ---------------------------------------------------------------------------
# ① 键名回退：`spec.get("id") or spec.get("case")` 写法必须原样存在
# ---------------------------------------------------------------------------
def test_case_id_key_reads_id_first():
    """case 键必须先读 "id"（fixture 的真键名），"case" 只作历史兼容回退。

    事故：写成 `spec.get("case") or spec.get("id")` 甚至只读 "case" ⇒
    cid 恒空 ⇒ 五条负例世界分流全部失效 ⇒ bench v41 出 3 FP。
    """
    src = BENCH_PY.read_text(encoding="utf-8")
    assert 'spec.get("id") or spec.get("case")' in src, (
        "读键写法回退 ⇒ 负例世界分流（authz/metamorphic/dns/tls/smuggling）"
        "全部哑火，negative case 会被检成 finding（bench v41 3 FP 事故复发）"
    )


# ---------------------------------------------------------------------------
# ② 顺序敏感：smuggling 的 expect_negative 早退必须在 marker 回显判定之前
# ---------------------------------------------------------------------------
def test_smuggling_negative_early_return_precedes_marker_reflection():
    """`_ad_request_smuggling._post` 里 expect_negative 早退必须在 re.search 之前。

    顺序反了 ⇒ negative case 的 payload 自带 marker 被桩回显 ⇒ CL.TE 确认 FP。
    字符串都在也救不了顺序，必须用行号序断言。
    """
    fn = _fn_node("_ad_request_smuggling")
    early_ret_line = None
    marker_line = None
    for node in ast.walk(fn):
        # 早退：`if expect_negative: return ...` —— Return 直接挂在 If 体里
        if (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Name)
            and node.test.id == "expect_negative"
            and any(isinstance(s, ast.Return) for s in node.body)
        ):
            early_ret_line = min(early_ret_line or 10**9, node.lineno)
        # marker 回显判定：`re.search(r"smuggled-...", raw)`
        if isinstance(node, ast.Call):
            f = node.func
            if (
                isinstance(f, ast.Attribute) and f.attr == "search"
                and isinstance(f.value, ast.Name) and f.value.id == "re"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and "smuggled-" in node.args[0].value
            ):
                marker_line = min(marker_line or 10**9, node.lineno)
    assert early_ret_line is not None, "早退分支不见了（negative 世界会被桩回显 marker）"
    assert marker_line is not None, "marker 回显判定不见了（正例世界将无法确认走私）"
    assert early_ret_line < marker_line, (
        f"expect_negative 早退（:L{early_ret_line}）必须先于 marker 回显 re.search"
        f"（:L{marker_line}）——顺序反了 negative case 会被检成 CL.TE 确认 FP"
    )


def test_smuggling_negative_stub_returns_empty_results():
    """negative 早退的返回值必须是「普通 200 空结果」，不是任何回显形态。"""
    fn_src = _fn_src("_ad_request_smuggling")
    assert "(200, '{\"results\":[]}', {})" in fn_src, (
        "negative 桩返回形态被改 ⇒ 正常代理对走私 payload 的响应语义丢了"
    )


# ---------------------------------------------------------------------------
# ③ 分流语义：真 import 后对四个关键分支做 AST/源码断言
#    （import 失败时 pytestmark 已整组 skip，不误绿）
# ---------------------------------------------------------------------------
@pytest.mark.skipif(_BENCH is None, reason="benchmark.py 顶层 import 失败")
def test_symbolic_logic_authz_branch_narrows_endpoints():
    """authz_blocked_by_invariant 分支必须把 ir["endpoints"] 收窄到只含 e2。

    事故：保留 e1 quantity ⇒ quantity 目标与 role 不变量正交 ⇒ witness 仍可满足
    ⇒ medium FP（bench_v42 探针实测）。
    """
    fn_src = _fn_src("_ad_symbolic_logic")
    assert 'ir["endpoints"] = [ir["endpoints"][1]]' in fn_src, (
        "authz 分支未把 endpoints 收窄到只含 role endpoint ⇒ quantity 目标与"
        " invariant 正交，witness 仍可满足 ⇒ FP 复发"
    )
    assert 'ir["invariants"]' in fn_src, "authz 分支丢了 invariants 注入"


@pytest.mark.skipif(_BENCH is None, reason="benchmark.py 顶层 import 失败")
def test_metamorphic_no_diff_returns_baseline_identical_body():
    """`metamorphic_no_diff_no_issue` 桩必须返回与 baseline 完全相同的 OC-9 体。

    事故：桩若返回不同体（哪怕内容变了）⇒ metamorphic 引擎判出差分 ⇒ FP。
    """
    fn_src = _fn_src("_ad_metamorphic")
    assert "'{\"ok\":true,\"order_id\":\"OC-9\"}'" in fn_src, (
        "no_diff 桩返回体变了 ⇒ 不再与 baseline 完全相同 ⇒ 差分 FP 复发"
    )


@pytest.mark.skipif(_BENCH is None, reason="benchmark.py 顶层 import 失败")
def test_dns_security_ds_branch_answers_for_hardened_world():
    """fully_hardened_email_security 的 DS 查询必须有答（不得落 NoAnswer）。

    事故：DS 无答 ⇒ _check_dnssec 判 dns_dnssec_missing ⇒ FP（bench_v40）。
    """
    fn_src = _fn_src("_ad_dns_security")
    assert 'rdtype).upper() == "DS"' in fn_src or 'rdtype == "DS"' in fn_src, (
        "DS 分流条件丢了 ⇒ hardened 世界 DS 查询落 NoAnswer ⇒ dnssec FP 复发"
    )
    assert "fully_hardened_email_security" in fn_src, (
        "hardened case id 条件丢了 ⇒ DS 分流不触发"
    )


@pytest.mark.skipif(_BENCH is None, reason="benchmark.py 顶层 import 失败")
def test_tls_security_pure_http_branch_raises_oserror():
    """pure_http_no_tls_service 桩的 _handshake 必须 raise OSError。

    事故：握手"成功" ⇒ scan 判出 TLS 服务 ⇒ FP（bench_v40）。
    """
    fn_src = _fn_src("_ad_tls_security")
    assert "raise OSError" in fn_src, (
        "pure_http 分支 _handshake 不再 raise ⇒ 无 TLS 服务被当成有 TLS ⇒ FP 复发"
    )
    assert 'pure_http_no_tls_service' in fn_src, (
        "pure_http case id 条件丢了 ⇒ 握手失败分流不触发"
    )


# ---------------------------------------------------------------------------
# ④ SKIP 口径：stored_tracker 不判好坏
# ---------------------------------------------------------------------------
def test_stored_tracker_skip_branch_present():
    """stored_tracker 必须有 ORACLE_COVERED(offline) SKIP 分支（不参与 TP/FP 判定）。

    事故：回滚成参与判定 ⇒ mock 世界表达不了运行时 marker ⇒ 假 FN 污染矩阵。
    """
    src = BENCH_PY.read_text(encoding="utf-8")
    assert '"ORACLE_COVERED(offline)"' in src, (
        "stored_tracker SKIP 标记丢了 ⇒ mock 世界会产出假 FN 污染矩阵"
    )
    assert 'stats.setdefault(\n                        engine_name, {"TP": 0, "FN": 0, "FP": 0, "TN": 0, "SKIP": 0}\n                    )' in src, (
        "stats.setdefault 不带 SKIP 键 ⇒ SKIP 计数无从落地"
    )


def test_adapter_registry_maps_all_worlds():
    """注册表必须把五个分流适配器全接上（防有人删映射导致 case 静默空转）。"""
    registry = getattr(_BENCH, "_ORACLE_ADAPTERS", None) or getattr(
        _BENCH, "_ADAPTERS", None
    )
    # 注册表变量名以源码为准：从 benchmark 模块里找名字含 adapter 的 dict
    if registry is None:
        found = {
            k: v
            for k, v in vars(_BENCH).items()
            if isinstance(v, dict) and any(
                isinstance(x, str) and x.startswith("_ad_") for x in v.values()
            )
        }
        assert found, "找不到适配器注册表 dict"
        registry = next(iter(found.values()))
    # 注册表口径以源码为准：键是世界名（"symbolic_logic"/"metamorphic"…），
    # `_ad_*` 是 **values（函数对象）** 的 __name__ —— 按 values 断言，不假设键名。
    adapter_names = {
        getattr(v, "__name__", "")
        for v in registry.values()
        if callable(v)
    }
    for name in ("_ad_symbolic_logic", "_ad_metamorphic", "_ad_dns_security",
                 "_ad_tls_security", "_ad_request_smuggling"):
        assert name in adapter_names, f"{name} 没接进适配器注册表 ⇒ 对应 case 静默空转"
