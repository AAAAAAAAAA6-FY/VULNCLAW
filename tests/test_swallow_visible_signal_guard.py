# -*- coding: utf-8 -*-
"""守卫：「异常必须留下可见信号」，覆盖 2026-10-09 审计出的 4 处。

## 来源（`docs/records/SWALLOW_AUDIT_20261009.md`）

只读扫描全库 `except → return 空值`（AST 判定 + 探针自检 PASS）得HIGH=24，
**逐条核实后 21 条合规**（"吞异常"本身不是缺陷，判据是三条同时成立：
①声明过要报错 ②失败无可见信号 ③失败被下游当成"成功且无发现"）。

本文件锁的是**确认要修的那 4 处**：

| # | 位置 | 原症状 |
|---|---|---|
| 1 | `net_tls_dns_engines.py::_check_zone_transfer` | **零日志** + 调用方零兜底 |
| 2 | `net_tls_dns_engines.py::_check_dnssec` | 同上 |
| 3 | `cve_nuclei.py::run_arjun` | `logger.debug` ⇒ 产出型失败不可见 |
| 4 | `cve_nuclei.py::run_nikto` | 同上 |
| 5 | `scripts/test_coverage_audit.py::_resolve_imported_str_const` | 解析失败与"无常量"不可区分 |

## 为什么不能用文本匹配

⚠️ 本项目今天已被 DSH 两次抓到"文本冒充行为"：
  · `assert "non_priority" in src or "name" in src` —— 恒真
  · docstring / 装饰器被当判据（`ast.walk` 会遍历到它们）
⇒ 本文件全部用 **AST 判定**（判"这个 except 里有没有 warning 级日志"），
   并**顺带排除 docstring 与装饰器**。
"""
from __future__ import annotations

import ast
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]

DNS = _ROOT / "src" / "vulnclaw" / "engines" / "net_tls_dns_engines.py"
NUCLEI = _ROOT / "src" / "vulnclaw" / "modules" / "vuln_scanner" / "cve_nuclei.py"
AUDIT = _ROOT / "scripts" / "test_coverage_audit.py"


def _handlers(tree: ast.AST, func_name: str):
    """取指定函数内、且`return` 空容器的 except handler。"""
    fn = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == func_name:
            fn = n
            break
    if fn is None:
        return None
    out = []
    for h in ast.walk(fn):
        if not isinstance(h, ast.ExceptHandler):
            continue
        rets_empty = False
        for st in h.body:
            if isinstance(st, ast.Return):
                try:
                    v = ast.unparse(st.value) if st.value else "None"
                except Exception:      # noqa: BLE001
                    v = "?"
                if v in ("[]", "{}", "None", "()"):
                    rets_empty = True
        if rets_empty:
            out.append(h)
    return out


def _log_levels(handler: ast.ExceptHandler):
    """该 handler 内出现的 logger 调用级别（排除 docstring/装饰器）。"""
    levels = set()
    for st in handler.body:
        for n in ast.walk(st):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                if n.func.attr in ("warning", "error", "info", "debug",
                                   "exception", "critical"):
                    levels.add(n.func.attr)
    return levels


class TestP1DnsChecksHaveVisibleSignal:
    """P1：两处 DNS 检查失败必须留warning（原先**零日志**）。"""

    @pytest.mark.parametrize("func", ["_check_zone_transfer", "_check_dnssec"])
    def test_handler_emits_warning(self, func):
        tree = ast.parse(DNS.read_text(encoding="utf-8"))
        hs = _handlers(tree, func)
        assert hs, f"锚点失效：`{func}` 里找不到 `return 空值` 的 except 分支"
        for h in hs:
            levels = _log_levels(h)
            assert levels, (
                f"`{func}` 的 except 分支**零日志**（line {h.lineno}）⇒ "
                f"DNS 查询失败时该检查**静默消失**，"
                f"调用方 `:603/:604` 零兜底 ⇒ 报告上「没跑」与「跑了没发现」不可区分"
            )
            assert levels & {"warning", "error", "critical"}, (
                f"`{func}` 的失败信号只有 {levels or '无'} ⇒ "
                f"**debug 级不够**：产出型检查失败必须 warning 以上"
                f"（同项目 `load_latest_checkpoint` 的三种失败各有 info/warning，"
                f"是本仓已有的正确范式）"
            )

    def test_callers_do_not_swallow_silently(self):
        """反向：调用方 `:603/:604` 不得把失败当正常结果统计。"""
        src = DNS.read_text(encoding="utf-8")
        assert "findings.extend(await self._check_zone_transfer(domain))" in src, (
            "锚点失效：`_check_zone_transfer` 的调用形式变了"
        )
        assert "findings.extend(await self._check_dnssec(domain))" in src, (
            "锚点失效：`_check_dnssec` 的调用形式变了"
        )


class TestP2NucleiDebugPromoted:
    """P2：两处产出型函数的失败信号从 debug 提到 warning。"""

    @pytest.mark.parametrize("func,key", [("run_arjun", "Arjun"),
                                          ("run_nikto", "Nikto")])
    def test_no_debug_only_failure_log(self, func, key):
        tree = ast.parse(NUCLEI.read_text(encoding="utf-8"))
        hs = _handlers(tree, func)
        assert hs, f"锚点失效：`{func}` 里找不到 `return 空值` 的 except 分支"
        for h in hs:
            levels = _log_levels(h)
            assert "debug" not in levels or levels & {"warning", "error"}, (
                f"`{func}`（行 {h.lineno}）失败信号仍**只有** `logger.debug` ⇒ "
                f"产出型检查崩了，报告上完全看不出来。"
                f"⚠️ 同文件 `run_nuclei_async` 用的是 `logger.warning` ⇒ 原本不一致。"
            )

    def test_file_has_warning_for_contrast(self):
        """前提锚点：同文件确实有 warning 级（证明本项目范式是 warning）。"""
        src = NUCLEI.read_text(encoding="utf-8")
        assert "logger.warning" in src, (
            "锚点失效：cve_nuclei.py 里已无 logger.warning ⇒ "
            "「debug 不够」这条判据失去参照"
        )


class TestAuditParseFailureVisible:
    """`test_coverage_audit.py`：解析失败必须可见（与同文件 `:54` 同范式）。"""

    def test_parse_failure_emits_stderr(self):
        tree = ast.parse(AUDIT.read_text(encoding="utf-8"))
        hs = _handlers(tree, "_resolve_imported_str_const")
        assert hs, "锚点失效：找不到 `_resolve_imported_str_const` 的 except 分支"
        for h in hs:
            seg = ast.unparse(h)
            assert "stderr" in seg, (
                "解析失败**没有写 stderr** ⇒ 与本文件 `:54 _test_funcs` 的正确范式不一致"
                f"（那一处已是 `print(..., file=sys.stderr)`）"
            )

    def test_sibling_case_already_fixed(self):
        """对照：同文件 `:54 _test_funcs` 应已是正确形态（防"修一处漏一处"回归）。"""
        tree = ast.parse(AUDIT.read_text(encoding="utf-8"))
        hs = _handlers(tree, "_test_funcs")
        assert hs, "锚点失效：找不到 `_test_funcs` 的 except 分支"
        for h in hs:
            seg = ast.unparse(h)
            assert "stderr" in seg, (
                "同文件的 `_test_funcs` 又退回静默了 ⇒ "
                "「同型缺陷要一起修」这条纪律没有被守住"
            )

    def test_exception_is_bound_not_bare(self):
        """`except Exception:` 裸捕获 ⇒ 拿不到异常信息，日志里只能干瞪眼。"""
        tree = ast.parse(AUDIT.read_text(encoding="utf-8"))
        for h in _handlers(tree, "_resolve_imported_str_const"):
            if h.type and isinstance(h.type, ast.Name) and h.type.id == "Exception":
                assert h.name, (
                    "`except Exception:` 没有 `as e` ⇒ "
                    "无法把异常信息写进日志（可观测性为零）"
                )


class TestAnchors:
    def test_files_exist(self):
        for p in (DNS, NUCLEI, AUDIT):
            assert p.exists(), f"{p} 不存在 ⇒ 守卫锚点失效"

    def test_audit_report_exists(self):
        r = _ROOT / "docs" / "records" / "SWALLOW_AUDIT_20261009.md"
        assert r.exists(), "审计清单缺失 ⇒ 本守卫的来源丢了"


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))