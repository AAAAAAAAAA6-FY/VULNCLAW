# -*- coding: utf-8 -*-
"""缺陷 B 守卫：`_seen_ut` 去重键必须与正规策略一致（四元组），不得用更粗的二元组。

## 缺陷本体（2026-10-08 定案）

同一套去重存在**两套口径**：

| 位置 | 键 | 证据判定 |
|---|---|---|
| 正规去重 `_add_finding`（orchestrator.py:1502/1521） | **(url, parameter, type, method)** 四元组 | ✅ 有（`_norm_evidence` 归一后相同才合并） |
| 8 处前置预过滤（phases_executor） | ~~(url, type)~~ 二元组 | ❌ 无 |

⇒ 同一 url 上「**不同 parameter**、证据不同」的同类漏洞在**预过滤**就被整条丢弃，
   永远到不了证据合并、到不了 `_enrich_finding`（复现信息 + 双源确认）。

作者用二元组本意是合并「多参数报同一条」的噪声（注释 :1472-1474自陈）——
**意图是对的**，但正确做法是走 `_norm_evidence` 判「证据相同才合并」，
而不是在前置过滤里用更粗的键一刀切。

## 修法（单一真源）

`orchestrator.finding_dedup_key()` 是**唯一真源**；
`_seen_ut` 的**所有填充点**与**所有消费点**都必须走它
（`self._dedup_key(...)` 绑定方法入口 —— 避免 phases↔orchestrator 循环 import）。

## 守卫分工

  * **行为断言**：同 url/type 但**不同 parameter + 证据不同** ⇒ 两条都入库
    （修前只入一条）；反向：证据归一后相同 ⇒ 合并且 `dup_count==2`（防过度放宽）
  * **AST 判定**：全仓 `_seen_ut.add` / `in self._seen_ut` **不得出现键字面量**
    ⇒ 守住「8 处都改了」（变异 M8）与「没人另写一套」
"""
from __future__ import annotations

import ast
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

_ORCH = _ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
_EXEC = _ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
_VERIFY = _ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_verify.py"


class TestDedupKeySingleSource:
    """唯一真源：所有填充/消费点都必须走 `finding_dedup_key`。"""

    @pytest.mark.parametrize("path", [_ORCH, _EXEC, _VERIFY], ids=["orchestrator", "executor", "verify"])
    def test_no_inline_key_literals(self, path):
        """AST 判定：`_seen_ut.add(...)` / `... in self._seen_ut` 里不得有键字面量。

        形态判定：只要 add 的参数是 Tuple/List 字面量，或 `in` 左侧是 Tuple/List，
        即为"另写了一套键" ⇒ 缺陷 B 复活。
        ⚠️ 变异 M8（只改 8 处中的一处 /漏改）就是靠这条抓住的。
        """
        tree = ast.parse(path.read_text(encoding="utf-8"))
        offenders = []
        for node in ast.walk(tree):
            # _seen_ut.add(<tuple literal>)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "add" and node.args
                    and isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "_seen_ut"):
                a = node.args[0]
                if isinstance(a, (ast.Tuple, ast.List)):
                    offenders.append(f"line {node.lineno}: _seen_ut.add(键字面量)")
            # <tuple literal> in self._seen_ut
            if (isinstance(node, ast.Compare) and isinstance(node.ops[0], (ast.In, ast.NotIn))
                    and len(node.comparators) == 1):
                comp = node.comparators[0]
                if (isinstance(comp, ast.Attribute) and comp.attr == "_seen_ut"
                        and isinstance(node.left, (ast.Tuple, ast.List))):
                    offenders.append(f"line {node.lineno}: 键字面量 in _seen_ut")
        assert not offenders, (
            f"{path.name}: 发现 {len(offenders)} 处另写的去重键字面量 —— "
            f"必须统一走 finding_dedup_key（修法见 finding_dedup_key docstring）：\n  "
            + "\n  ".join(offenders)
        )

    def test_executor_has_eight_consumers(self):
        """`phases_executor` 里应有 **8 处**消费，且全部用 `self._dedup_key(`。

        ⚠️ 数量本身就是契约（变异 M8 只改一处 ⇒ 仍是8 处但有1 处是字面量，
        由上一条抓住；本条防"删掉某处"）。
        """
        src = _EXEC.read_text(encoding="utf-8")
        n_call = src.count("self._dedup_key(")
        n_consume = src.count("in self._seen_ut")
        assert n_consume == 8, (
            f"phases_executor 里 `in self._seen_ut` 出现 {n_consume} 次（应为 8）—— "
            f"数量变了说明有预过滤被删/新增，两种都要说明理由"
        )
        assert n_call == 8, (
            f"`self._dedup_key(` 出现 {n_call} 次（应为 8）—— "
            f"有预过滤没用唯一真源，或新增处未跟上"
        )

    def test_key_is_four_tuple(self):
        """唯一真源必须返回**四元组**（含 parameter 与 method）。"""
        from vulnclaw.ai.orchestration.orchestrator import finding_dedup_key
        k = finding_dedup_key({"url": "u", "parameter": "id", "type": "sqli", "method": "POST"})
        assert isinstance(k, tuple) and len(k) == 4, f"键必须是四元组，实际 {k!r}"
        assert k[1] == "id", f"第 2 位必须是 parameter，实际 {k[1]!r}"
        assert k[3] == "POST", f"第 4 位必须是 method，实际 {k[3]!r}"
        # 不同 parameter 必须产出不同键（这是缺陷 B 的核心）
        a = finding_dedup_key({"url": "u", "parameter": "id", "type": "sqli"})
        b = finding_dedup_key({"url": "u", "parameter": "name", "type": "sqli"})
        assert a != b, "不同 parameter 竟产出相同键 ⇒ 缺陷 B 未修复"


class TestDedupBehaviour:
    """行为断言：守住语义，不只守写法。"""

    @staticmethod
    def _mk_orch():
        """造一个只够跑 `_add_finding` 的最小 orchestrator。"""
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
        o = V100Orchestrator.__new__(V100Orchestrator)
        o.findings = []
        o._finding_keys = set()
        o._seen_ut = set()
        o._seen_st = set()
        o._funnel = {}
        o._bandit = None
        o._checkpoint = None
        o._pending_verify = []
        return o

    def test_different_param_same_url_both_kept(self):
        """**修法的核心断言**：同 url/type、**不同 parameter**、证据不同 ⇒ 两条都入库。

        修前：预过滤按 (url,type) ⇒ 第二条在预过滤就被丢弃 ⇒ 只剩 1 条。
        """
        o = self._mk_orch()
        o._add_finding({"url": "http://t/x", "parameter": "id", "type": "sqli",
                        "method": "GET", "evidence": "evidence-for-id"})
        o._add_finding({"url": "http://t/x", "parameter": "name", "type": "sqli",
                        "method": "GET", "evidence": "totally-different-evidence"})

        params = [f.get("parameter") for f in o.findings]
        assert len(o.findings) == 2, (
            f"不同 parameter 的两条应都入库，实际 {len(o.findings)} 条：{params}"
        )
        assert set(params) == {"id", "name"}, f"参数集不对：{params}"

    def test_same_key_different_evidence_both_kept(self):
        """四元组全同但**证据不同** ⇒ 证据判定说"不同" ⇒ 走四元组判重丢弃。

        （与下一条构成对照：证据相同才合并。）
        """
        o = self._mk_orch()
        o._add_finding({"url": "http://t/x", "parameter": "id", "type": "sqli",
                        "method": "GET", "evidence": "AAA-response-1"})
        o._add_finding({"url": "http://t/x", "parameter": "id", "type": "sqli",
                        "method": "GET", "evidence": "BBB-response-2"})
        # 四元组相同 ⇒ 判重丢弃（不append），但**不是**证据合并
        assert len(o.findings) == 1, "四元组相同应判重丢弃，只留 1 条"
        assert "dup_count" not in o.findings[0], (
            "证据不同**不得**走证据合并分支（dup_count 不应出现）"
        )

    def test_identical_evidence_merged(self):
        """**反向断言（防过度放宽）**：证据归一后相同 ⇒ 合并为 1 条且 `dup_count==2`。

        变异 M7（让 `_norm_evidence` 恒等 / 判据失效⇒全部合并）必须被这条抓住。
        """
        from vulnclaw.ai.orchestration.orchestrator import _norm_evidence
        # 前提：两条证据归一后确实相同（带不同随机 token）
        ev_a = "resp 200 body=abcdef1234567890deadbeef"
        ev_b = "resp 200 body=99887766554433221100fedcba"
        assert _norm_evidence(ev_a) == _norm_evidence(ev_b), (
            "测试前提不成立：这两条证据归一后应相同。\n"
            "⚠️ 若本断言失败，说明 `_norm_evidence` 的正则变了，"
            "**不要**直接改本测试去迎合它——先确认那是不是缺陷。"
        )

        o = self._mk_orch()
        o._add_finding({"url": "http://t/x", "parameter": "id", "type": "sqli",
                        "method": "GET", "evidence": ev_a})
        o._add_finding({"url": "http://t/x", "parameter": "q", "type": "sqli",
                        "method": "GET", "evidence": ev_b})

        assert len(o.findings) == 1, (
            f"证据归一后相同的应合并为 1 条，实际 {len(o.findings)} 条"
        )
        assert int(o.findings[0].get("dup_count") or 1) == 2, (
            "合并后 dup_count 应为 2（表示 2 条同源），实际 "
            f"{o.findings[0].get('dup_count')}"
        )

    def test_seen_ut_filled_with_four_tuple(self):
        """入库后 `_seen_ut` 里必须是**四元组**（消费侧按同一键比对）。"""
        o = self._mk_orch()
        o._add_finding({"url": "http://t/x", "parameter": "id", "type": "sqli",
                        "method": "GET", "evidence": "e1"})
        assert o._seen_ut, "_seen_ut 应被填充"
        for k in o._seen_ut:
            assert len(k) == 4, f"_seen_ut 里的键应是四元组，实际 {k!r}"
            assert k[1] == "id", f"第 2 位应是 parameter，实际 {k[1]!r}"


class TestAnchorLiveness:
    """锚点自检：防止上面守卫因锚点失效而恒绿。"""

    def test_source_files_exist(self):
        for p in (_ORCH, _EXEC, _VERIFY):
            assert p.exists(), f"{p} 不存在 —— 守卫锚点失效，请重新定位"

    def test_seen_ut_still_consumed_in_executor(self):
        src = _EXEC.read_text(encoding="utf-8")
        assert "in self._seen_ut" in src, (
            "phases_executor 里已找不到 `in self._seen_ut` —— "
            "预过滤可能整体被删除。请说明：若是有意删除（全部交给 _add_finding），"
            "需同步更新 test_executor_has_eight_consumers 的数量契约。"
        )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
