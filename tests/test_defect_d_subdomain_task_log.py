# -*- coding: utf-8 -*-
"""缺陷 D 守卫：子域任务的「入队数」日志必须报**实际数**，不能报计划积。

## 缺陷 D（2026-10-09，DSH 复核后降一档）

`phases_taskgen.py` 两条日志**口径打架**：

```
warning :1783  "已达 max_total_tasks=N，子域任务截断"     ← 说截了
info    :1801  "→ 计划积 个任务入队"                      ← 仍报满分积
⇒ 读者只看总结 info（滚屏时 warning 早滚过去了）⇒ 被误导
```

⚠️ **Codex 说"静默截断"不准确** —— 截断**有** warning，所以是"口径打架"而非"静默"，
DSH 因此把严重度从 Medium 降到 Low-Medium。但**"计数与事实不符"仍要修**。

## ⚠️ 一个必须避开的陷阱（我核实出来的）

`tasks_added` 是**全程累加**（`:1083` 初始化，参数级派生任务等都在加它）
⇒ 直接把日志改成 `tasks_added` 会把前面所有任务都算成"子域任务" ⇒ **引入新缺陷**。
⇒ 正确做法：循环前记快照 `_sub_before`、循环后取**增量**。

## 为什么本守卫用 AST 判定而不是行为调用

`_generate_tasks` 跨 `:879-1813` 共 **934 行**，依赖 orchestrator 的几十个状态
⇒ 单测里构造不出来（构造出来也是脆的假测试）。
故本守卫用 **AST 判定**，直接断言"日志表达式用的是**增量**而不是计划积"。
⇒ 这与"文本匹配"不同：AST 判的是**表达式结构**，改变量名/注释都骗不过。

任务书 D.5 的 M11（改回报计划积）/ M12（删掉截断 warning）都由本守卫拦下。
"""
from __future__ import annotations

import ast
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
TASKGEN = _ROOT / "src" / "vulnclaw" / "ai" / "v100" / "phases" / "phases_taskgen.py"


@pytest.fixture(scope="module")
def tree():
    return ast.parse(TASKGEN.read_text(encoding="utf-8"))


def _subdomain_info_block(tree):
    """定位"子域任务"那段（含截断 warning 与最终 info 日志）。"""
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and "子域任务" in ast.unparse(node):
            seg = ast.unparse(node)
            if "任务上限" in seg or "实际入队" in seg or "入队" in seg:
                return node
    return None


class TestLogReportsActualNotPlanned:
    """日志的「入队数」必须是**实际数**（增量），不是计划积。"""

    def test_info_log_uses_increment_not_planned_product(self, tree):
        """AST：info 日志里必须出现 `tasks_added - _sub_before` 这类**增量**表达式。

        M11（把日志改回报计划积）必须被这条抓住。
        """
        found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub):
                seg = ast.unparse(node)
                if "tasks_added" in seg and "_sub_before" in seg:
                    found = True
                    break
        assert found, (
            "源码里找不到 `tasks_added - _sub_before` 增量表达式 ⇒ "
            "日志很可能又在报计划积（缺陷 D 未修 / 已回退）"
        )

    def test_planned_product_not_used_as_enqueued_count(self, tree):
        """反向：不得再出现 `len(_sub_targets) * len(_sub_engines)` 充当"入队数"。

        计划积可以保留（用于对比"计划 vs 实际"），但**不得**作为唯一计数。
        """
        offenders = []
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
                seg = ast.unparse(node)
                if "_sub_targets" in seg and "_sub_engines" in seg:
                    # 若它出现在 "... 个任务入队" 的 f-string 里 ⇒ 违规
                    if "入队" in seg:
                        offenders.append(seg)
        assert not offenders, (
            f"仍有 `len(_sub_targets) * len(_sub_engines)` 被当成入队数：{offenders}"
        )

    def test_log_mentions_both_planned_and_actual(self, tree):
        """日志应同时给「计划 / 实际」两个数（DSH 要求）。"""
        seg_all = TASKGEN.read_text(encoding="utf-8")
        assert "实际入队" in seg_all, (
            "日志里没有「实际入队」字样 ⇒ 读者仍无法知道真实入队了多少"
        )


class TestTruncationWarningPreserved:
    """M12：截断 warning **不得**被删掉（它是有效的）。"""

    def test_warning_still_present(self, tree):
        """⚠️ 必须**精确到子域那一条**，不能只搜"含任务上限的 warning"。

        第一版就栽在这：本文件里 `logger.warning(..."任务上限"...)` 有 **4 处**
        （:893 / :1557 / :1636 / :1787），其中 :1636 是"参数挖掘任务截断"、
        与本缺陷无关 ⇒ 删掉子域那条后守卫**仍然绿** ⇒ 变异 M12 SURVIVED。
        ⇒ 判据收窄到含「子域任务截断」字样。
        """
        found = False
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "warning"):
                seg = ast.unparse(node)
                if "子域任务截断" in seg:
                    found = True
                    break
        assert found, (
            "子域任务的截断 warning 被删掉了 —— 它是**有效**的"
            "（Codex 曾误判本缺陷为「静默截断」，其实 warning 一直都在）；"
            "删掉后截断就只剩 info 一侧的间接暗示，口径又只剩一半。"
            "⚠️ 注意：本文件另有一处同型的「参数挖掘任务截断」warning(:1636)，"
            "不要拿它来冒充本断言。"
        )


class TestRuntimeLogReportsActual:
    """**运行时**断言：真调入队方法、捕获 logger 输出（D.5 的正解）。

    ⚠️ 这条是项 2 的存在理由：原有守卫全是 AST 断言，只证明
    「增量表达式被写出来了」，**不证明「日志用了它」**
    ⇒ DSH 变异 M-D*（保留 `_actual` 赋值、只把日志换成 `{_planned}`）SURVIVED。
    ⇒ 这里**真跑**并检查日志文本里出现的是哪个数。
    """

    @staticmethod
    def _call(sub_targets, sub_engines, total_cap, tasks_added=0):
        """用最小替身驱动 `_enqueue_subdomain_tasks`（不构造完整 orchestrator）。"""
        import asyncio
        from vulnclaw.ai.v100.phases import phases_taskgen as tg

        added = []

        class _Q:
            async def add_task(self, task, priority=None):
                added.append(task)

        class _Self:
            task_queue = _Q()

        fn = tg._enqueue_subdomain_tasks
        got = asyncio.run(fn(_Self(), sub_targets, sub_engines, "https",
                             tasks_added, total_cap))
        return got, added

    def test_log_contains_actual_not_planned(self, caplog):
        """构造 `计划 ≠ 实际`（触发截断）⇒ 日志里的入队数必须等于**实际增量**。"""
        import logging
        sub_targets = ["a.com", "b.com", "c.com"]      # 3 个
        sub_engines = ["sqli", "xss", "cmdi", "ssrf"]  # ×4 ⇒ 计划 12
        cap = 5                                        # ⇒ 实际只入队 5

        planned = len(sub_targets) * len(sub_engines)
        assert planned != cap, "测试前提不成立：计划数必须与实际不同，否则测不出区别"

        with caplog.at_level(logging.INFO):
            actual, added = self._call(sub_targets, sub_engines, cap)

        # 前提守卫：场景确实发生了截断，否则本测试会静默退化成假绿
        assert actual == cap, f"实际入队应为 {cap}，实际 {actual}"
        assert actual < planned, "前提失效：实际 == 计划 ⇒ 本测试测不出口径差异"
        assert len(added) == actual, "返回的增量与真正入队数不一致"

        text = "\n".join(r.getMessage() for r in caplog.records)
        assert "实际入队" in text, f"日志里没有「实际入队」字样：\n{text}"
        assert f"实际入队 {actual} 个" in text, (
            f"日志未报实际入队数 {actual}：\n{text}"
        )
        # 计划数可以出现在日志里（用于对比），但**入队数**必须是实际值
        assert f"计划 {planned} 个" in text, (
            f"日志未给计划数（无法与实际对比）：\n{text}"
        )

    def test_increment_not_cumulative(self, caplog):
        """`tasks_added` 传非 0 时，返回的必须是**增量**而非累计值。

        防"修法改成 `return tasks_added`"——那会把前面所有任务算成子域任务。
        """
        import logging
        with caplog.at_level(logging.INFO):
            actual, added = self._call(["x.com"], ["a", "b"], total_cap=100,
                                       tasks_added=37)
        assert actual == 2, (
            f"传入 tasks_added=37 时应返回增量 2，实际 {actual} "
            f"⇒ 被前面的累计值污染了"
        )
        assert len(added) == 2


class TestAnchorD:
    def test_file_exists(self):
        assert TASKGEN.exists()

    def test_subdomain_block_still_exists(self, tree):
        assert _subdomain_info_block(tree) is not None, (
            "找不到「子域任务」日志块 ⇒ 锚点失效（代码可能重构过）"
        )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
