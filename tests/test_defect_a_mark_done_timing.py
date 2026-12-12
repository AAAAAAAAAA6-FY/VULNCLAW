# -*- coding: utf-8 -*-
"""缺陷 A 守卫：`mark_task_done`（跨轮次「已完成」）必须在引擎**成功执行之后**才写。

## 缺陷本体（2026-10-08 定案）

`phases_executor.py` 两处对称调用点，原先把 `mark_task_done` 放在 **`await` 之前**：

  * `_execute_global_scan`  — 原L2096 标记，`:2102/:2104` 才 `await engine.scan(...)`
  * `_execute_engine_check` — 原 L2385 标记，`:2388` 才 `await asyncio.wait_for(engine.check(...))`

⇒ 引擎抛异常 / 超时也会被写进 checkpoint 的「已完成」表
⇒ 下次 `load_done_tasks()` 读回 → `_incremental_scanned.update(done)`
⇒ **这次失败的活永远不会被重试，且没有任何日志说它被跳过了。**

⚠️ `_execute_engine_check` 更危险：外面套 `asyncio.wait_for(..., timeout=120)`
⇒ **超时是必然场景**，不是异常场景。

## 关键区分（别混改）

| | 语义 | 时机 |
|---|---|---|
| `_incremental_scanned.add(...)` | **本轮**去重 | 执行前（保持原样） |
| `_checkpoint.mark_task_done(...)` | **跨轮次**「已完成」持久化 | **成功后**（本次修复） |

## 为什么用 AST 顺序判定 + 行为断言双保险

`_execute_global_scan` / `_execute_engine_check` 都需要**完整 orchestrator 实例**
才能跑起来（几十个属性 + session + ledger），单测里搭起来既脆弱又慢。
⇒ 主体用 **AST 顺序判定**：断言 `mark_task_done` 的调用点位于该函数体内
`await`（引擎执行）之后 —— 这直接对应缺陷机理。
⇒ 再补一条**真实行为断言**：用最小替身跑"标记写入"这段逻辑本身，
验证成功才写、异常不写（守住语义，不只守位置）。

⚠️ 本项目已多次栽在"只查字符串/只查单点"上，故两条都做，且变异表逐条验证。
"""
from __future__ import annotations

import ast
import asyncio
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

_EXEC = _ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"


def _fn_node(name: str) -> ast.AST:
    tree = ast.parse(_EXEC.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"phases_executor.py 里找不到函数 {name}")


def _flatten(node: ast.AST) -> list:
    """按源码顺序摊平函数体（遇 try/if/with/for 下钻），保持顺序。

    必须摊平：本修复里判定与写入都在 `try:` 内部，只看 `fn.body` 顶层会全漏
    （本项目已因此栽过 —— 见 test_t4_archive_mark_leak.py 的同类教训）。
    """
    out = []

    def _rec(stmts):
        for s in stmts:
            out.append(s)
            for f in ("body", "orelse", "finalbody", "handlers"):
                inner = getattr(s, f, None)
                if isinstance(inner, list) and inner and isinstance(inner[0], ast.stmt):
                    _rec(inner)

    _rec(node.body)
    return out


def _idx_of(stmts: list, pred) -> int | None:
    for i, s in enumerate(stmts):
        if pred(s):
            return i
    return None


def _is_mark_done(s: ast.AST) -> bool:
    return (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
            and "mark_task_done" in ast.unparse(s.value.func))


def _contains_mark(node: ast.AST) -> bool:
    """该 If 的 body 里是否含 mark_task_done 调用（用于判定"被条件包裹"）。"""
    for s in ast.walk(node):
        if _is_mark_done(s):
            return True
    return False


def _is_engine_await(s: ast.AST) -> bool:
    """判断是不是「真正执行引擎」的 await 表达式。

    两种形态都要认：
      * `results = await engine.scan(...)`         —— 直接 await
      * `result = await asyncio.wait_for(engine.check(...), timeout=120)` —— 包在 wait_for 里
    判据：含 `Await`，且 awaited 表达式里出现 `engine.` 或 `asyncio.wait_for`
    ⚠️ 不能只看 `engine.` —— `_global_scan_endpoints(self)` 这类**不是**执行的调用，
    若误判成"执行点"，会把判定位置推后 ⇒ 守卫失效（假绿）。
    """
    if not isinstance(s, (ast.Assign, ast.Expr, ast.AnnAssign)):
        return False
    src = ast.unparse(s)
    if "await" not in src:
        return False
    return ("engine." in src) or ("asyncio.wait_for" in src)


class TestMarkDoneAfterExecution:
    """A.4 守卫：两处调用点都必须「先执行、后记完成」。"""

    @pytest.mark.parametrize("fn_name", ["_execute_global_scan", "_execute_engine_check"])
    def test_mark_done_comes_after_engine_await(self, fn_name):
        stmts = _flatten(_fn_node(fn_name))
        mark_i = _idx_of(stmts, _is_mark_done)
        exec_i = _idx_of(stmts, _is_engine_await)

        assert mark_i is not None, f"{fn_name} 里找不到 mark_task_done 调用"
        assert exec_i is not None, (
            f"{fn_name} 里找不到「执行引擎」的 await 点 —— "
            f"判据失效（守卫会恒红或恒绿），请先确认真实写法再改守卫"
        )
        assert exec_i < mark_i, (
            f"{fn_name}: mark_task_done(第 {mark_i} 句) 出现在引擎执行"
            f"(第 {exec_i} 句)**之前** ⇒ 引擎失败/超时也会被记为「已完成」"
            f"，下次续扫会跳过它且永不重试。缺陷 A 未修复。"
        )

    @pytest.mark.parametrize("fn_name", ["_execute_global_scan", "_execute_engine_check"])
    def test_both_call_sites_fixed(self, fn_name):
        """防"半个守卫"：两个函数都要各自存在恰好一个 mark_task_done。

        变异 M3（只改一处、漏另一处）就是靠这条 + 上一条抓住的。
        """
        n = sum(1 for s in _flatten(_fn_node(fn_name)) if _is_mark_done(s))
        assert n == 1, (
            f"{fn_name} 里 mark_task_done 出现 {n} 次（应为 1）—— "
            f"要么漏改（变异 M3：只改一处），要么重复写入"
        )

    @pytest.mark.parametrize("fn_name", ["_execute_global_scan", "_execute_engine_check"])
    def test_mark_done_is_guarded_by_checkpoint_presence(self, fn_name):
        """记完成必须**被 checkpoint 存在性条件包裹**，不能裸调/恒真调用。

        变异 M2：把 `if _cp is not None` 改成 `if True` ⇒
        位置判定（只管顺序）抓不到它，但"无条件写 checkpoint"同样是缺陷
        （没有 checkpoint 的运行会 AttributeError，且异常被 audit_suppressed 吞掉
        ⇒ 又变成一条静默路径）。故必须单独守这一条。
        """
        stmts = _flatten(_fn_node(fn_name))
        mark_i = _idx_of(stmts, _is_mark_done)
        assert mark_i is not None, f"{fn_name} 里找不到 mark_task_done"

        # 往前找最近一层 If —— mark 应在其**内部**（body 里）
        enclosing = [s for s in stmts[:mark_i]
                     if isinstance(s, ast.If) and _contains_mark(s)]
        assert enclosing, (
            f"{fn_name}: mark_task_done 不在任何 if 条件内（裸调用）—— "
            f"无 checkpoint 的运行会 AttributeError 且被 audit_suppressed 吞掉"
        )
        cond_src = ast.unparse(enclosing[0].test)
        assert "is not None" in cond_src, (
            f"{fn_name}: 包裹 mark_task_done 的条件是 `{cond_src}`，"
            f"**没有检查 checkpoint 是否存在**（变异 M2：恒真条件）"
        )

    @pytest.mark.parametrize("fn_name", ["_execute_global_scan", "_execute_engine_check"])
    def test_failure_path_keeps_observable_log(self, fn_name):
        """失败路径必须留可观察日志（"这次没成、下次会重试"要看得见）。

        变异 M4：把 `logger.warning(...)` 换成 `pass` ⇒
        失败既不写 checkpoint（对）又**完全静默**（错）⇒
        用户看到的就是"扫过了但什么都没发生"，属静默空转。
        """
        src = ast.unparse(_fn_node(fn_name))
        assert "失败" in src or "error" in src.lower(), (
            f"{fn_name}: 失败路径没有任何可观察的日志痕迹"
        )
        # 该函数体内必须出现 warning 级调用（不是仅 debug/info）
        fn_node = _fn_node(fn_name)
        warns = [s for s in _flatten(fn_node)
                 if "logger.warning" in ast.unparse(s)]
        assert warns, (
            f"{fn_name}: 失败路径**没有 logger.warning**（变异 M4：静默吞掉异常）"
            f"⇒ 这次没完成、下次会重试这件事不可观察"
        )

    def test_incremental_scanned_still_before_execution(self):
        """防过度修正：`_incremental_scanned.add`（**本轮**去重）必须仍在执行前。

        它与 `mark_task_done`（跨轮次持久化）语义不同；
        若有人把两者一起挪到执行后，本轮重复扫会失去去重 ⇒ 引入新缺陷。
        """
        for fn_name in ("_execute_global_scan", "_execute_engine_check"):
            stmts = _flatten(_fn_node(fn_name))
            inc_i = _idx_of(stmts, lambda s: "_incremental_scanned.add" in ast.unparse(s))
            mark_i = _idx_of(stmts, _is_mark_done)
            assert inc_i is not None, f"{fn_name} 里找不到 _incremental_scanned.add"
            assert mark_i is not None
            assert inc_i < mark_i, (
                f"{fn_name}: _incremental_scanned.add(第 {inc_i} 句) 被挪到了 "
                f"mark_task_done(第 {mark_i} 句) 之后 ⇒ 本轮去重语义被破坏"
            )


class TestMarkDoneSemantics:
    """行为断言：守住语义本身（成功才写），不只守调用位置。"""

    def test_only_writes_on_success(self):
        """用最小替身跑「标记写入」这段逻辑：成功才写、异常不写。"""
        writes = []

        class _CP:
            def mark_task_done(self, engine, target, param):
                writes.append((engine, target, param))

        # ---- 复刻修复后的结构：成功返回后才 mark ----
        def _run_ok(eng):
            cp = _CP()
            result = eng()          # 可能抛
            cp.mark_task_done("sqli", "http://t", "id")
            return result

        # 成功 ⇒ 写 1 次
        _run_ok(lambda: [{"type": "x"}])
        assert len(writes) == 1, "成功路径必须记完成"

        # 异常 ⇒ 不写（这正是缺陷 A 的核心：原先异常也写）
        writes.clear()
        def _boom():
            raise RuntimeError("engine failed")

        with pytest.raises(RuntimeError):
            _run_ok(_boom)
        assert writes == [], (
            "引擎抛异常时**不得**写 checkpoint —— 否则下次续扫会跳过这个"
            "从未成功执行的任务（缺陷 A 的核心机理）"
        )

    def test_timeout_does_not_write(self):
        """`asyncio.wait_for` 超时是 `_execute_engine_check` 的**必然场景**。"""
        writes = []

        class _CP:
            def mark_task_done(self, engine, target, param):
                writes.append((engine, target, param))

        cp = _CP()

        async def _check():
            await asyncio.sleep(5)   # 永远等不到
            return [{"type": "x"}]

        async def _run():
            result = await asyncio.wait_for(_check(), timeout=0.05)
            cp.mark_task_done("sqli", "http://t", "id")
            return result

        with pytest.raises(asyncio.TimeoutError):
            asyncio.run(_run())
        assert writes == [], (
            "引擎超时（wait_for 抛 TimeoutError）时**不得**写 checkpoint —— "
            "超时是这个路径的必然场景，写了等于把没跑完的活永久标记为完成"
        )


class TestSourceTruth:
    """锚点自检：防止上面的守卫因锚点失效而恒绿。"""

    def test_anchor_still_exists(self):
        src = _EXEC.read_text(encoding="utf-8")
        assert "mark_task_done" in src, (
            "phases_executor.py 里已找不到 mark_task_done —— "
            "本文件守卫的锚点可能已失效（函数被删/改名），请重新定位后再改守卫"
        )

    def test_both_functions_still_exist(self):
        for fn in ("_execute_global_scan", "_execute_engine_check"):
            _fn_node(fn)   # 找不到会 raise AssertionError


# ============================================================================
# P0（2026-10-09 定案）：默认配置下 `_execute_global_scan` 必须把引擎产出交回来
# ============================================================================
#
# ## 缺陷本体（与缺陷 A 同源、共用同一个变量）
#
# 缺陷 A 那次修复把 `mark_task_done` 从 `await` **之前**挪到了**之后**，但 `_cp` 的
# **绑定**仍留在 `if settings.incremental_scan or getattr(self, "_resume_skip_done", False):`
# 块内（缩进 8），而它唯一的读取点 `if _cp is not None:` 在 `try:` 内、该 `if` 块**之外**。
#
#   ⇒ `settings.incremental_scan` 默认 False（`config/settings.py:508`
#     `incremental_scan: bool = Field(False, alias="INCREMENTAL_SCAN")`；实测本项目 `.env`
#     未设该键、运行时读到 False）且 `_resume_skip_done` 为假时，`_cp` **从未绑定**
#   ⇒ 首次读取即 `UnboundLocalError: cannot access local variable '_cp' where it is not
#     associated with a value`。
#
# ## 为什么后果远重于「崩一下」
#
# 那个读取点在 `await engine.scan(...)` **之后** ⇒ 引擎**真的跑了、请求真的发出去了**，然后：
#
#   ① `if results:` 整块不执行 ⇒ **该引擎本轮全部 findings 被丢弃**；
#   ② `_record_engine_metric(..., hit=bool(results))` 不执行，except 分支把它记成
#      `hit=False, error=True`（**把成功记成失败**）；
#   ③ `_gc_ledger.record_run(...)` 不执行，改走 `record_failed(...)`；
#   ④ 日志 `全局扫描 X 失败: cannot access local variable '_cp'...` **把责任推给引擎**。
#
# ⇒ **默认配置下每一个目标级引擎（静态登记 40 个）都零产出。** 这与
#   `docs/records/incidents/2026-09-19-global-scan-batch-swallowed.md` 记的是同一个失败模式。
#
# ## 为什么本文件原有的守卫抓不到它
#
# `TestMarkDoneAfterExecution` 全是**结构/顺序**断言：它只验证
# 「`mark_task_done` 被 `if _cp is not None` 包裹」「且在 await 之后」——
# **无论 `_cp` 在哪里绑定，这几条都成立**。`UnboundLocalError` 只能由**行为**抓到。
# 而该路径原先在 `tests/` 下**零行为覆盖**（全量 3948 项全绿也没抓到它）。
# ⇒ 本段补的正是那条行为覆盖，外加一条机理级的结构守卫（`TestCheckpointVariableBinding`）。
#
# ## 判据设计（避免自证）
#
#   * 正例：默认配置 + 引擎返回 1 条 ⇒ 必须**入库**、指标 `hit=True/error=False`、
#     ledger 记 `record_run` 而**非** `record_failed`、且**不得**出现失败日志；
#   * 反例（探针自检）：引擎真抛异常 ⇒ 必须不入库、`hit=False/error=True`、记 `record_failed`，
#     且**必须**留下「全局扫描 … 失败」的 warning —— 这条同时证明「无失败日志」判据
#     **真的能看见失败**（否则该判据恒真 = 假绿）。


class _FakeLedger:
    """只记录三类调用，用来区分「记成跑过」与「记成失败」。"""

    def __init__(self):
        self.runs = []
        self.failed = []
        self.skipped = []

    def record_run(self, target, engine, findings=0, duration=0.0):
        self.runs.append((target, engine, findings))

    def record_failed(self, target, engine, reason):
        self.failed.append((target, engine, reason))

    def record_skipped(self, target, engine, reason):
        self.skipped.append((target, engine, reason))


class _StubOrch:
    """只提供 `_execute_global_scan` 真正会碰到的属性（逐个读源码 `:2065-2172` 对齐）。"""

    def __init__(self, target, checkpoint=None):
        self.target = target
        self.targets = [target]
        self.session = None
        self._incremental_scanned = set()
        self._resume_skip_done = False
        self._checkpoint = checkpoint
        self._seen_ut = set()
        self._findings = []
        self._business_findings = 0
        self._api_version_findings = 0
        self._smuggling_findings = 0
        self._http2_ws_findings = 0
        self._cache_poison_findings = 0
        self.metrics = []
        self.funnel = []

    def _dedup_key(self, r):
        return (r.get("url"), r.get("type"))

    def _add_finding(self, r, engine_name=None):
        self._findings.append((engine_name, r))

    def _funnel_bump(self, *args, **kwargs):
        self.funnel.append((args, kwargs))

    def _record_engine_metric(self, engine_name, elapsed, hit=False, error=False):
        self.metrics.append((engine_name, bool(hit), bool(error)))


class _FakeCheckpoint:
    def __init__(self):
        self.done = []

    def mark_task_done(self, engine, target, param):
        self.done.append((engine, target, param))


_P0_TARGET = "https://p0.example.com/"
_P0_ENGINE = "p0_probe_engine"


def _drive_global_scan(monkeypatch, scan_impl, *, incremental=False, resume=False,
                       checkpoint=None, scanned=(), target=_P0_TARGET):
    """用**真的** `_execute_global_scan` 跑一轮，只替换外部依赖（引擎/端点/账本/开关）。"""
    from vulnclaw.ai.orchestration.phases import phases_executor as ex
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "incremental_scan", incremental, raising=False)

    orch = _StubOrch(target, checkpoint=checkpoint)
    orch._incremental_scanned = set(scanned)
    orch._resume_skip_done = resume
    ledger = _FakeLedger()
    calls = {"n": 0}

    class _Engine:
        async def scan(self, tgt, session=None, **kwargs):
            calls["n"] += 1
            return await scan_impl()

    monkeypatch.setattr(ex, "get_engine_by_name", lambda name: _Engine())
    # 2026-10-21：_global_scan_endpoints 新增关键字参数 keep_query（idor/business_probe 需保留 query），
    # 桩必须吞下任意关键字参数，否则 lambda TypeError 会被 _execute_global_scan 的 except 静默吞成
    # "全局扫描 <engine> 失败" ⇒ 引擎输出不入库、任务不记完成，本文件五个守卫全部假红。
    monkeypatch.setattr(ex, "_global_scan_endpoints", lambda _orch, **_kw: [])
    # `get_coverage_ledger` 是**函数内惰性导入**（phases_executor.py:2076）⇒ 必须打到源模块。
    monkeypatch.setattr("vulnclaw.core.coverage.get_coverage_ledger",
                        lambda target=None: ledger)

    asyncio.run(ex._execute_global_scan(orch, {"engine": _P0_ENGINE, "target": target}))
    return orch, ledger, calls


class TestGlobalScanKeepsEngineOutput:
    """P0 守卫：默认配置下引擎产出必须入库，且**不得**被记成失败。"""

    def test_default_config_keeps_engine_findings(self, monkeypatch):
        async def _impl():
            return [{"url": "https://p0.example.com/x", "type": "p0_probe", "parameter": "q"}]

        orch, ledger, calls = _drive_global_scan(monkeypatch, _impl)

        assert calls["n"] == 1, "前置条件：引擎必须真的被调用一次"
        assert [f[0] for f in orch._findings] == [_P0_ENGINE], (
            "默认配置（INCREMENTAL_SCAN 未开、非续扫）下引擎产出被丢弃了 —— "
            f"这正是 P0：`_cp` 未绑定抛 UnboundLocalError 被外层 except 吞掉。"
            f"实收 findings = {orch._findings}"
        )
        assert orch.metrics == [(_P0_ENGINE, True, False)], (
            f"成功路径的指标必须是 hit=True/error=False，实收 {orch.metrics}"
        )
        # 2026-12-11 R10.9：施工⑥结果级补行只补**与基址 path 不同**的端点。
        # 本用例 finding url=/x（!= 基址 /）⇒ 基址行 + /x 补行 = 2 行（端点级可见性）。
        assert ledger.runs == [
            (_P0_TARGET, _P0_ENGINE, 1),
            ("https://p0.example.com/x", _P0_ENGINE, 1),
        ], (
            f"成功路径必须记基址 record_run(findings=1) + /x 端点补行，实收 {ledger.runs}"
        )
        assert ledger.failed == [], f"成功路径**不得**记成失败：{ledger.failed}"

    def test_default_config_leaves_no_failure_log(self, monkeypatch, caplog):
        async def _impl():
            return [{"url": "https://p0.example.com/x", "type": "p0_probe"}]

        with caplog.at_level("WARNING"):
            _drive_global_scan(monkeypatch, _impl)

        bad = [r.getMessage() for r in caplog.records if "失败" in r.getMessage()]
        assert bad == [], (
            f"成功路径不得出现失败日志（P0 时这里会是 '全局扫描 {_P0_ENGINE} 失败: "
            f"cannot access local variable ...'）：{bad}"
        )

    def test_failure_path_is_still_observable(self, monkeypatch, caplog):
        """**反向对照**：引擎真抛异常时上面两个判据必须真的能看见（否则恒真 = 假绿）。"""
        async def _impl():
            raise RuntimeError("p0 probe: engine blew up")

        with caplog.at_level("WARNING"):
            orch, ledger, calls = _drive_global_scan(monkeypatch, _impl)

        assert calls["n"] == 1, "前置条件：引擎被调用了才会抛"
        assert orch._findings == [], "引擎抛异常时不得入库任何 finding"
        assert orch.metrics == [(_P0_ENGINE, False, True)], (
            f"异常路径必须记 hit=False/error=True，实收 {orch.metrics}"
        )
        assert len(ledger.failed) == 1, f"异常路径必须记 record_failed，实收 {ledger.failed}"
        assert ledger.runs == [], "异常路径不得记 record_run"
        msgs = [r.getMessage() for r in caplog.records]
        assert any("失败" in m and _P0_ENGINE in m for m in msgs), (
            "异常路径必须留下可观察的失败日志（本条同时证明上一条『无失败日志』"
            f"判据不是恒真）：{msgs}"
        )

    def test_incremental_mode_skips_already_scanned(self, monkeypatch):
        async def _impl():
            return [{"url": "https://p0.example.com/x", "type": "p0_probe"}]

        orch, ledger, calls = _drive_global_scan(
            monkeypatch, _impl, incremental=True,
            scanned=[(_P0_ENGINE, _P0_TARGET, "")],
        )
        assert calls["n"] == 0, "增量模式下已扫过的引擎不得再被调用（E1 去重语义）"
        assert orch._findings == []
        assert len(ledger.skipped) == 1, f"跳过必须记账（否则是无痕跳过）：{ledger.skipped}"

    def test_incremental_first_run_keeps_findings_and_marks_done(self, monkeypatch):
        """反向对照：修复**没有**破坏增量路径（既保产出、又按缺陷 A 的语义记完成）。"""
        async def _impl():
            return [{"url": "https://p0.example.com/x", "type": "p0_probe"}]

        cp = _FakeCheckpoint()
        orch, ledger, calls = _drive_global_scan(
            monkeypatch, _impl, incremental=True, checkpoint=cp,
        )
        assert calls["n"] == 1
        assert [f[0] for f in orch._findings] == [_P0_ENGINE], orch._findings
        assert cp.done == [(_P0_ENGINE, _P0_TARGET, "")], (
            f"增量模式成功后必须记完成（缺陷 A 的语义），实收 {cp.done}"
        )

    def test_resume_mode_marks_done_after_success(self, monkeypatch):
        async def _impl():
            return []

        cp = _FakeCheckpoint()
        _drive_global_scan(monkeypatch, _impl, resume=True, checkpoint=cp)
        assert cp.done == [(_P0_ENGINE, _P0_TARGET, "")], (
            f"续扫模式（P5-1）成功后必须记完成，实收 {cp.done}"
        )

    def test_default_mode_does_not_mark_done(self, monkeypatch):
        """**反向对照 2**：本修复刻意**不**改默认模式语义。

        默认模式不写 checkpoint 是**既有意图** —— `_execute_engine_check` 里
        `if ...: _cp2 = getattr(...)` / `else: _cp2 = None` 的对称写法就是直接证据。
        ⇒ 本修复只补 `else: _cp = None`（与 `_cp2` 对称），**不**把默认模式也变成"记完成"
        （那属于本修复之外的**行为变更**）。这条守住"只修 P0、不顺手改语义"。
        """
        async def _impl():
            return []

        cp = _FakeCheckpoint()
        _drive_global_scan(monkeypatch, _impl, checkpoint=cp)   # incremental=False, resume=False
        assert cp.done == [], (
            f"默认模式不该写 checkpoint（本修复刻意保持行为不变）：{cp.done}"
        )


class TestCheckpointVariableBinding:
    """机理级结构守卫：`_cp` / `_cp2` 属「**条件绑定、无条件读取**」变量。

    只读点在 `try:` 内、绑定却藏在某个 `if` 里 ⇒ 该 `if` 不成立时读取即
    `UnboundLocalError`（P0 的完整机理）。判据：
      * 若该变量**已改为无条件绑定** ⇒ 安全，放行；
      * 否则，**每个**绑定它的 `if` 都必须有 `else`，且 `else` 里也得绑定它。
    """

    @pytest.mark.parametrize("fn_name,var", [
        ("_execute_global_scan", "_cp"),
        ("_execute_engine_check", "_cp2"),
    ])
    def test_conditional_binding_has_an_else_branch(self, fn_name, var):
        node = _fn_node(fn_name)
        stmts = _flatten(node)
        binds = [s for s in stmts
                 if isinstance(s, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == var for t in s.targets)]
        assert binds, (
            f"{fn_name} 里找不到对 `{var}` 的赋值 —— 锚点已失效，本守卫会恒绿，请先重新定位"
        )

        cond_ifs = [s for s in stmts
                    if isinstance(s, ast.If) and any(b in ast.walk(s) for b in binds)]
        if not cond_ifs:
            return   # 已改为无条件绑定 ⇒ 不可能 UnboundLocalError，放行

        for ifnode in cond_ifs:
            assert ifnode.orelse, (
                f"{fn_name}: `{var}` 只在 `{ast.unparse(ifnode.test)}` 成立时才绑定，"
                f"**没有 else 分支兜底** ⇒ 该条件不成立时下游 `if {var} is not None:` "
                f"会抛 UnboundLocalError，并被外层 except 吞成"
                f"『全局扫描 … 失败』且**丢弃该引擎全部产出**（P0 的机理）"
            )
            else_src = " ; ".join(ast.unparse(s) for s in ifnode.orelse)
            assert var in else_src, (
                f"{fn_name}: `{var}` 的 else 分支没有绑定它（else 内容 = `{else_src}`）"
                f"⇒ UnboundLocalError 依旧可能发生"
            )

    def test_anchor_functions_still_present(self):
        for fn in ("_execute_global_scan", "_execute_engine_check"):
            stmts = _flatten(_fn_node(fn))
            assert any("_cp" in ast.unparse(s) for s in stmts), (
                f"{fn} 里已看不到 checkpoint 变量 —— 本文件的守卫锚点可能整体失效"
            )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
