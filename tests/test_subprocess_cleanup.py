"""子进程超时终止 + 临时目录清理守卫（2026-10-03）。

锁三类此前无守卫的资源问题，根因都是同一句话：
**`asyncio.wait_for` 超时只抛 `TimeoutError`，它既不 kill 也不 wait
由调用方创建的子进程。**

后果链（Windows 尤其严重）：

1. 子进程继续在后台跑（孤儿进程，占 CPU/内存）；
2. 它**仍持有输出文件/临时目录的句柄** ⇒ 调用方 `finally` 里的
   `os.unlink` / `shutil.rmtree(ignore_errors=True)` 失败；
3. semgrep 适配器里那个 `PermissionError` 会在 `finally` 中**替换掉**
   本该抛给调用方的 `TimeoutError` ⇒ 真实原因被掩盖成"权限错误"；
4. `ignore_errors=True` 把"删不掉"完全隐藏 ⇒ 临时目录**逐轮泄漏**
   （CodeQL DB 动辄几十 MB）。

覆盖：`core/utils.py::kill_subprocess_on_timeout`、semgrep/codeql adapter 的
超时分支、sqlmap wrapper 的临时目录生命周期。

---

2026-10-04 追加守卫（取消路径）：上面那批修复只堵住了**超时**。但
`asyncio.wait_for` 的**取消**路径同样不杀子进程，而且更隐蔽——

`asyncio.CancelledError` 自 Py3.8 起继承 **BaseException** 而非 Exception，
所以现场那句 `except Exception:` **捕不到它**。本项目里取消不是理论：
- `ai/orchestration/orchestrator.py::_run_phase_timeboxed` 给每个阶段套 `wait_for`，
  阶段超预算（timebox 本来就是设计成会超时）⇒ 在途子进程被取消；
- `phases_recon.py:349` 的深度侦察 600s 预算同理，内部是 gather 并发拉起
  subfinder / nuclei / ffuf / ports；
- Ctrl+C 后 `asyncio.run` 的 finally 会取消所有在途任务。

⇒ 结果是"跑几小时后就跑不动了"（本项目子进程代价最高的形态）：
sqlmap 拖库进程、git clone、pip-audit、PoC 进程各自占 CPU/内存/句柄，
而 Windows 句柄与进程数有上限。

守卫分两层：
1. **行为层**（本文件）：真的 cancel 一次，断言子进程被 kill —— 拿掉修复即红；
2. **AST 层**（`TestAllSubprocessSitesHandleCancellation`）：
   `src/` 下每个直连 `create_subprocess_exec` 调用点，其所在函数必须能捕到
   CancelledError/BaseException —— 新加工具点漏清理立刻红。
"""

import ast
import asyncio
import os

import pytest


class _FakeProc:
    """最小 Process 替身：记录是否被 kill / wait。"""

    def __init__(self, returncode=None, kill_raises=None):
        self.returncode = returncode
        self.killed = False
        self.waited = False
        self._kill_raises = kill_raises

    def kill(self):
        if self._kill_raises:
            raise self._kill_raises
        self.killed = True
        self.returncode = -9

    async def wait(self):
        self.waited = True
        return self.returncode


class TestKillSubprocessOnTimeout:
    """`kill_subprocess_on_timeout`：必须 kill **且** wait（不 wait 句柄未释放）。"""

    @pytest.mark.asyncio
    async def test_kills_and_waits(self):
        from vulnclaw.core.utils import kill_subprocess_on_timeout
        p = _FakeProc()
        await kill_subprocess_on_timeout(p)
        assert p.killed and p.waited, "超时后必须 kill 且 wait"

    @pytest.mark.asyncio
    async def test_noop_when_process_is_none(self):
        from vulnclaw.core.utils import kill_subprocess_on_timeout
        await kill_subprocess_on_timeout(None)  # 不得抛

    @pytest.mark.asyncio
    async def test_noop_when_already_exited(self):
        """已退出进程不应再 kill（幂等）。"""
        from vulnclaw.core.utils import kill_subprocess_on_timeout
        p = _FakeProc(returncode=0)
        await kill_subprocess_on_timeout(p)
        assert p.killed is False

    @pytest.mark.asyncio
    async def test_survives_process_lookup_error(self):
        """进程已自行退出（ProcessLookupError）不得上抛——这是超时清理路径。"""
        from vulnclaw.core.utils import kill_subprocess_on_timeout
        p = _FakeProc(kill_raises=ProcessLookupError())
        await kill_subprocess_on_timeout(p)
        assert p.waited is True


class TestSqlmapWrapperCleanup:
    """`mkdtemp` 在 `__init__` 无条件创建，但清理曾只写在 CLI 分支的 finally
    ⇒ 该类**其余所有入口**（confirm / extract / enumerate_columns）每建一个
    实例就在 %TEMP% 留一个目录；而 SQLi 引擎任务是**每条参数一个实例**。
    """

    def _wrapper(self, tmp_path, monkeypatch):
        import vulnclaw.deepsec.sqlmap_wrapper as sw
        created = []
        real_mkdtemp = __import__("tempfile").mkdtemp

        def _mk(prefix=None, **kw):
            p = real_mkdtemp(prefix=prefix, dir=str(tmp_path), **kw)
            created.append(p)
            return p
        monkeypatch.setattr(sw.tempfile, "mkdtemp", _mk)
        return sw, created

    def test_cleanup_removes_temp_dir(self, tmp_path, monkeypatch):
        sw, created = self._wrapper(tmp_path, monkeypatch)
        w = sw.SQLMapWrapper(target="http://t/x?id=1", session=None, timeout=1)
        assert created and os.path.isdir(created[0])
        w.cleanup()
        assert not os.path.exists(created[0]), "cleanup 未删除临时目录"

    def test_cleanup_is_idempotent(self, tmp_path, monkeypatch):
        """重复 cleanup 不得抛（收尾路径要能安全重入）。"""
        sw, created = self._wrapper(tmp_path, monkeypatch)
        w = sw.SQLMapWrapper(target="http://t/x?id=1", session=None, timeout=1)
        w.cleanup()
        w.cleanup()

    def test_no_temp_dir_leak_without_cli_call(self, tmp_path, monkeypatch):
        """核心回归：不走 CLI 分支时，临时目录也必须能被回收。"""
        sw, created = self._wrapper(tmp_path, monkeypatch)
        w = sw.SQLMapWrapper(target="http://t/x?id=1", session=None, timeout=1)
        w.cleanup()
        assert not os.path.exists(created[0]), "非 CLI 入口的临时目录泄漏"


class TestAdapterCleanupDoesNotMaskRealError:
    """`finally` 里的清理**不得替换掉**本该抛给调用方的异常类型。"""

    def test_semgrep_finally_unlink_is_guarded(self):
        """`os.unlink` 必须在 `try/except OSError` 内。

        否则删除失败（Windows 上残留进程占用 ⇒ WinError 32）会**替换掉**本该
        抛给调用方的 `TimeoutError`，把真实原因掩盖成"权限错误"。
        """
        import inspect
        import vulnclaw.code.engines.semgrep_adapter as sa
        cls = next(v for v in vars(sa).values()
                   if inspect.isclass(v) and "scan" in vars(v)
                   and getattr(v, "__module__", "") == sa.__name__)
        src = inspect.getsource(cls.scan)
        assert "os.unlink" in src, "semgrep scan 不再清理临时文件？"
        assert "except OSError" in src, "os.unlink 缺少 OSError 保护（会掩盖真实异常）"
        assert src.index("try:") < src.index("os.unlink") < src.index("except OSError"), \
            "os.unlink 不在 try/except OSError 保护范围内"

    @pytest.mark.asyncio
    async def test_timeout_path_kills_process(self):
        """semgrep / codeql / trivy / slither：超时分支必须终止子进程（wait_for 不会替你做）。"""
        import inspect
        import vulnclaw.code.engines.semgrep_adapter as sa
        import vulnclaw.code.engines.codeql_adapter as ca
        import vulnclaw.code.engines.trivy_adapter as ta
        import vulnclaw.code.engines.slither_adapter as sla
        for mod in (sa, ca, ta, sla):
            cls = next(v for v in vars(mod).values()
                       if inspect.isclass(v) and "scan" in vars(v)
                       and getattr(v, "__module__", "") == mod.__name__)
            assert "kill_subprocess_on_timeout" in inspect.getsource(cls), \
                f"{mod.__name__}: 超时分支未终止子进程（孤儿进程 + 临时文件泄漏）"


# ============================================================
# 取消路径（CancelledError）行为层守卫
# ============================================================

class _BlockingProc:
    """`communicate()` 永久阻塞的 Process 替身，记录 kill / wait。

    `entered` 让测试**确定性地**等到子进程已被创建且正卡在 communicate 上，
    再发取消 —— 不靠 sleep 猜时序。
    """

    def __init__(self):
        self.pid = None
        self.returncode = None
        self.killed = False
        self.waited = False
        self.entered = asyncio.Event()
        self._released = asyncio.Event()

    async def communicate(self, *args, **kwargs):
        self.entered.set()
        await self._released.wait()
        return b"", b""

    def kill(self):
        self.killed = True
        self.returncode = -9
        self._released.set()

    async def wait(self):
        self.waited = True
        return self.returncode


class _TimeoutProc(_BlockingProc):
    """communicate 直接抛 TimeoutError（模拟 wait_for 超时）。"""

    async def communicate(self, *args, **kwargs):
        self.entered.set()
        raise asyncio.TimeoutError()


def _fake_spawn(proc):
    async def _spawn(*args, **kwargs):
        return proc
    return _spawn


async def _drive_cancel(make_coro, proc):
    """建任务 → 等它进入 communicate() → 取消 → 断言取消确实抛出。"""
    task = asyncio.ensure_future(make_coro())
    await asyncio.wait_for(proc.entered.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


class TestCancelPathKillsSubprocess:
    """取消 ⇒ 子进程必须被 kill（行为层：拿掉修复即红）。"""

    @pytest.mark.asyncio
    async def test_run_cmd_async(self, monkeypatch):
        from vulnclaw.core.utils import run_cmd_async
        proc = _BlockingProc()
        monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn(proc))
        await _drive_cancel(lambda: run_cmd_async(["echo", "x"], timeout=30), proc)
        assert proc.killed and proc.waited, "取消后必须 kill 且 wait"

    @pytest.mark.asyncio
    async def test_sqlmap_check_waf(self, monkeypatch):
        from vulnclaw.deepsec.sqlmap_wrapper import SQLMapWrapper
        proc = _BlockingProc()
        monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn(proc))
        w = SQLMapWrapper(target="http://t/x?id=1", session=None, timeout=1)
        try:
            await _drive_cancel(lambda: w.check_waf("http://t/x?id=1"), proc)
        finally:
            w.cleanup()
        assert proc.killed and proc.waited, "sqlmap 取消后必须 kill 且 wait"

    @pytest.mark.asyncio
    async def test_dependency_scanner(self, monkeypatch):
        from vulnclaw.code.dependency_scanner import DependencyScanner
        proc = _BlockingProc()
        monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn(proc))
        scanner = DependencyScanner()
        await _drive_cancel(
            lambda: scanner._run_tool(["pip-audit"], "pip-audit", lambda raw: []), proc)
        assert proc.killed and proc.waited, "取消后必须 kill 且 wait"

    @pytest.mark.asyncio
    async def test_sandbox_run_isolated(self, monkeypatch, tmp_path):
        from vulnclaw.core.sandbox_runner import run_isolated
        proc = _BlockingProc()
        monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn(proc))
        await _drive_cancel(
            lambda: run_isolated(["python", "-c", "pass"], workdir=str(tmp_path)), proc)
        assert proc.killed, "PoC 子进程取消后必须 kill"

    # ⛔ 2026-11-07（#6 退役）：原 `test_executor_uses_process_tree_kill` 已随
    # `core/executor.py` 一并退场，理由是**双向证据**且都落在仓库自身文档里：
    #   ① 该模块全仓**零生产消费者**（grep `from vulnclaw.core.executor import`
    #      只有本测试一处）⇒ 它测的是"没有任何调用方会走的代码"。
    #   ② `docs/design/TOOL_FUSION_AND_UPDATE_POLICY.md:99` 把它**列为未收口**：「core/executor.py |
    #      96, 104 / 173 / 179」= `create_subprocess_exec` ×2 + `run [taskkill...]` + `run [kill -9
    #      -pid]`；同文档 :113/:114 把 taskkill / kill 记在「**未被治目声明、却被直连执行的外部二进制**」
    #      表里。⇒ 它是治理网的**存量赤字**（占 subprocess 基线额度却不过 run_tool）。
    #   ③ 其 `run_command` 同时被判为**未经授权的执行通道**（AGENTS.md §四「直连 subprocess 不得增长」，
    #      治理网只挂 `run_tool`）。
    #   ⚠️ 这里的"零生产消费者"是**必须现场核验的结论**，不是沿用审计稿；核验命令：
    #      `grep -rn "core.executor import\|core/executor" src/ scripts/` 应只剩本文件已删块。
    # 若将来真要恢复这条异步命令执行能力：**不要**复活本模块，而应走
    # `core/tool_registry.run_tool(...)`（唯一执行面，自带危险门 + 审计 + 沙箱），
    # 否则就是把刚清掉的赤字重新记回账上。
    #
    # 顺带说明：同文件其它三个用例（sqlmap / dependency_scanner / sandbox_runner）
    # 都是**有生产调用方**的模块，保留不动。


class TestTimeoutPathKillsSubprocess:
    @pytest.mark.asyncio
    async def test_sqlmap_check_waf_timeout(self, monkeypatch):
        """超时路径：`wait_for` 不杀进程，必须由调用方补 kill。"""
        from vulnclaw.deepsec.sqlmap_wrapper import SQLMapWrapper
        proc = _TimeoutProc()
        monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_spawn(proc))
        w = SQLMapWrapper(target="http://t/x?id=1", session=None, timeout=1)
        try:
            res = await w.check_waf("http://t/x?id=1")
        finally:
            w.cleanup()
        assert proc.killed and proc.waited, "sqlmap 超时后必须 kill 且 wait"
        assert res.get("error") == "timeout", "超时须显式标记，不得伪装成普通失败"


# ============================================================
# AST 层守卫：新加工具点漏清理立刻红
# ============================================================

# 持久化会话类调用点：进程被**挂到对象上**（`self._proc = await ...`），
# 由显式 close()/stop()/atexit 负责 kill+wait，不属于"创建后无人认领"。
# 棘轮：新增此类调用点必须显式登记（人工复核清理出口），否则本断言变红。
_EXPECTED_HELD_SESSIONS = {
    ("vulnclaw/ai/remote_agents.py", "_ensure_proc"),      # stdio MCP agent：close() kill+wait
    ("vulnclaw/core/oob_channel.py", "_start_itsh_stream"),  # interactsh 常驻：atexit 兜底
    ("vulnclaw/deepsec/sqlmap_wrapper.py", "ensure_running"),  # sqlmapapi 守护进程：stop() 终止
}

_CANCEL_TYPES = {"CancelledError", "BaseException"}


def _except_types(fn):
    """本函数体内（**不含嵌套函数/类体**）except 子句捕获的类型名集合。"""
    out = set()

    def _walk(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                                  ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(child, ast.ExceptHandler) and child.type is not None:
                t = child.type
                if isinstance(t, ast.Name):
                    out.add(t.id)
                elif isinstance(t, ast.Attribute):
                    out.add(t.attr)
                elif isinstance(t, ast.Tuple):
                    out.update(e.id for e in t.elts if isinstance(e, ast.Name))
                    out.update(e.attr for e in t.elts if isinstance(e, ast.Attribute))  # except (asyncio.Timeout, asyncio.CancelledError) 元组内 Attribute
            _walk(child)

    _walk(fn)
    return out


def _iter_spawn_sites():
    """产出 (relpath, func_name, held_attr_or_None, func_node)：每个直连 spawn 调用点。"""
    src_root = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
    for dirpath, _dirs, files in os.walk(src_root):
        for fname in files:
            if not fname.endswith(".py"):
                continue
            path = os.path.join(dirpath, fname)
            rel = os.path.relpath(path, src_root).replace(os.sep, "/")
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), filename=path)
            fns = [n for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if getattr(node.func, "attr", None) != "create_subprocess_exec":
                    continue
                cands = [f for f in fns
                         if f.lineno <= node.lineno <= (f.end_lineno or f.lineno)]
                if not cands:
                    yield rel, "<module>", None, None
                    continue
                fn = max(cands, key=lambda f: f.lineno)
                held = None
                for stmt in ast.walk(fn):
                    if isinstance(stmt, ast.Assign) and \
                            any(node is c for c in ast.walk(stmt.value)):
                        held = stmt.targets[0].attr \
                            if isinstance(stmt.targets[0], ast.Attribute) else None
                        break
                    if isinstance(stmt, ast.AnnAssign) and stmt.value is not None \
                            and any(node is c for c in ast.walk(stmt.value)):
                        held = stmt.target.attr \
                            if isinstance(stmt.target, ast.Attribute) else None
                        break
                yield rel, fn.name, held, fn


class TestAllSubprocessSitesHandleCancellation:
    def test_every_spawn_site_handles_cancellation(self):
        """每个直连 `create_subprocess_exec` 调用点都必须能捕到取消。

        `asyncio.CancelledError` 继承 BaseException ⇒ 现场惯用的
        `except Exception:` 捕不到它 ⇒ 阶段 timebox / Ctrl+C 时子进程继续在
        后台跑并占住句柄。新加工具点漏了这层清理，本断言立刻红。
        """
        held_sites = set()
        unguarded = []
        for rel, func, held, fn in _iter_spawn_sites():
            if held:
                held_sites.add((rel, func))
                continue
            if fn is None or not (_except_types(fn) & _CANCEL_TYPES):
                unguarded.append(f"{rel}::{func}")
        assert not unguarded, (
            "这些子进程调用点捕不到 CancelledError（取消时会泄漏进程与句柄）: "
            + ", ".join(sorted(unguarded)))

    def test_held_session_sites_ratchet(self):
        """持久化会话类调用点的棘轮：登记集合必须与实际一致。"""
        held_sites = {(rel, func) for rel, func, held, _fn in _iter_spawn_sites()
                      if held}
        assert held_sites == _EXPECTED_HELD_SESSIONS, (
            f"持久化会话调用点集合变了：实际 {sorted(held_sites)}，"
            f"登记 {sorted(_EXPECTED_HELD_SESSIONS)}；新登记前必须复核其清理出口")

    def test_guard_actually_scans_call_sites(self):
        """防"恒真守卫"：扫描器本身必须真的找到调用点（本仓有 19+ 处）。"""
        sites = list(_iter_spawn_sites())
        assert len(sites) >= 15, f"只扫到 {len(sites)} 处，扫描器本身失效"
