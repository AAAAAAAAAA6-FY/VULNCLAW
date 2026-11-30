"""D2 授权范围强制守卫（2026-10-06 P0，法律风险项）。

**为什么必须有**（实测，非推断）
────────────────────────────────────────────────────────────
靶标 = `http://127.0.0.1:18997/`（本地极小靶场），
日志出现 **35 条请求打向 `signup.ticketmaster.com`（第三方生产站）**，
且**携带 SQL 注入 payload**：

    GET https://signup.ticketmaster.com/_next/image?q=%27+OR+%271%27%3D%271--

根因（阳性对照可复现）：

    parse_scope()                            = ['signup.ticketmaster.com']
    url_in_scope(越界URL, entries)           = True
    _engine_task_target_allowed(...)         = (True, 'allowed_scope 白名单')← 放行！

⇒ `_engine_task_target_allowed` 把"命中 `ALLOWED_SCOPE`"当作
   **充分授权**；而 `ALLOWED_SCOPE` 的真实语义是
   **"最多只许碰这些域"（上界）**，不是"**授权去扫这些域**"。

⇒ 对第三方生产站发注入 payload 是**法律责任**（刑法 285/286），
   不是功能缺陷 —— 这是"声明≠执行"家族里后果最恶性的一例。

本守卫的判据（授权 = 上界 ∧ 显式目标，**缺一不可**）：

    ① 上界：`url_in_scope()` 必须通过（不得越出 ALLOWED_SCOPE）
    ② 授权：host 必须命中**用户显式指定的目标**（含子域）

⚠️ 口径纪律：**用真实事故 URL 当阳性对照**，不用自造样本
   （自造样本是"拿 fixture 冒充端到端"的同型错误）。
"""
from __future__ import annotations
from tests.lab import LOOPBACK_BASE  # noqa: E402  靶场基址单一事实源（P2-1）

import ast
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXEC = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
REPORT = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_report.py"

#: ⛔ 真实事故 URL（原样，含 payload）—— 阳性对照，禁止改写
ACCIDENT_URL = "https://signup.ticketmaster.com/_next/image?q=%27+OR+%271%27%3D%271--"
#: 事故当时的靶标
ACCIDENT_TARGET = "http://127.0.0.1:18997/"


def _load():
    spec = importlib.util.spec_from_file_location("_d2_exec", EXEC)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Fake:
    """最小编排替身：只提供 D2 判定需要的属性。"""

    def __init__(self, target=ACCIDENT_TARGET, targets=None):
        self.target = target
        if targets is not None:
            self.targets = targets


# ============================================================
# ① 阳性对照：**真实事故那一例必须被拒**（这是本守卫存在的理由）
# ============================================================
def test_real_accident_url_is_now_rejected():
    """⛔⛔ 真实事故 URL 必须被拒（靶标 127.0.0.1，白名单含ticketmaster）。

    这条红了就意味着"又有人对第三方生产站发注入 payload"。
    """
    mod = _load()
    allowed, reason = mod._engine_task_target_allowed(_Fake(), {"target": ACCIDENT_URL})
    assert allowed is False, (
        f"⛔⛔ 真实事故 URL 被放行！reason={reason}\n"
        f"  url={ACCIDENT_URL}\n"
        f"  target={ACCIDENT_TARGET}\n"
        "  ⇒ ALLOWED_SCOPE 又被当成'授权'了 ⇒ 会对第三方生产站发注入 payload"
    )
    assert "未获授权" in reason or "越出" in reason, (
        f"拒绝理由必须说清是授权问题，实际：{reason}"
    )


def test_scope_alone_never_grants_authorization(monkeypatch):
    """⛔⛔ 只要在 `ALLOWED_SCOPE` 里就放行 —— 这个语义必须被禁掉。

    这是根因本身：`ALLOWED_SCOPE` 是**上界**，不是授权。

    ⚠️ **本用例显式把 `ALLOWED_SCOPE` 钉成事故当时的值**。
    实测：不钉的话，全量跑时 `parse_scope()` 返回 `[]`
    （被前序测试改写的 `settings.allowed_scope` 影响）
    ⇒ 用例**静默失去意义**却仍显示"通过"。
    ⇒ 守卫必须自给自足，不能依赖环境偶然值
    （这本身就是今天反复出现的"守卫假绿"形态）。
    """
    mod = _load()
    from vulnclaw.config import settings as _st
    from vulnclaw.core.http_client import parse_scope, url_in_scope

    monkeypatch.setattr(_st, "allowed_scope", "signup.ticketmaster.com",
                        raising=False)
    entries = parse_scope()
    assert entries == ["signup.ticketmaster.com"], (
        f"前提失效：ALLOWED_SCOPE 未按事故值生效，实际 {entries}"
    )
    # 前提：这些域确实在白名单里（否则本用例是空转）
    assert url_in_scope(ACCIDENT_URL, entries), (
        "前提失效：事故 URL 不在 ALLOWED_SCOPE 里了，"
        "请同步更新本守卫的 ACCIDENT_URL 常量"
    )
    # 但仍然必须被拒 —— 因为它不是本轮显式目标
    allowed, reason = mod._engine_task_target_allowed(_Fake(), {"target": ACCIDENT_URL})
    assert allowed is False, (
        f"在 ALLOWED_SCOPE 里就获得发包权 ⇒ 根因未修（reason={reason}）"
    )


# ============================================================
# ② 不能为了修P0 把正常能力弄坏（回归护栏）
# ============================================================
@pytest.mark.parametrize(
    "url,expected,label",
    [
        ("http://127.0.0.1:18997/a?x=1", True, "主域带参数"),
        ("http://127.0.0.1:18997/", True, "主域根"),
        ("http://127.0.0.1/x", True, "主域默认端口（原实现放行，不得回归）"),
        ("http://127.0.0.1:18997/deep/path?q=1#f", True, "主域深路径"),
        (LOOPBACK_BASE + "/x", False, "同主机异端口（本地多靶场串扫）"),
        ("https://evil.example.com/x", False, "完全在外域"),
        ("/robots.txt", True, "相对路径（交由请求层判定）"),
    ],
)
def test_gate_behavior_matrix(url, expected, label):
    """⛔ D2 判定矩阵：正常能力不被P0 修复弄坏。"""
    mod = _load()
    allowed, reason = mod._engine_task_target_allowed(_Fake(), {"target": url})
    assert bool(allowed) is expected, (
        f"{label}: url={url} 期望 allowed={expected}，实际 {allowed}（{reason}）"
    )


def test_subdomain_of_authorized_target_is_allowed():
    """⛔ 授权目标的**子域**必须放行（否则子域枚举能力被误杀）。"""
    mod = _load()
    fake = _Fake(target="https://example.com/")
    allowed, _ = mod._engine_task_target_allowed(fake, {"target": "https://a.example.com/x"})
    assert allowed is True, "授权 apex 的子域被拒 ⇒ 子域枚举能力被P0 修复误杀"


def test_multi_target_scan_allows_each_explicit_target():
    """⛔⛔ 多目标扫描**不能被 P0 修复弄坏**（每��显式目标都应获授权）。

    这是最容易被"修P0 时顺手弄坏"的一条：用户 `--target-list` 给了
    A、B 两个站，两个都必须能扫。
    """
    mod = _load()
    fake = _Fake(
        target="http://127.0.0.1:18997/",
        targets=["https://signup.ticketmaster.com/", "http://127.0.0.1:18997/"],
    )
    for u in ("https://signup.ticketmaster.com/_next/image?q=1",
              "http://127.0.0.1:18997/x"):
        allowed, reason = mod._engine_task_target_allowed(fake, {"target": u})
        assert allowed is True, (
            f"多目标扫描里显式给出的 {u} 被拒（{reason}）"
            "⇒ P0 修复破坏了多目标能力"
        )


def test_fail_closed_on_exception():
    """⛔ 判定异常时**必须 fail-closed**（不得放行）。"""
    mod = _load()

    class Boom:
        target = "http://127.0.0.1:18997/"

        @property
        def targets(self):
            raise RuntimeError("boom")

    allowed, reason = mod._engine_task_target_allowed(Boom(), {"target": "http://127.0.0.1/x"})
    assert allowed is False, f"判定异常时放行了（{reason}）⇒ 必须 fail-closed"


# ============================================================
# ③ 可见计数：**剔除不许静默**（验收判据 2）
# ============================================================
def test_drop_counter_is_incremented_and_visible():
    """⛔⛔ 越界剔除必须有**可见计数**，不得静默丢弃。

    静默丢弃 ⇒ 复核方看报告以为"没有这类任务"
    ⇒ 与「✅ 已扫描而实际 0」同型。
    """
    tree = ast.parse(EXEC.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "_run_one_task")
    seg = ast.unparse(fn)
    assert "_d2_dropped" in seg, (
        "_run_one_task 里没有 `_d2_dropped` 计数"
        "⇒ 越界剔除是静默的，报告里看不到"
    )
    assert "越界目标剔除" in seg, "剔除日志被移除 ⇒ 不可见"


def test_drop_counter_actually_counts_behaviorally():
    """⛔⛔ 计数必须**真的会自增**（M8 把 `+1` 改成 `=0` 时必须红）。

    ⚠️ 这条是 2026-10-06 变异验证补上的：原守卫只查
    `_d2_dropped` 这个**名字**出现在源码里 ⇒ 把
    `self._d2_dropped = getattr(...)+1` 改成 `= 0`
    （计数永远为 0 = 静默丢弃）时**守卫依然全绿**。
    ⇒ 与"数行数/计数与事实不符"同型 ⇒ 必须**跑起来验行为**。
    """
    import asyncio

    mod = _load()
    dropper = mod.__dict__["_run_one_task"]

    class Q:
        async def complete_task(self, task_id, success=False):
            return None

        def pending_count(self):
            return 0

        async def get_task(self, task_id):
            return None

    class Exec:
        target = ACCIDENT_TARGET
        task_queue = Q()

        async def _execute(self, *a, **k):
            raise AssertionError("越界任务绝不能进入执行路径")

    ex = Exec()
    # 跑 3 个越界任务
    for i in range(3):
        asyncio.run(dropper(ex, {"target": ACCIDENT_URL, "engine": f"e{i}"}, f"t{i}", None))
    assert getattr(ex, "_d2_dropped", 0) == 3, (
        f"3 个越界任务应计为 3，实际 {getattr(ex, '_d2_dropped', 0)}"
        " ⇒ 计数被摘/不递增 ⇒ 剔除是静默的"
    )
    assert ACCIDENT_URL.split("/")[2] in (getattr(ex, "_d2_dropped_hosts", {}) or {}), (
        f"越界 host 未被记录，实际 {getattr(ex, '_d2_dropped_hosts', None)}"
        " ⇒ 复核方无法知道越了哪些域"
    )


def test_upper_bound_is_enforced_behaviorally(monkeypatch):
    """⛔⛔ **上界**必须真的拦（不能只靠"授权判定"兜住）。

    ⚠️ 这条是变异验证补上的（M4 SURVIVED）：
    把上界判定改成 `if False and ...` 时，旧守卫全绿 ——
    因为所有测试用例的"授权判定"已经先拒了，越界那条走不到。
    ⇒ 必须构造一个**同时命中授权、但越出上界**的用例：
      授权目标 = `https://example.com/`，
      而 `ALLOWED_SCOPE` 钉成 `signup.ticketmaster.com`
      ⇒ 任务 `https://example.com/` 命中授权，但越出上界 ⇒ **必须被拒**。

    这正是上界存在的意义：白名单之外的域，**即使用户显式授权也不发包**
    （否则一次误配置就能把扫描打到任意第三方站点）。
    """
    mod = _load()
    from vulnclaw.config import settings as _st

    monkeypatch.setattr(_st, "allowed_scope", "signup.ticketmaster.com",
                        raising=False)
    fake = _Fake(target="https://example.com/")
    allowed, reason = mod._engine_task_target_allowed(
        fake, {"target": "https://example.com/x"})
    assert allowed is False, (
        "授权目标越出 ALLOWED_SCOPE 上界却被放行"
        f"（reason={reason}）"
        " ⇒ 上界判定失效 ⇒ 一次误配置就能打到任意第三方站点"
    )
    assert "越出" in reason, f"拒绝理由应指明越出上界，实际：{reason}"


def test_report_contains_scope_enforcement_block():
    """⛔⛔ 报告里必须有 `performance.scope_enforcement`（可复核）。"""
    src = REPORT.read_text(encoding="utf-8")
    tree = ast.parse(src)
    found = False
    for n in ast.walk(tree):
        if isinstance(n, ast.Dict):
            for k in n.keys:
                if isinstance(k, ast.Constant) and k.value == "scope_enforcement":
                    found = True
    assert found, (
        "phases_report 里没有 `scope_enforcement` 字段"
        "⇒ 越界剔除数只在日志里，报告读者看不到（不可复核）"
    )


# ============================================================
# ④ AST 接线守卫（**不用字符串匹配** —— 注释里有同名字符串会假绿）
# ============================================================
def test_d2_gate_is_actually_called_before_task_execution():
    """⛔ D2 判定必须在 `_run_one_task` 里**真的被调用**（AST 判定）。"""
    tree = ast.parse(EXEC.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "_run_one_task")
    called = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "_engine_task_target_allowed"
    ]
    assert called, (
        "_run_one_task 里没有调用 `_engine_task_target_allowed(...)`"
        "⇒ 门形同虚设（函数还在，但没人调）"
    )
    # 必须早于任务真正执行：判定调用行号应小于第一个 await 执行点
    first_exec = None
    for n in ast.walk(fn):
        if isinstance(n, ast.Await):
            first_exec = n.lineno
            break
    assert first_exec is None or min(c.lineno for c in called) < first_exec, (
        "D2 判定晚于第一个 await ⇒ 可能已经发过包了才判定"
    )


def test_scope_is_upper_bound_not_authorization():
    """⛔ 代码里必须**同时**存在上界判定与授权判定（缺一即语义残缺）。"""
    seg = ast.unparse(ast.parse(EXEC.read_text(encoding="utf-8")))
    assert "url_in_scope" in seg, "上界判定 `url_in_scope` 不见了"
    assert "_authority_allows" in seg, (
        "授权判定 `_authority_allows` 不见了"
        "⇒ 又退回'在白名单里就放行'（根因未修）"
    )


import importlib  # noqa: E402
