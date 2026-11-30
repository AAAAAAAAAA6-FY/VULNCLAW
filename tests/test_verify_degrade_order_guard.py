# -*- coding: utf-8 -*-
"""静态降级「顺序依赖」守卫：_ai_degrade_exit 必须**先于**静态降级判据写入。

**为什么必须有**（实测链路，不是推断）
────────────────────────────────────────────────────────────
两个函数靠一条 **per-finding 的键** 串联，语义是「谁先写谁说了算」：

    写侧  phases_verify.py::_ai_degrade_exit(vuln)
          vuln["_ai_degraded_reason"] = "ai_unavailable"      ← 旁路原因字段（常量 _AI_DEGRADED_REASON_ATTR）
          vuln.pop("_ai_degraded", None)                      ← 摘掉带 recheck 语义的旧标记
          vuln["_ai_call_failed"] = True
          vuln["ai_verification_mode"] = "ai_unavailable_static"
          return True

    读侧  phases_verify.py::_downgrade_unconfirmed_verdict(vuln)
          no_evidence 判据恒真（AI 全死时 echo/status 必空）
          → if _ai_channel_unavailable(vuln):
                vuln["_ai_degraded_reason"] = "ai_unavailable"   ← 不点燃 recheck
            else:
                vuln["_ai_degraded"] = True                      ← 点燃 orchestrator 的 _recheck_needed

    读侧判据  phases_verify.py::_ai_channel_unavailable(vuln)
          vuln.get("ai_verification_mode") == "ai_unavailable_static"
          or vuln.get(_AI_DEGRADED_REASON_ATTR) == "ai_unavailable"

⇒ 顺序一旦颠倒（静态降级先跑、降级出口后跑），读侧看到的仍是「AI 在场」
⇒ 恒真判据照旧打 _ai_degraded ⇒ 端点全死时同一批 finding 被反复重验
⇒ R12 原事故（5 条 finding / 817 次 / 3660s 空转）完整复现。

⚠️ 这条顺序依赖**没有任何运行时断言能兜住**：两个函数各自都"正确"，
   只有调用点的**行号先后**错了才会漏摘 —— 所以只能在 AST 上钉死。

本文件钉死五件事（全部 AST 静态断言，不跑扫描、不碰全局单例）：
  ① 两个 helper 都真实定义在模块里（防止被改名/内联后守卫静默失效）；
  ② _verify_all_findings 函数体内，_ai_degrade_exit 的**所有**调用行号
     严格小于 _downgrade_unconfirmed_verdict 的**所有**调用行号；
     —— 任一侧扫描不到调用点 ⇒ **直接 fail**（空集静默通过是本类守卫最典型的裂缝）；
  ③ 写侧真的写了读侧读的那个键、并 pop 掉 _ai_degraded；
  ④ 读侧判据读的正是写侧写的键与字面量（键级一致性）；
  ⑤ 静态降级内部也"先判通道、后标 _ai_degraded"。

另含三条**对照**：颠倒顺序必须判违规、正确顺序必须通过、空集必须 fail
—— 否则守卫"永远绿"。
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VERIFY_SRC = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_verify.py"

#: 顺序依赖的两端（名字即契约，改名时本守卫必须一起红）
_DEGRADE_EXIT = "_ai_degrade_exit"
_DOWNGRADE = "_downgrade_unconfirmed_verdict"
_CHANNEL_UNAVAILABLE = "_ai_channel_unavailable"
_KEY_CONST = "_AI_DEGRADED_REASON_ATTR"
_HOST_FN = "_verify_all_findings"

#: 写侧写入 / 读侧读到的字面量（口径值，改动即意味着语义变了，必须人工确认）
_MODE_LITERAL = "ai_unavailable_static"
_REASON_LITERAL = "ai_unavailable"


# ---------------------------------------------------------------------------
# AST 工具：只为"调用点在哪一行、在哪个函数体内"服务
# ---------------------------------------------------------------------------
def _parse(src: str) -> ast.Module:
    return ast.parse(src)


def _def_node(tree: ast.AST, name: str) -> ast.AST:
    """取指定名字的函数定义节点；找不到直接 fail（不返回 None 让调用方沉默）。"""
    defs = [
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name
    ]
    assert defs, (
        f"源码里找不到函数定义 {name!r} ⇒ 被改名/内联/删除"
        " ⇒ 本顺序守卫的前提不成立，必须立刻红"
    )
    return defs[0]


def _callee_name(call: ast.Call) -> str | None:
    """取调用名：Name 形态（_f(x)）或 Attribute 形态（self._f(x)）统一成裸名。"""
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _call_lines(node: ast.AST, names) -> dict[str, list[int]]:
    """node 内（含嵌套块）各被调名的调用行号列表。"""
    want = set(names)
    found: dict[str, list[int]] = {n: [] for n in want}
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        name = _callee_name(sub)
        if name in want:
            found[name].append(sub.lineno)
    return found


def _order_violation(src: str) -> tuple[list[int], list[int]]:
    """返回 (降级出口调用行, 静态降级调用行)；调用方据此判空集/判顺序。"""
    tree = _parse(src)
    fn = _def_node(tree, _HOST_FN)
    calls = _call_lines(fn, (_DEGRADE_EXIT, _DOWNGRADE))
    return calls[_DEGRADE_EXIT], calls[_DOWNGRADE]


def _require_non_empty(hits: list[int], callee: str) -> None:
    """空集必须直接 fail —— 扫不到调用点不等于"顺序正确"。"""
    assert hits, (
        f"{_HOST_FN} 函数体内扫描不到 {callee!r} 的任何调用点"
        " ⇒ 守卫拿到空集，无法证明顺序，必须 fail"
        "（典型成因：调用被挪走、被间接包装成 getattr(self, ...)、或函数被重命名）"
    )


def _source() -> str:
    assert VERIFY_SRC.is_file(), f"被测源文件不存在：{VERIFY_SRC}"
    return VERIFY_SRC.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# ① 被测对象真实存在（防止"守卫对象消失后测试仍绿"）
# ---------------------------------------------------------------------------
def test_both_helpers_exist_as_module_functions():
    tree = _parse(_source())
    for name in (_DEGRADE_EXIT, _DOWNGRADE, _CHANNEL_UNAVAILABLE):
        node = _def_node(tree, name)
        assert isinstance(node, ast.FunctionDef), (
            f"{name} 不再是普通 def（定义形态变了），守卫需同步复核"
        )
    host = _def_node(tree, _HOST_FN)
    assert isinstance(host, ast.AsyncFunctionDef), (
        f"{_HOST_FN} 不再是 async def ⇒ 调用点结构变了，守卫需同步复核"
    )


# ---------------------------------------------------------------------------
# ② 核心：调用点顺序（本次任务的主判据）
# ---------------------------------------------------------------------------
def test_degrade_exit_runs_before_every_static_downgrade():
    """⛔⛔ _ai_degrade_exit 的所有调用行号必须**严格小于**静态降级的所有调用行号。

    颠倒即漏摘：AI 全死时静态判据恒真 ⇒ 照旧打 _ai_degraded ⇒ recheck 恒真。
    """
    degrade, downgrade = _order_violation(_source())
    _require_non_empty(degrade, _DEGRADE_EXIT)
    _require_non_empty(downgrade, _DOWNGRADE)

    last_degrade = max(degrade)
    first_downgrade = min(downgrade)
    assert last_degrade < first_downgrade, (
        f"顺序依赖被破坏：{_DEGRADE_EXIT} 最晚调用在第 {last_degrade} 行，"
        f"而 {_DOWNGRADE} 最早调用在第 {first_downgrade} 行"
        f"（降级出口行号：{degrade}；静态降级行号：{downgrade}）\n"
        "⇒ 静态降级的 no_evidence 判据在降级出口**之前**执行，"
        "_ai_degraded_reason 还没写 ⇒ _ai_channel_unavailable 取不到旁路字段"
        " ⇒ 恒真判据照旧打 _ai_degraded ⇒ orchestrator 的 _recheck_needed 恒真"
        " ⇒ R12 空转事故复现（5 条 finding / 817 次 / 3660s）"
    )


def test_no_static_downgrade_site_precedes_the_degrade_exit_block():
    """逐点反查：每一个静态降级调用点前面都必须**已有**一处降级出口（不是只有一处）。

    `test_degrade_exit_runs_before_every_static_downgrade` 用的是 max/min，
    只要"最晚的降级出口"早于"最早的静态降级"就通过；本用例改成**逐点**判据：
    对第 k 处静态降级，必须有某处降级出口行号严格小于它 —— 等价于 min(degrade) < 每个 downgrade。
    这能钉住"把降级出口挪到循环收口之后、只覆盖部分分支"的变异形态。
    """
    degrade, downgrade = _order_violation(_source())
    _require_non_empty(degrade, _DEGRADE_EXIT)
    _require_non_empty(downgrade, _DOWNGRADE)

    first_degrade = min(degrade)
    offenders = sorted(ln for ln in downgrade if ln <= first_degrade)
    assert not offenders, (
        f"这些静态降级调用点排在最前一处降级出口（第 {first_degrade} 行）之前：{offenders}\n"
        "⇒ 它们执行时 _ai_degraded_reason 还不存在：_ai_channel_unavailable 返回 False"
        " ⇒ 无条件打 _ai_degraded ⇒ recheck 恒真（R12 同一形态）"
    )


def test_degrade_exit_is_single_site_and_not_indirectly_wrapped():
    """降级出口必须**恰好一处**直呼（多处会出现"部分 finding 先降级、部分后降级"）。

    间接包装（`getattr(self, '_ai_degrade_exit')(vuln)`）会让 AST 扫描取不到调用名
    ⇒ 顺序无法证伪 ⇒ 必须拦。此断言同时是空集守卫的第二道保险。
    """
    tree = _parse(_source())
    fn = _def_node(tree, _HOST_FN)
    calls = _call_lines(fn, (_DEGRADE_EXIT,))
    hits = calls[_DEGRADE_EXIT]
    assert len(hits) == 1, (
        f"{_HOST_FN} 内 {_DEGRADE_EXIT} 的直呼调用点有 {len(hits)} 处（行号 {hits}）"
        " ⇒ 多处会让 finding 分批走上不同顺序，行号顺序断言失去意义；"
        "若确属有意拆分，必须同步改写本守卫"
    )


def test_call_sites_are_actually_inside_verify_all_findings():
    """两侧调用点必须真的在 _verify_all_findings 体内，且覆盖整个文件的调用面。"""
    tree = _parse(_source())
    fn = _def_node(tree, _HOST_FN)
    calls = _call_lines(fn, (_DEGRADE_EXIT, _DOWNGRADE))

    _require_non_empty(calls[_DEGRADE_EXIT], _DEGRADE_EXIT)
    _require_non_empty(calls[_DOWNGRADE], _DOWNGRADE)

    # 整个文件里的静态降级调用点总数必须与被函数体覆盖的数量一致
    whole = _call_lines(tree, (_DOWNGRADE,))
    assert len(whole[_DOWNGRADE]) == len(calls[_DOWNGRADE]), (
        f"文件内共 {len(whole[_DOWNGRADE])} 处 {_DOWNGRADE} 调用，"
        f"其中 {len(calls[_DOWNGRADE])} 处在 {_HOST_FN} 体内"
        " ⇒ 有调用点落在别的函数里，顺序守卫的覆盖范围不再完整，需人工复核"
    )


# ---------------------------------------------------------------------------
# ③ 键级证据：写侧写的 = 读侧读的
# ---------------------------------------------------------------------------
def test_degrade_exit_writes_the_bypass_key_and_drops_ai_degraded():
    tree = _parse(_source())
    fn = _def_node(tree, _DEGRADE_EXIT)

    stored_attrs = {
        n.slice.id
        for n in ast.walk(fn)
        if isinstance(n, ast.Subscript)
        and isinstance(n.ctx, ast.Store)
        and isinstance(n.slice, ast.Name)
    }
    assert _KEY_CONST in stored_attrs, (
        f"{_DEGRADE_EXIT} 没有再写 {_KEY_CONST}（vuln[_AI_DEGRADED_REASON_ATTR] = ...）"
        " ⇒ 读侧 _ai_channel_unavailable 拿不到旁路字段，顺序依赖即失效"
    )

    literals = {
        n.value
        for n in ast.walk(fn)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }
    assert _MODE_LITERAL in literals, (
        f"{_DEGRADE_EXIT} 未写 ai_verification_mode == {_MODE_LITERAL!r}"
        " ⇒ _ai_channel_unavailable 的第一条判据失效"
    )

    popped = {
        n.args[0].value
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "pop"
        and n.args
        and isinstance(n.args[0], ast.Constant)
    }
    assert "_ai_degraded" in popped, (
        f"{_DEGRADE_EXIT} 没有 pop 掉 _ai_degraded"
        " ⇒ 早期轮次打下的粘性标记会继续点燃 orchestrator 的 _recheck_needed"
        " ⇒ 白耗 N-1 轮 LLM 超时（R12 同一形态）"
    )


def test_channel_unavailable_reads_exactly_the_written_side():
    tree = _parse(_source())
    fn = _def_node(tree, _CHANNEL_UNAVAILABLE)
    names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
    assert _KEY_CONST in names, (
        f"{_CHANNEL_UNAVAILABLE} 不再读 {_KEY_CONST}"
        " ⇒ 与写侧键名脱钩，静态降级会退回无条件打 _ai_degraded"
    )
    literals = {
        n.value
        for n in ast.walk(fn)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }
    for lit in (_MODE_LITERAL, _REASON_LITERAL):
        assert lit in literals, (
            f"{_CHANNEL_UNAVAILABLE} 缺少判据字面量 {lit!r} ⇒ 旁路判据被削弱"
        )


def test_downgrade_checks_channel_unavailable_before_setting_ai_degraded():
    """静态降级内部也必须"先判通道、后标 _ai_degraded"。"""
    tree = _parse(_source())
    fn = _def_node(tree, _DOWNGRADE)

    probes = _call_lines(fn, (_CHANNEL_UNAVAILABLE,))[_CHANNEL_UNAVAILABLE]
    _require_non_empty(probes, _CHANNEL_UNAVAILABLE)

    sets_degraded = [
        n.lineno
        for n in ast.walk(fn)
        if isinstance(n, ast.Assign)
        and isinstance(n.value, ast.Constant)
        and n.value.value is True
        and any(
            isinstance(t, ast.Subscript)
            and isinstance(t.slice, ast.Constant)
            and t.slice.value == "_ai_degraded"
            for t in n.targets
        )
    ]
    assert sets_degraded, (
        f"{_DOWNGRADE} 里找不到 vuln[_ai_degraded] = True"
        " ⇒ 要么标记被摘（Fix-3b 有界重验语义丢失），要么写法变了，需人工复核"
    )
    assert min(probes) < min(sets_degraded), (
        f"{_DOWNGRADE} 内先标 _ai_degraded（第 {min(sets_degraded)} 行）"
        f"后判 AI 通道（第 {min(probes)} 行）⇒ 恒真判据无条件点燃 recheck"
    )


# ---------------------------------------------------------------------------
# 对照样本：证明判据真的有判别力（否则守卫永远绿）
# ---------------------------------------------------------------------------
_INVERTED_SNIPPET = """
async def _verify_all_findings(self):
    for vuln in self.findings:
        self._add_finding(_downgrade_unconfirmed_verdict(vuln))
        if _ai_failed:
            llm_degraded = _ai_degrade_exit(self, vuln)
"""

_CORRECT_SNIPPET = """
async def _verify_all_findings(self):
    for vuln in self.findings:
        if _ai_failed:
            llm_degraded = _ai_degrade_exit(self, vuln)
        self._add_finding(_downgrade_unconfirmed_verdict(vuln))
"""

_EMPTY_SNIPPET = """
async def _verify_all_findings(self):
    for vuln in self.findings:
        self._add_finding(vuln)
"""


def test_scanner_detects_inverted_order():
    """⛔ 阳性对照：颠倒顺序必须被判违规。"""
    degrade, downgrade = _order_violation(_INVERTED_SNIPPET)
    assert degrade and downgrade, "合成样本本身没扫到调用点，对照无效"
    assert not (max(degrade) < min(downgrade)), (
        "扫描器把颠倒顺序判成了正确顺序 ⇒ 守卫无判别力"
    )


def test_scanner_accepts_correct_order():
    """阴性对照：正确顺序应通过。"""
    degrade, downgrade = _order_violation(_CORRECT_SNIPPET)
    assert degrade and downgrade, "合成样本本身没扫到调用点，对照无效"
    assert max(degrade) < min(downgrade), "正确顺序被误判违规 ⇒ 判据过严"


def test_scanner_fails_on_empty_call_sites():
    """⛔ 空集必须 fail（"静默通过"的典型裂缝）。"""
    degrade, downgrade = _order_violation(_EMPTY_SNIPPET)
    with pytest.raises(AssertionError):
        _require_non_empty(degrade, _DEGRADE_EXIT)
    with pytest.raises(AssertionError):
        _require_non_empty(downgrade, _DOWNGRADE)
