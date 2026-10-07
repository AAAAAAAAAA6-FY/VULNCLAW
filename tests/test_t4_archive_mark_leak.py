# -*- coding: utf-8 -*-
"""T4-1 行为守卫：`mark_http_archive_candidate` 在 HTTP_ARCHIVE 关闭时不得留下标记。

背景（缺陷 ①，2026-10-07 定案）
--------------------------------
`core/utils.py` 里 `_ARCHIVE_CANDIDATE_MARK` 这个 ContextVar：

  * **写入端** `mark_http_archive_candidate()` —— 原先**无条件** `set`
  * **消费端** `_archive_http_exchange()` —— 而它**第一条语句**就是
    `if not settings.http_archive: return`，消费逻辑在那之后

⇒ 开关关着时，标记写进去了却永远没人消费，滞留在 ContextVar 里。
   `ContextVar.set()` 写的是**当前上下文**；`asyncio.run` 起的 Task 只继承一份
   **副本**，Task 内的 `set(None)` 清不掉外层残留的那份
⇒ 标记跨请求 / 跨测试泄漏，等开关被后续代码打开时，"本该跳过的干净 200"
   会被**上一个请求残留的理由**强制拉进归档。

这些守卫全部是**行为级**的：真跑一次请求、真读归档文件、真读 ContextVar，
不做 `'xxx' in src` 这类字符串判定（字符串判定已被本项目 M2/M4 变异证明会假绿）。
"""
from __future__ import annotations

import ast
import asyncio
import inspect
import json
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

from vulnclaw.core import utils as core_utils  # noqa: E402

# 与 tests/test_scope_guard.py 保持同一入口：`core_utils.settings` 才是
# settings **对象**（`from vulnclaw.core import settings` 拿到的是模块，没有属性）。
vulnclaw_settings = core_utils.settings


# --------------------------------------------------------------------------
# 测试替身：与 tests/test_scope_guard.py 里 `_ArchiveFake*` 同形，
# 但本文件自带一份，避免跨文件耦合导致守卫本身被上游改动带崩。
# --------------------------------------------------------------------------
class _FakeContent:
    def __init__(self, data: bytes):
        self._data = data

    async def read(self, n: int) -> bytes:
        chunk, self._data = self._data[:n], self._data[n:]
        return chunk


class _FakeResponse:
    def __init__(self, status=200, headers=None, body=b""):
        self.status = status
        self.headers = dict(headers or {})
        self.content = _FakeContent(body)


class _FakeCM:
    def __init__(self, resp):
        self._resp = resp

    async def __aenter__(self):
        return self._resp

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        return _FakeCM(self.resp)


URL = "http://example.com/t4-clean-200"


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    """每条守卫都从干净状态起步：独立归档文件 + 开关全关 + 标记清空。"""
    arch = tmp_path / "http.jsonl"
    monkeypatch.setattr(core_utils, "_archive_file_path", lambda: str(arch))
    monkeypatch.setattr(vulnclaw_settings, "allowed_scope", "")
    monkeypatch.setattr(vulnclaw_settings, "proxy", None)
    monkeypatch.setattr(core_utils, "_pool_active_proxy", lambda: None)
    monkeypatch.setattr(vulnclaw_settings, "http_archive", False)
    monkeypatch.setattr(vulnclaw_settings, "http_archive_full", False)
    monkeypatch.setattr(vulnclaw_settings, "http_archive_max_body_kb", 32)
    monkeypatch.setattr(vulnclaw_settings, "http_archive_raw_secrets", False)
    core_utils._reset_http_archive_state()
    yield arch
    core_utils._reset_http_archive_state()


def _records(arch: pathlib.Path):
    if not arch.exists():
        return []
    return [json.loads(ln) for ln in arch.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _one_clean_request():
    """跑一个「干净 200」——默认模式下本应**不**被归档。"""
    return asyncio.run(core_utils._http_request(
        "GET", URL, session=_FakeSession(_FakeResponse(200, body=b"ok")), no_retry=True))


# ==========================================================================
# ① 主行为断言：开关关着时打标记 → 之后开归档跑干净 200 ⇒ 不得被归档
#    这就是任务书要求的"记录数不增"。
# ==========================================================================
class TestNoLeakWhenArchiveOff:
    def test_clean_200_not_archived_after_offline_mark(self, _isolate):
        # 阶段 1：归档开关 CLOSED，引擎打了候选标记（泄漏源）
        vulnclaw_settings.http_archive = False
        core_utils.mark_http_archive_candidate("疑似 SQLi 命中，需人工复核")

        # 阶段 2：另一个请求/测试把开关打开，跑一个**干净 200**
        vulnclaw_settings.http_archive = True
        vulnclaw_settings.http_archive_full = False  # 默认模式：干净 200 应跳过
        _one_clean_request()

        recs = _records(_isolate)
        assert recs == [], (
            f"开关关闭时打的标记泄漏进了后续请求：干净 200 被归档 {len(recs)} 条 "
            f"（candidate_reason={[r.get('candidate_reason') for r in recs]}）。"
            f"这说明 mark_http_archive_candidate 在 http_archive=False 时仍写标记。"
        )

    def test_mark_stays_none_while_archive_off(self):
        """任务书补充断言：开关关闭时 ContextVar 本身必须保持 None。"""
        vulnclaw_settings.http_archive = False
        assert core_utils._ARCHIVE_CANDIDATE_MARK.get() is None, "前置状态不干净"

        core_utils.mark_http_archive_candidate("不该被记下的理由")

        assert core_utils._ARCHIVE_CANDIDATE_MARK.get() is None, (
            "http_archive=False 时 mark_http_archive_candidate 仍写入了标记 —— "
            "该标记没有消费点（消费在 `if not settings.http_archive: return` 之后），"
            "必然泄漏并毒化后续请求。"
        )

    def test_leak_does_not_survive_across_asyncio_task_boundary(self):
        """跨 Task 边界仍不得泄漏。

        `asyncio.run` 起的 Task 只继承 ContextVar 的**副本**；Task 内的
        `set(None)` 清不掉外层残留。这是泄漏能跨请求存活的技术原因，
        所以守卫必须真的跨一次 Task 边界来验，而不是只查外层值。
        """
        vulnclaw_settings.http_archive = False
        core_utils.mark_http_archive_candidate("outer-residue")

        async def _read_in_task():
            return core_utils._ARCHIVE_CANDIDATE_MARK.get()

        assert asyncio.run(_read_in_task()) is None, (
            "标记跨 asyncio Task 边界泄漏到了后续请求上下文"
        )


# ==========================================================================
# ② 反向守卫：开关**打开**时，标记必须照常写入并生效
#    ——防止"为了不泄漏而把功能改死"。这类假绿是本项目反复踩到的坑。
# ==========================================================================
class TestStillWorksWhenArchiveOn:
    def test_mark_is_recorded_when_archive_on(self):
        vulnclaw_settings.http_archive = True
        core_utils.mark_http_archive_candidate("疑似 SQLi 命中")
        assert core_utils._ARCHIVE_CANDIDATE_MARK.get() == "疑似 SQLi 命中"

    def test_marker_forces_next_request_once(self, _isolate):
        """开关开启时，一次性标记仍然只作用于紧随其后的一个请求。"""
        vulnclaw_settings.http_archive = True
        vulnclaw_settings.http_archive_full = False
        core_utils.mark_http_archive_candidate("疑似 SQLi 命中")

        async def _two_clean_requests():
            for _ in range(2):
                await core_utils._http_request(
                    "GET", URL, session=_FakeSession(_FakeResponse(200, body=b"ok")),
                    no_retry=True)

        asyncio.run(_two_clean_requests())

        recs = _records(_isolate)
        assert len(recs) == 1, f"标记应只作用于紧随其后的一个请求，实际 {len(recs)} 条"
        assert recs[0]["candidate"] is True
        assert "疑似 SQLi" in recs[0]["candidate_reason"]

    def test_full_mode_still_archives_clean_200(self, _isolate):
        """全量模式下干净 200 仍应归档 —— 修复不能碰这条既有行为。"""
        vulnclaw_settings.http_archive = True
        vulnclaw_settings.http_archive_full = True
        _one_clean_request()
        recs = _records(_isolate)
        assert len(recs) == 1, f"full 模式应归档干净 200，实际 {len(recs)} 条"


# ==========================================================================
# ③ 源码结构守卫（AST 化，非字符串匹配）
#    只锁「消费点在早退之后」这个**顺序契约**，不锁具体写法，
#    免得正常的重构把守卫变成负担。
# ==========================================================================
class TestStructuralContract:
    @staticmethod
    def _find_fn(name: str) -> ast.AST:
        """在**原始语法树**上定位函数节点。

        不要「先 ast.unparse 整个函数、再 ast.parse 回来」——多一次往返会让
        行号/结构语义丢失，本项目已因此踩过坑。直接在原树里找。
        """
        src = (_ROOT / "src" / "vulnclaw" / "core" / "utils.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
                return node
        raise AssertionError(f"core/utils.py 里找不到函数 {name}")

    @staticmethod
    def _is_archive_off_test(node: ast.AST) -> bool:
        """判断一个表达式是否为「归档开关关闭」。

        结构化判定，不做 `'not' in src` 这类文本匹配：
          · UnaryOp(op=Not) 包裹 Attribute(attr='http_archive')  →  `not X.http_archive`
          · Compare(op=Eq) 左边 False 右边属性 http_archive     →  `X.http_archive == False`
        """
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner = node.operand
            return isinstance(inner, ast.Attribute) and inner.attr == "http_archive"
        if isinstance(node, ast.Compare) and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            neg = isinstance(node.ops[0], ast.NotEq)
            sides = [node.left, node.comparators[0]]
            has_false = any(isinstance(s, ast.Constant) and s.value is False for s in sides)
            has_attr = any(
                isinstance(s, ast.Attribute) and s.attr == "http_archive" for s in sides
            )
            return has_false and has_attr and (not neg)
        return False

    @staticmethod
    def _flatten_body(fn: ast.AST) -> list:
        """把函数体按**源码顺序**摊平，遇 try/if 块则下钻。

        为什么必须下钻：`mark_http_archive_candidate` 的开关判定与标记写入都在
        `try:` 内部（标记失败要 `audit_suppressed`，不能裸奔）。只看 `fn.body`
        顶层会漏掉它们 ⇒ 守卫恒红或恒绿，都没意义（本守卫第一版就栽在这里）。
        用 `ast.walk` 也不行——它不保证顺序，无法判「谁在谁前面」。
        """
        out = []

        def _rec(stmts):
            for stmt in stmts:
                out.append(stmt)
                for field in ("body", "orelse", "finalbody"):
                    inner = getattr(stmt, field, None)
                    if isinstance(inner, list) and inner and isinstance(inner[0], ast.stmt):
                        _rec(inner)

        _rec(fn.body)
        return out

    def test_mark_has_archive_switch_guard(self):
        """`mark_http_archive_candidate` 内必须在写标记**之前**判开关。"""
        fn = self._find_fn("mark_http_archive_candidate")
        stmts = self._flatten_body(fn)

        guard_idx = None
        set_idx = None
        for i, stmt in enumerate(stmts):
            if isinstance(stmt, ast.If) and self._is_archive_off_test(stmt.test):
                if guard_idx is None:
                    guard_idx = i
            # _ARCHIVE_CANDIDATE_MARK.set(...)
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                if isinstance(call.func, ast.Attribute) and call.func.attr == "set" and \
                        "ARCHIVE_CANDIDATE_MARK" in ast.unparse(call.func):
                    set_idx = i

        assert guard_idx is not None, (
            "mark_http_archive_candidate 里没有针对 settings.http_archive 的开关判定 —— "
            "T4-1 修复丢失（去掉那行 `if not settings.http_archive: return`）"
        )
        assert set_idx is not None, "mark_http_archive_candidate 里找不到标记写入点"
        assert guard_idx < set_idx, (
            f"开关判定在第 {guard_idx} 句、标记写入在第 {set_idx} 句 —— "
            f"顺序反了，守卫形同虚设（写入仍会先发生）"
        )

    def test_consumer_consumes_only_after_switch_check(self):
        """锁住「消费点在早退之后」这一**顺序契约**。

        这是缺陷 ① 的另一半：写入端加守卫之后，若将来有人把消费点挪到
        `if not settings.http_archive: return` 之前，标记又会变成永不被消费的
        死写入，泄漏会从另一个方向回来。
        """
        fn = self._find_fn("_archive_http_exchange")
        stmts = self._flatten_body(fn)

        ret_idx = None
        for i, stmt in enumerate(stmts):
            if isinstance(stmt, ast.If) and self._is_archive_off_test(stmt.test):
                ret_idx = i
                break

        consume_idx = None
        for i, stmt in enumerate(stmts):
            if "ARCHIVE_CANDIDATE_MARK" in ast.unparse(stmt):
                consume_idx = i
                break

        assert ret_idx is not None, "_archive_http_exchange 找不到 http_archive 开关早退"
        assert consume_idx is not None, "_archive_http_exchange 找不到标记消费点"
        assert ret_idx < consume_idx, (
            f"标记消费点（第 {consume_idx} 个语句）被挪到了开关早退（第 {ret_idx} 个语句）"
            f"之前 —— 开关关着时也会消费，顺序契约被破坏"
        )


# ==========================================================================
# ④ 生产接线现状的如实记录（T4-2 决策项，未拍板前只记录、不改代码）
# ==========================================================================
class TestProductionWiringStatus:
    def test_mark_has_zero_production_callers(self):
        """`mark_http_archive_candidate` 在 src/ 下是否**零调用**——如实记录现状。

        ⚠️ 这是「声明≠接线」的记录，不是守卫。T4-2 未拍板前：
          · 若该断言日后失败（说明有人接上了）⇒ 本测试会红，属**预期**，
            届时应更新本文件并在提交信息里说明「已接线」
          · 不要为了让本测试变绿而去生产代码里加调用

        判定用 **AST 的 Call 节点**，不是文本查找 —— `config/settings.py:113`
        的字段注释里就写了 `utils.mark_http_archive_candidate`，那是**文档提及**
        不是调用，文本查找会把它误判成「已接线」（本守卫第一版就踩了这个坑）。
        """
        src_root = _ROOT / "src"
        hits = []
        for path in src_root.rglob("*.py"):
            if path.name == "utils.py" and path.parent.name == "core":
                continue  # 定义处本身不算调用
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                # 匹配 mark_http_archive_candidate(...) / utils.mark_http_archive_candidate(...)
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
                if name == "mark_http_archive_candidate":
                    hits.append(f"{path.relative_to(_ROOT)}:{node.lineno}")
                    break

        assert hits == [], (
            f"mark_http_archive_candidate 现在有生产调用者了：{hits}。"
            f"T4-2 已可按「已接线」定案，请同步更新 docs 中的记录。"
        )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
