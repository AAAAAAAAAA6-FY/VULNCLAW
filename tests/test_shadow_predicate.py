# -*- coding: utf-8 -*-
"""影子判据（`src/vulnclaw/core/shadow_predicate.py`）的守卫。

## 为什么需要这个文件

影子判据的价值全在一个不对称上：**它能改变我们对判据的判断，但不能改变判据**。
一旦这条不对称被打破（影子结果被当成返回值、候选判据的异常冒到生产路径、
归因写盘失败拖垮扫描），它就从「观察者」变成了「偷偷上线的改动」——
而那正是 2026-11-03 复盘里 mutator 踩过的坑，只是换了个更隐蔽的形式。

所以这里守的不是"函数能跑"，而是四条红线，每条都配一条能被反例打死的用例：

1. **生产值不变** —— `run_shadow` 原样返回 `primary`；接进 `XSSEngine` 的那处
   调用是裸表达式语句（返回值丢弃），生产返回值来自 `_layer3_handler_hit`。
2. **绝不抛异常** —— 候选判据炸、目录不可写、`inputs` 不可序列化，全部降级。
3. **降级不算分歧** —— `shadow is None` 单独计 degraded，不进 `divergence_rate`，
   否则一个坏掉的候选判据会因为"分歧很多"看起来很有价值。
4. **抽取不等于改判据** —— `_layer3_handler_hit` 的词表与形态必须与抽取前一致。
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from vulnclaw.core import shadow_predicate as sp

ROOT = Path(__file__).resolve().parents[1]
XSS_MODULE = ROOT / "src" / "vulnclaw" / "engines" / "web_xss_engines.py"
SHADOW_MODULE = ROOT / "src" / "vulnclaw" / "core" / "shadow_predicate.py"


# ---------------------------------------------------------------------------
# 0. 夹具：把归因目录隔离到 tmp_path
# ---------------------------------------------------------------------------
@pytest.fixture()
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv(sp.ENV_DIR, str(tmp_path))
    monkeypatch.setenv(sp.ENV_ENABLED, "1")
    return tmp_path / "predicate_attribution.jsonl"


def _read_rows(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ---------------------------------------------------------------------------
# 1. 生产值不变
# ---------------------------------------------------------------------------
class TestPrimaryValueIsUntouched:
    def test_primary_is_echoed_even_when_candidate_disagrees(self):
        res = sp.run_shadow("p", True, lambda: False)
        assert res.primary is True
        assert res.shadow is False
        assert res.divergence is True

    def test_primary_false_is_preserved(self):
        res = sp.run_shadow("p", False, lambda: True)
        assert res.primary is False
        assert res.divergence is True

    def test_xss_shadow_call_site_is_a_bare_statement(self):
        """`self._shadow_layer3(...)` 必须是裸表达式语句 —— 有赋值就是有人要拿它用。"""
        tree = ast.parse(XSS_MODULE.read_bytes().decode("utf-8").replace("\r\n", "\n"))
        found = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef) or node.name != "_is_xss_reflected":
                continue
            for stmt in node.body:
                stack = [stmt]
                while stack:
                    cur = stack.pop()
                    for child in ast.iter_child_nodes(cur):
                        stack.append(child)
                    if (
                        isinstance(cur, ast.Call)
                        and isinstance(cur.func, ast.Attribute)
                        and cur.func.attr == "_shadow_layer3"
                    ):
                        found.append(cur)
            # 每个调用点都必须是 Expr 的直接子节点
            bare = [
                c
                for c in found
                if any(
                    isinstance(s, ast.Expr) and s.value is c
                    for s in ast.walk(node)
                )
            ]
            assert found, "找不到 _shadow_layer3 调用：影子判据被摘掉了？"
            assert len(bare) == len(found), (
                "`_shadow_layer3` 的返回值被用上了 —— 影子判据不得参与生产判定。"
                f" 调用点 {len(found)} 个，其中裸语句 {len(bare)} 个。"
            )

    def test_production_return_comes_from_extracted_predicate(self):
        """层 3 的返回值必须来自 `_layer3_handler_hit`，不是影子调用。"""
        tree = ast.parse(XSS_MODULE.read_bytes().decode("utf-8").replace("\r\n", "\n"))
        fn = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_is_xss_reflected":
                fn = node
                break
        assert fn is not None, "找不到 _is_xss_reflected"
        src = ast.unparse(fn)
        assert "hit = self._layer3_handler_hit(" in src
        assert "return hit" in src
        # 不允许把影子结果直接 return 出去
        assert "_shadow_layer3" not in src.split("return")[-1]


# ---------------------------------------------------------------------------
# 2. 绝不抛异常
# ---------------------------------------------------------------------------
class TestNeverRaises:
    def test_candidate_exception_becomes_degraded(self):
        def boom():
            raise RuntimeError("候选判据自己炸了")

        res = sp.run_shadow("p", True, boom)
        assert res.shadow is None
        assert res.divergence is False
        assert "RuntimeError" in res.degraded_reason
        assert "候选判据自己炸了" in res.degraded_reason

    def test_candidate_returning_weird_type_still_yields_bool(self):
        res = sp.run_shadow("p", False, lambda: [1, 2])
        assert res.shadow is True
        assert res.divergence is True

    def test_as_bool_adapter_is_used(self):
        res = sp.run_shadow("p", True, lambda: (False, "因为"), as_bool=lambda t: t[0])
        assert res.shadow is False

    def test_as_bool_adapter_exception_degrades(self):
        def bad_adapter(_v):
            raise ValueError("适配器写错了")

        res = sp.run_shadow("p", True, lambda: 1, as_bool=bad_adapter)
        assert res.shadow is None
        assert "ValueError" in res.degraded_reason

    def test_unserializable_inputs_do_not_raise(self, ledger):
        class Weird:
            def __repr__(self):
                return "<weird>"

        res = sp.run_shadow("p", True, lambda: True)
        rec = sp.attribute(res, inputs={"obj": Weird()}, sampling=sp.RECORD_ALL)
        assert rec is not None
        assert rec.input_chars > 0

    def test_unwritable_ledger_does_not_raise(self, tmp_path, monkeypatch):
        """把归因目录指到一个「文件」上 ⇒ mkdir 必失败，但不能抛。"""
        blocker = tmp_path / "blocker"
        blocker.write_text("i am a file", encoding="utf-8")
        monkeypatch.setenv(sp.ENV_DIR, str(blocker))
        monkeypatch.setenv(sp.ENV_ENABLED, "1")
        res = sp.run_shadow("p", True, lambda: False)
        rec = sp.attribute(res, inputs="x", sampling=sp.RECORD_ALL)
        assert rec is not None
        assert recorder_exists(blocker) is False


def recorder_exists(path: Path) -> bool:
    """`blocker` 是文件，不是目录 ⇒ 归因文件不可能建出来。"""
    return (path / "predicate_attribution.jsonl").exists()


# ---------------------------------------------------------------------------
# 3. 降级不算分歧
# ---------------------------------------------------------------------------
class TestDegradedIsNotDivergence:
    def test_degraded_record_has_divergence_false(self):
        res = sp.run_shadow("p", True, lambda: (_ for _ in ()).throw(ValueError("x")))
        assert res.shadow is None
        assert res.divergence is False

    def test_summary_counts_degraded_separately(self):
        records = [
            {"predicate": "p", "primary": True, "shadow": None, "divergence": False},
            {"predicate": "p", "primary": True, "shadow": False, "divergence": True},
            {"predicate": "p", "primary": True, "shadow": True, "divergence": False},
        ]
        s = sp.summarize_records(records)
        assert s["seen"] == 3
        assert s["degraded"] == 1
        assert s["concluded"] == 2
        assert s["divergent"] == 1
        assert s["divergence_rate"] == pytest.approx(0.5)

    def test_all_degraded_has_zero_rate_not_crash(self):
        s = sp.summarize_records(
            [{"predicate": "p", "primary": True, "shadow": None, "divergence": False}]
        )
        assert s["concluded"] == 0
        assert s["divergence_rate"] == 0.0

    def test_summary_tolerates_garbage_rows(self):
        s = sp.summarize_records([None, "x", 42, {"predicate": "p"}])
        assert s["seen"] == 1  # 只有 dict 被计入


# ---------------------------------------------------------------------------
# 4. 采样语义
# ---------------------------------------------------------------------------
class TestSamplingSemantics:
    def test_record_all_writes_every_time(self, ledger):
        counter = {"seen": 0}
        for _ in range(3):
            res = sp.run_shadow("p", True, lambda: True)
            sp.attribute(res, inputs="x", sampling=sp.RECORD_ALL, counter=counter)
        assert len(_read_rows(ledger)) == 3
        assert counter["seen"] == 3

    def test_record_divergence_skips_agreements(self, ledger):
        counter = {"seen": 0}
        for _ in range(5):
            res = sp.run_shadow("p", True, lambda: True)  # 无分歧
            sp.attribute(res, inputs="x", sampling=sp.RECORD_DIVERGENCE, counter=counter)
        assert _read_rows(ledger) == []

        res = sp.run_shadow("p", True, lambda: False)
        sp.attribute(res, inputs="x", sampling=sp.RECORD_DIVERGENCE, counter=counter)
        assert len(_read_rows(ledger)) == 1

    def test_record_divergence_writes_degraded(self, ledger):
        res = sp.run_shadow("p", True, lambda: (_ for _ in ()).throw(KeyError("boom")))
        sp.attribute(res, inputs="x", sampling=sp.RECORD_DIVERGENCE)
        rows = _read_rows(ledger)
        assert len(rows) == 1
        assert rows[0]["shadow"] is None
        assert "KeyError" in rows[0]["reason"]

    def test_summary_mode_writes_every_nth(self, ledger):
        counter = {"seen": 0}
        for _ in range(10):
            res = sp.run_shadow("p", True, lambda: True)
            sp.attribute(
                res, inputs="x", sampling=sp.RECORD_SUMMARY,
                summary_every=5, counter=counter,
            )
        # 第 5、10 次写汇总
        assert len(_read_rows(ledger)) == 2

    def test_summary_mode_always_writes_divergence(self, ledger):
        counter = {"seen": 0}
        res = sp.run_shadow("p", True, lambda: False)
        sp.attribute(
            res, inputs="x", sampling=sp.RECORD_SUMMARY, summary_every=999,
            counter=counter,
        )
        assert len(_read_rows(ledger)) == 1

    def test_counter_without_dict_does_not_crash(self, ledger):
        res = sp.run_shadow("p", True, lambda: False)
        rec = sp.attribute(res, inputs="x", sampling=sp.RECORD_DIVERGENCE, counter=None)
        assert rec is not None


# ---------------------------------------------------------------------------
# 5. 开关与路径
# ---------------------------------------------------------------------------
class TestEnvSurface:
    @pytest.mark.parametrize("raw,expected", [
        ("1", True), ("true", True), ("yes", True), ("on", True), ("", True),
        ("0", False), ("false", False), ("no", False), ("off", False), ("OFF", False),
    ])
    def test_enabled_flag(self, monkeypatch, raw, expected):
        monkeypatch.setenv(sp.ENV_ENABLED, raw)
        assert sp.shadow_enabled() is expected

    def test_disabled_skips_writing(self, ledger, monkeypatch):
        monkeypatch.setenv(sp.ENV_ENABLED, "0")
        res = sp.run_shadow("p", True, lambda: False)
        sp.attribute(res, inputs="x", sampling=sp.RECORD_ALL)
        assert not ledger.exists()

    def test_ledger_path_defaults_into_runtime_cache(self, monkeypatch):
        monkeypatch.delenv(sp.ENV_DIR, raising=False)
        p = sp.ledger_path()
        assert p.name == "predicate_attribution.jsonl"
        assert p.parent.name == "attribution"

    def test_ledger_path_honours_override(self, monkeypatch, tmp_path):
        monkeypatch.setenv(sp.ENV_DIR, str(tmp_path))
        assert sp.ledger_path() == tmp_path / "predicate_attribution.jsonl"


# ---------------------------------------------------------------------------
# 6. 抽取不等于改判据（层 3 词表与形态）
# ---------------------------------------------------------------------------
class TestLayer3ExtractionIsFaithful:
    def test_word_list_is_unchanged(self):
        tree = ast.parse(XSS_MODULE.read_bytes().decode("utf-8").replace("\r\n", "\n"))
        fn = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_layer3_handler_hit":
                fn = node
                break
        assert fn is not None, (
            "找不到 `_layer3_handler_hit`：层 3 判定体可能被改回内联，"
            "影子判据就失去了接缝。"
        )
        words = [
            elt.value
            for node in ast.walk(fn)
            if isinstance(node, ast.For)
            for elt in getattr(node.iter, "elts", [])
            if isinstance(elt, ast.Constant)
        ]
        assert words == ["onerror", "onload", "onmouseover", "onfocus", "ontoggle"], (
            f"层 3 词表被改了：{words}。改词表属于判据变更，必须走 "
            "scripts/predicate_mutation.py + benchmark 差分，不能顺手改。"
        )
        src = ast.unparse(fn)
        assert "word + '='" in src

    def test_extraction_preserves_observed_behaviour(self):
        """抽取前后同一批样例的返回值必须一致（用既有测试的样例做交叉验证）。"""
        from vulnclaw.engines.web_xss_engines import XSSEngine

        eng = XSSEngine()
        cases = [
            ("<html><body><img src=x onerror=alert(1)></body></html>",
             "<img src=q onerror=alert(1)>", True),
            ("<html><body><p>onerror=alert(1)</p></body></html>",
             "<img src=q onerror=alert(1)>", True),  # 生产仍然命中（影子才判 False）
            ("<html><body><p>nothing here</p></body></html>",
             "<img src=q onerror=alert(1)>", False),
        ]
        for html, payload, want in cases:
            assert eng._is_xss_reflected(html, payload) is want

    def test_layer3_helper_matches_inline_semantics(self):
        from vulnclaw.engines.web_xss_engines import XSSEngine

        eng = XSSEngine()
        assert eng._layer3_handler_hit("x onerror=alert(1) y", "<img onerror=1>") is True
        assert eng._layer3_handler_hit("x nope=1 y", "<img onerror=1>") is False
        # payload 里没有该词时，即便正文有形态也不命中
        assert eng._layer3_handler_hit("onerror=1", "<img src=x>") is False


# ---------------------------------------------------------------------------
# 7. 候选判据（`_handler_in_tag_position`）自身的判据
# ---------------------------------------------------------------------------
class TestHandlerInTagPosition:
    @pytest.mark.parametrize("text,word,expected", [
        ("<img src=x onerror=alert(1)>", "onerror", True),
        ("<p>onerror=alert(1)</p>", "onerror", False),
        ('<input value="x" onfocus=alert(1)>', "onfocus", True),
        ("plain onerror=1", "onerror", False),
        ("<div></div><span onload=go()>", "onload", True),
        ("", "onerror", False),
    ])
    def test_position(self, text, word, expected):
        from vulnclaw.engines.web_xss_engines import _handler_in_tag_position

        assert _handler_in_tag_position(text.lower(), word) is expected

    def test_multiple_occurrences_scans_all(self):
        from vulnclaw.engines.web_xss_engines import _handler_in_tag_position

        # 第一处在文本节点、第二处在属性位
        text = "<p>onerror=1</p><img onerror=2>"
        assert _handler_in_tag_position(text.lower(), "onerror") is True

    def test_never_raises_on_weird_input(self):
        from vulnclaw.engines.web_xss_engines import _handler_in_tag_position

        assert _handler_in_tag_position("<<<>>>onerror=", "onerror") in (True, False)


# ---------------------------------------------------------------------------
# 7.5 传垃圾进来：必须返回 None，不许抛
# ---------------------------------------------------------------------------
class TestAttributeNeverRaisesOnGarbage:
    """`attribute()` 的 docstring 写「绝不抛异常」，2026-11-04 之前它是假的。

    当时 `PredicateAttribution(...)` 的构造在 try **外面**，探针传 `None` 进来
    就收到 `AttributeError: 'NoneType' object has no attribute 'predicate'`。
    只把「构造」搬进 try 还不够——下面每条都是不同形状的垃圾，
    任何一条重新抛出，调用点漏包 try 就会把生产判定搞崩。
    """

    @pytest.mark.parametrize(
        "garbage",
        [None, object(), "不是 ShadowResult", 42, (), {"primary": True}],
        ids=["none", "object", "str", "int", "tuple", "dict"],
    )
    def test_garbage_returns_none_without_raising(self, ledger, garbage):
        assert sp.attribute(garbage, inputs="x", sampling=sp.RECORD_ALL) is None
        assert _read_rows(ledger) == []

    def test_garbage_with_unserializable_extra_also_safe(self, ledger):
        class Weird:
            def __repr__(self):
                return "<weird>"

        assert sp.attribute(object(), inputs="x", extra={"o": Weird()}) is None


# ---------------------------------------------------------------------------
# 7.6 并发追加：不丢行、不撕裂
# ---------------------------------------------------------------------------
class TestConcurrentAppendIsLossless:
    """Windows 上 `open(path, "a")` 不是原子追加 —— 2026-11-04 四象限实测丢了 10~35% 的行。

    CRT 的 `O_APPEND` 是「先 lseek 到末尾、再 write」，两步之间没有互斥；两个
    句柄 seek 到同一偏移就互相覆盖。原实现的注释写「单次 write 完整行，减小
    交错撕裂的概率」——「减小概率」四个字本身就是承认没解决。

    丢行比报错危险：(1) `except Exception: return` 把它吞成静默；(2) 离线聚合
    于是得出「分歧率很低」的假结论，而低分歧率恰好是「候选判据没问题」的证据。

    两道锁各自负责什么，实测数据说话（同一批用例跑四遍，拆不同的锁）：

    =========== ==================== ====================
    配置         同进程 8x800 行       跨进程 6x400 行
    =========== ==================== ====================
    两道都在     6400/6400 撕裂 0      2400/2400 撕裂 0
    只拆线程锁   6400/6400 撕裂 0      2400/2400 撕裂 0
    只拆文件锁   6400/6400 撕裂 0      1545/2400 撕裂 3
    两道都拆     4192/6400 撕裂 1      1551/2400 撕裂 0
    =========== ==================== ====================

    所以「线程锁」这一条**没有行为用例**：拆掉它一行也不会丢（文件锁顺带把
    同进程的句柄串起来了），只由 `test_append_takes_both_locks` 这条结构断言
    兜着。给不存在的现象编一条行为用例，比没有这条用例更糟 —— 它会让后来的人
    以为这里有人盯着。
    """

    def test_threads_do_not_lose_lines(self, ledger):
        n_threads, per_thread = 8, 200
        errors: list[str] = []

        def run(tid: int) -> None:
            try:
                for i in range(per_thread):
                    sp._append_jsonl({"ts": 1.0, "predicate": "p", "seq": f"{tid}-{i}"})
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{type(exc).__name__}: {exc}")

        ts = [threading.Thread(target=run, args=(k,)) for k in range(n_threads)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=120)

        assert not errors, f"追加过程中抛了异常：{errors}"
        assert sum(1 for t in ts if t.is_alive()) == 0, "有线程 120s 没结束 ⇒ 抢锁死锁了"
        rows = _read_rows(ledger)
        assert len(rows) == n_threads * per_thread, (
            f"丢了 {n_threads * per_thread - len(rows)} 行 —— 追加没有互斥"
        )
        assert len({r["seq"] for r in rows}) == len(rows), "出现了重复行"

    def test_processes_do_not_lose_lines(self, ledger):
        """跨进程：这一条是文件锁的行为判据（拆掉文件锁实测丢 35%）。"""
        n_procs, per_proc = 4, 200
        worker = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from vulnclaw.core import shadow_predicate as sp\n"
            "sp.ENV_DIR = 'SHADOW_PREDICATE_DIR'\n"
            "for i in range(int(sys.argv[2])):\n"
            "    sp._append_jsonl({'ts': 1.0, 'predicate': 'p', 'seq': sys.argv[3] + '-' + str(i)})\n"
        )
        env = {
            **os.environ,
            "SHADOW_PREDICATE_DIR": str(ledger.parent),
            "SHADOW_PREDICATE_ENABLED": "1",
            "PYTHONIOENCODING": "utf-8",
        }
        procs = [
            subprocess.Popen(
                [sys.executable, "-X", "utf8", "-c", worker, str(ROOT / "src"),
                 str(per_proc), f"p{k}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                encoding="utf-8", errors="replace", env=env,
                stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
            )
            for k in range(n_procs)
        ]
        codes = [p.wait() for p in procs]
        assert codes == [0] * n_procs, f"子进程退出码 {codes}"
        rows = _read_rows(ledger)
        assert len(rows) == n_procs * per_proc, (
            f"丢了 {n_procs * per_proc - len(rows)} 行 —— 缺跨进程文件锁"
        )

    def test_append_takes_both_locks(self):
        """结构判据：线程锁拆掉后行为用例抓不到，只能靠这条守。"""
        tree = ast.parse(SHADOW_MODULE.read_bytes().decode("utf-8"))
        fn = next(
            (n for n in ast.walk(tree)
             if isinstance(n, ast.FunctionDef) and n.name == "_append_jsonl"),
            None,
        )
        assert fn is not None, "找不到 _append_jsonl ⇒ 守卫失去观察对象"
        names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
        assert "_APPEND_LOCK" in names, "`_append_jsonl` 没用进程内锁 —— 线程会互相抢文件锁"
        calls = {
            n.func.id for n in ast.walk(fn)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        }
        assert "_lock_fd" in calls, "`_append_jsonl` 没抢跨进程文件锁 —— 多进程会丢行"


# ---------------------------------------------------------------------------
# 8. 模块自身的结构事实
# ---------------------------------------------------------------------------
class TestModuleShape:
    def test_module_does_not_import_anything_from_engines(self):
        """观察者依赖被观察者会造出循环 import 和隐蔽耦合。"""
        tree = ast.parse(SHADOW_MODULE.read_bytes().decode("utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("vulnclaw.engines"), (
                    f"shadow_predicate 不该 import engines：{node.module}"
                )

    def test_no_write_to_src_or_tests(self):
        """红线：观察者不修改被观察对象。"""
        text = SHADOW_MODULE.read_bytes().decode("utf-8")
        for bad in ('"src"', "'src'", '"tests"', "'tests'"):
            assert bad not in text, f"shadow_predicate 里出现了路径常量 {bad}"

    def test_public_api_is_complete(self):
        for name in sp.__all__:
            assert hasattr(sp, name), f"__all__ 声明了 {name} 但没有实现"
