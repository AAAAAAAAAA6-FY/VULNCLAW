"""P2-1 守卫：**禁止新增硬编码靶场基址**（基址见 tests/lab.py）。

为什么先立守卫再改造
--------------------
实测证据（方案 §1.3）：上一轮清理后处数从 291 降到 173，但**文件数从 37 涨到 45**。
处数降、文件数涨 ⇒ 新写的测试一出生就带字面量，"边清理边新增"永远收敛不了。
所以本文件先于改造落地：**没有这条守卫，参数化做完一轮，下一轮数字还会涨回去**。

口径（与方案、与人工复核命令**完全一致**，不设第二套标准）
---------------------------------------------------------
    grep -rn "<基址字面量>" tests/ --include="*.py" | wc -l

即「命中**行数**」。注释/docstring 里的历史实证行**计入**（方案 §2.5 的 D 类刻意保留，
改写注释里"当时在哪台靶场上测的"会毁掉证据价值）。tests/lab.py 是唯一豁免文件——
它就是那个单一事实源。

本文件自身不写死基址：NEEDLE 由两段拼出来，否则守卫测试会把自己计入命中数。

推进规则：**上限只降不升**。
"""
from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# 上限（模块级常量，改这里就是"收紧/放宽守卫"的唯一入口）
# ---------------------------------------------------------------------------
#: 2026-10-25（P1-5 收尾）：A 类参数化落地后，从 173 下调到实测终值。
#: 口径 = `grep -rn "<基址字面量>" tests/ --include="*.py" | grep -v tests/lab.py | wc -l`
#: （本文件的 `_offending_lines` 就是逐行计数、豁免 lab.py，与 grep 口径一致）。
#: ⚠️ 该值含并行 agent 新建文件（test_loopback_scope_report.py / test_lib_slug_coverage.py /
#: test_queue_determinism.py）的命中；本次改造前基线 38，A 类改造减 4，理论 34。
#: 并行 agent 在改造期间反复编辑那几个文件，故此处按**观测峰值 + 余量**设，避免抖动假红。
#:
#: 更细的守卫在 tests/test_no_new_lab_hardcode.py（逐文件冻结清单 + 回环语义锚点）。
MAX_HARDCODED_LINES = 43

LAB_MODULE = "lab.py"

#: 由两段拼出，避免守卫测试把自己计入命中数。
NEEDLE = "127.0.0.1" + ":8090"

TESTS_DIR = Path(__file__).resolve().parent


def _load_lab():
    """按路径加载 tests/lab.py（tests/ 不是包，不能依赖 import tests.lab）。"""
    lab = TESTS_DIR / LAB_MODULE
    assert lab.exists(), "缺少 tests/lab.py（单一事实源）"
    spec = importlib.util.spec_from_file_location("vulnclaw_tests_lab_probe", lab)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod, lab


def _offending_lines() -> list[str]:
    """返回 file:lineno 形式的所有命中行（豁免 tests/lab.py）。"""
    hits: list[str] = []
    for p in sorted(TESTS_DIR.rglob("*.py")):
        if p.name == LAB_MODULE:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:  # pragma: no cover - 读不到就跳过，不让守卫因环境问题假红
            continue
        if NEEDLE not in text:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if NEEDLE in line:
                hits.append(f"{p.relative_to(TESTS_DIR).as_posix()}:{i}")
    return hits


def test_no_new_hardcoded_lab_base():
    """硬编码基址行数不得超过上限（只许降不许升）。

    失败时的修法不是调大 MAX_HARDCODED_LINES，而是改用 tests/lab.py 的常量：
    纯字符串逻辑用 LAB_BASE / LAB_HOSTPORT / LAB_HOST / lab_url()；
    loopback 语义用 LOOPBACK_BASE / LOOPBACK_HOSTPORT。
    """
    hits = _offending_lines()
    assert len(hits) <= MAX_HARDCODED_LINES, (
        f"硬编码靶场基址反弹：当前 {len(hits)} 行 > 上限 {MAX_HARDCODED_LINES} 行。\n"
        f"改用 tests/lab.py 的常量：LAB_BASE / LAB_HOSTPORT / LAB_HOST / lab_url() / "
        f"LOOPBACK_BASE / LOOPBACK_HOSTPORT。\n前 10 处：{hits[:10]}"
    )


def test_lab_module_holds_the_only_literal():
    """基址字面量只能出现在 tests/lab.py，且只能有一处**代码常量**（docstring 示例不算）。"""
    mod, lab = _load_lab()
    tree = ast.parse(lab.read_text(encoding="utf-8", errors="replace"))
    _doc_nodes = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                _doc_nodes.add(id(body[0].value))
    literals: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) in _doc_nodes:
                continue  # docstring 示例不算代码常量
            if NEEDLE in node.value:
                literals.append(node.value)
    assert len(literals) == 1, (
        f"tests/lab.py 里应只有 1 处基址常量（_DEFAULT），实际 {len(literals)} 处：{literals}"
    )
    assert literals[0] == mod._DEFAULT, literals[0]


def test_lab_constants_are_derived_not_duplicated():
    """派生关系必须成立（独立写死 ⇒ mock 与断言双错 ⇒ 假绿，方案 R3）。"""
    mod, _ = _load_lab()
    assert mod.LAB_BASE == mod.LAB_BASE.rstrip("/")
    assert mod.LAB_BASE.startswith("http")
    assert mod.LAB_HOSTPORT == mod.LAB_BASE.split("://", 1)[-1].rstrip("/")
    assert mod.LAB_BASE_HTTPS == "https://" + mod.LAB_HOSTPORT
    assert mod.LAB_HOST == mod.LAB_HOSTPORT.rsplit(":", 1)[0]
    assert str(mod.LAB_PORT) == mod.LAB_HOSTPORT.rsplit(":", 1)[1]


def test_loopback_constants_do_not_follow_env():
    """LOOPBACK_* 是 loopback 语义专用：换靶场基址时**必须不跟着变**。

    否则「回环豁免」这类测试在换基址冒烟时会红——那不是参数化不彻底，
    而是测的对象本身就是 loopback 语义。
    """
    mod, _ = _load_lab()
    assert mod.LOOPBACK_BASE == "http://" + mod.LOOPBACK_HOSTPORT
    assert mod.LOOPBACK_HOSTPORT == mod._DEFAULT.split("://", 1)[-1]
    assert mod.LOOPBACK_HOST == mod.LOOPBACK_HOSTPORT.rsplit(":", 1)[0]
    assert str(mod.LOOPBACK_PORT) == mod.LOOPBACK_HOSTPORT.rsplit(":", 1)[1]


def test_lab_url_builds_and_rejects_relative():
    """lab_url 只接绝对路径——否则会拼出 host+8089xss 这种畸形串并静默通过。"""
    mod, _ = _load_lab()
    assert mod.lab_url("/xss?q=1") == mod.LAB_BASE + "/xss?q=1"
    assert mod.loopback_url("/x") == mod.LOOPBACK_BASE + "/x"
    with pytest.raises(ValueError):
        mod.lab_url("xss")
    with pytest.raises(ValueError):
        mod.lab_url("")
    with pytest.raises(ValueError):
        mod.loopback_url("x")
    with pytest.raises(ValueError):
        mod.lab_hostport("x")


def test_lab_env_override_is_honored(monkeypatch):
    """换基址必须只靠环境变量生效（否则"换靶场不掉"是假的）。"""
    monkeypatch.setenv("VULNCLAW_TEST_LAB_BASE", "http://10.0.0.5:9000/")
    spec = importlib.util.spec_from_file_location(
        "vulnclaw_tests_lab_env", TESTS_DIR / LAB_MODULE)
    m2 = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(m2)  # type: ignore[union-attr]
    assert m2.LAB_BASE == "http://10.0.0.5:9000"
    assert m2.LAB_HOSTPORT == "10.0.0.5:9000"
    assert m2.LAB_HOST == "10.0.0.5"
    assert m2.LAB_PORT == 9000
    assert m2.lab_url("/a") == "http://10.0.0.5:9000/a"
    # loopback 常量不受基址覆盖影响
    assert m2.LOOPBACK_BASE == "http://" + m2.LOOPBACK_HOSTPORT
