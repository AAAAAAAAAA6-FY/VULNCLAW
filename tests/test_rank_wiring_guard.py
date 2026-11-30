"""T9 影子排序层的**接线守卫**。

2026-11-03：`core/llm_finding_ranker.py` 写完时「有实现 + 29 个测试全绿」，
但 `rank_findings_shadow` / `evaluate_ranking` 在全仓**零个生产调用点**，
也没有任何 CLI 参数能触发 —— 等于「声明了但永远跑不到」。
这正是 `docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md` §8「已知失败史」
里记过的同一病理（`ai_probe_enabled` 声明≠接线、`default_rule_dir` 空转）。

本文件用 AST（不是文本正则）把这件事锁死：
  1. 生产代码里必须有真实调用点；
  2. CLI 必须有可达子命令（`rank` 在子命令白名单里 + dispatch 分支存在）；
  3. 生产排序路径（`normalize_vulns`）**不得**被改成调用模型；
  4. 负向对照：把接线删掉，前三条必须变红（证明守卫不空过）。
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "vulnclaw"
RANKER_REL = "src/vulnclaw/core/llm_finding_ranker.py"
CLI_REL = "src/vulnclaw/cli.py"


def _iter_py(base: Path):
    for path in base.rglob("*.py"):
        yield path


def _parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _call_names(tree: ast.Module) -> set:
    """收集所有被调用的函数名（Call.func 的 Name.id 或 Attribute.attr）。"""
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            found.add(func.id)
        elif isinstance(func, ast.Attribute):
            found.add(func.attr)
    return found


def _rank_imports(tree: ast.Module) -> bool:
    """是否存在 `from ...llm_finding_ranker import ...` 或 `import ... llm_finding_ranker`。"""
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if (node.module or "").endswith("llm_finding_ranker"):
                return True
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.endswith("llm_finding_ranker"):
                    return True
    return False


def _production_callers(func_name: str):
    """返回 (file_rel, line) 列表，排除 ranker 自身模块与 tests/。"""
    hits = []
    for path in _iter_py(SRC):
        rel = path.relative_to(ROOT).as_posix()
        if rel == RANKER_REL:
            continue
        text = path.read_text(encoding="utf-8")
        if func_name not in text:
            continue
        tree = _parse(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = ""
                if isinstance(func, ast.Name):
                    name = func.id
                elif isinstance(func, ast.Attribute):
                    name = func.attr
                if name == func_name:
                    hits.append((rel, node.lineno))
    return hits


# ---------------------------------------------------------------------------
# 1. 生产调用点必须存在
# ---------------------------------------------------------------------------
def test_shadow_ranker_has_a_production_callsite():
    """`rank_findings_shadow` 必须在 src/ 里（非自身模块）被真实调用。"""
    hits = _production_callers("rank_findings_shadow")
    assert hits, (
        "rank_findings_shadow 在 src/ 里零个生产调用点 —— "
        "这正是「声明了但永远跑不到」的病理（见治理计划 §8）。"
        "接线点是 cli.py::_run_rank 的 shadow 分支。"
    )
    assert any(rel == CLI_REL for rel, _ in hits), (
        f"rank_findings_shadow 的调用点不在 CLI 上：{hits}"
    )


def test_evaluate_ranking_has_a_production_callsite():
    """`evaluate_ranking` 同样必须可达（否则离线评测只能靠测试跑）。"""
    hits = _production_callers("evaluate_ranking")
    assert hits, "evaluate_ranking 在 src/ 里零个生产调用点"
    assert any(rel == CLI_REL for rel, _ in hits), f"调用点不在 CLI：{hits}"


# ---------------------------------------------------------------------------
# 2. CLI 子命令必须可达（白名单 + dispatch + subparser 三者齐）
# ---------------------------------------------------------------------------
def test_rank_subcommand_is_wired_in_cli():
    tree = _parse(ROOT / CLI_REL)
    names = _call_names(tree)
    assert "_run_rank" in names, "cli.py 里没有调用 _run_rank —— dispatch 分支缺失"

    text = (ROOT / CLI_REL).read_text(encoding="utf-8")
    # 子命令白名单是元组字面量；必须含 "rank"，否则会被当成旧风格参数直接转发
    whitelist_ok = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for comparator in [node.left, *node.comparators]:
                if isinstance(comparator, ast.Tuple) and all(
                    isinstance(e, ast.Constant) and isinstance(e.value, str)
                    for e in comparator.elts
                ):
                    values = {e.value for e in comparator.elts}
                    if "rank" in values and "ledger" in values:
                        whitelist_ok = True
    assert whitelist_ok, 'cli.py 的子命令白名单里没有 "rank" —— 会被当成旧风格参数转发'
    assert 'subparsers.add_parser(\n        "rank"' in text or '"rank",' in text, (
        "cli.py 里找不到 rank 的 add_parser"
    )


def test_rank_dispatch_branch_exists():
    tree = _parse(ROOT / CLI_REL)
    found = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            left = node.left
            if isinstance(left, ast.Attribute) and left.attr == "command":
                for comparator in node.comparators:
                    if isinstance(comparator, ast.Constant) and comparator.value == "rank":
                        found = True
    assert found, 'cli.py 里没有 `args.command == "rank"` 的 dispatch 分支'


# ---------------------------------------------------------------------------
# 3. 生产排序路径不得被改动（铁律：模型不决定报告顺序）
# ---------------------------------------------------------------------------
def test_normalize_vulns_does_not_call_the_model_ranker():
    """`report_generator.normalize_vulns` 体内不得出现 ranker 相关调用。

    这是 `core/model_disclosure.py` never_delegated 的代码级兜底：
    「结论落库与报告排序永不委托模型」。
    """
    target = SRC / "core" / "report_generator.py"
    tree = _parse(target)

    forbidden = {"rank_findings_shadow", "evaluate_ranking", "apply_proposal",
                 "build_prompt", "llm_finding_ranker"}
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name != "normalize_vulns":
                continue
            for inner in ast.walk(node):
                name = ""
                if isinstance(inner, ast.Call):
                    func = inner.func
                    if isinstance(func, ast.Name):
                        name = func.id
                    elif isinstance(func, ast.Attribute):
                        name = func.attr
                elif isinstance(inner, ast.Name):
                    name = inner.id
                elif isinstance(inner, ast.Attribute):
                    name = inner.attr
                if name in forbidden:
                    offenders.append((getattr(inner, "lineno", 0), name))
    assert not offenders, (
        f"normalize_vulns 内出现了模型排序调用 {offenders} —— "
        "违反 model_disclosure 的 never_delegated（报告排序永不委托模型）"
    )


def test_ranker_module_is_not_imported_by_report_generator():
    """更强的静态约束：report_generator 整体不得 import ranker。

    即便将来有人在别的函数里调，也不该让报告模块依赖一个会发网络请求的模块。
    """
    tree = _parse(SRC / "core" / "report_generator.py")
    assert not _rank_imports(tree), (
        "report_generator.py 不应 import llm_finding_ranker —— "
        "报告生成必须是纯确定性路径，不能引入模型依赖"
    )


# ---------------------------------------------------------------------------
# 4. 负向对照：把接线拆掉，守卫必须变红
# ---------------------------------------------------------------------------
def test_guard_actually_catches_removed_wiring(tmp_path):
    """复制一份去掉接线的「坏 cli.py」，用同一套判据必须判红。

    这样守卫自身的判据失效（例如判据写宽了、AST 位置写错）会立刻暴露，
    而不是安静地永远通过。
    """
    good = (ROOT / CLI_REL).read_text(encoding="utf-8")
    # 破坏 1：删 dispatch 分支
    # 2026-11-17: anchor updated to the current two-line dispatch (the inline
    # T9 comment was translated away during the English-only comment cleanup).
    broken = good.replace(
        '    elif args.command == "rank":\n'
        '        sys.exit(_run_rank(args))\n',
        "",
    )
    assert broken != good, "负向对照没能删掉 dispatch 分支 —— 锚点文本已漂移，请更新本用例"

    broken_path = tmp_path / "cli_broken.py"
    broken_path.write_text(broken, encoding="utf-8")
    tree = ast.parse(broken, filename=str(broken_path))

    found = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            left = node.left
            if isinstance(left, ast.Attribute) and left.attr == "command":
                for comparator in node.comparators:
                    if isinstance(comparator, ast.Constant) and comparator.value == "rank":
                        found = True
    assert not found, "去掉 dispatch 后判据仍然认为接线存在 —— 守卫判据失效"

    # 破坏 2：把 _run_rank 里的实际调用换成另一个函数名（保持括号平衡，
    # 只改被调用者 —— 这样语法仍然合法，判据必须看不到 rank_findings_shadow）
    broken2 = good.replace("asyncio.run(rank_findings_shadow(",
                           "asyncio.run(_negctl_disabled_shadow(")
    assert broken2 != good, "负向对照没能删掉调用点 —— 锚点文本已漂移"

    # 判据必须作用在**整个 src/ 树**上（_production_callers 会扫所有文件），
    # 所以直接复制一份 src 到 tmp 太重；改为对 broken2 单独跑 _call_names，
    # 并额外断言「真文件里是有的」以确认判据本身不是恒假。
    tree2 = ast.parse(broken2)
    names2 = _call_names(tree2)
    assert "rank_findings_shadow" not in names2, (
        "去掉调用后判据仍然看到 rank_findings_shadow —— _call_names 判据失效"
    )
    names_good = _call_names(ast.parse(good))
    assert "rank_findings_shadow" in names_good, (
        "原文件里都看不到 rank_findings_shadow —— _call_names 判据恒假"
    )


def test_guard_scans_a_meaningful_number_of_files():
    """防止 glob 写错导致守卫静默空过（真实规模必须对得上）。"""
    files = list(_iter_py(SRC))
    assert len(files) > 250, f"只扫到 {len(files)} 个文件，src/ 规模异常或路径写错"
