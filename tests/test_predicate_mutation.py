# -*- coding: utf-8 -*-
"""T4：判据变异器的锚点、算子、报告口径与源树恢复守卫。"""
from __future__ import annotations

import ast
import importlib.util
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "predicate_mutation", ROOT / "scripts" / "predicate_mutation.py")
pm = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = pm
SPEC.loader.exec_module(pm)


def _source() -> str:
    return '''import html

def judge(response, origin, baseline, evidence):
    if response.status >= 400:
        return False
    if "payload" in response.text:
        reflected = True
    if origin != "application" and response.status == 200 and reflected:
        return False
    if response.text == baseline:
        return False
    return any(evidence) and len(evidence) >= 2
'''


def _candidate(source: str, operator: str) -> pm.Mutation:
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        found = [m for m in pm.candidates(path) if m.operator == operator]
        assert found, f"未提取到 {operator}；不得用空候选冒充覆盖"
        return found[0]
    finally:
        path.unlink()


@pytest.mark.parametrize("operator", [
    "boundary_strict", "escape_literal_membership",
    "drop_origin_classification", "remove_baseline", "existence_to_all",
])
def test_five_operators_change_real_predicate(operator):
    source = _source()
    mutation = _candidate(source, operator)
    changed = pm.apply_mutation(source, mutation)
    assert changed != source
    compile(changed, "<mutant>", "exec")
    tree = ast.parse(changed)
    assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))


def test_mutation_is_local_and_ids_are_stable():
    source = _source()
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        first = pm.candidates(path)
        second = pm.candidates(path)
        assert [m.mutation_id for m in first] == [m.mutation_id for m in second]
        for m in first:
            lines = pm.apply_mutation(source, m).splitlines()
            assert len(lines) >= len(source.splitlines())
    finally:
        path.unlink()


def test_origin_mutation_does_not_remove_unrelated_conditions():
    source = _source()
    m = _candidate(source, "drop_origin_classification")
    changed = pm.apply_mutation(source, m)
    assert 'origin !=' not in changed
    assert "response.status == 200" in changed
    assert "reflected" in changed


def test_missing_anchor_is_loud_not_survived():
    source = _source()
    m = _candidate(source, "boundary_strict")
    m = pm.Mutation(**{**m.__dict__, "line": 9999})
    with pytest.raises(ValueError, match="anchor not found"):
        pm.apply_mutation(source, m)


def test_report_does_not_call_candidates_killed():
    m = _candidate(_source(), "boundary_strict")
    row = {**m.__dict__, "status": "CANDIDATE", "rc": None,
           "detail": "not executed"}
    report = pm.render_report([row], "NOT RUN")
    assert "CANDIDATE" in report
    assert "未运行" in report
    assert "等价变异" in report


def test_default_targets_exist_and_extractor_reuses_shared_module():
    assert pm.PredicateExtractor.__module__ == "predicate_coverage"
    for path in pm.DEFAULT_TARGETS:
        assert (ROOT / path).is_file(), path


def test_real_targets_produce_nonzero_candidates():
    total = 0
    for rel in pm.DEFAULT_TARGETS:
        total += len(pm.candidates(ROOT / rel))
    assert total >= 5, "真实判据零候选意味着变异器在空转"


# ---------------------------------------------------------------------------
# 源树保真：2026-11-03 事故的直接守卫
# 旧实现用 ast.unparse 重写整文件，丢掉全部注释与模块 docstring 位置，还把
# `import html` 插到首行；进程被 SIGKILL 时 finally 不执行，污染留在源树。
# 下面三条分别锁住：字节切片只改一行、磁盘备份能救回、finally 真在跑。
# ---------------------------------------------------------------------------

def _comment_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip().startswith("#"))


def test_apply_mutation_preserves_comments_docstring_and_line_count():
    for rel in pm.DEFAULT_TARGETS:
        path = ROOT / rel
        src = path.read_text(encoding="utf-8")
        mutation = pm.candidates(path)[0]
        out = pm.apply_mutation(src, mutation)
        assert out != src, f"{rel}: 变异没有产生任何文本变化"
        assert _comment_lines(out) == _comment_lines(src), f"{rel}: 注释行数变化"
        assert (ast.get_docstring(ast.parse(out), clean=False)
                == ast.get_docstring(ast.parse(src), clean=False)), f"{rel}: docstring 变化"
        assert len(out.splitlines()) == len(src.splitlines()), f"{rel}: 行数变化"
        assert not out.startswith("import html"), f"{rel}: 仍然往文件头插 import"
        diffs = [i for i, (a, b) in enumerate(zip(src.splitlines(), out.splitlines()))
                 if a != b]
        assert len(diffs) == 1, f"{rel}: 应只改一行，实改 {len(diffs)} 行"


def test_backup_lets_a_crashed_run_be_recovered(tmp_path, monkeypatch):
    # 把备份目录指到 tmp，避免污染真实 _runtime_cache/mutation_backups。
    monkeypatch.setattr(pm, "BACKUP_DIR", tmp_path / "backups")
    rel = "src/vulnclaw/engines/auxiliary_engines.py"
    target = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    original = (ROOT / rel).read_bytes()
    target.write_bytes(original)

    pm._write_backup(rel, original)
    # 模拟被 SIGKILL 打断：源文件停在变异态，finally 从未执行。
    target.write_bytes(b"# polluted by a killed run\n")
    assert target.read_bytes() != original

    restored = pm.restore_from_backups(tmp_path)
    assert restored == [rel]
    assert target.read_bytes() == original, "备份没有把源文件救回来"
    assert pm.restore_from_backups(tmp_path) == [], "备份用完必须消失，否则会盖掉后续改动"


def test_run_one_restores_source_even_when_pytest_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(pm, "BACKUP_DIR", tmp_path / "backups")
    rel = "src/vulnclaw/engines/auxiliary_engines.py"
    target = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes((ROOT / rel).read_bytes())
    before = target.read_bytes()

    def _boom(*args, **kwargs):
        raise KeyboardInterrupt("simulated SIGINT while pytest is running")

    monkeypatch.setattr(pm.subprocess, "run", _boom)
    mutation = next(m for m in pm.candidates(target) if m.operator == "boundary_strict")
    # candidates() 的 file 是相对 ROOT 的路径；这里 root 是 tmp_path，必须换成同一相对路径，
    # 否则 root / m.file 会叠成 tmp 下的重复前缀。
    mutation = pm.Mutation(**{**mutation.__dict__, "file": rel})
    with pytest.raises(KeyboardInterrupt):
        pm._run_one(tmp_path, mutation, ["tests/test_engines_core.py"], 5, "python")
    assert target.read_bytes() == before, "pytest 崩溃后源文件必须回到原始字节"


# ---------------------------------------------------------------------------
# 等价变异：对不需要转义的纯字面量做 html.escape 什么都没改，跑出来的 SURVIVED
# 是假存活。这类候选必须自带 equivalent=True，且 --run 不把它送进测试。
# ---------------------------------------------------------------------------

def test_escape_on_plain_literal_is_marked_equivalent():
    source = _source()
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        escapes = [m for m in pm.candidates(path)
                   if m.operator == "escape_literal_membership"]
    finally:
        path.unlink()
    assert escapes, "夹具里应有 in 比较；空候选不得冒充覆盖"
    # 夹具的 `"payload" in response.text` 左值是普通字面量 ⇒ 等价变异
    assert any(m.equivalent for m in escapes)
    for m in escapes:
        if m.equivalent:
            assert "等价变异" in m.reason


def test_escape_on_escapable_literal_is_not_equivalent():
    source = 'def judge(text):\n    return "<script>" in text\n'
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        m = next(x for x in pm.candidates(path)
                 if x.operator == "escape_literal_membership")
        assert not m.equivalent, "含 &<>\"' 的字面量被转义后语义确实改变"
        changed = pm.apply_mutation(source, m)
        assert "__import__('html').escape('<script>')" in changed
    finally:
        path.unlink()


def test_escape_on_loop_bound_literal_is_marked_equivalent():
    """循环变量绑定的纯字面量同样让 html.escape 成为恒等函数。

    2026-11-03 实测缺陷：首版 `_escape_is_noop` 只认 `ast.Constant` 左值，
    `for deny in ('no-store', 'private'): if deny in cc:` 里的 `deny` 被当成
    未知符号 ⇒ 15 个等价变异被送去跑测试，拿回假的 SURVIVED。
    """
    source = (
        "def judge(cc):\n"
        "    for deny in ('no-store', 'private', 'no-cache'):\n"
        "        if deny in cc:\n"
        "            return True\n"
        "    return False\n"
    )
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        escapes = [m for m in pm.candidates(path)
                   if m.operator == "escape_literal_membership"]
    finally:
        path.unlink()
    assert escapes, "循环里的 in 比较必须成为候选；空候选等于守卫空过"
    assert all(m.equivalent for m in escapes), \
        "绑定的三个字面量都不含 &<>\"' ⇒ 每个都是等价变异"
    for m in escapes:
        assert "等价变异" in m.reason


def test_escape_on_loop_bound_escapable_literal_is_not_equivalent():
    """反向对照：绑定的字面量含敏感字符时，转义确实改变语义，不得判等价。"""
    source = (
        "def judge(text):\n"
        "    for probe in ('<script>', 'onerror='):\n"
        "        if probe in text:\n"
        "            return True\n"
        "    return False\n"
    )
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        escapes = [m for m in pm.candidates(path)
                   if m.operator == "escape_literal_membership"]
    finally:
        path.unlink()
    assert escapes
    assert not any(m.equivalent for m in escapes), \
        "'<script>' 转义后变成 &lt;script&gt;，语义确实变了，等价判定不得放行"


def test_escape_on_unresolvable_name_is_not_marked_equivalent():
    """解析不出绑定的名字按未知处理（宁可多跑一次测试，也不要把真变异当等价）。"""
    source = (
        "def judge(token, cc):\n"
        "    return token in cc\n"
    )
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        m = next(x for x in pm.candidates(path)
                 if x.operator == "escape_literal_membership")
    finally:
        path.unlink()
    assert not m.equivalent, "未知来源的名字不得判为等价"


def test_escape_inside_generator_expression_is_marked_equivalent():
    """生成器表达式里的循环变量同样绑定到字面量容器。

    2026-11-03 第二次实测缺陷：首版 `_literal_bindings` 只扫 `ast.For` /
    `ast.AsyncFor` **语句**，而本仓高频写法是
    `any(kw in text.lower() for kw in SUCCESS_KEYWORDS)` —— 循环目标绑在
    `ast.comprehension` 上 ⇒ `kw` 仍解析不出，又漏判 20 个等价变异。
    这条用例锁住「推导式目标也必须解析」。
    """
    source = (
        "SUCCESS_KEYWORDS = ('success', 'updated', 'saved')\n"
        "def judge(text):\n"
        "    return any(kw in text.lower() for kw in SUCCESS_KEYWORDS)\n"
    )
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        escapes = [m for m in pm.candidates(path)
                   if m.operator == "escape_literal_membership"]
    finally:
        path.unlink()
    assert len(escapes) == 1, f"应只命中推导式里那一个 in 比较，实际 {escapes}"
    assert escapes[0].equivalent, \
        "SUCCESS_KEYWORDS 三个词都不含 &<>\"' ⇒ escape 是恒等函数"
    assert "等价变异" in escapes[0].reason


def test_escape_inside_generator_expression_with_sensitive_literal_is_not_equivalent():
    """反向对照：推导式绑定的字面量含敏感字符时，转义真的改变语义。"""
    source = (
        "PROBES = ('<script>', 'onerror=')\n"
        "def judge(text):\n"
        "    return any(p in text for p in PROBES)\n"
    )
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        escapes = [m for m in pm.candidates(path)
                   if m.operator == "escape_literal_membership"]
    finally:
        path.unlink()
    assert escapes
    assert not any(m.equivalent for m in escapes), \
        "'<script>' 转义成 &lt;script&gt; ⇒ 语义变了，等价判定不得放行"


def test_module_level_constant_used_as_bare_iterable_is_resolved():
    """推导式直接迭代模块级常量名字（`for p in PROBES`）也必须解析出取值域。"""
    source = (
        "DENY = ('no-store', 'private')\n"
        "def judge(cc):\n"
        "    return any(d in cc for d in DENY)\n"
    )
    path = ROOT / "_runtime_cache" / "mutation_fixture.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    try:
        m = next(x for x in pm.candidates(path)
                 if x.operator == "escape_literal_membership")
    finally:
        path.unlink()
    assert m.equivalent, "常量名迭代应解析到字面量取值域，从而判等价"


def test_run_skips_equivalent_mutations_and_keeps_them_in_report(monkeypatch, capsys):
    calls = []

    def _fake_run_one(root, m, test_files, timeout, python, baseline=None):
        calls.append(m.mutation_id)
        return {**m.__dict__, "status": "KILLED", "rc": 1, "detail": "fake",
                "attribution": "differential", "failure_sites": []}

    monkeypatch.setattr(pm, "_run_one", _fake_run_one)
    # 基线检查会真起子进程；本用例只关心「等价变异不跑测试」，把它钉成 OK。
    monkeypatch.setattr(pm, "_baseline_ok", lambda *a, **k: (True, "green"))
    monkeypatch.setattr(pm, "candidates", lambda path: [
        pm.Mutation(mutation_id="M0001", file="src/x.py", line=1, col=0,
                    end_line=1, end_col=1, method="m", class_name="C",
                    rule_family="general", severity="Medium",
                    operator="escape_literal_membership", original="a",
                    replacement="b", reason="r", equivalent=True),
        pm.Mutation(mutation_id="M0002", file="src/x.py", line=2, col=0,
                    end_line=2, end_col=1, method="m", class_name="C",
                    rule_family="general", severity="Medium",
                    operator="boundary_strict", original="a",
                    replacement="b", reason="r", equivalent=False),
    ])
    monkeypatch.setattr(pm, "REPORT", ROOT / "_runtime_cache" / "tmp_report.md")
    rc = pm.main(["--run", "--target", "src/vulnclaw/engines/http_engines.py"])
    out = capsys.readouterr().out
    assert calls == ["M0002"], f"等价变异不得写盘跑测试，实际跑了 {calls}"
    assert rc == 0
    assert '"EQUIVALENT": 1' in out and '"KILLED": 1' in out, out
    report = (ROOT / "_runtime_cache" / "tmp_report.md").read_text(encoding="utf-8")
    assert "EQUIVALENT" in report, "等价变异必须留在报告里，否则存活率会被美化"


# ---------------------------------------------------------------- 条款③ 归因
# 治理计划 T4 条款③：杀死必须命中**目标断言**。只按退出码判 KILLED 时，
# 「变异把被测代码炸了」和「目标断言被打红」无法区分 —— 这两个用例就是负向对照。

_TB_LINE_IN_TESTS = (
    f"{ROOT}\\tests\\test_xss_context.py:26: AssertionError: assert 'body' == 'attr'"
)
_TB_LINE_IN_SRC = (
    f"{ROOT}\\src\\vulnclaw\\engines\\http_engines.py:125: AttributeError: "
    f"'str' object has no attribute 'source'"
)


def test_parse_failure_sites_separates_tests_from_src():
    sites = pm.parse_failure_sites(
        "\n".join([_TB_LINE_IN_TESTS, "some pytest noise line", _TB_LINE_IN_SRC]), ROOT)
    assert [s["in_tests"] for s in sites] == [True, False], sites
    assert sites[0]["path"] == "tests/test_xss_context.py"
    assert sites[0]["line"] == 26
    assert sites[1]["path"] == "src/vulnclaw/engines/http_engines.py"


def test_parse_failure_sites_ignores_lines_without_exception_marker():
    """不是失败点的行（pytest 进度、路径但无异常）不得被当成归因证据。"""
    noise = f"{ROOT}\\tests\\test_x.py:3: this is just a note"
    assert pm.parse_failure_sites(noise, ROOT) == []


def test_parse_failure_sites_drops_third_party_site_packages():
    """第三方站点包里的告警不是关于被测判据的证据。

    实测（2026-11-03）：`--tb=line` 会把
    `venv/Lib/site-packages/_pytest/config/__init__.py:1464: PytestUnraisableExceptionWarning`
    一起打出来，它既能通过异常关键字过滤、也会写进「失败点必落在 tests/」那张表，
    让报告自相矛盾。**但 src/ 的失败点必须保留**（那是 KILLED_UNRELATED 的唯一判据），
    所以这条用例同时断言「第三方被丢」和「src 还在」。
    """
    third_party = (f"{ROOT}\\venv\\Lib\\site-packages\\_pytest\\config\\__init__.py:1464: "
                   f"PytestUnraisableExceptionWarning: read of closed file")
    sites = pm.parse_failure_sites(
        "\n".join([_TB_LINE_IN_TESTS, third_party, _TB_LINE_IN_SRC]), ROOT)
    paths = [s["path"] for s in sites]
    assert not any("site-packages" in p for p in paths), paths
    assert paths == ["tests/test_xss_context.py", "src/vulnclaw/engines/http_engines.py"], paths



def _fake_compiled(returncode: int, stdout: str):
    class _CP:
        pass

    cp = _CP()
    cp.returncode = returncode
    cp.stdout = stdout
    return cp


def _run_fixture(monkeypatch, stdout: str, returncode: int = 1, baseline=None):
    """在**临时 fixture 文件**上跑 _run_one，绝不碰真实源码。"""
    fixture = ROOT / "_runtime_cache" / "tmp" / "mutation_run_fixture.py"
    fixture.parent.mkdir(parents=True, exist_ok=True)
    fixture.write_text("flag = True\n", encoding="utf-8")
    rel = fixture.relative_to(ROOT).as_posix()
    m = pm.Mutation(mutation_id="M9999", file=rel, line=1, col=0,
                    end_line=1, end_col=4, method="m", class_name="C",
                    rule_family="general", severity="Medium",
                    operator="boundary_strict", original="a", replacement="b",
                    reason="r", equivalent=False)
    monkeypatch.setattr(pm, "apply_mutation", lambda src, mut: src + "\nflag = False\n")
    monkeypatch.setattr(pm, "_write_backup", lambda rel_path, data: None)
    monkeypatch.setattr(pm.subprocess, "run",
                        lambda *a, **k: _fake_compiled(returncode, stdout))
    try:
        return pm._run_one(ROOT, m, ["tests/test_xss_context.py"], 10, "python", baseline)
    finally:
        fixture.unlink()


def test_killed_requires_the_failure_to_land_in_tests(monkeypatch):
    """失败点在 tests/ ⇒ KILLED；同一退出码但失败点在 src/ ⇒ 不得算 KILLED。"""
    in_tests = _run_fixture(monkeypatch, _TB_LINE_IN_TESTS)
    assert in_tests["status"] == "KILLED", in_tests
    assert in_tests["failure_sites"][0]["in_tests"] is True

    in_src = _run_fixture(monkeypatch, _TB_LINE_IN_SRC)
    assert in_src["status"] == "KILLED_UNRELATED", in_src
    assert in_src["failure_sites"][0]["in_tests"] is False


def test_unparsable_failure_is_not_counted_as_killed(monkeypatch):
    """解析不出失败点时保守处理：宁可少算 KILLED，也不把噪声当证据。"""
    row = _run_fixture(monkeypatch, "boom, but no file:line info")
    assert row["status"] == "KILLED_UNATTRIBUTED", row


def test_baseline_red_blocks_the_whole_batch(monkeypatch):
    """基线红的测试命令不能作为任何 KILLED 的证据来源（条款③负向对照）。"""
    row = _run_fixture(monkeypatch, _TB_LINE_IN_TESTS, baseline=(False, "baseline rc=1"))
    assert row["status"] == "BASELINE_RED", row
    assert "不计 KILLED" in row["detail"]


def test_report_documents_clause_three_semantics():
    """报告必须自己交代 KILLED 的新口径，否则读者会按旧口径理解旧数据。"""
    text = pm.render_report([], "NOT RUN")
    assert "KILLED_UNRELATED" in text
    assert "BASELINE_RED" in text
    assert "失败点" in text


# ------------------------------------------------------------ 正式报告写盘保护
# 2026-11-03 事故：分批驱动脚本用 --json 跑 4 批，而 main() 每批都写正式报告，
# 把含 9 节分析的 PREDICATE_MUTATION.md 覆盖成了最后一小批的子集。

def test_no_report_keeps_the_official_report_untouched(monkeypatch, tmp_path):
    """`--no-report` 时正式报告必须原字节不动，只写 --json。"""
    official = tmp_path / "PREDICATE_MUTATION.md"
    sentinel = "# 已有的完整报告\n\n## 等价变异判定口径\n\n不许被批跑覆盖。\n"
    official.write_text(sentinel, encoding="utf-8")
    json_out = tmp_path / "rows.json"

    monkeypatch.setattr(pm, "REPORT", official)
    monkeypatch.setattr(pm, "_baseline_ok", lambda *a, **k: (True, "green"))

    def _fake_run_one(root, m, test_files, timeout, python, baseline=None):
        # render_report 会读 rule_family/operator/severity/method/original 等字段，
        # 假结果必须带上完整变异信息，否则会以 KeyError 的方式「假红」。
        return {**m.__dict__, "status": "SURVIVED", "rc": 0, "detail": "fake",
                "attribution": "differential", "failure_sites": []}

    monkeypatch.setattr(pm, "_run_one", _fake_run_one)
    monkeypatch.setattr(pm, "candidates", lambda path: [
        pm.Mutation(mutation_id="M0001", file="src/x.py", line=1, col=0,
                    end_line=1, end_col=1, method="m", class_name="C",
                    rule_family="general", severity="Medium",
                    operator="boundary_strict", original="a",
                    replacement="b", reason="r", equivalent=False),
    ])
    rc = pm.main(["--run", "--no-report", "--json", str(json_out),
                  "--target", "src/vulnclaw/engines/http_engines.py"])
    assert rc == 0
    assert official.read_text(encoding="utf-8") == sentinel, \
        "--no-report 下正式报告被改写了：分批跑会把它覆盖成单批子集"
    assert json_out.is_file() and "SURVIVED" in json_out.read_text(encoding="utf-8")


def test_report_is_written_when_no_report_flag_is_absent(monkeypatch, tmp_path, capsys):
    """负向对照：不传 --no-report 时必须照旧写报告，否则上一条断言会因「永远不写」而假绿。"""
    official = tmp_path / "PREDICATE_MUTATION.md"
    official.write_text("stale\n", encoding="utf-8")

    monkeypatch.setattr(pm, "REPORT", official)
    monkeypatch.setattr(pm, "candidates", lambda path: [])
    rc = pm.main(["--target", "src/vulnclaw/engines/http_engines.py"])
    out = capsys.readouterr().out
    assert rc == 0
    assert official.read_text(encoding="utf-8") != "stale\n"
    assert "REPORT=SKIPPED" not in out

