# -*- coding: utf-8 -*-
"""Mechanical guard: response-equivalence verdicts must carry a 2xx gate.

2026-11-16 incident family (r5 audit on testaspnet.vulnweb.com):
  - mobile_engines BOLA verdict fired on two identical live-404 error pages
    (synthetic /users/1 path, High phantom finding);
  - JWT replay verdicts (api_security/auth_token) fired on two identical
    non-2xx responses.
Root pattern: an IF whose test establishes response equivalence (same
status + same body) and whose branch PRODUCES a finding. The same condition
used for EXCLUSION (early return / continue / skip) is healthy hygiene and
must not be flagged.

SOP: any producing branch gated by response equivalence must also assert a
2xx survival signal (200 <= status < 300). This guard enforces that
mechanically so the family cannot regrow silently (AGENTS.md section 4).
"""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "vulnclaw"


def _name_matches(node, needle):
    names = set()
    if isinstance(node, ast.Name):
        names.add(node.id.lower())
    elif isinstance(node, ast.Attribute):
        n = node
        while isinstance(n, ast.Attribute):
            names.add(n.attr.lower())
            n = n.value
        if isinstance(n, ast.Name):
            names.add(n.id.lower())
    return any(needle in n for n in names)


def _is_status_pair(cmp_node):
    if not isinstance(cmp_node, ast.Compare) or len(cmp_node.ops) != 1:
        return False
    if not isinstance(cmp_node.ops[0], ast.Eq):
        return False
    left, right = cmp_node.left, cmp_node.comparators[0]
    return (
        _name_matches(left, "status")
        and _name_matches(right, "status")
        and not isinstance(left, ast.Constant)
        and not isinstance(right, ast.Constant)
    )


def _is_body_pair(cmp_node):
    if not isinstance(cmp_node, ast.Compare) or len(cmp_node.ops) != 1:
        return False
    if not isinstance(cmp_node.ops[0], ast.Eq):
        return False
    left, right = cmp_node.left, cmp_node.comparators[0]
    if isinstance(left, ast.Constant) or isinstance(right, ast.Constant):
        return False
    ok_left = any(_name_matches(left, k) for k in ("text", "body"))
    ok_right = any(_name_matches(right, k) for k in ("text", "body"))
    return ok_left and ok_right


def _has_2xx_gate(test_node):
    # Canonical form: 200 <= status < 300  =>  Compare(Constant(200), [LtE, Lt], ...)
    for node in ast.walk(test_node):
        if (
            isinstance(node, ast.Compare)
            and isinstance(node.left, ast.Constant)
            and getattr(node.left, "value", None) == 200
            and any(isinstance(op, ast.LtE) for op in node.ops)
        ):
            return True
    return False


def _branch_produces_finding(body):
    for stmt in body:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict):
                return True
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and "append" in func.attr.lower():
                    if node.args and any(isinstance(a, ast.Dict) for a in node.args):
                        return True
    return False


def scan_file(path):
    violations = []
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        tests = [node.test]
        if isinstance(node.test, ast.BoolOp):
            tests = list(node.test.values)
        cmps = []
        for t in tests:
            cmps.extend(c for c in ast.walk(t) if isinstance(c, ast.Compare))
        has_pair = any(_is_status_pair(c) for c in cmps) and any(
            _is_body_pair(c) for c in cmps
        )
        if not has_pair:
            continue
        if _has_2xx_gate(node.test):
            continue
        if _branch_produces_finding(node.body):
            violations.append((node.lineno, path.name))
    return violations


def _scan_tree(root):
    out = []
    for p in sorted(root.rglob("*.py")):
        try:
            out.extend(scan_file(p))
        except SyntaxError:
            continue
    return out


class TestNoPhantomResponseEquivalence:
    def test_repo_has_no_ungated_producing_equivalence(self):
        violations = _scan_tree(SRC)
        assert not violations, (
            "response-equivalence branch produces a finding without a 2xx "
            "survival gate (phantom family) at: "
            + ", ".join(name + ":" + str(ln) for ln, name in violations)
        )

    def test_guard_catches_synthetic_violation(self, tmp_path):
        bad = tmp_path / "bad_engine.py"
        bad.write_text(
            "def check(status1, text1, status2, text2):\n"
            "    if status1 == status2 and text1 == text2:\n"
            "        return {'type': 'bola', 'severity': 'High'}\n",
            encoding="utf-8",
        )
        assert scan_file(bad), "guard must flag the synthetic phantom"

    def test_guard_passes_gated_producer(self, tmp_path):
        good = tmp_path / "good_engine.py"
        good.write_text(
            "def check(status1, text1, status2, text2):\n"
            "    if 200 <= status1 < 300 and status1 == status2 "
            "and text1 == text2 and text1.strip():\n"
            "        return {'type': 'bola', 'severity': 'High'}\n",
            encoding="utf-8",
        )
        assert not scan_file(good), "gated producer must pass"

    def test_guard_passes_exclusion_semantics(self, tmp_path):
        excl = tmp_path / "excl_engine.py"
        excl.write_text(
            "def check(status1, text1, status2, text2, findings):\n"
            "    if status1 == status2 and text1 == text2:\n"
            "        return findings\n",
            encoding="utf-8",
        )
        assert not scan_file(excl), "exclusion branch must pass"
