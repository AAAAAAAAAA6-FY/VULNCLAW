# -*- coding: utf-8 -*-
"""The metadata guard must assert FULL URLs, not host substrings.

Found by measurement on 2026-10-04: the vendor-family assertions were
"substring exists" style. Writing ("169.254.170.2", "aws-ecs-task") left
/v2/metadata satisfying the assertion after /v2/credentials was deleted, so
the guard stayed GREEN with a hole in it. Only full-URL assertions catch it.

This file checks that property STATICALLY, by parsing the guard's AST and
inspecting the needles it asserts. It deliberately does NOT spawn a nested
pytest: the first version of this file did, and it proved unreliable inside
the full gate (the nested process raced the parent run and with concurrent
edits to the same source file). Static checking is both sufficient here and
free of side effects.
"""

import ast
import pathlib

GUARD = pathlib.Path(__file__).resolve().parent / "test_ssrf_metadata_endpoints.py"
SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core" / "utils.py"

PROTECTED = (
    "http://168.63.129.16/",
    "http://169.254.170.2/v2/credentials",
    "http://169.254.170.2/v2/metadata",
)


def _needles():
    """All string literals used in the guard's vendor-family assertion table."""
    tree = ast.parse(GUARD.read_text(encoding="utf-8"))
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.add(node.value)
    return out


def test_each_protected_endpoint_is_asserted_by_full_url():
    needles = _needles()
    for url in PROTECTED:
        assert url in needles, (
            "guard does not assert the FULL URL %s -- if it only asserts the "
            "host, deleting one of several same-host entries stays green" % url)


def test_no_host_only_assertion_for_the_protected_hosts():
    """A bare-host needle for these two would be exactly the bug we fixed."""
    needles = _needles()
    for host in ("168.63.129.16", "169.254.170.2"):
        bare = [n for n in needles if n == host]
        assert not bare, (
            "guard asserts bare host %r; that was the original defect "
            "(sibling entries kept the assertion satisfied)" % host)


def test_manifest_really_contains_the_protected_endpoints():
    """The source list itself must still carry them (sanity, not a tautology)."""
    text = SRC.read_text(encoding="utf-8")
    for url in PROTECTED:
        assert url in text, "%s missing from the manifest" % url
