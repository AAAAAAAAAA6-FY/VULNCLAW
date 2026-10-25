"""P1-1 / ARM1 VPHR version perturbation -- guard (2026-10-25).

Purpose: quantify how much of the detection rate comes from component
VERSION knowledge vs actual behaviour probing.

Method: keep target and ground truth UNCHANGED, rewrite only the version
string inside the static-asset response body (e.g. jQuery v1.7.1 -> v9.99.99).
  - version-KB driven findings should collapse (A class);
  - behaviour-driven findings should survive (B class);
  - VPHR = hits_after / hits_before; ~1.0 => real probing, ~0.0 => version knowledge.

DISCIPLINE: only the response body version string may change. URLs and the
ground truth table must stay identical -- changing a path would be
"changing the answer", not an experiment.
"""

import os


def _load_lab():
    import importlib.util
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(here, "scripts", "local_lab.py")
    spec = importlib.util.spec_from_file_location("ll_vphr", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_vphr_rewrite_changes_version_only():
    """Version string must be replaced; everything else untouched."""
    m = _load_lab()
    versions = {"jquery": "9.99.99"}
    body = "/*! jQuery v1.7.1 jquery.com | jquery.org/license */"
    out = m._vphr_rewrite(body, "jquery", versions)
    assert "v9.99.99" in out
    assert "v1.7.1" not in out
    assert "jquery.com | jquery.org/license" in out, "non-version content changed"


def test_unlisted_library_untouched():
    """A library not in the perturbation table must not change."""
    m = _load_lab()
    body = "/*! axios v0.21.1 */"
    assert m._vphr_rewrite(body, "axios", {"jquery": "9.99.99"}) == body


def test_empty_table_is_noop():
    """Empty table => no perturbation at all (default production behaviour)."""
    m = _load_lab()
    body = "/*! jQuery v1.7.1 */"
    assert m._vphr_rewrite(body, "jquery", {}) == body


def test_versions_env_parses_and_ignores_garbage():
    """Env var parsing: valid JSON works, garbage degrades to no perturbation."""
    m = _load_lab()
    old = os.environ.get("VULNCLAW_VPHR_VERSIONS")
    try:
        os.environ["VULNCLAW_VPHR_VERSIONS"] = chr(123) + chr(34) + "jquery" + chr(34) + ": " + chr(34) + "9.99.99" + chr(34) + chr(125)
        assert m._vphr_versions() == {"jquery": "9.99.99"}
        os.environ["VULNCLAW_VPHR_VERSIONS"] = "not-json-brace"
        assert m._vphr_versions() == {}, "garbage must degrade to empty"
    finally:
        if old is None:
            os.environ.pop("VULNCLAW_VPHR_VERSIONS", None)
        else:
            os.environ["VULNCLAW_VPHR_VERSIONS"] = old


def test_ground_truth_table_untouched_by_perturbation():
    """The ground truth table itself must NOT contain a perturbed version.

    Precision matters: the string "9.99.99" legitimately appears in the
    experiment docstring, so checking the whole file is wrong. Only the
    EXPECTED_FINDINGS mapping is the answer key.
    """
    import importlib.util
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(here, "scripts", "local_lab.py")
    spec = importlib.util.spec_from_file_location("ll_gt", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    gt = m.EXPECTED_FINDINGS
    assert gt, "ground truth table is empty"
    for ep, spec_ in gt.items():
        if not isinstance(spec_, dict):
            continue
        blob = repr(spec_)
        assert "9.99.99" not in blob, ("ground truth entry was modified", ep, spec_)
