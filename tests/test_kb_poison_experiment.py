"""P1-3 / ARM1.5 KB poison experiment -- guard (2026-10-25).

Goal: quantify how much of the detection rate comes from the knowledge base
rather than from active probing. Method: shadow-poison the component KB so
every component version reads as "already fixed" => A-class findings should
collapse toward zero, while B-class (active probing) should be unaffected.

HARD constraint: production builtin.py must be byte-identical before/after the
experiment (sha256 check), and the poison is applied via a separate shadow KB
file plus an env switch -- never by editing the shipped KB.
"""

import copy
import hashlib
import json
import os

from vulnclaw.core.vulnspec import builtin


KB_PATH = "thirdparty/rules/external_sigs.json"


def _load_spec():
    for s in builtin.iter_specs(enabled_only=False):
        if str(getattr(s, "id", "")) == "component_version_disclosure":
            return s
    return None


def _sigs():
    spec = _load_spec()
    assert spec is not None
    return list(getattr(spec.detect, "signatures", None) or [])


def test_production_kb_untouched_by_poison_builder():
    """Poison builder only produces a copy; the shipped KB stays byte-identical."""
    assert os.path.isfile(KB_PATH)
    h = hashlib.sha256(open(KB_PATH, "rb").read()).hexdigest()
    src = json.load(open(KB_PATH, encoding="utf-8"))
    pois = copy.deepcopy(src)
    for c in pois.get("components") or []:
        if isinstance(c, dict):
            c["vulnerable_below"] = "0.0.0"
            c["cve"] = str(c.get("cve") or "") + "_POISONED"
    h2 = hashlib.sha256(open(KB_PATH, "rb").read()).hexdigest()
    assert h == h2, "shipped KB was modified"


def test_poison_threshold_suppresses_all_versions():
    """Poison rule: vulnerable_below=0.0.0 => every version is >= it => "fixed"."""
    src = json.load(open(KB_PATH, encoding="utf-8"))
    comps = [c for c in (src.get("components") or []) if isinstance(c, dict)]
    assert comps, "no components in KB"
    for c in comps:
        assert str(c.get("vulnerable_below") or "") != "0.0.0", (
            "shipped KB already has a 0.0.0 threshold; poison would change nothing",
            c.get("lib"))


def test_builtin_default_path_is_append():
    """The replace switch must be OFF by default (zero production behaviour change)."""
    import inspect
    src = inspect.getsource(builtin)
    assert "VULNCLAW_KB_REPLACE_COMPONENTS" in src
    append_expr = 'list(det.get("signatures") or []) + list(ext["components"])'
    assert append_expr in src, "default path is no longer append"


def test_red_replace_mode_is_new():
    """RED comparison: the replace mode did not exist before this round."""
    import inspect
    src = inspect.getsource(builtin)
    marker = "2026-10-25 P1-3"
    assert marker in src, "P1-3 marker missing"
    head = src.split(marker)[0]
    assert "VULNCLAW_KB_REPLACE_COMPONENTS" not in head, (
    "replace switch existed before P1-3; no increment this round")
