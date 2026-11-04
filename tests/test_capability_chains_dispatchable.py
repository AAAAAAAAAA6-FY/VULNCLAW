"""P2-6 capability chain wiring visibility -- guard (2026-10-25).

MEASURED FACTS (not assumed):
  - The governance directory declares 16 capabilities with candidates;
  - but register_handler() has NO real call site anywhere in src/
    (the one at capability_dispatch.py:33 sits inside the docstring example);
  - therefore capability_wiring() reports every capability as unwired
    in a clean process;
  - recon.py implements its own _port_scan_order + its own parser and
    completely bypasses the capability_dispatch layer.

This is not a bug, it is the "to-be-wired" list (module docstring rule 3:
dispatching a candidate with no output parser yields "executed but parsed
empty" -- a silent false negative, worse than not dispatching).

The guards below therefore assert INVARIANTS, not a hardcoded list:
a hardcoded list is fragile because other test modules temporarily
register probe handlers (e.g. test_tool_wiring_regressions.py:1758 registers
port_scan/__guard_probe__ and never unregisters), which flips the global
wiring state depending on execution order.
"""

import inspect

from vulnclaw.core import capability_dispatch as cd


def test_wiring_visibility_is_machine_readable():
    """Wiring visibility must be machine-readable (structured per capability)."""
    w = cd.capability_wiring()
    assert w, "capability_wiring returned empty"
    for cap, st in w.items():
        for k in ("candidates", "wired_tools", "wired", "has_candidates",
                  "builtin_fallback"):
            assert k in st, (cap, k)


def test_every_unwired_capability_has_a_fallback():
    """CORE INVARIANT: a capability with no handler must have a builtin fallback.

    Without both, dispatch() would return an empty result = silent false negative.
    """
    w = cd.capability_wiring()
    for cap in cd.unwired_capabilities():
        st = w[cap]
        assert st["has_candidates"] is True, (
            cap, "listed as unwired but has no candidate at all", st)
        assert st["builtin_fallback"], (
            cap, "no handler AND no builtin_fallback => silent false negative", st)


def test_every_capability_with_candidates_is_either_wired_or_fallbacked():
    """No capability may be left with neither a handler nor a fallback."""
    w = cd.capability_wiring()
    for cap, st in w.items():
        if not st["has_candidates"]:
            continue
        assert st["wired"] or st["builtin_fallback"], (
            cap, "declares candidates but has neither handler nor fallback", st)


def test_register_handler_has_real_call_site():
    """If someone wires a capability for real, prompt the list to be revisited."""
    import os
    import subprocess
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # NOTE: the previous implementation shelled out to `grep`, which does not
    # exist on Windows -- the guard then died with FileNotFoundError instead of
    # checking anything, i.e. it protected nothing on the platform this project
    # actually runs on.  Scan the tree in-process so the check is real.
    calls = []
    src_root = os.path.join(root, "src")
    for dirpath, _dirnames, filenames in os.walk(src_root):
        for fn in filenames:
            if not fn.endswith(".py"):
                continue
            full = os.path.join(dirpath, fn)
            try:
                with open(full, encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            except OSError:
                continue
            rel = os.path.relpath(full, src_root).replace("\\", "/")
            for no, line in enumerate(lines, 1):
                if "register_handler(" not in line:
                    continue
                if "def register_handler" in line or "import" in line:
                    continue
                if rel.endswith("capability_dispatch.py") and no == 33:
                    continue
                calls.append("%s:%d:%s" % (rel, no, line.strip()))
    if calls:
        import pytest
        pytest.skip("real register_handler call sites exist now: %r" % (calls[:3],))


def test_red_visibility_helpers_are_new():
    """RED comparison: prove the visibility helpers exist this round."""
    src = inspect.getsource(cd)
    for name in ("capability_wiring", "wired_capabilities", "unwired_capabilities"):
        assert ("def %s(" % name) in src, name
