# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Guard against ENGINE_REGISTRY count snapshot drift.

Reason for this new file (AGENTS.md 2.1): the sibling test
tests/test_core_imports.py::TestFullProfileGuard hardcodes a registry count.
It went stale when CrossSubdomainEngine was added. This guard turns that
one-off incident into a mechanical check.

Anti-"edit-the-number-and-go-green" design:
  * No engine count constant lives in this file.
  * The expected value is recomputed from two independent runtime sources:
    the live ENGINE_REGISTRY and _discovery.discover_engine_classes(BaseEngine).
  * The snapshot literal is parsed out of the sibling test via ast, then
    cross-checked against both sources. Editing one number cannot satisfy
    all three, and cannot fake a wired-in engine or the full-profile semantics.
"""

import ast
from pathlib import Path

_SNAPSHOT_FILE = Path(__file__).with_name("test_core_imports.py")


def _snapshot_count():
    """Extract the int from `assert len(registry) == <int>` in the sibling test."""
    tree = ast.parse(_SNAPSHOT_FILE.read_text(encoding="utf-8"))
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assert):
            continue
        cmp_node = node.test
        if not isinstance(cmp_node, ast.Compare):
            continue
        left = cmp_node.left
        if not (
            isinstance(left, ast.Call)
            and isinstance(left.func, ast.Name)
            and left.func.id == "len"
            and len(left.args) == 1
            and isinstance(left.args[0], ast.Name)
            and left.args[0].id == "registry"
        ):
            continue
        if len(cmp_node.ops) != 1 or not isinstance(cmp_node.ops[0], ast.Eq):
            continue
        if len(cmp_node.comparators) != 1:
            continue
        value = cmp_node.comparators[0]
        if isinstance(value, ast.Constant) and isinstance(value.value, int):
            found.append(value.value)
    assert len(found) == 1, (
        "expected exactly one `assert len(registry) == <int>` snapshot, "
        f"found {found}"
    )
    return found[0]


def _runtime_sources():
    from vulnclaw.engines import ENGINE_REGISTRY
    from vulnclaw.engines import _discovery
    from vulnclaw.engines.base import BaseEngine

    discovered, report = _discovery.discover_engine_classes(BaseEngine)
    assert not report["failed"], report["failed"]
    return ENGINE_REGISTRY, discovered


def test_snapshot_matches_both_runtime_sources():
    """A stale number cannot be patched into a green run by editing itself."""
    registry, discovered = _runtime_sources()
    snapshot = _snapshot_count()
    assert snapshot == len(registry), (
        f"snapshot={snapshot} registry={len(registry)}; "
        "sync the snapshot AND confirm the engine is actually registered"
    )
    assert len(discovered) == len(registry), (
        f"discovered={len(discovered)} registry={len(registry)}; "
        "a rename or a missed wire-in is not fixable by editing a number"
    )


def test_cross_subdomain_engine_is_wired():
    """The engine behind this incident must really be in both live sources."""
    registry, discovered = _runtime_sources()
    assert "cross_subdomain" in registry
    assert "cross_subdomain" in discovered


def test_full_profile_expands_to_whole_registry():
    """full has engines=() => nothing is filtered; additions auto-follow."""
    from vulnclaw.core.scan_profiles import PROFILES

    registry, _ = _runtime_sources()
    prof = PROFILES["full"]
    assert prof.engines == (), prof.engines
    want = set(prof.engines)
    keep = [n for n in registry if (not want or n in want)]
    assert set(keep) == set(registry), "full profile dropped an engine"
    assert "cross_subdomain" in keep
