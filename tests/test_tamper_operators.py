# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 2026-11-16 (Q4/Fix5): offline unit tests for vulnclaw.core.tamper_operators.
# Pure string->string functions only: no network, no subprocess, no IO.
# The subprocess-pinning guard (_SRC_SUBPROCESS_BASELINE=36) must stay green.
import random

import pytest


def test_registry_has_at_least_30_tampers():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert len(TAMPER_OPERATORS) >= 30


def test_all_registered_ops_are_pure_str_to_str():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    sample = "1' OR '1'='1 AND 2>1--"
    for name, fn in TAMPER_OPERATORS.items():
        assert isinstance(fn(sample), str), name + " returned non-str"
        assert isinstance(fn(""), str), name + " fails on empty input"
        assert isinstance(fn('%"<script>'), str), name + " fails on hostile input"


def test_tamper_family_returns_changed_variants():
    from vulnclaw.core.tamper_operators import tamper_family

    out = tamper_family("1' OR '1'='1")
    assert len(out) >= 10
    assert all(v != "1' OR '1'='1" for v in out)
    assert len(out) == len(set(out)), "duplicates inside family output"


def test_tamper_family_empty_payload():
    from vulnclaw.core.tamper_operators import tamper_family

    assert tamper_family("") == []


def test_apply_tamper_unknown_name_passthrough():
    from vulnclaw.core.tamper_operators import apply_tamper

    assert apply_tamper("no_such_tamper", "ABC") == "ABC"


def test_apply_tamper_known_name_applies():
    from vulnclaw.core.tamper_operators import apply_tamper

    assert apply_tamper("space2comment", "a b") == "a/**/b"


def test_space2comment_upstream_example():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert TAMPER_OPERATORS["space2comment"]("SELECT id FROM users") == "SELECT/**/id/**/FROM/**/users"


def test_space2plus_upstream_example():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert TAMPER_OPERATORS["space2plus"]("SELECT id FROM users") == "SELECT+id+FROM+users"


def test_apostrophemask_upstream_example():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert TAMPER_OPERATORS["apostrophemask"]("1 AND '1'='1") == "1 AND %EF%BC%871%EF%BC%87=%EF%BC%871"


def test_apostrophenullencode_upstream_example():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert TAMPER_OPERATORS["apostrophenullencode"]("1 AND '1'='1") == "1 AND %00%271%00%27=%00%271"


def test_unionalltounion_upstream_example():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert TAMPER_OPERATORS["unionalltounion"]("-1 UNION ALL SELECT") == "-1 UNION SELECT"


def test_0eunion_upstream_example():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert TAMPER_OPERATORS["0eunion"]("1 UNION ALL SELECT") == "1e0UNION ALL SELECT"


def test_dunion_upstream_example():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert TAMPER_OPERATORS["dunion"]("1 UNION ALL SELECT") == "1DUNION ALL SELECT"


def test_symboliclogical_upstream_example():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    assert TAMPER_OPERATORS["symboliclogical"]("1 AND '1'='1") == "1 %26%26 '1'='1"


def test_base64encode_upstream_example():
    import base64

    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    payload = "1' AND SLEEP(5)#"
    assert TAMPER_OPERATORS["base64encode"](payload) == base64.b64encode(payload.encode()).decode()


def test_space2mysqldash_quote_aware():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    out = TAMPER_OPERATORS["space2mysqldash"]("1 AND 9227=9227")
    assert out == "1--%0AAND--%0A9227=9227"


def test_space2dash_deterministic_with_seed():
    from vulnclaw.core.tamper_operators import TAMPER_OPERATORS

    random.seed(0)
    a = TAMPER_OPERATORS["space2dash"]("1 AND 9227=9227")
    random.seed(0)
    b = TAMPER_OPERATORS["space2dash"]("1 AND 9227=9227")
    assert a == b
    assert a.startswith("1--") and "%0A" in a


def test_mutate_combine_tamper_family_hook():
    from vulnclaw.core.payload_mutator import PayloadMutator
    from vulnclaw.core.tamper_operators import tamper_family

    m = PayloadMutator(seed=42)
    payload = "1' OR '1'='1"
    legacy = m.mutate_combine(payload, level=3)
    hooked = m.mutate_combine(payload, level=3, operators=("case", "encoding", "comment", "whitespace", "keyword", "combine", "tamper"))
    assert len(hooked) >= len(legacy)
    tam = set(tamper_family(payload))
    assert tam <= set(hooked), "tamper family variants missing from hooked ladder"


def test_mutate_combine_operators_none_keeps_legacy():
    import random

    from vulnclaw.core.payload_mutator import PayloadMutator

    m = PayloadMutator(seed=42)
    payload = "1' OR '1'='1"
    # 2026-11-16: mutate_case/mutate_sql_keywords draw from global random; pin the
    # seed before EACH call so both runs take identical random paths.
    random.seed(42)
    legacy = m.mutate_combine(payload, level=3, operators=None)
    random.seed(42)
    plain = m.mutate_combine(payload, level=3)
    assert legacy == plain


def test_operators_for_exposes_tamper_family():
    from vulnclaw.core.payload_mutator import PayloadMutator

    ops = PayloadMutator().operators_for(None)
    assert "tamper" in ops


def test_mutate_waf_adaptive_accepts_operators():
    from vulnclaw.core.payload_mutator import PayloadMutator

    m = PayloadMutator(seed=42)
    out = m.mutate_waf_adaptive("1' OR '1'='1", waf_detected=True, attempt=0, operators=("tamper",))
    assert len(out) >= 3


def test_settings_has_mutation_stage_budget_knobs():
    from vulnclaw.config.settings import settings

    assert hasattr(settings, "mutation_stage_budget_requests")
    assert hasattr(settings, "mutation_stage_budget_window_s")


def test_settings_safe_profile_disables_mutation_pool():
    from vulnclaw.config.settings import Settings

    s = Settings(scan_profile="safe")
    assert s.mutation_stage_budget_requests == 0
    assert s.mutation_stage_budget_window_s == 0
    s2 = Settings(scan_profile="fast")
    assert s2.mutation_stage_budget_requests >= 24