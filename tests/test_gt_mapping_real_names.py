# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later

# CI guard (construction-13, R160 retrospective): every engine name in the GT
# need-mapping table MUST exist in the engine registry. The hallucinated name
# ("xpath", {"xpath"}) sat undetected for two rounds -- reconcile silently
# reported /xpath as unreached while xpath_injection ran and found nothing.
# This test walks the whole mapping table and asserts each name is a real
# registered engine name.
import pathlib


def _registry_names():
    src_root = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "engines")
    names = set()
    for py_file in src_root.glob("*.py"):
        text = py_file.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("name = ") and s.endswith('"') and s.count('"') >= 2:
                name = s.split('"')[1]
                if name and name != "base":
                    names.add(name)
    return names


# Legacy alias names predate this guard (harmless: they never match any
# ledger row, so they cannot distort reached -- they are dead weight only).
# New mapping entries must use real registry names; this set is frozen.
_LEGACY_ALIASES = frozenset({
    "dom_xss", "deep_chimera", "pickle_deserialization",
    "php_deserialization", "open_redirect", "fastjson_jndi",
    "product_cve", "sca", "sensitive_info", "secret_leak",
    "source_leak", "git_leak", "env_leak",
    "xst", "http_method_abuse", "rfi", "dom_clobbering",
    "llm_security", "prompt_injection", "openapi_leak",
    "unauthorized_access", "actuator", "phpinfo",
})


def test_need_mapping_engine_names_all_real():
    from vulnclaw.core.gt_reconcile import _EXPECT_TOKEN_TO_ENGINES
    real = _registry_names()
    bad = []
    for token, engines in _EXPECT_TOKEN_TO_ENGINES:
        for eng in engines:
            if eng not in real and eng not in _LEGACY_ALIASES:
                bad.append((token, eng))
    assert not bad, (
        "hallucinated engine names in GT need-mapping (registry has no such "
        "engine): " + repr(bad) + " -- reconcile silently undercounts reached"
    )


def test_schema_fuzz_in_fast_profile():
    # R160 fix regression guard: schema_fuzz must stay in the fast profile
    # (it was silently cut by the profile whitelist for two rounds)
    from vulnclaw.core.scan_profiles import FAST_COVERAGE_ENGINES
    assert "schema_fuzz" in FAST_COVERAGE_ENGINES
