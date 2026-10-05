# -*- coding: utf-8 -*-
"""Contract guard for TestSettingsNoGhost._KNOWN_DEAD (2026-10-04).

The whitelist lists settings fields confirmed to have no consumer. It
prevents NEW dead config but does NOT prevent the whitelist itself from
rotting: once a wired field is added to it, it silently loses its guard.

Asserts the real contract: every whitelisted field must still have zero
consumers. Reuses the project implementation (_collect_refs +
_DYN_FAMILY_PREFIXES) because this codebase DOES use dynamic field names
such as getattr(settings, f"phase_timeout_{name}_s") that static
matching cannot see.
"""

import pathlib

from tests.test_core_imports import TestSettingsNoGhost

ROOT = pathlib.Path(__file__).resolve().parents[1]


class TestKnownDeadIsActuallyDead:
    def test_whitelist_not_empty(self):
        # 不断言绝对数量：无意义的硬阀值只会让后人反复调整。
        # 真正要控的是下一条（无消费点仍在白名单里）。
        assert len(TestSettingsNoGhost._KNOWN_DEAD) >= 5

    def test_fields_still_exist(self):
        from vulnclaw.config.settings import Settings
        fields = set(getattr(Settings, "model_fields", {}) or {})
        unknown = sorted(TestSettingsNoGhost._KNOWN_DEAD - fields)
        assert not unknown, "whitelisted field gone: %r" % (unknown,)

    def test_no_wired_field_in_whitelist(self):
        refs = TestSettingsNoGhost._collect_refs()
        dyn = TestSettingsNoGhost._DYN_FAMILY_PREFIXES
        wired = sorted(k for k in TestSettingsNoGhost._KNOWN_DEAD
                       if k in refs and not k.startswith(dyn))
        assert not wired, "wired field left in whitelist: %r" % (wired,)

    def test_dynamic_families_declared(self):
        p = TestSettingsNoGhost._DYN_FAMILY_PREFIXES
        for fam in ("phase_timeout_", "target_probe_", "anti_scan_", "tool_download_"):
            assert fam in p, "dynamic family %s not exempted" % fam
