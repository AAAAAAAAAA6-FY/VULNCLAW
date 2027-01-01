# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""Offline guard tests: the dsh coder backend must be actually usable.

Covers: entry discovery (installer layout), DSH_HOME selection (real ~/.dsh,
not the empty toolhome shell), masking an inherited stale DEEPSEEK_API_KEY,
stdin task ("-" preset, {prompt} is never substituted by CLIBackend.execute),
quoting tokens with spaces for _split_windows_command, the --patch overlay,
DEEP_DIVE_CODER_TIMEOUT_S, an offline run_task closure over coder:dsh, and
source guards for scripts/ctf_benchmark.py env passthrough.
"""
import asyncio
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from vulnclaw.ai import deep_dive as dd  # noqa: E402
from vulnclaw.config import settings  # noqa: E402


@pytest.fixture()
def ledger(tmp_path, monkeypatch):
    monkeypatch.setattr(dd, "_root", lambda: str(tmp_path))
    monkeypatch.setattr(settings, "deep_dive_enabled", True, raising=False)
    monkeypatch.setattr(settings, "deep_dive_max_calls", 2, raising=False)
    monkeypatch.setattr(settings, "deep_dive_target_usd", 3.0, raising=False)
    monkeypatch.setattr(settings, "deep_dive_max_usd", 1.5, raising=False)
    monkeypatch.setattr(settings, "deep_dive_max_turns", 20, raising=False)
    monkeypatch.delenv("DSH_ENTRY", raising=False)
    monkeypatch.delenv("DSH_PATCH", raising=False)
    monkeypatch.delenv("DSH_HOME", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.delenv("DEEP_DIVE_CODER_TIMEOUT_S", raising=False)
    monkeypatch.setattr(settings, "deep_dive_relay_base", "", raising=False)
    monkeypatch.setattr(settings, "deep_dive_relay_key", "", raising=False)
    return tmp_path


# --------------------------------------------------------------------------- #
# 1. _dsh_entry
# --------------------------------------------------------------------------- #
def _installer_entry(home):
    return os.path.join(str(home), ".dsh-new-install-v2", "resources", "app", "dsh",
                        "node_modules", "@deepseek-ai", "dsh", "lib", "bin.js")


def test_dsh_entry_finds_installer_layout(ledger, monkeypatch):
    entry = _installer_entry(ledger)
    os.makedirs(os.path.dirname(entry), exist_ok=True)
    with open(entry, "w", encoding="utf-8") as fh:
        fh.write("// fake entry")
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    assert os.path.normpath(dd._dsh_entry()) == os.path.normpath(entry)


def test_dsh_entry_env_var_wins(ledger, monkeypatch):
    first = os.path.join(str(ledger), "first", "bin.js")
    os.makedirs(os.path.dirname(first), exist_ok=True)
    with open(first, "w", encoding="utf-8") as fh:
        fh.write("// fake entry")
    monkeypatch.setenv("DSH_ENTRY", first)
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    assert os.path.normpath(dd._dsh_entry()) == os.path.normpath(first)


def test_dsh_entry_empty_when_no_candidate(ledger, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    assert dd._dsh_entry() == ""


# --------------------------------------------------------------------------- #
# 2. _dsh_home / _env
# --------------------------------------------------------------------------- #
def test_dsh_home_prefers_real_profile(ledger, monkeypatch):
    pkg = os.path.join(str(ledger), ".dsh", "profiles", "headless", "package.json")
    os.makedirs(os.path.dirname(pkg), exist_ok=True)
    with open(pkg, "w", encoding="utf-8") as fh:
        fh.write("{}")
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    home = dd.CoderBackend("dsh")._env()["DSH_HOME"]
    assert os.path.normpath(home) == os.path.normpath(os.path.join(str(ledger), ".dsh"))
    assert not home.rstrip("\\/").endswith(os.path.join("toolhome", "dsh"))


def test_dsh_home_explicit_env_wins(ledger, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    monkeypatch.setenv("DSH_HOME", str(ledger / "explicit-home"))
    assert dd.CoderBackend("dsh")._env()["DSH_HOME"] == str(ledger / "explicit-home")


def test_dsh_home_falls_back_to_toolhome(ledger, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    home = dd.CoderBackend("dsh")._env()["DSH_HOME"]
    assert os.path.normpath(home) == os.path.normpath(
        os.path.join(str(ledger), "_runtime_cache", "toolhome", "dsh"))


def test_dsh_home_explicit_env_kwarg_overrides(ledger, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    backend = dd.CoderBackend("dsh", env={"DSH_HOME": str(ledger / "kw-home")})
    assert backend._env()["DSH_HOME"] == str(ledger / "kw-home")


def test_dsh_env_masks_inherited_stale_key(ledger, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    backend = dd.CoderBackend("dsh")
    assert backend._env()["DEEPSEEK_API_KEY"] == ""


def test_dsh_env_relay_key_beats_masking(ledger, monkeypatch):
    monkeypatch.setattr(settings, "deep_dive_relay_base", "https://relay.example/v1",
                        raising=False)
    monkeypatch.setattr(settings, "deep_dive_relay_key", "sk-relay", raising=False)
    env = dd.CoderBackend("dsh")._env()
    assert env["DEEPSEEK_API_KEY"] == "sk-relay"


def test_dsh_env_explicit_env_key_beats_masking(ledger, monkeypatch):
    backend = dd.CoderBackend("dsh", env={"DEEPSEEK_API_KEY": "sk-explicit"})
    assert backend._env()["DEEPSEEK_API_KEY"] == "sk-explicit"


def test_dsh_env_temp_outside_workspace(ledger, monkeypatch):
    outside = ledger.parent / "dsh_outside_temp"
    os.makedirs(outside, exist_ok=True)
    monkeypatch.setenv("TEMP", str(outside))
    monkeypatch.setenv("TMP", str(outside))
    env = dd.CoderBackend("dsh")._env()
    assert env["TEMP"] == str(outside)
    assert not dd._is_under(env["TEMP"], str(ledger))
    # other coders keep the legacy workspace toolhome/tmp
    legacy = dd.CoderBackend("claude-code")._env()["TEMP"]
    assert os.path.normpath(legacy) == os.path.normpath(os.path.join(
        str(ledger), "_runtime_cache", "toolhome", "tmp"))


# --------------------------------------------------------------------------- #
# 3. command_line quoting
# --------------------------------------------------------------------------- #
def test_command_line_quotes_tokens_with_spaces(ledger, monkeypatch):
    entry = os.path.join(str(ledger), "some dir with spaces", "bin.js")
    monkeypatch.setattr(dd, "_dsh_entry", lambda: entry)
    monkeypatch.setattr(dd, "_which", lambda binary: r"C:\Program Files\nodejs\node.exe")
    monkeypatch.setattr(dd, "_dsh_home", lambda: str(ledger / ".dsh"))
    backend = dd.CoderBackend("dsh")
    ok, _detail = backend.available()
    assert ok
    line = backend.command_line()
    assert '"C:\\Program Files\\nodejs\\node.exe"' in line
    assert "--profile headless -" in line
    assert "{prompt}" not in line


# --------------------------------------------------------------------------- #
# 4. run_task offline closure over coder:dsh
# --------------------------------------------------------------------------- #
def test_run_task_offline_coder_dsh_closure(ledger, monkeypatch):
    seen = {}

    class FakeCLIBackend:
        async def deep(self, target, payload, max_turns):
            seen["target"] = target
            seen["payload"] = payload
            seen["max_turns"] = max_turns
            return {"stdout": "ok", "turns": 1, "usd": 0.01}

    monkeypatch.setattr(dd.CoderBackend, "available", lambda self: (True, "fake"))
    monkeypatch.setattr("vulnclaw.ai.remote_agents._create_backend",
                        lambda agent: FakeCLIBackend())
    out = asyncio.run(dd.run_task(
        "http://t.local", backend="coder:dsh",
        focus={"url": "http://t.local", "parameter": "q"},
        seed_findings=[{"type": "sql_injection", "url": "http://t.local",
                        "severity": "high", "rule_hit": True}]))
    assert out["status"] == "ok", out
    assert out["name"] == "coder:dsh"
    ledger_rows = []
    path = os.path.join(str(ledger), "_runtime_cache", "deep_dive", "ledger.jsonl")
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                ledger_rows.append(json.loads(line))
    charges = [r for r in ledger_rows
               if r.get("event") == "charge" and r.get("backend") == "coder:dsh"]
    assert charges
    assert "brief" in seen["payload"]
    assert seen["payload"].get("instructions")
    assert "verdict" in seen["payload"]["instructions"]


# --------------------------------------------------------------------------- #
# 5. scripts/ctf_benchmark.py source guards
# --------------------------------------------------------------------------- #
def test_ctf_benchmark_source_guards():
    src_path = os.path.join(ROOT, "scripts", "ctf_benchmark.py")
    with open(src_path, encoding="utf-8") as fh:
        src = fh.read()
    assert "CTF_BENCH_PY" in src
    assert 'DEEP_DIVE_' in src
    assert "child_env = {" in src
    assert "env=child_env" in src
    assert '"ALLOWED_SCOPE": _target_host(ch)' in src
    # the run_scanner body keeps the passthrough after the explicit four keys
    fn_start = src.index("def run_scanner(")
    body = src[fn_start:]
    assert 'if _k.startswith("DEEP_DIVE_")' in body
    assert '"DSH_HOME"' in body
    assert '"DSH_PATCH"' in body


def test_ctf_benchmark_py_env_override(ledger, monkeypatch):
    src_path = os.path.join(ROOT, "scripts", "ctf_benchmark.py")
    import runpy
    monkeypatch.setenv("CTF_BENCH_PY", str(ledger / "custom-python.exe"))
    try:
        ns = runpy.run_path(src_path, run_name="ctf_bench_probe")
        assert str(ns["PY"]) == str(ledger / "custom-python.exe")
    finally:
        monkeypatch.delenv("CTF_BENCH_PY", raising=False)
        ns = runpy.run_path(src_path, run_name="ctf_bench_probe")
        assert str(ns["PY"]).endswith(os.path.join("venv", "Scripts", "python.exe"))


# --------------------------------------------------------------------------- #
# 6. --patch overlay
# --------------------------------------------------------------------------- #
def test_dsh_patch_env_var_split(ledger, monkeypatch):
    monkeypatch.setenv("DSH_PATCH", os.pathsep.join(["a.yml", "", "b.yml", "a.yml"]))
    assert dd._dsh_patch() == ["a.yml", "b.yml"]
    monkeypatch.setenv("DSH_PATCH", "c.yml;d.yml")
    assert dd._dsh_patch() == ["c.yml", "d.yml"]


def test_dsh_patch_auto_generated_overlay(ledger, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(ledger))
    monkeypatch.setenv("HOME", str(ledger))
    monkeypatch.setattr(dd, "_dsh_home",
                        lambda: os.path.join(str(ledger), ".dsh"))
    cred = os.path.join(str(ledger), ".dsh", ".credentials.yaml")
    os.makedirs(os.path.dirname(cred), exist_ok=True)
    with open(cred, "w", encoding="utf-8") as fh:
        fh.write("deepseek-account: grant\n")
    patches = dd._dsh_patch()
    assert len(patches) == 1
    with open(patches[0], encoding="utf-8") as fh:
        content = fh.read()
    assert "disabled: false" in content
    assert "sk-" not in content and "grant" not in content
    backend = dd.CoderBackend("dsh")
    line = backend.command_line()
    assert "--patch" in line


def test_dsh_patch_not_generated_with_relay_or_explicit_key(ledger, monkeypatch):
    monkeypatch.setattr(dd, "_dsh_home",
                        lambda: os.path.join(str(ledger), ".dsh"))
    monkeypatch.setattr(settings, "deep_dive_relay_key", "sk-relay", raising=False)
    assert dd._dsh_patch() == []
    monkeypatch.setattr(settings, "deep_dive_relay_key", "", raising=False)
    assert dd._dsh_patch({"DEEPSEEK_API_KEY": "sk-explicit"}) == []


# --------------------------------------------------------------------------- #
# 7. timeout via env
# --------------------------------------------------------------------------- #
def test_coder_timeout_from_env(ledger, monkeypatch):
    monkeypatch.setenv("DEEP_DIVE_CODER_TIMEOUT_S", "900")
    assert dd.CoderBackend("dsh").timeout == 900
    assert dd.CoderBackend("dsh", timeout=60).timeout == 60
