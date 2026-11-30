# -*- coding: utf-8 -*-
"""Consumer-side countermeasure guards: slump blocking, stop-loss log volume, baseline ordering.

Measured 2026-11-16 in _runtime_cache/tmp/_r2_demo.log:

1. Pre-recon runs before the anti-scan baseline exists. Every >5000B 404 body was flagged
   soft-404, each incremented the honeypot slump counter, two "3 consecutive honeypot paths"
   alarms fired, and the old code only WARNED - the 20+ dead requests kept going.
2. Inside one mine_params() call the core-word stage runs with enforce_stop=False, so
   _same_base keeps climbing while the stop-loss log sat inside the threshold branch: one
   endpoint printed 135 identical lines (same URL, 15/16/17 words in a row).
3. The pre-recon login probe consumed is_fake_404 before anything had sampled the target.
"""
from __future__ import annotations

import asyncio
import ast
import pathlib
import sys

import pytest

_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class _DictCache:
    """In-memory cache stand-in so test traffic never touches the disk backend."""

    def __init__(self):
        self.store = {}

    def get(self, k):
        return self.store.get(k)

    def set(self, k, v, ttl=300):
        self.store[k] = v


@pytest.fixture
def sc(monkeypatch):
    from vulnclaw.config.settings import settings
    from vulnclaw.core import scanner as S

    monkeypatch.setattr(S, "cache", _DictCache())
    monkeypatch.setattr(S, "is_transport_sentinel", lambda *a, **k: False)
    monkeypatch.setattr(S, "_impersonate_available", lambda: False)
    monkeypatch.setattr(S, "_http2_available", lambda: False)
    monkeypatch.setattr(S, "_is_local_target", lambda u: True)
    monkeypatch.setattr(settings, "scan_max_retries", 0)
    monkeypatch.setattr(settings, "anti_scan_honeypot_consecutive", 3)
    S._HONEYPOT_SLUMP.clear()
    yield S
    S._HONEYPOT_SLUMP.clear()


def _pin_body(monkeypatch, status=200, text="ok", headers=None):
    from vulnclaw.core import scanner as S

    async def _send(url, session=None, timeout=None, **kw):
        return (status, text, headers or {})

    monkeypatch.setattr(S, "async_get", _send)
    monkeypatch.setattr(S, "async_post", _send)


def _stub_detector(monkeypatch, state):
    """Detector stand-in reading a mutable dict so a test can flip verdicts mid-run."""
    from vulnclaw.core import scanner as S

    class _Stub:
        @staticmethod
        def analyze_response(text, status, headers):
            return {
                "is_honeypot": bool(state.get("honeypot")),
                "is_fake_404": bool(state.get("fake404")),
                "is_rate_limited": False,
                "is_ip_blocked": False,
                "issues": list(state.get("issues") or []),
            }

    monkeypatch.setattr(S, "AntiScanDetector", _Stub)


HP_ISSUE = ["response header carries a honeypot marker: X-Honeypot"]
UUID_ISSUE = ["detected 146 dynamic UUIDs, likely a generated honeypot page"]


# ---------------------------------------------------- slump counter scope
def test_fake_404_never_accumulates_slump(sc, monkeypatch):
    """Soft-404 is a page-size heuristic, not a honeypot signal: it must not feed the counter."""
    S = sc
    _pin_body(monkeypatch, 404, "z" * 6000)
    _stub_detector(monkeypatch, {"fake404": True, "issues": ["body too large (6000 bytes), possible soft 404"]})

    for i in range(6):
        out = _run(S.safe_request("http://t.local/p%d" % i, None, "GET", timeout=5))
        assert out is not None, "a soft-404 is a verdict for the caller, never a block"
        assert out[0] == 404

    assert S._HONEYPOT_SLUMP == {}, "soft-404 responses must never move the honeypot slump counter"


def test_honeypot_slump_blocks_at_threshold(sc, monkeypatch):
    """Real honeypot hits must block once the threshold is reached, not only warn."""
    S = sc
    _pin_body(monkeypatch, 200, "hp")
    _stub_detector(monkeypatch, {"honeypot": True, "issues": HP_ISSUE})

    first = _run(S.safe_request("http://t.local/h1", None, "GET", timeout=5))
    second = _run(S.safe_request("http://t.local/h2", None, "GET", timeout=5))
    third = _run(S.safe_request("http://t.local/h3", None, "GET", timeout=5))

    assert first is not None and second is not None, "blocking starts only at the threshold"
    assert third is None, "the third consecutive honeypot hit must block (return None)"
    assert S._HONEYPOT_SLUMP["t.local"] == 3


def test_uuid_issue_lowers_blocking_threshold(sc, monkeypatch):
    """Dynamic-UUID evidence is decisive, so it blocks at two hits instead of three."""
    S = sc
    _pin_body(monkeypatch, 200, "hp")
    _stub_detector(monkeypatch, {"honeypot": True, "issues": UUID_ISSUE})

    assert _run(S.safe_request("http://t.local/u1", None, "GET", timeout=5)) is not None
    assert _run(S.safe_request("http://t.local/u2", None, "GET", timeout=5)) is None, \
        "UUID evidence must block on the second consecutive hit"


def test_slump_counter_resets_on_clean_response(sc, monkeypatch):
    """The counter is consecutive-hit based: one clean response resets the host."""
    S = sc
    state = {"honeypot": True, "issues": HP_ISSUE}
    _pin_body(monkeypatch, 200, "hp")
    _stub_detector(monkeypatch, state)

    assert _run(S.safe_request("http://t.local/a", None, "GET", timeout=5)) is not None
    assert S._HONEYPOT_SLUMP["t.local"] == 1

    state["honeypot"] = False
    state["issues"] = []
    assert _run(S.safe_request("http://t.local/b", None, "GET", timeout=5)) is not None
    assert "t.local" not in S._HONEYPOT_SLUMP, "a clean response must clear the host counter"

    state["honeypot"] = True
    state["issues"] = HP_ISSUE
    assert _run(S.safe_request("http://t.local/c", None, "GET", timeout=5)) is not None
    assert S._HONEYPOT_SLUMP["t.local"] == 1, "after a reset the next hit starts a new streak"


# ---------------------------------------------------- stop-loss log volume
def test_param_stop_loss_logs_once_per_call(monkeypatch):
    """One mine_params call prints one stop-loss line, however many words follow."""
    import vulnclaw.core.utils as core_utils
    import vulnclaw.modules.recon as recon_mod

    async def flat_get(url, **kw):
        return (200, "FLAT-SAME-BODY", {})

    monkeypatch.setattr(core_utils, "async_get", flat_get)

    messages = []

    class _FakeLogger:
        def __getattr__(self, name):
            def _rec(msg, *a, **k):
                messages.append(str(msg))
            return _rec

    monkeypatch.setattr(recon_mod, "logger", _FakeLogger())

    # Core words are the ones that matter: the core stage runs with enforce_stop=False,
    # so _same_base keeps climbing there and that is exactly what printed 135 lines.
    wordlist = ["id", "q", "file", "user", "url", "aa", "bb", "cc", "dd", "ee"]
    asyncio.run(recon_mod.mine_params(
        "http://t.example.com/flat",
        wordlist=wordlist,
        max_params=120,
    ))

    hits = [m for m in messages if "\u6b62\u635f" in m]
    assert len(hits) == 1, "stop-loss must be logged exactly once, got %d: %r" % (len(hits), hits[:4])


# ---------------------------------------------------- baseline ordering
@pytest.fixture
def baseline_state():
    from vulnclaw.core import target_anti_scan_baseline as M

    M._reset_baseline()
    yield M
    M._reset_baseline()


def test_ensure_baseline_learns_once(baseline_state, monkeypatch):
    """ensure_anti_scan_baseline samples on demand and never re-samples a probed baseline."""
    M = baseline_state
    calls = []

    async def fake_detect(target, **kw):
        calls.append(target)
        bl = M.AntiScanBaseline(probed=True, sample_max_len=9000, samples=3, fingerprint="uuid=0/len=9000")
        M._baseline = bl
        return bl

    monkeypatch.setattr(M, "detect_anti_scan_baseline", fake_detect)

    first = _run(M.ensure_anti_scan_baseline("http://t.example.com"))
    second = _run(M.ensure_anti_scan_baseline("http://t.example.com"))

    assert first is not None and first.probed
    assert second is first, "a probed baseline must be reused verbatim"
    assert calls == ["http://t.example.com"], "sampling must happen exactly once"


def test_ensure_baseline_latches_failure(baseline_state, monkeypatch):
    """A flapping target must not be re-sampled on every pre-recon call."""
    M = baseline_state
    calls = []

    async def boom(target, **kw):
        calls.append(target)
        raise OSError("target down")

    monkeypatch.setattr(M, "detect_anti_scan_baseline", boom)

    _run(M.ensure_anti_scan_baseline("http://t.example.com"))
    _run(M.ensure_anti_scan_baseline("http://t.example.com"))
    _run(M.ensure_anti_scan_baseline("http://t.example.com"))

    assert len(calls) == 1, "a failed attempt is latched, got %d samples" % len(calls)
    assert M.get_anti_scan_baseline() is None


def test_ensure_baseline_respects_disable_switch(baseline_state, monkeypatch):
    """With the feature switched off, no sampling traffic is emitted at all."""
    from vulnclaw.config.settings import settings

    M = baseline_state
    calls = []

    async def fake_detect(target, **kw):
        calls.append(target)
        raise AssertionError("must not sample when the feature is off")

    monkeypatch.setattr(M, "detect_anti_scan_baseline", fake_detect)
    monkeypatch.setattr(settings, "enable_anti_scan_baseline", False)

    assert _run(M.ensure_anti_scan_baseline("http://t.example.com")) is None
    assert calls == []


def test_login_probe_learns_baseline_before_probing_paths():
    """Source guard: the pre-recon login probe must sample the baseline BEFORE probing paths.

    Without it is_fake_404 runs with no page-size peak and flags every >5000B 404 body.
    """
    path = _SRC / "vulnclaw" / "runners" / "scan_runner.py"
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text)

    target = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_try_default_login":
            target = node
            break
    assert target is not None, "scan_runner._try_default_login must exist"

    body = ast.get_source_segment(text, target) or ""
    learn_at = body.find("ensure_anti_scan_baseline")
    # Anchor on the call site, not the lazy import: the import sits first in the
    # function and would make an import-only comparison tautologically pass.
    probe_at = body.find("await check_default_credentials(")
    assert learn_at != -1, "_try_default_login must learn the baseline on demand"
    assert probe_at != -1, "_try_default_login must still probe default credentials"
    assert learn_at < probe_at, "baseline sampling must precede login-path probing"
