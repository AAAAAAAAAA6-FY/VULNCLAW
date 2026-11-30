# -*- coding: utf-8 -*-
"""Guard suite for the cross-subdomain engine skeleton (action item 4)."""
import ast
import asyncio
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.engines import cross_subdomain_engines as csd  # noqa: E402
from vulnclaw.engines.cross_subdomain_engines import CrossSubdomainEngine  # noqa: E402

ENGINE = CrossSubdomainEngine()


def _credential_bundle(**overrides):
    bundle = {
        "target": "https://admin.example.com/account",
        "source_host": "app.example.com",
        "credential_reuse": {
            "credential": "SESSION=Zx9Qp2Lm8R",
            "marker": "PRIVATE_ADMIN_RECORD",
            "a": {"identity": "owner", "status": 200,
                  "body": '{"role":"owner","record":"PRIVATE_ADMIN_RECORD"}',
                  "headers": {"content-type": "application/json"}},
            "b": {"identity": "outsider", "status": 200,
                  "body": '{"role":"guest","record":"no access"}',
                  "headers": {"content-type": "application/json"}},
        },
    }
    bundle.update(overrides)
    return bundle


def _cors_bundle(**overrides):
    bundle = {
        "target": "https://admin.example.com/api/me",
        "source_host": "app.example.com",
        "cors": {
            "probe_origin": "https://evil-sibling.example.com",
            "control_origin": "https://unrelated.example.net",
            "echo_sentinel": "ECHO_SENTINEL_7QX9",
            "request_headers": {
                "Origin": "https://evil-sibling.example.com",
                "X-Cross-Subdomain-Probe": "ECHO_SENTINEL_7QX9",
            },
            "probe": {"status": 200, "body": '{"me":"owner"}', "headers": {
                "Access-Control-Allow-Origin": "https://evil-sibling.example.com",
                "Access-Control-Allow-Credentials": "true",
                "Content-Type": "application/json",
            }},
            "control": {"status": 200, "body": '{"me":"owner"}', "headers": {
                "Access-Control-Allow-Origin": "https://unrelated.example.net",
                "Content-Type": "application/json",
            }},
        },
    }
    bundle.update(overrides)
    return bundle


def _cname_bundle(**overrides):
    bundle = {
        "target": "https://admin.example.com/account",
        "source_host": "app.example.com",
        "cname": {
            "host": "legacy.example.com",
            "cname_target": "abandoned-host.invalid",
            "resolves": False,
            "source": "resolver",
            "dns_blob": "CNAME legacy.example.com -> abandoned-host.invalid\n"
                        "abandoned-host.invalid: NXDOMAIN (no answer)",
        },
    }
    bundle.update(overrides)
    return bundle


def test_positive_credential_reuse_cross_subdomain():
    out = ENGINE.evaluate(_credential_bundle())
    assert len(out) == 1, out
    f = out[0]
    assert f["type"] == "cross_subdomain_credential_reuse"
    assert f["evidence"]["server_marker"] == "PRIVATE_ADMIN_RECORD"
    assert f["evidence"]["a_identity"] != f["evidence"]["b_identity"]
    assert f["evidence"]["negative_control"]


def test_positive_cors_reflects_sibling_with_credentials():
    out = ENGINE.evaluate(_cors_bundle())
    assert len(out) == 1, out
    assert out[0]["type"] == "subdomain_overbroad_trust"
    assert out[0]["evidence"]["variant"] == "cors_sibling_reflection"
    assert out[0]["evidence"]["allow_credentials"].lower() == "true"


def test_positive_cname_points_to_unreachable_host():
    out = ENGINE.evaluate(_cname_bundle())
    assert len(out) == 1, out
    assert out[0]["evidence"]["variant"] == "cname_unreachable_host"
    assert out[0]["evidence"]["resolves"] is False


def test_negative_same_host_echo_is_not_cross_subdomain():
    out = ENGINE.evaluate(_credential_bundle(source_host="admin.example.com"))
    assert out == [], out


def test_negative_generic_cors_wildcard_without_credentials():
    b = _cors_bundle()
    b["cors"]["probe"]["headers"] = {
        "Access-Control-Allow-Origin": "*",
        "Content-Type": "application/json",
    }
    assert ENGINE.evaluate(b) == [], "wildcard ACAO without ACAC must not fire"


def test_negative_self_payload_word_reflection():
    # The client put ACAC in its own request and the response only echoes it back.
    b = _cors_bundle()
    b["cors"]["request_headers"]["Access-Control-Allow-Credentials"] = "true"
    b["cors"]["probe"]["headers"] = dict(b["cors"]["request_headers"])
    b["cors"]["probe"]["headers"]["Access-Control-Allow-Origin"] = b["cors"]["probe_origin"]
    assert ENGINE.evaluate(b) == [], "request-header echo is not a server fact"


def test_negative_length_delta_without_credential_differential():
    b = _credential_bundle()
    b["credential_reuse"]["a"]["body"] = "X" * 5000 + '{"role":"owner"}'
    b["credential_reuse"]["b"]["body"] = "no access"
    assert ENGINE.evaluate(b) == [], "length delta alone must not confirm"


def test_negative_single_response_without_ab_control():
    b = _credential_bundle()
    del b["credential_reuse"]["b"]
    assert ENGINE.evaluate(b) == [], "one 200 response is not an A/B control"


def test_negative_generic_marker_word():
    b = _credential_bundle()
    b["credential_reuse"]["marker"] = "admin"
    b["credential_reuse"]["a"]["body"] = '{"role":"admin"}'
    assert ENGINE.evaluate(b) == [], "universal word must not confirm"


def test_negative_no_evidence_is_fail_closed():
    assert ENGINE.evaluate({}) == []
    assert ENGINE.evaluate({"target": "https://admin.example.com"}) == []
    assert ENGINE.evaluate("not-a-bundle") == []


def test_all_findings_capped_low_and_manual():
    bundles = (_credential_bundle(), _cors_bundle(), _cname_bundle())
    findings = [f for b in bundles for f in ENGINE.evaluate(b)]
    assert len(findings) == 3, findings
    for f in findings:
        assert f["severity"] == "Low", f
        assert f["needs_manual"] is True, f
        assert f["severity"] not in ("High", "Medium", "Critical"), f


def test_reuses_base_reflection_gate_not_reimplemented():
    src = inspect.getsource(csd)
    for fn in ("find_signature_outside_payload", "is_likely_reflection", "is_server_output"):
        assert fn in src, f"base.py gate {fn} was not reused"
    assert "def find_signature_outside_payload" not in src
    assert "def is_likely_reflection" not in src
    assert "def is_server_output" not in src


def test_no_direct_subprocess_added():
    tree = ast.parse(inspect.getsource(csd))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name != "subprocess" for a in node.names)
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "") != "subprocess"
    src = inspect.getsource(csd)
    assert "os.system" not in src
    assert "async_get" not in src


def test_engine_is_discovered_by_existing_mechanism():
    from vulnclaw.engines import ENGINE_REGISTRY
    from vulnclaw.engines import _discovery
    from vulnclaw.engines.base import BaseEngine

    reg, report = _discovery.discover_engine_classes(BaseEngine)
    assert "cross_subdomain" in reg, sorted(reg)[-5:]
    assert reg["cross_subdomain"] is CrossSubdomainEngine
    assert ENGINE_REGISTRY.get("cross_subdomain") is CrossSubdomainEngine
    assert not report["failed"], report["failed"]
    assert len(reg) >= 97, len(reg)


def test_scan_entrypoint_runs_with_evidence_bundle():
    out = asyncio.run(ENGINE.scan(
        "https://admin.example.com/account", None,
        cross_subdomain_evidence=_credential_bundle()))
    assert len(out) == 1, out
    assert asyncio.run(ENGINE.scan("https://admin.example.com", None)) == []


# ---------------------------------------------------------------------------
# 2026-11-16 q3 fix-2: wiring fixtures (offline, no network).
#
# End-to-end chain, each link pinned offline:
#   taskgen producer  -> enqueue {"type": "global_scan",
#                               "engine": "cross_subdomain",
#                               "cross_subdomain_evidence": {...}}
#   executor          -> forwards cross_subdomain_evidence to engine.scan(**kwargs)
#   engine.scan       -> bundle in => >=0 findings; bare => [] (fail-closed)
# The positive credential-reuse finding itself is already covered by
# test_scan_entrypoint_runs_with_evidence_bundle above.
# ---------------------------------------------------------------------------


def _wired_task(subdomains=("stage.app.example.com", "vpn.app.example.com")):
    """Mirror of the task dict the L2 producer enqueues at the subdomain-task path.

    The producer emits the recon-derived envelope (target/source_host/subdomains);
    the analysis block (credential_reuse) rides in the same bundle, exactly like
    the hand-built fixture bundle consumed by the engine in production.
    """
    bundle = dict(_credential_bundle())
    bundle["subdomains"] = list(subdomains)
    return {
        "type": "global_scan",
        "engine": "cross_subdomain",
        "target": "https://admin.example.com/account",
        "priority": 6,
        "cross_subdomain_evidence": bundle,
    }


def _executor_kwargs(task):
    """Mirror of the executor narrow passthrough: only this key leaves the task."""
    return {"cross_subdomain_evidence": task.get("cross_subdomain_evidence")}


def test_wired_task_bundle_reaches_scan_through_executor_passthrough():
    """Bundle-bearing global task reaches engine.scan via the narrow passthrough."""
    task = _wired_task()
    bundle = task.get("cross_subdomain_evidence")
    assert isinstance(bundle, dict), task
    out = asyncio.run(ENGINE.scan(task["target"], None,
                                  **_executor_kwargs(task)))
    # 2026-11-16 L2: the producer bundle also carries subdomains, so the L2
    # hierarchy pass legitimately appends an orphan-child finding on top of the
    # credential-reuse finding (stage/vpn.app parents are not enumerated).
    types = [f["type"] for f in out]
    assert "cross_subdomain_credential_reuse" in types, out
    assert "cross_subdomain_hierarchy_orphan_child" in types, out


def test_wired_task_without_bundle_stays_fail_closed():
    """A producer-less task (bundle key absent/None) must yield zero findings."""
    for task in (
        {k: v for k, v in _wired_task().items()
         if k != "cross_subdomain_evidence"},
        dict(_wired_task(), cross_subdomain_evidence=None),
    ):
        out = asyncio.run(ENGINE.scan(task["target"], None,
                                      **_executor_kwargs(task)))
        assert out == [], (task, out)

# ---------------------------------------------------------------------------
# 2026-11-16 L2 structured subdomain understanding (wildcard / hierarchy / trust-chain)
# ---------------------------------------------------------------------------
def _bundle(base_len=100):
    return {
        "target": "http://app.example.com/",
        "source_host": "vpn.example.com",
        "subdomains": ["app.example.com", "vpn.example.com",
                        "dev.app.example.com"],
        "credential_reuse": {
            "credential": "JSESSIONID_ABCDEF123456",
            "marker": "X-Probe-9f3a2b1c",
            "a": {"identity": "user-a", "status": 200, "body": "ok X-Probe-9f3a2b1c"},
            "b": {"identity": "user-b", "status": 200, "body": "ok"},
        },
    }


def test_l2_wildcard_family_downgrades_severity():
    """Wildcard-resolved family => findings drop to Info with evidence flag."""
    b = _bundle()
    b["wildcard_probe"] = {"host": "example.com", "resolved": True}
    out = ENGINE.evaluate(b)
    assert out, "expected at least one finding"
    assert all(f["severity"] == "Info" for f in out), out
    assert all(f["evidence"].get("wildcard_family") for f in out), out


def test_l2_no_wildcard_keeps_original_severity():
    """No wildcard_probe key => findings keep their original severity."""
    out = ENGINE.evaluate(_bundle())
    assert out, "expected at least one finding"
    assert all(f["severity"] != "Info" for f in out), out


def test_l2_hierarchy_orphan_child_detected():
    """dev.app.example.com resolves but app.example.com is not enumerated => orphan."""
    b = _bundle()
    b["subdomains"] = ["app.example.com", "vpn.example.com",
                        "dev.app.example.com"]
    out = ENGINE.evaluate(b)
    orphans = [f for f in out if f["type"] == "cross_subdomain_hierarchy_orphan_child"]
    assert len(orphans) == 1, out
    # app.example.com's parent (example.com) is not enumerated => app is orphan;
    # dev.app.example.com's parent (app.example.com) IS enumerated => not orphan.
    assert "app.example.com" in orphans[0]["evidence"]["orphans"], orphans
    assert "vpn.example.com" in orphans[0]["evidence"]["orphans"], orphans
    assert "dev.app.example.com" not in orphans[0]["evidence"]["orphans"], orphans


def test_l2_hierarchy_no_orphan_when_parents_present():
    """Every parent also enumerated => zero orphan findings."""
    b = _bundle()
    b["subdomains"] = ["app.example.com", "vpn.example.com",
                        "dev.app.example.com", "example.com"]
    # every host's parent chain terminates at the enumerated apex => zero orphans
    out = ENGINE.evaluate(b)
    assert not [f for f in out if f["type"] == "cross_subdomain_hierarchy_orphan_child"], out


def test_l2_trust_chain_escalates_on_two_pairs():
    """Two independent sibling pairs reusing the same credential => Medium."""
    b = _bundle()
    b["credential_reuse"] = {
        "credential": "JSESSIONID_ABCDEF123456",
        "marker": "X-Probe-9f3a2b1c",
        "a": {"identity": "user-a", "status": 200, "body": "ok X-Probe-9f3a2b1c"},
        "b": {"identity": "user-b", "status": 200, "body": "ok"},
    }
    # Second independent pair via a second evaluate call on a different target
    b2 = dict(b)
    b2["target"] = "http://api.example.com/"
    b2["source_host"] = "git.example.com"
    out1 = ENGINE.evaluate(b)
    out2 = ENGINE.evaluate(b2)
    # Single pair alone stays Low
    assert all(f["severity"] == "Low" for f in out1 if f["type"] == "cross_subdomain_credential_reuse"), out1
    # Two finds in one evaluate() call escalate (simulated by merging lists)
    merged = list(out1) + list(out2)
    ENGINE._l2_escalate_trust_chain(merged)
    reuse = [f for f in merged if f["type"] == "cross_subdomain_credential_reuse"]
    assert len(reuse) >= 2, merged
    assert all(f["severity"] == "Medium" for f in reuse), reuse


def test_l2_empty_bundle_stays_fail_closed():
    """L2 passes must not crash on empty/None bundle fields."""
    assert ENGINE.evaluate({}) == []
    assert ENGINE.evaluate({"wildcard_probe": None, "subdomains": None}) == []
