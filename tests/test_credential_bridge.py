"""Tests for P1-7 credential bridge (extract_credentials)."""

from vulnclaw.core.credential_bridge import extract_credentials


def test_actuator_env_db_password_extracted():
    finding = {
        "url": "http://target/actuator/env",
        "source_type": "actuator_env",
        "evidence": {"spring.datasource.password": "Sup3rS3cret!"},
    }
    out = extract_credentials([finding])
    assert len(out) == 1
    cred = out[0]
    assert cred["value"] == "Sup3rS3cret!"
    assert cred["kind"] == "password"
    assert cred["source_url"] == "http://target/actuator/env"
    assert cred["source_type"] == "actuator_env"


def test_token_value_extracted():
    finding = {
        "url": "http://target/api/config",
        "source_type": "http_response",
        "evidence": "leaked token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.5f8a",
    }
    out = extract_credentials([finding])
    assert len(out) == 1
    assert out[0]["value"] == "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.5f8a"
    assert out[0]["kind"] == "token"


def test_bearer_authorization_extracted():
    finding = {
        "url": "http://target/",
        "source_type": "http_header",
        "detail": "authorization: Bearer abc.def-ghi_123",
    }
    out = extract_credentials([finding])
    assert len(out) == 1
    assert out[0]["value"] == "abc.def-ghi_123"
    assert out[0]["kind"] == "bearer"


def test_placeholders_not_collected():
    finding = {
        "url": "http://target/",
        "evidence": "password=PLACEHOLDER token=xxx secret=changeme",
    }
    assert extract_credentials([finding]) == []


def test_dedup_by_value():
    findings = [
        {"url": "http://a/", "source_type": "s1", "evidence": "password=S3cretV@lue1"},
        {"url": "http://b/", "source_type": "s2", "detail": "token=S3cretV@lue1"},
    ]
    out = extract_credentials(findings)
    assert len(out) == 1
    assert out[0]["source_url"] == "http://a/"
    assert out[0]["source_type"] == "s1"


def test_empty_list_returns_empty():
    assert extract_credentials([]) == []


def test_non_dict_items_ignored():
    findings = [
        None,
        "plain string finding",
        42,
        ["nested", "list"],
        {"url": "http://x/", "evidence": "passwd=RealPass9"},
    ]
    out = extract_credentials(findings)
    assert len(out) == 1
    assert out[0]["value"] == "RealPass9"
    assert out[0]["kind"] == "password"


def test_access_key_extracted():
    finding = {
        "url": "http://target/",
        "source_type": "js_scan",
        "evidence": "accessKey=AKIAXXXXXXXXXX",
    }
    out = extract_credentials([finding])
    assert len(out) == 1
    assert out[0]["value"] == "AKIAXXXXXXXXXX"
    assert out[0]["kind"] == "access_key"

# ---- P3-tail: register_credentials_to_session_manager（只测纯逻辑分支，不建真实 SessionManager） ----
import base64 as _b64
import json as _json


def _make_jwt(sub: str) -> str:
    header = _b64.urlsafe_b64encode(_json.dumps({"alg": "HS256"}).encode()).decode().rstrip("=")
    payload = _b64.urlsafe_b64encode(_json.dumps({"sub": sub, "role": "low"}).encode()).decode().rstrip("=")
    sig = "c2ln"  # 任意可解码段
    return f"{header}.{payload}.{sig}"


class _FakeMgr:
    def __init__(self):
        self.calls = []

    def add_session(self, role, cookie_dict=None, token_dict=None, **kw):
        self.calls.append({"role": role, "token_dict": token_dict, "domain": kw.get("domain")})


def test_register_token_with_identity_claim():
    from vulnclaw.core.credential_bridge import register_credentials_to_session_manager
    f = {"url": "http://t/", "evidence": "token=" + _make_jwt("alice")}
    mgr = _FakeMgr()
    out = register_credentials_to_session_manager([f], mgr, domain="example.com")
    assert len(out) == 1
    assert out[0].status == "session"
    assert "alice" in out[0].detail
    assert len(mgr.calls) == 1
    assert mgr.calls[0]["role"].startswith("credbridge_")
    assert mgr.calls[0]["domain"] == "example.com"


def test_register_token_without_claim_not_registered():
    from vulnclaw.core.credential_bridge import register_credentials_to_session_manager
    f = {"url": "http://t/", "evidence": "token=opaqueopaquevalue123"}
    mgr = _FakeMgr()
    out = register_credentials_to_session_manager([f], mgr)
    assert len(out) == 1
    assert out[0].status == "skipped"
    assert mgr.calls == []  # fail-closed：无身份声明不凑数


def test_register_dedup_by_subject():
    from vulnclaw.core.credential_bridge import register_credentials_to_session_manager
    # extract_credentials 已按 value 去重 ⇒ 同 token 两条 finding 只产出 1 条凭据
    t = _make_jwt("bob")
    fs = [{"url": "http://a/", "evidence": "token=" + t},
          {"url": "http://b/", "evidence": "token=" + t}]
    mgr = _FakeMgr()
    out = register_credentials_to_session_manager(fs, mgr)
    assert len(out) == 1
    assert out[0].status == "session"
    assert "bob" in out[0].detail
    assert len(mgr.calls) == 1


def test_register_different_subjects_both_registered():
    from vulnclaw.core.credential_bridge import register_credentials_to_session_manager
    fs = [{"url": "http://a/", "evidence": "token=" + _make_jwt("erin")},
          {"url": "http://b/", "evidence": "token=" + _make_jwt("frank")}]
    mgr = _FakeMgr()
    out = register_credentials_to_session_manager(fs, mgr)
    assert len(out) == 2
    assert all(x.status == "session" for x in out)
    assert len(mgr.calls) == 2
    roles = {c["role"] for c in mgr.calls}
    assert len(roles) == 2  # 两个不同主体 → 两个不同 role


def test_register_skips_password_kind():
    from vulnclaw.core.credential_bridge import register_credentials_to_session_manager
    f = {"url": "http://t/", "evidence": "password=S3cret"}
    mgr = _FakeMgr()
    out = register_credentials_to_session_manager([f], mgr)
    assert out[0].status == "skipped"
    assert "重放语义" in out[0].detail
    assert mgr.calls == []


def test_register_add_session_failure_isolated():
    from vulnclaw.core.credential_bridge import register_credentials_to_session_manager

    class _BoomMgr:
        def add_session(self, *a, **kw):
            raise RuntimeError("boom")

    t1, t2 = _make_jwt("carol"), _make_jwt("dave")
    fs = [{"url": "http://a/", "evidence": "token=" + t1},
          {"url": "http://b/", "evidence": "token=" + t2}]
    out = register_credentials_to_session_manager(fs, _BoomMgr())
    assert all(x.status == "skipped" for x in out)
    assert "boom" in out[0].detail
