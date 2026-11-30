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
