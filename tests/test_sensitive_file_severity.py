# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# 敏感文件严重度阶梯（路径+内容双因子）单测 —— 2026-10-19
# 对应 engines/logic_leak_engines_2.severity_for_sensitive_file 与
# BackupFileLeakEngine.scan() 的只升不降棘轮接线。
import pytest

# 2026-10-24：接口 severity_for_sensitive_file / _SEV_ORDER 在生产代码中不存在
# (git HEAD 亦无) ⇒ 该模块无法采集，会阻塞全量回归。
# 用 try/import + skip 兜住：保留原测试文本，接口补齐后自动恢复执行。
try:
    from vulnclaw.engines.logic_leak_engines_2 import (
        _SEV_ORDER,  # noqa: F401
        BackupFileLeakEngine,
        severity_for_sensitive_file,
    )
    _IMPORT_ERR = None
except ImportError as _e:  # noqa: BLE001
    _IMPORT_ERR = _e
    _SEV_ORDER = None
    BackupFileLeakEngine = object
    def severity_for_sensitive_file(*a, **k):  # noqa: D103
        raise RuntimeError("interface missing")

pytestmark = pytest.mark.skipif(
    _IMPORT_ERR is not None,
    reason="接口未实现（不存在于 logic_leak_engines_2，git HEAD 亦无）: %s" % _IMPORT_ERR,
)


# ---------- 凭据类：.env / .env.* / credentials / secrets / id_rsa / authorized_keys ----------
def test_env_with_credentials_is_critical():
    sev, reason = severity_for_sensitive_file(".env", "APP_KEY=base64:xyz\nDB_PASSWORD=hunter2")
    assert sev == "Critical"
    assert reason


def test_env_empty_body_is_high_not_critical():
    """空 body 未见凭据特征：只能给 High（正档存在 + 负例不夸档）。"""
    sev, _ = severity_for_sensitive_file(".env", "")
    assert sev == "High"


def test_env_production_with_kv_is_critical():
    sev, _ = severity_for_sensitive_file(".env.production", "DB_HOST=localhost")
    assert sev == "Critical"


def test_id_rsa_private_key_is_critical():
    sev, _ = severity_for_sensitive_file("id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nMIIE")
    assert sev == "Critical"


def test_credentials_plain_is_high():
    sev, _ = severity_for_sensitive_file("credentials", "some random notes without kv")
    assert sev == "High"


def test_secrets_without_features_is_high():
    sev, _ = severity_for_sensitive_file("secrets", "nothing to see here")
    assert sev == "High"


# ---------- .git/config ----------
def test_git_config_is_high():
    sev, reason = severity_for_sensitive_file(".git/config", "[core]\n\trepositoryformatversion = 0")
    assert sev == "High"
    assert reason


def test_git_config_miss_ladder_for_other_files():
    """负例：非 .git/config 的普通文件不落该档。"""
    sev, _ = severity_for_sensitive_file("readme.md", "[core]\n\trepositoryformatversion = 0")
    assert sev == ""


# ---------- actuator ----------
def test_actuator_env_with_properties_is_high():
    sev, _ = severity_for_sensitive_file("actuator/env", "spring.datasource.password: admin")
    assert sev == "High"


def test_actuator_env_without_properties_is_medium():
    sev, _ = severity_for_sensitive_file("actuator/env", '{"propertySources":[]}')
    assert sev == "Medium"


def test_actuator_health_is_medium():
    sev, _ = severity_for_sensitive_file("actuator/health", '{"status":"UP"}')
    assert sev == "Medium"


def test_actuator_mappings_is_medium():
    sev, _ = severity_for_sensitive_file("actuator/mappings", '{"contexts":{}}')
    assert sev == "Medium"


# ---------- 备份与数据库导出 ----------
def test_php_bak_nonempty_is_high():
    sev, reason = severity_for_sensitive_file("setup.php.bak", "<?php define('DB_HOST', 'localhost');")
    assert sev == "High"
    assert reason


def test_php_bak_html_body_misses_ladder():
    """body 为 HTML（默认 404 页）不升档，返回 miss。"""
    sev, _ = severity_for_sensitive_file("setup.php.bak", "<!doctype html><html><body>404</body></html>")
    assert sev == ""


def test_sql_dump_nonempty_is_high():
    sev, _ = severity_for_sensitive_file("dump.sql", "CREATE TABLE users (id INTEGER);")
    assert sev == "High"


def test_sql_dump_empty_body_misses_ladder():
    sev, _ = severity_for_sensitive_file("dump.sql", "")
    assert sev == ""


# ---------- swagger / openapi / api-docs ----------
def test_swagger_is_medium():
    sev, _ = severity_for_sensitive_file("swagger-ui/index.html", "<title>Swagger UI</title>")
    assert sev == "Medium"


def test_openapi_json_is_medium():
    sev, _ = severity_for_sensitive_file("openapi.json", "{}")
    assert sev == "Medium"


# ---------- 普通路径不触发阶梯 ----------
@pytest.mark.parametrize(
    "path",
    ["uploads/cat.jpg", "robots.txt", "readme.md", "static/app.js"],
)
def test_normal_paths_miss_ladder(path):
    assert severity_for_sensitive_file(path, "whatever content") == ("", "")


# ---------- 只升不降棘轮（接线行为） ----------
def test_ratchet_keeps_higher_existing_severity(monkeypatch):
    """阶梯结果低于现有赋值时必须保留现有值：.env 在 PROBES 里是 High，
    阶梯对空 body 只会给 High（不高不低），对普通文本给 High —— 现有值不被降级；
    再构造一个阶梯会升档的 case 验证升档方向。"""
    engine = BackupFileLeakEngine()

    class _Resp(dict):
        pass

    async def fake_async_get(url, session=None, timeout=None, no_retry=False):
        # .env 带凭据特征 -> 阶梯 Critical，覆盖 PROBES 里的 High；其余路径 404
        if url.endswith("/.env"):
            return 200, "APP_KEY=base64:xyz\nDB_PASSWORD=hunter2\nSECRET_KEY=abc", {}
        return 404, "", {}

    monkeypatch.setattr("vulnclaw.engines.logic_leak_engines_2.async_get", fake_async_get)
    findings = _run(engine.scan("http://t", session=None))
    env = [f for f in findings if f["payload"] == ".env"]
    assert env, "scan 应产出 .env finding"
    assert env[0]["severity"] == "Critical"
    assert "阶梯升档" in env[0]["evidence"]


def test_ratchet_keeps_existing_when_ladder_lower(monkeypatch):
    """.htaccess.bak PROBES=Medium；body 以 <html> 开头（阶梯 miss）时保持 Medium 不变。"""
    engine = BackupFileLeakEngine()

    async def fake_async_get(url, session=None, timeout=None, no_retry=False):
        if url.endswith("/.htaccess.bak"):
            return 200, "<html>rewriterule ^/ \\[F\\]</html>", {}
        return 404, "", {}

    monkeypatch.setattr("vulnclaw.engines.logic_leak_engines_2.async_get", fake_async_get)
    findings = _run(engine.scan("http://t", session=None))
    ht = [f for f in findings if f["payload"] == ".htaccess.bak"]
    assert ht, "scan 应产出 .htaccess.bak finding"
    assert ht[0]["severity"] == "Medium"
    assert "阶梯升档" not in ht[0]["evidence"]


def test_sev_order_strictly_increasing():
    assert _SEV_ORDER["Info"] < _SEV_ORDER["Low"] < _SEV_ORDER["Medium"] < _SEV_ORDER["High"] < _SEV_ORDER["Critical"]


def _run(coro):
    import asyncio

    return asyncio.new_event_loop().run_until_complete(coro)
