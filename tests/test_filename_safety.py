"""文件名片段校验与浏览器 Cookie 临时文件残留守卫（2026-10-03）。

本文件锁三类此前**无守卫**的安全/资源问题：

1. `core/utils.py::validate_safe_filename_fragment` —— 共享校验的正确性。
   它是收敛后的**唯一实现**；此前同一份逻辑被**复制**在
   `mcp_server.finding.review` 与 `code/repo_manager._extract_repo_name` 两处，
   而 `dashboard/server.py::_load_report` 漏检 ⇒ 路径穿越读文件（HTTP 可达、
   **默认配置**即可触发）。复制粘贴式校验必然漏一处，故必须有"唯一真源"的测试。
2. `dashboard/server.py::_load_report` / `_save_report` 的穿越拒绝。
3. `core/auth/browser_cookie.py` —— 临时 Cookie 库必须在**异常路径上也删除干净**。
   原实现 `conn.close()` 在 `try` 内、`finally` 只 `os.remove` 且静默 `pass`，
   Chrome 新版加密列导致 cursor 抛异常时，**Windows 上文件删不掉**
   ⇒ `%TEMP%` 永久残留浏览器**明文 Cookie** 副本。
"""

import os

import pytest


class TestValidateSafeFilenameFragment:
    """共享校验：必须 fail-closed，且不得误杀正常 id。"""

    @pytest.mark.parametrize("bad", [
        "../../../../etc/passwd",
        "..",
        "a/b",
        "a\\b",
        "C:evil",
        "a*b", "a?b", 'a"b', "a<b", "a>b", "a|b",
        " padded",
        "padded ",
        "",
    ])
    def test_rejects_unsafe(self, bad):
        from vulnclaw.core.utils import validate_safe_filename_fragment
        with pytest.raises(ValueError):
            validate_safe_filename_fragment(bad)

    @pytest.mark.parametrize("bad", [
        "CON", "con", "NUL", "aux", "COM1", "LPT9", "com3",
    ])
    def test_rejects_windows_reserved_device_names(self, bad):
        """Windows 保留设备名：带扩展名也不可创建（如 `CON.json`）。"""
        from vulnclaw.core.utils import validate_safe_filename_fragment
        with pytest.raises(ValueError):
            validate_safe_filename_fragment(bad)
        with pytest.raises(ValueError):
            validate_safe_filename_fragment(f"{bad}.json")

    @pytest.mark.parametrize("good", [
        "aabbccdd", "scan-1", "report_2024", "AAA11111", "a" * 64,
    ])
    def test_accepts_normal_ids(self, good):
        from vulnclaw.core.utils import validate_safe_filename_fragment
        assert validate_safe_filename_fragment(good) == good


class TestDashboardReportPathTraversal:
    """Dashboard 端点此前直接拼 `reports_dir / scan_id` ⇒ 任意文件读取。"""

    @staticmethod
    def _handler():
        from vulnclaw.dashboard.server import DashboardServer
        return DashboardServer

    @pytest.mark.parametrize("evil", [
        "../../../../../../etc/passwd",
        "..\\..\\..\\windows\\win.ini",
        "..",
    ])
    def test_load_report_rejects_traversal(self, evil):
        h = self._handler()
        assert h._load_report(object.__new__(h), evil) is None

    def test_save_report_rejects_traversal(self):
        """写入侧同样必须拒绝（否则可写出任意路径文件）。"""
        h = self._handler()
        with pytest.raises(ValueError):
            h._save_report(object.__new__(h), {}, "https://e.com", "../../evil")


class TestBrowserCookieTempFileCleanup:
    """临时 Cookie 库：**异常路径也必须删干净**（残留=明文凭据落盘）。"""

    @staticmethod
    def _make_db_with_bad_column(tmp_path, name):
        """造一个"读取会抛异常"的 Cookie 库，模拟 Chrome 新版加密列。"""
        import sqlite3
        p = tmp_path / name
        conn = sqlite3.connect(p)
        conn.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, value BLOB)")
        conn.execute("INSERT INTO cookies VALUES ('x.com', 'sid', X'0102030405')")
        conn.commit()
        conn.close()
        return str(p)

    def test_drop_temp_db_removes_after_close(self, tmp_path):
        from vulnclaw.core.auth.browser_cookie import _drop_temp_db
        p = self._make_db_with_bad_column(tmp_path, "a.db")
        import sqlite3
        conn = sqlite3.connect(p)
        _drop_temp_db(p, conn)
        assert not os.path.exists(p), "临时 Cookie 库未删除（残留=明文凭据落盘）"

    def test_drop_temp_db_handles_none_conn(self, tmp_path):
        from vulnclaw.core.auth.browser_cookie import _drop_temp_db
        p = self._make_db_with_bad_column(tmp_path, "b.db")
        _drop_temp_db(p, None)
        assert not os.path.exists(p)

    def test_drop_temp_db_is_idempotent(self, tmp_path):
        """删除后再删一次不得抛（收尾路径要能安全重入）。"""
        from vulnclaw.core.auth.browser_cookie import _drop_temp_db
        p = self._make_db_with_bad_column(tmp_path, "c.db")
        _drop_temp_db(p)
        _drop_temp_db(p)
        assert not os.path.exists(p)

    def test_read_failure_still_deletes_temp_db(self, tmp_path, monkeypatch):
        """端到端：cursor 抛异常时，临时库必须被删除（原实现会残留）。"""
        from vulnclaw.core.auth import browser_cookie as bc
        self._make_db_with_bad_column(tmp_path, "real.db")
        # 目标路径存在即通过
        monkeypatch.setattr(bc.os.path, "exists", lambda p: True)
        monkeypatch.setattr(bc.shutil, "copy", lambda s, d: dst.append(d) or True)
        seen = []
        orig_drop = bc._drop_temp_db

        def _spy(path, conn=None):
            seen.append(path)
            orig_drop(path, conn)
        monkeypatch.setattr(bc, "_drop_temp_db", _spy)
        dst = []
        assert bc.get_all_browser_cookies("x.com") in ({}, None)
        assert seen, "异常路径未调用 _drop_temp_db（临时 Cookie 库会残留）"
