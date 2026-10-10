# -*- coding: utf-8 -*-
"""P0: CISA KEV + FIRST EPSS 情报模块单测（``modules/intelligence/kev_epss.py``）。

覆盖：
1. EPSS CSV 解析 —— **必须跳过 ``#`` 注释行**（注释行被当表头 ⇒ 全表 0 条的真实坑）；
2. KEV JSON 解析 —— 按 ``cveID`` 建索引；
3. 降级 —— 网络异常 / ``ScopeGuardError`` / 非 200 ⇒ 返回空、不抛、日志含 ``SKIPPED``；
4. 缓存 —— 第二次调用命中磁盘缓存 / 进程内 memo，**用调用计数断言不重复拉取**；
5. ``lookup()`` 默认值与加载后的查询（同步、只读内存、不抛）；
6. **全程离线**：autouse 夹具把两条下载通道换成炸弹，任何用例误触真实网络即失败。
"""
import gzip
import importlib
import json
import logging

import pytest

from vulnclaw.modules.intelligence import kev_epss

# 抓一份真实实现，便于用例在 autouse 炸弹之上恢复真函数并单独测它
_REAL_DOWNLOAD_TEXT = kev_epss._download_text
_REAL_DOWNLOAD_BYTES = kev_epss._download_bytes

# ------------------------------------------------------------
# 样例：EPSS CSV（第 0 行是实测形态的注释行，逗号后无空格）
# ------------------------------------------------------------
SAMPLE_EPSS_CSV = (
    "#model_version:v2026.06.15,score_date:2026-10-09T12:00:22Z\n"
    "cve,epss,percentile\n"
    "CVE-1999-0001,0.03351,0.88366\n"
    "CVE-2024-3400,0.97326,0.99981\n"
    "cve-2021-44228,0.97500,1.00000\n"   # 小写 ⇒ 索引键需归一化为大写
    "NOT-A-CVE,0.50000,0.50000\n"         # 非 CVE 行 ⇒ 跳过
    "CVE-0000-0001,,\n"                   # 脏行（epss 空缺）⇒ 跳过，不影响其余条目
)

SAMPLE_KEV_JSON = json.dumps({
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.10.08",
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache",
         "vulnerabilityName": "Log4Shell", "dateAdded": "2021-12-10",
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks",
         "vulnerabilityName": "PAN-OS Command Injection", "dateAdded": "2024-04-12"},
        {"cveID": ""},          # 空 CVE 号 ⇒ 不建索引
        "not-a-dict",           # 非 dict 条目 ⇒ 跳过
    ],
}, ensure_ascii=False)


def _mangled_epss_text() -> str:
    """模拟 ``async_get`` 对 ``.csv.gz`` 的真实返回：gzip 字节被 utf-8/errors=ignore 解码。

    实测 2,705,070 字节 → 1,433,022 字符，高位字节丢失 ⇒ 不可能再 re-gzip。
    """
    blob = gzip.compress(SAMPLE_EPSS_CSV.encode("utf-8"))
    return blob.decode("utf-8", errors="ignore")


class _SpyLogger:
    """最小日志替身：记录 (level, message)，供断言 SKIPPED 用（不依赖全局 logging 配置）。"""

    def __init__(self) -> None:
        self.records = []

    def _add(self, level: str, msg: object, *args) -> None:
        text = str(msg)
        if args:
            text = text % args
        self.records.append((level, text))

    def debug(self, msg, *args) -> None:  # noqa: D102
        self._add("debug", msg, *args)

    def info(self, msg, *args) -> None:  # noqa: D102
        self._add("info", msg, *args)

    def warning(self, msg, *args) -> None:  # noqa: D102
        self._add("warning", msg, *args)

    def error(self, msg, *args) -> None:  # noqa: D102
        self._add("error", msg, *args)

    def text(self) -> str:
        return "\n".join(m for _, m in self.records)

    def has_skipped(self) -> bool:
        return any("SKIPPED" in m for _, m in self.records)


class _CountingDownload:
    """可调用桩：记录调用次数 + 返回固定 payload（``None`` 表示模拟失败）。"""

    def __init__(self, payload=None) -> None:
        self.calls = 0
        self.payload = payload

    async def __call__(self, url="", *args, **kwargs):
        self.calls += 1
        return self.payload


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """每个用例：清进程内索引 + 缓存目录指向 tmp_path + 两条下载通道换成炸弹。"""
    kev_epss.reset_state()
    monkeypatch.setattr(kev_epss, "PROJECT_CACHE_DIR", str(tmp_path))

    async def _boom(url, *args, **kwargs):
        raise AssertionError(f"测试不得发真实网络请求: {url}")

    monkeypatch.setattr(kev_epss, "_download_text", _boom)
    monkeypatch.setattr(kev_epss, "_download_bytes", _boom)
    yield
    kev_epss.reset_state()


def _write_cache(tmp_path, name: str, blob: bytes) -> str:
    d = tmp_path / kev_epss.CACHE_SUBDIR
    d.mkdir(parents=True, exist_ok=True)
    path = d / name
    path.write_bytes(blob)
    return str(path)


# ============================================================
# 1. EPSS CSV 解析（注释行必须被跳过）
# ============================================================
class TestParseEpssCsv:

    def test_comment_line_skipped_and_data_parsed(self):
        """实测形态样例：``#model_version...`` 注释行不得被当成表头。"""
        index = kev_epss._parse_epss_csv(SAMPLE_EPSS_CSV)
        assert set(index) == {"CVE-1999-0001", "CVE-2024-3400", "CVE-2021-44228"}, \
            "注释行若未剔除 ⇒ DictReader 把它当表头 ⇒ 这里会是空 dict"
        assert index["CVE-1999-0001"] == {"epss": 0.03351, "percentile": 0.88366}
        assert index["CVE-2024-3400"] == {"epss": 0.97326, "percentile": 0.99981}
        assert index["CVE-2021-44228"]["epss"] == pytest.approx(0.975)

    def test_multiple_comments_and_blank_lines(self):
        """注释行不写死条数：多行注释、空行、注释夹在中间都要被剔除。"""
        text = (
            "#model_version:v2026.06.15,score_date:2026-10-09T12:00:22Z\n"
            "#\n"
            "\n"
            "cve,epss,percentile\n"
            "\n"
            "# mid-file comment (逗号后无空格, Z 结尾)\n"
            "CVE-2024-3400,0.97326,0.99981\n"
        )
        index = kev_epss._parse_epss_csv(text)
        assert index == {"CVE-2024-3400": {"epss": 0.97326, "percentile": 0.99981}}

    def test_c1_comments_only_first(self):
        """只带 1 行注释的真实形态（首行注释 + 表头 + 2 行数据）逐字节复刻。"""
        text = (
            "#model_version:v2026.06.15,score_date:2026-10-09T12:00:22Z\n"
            "cve,epss,percentile\n"
            "CVE-1999-0001,0.03351,0.88366\n"
            "CVE-2021-44228,0.97500,1.00000\n"
        )
        index = kev_epss._parse_epss_csv(text)
        assert len(index) == 2

    def test_empty_and_garbage_return_empty(self, monkeypatch):
        assert kev_epss._parse_epss_csv("") == {}
        assert kev_epss._parse_epss_csv("#only,a,comment\n") == {}
        assert kev_epss._parse_epss_csv("no header at all\n1,2,3\n") == {}
        # 表头存在但字段名不符（cve 缺失）⇒ 显式 SKIPPED + 空（不许静默空转）
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)
        assert kev_epss._parse_epss_csv("cwe,epss,percentile\nCWE-1,0.1,0.2\n") == {}
        assert spy.has_skipped(), spy.text()

    def test_crlf_sample(self):
        """Windows 换行（CSV 常见）也必须解析正常。"""
        text = ("#model_version:v1,score_date:2026-10-09T12:00:22Z\r\n"
                "cve,epss,percentile\r\n"
                "CVE-2024-3400,0.97326,0.99981\r\n")
        assert kev_epss._parse_epss_csv(text) == {
            "CVE-2024-3400": {"epss": 0.97326, "percentile": 0.99981}}

    def test_mangled_gzip_text_is_not_parseable(self):
        """反证：``async_get`` 文本通道对 .csv.gz 的返回**不可能**被解析出数据，
        这正是模块必须转原始字节通道（并在测试里被 mock）的原因。"""
        mangled = _mangled_epss_text()
        assert kev_epss._looks_like_csv(mangled) is False
        assert kev_epss._parse_epss_csv(mangled) == {}

    def test_looks_like_csv_accepts_real_forms(self):
        assert kev_epss._looks_like_csv(SAMPLE_EPSS_CSV) is True
        assert kev_epss._looks_like_csv("cve,epss,percentile\n") is True


# ============================================================
# 2. KEV JSON 解析
# ============================================================
class TestParseKevJson:

    def test_indexed_by_cve_id(self):
        index = kev_epss._parse_kev_json(SAMPLE_KEV_JSON)
        assert set(index) == {"CVE-2021-44228", "CVE-2024-3400"}
        assert index["CVE-2021-44228"]["vendorProject"] == "Apache"
        assert index["CVE-2024-3400"]["vulnerabilityName"] == "PAN-OS Command Injection"
        # 条目原样保留（dateAdded / knownRansomwareCampaignUse 等可被上层直接用）
        assert index["CVE-2021-44228"]["knownRansomwareCampaignUse"] == "Known"

    def test_bad_shapes_return_empty(self):
        assert kev_epss._parse_kev_json("{not json") == {}
        assert kev_epss._parse_kev_json("") == {}
        assert kev_epss._parse_kev_json("[1, 2, 3]") == {}
        assert kev_epss._parse_kev_json('{"vulnerabilities": "oops"}') == {}
        assert kev_epss._parse_kev_json('{"vulnerabilities": []}') == {}


# ============================================================
# 3. 降级：异常 / ScopeGuardError / 非 200 ⇒ 空 + SKIPPED，不抛
# ============================================================
class TestDegradation:

    @staticmethod
    def _restore_real_download_text(monkeypatch):
        """在 autouse 炸弹之上恢复真 ``_download_text``，以真实走 async_get 的 catch-all。"""
        monkeypatch.setattr(kev_epss, "_download_text", _REAL_DOWNLOAD_TEXT)

    @pytest.mark.asyncio
    async def test_kev_scope_guard_error(self, monkeypatch):
        """``allowed_scope`` 非空时 async_get **抛** ScopeGuardError ⇒ 必须兜住。"""
        from vulnclaw.core.http_client import ScopeGuardError

        self._restore_real_download_text(monkeypatch)

        async def _raise(url, *a, **k):
            raise ScopeGuardError(f"E5 越界请求: {url}")

        monkeypatch.setattr("vulnclaw.core.utils.async_get", _raise)
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)

        assert await kev_epss.fetch_kev() == {}
        assert spy.has_skipped(), spy.text()

    @pytest.mark.asyncio
    async def test_epss_scope_guard_error(self, monkeypatch):
        from vulnclaw.core.http_client import ScopeGuardError

        self._restore_real_download_text(monkeypatch)

        async def _raise(url, *a, **k):
            raise ScopeGuardError("E5 越界")

        monkeypatch.setattr("vulnclaw.core.utils.async_get", _raise)
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)

        assert await kev_epss.fetch_epss() == {}
        assert spy.has_skipped(), spy.text()

    @pytest.mark.asyncio
    async def test_generic_exception_degrades(self, monkeypatch):
        self._restore_real_download_text(monkeypatch)

        async def _raise(url, *a, **k):
            raise ConnectionResetError("连接被重置")

        monkeypatch.setattr("vulnclaw.core.utils.async_get", _raise)
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)

        assert await kev_epss.fetch_kev() == {}
        assert await kev_epss.fetch_epss() == {}
        assert spy.has_skipped(), spy.text()

    @pytest.mark.asyncio
    async def test_non_200_degrades(self, monkeypatch):
        self._restore_real_download_text(monkeypatch)

        async def _503(url, *a, **k):
            return 503, "", {}

        monkeypatch.setattr("vulnclaw.core.utils.async_get", _503)
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)

        assert await kev_epss.fetch_kev() == {}
        assert "503" in spy.text() and spy.has_skipped(), spy.text()

    @pytest.mark.asyncio
    async def test_bad_payload_degrades(self, monkeypatch):
        """200 但内容不可解析（KEV 非 JSON / EPSS 非 CSV 且字节通道也挂）⇒ 空 + SKIPPED。"""
        self._restore_real_download_text(monkeypatch)

        async def _garbage(url, *a, **k):
            return 200, "<html>gateway error</html>", {}

        monkeypatch.setattr("vulnclaw.core.utils.async_get", _garbage)
        monkeypatch.setattr(kev_epss, "_download_bytes", _CountingDownload(None))
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)

        assert await kev_epss.fetch_kev() == {}
        assert await kev_epss.fetch_epss() == {}
        assert spy.has_skipped(), spy.text()

    @pytest.mark.asyncio
    async def test_epss_bytes_channel_failure_degrades(self, monkeypatch):
        """文本通道拿到损坏 gzip、字节通道又失败 ⇒ 空，不抛。"""
        monkeypatch.setattr(kev_epss, "_download_text",
                            _CountingDownload(_mangled_epss_text()))
        monkeypatch.setattr(kev_epss, "_download_bytes", _CountingDownload(None))
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)

        assert await kev_epss.fetch_epss() == {}
        assert spy.has_skipped(), spy.text()

    @pytest.mark.asyncio
    async def test_degrade_does_not_write_cache(self, tmp_path, monkeypatch):
        """降级时不得落任何缓存文件（否则下次会拿空数据当"已缓存"）。"""
        monkeypatch.setattr(kev_epss, "_download_text", _CountingDownload(None))

        assert await kev_epss.fetch_kev() == {}
        assert await kev_epss.fetch_epss() == {}
        assert not (tmp_path / kev_epss.CACHE_SUBDIR).exists()

    @pytest.mark.asyncio
    async def test_failed_fetch_memoized_no_retry_storm(self, monkeypatch):
        """失败结果在进程内 memo：同一进程内第二次调用不再重复打网（避免请求风暴）。"""
        counter = _CountingDownload(None)
        monkeypatch.setattr(kev_epss, "_download_text", counter)

        assert await kev_epss.fetch_kev() == {}
        assert await kev_epss.fetch_kev() == {}
        assert counter.calls == 1


# ============================================================
# 4. 缓存：命中缓存不得重复下载（调用计数断言）
# ============================================================
class TestCache:

    @pytest.mark.asyncio
    async def test_kev_disk_cache_no_download(self, tmp_path, monkeypatch):
        """磁盘缓存已在 ⇒ 一次下载都不许发生（换进程也一样）。"""
        path = _write_cache(tmp_path, kev_epss.KEV_CACHE_NAME,
                            SAMPLE_KEV_JSON.encode("utf-8"))
        counter = _CountingDownload("SHOULD-NOT-BE-USED")
        monkeypatch.setattr(kev_epss, "_download_text", counter)

        first = await kev_epss.fetch_kev()
        kev_epss.reset_state()          # 模拟"新进程"
        second = await kev_epss.fetch_kev()

        assert counter.calls == 0, f"命中缓存仍下载了 {counter.calls} 次"
        assert first == second and "CVE-2021-44228" in first
        assert path.endswith(kev_epss.KEV_CACHE_NAME)

    @pytest.mark.asyncio
    async def test_kev_second_call_uses_memo(self, monkeypatch):
        """无磁盘缓存 ⇒ 第一次下载并落盘，第二次命中 memo，不重复拉取。"""
        counter = _CountingDownload(SAMPLE_KEV_JSON)
        monkeypatch.setattr(kev_epss, "_download_text", counter)

        assert "CVE-2024-3400" in await kev_epss.fetch_kev()
        assert "CVE-2024-3400" in await kev_epss.fetch_kev()
        assert counter.calls == 1, "第二次调用必须命中内存/磁盘缓存"

    @pytest.mark.asyncio
    async def test_epss_disk_cache_gz_no_download(self, tmp_path, monkeypatch):
        path = _write_cache(tmp_path, kev_epss.EPSS_CACHE_NAME,
                            gzip.compress(SAMPLE_EPSS_CSV.encode("utf-8")))
        counter = _CountingDownload("SHOULD-NOT-BE-USED")
        monkeypatch.setattr(kev_epss, "_fetch_epss_text", counter)

        index = await kev_epss.fetch_epss()
        kev_epss.reset_state()
        again = await kev_epss.fetch_epss()

        assert counter.calls == 0, f"命中缓存仍下载了 {counter.calls} 次"
        assert index == again
        assert index["CVE-2024-3400"] == {"epss": 0.97326, "percentile": 0.99981}
        assert path.endswith(kev_epss.EPSS_CACHE_NAME)

    @pytest.mark.asyncio
    async def test_epss_writes_gz_cache_after_download(self, tmp_path, monkeypatch):
        """EPSS 下载成功后落盘为 gzip（体积可控），且内容可被再次解析。"""
        monkeypatch.setattr(kev_epss, "_download_text",
                            _CountingDownload(SAMPLE_EPSS_CSV))
        await kev_epss.fetch_epss()

        cache = tmp_path / kev_epss.CACHE_SUBDIR / kev_epss.EPSS_CACHE_NAME
        assert cache.exists(), "缓存必须落在 PROJECT_CACHE_DIR/intel 子目录下"
        blob = cache.read_bytes()
        assert blob[:2] == b"\x1f\x8b", "EPSS 缓存应为 gzip"
        assert "CVE-2024-3400" in gzip.decompress(blob).decode("utf-8")

    @pytest.mark.asyncio
    async def test_kev_corrupt_cache_refetches(self, tmp_path, monkeypatch):
        """缓存损坏 ⇒ 不崩溃、不静默返回空，而是重新拉取。"""
        _write_cache(tmp_path, kev_epss.KEV_CACHE_NAME, b"{corrupt")
        counter = _CountingDownload(SAMPLE_KEV_JSON)
        monkeypatch.setattr(kev_epss, "_download_text", counter)

        index = await kev_epss.fetch_kev()
        assert counter.calls == 1
        assert "CVE-2021-44228" in index

    @pytest.mark.asyncio
    async def test_epss_corrupt_cache_refetches(self, tmp_path, monkeypatch):
        _write_cache(tmp_path, kev_epss.EPSS_CACHE_NAME, b"\x1f\x8bnot-gzip")
        counter = _CountingDownload(SAMPLE_EPSS_CSV)
        monkeypatch.setattr(kev_epss, "_fetch_epss_text", counter)

        index = await kev_epss.fetch_epss()
        assert counter.calls == 1
        assert "CVE-2024-3400" in index

    def test_cache_dir_is_intel_subdir(self, tmp_path):
        """缓存路径必须是 ``_runtime_cache/intel/`` 子目录（根目录散落文件会被归档脚本收走）。"""
        expected = str(tmp_path / kev_epss.CACHE_SUBDIR)
        assert kev_epss.CACHE_SUBDIR == "intel"
        assert kev_epss._intel_dir() == expected
        assert kev_epss._cache_path(kev_epss.KEV_CACHE_NAME).startswith(expected)
        assert kev_epss._cache_path(kev_epss.EPSS_CACHE_NAME).startswith(expected)


# ============================================================
# 5. EPSS gzip 原始字节通道（覆盖 .csv.gz 的真实取数路径）
# ============================================================
class TestEpssGzipChannel:

    @pytest.mark.asyncio
    async def test_mangled_text_falls_back_to_bytes_channel(self, tmp_path, monkeypatch):
        """文本通道拿到损坏 gzip 文本 ⇒ 自动转原始字节通道 + gzip 解压 ⇒ 解析出数据。"""
        monkeypatch.setattr(kev_epss, "_download_text",
                            _CountingDownload(_mangled_epss_text()))
        blobs = _CountingDownload(gzip.compress(SAMPLE_EPSS_CSV.encode("utf-8")))
        monkeypatch.setattr(kev_epss, "_download_bytes", blobs)

        index = await kev_epss.fetch_epss()

        assert blobs.calls == 1
        assert index["CVE-2021-44228"] == {"epss": pytest.approx(0.975),
                                           "percentile": pytest.approx(1.0)}
        # 落盘后再起一轮（新进程）应命中缓存，两条通道都不再被调用
        kev_epss.reset_state()
        text_calls = _CountingDownload(None)
        monkeypatch.setattr(kev_epss, "_download_text", text_calls)
        monkeypatch.setattr(kev_epss, "_download_bytes", _CountingDownload(None))
        assert await kev_epss.fetch_epss() == index
        assert text_calls.calls == 0

    @pytest.mark.asyncio
    async def test_plain_text_channel_used_when_decodable(self, monkeypatch):
        """若镜像/上游改为明文 CSV（或带 Content-Encoding 被自动解压）⇒ 文本通道直接可用。"""
        counter = _CountingDownload(SAMPLE_EPSS_CSV)
        monkeypatch.setattr(kev_epss, "_download_text", counter)
        blobs = _CountingDownload(b"SHOULD-NOT-BE-USED")
        monkeypatch.setattr(kev_epss, "_download_bytes", blobs)

        index = await kev_epss.fetch_epss()
        assert counter.calls == 1 and blobs.calls == 0
        assert "CVE-1999-0001" in index


# ============================================================
# 5b. 原始字节通道的 HTTP 契约（回归：301 不跟随 = 永久静默降级）
# ============================================================
class _FakeResp:

    def __init__(self, status_code, content=b""):
        self.status_code = status_code
        self.content = content


class _FakeClient:
    """记录 client.get 的 kwargs（据此断言 follow_redirects 等必传参数）。"""

    def __init__(self, resp):
        self.resp = resp
        self.kwargs = None

    async def get(self, url, **kwargs):
        self.kwargs = kwargs
        return self.resp


class _FakeManager:

    def __init__(self, client):
        self.client = client

    async def get_client(self, url=None):
        return self.client


class TestBytesChannel:

    @staticmethod
    def _wire(monkeypatch, resp, calls=None):
        """把真 ``_download_bytes`` 接到假 httpx 会话，并记录出站治理钩子调用。"""
        client = _FakeClient(resp)
        monkeypatch.setattr(kev_epss, "_download_bytes", _REAL_DOWNLOAD_BYTES)
        monkeypatch.setattr("vulnclaw.core.http_client.http2_enabled", lambda: True)
        monkeypatch.setattr("vulnclaw.core.http_client.get_http2_manager",
                            lambda: _FakeManager(client))
        # ⚠️ 不能写 `(calls or [])`：空列表为假值 ⇒ 记录会落进一次性列表，断言恒空
        recorder = calls if calls is not None else []
        monkeypatch.setattr("vulnclaw.core.http_client.check_egress",
                            lambda url: recorder.append(("egress", url)))
        monkeypatch.setattr("vulnclaw.core.http_client.check_ssrf",
                            lambda url: recorder.append(("ssrf", url)))
        return client

    @pytest.mark.asyncio
    async def test_follow_redirects_and_identity_encoding(self, monkeypatch):
        """必须显式 follow_redirects（epss.cyentia.com 实测 301）+ Accept-Encoding: identity。"""
        client = self._wire(monkeypatch,
                            _FakeResp(200, gzip.compress(SAMPLE_EPSS_CSV.encode("utf-8"))))
        blob = await kev_epss._download_bytes(kev_epss.EPSS_URL)

        assert blob[:2] == b"\x1f\x8b" and blob == client.resp.content
        assert client.kwargs.get("follow_redirects") is True, \
            "漏了 follow_redirects ⇒ 301 + 空 body ⇒ EPSS 永久静默降级"
        assert client.kwargs.get("headers") == {"Accept-Encoding": "identity"}

    @pytest.mark.asyncio
    async def test_outbound_governance_hooks_applied(self, monkeypatch):
        """出站治理与 _http2_request 对齐：check_egress + check_ssrf 都要走到。"""
        calls = []
        self._wire(monkeypatch, _FakeResp(200, b"x"), calls=calls)
        await kev_epss._download_bytes(kev_epss.EPSS_URL)
        assert [c[0] for c in calls] == ["egress", "ssrf"]

    @pytest.mark.asyncio
    async def test_non_200_returns_none(self, monkeypatch):
        self._wire(monkeypatch, _FakeResp(301))
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)
        assert await kev_epss._download_bytes(kev_epss.EPSS_URL) is None
        assert "301" in spy.text()

    @pytest.mark.asyncio
    async def test_exception_returns_none(self, monkeypatch):
        """ScopeGuardError（allowed_scope 拦重定向落点）等异常 ⇒ None，不抛。"""
        from vulnclaw.core.http_client import ScopeGuardError
        self._wire(monkeypatch, _FakeResp(200, b"x"))
        monkeypatch.setattr("vulnclaw.core.http_client.get_http2_manager",
                            lambda: _FakeManager(_RaisingClient(ScopeGuardError("越界"))))
        spy = _SpyLogger()
        monkeypatch.setattr(kev_epss, "logger", spy)
        assert await kev_epss._download_bytes(kev_epss.EPSS_URL) is None

    @pytest.mark.asyncio
    async def test_oversized_protection(self, monkeypatch):
        """超上限 ⇒ 截断到上限（压缩炸弹/异常响应兜底）。"""
        big = b"a" * (kev_epss._MAX_EPSS_BYTES + 10)
        self._wire(monkeypatch, _FakeResp(200, big))
        blob = await kev_epss._download_bytes(kev_epss.EPSS_URL)
        assert len(blob) == kev_epss._MAX_EPSS_BYTES

    @pytest.mark.asyncio
    async def test_httpx_unavailable_returns_none(self, monkeypatch):
        monkeypatch.setattr(kev_epss, "_download_bytes", _REAL_DOWNLOAD_BYTES)
        monkeypatch.setattr("vulnclaw.core.http_client.http2_enabled", lambda: False)
        assert await kev_epss._download_bytes(kev_epss.EPSS_URL) is None


class _RaisingClient:

    def __init__(self, exc):
        self.exc = exc

    async def get(self, url, **kwargs):
        raise self.exc


# ============================================================
# 6. lookup()：默认值 / 加载后查询 / 不抛
# ============================================================
class TestLookup:

    def test_defaults_when_nothing_loaded(self):
        assert kev_epss.lookup("CVE-2024-3400") == {
            "kev_known_exploited": False, "epss_score": 0.0}

    def test_defaults_for_unknown_and_bad_input(self):
        assert kev_epss.lookup("CVE-0000-99999") == {
            "kev_known_exploited": False, "epss_score": 0.0}
        assert kev_epss.lookup("") == {"kev_known_exploited": False, "epss_score": 0.0}
        assert kev_epss.lookup(None) == {"kev_known_exploited": False, "epss_score": 0.0}

    @pytest.mark.asyncio
    async def test_lookup_after_load(self, tmp_path, monkeypatch):
        _write_cache(tmp_path, kev_epss.KEV_CACHE_NAME, SAMPLE_KEV_JSON.encode("utf-8"))
        _write_cache(tmp_path, kev_epss.EPSS_CACHE_NAME,
                     gzip.compress(SAMPLE_EPSS_CSV.encode("utf-8")))
        await kev_epss.fetch_kev()
        await kev_epss.fetch_epss()

        hit = kev_epss.lookup("cve-2024-3400")     # 大小写不敏感
        assert hit["kev_known_exploited"] is True
        assert hit["epss_score"] == pytest.approx(0.97326)
        assert set(hit) == {"kev_known_exploited", "epss_score"}

        # KEV 未收录但 EPSS 有分 ⇒ 只要分数，不误报 kev
        assert kev_epss.lookup("CVE-1999-0001") == {"kev_known_exploited": False,
                                                    "epss_score": pytest.approx(0.03351)}
        assert kev_epss.lookup("CVE-9999-0001") == {"kev_known_exploited": False,
                                                    "epss_score": 0.0}

    def test_lookup_never_raises_on_dirty_memo(self, monkeypatch):
        """索引里有脏数据（epss 非数值）⇒ 仍给默认 0.0，不抛。"""
        monkeypatch.setattr(kev_epss, "_EPSS_MEMO", {"CVE-2024-3400": {"epss": "oops"}})
        monkeypatch.setattr(kev_epss, "_KEV_MEMO", {"CVE-2024-3400": {"cveID": "CVE-2024-3400"}})
        assert kev_epss.lookup("CVE-2024-3400") == {"kev_known_exploited": True,
                                                    "epss_score": 0.0}


# ============================================================
# 7. import 期零网络（模块契约）
# ============================================================
def test_import_sends_no_request(monkeypatch):
    """重新 import 该模块不得触发任何 HTTP（网络只允许发生在 async 接口内）。"""
    calls = []

    async def _bomb(url, *a, **k):
        calls.append(url)
        raise AssertionError(f"import 阶段不得发请求: {url}")

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _bomb)
    importlib.reload(kev_epss)
    assert calls == []
    kev_epss.reset_state()


def test_logger_is_project_logger():
    """日志走项目既有 logger（复用统一日志/落盘链路，不新建 handler）。"""
    assert isinstance(kev_epss.logger, logging.Logger)
    assert kev_epss.logger.name == "pentest_agent"


# ============================================================
# 8. 接线测试：报告相位必须**真的**把这两个字段回填进 finding
# ============================================================
# 为什么单列：模块"能查"不等于"接线了"。本仓库的头号缺陷族就是
# "写了个模块、没有任何调用点" ⇒ 只测解析/降级**证明不了**能力真的生效。
def test_report_phase_actually_backfills_findings(monkeypatch):
    """`enrich_findings_with_intel` 必须真的把 KEV/EPSS 写进 finding 里。

    删掉 `v["kev_known_exploited"] = ...` / `v["epss_score"] = ...` 任意一行，
    这条必须变红（字段缺失 → KeyError）。
    """
    import asyncio

    from vulnclaw.ai.v100.phases import phases_report as pr

    async def _noop_fetch(*_a, **_k):
        return {}

    # 本文件是离线测试：把"加载索引"与"查询"换成桩，只验**回填**这一段
    monkeypatch.setattr(kev_epss, "fetch_kev", _noop_fetch)
    monkeypatch.setattr(kev_epss, "fetch_epss", _noop_fetch)
    monkeypatch.setattr(
        kev_epss, "lookup",
        lambda cve: {"kev_known_exploited": True, "epss_score": 0.97326},
    )

    findings = [
        {"type": "组件漏洞", "url": "http://t/x", "evidence": "命中 CVE-2021-44228"},
        {"type": "无 CVE 的普通发现"},
    ]
    stats = asyncio.run(pr.enrich_findings_with_intel(findings))

    assert stats["findings_with_cve"] == 1
    assert stats["kev_hits"] == 1
    assert findings[0]["kev_known_exploited"] is True
    assert findings[0]["epss_score"] == pytest.approx(0.97326)
    # 没带 CVE 的 finding 不写这两个字段（缺数据不等于"已确认非在野利用"）
    assert "kev_known_exploited" not in findings[1]
    assert "epss_score" not in findings[1]


def test_report_phase_calls_intel_enrichment_before_sort():
    """源码级接线断言：报告相位必须调用回填，且**在排序之前**（否则置顶不生效）。

    删掉调用那一行、或把它挪到 `ordered = sorted(...)` 之后，这条必须变红。
    """
    import inspect

    from vulnclaw.ai.v100.phases import phases_report as pr

    src = inspect.getsource(pr._generate_report)
    call = "enrich_findings_with_intel(self.findings)"
    assert call in src, "报告相位没有调用 KEV/EPSS 回填 —— 接线被删了"
    assert src.index(call) < src.index("ordered = sorted("), (
        "回填必须在排序之前调用，否则 KEV 命中置顶不生效"
    )
    assert 'pair[1].get("kev_known_exploited")' in src, "KEV 命中没有参与排序键 ⇒ 置顶失效"


def test_intel_enrichment_never_breaks_report(monkeypatch):
    """情报层整段不可用（连 import 都失败）时，回填必须**不抛**、如实记 skipped。"""
    import asyncio

    from vulnclaw.ai.v100.phases import phases_report as pr

    async def _boom(*_a, **_k):
        raise RuntimeError("情报源全灭")

    monkeypatch.setattr(kev_epss, "fetch_kev", _boom)

    findings = [{"type": "x", "evidence": "CVE-2020-0001"}]
    stats = asyncio.run(pr.enrich_findings_with_intel(findings))

    assert stats["skipped"] is True, "情报失败必须如实标注 skipped，不能假装成功"
    assert "kev_known_exploited" not in findings[0], "取数失败时不得写入伪造的情报字段"
