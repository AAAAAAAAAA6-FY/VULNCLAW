# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 19：sqlmap_wrapper 深度链路实扫后半程解析补全的单元测试。

覆盖四件事：
  1. stdout available databases 内联 / 多行两种格式解析；
  2. SQLMap JSON 结果（{"data": [...]} 与 {db: {"tables": ...}}）字段抽取；
  3. JSON 缺失键 / 坏 JSON / 空 dict 的优雅降级（不抛异常、结构完整）；
  4. check_waf 的 WAF 关键词识别与无匹配回退逻辑。

说明：项目 pytest 为 asyncio_mode=strict，异步方法统一用 asyncio.run 驱动，
不依赖 pytest-asyncio。全文件无 emoji（Windows GBK 控制台硬约束）。
"""
import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

from vulnclaw.deepsec.sqlmap_wrapper import SQLMapWrapper


def _client():
    from vulnclaw.deepsec.sqlmap_wrapper import SQLMapAPIClient
    c = SQLMapAPIClient(base_url='http://127.0.0.1:8775', timeout=5, poll_interval=0.0)
    c.delete = AsyncMock(return_value=True)
    return c


def test_run_with_status_no_task():
    """new_task 拿不到 id ⇒ executed=False / reason=no_task（不是"没有注入"）。"""
    c = _client()
    c.new_task = AsyncMock(return_value='')
    data, status = asyncio.run(c.run_with_status('http://t/a?id=1', {}))
    assert data == {} and status == {'executed': False, 'reason': 'no_task'}


def test_run_with_status_start_failed():
    c = _client()
    c.new_task = AsyncMock(return_value='tid')
    c.start_scan = AsyncMock(return_value=False)
    data, status = asyncio.run(c.run_with_status('http://t/a?id=1', {}))
    assert data == {} and status['executed'] is False and status['reason'] == 'start_failed'


def test_run_with_status_timeout():
    """轮询一直 running ⇒ executed=False / reason=timeout（不能当成"跑完没洞"）。"""
    c = _client()
    c.new_task = AsyncMock(return_value='tid')
    c.start_scan = AsyncMock(return_value=True)
    c.scan_status = AsyncMock(return_value={'status': 'running'})
    c.scan_data = AsyncMock(return_value={'data': []})
    data, status = asyncio.run(c.run_with_status('http://t/a?id=1', {}, timeout=0))
    assert data == {} and status['reason'] == 'timeout'


def test_run_with_status_success_and_run_delegates():
    """执行完成 ⇒ executed=True 且 data 原样返回；run() 仍只返回 data（15 处调用点零改动）。"""
    c = _client()
    c.new_task = AsyncMock(return_value='tid')
    c.start_scan = AsyncMock(return_value=True)
    c.scan_status = AsyncMock(return_value={'status': 'terminated'})
    c.scan_data = AsyncMock(return_value={'data': [{'type': 'boolean-based blind'}]})

    data, status = asyncio.run(c.run_with_status('http://t/a?id=1', {}))
    assert status == {'executed': True, 'reason': ''}
    assert data['data'], data

    legacy = asyncio.run(c.run('http://t/a?id=1', {}))
    assert legacy == data, 'run() 必须仍然只返回 data（向后兼容）'


def _make_wrapper() -> SQLMapWrapper:
    """构造封装器实例（不触发任何真实 sqlmap 子进程）。"""
    return SQLMapWrapper(target="http://test.local")


def _write_json(tmp_path, payload) -> str:
    """把 payload 写入临时 JSON 结果文件，返回路径。"""
    p = tmp_path / "result.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    return str(p)


# ============================================================
# 1. available databases 解析（stdout 文本）
# ============================================================
class TestParseDatabases:
    def test_inline_database_list(self):
        w = _make_wrapper()
        out = "available databases [2]: db1, db2\n"
        result = w._parse_results("", out)
        assert result["databases"] == ["db1", "db2"]

    def test_multiline_database_list(self):
        w = _make_wrapper()
        out = (
            "available databases [2]:\n"
            "[*] db1\n"
            "[*] db2\n"
            "[19:00:00] [INFO] fetching tables for database: db1\n"
        )
        result = w._parse_results("", out)
        assert result["databases"] == ["db1", "db2"]

    def test_multiline_mixed_styles_dedup(self):
        w = _make_wrapper()
        out = (
            "available databases [3]:\n"
            "[*] db1\n"
            "[x] db2\n"
            "   db3\n"
            "[*] db1\n"
            "[19:00:00] [INFO] done\n"
        )
        result = w._parse_results("", out)
        assert result["databases"] == ["db1", "db2", "db3"]

    def test_inline_with_trailing_log_line(self):
        w = _make_wrapper()
        out = (
            "[19:00:00] [INFO] testing connection\n"
            "available databases [2]: db1, db2\n"
            "[19:00:01] [INFO] fetching tables\n"
        )
        result = w._parse_results("", out)
        assert result["databases"] == ["db1", "db2"]


# ============================================================
# 2. SQLMap JSON 结果解析
# ============================================================
class TestParseJson:
    def test_data_list_structure(self, tmp_path):
        payload = {
            "data": [
                {
                    "url": "http://x/?id=1",
                    "value": {
                        "banner": "MySQL 5.7.40",
                        "current_db": "testdb",
                        "current_user": "root@localhost",
                        "databases": ["information_schema", "testdb"],
                        "tables": {"testdb": ["users", "orders"]},
                        "columns": {"testdb.users": ["id", "name"]},
                        "dump": {"testdb.users": [["1", "a"], ["2", "b"]]},
                    },
                }
            ]
        }
        w = _make_wrapper()
        result = w._parse_results(_write_json(tmp_path, payload), "")
        assert result["banner"] == "MySQL 5.7.40"
        assert result["current_db"] == "testdb"
        assert result["current_user"] == "root@localhost"
        assert result["databases"] == ["information_schema", "testdb"]
        assert result["tables"] == {"testdb": ["users", "orders"]}
        assert result["columns"] == {"testdb.users": ["id", "name"]}
        assert result["dump"] == {"testdb.users": [["1", "a"], ["2", "b"]]}
        assert "raw" in result and result["raw"] == payload

    def test_value_aliases_db_user(self, tmp_path):
        payload = {
            "data": [{"value": {"db": "mydb", "user": "app", "banner": "PostgreSQL 14"}}]
        }
        w = _make_wrapper()
        result = w._parse_results(_write_json(tmp_path, payload), "")
        assert result["current_db"] == "mydb"
        assert result["current_user"] == "app"

    def test_dump_entries_sampling_first_five(self, tmp_path):
        payload = {
            "data": [
                {"value": {"entries": [[f"row{i}"] for i in range(8)]}}
            ]
        }
        w = _make_wrapper()
        result = w._parse_results(_write_json(tmp_path, payload), "")
        assert result["dump"] == [[f"row{i}"] for i in range(5)]

    def test_db_map_structure(self, tmp_path):
        payload = {
            "mydb": {
                "tables": {
                    "users": {
                        "entries": [
                            ["a", "1"], ["b", "2"], ["c", "3"],
                            ["d", "4"], ["e", "5"], ["f", "6"],
                        ]
                    }
                }
            }
        }
        w = _make_wrapper()
        result = w._parse_results(_write_json(tmp_path, payload), "")
        assert result["databases"] == ["mydb"]
        assert "users" in result["tables"]
        assert result["dump"] == {
            "users": [["a", "1"], ["b", "2"], ["c", "3"], ["d", "4"], ["e", "5"]]
        }

    def test_json_merges_with_stdout_databases(self, tmp_path):
        payload = {"data": [{"value": {"databases": ["db1", "db3"]}}]}
        w = _make_wrapper()
        out = "available databases [2]:\n[*] db1\n[*] db2\n"
        result = w._parse_results(_write_json(tmp_path, payload), out)
        # stdout 解析在前，JSON 补充去重
        assert result["databases"] == ["db1", "db2", "db3"]


# ============================================================
# 3. 优雅降级：坏 JSON / 空 dict / 缺失键
# ============================================================
class TestJsonGracefulDegrade:
    def test_bad_json_no_raise(self, tmp_path):
        p = tmp_path / "result.json"
        p.write_text("{not valid json", encoding="utf-8")
        w = _make_wrapper()
        result = w._parse_results(str(p), "")
        assert result["banner"] == ""
        assert result["current_db"] == ""
        assert result["current_user"] == ""
        assert result["databases"] == []
        assert result["tables"] == {}
        assert result["columns"] == {}
        assert result["dump"] == {}

    def test_empty_dict_json(self, tmp_path):
        w = _make_wrapper()
        result = w._parse_results(_write_json(tmp_path, {}), "")
        assert result["banner"] == ""
        assert result["current_db"] == ""
        assert result["databases"] == []
        assert result["tables"] == {}
        assert result["columns"] == {}
        assert result["dump"] == {}

    def test_missing_value_keys(self, tmp_path):
        payload = {"data": [{"value": {"banner": "x"}}]}
        w = _make_wrapper()
        result = w._parse_results(_write_json(tmp_path, payload), "")
        assert result["banner"] == "x"
        assert result["current_db"] == ""
        assert result["current_user"] == ""
        assert result["databases"] == []
        assert result["tables"] == {}
        assert result["columns"] == {}
        assert result["dump"] == {}

    def test_malformed_value_not_dict(self, tmp_path):
        payload = {"data": [{"value": "oops"}]}
        w = _make_wrapper()
        result = w._parse_results(_write_json(tmp_path, payload), "")
        assert result["banner"] == ""
        assert result["databases"] == []

    def test_missing_output_file(self, tmp_path):
        w = _make_wrapper()
        result = w._parse_results(str(tmp_path / "nonexistent.json"), "")
        assert result["banner"] == ""
        assert result["databases"] == []


# ============================================================
# 4. check_waf 关键词识别与回退
# ============================================================
class TestCheckWaf:
    def _run(self, output_text: str) -> dict:
        """mock 掉 sqlmap 子进程，返回 check_waf 的结果字典。"""

        async def _scenario():
            proc = MagicMock()
            proc.communicate = AsyncMock(
                return_value=(output_text.encode("utf-8", "replace"), b"")
            )
            proc.returncode = 0
            with patch(
                "vulnclaw.deepsec.sqlmap_wrapper.asyncio.create_subprocess_exec",
                new=AsyncMock(return_value=proc),
            ):
                w = _make_wrapper()
                return await w.check_waf("http://test.local")

        return asyncio.run(_scenario())

    def test_cloudflare_keyword(self):
        result = self._run("The site is behind Cloudflare (Cloudflare) WAF\n")
        assert result["has_waf"] is True
        assert result["waf_type"] == "cloudflare"

    def test_baota_keyword(self):
        result = self._run("detected 宝塔 WAF protection enabled\n")
        assert result["has_waf"] is True
        assert result["waf_type"] == "baota"

    def test_fallback_to_first_waf_line(self):
        result = self._run("Custom WAF detected\n[INFO] something else\n")
        assert result["has_waf"] is True
        assert result["waf_type"] == "Custom WAF detected"

    def test_no_waf_keyword_no_waf_line(self):
        # 有关键词前身文本但不含 "WAF"，保持回退为空串（has_waf 判定不因关键词而放宽）
        result = self._run("site responds normally, no protection\n")
        assert result["has_waf"] is False
        assert result["waf_type"] == ""

    def test_exception_path(self):
        async def _scenario():
            with patch(
                "vulnclaw.deepsec.sqlmap_wrapper.asyncio.create_subprocess_exec",
                new=AsyncMock(side_effect=OSError("no sqlmap")),
            ):
                w = _make_wrapper()
                return await w.check_waf("http://test.local")

        result = asyncio.run(_scenario())
        assert result["has_waf"] is False
        assert result["waf_type"] == ""
        assert result["error"] == "check failed"


# ============================================================
# 2026-11-22：sqlmap logs 表取回（肯定式"干净"结论的唯一载体）
#   · data 表只有 TECHNIQUES 结构化命中行；"does not seem to be injectable"
#     / "all tested parameters do not appear to be injectable." 只在 logs 表。
#   · run_with_status 的 finally 会 delete(taskid) ⇒ 必须在删之前取 logs。
# ============================================================


class _FakeResp:
    """最小 aiohttp 响应替身（只需 json() 与 async with 协议）。"""

    def __init__(self, payload):
        self._payload = payload

    async def json(self, content_type=None):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    def __init__(self, payload):
        self.payload = payload
        self.urls = []

    def get(self, url, timeout=None):
        self.urls.append(url)
        return _FakeResp(self.payload)


def test_scan_log_returns_log_messages():
    c = _client()
    session = _FakeSession({"success": True, "log": [
        {"time": "10:00:00", "level": "WARNING",
         "message": "parameter 'id' does not seem to be injectable"}]})
    c._session = AsyncMock(return_value=session)
    logs = asyncio.run(c.scan_log("tid"))
    assert logs == ["parameter 'id' does not seem to be injectable"]
    assert session.urls == ["http://127.0.0.1:8775/scan/tid/log"]


def test_scan_log_invalid_task_returns_empty_list():
    """taskid 不存在 ⇒ sqlmap 返回 success=False ⇒ 取不到日志（不是崩溃）。"""
    c = _client()
    c._session = AsyncMock(return_value=_FakeSession(
        {"success": False, "message": "Invalid task ID"}))
    assert asyncio.run(c.scan_log("nope")) == []


def test_scan_log_transport_error_returns_empty_list():
    c = _client()

    async def _boom():
        raise RuntimeError("api down")

    c._session = _boom
    assert asyncio.run(c.scan_log("tid")) == []


def test_run_with_status_attaches_logs_before_delete():
    """logs 必须在 delete(taskid) **之前**取（取不到就永远丢）。"""
    c = _client()
    c.new_task = AsyncMock(return_value='tid')
    c.start_scan = AsyncMock(return_value=True)
    c.scan_status = AsyncMock(return_value={'status': 'terminated'})
    c.scan_data = AsyncMock(return_value={'data': []})
    order = []
    c.scan_log = AsyncMock(side_effect=lambda tid: order.append('log') or
                           ["all tested parameters do not appear to be injectable."])
    c.delete = AsyncMock(side_effect=lambda tid: order.append('delete') or True)

    data, status = asyncio.run(c.run_with_status('http://t/a?id=1', {}))
    assert status == {'executed': True, 'reason': ''}
    assert data['_logs'] == ["all tested parameters do not appear to be injectable."]
    assert order == ['log', 'delete'], order


def test_run_with_status_without_logs_keeps_data_shape():
    """取不到日志时 data 形状不变（不塞空的 _logs，避免污染下游解析）。"""
    c = _client()
    c.new_task = AsyncMock(return_value='tid')
    c.start_scan = AsyncMock(return_value=True)
    c.scan_status = AsyncMock(return_value={'status': 'terminated'})
    c.scan_data = AsyncMock(return_value={'data': [{'type': 1}]})
    c.scan_log = AsyncMock(return_value=[])

    data, status = asyncio.run(c.run_with_status('http://t/a?id=1', {}))
    assert status == {'executed': True, 'reason': ''}
    assert '_logs' not in data
    assert data['data']

# R140: confirm 判据 V2 守卫——旧裸子串判据把 sqlmap 否定式结论当确认（R138 误报族根因）。
class TestSqlmapConfirmJudgementV2:
    """_line_confirms_injection 行级肯定式判据面（含 5 类扩展注入否定式）。"""

    def test_negative_error_tail_not_confirmed(self):
        from vulnclaw.deepsec.sqlmap_wrapper import _line_confirms_injection
        assert _line_confirms_injection(
            "[ERROR] all tested parameters do not appear to be injectable. Try to increase"
        ) is False

    def test_extension_negative_not_confirmed(self):
        from vulnclaw.deepsec.sqlmap_wrapper import _line_confirms_injection
        for tech in ("XPath", "HQL", "LDAP", "NoSQL", "SSTI"):
            line = "[WARNING] no parameter appears to be injectable via %s injection (5 tested)" % tech
            assert _line_confirms_injection(line) is False, tech

    def test_does_not_seem_not_confirmed(self):
        from vulnclaw.deepsec.sqlmap_wrapper import _line_confirms_injection
        assert _line_confirms_injection("[WARNING] GET parameter 'q' does not seem to be injectable") is False

    def test_might_not_be_injectable_not_confirmed(self):
        from vulnclaw.deepsec.sqlmap_wrapper import _line_confirms_injection
        assert _line_confirms_injection(
            "[WARNING] heuristic (basic) test shows that GET parameter 'q' might not be injectable"
        ) is False

    def test_positive_vulnerable_confirmed(self):
        from vulnclaw.deepsec.sqlmap_wrapper import _line_confirms_injection
        assert _line_confirms_injection("[INFO] GET parameter 'q' is vulnerable. Do you want to keep testing") is True

    def test_positive_injectable_confirmed(self):
        from vulnclaw.deepsec.sqlmap_wrapper import _line_confirms_injection
        assert _line_confirms_injection("[INFO] GET parameter 'q' is injectable") is True

    def test_injection_point_summary_confirmed(self):
        from vulnclaw.deepsec.sqlmap_wrapper import _line_confirms_injection
        assert _line_confirms_injection(
            "sqlmap identified the following injection point(s) with 1 HTTP(s) request(s)"
        ) is True

    def test_confirm_still_a_method(self):
        """类结构守卫: confirm 必须是 SQLMapWrapper 方法（R140 插函数曾终止类定义）。"""
        import inspect
        from vulnclaw.deepsec.sqlmap_wrapper import SQLMapWrapper
        assert inspect.isfunction(SQLMapWrapper.confirm)
        assert "self" in inspect.signature(SQLMapWrapper.confirm).parameters
