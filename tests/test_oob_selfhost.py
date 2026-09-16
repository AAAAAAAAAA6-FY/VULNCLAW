# -*- coding: utf-8 -*-
"""自托管 OOB 服务器测试（2026-09-17）。

背景
----
查证结论（2026-09-17）：`OOBChannel` 早已具备"多协议回调构造"能力
（`_OOB_PROTOCOLS` = ldap/rmi/smb/smtp/dns/http/https，`protocol_callback`/`protocol_probes`），
且**本地监听器 `LocalOOBListener`（HTTP）与 `LocalLDAPListener`（LDAP/TCP）早已存在**
（`core/oob_channel.py:146` / `:191`）。

但这两者此前只由 `enable_local_oob()` 在"目标为本机/私网"时启用，
**没有任何测试真实起过监听器、打过真实回调** —— 也就是说"HTTP/LDAP 型外带"
在生产链路上一直未被实测验证。

本测试补齐这一环：**真实起监听器（不 mock）、真实发 HTTP/TCP 回调**，
验证 ① 命中落盘 ② **防串台**（别的 token 不得算作本 token 的回调）。

为什么必须真实回连而不是 mock
--------------------------
LDAP 型回调的判据就是"**目标真的回连了本机端口并携带 token**"（低误报铁律）。
用 mock 去断言这个，等于把被测对象替换成假设，测不出任何东西。
"""
import pathlib
import socket
import time
import urllib.request

from vulnclaw.core.oob_channel import LocalLDAPListener, LocalOOBListener

#: 回调后等待监听器子线程落盘的宽限（本地回环，0.4s 足够；过短会 flaky）
_SETTLE = 0.4


def _read_hits(hits: str) -> str:
    p = pathlib.Path(hits)
    return p.read_text(encoding="utf-8") if p.exists() else ""


def _http_get(url: str, timeout: float = 5.0) -> None:
    try:
        urllib.request.urlopen(url, timeout=timeout).read()
    except Exception:  # noqa: BLE001 - 监听器只关心"连接到达"，响应内容无关
        pass


class TestLocalHTTPListener:
    """HTTP 型自托管回调（SSRF / 命令注入的 http:// 外带）。"""

    def test_real_http_callback_is_recorded(self, tmp_path):
        hits = str(tmp_path / "hits.txt")
        lis = LocalOOBListener(hits)
        port = lis.start()
        try:
            assert port > 0, "监听器应返回真实端口（0 = 随机端口绑定失败）"
            token = "vselfhttp7777"
            _http_get(f"http://127.0.0.1:{port}/cb/{token}")
            time.sleep(_SETTLE)
            assert token in _read_hits(hits), "HTTP 回调未落到 hits 文件 —— 自托管 HTTP 外带不可用"
        finally:
            lis.stop()

    def test_other_token_is_not_confused(self, tmp_path):
        """**防串台**：只有本 token 出现在记录中，别的 token 不得混入。

        这是"把别人的回调当自己的证据"的直接防线（多目标/多实例共享 hits 文件场景）。
        """
        hits = str(tmp_path / "hits.txt")
        lis = LocalOOBListener(hits)
        port = lis.start()
        try:
            mine, other = "vmine1234", "vother9999"
            _http_get(f"http://127.0.0.1:{port}/x/{mine}")
            time.sleep(_SETTLE)
            content = _read_hits(hits)
            assert mine in content
            assert other not in content, "未请求过的 token 不应出现在记录里"
        finally:
            lis.stop()

    def test_multiple_callbacks_all_recorded(self, tmp_path):
        """多次回连都要留证（真实利用里同一 token 可能被回连多次）。"""
        hits = str(tmp_path / "hits.txt")
        lis = LocalOOBListener(hits)
        port = lis.start()
        try:
            token = "vmulti5555"
            for _ in range(3):
                _http_get(f"http://127.0.0.1:{port}/a/{token}")
            time.sleep(_SETTLE)
            assert _read_hits(hits).count(token) >= 3
        finally:
            lis.stop()

    def test_stop_is_clean_and_idempotent(self, tmp_path):
        """stop 必须可重复调用且不抛（防止测试收尾把整套跑挂）。"""
        lis = LocalOOBListener(str(tmp_path / "h.txt"))
        lis.start()
        lis.stop()
        lis.stop()  # 幂等


class TestLocalLDAPListener:
    """LDAP/TCP 型自托管回调（Log4Shell / Fastjson 的 jndi:ldap:// 外带）。"""

    def test_real_tcp_callback_is_recorded(self, tmp_path):
        hits = str(tmp_path / "h.txt")
        lis = LocalLDAPListener(hits)
        port = lis.start()
        try:
            assert port > 0
            token = "vldaptoken888"
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                # 模拟 JNDI 回连：先匿名 bind 前缀，再带 token 的 search。
                # 监听器刻意"累积读取 1.5s"——只读首包会漏掉 token（真实 JNDI 时序如此）。
                s.sendall(b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00")
                time.sleep(0.1)
                s.sendall(token.encode())
            finally:
                try:
                    s.close()
                except OSError:
                    pass
            time.sleep(_SETTLE + 0.8)
            content = _read_hits(hits)
            assert "ldap " in content, "LDAP 回调未记录（前缀缺失）"
            assert token in content, "LDAP 回连携带的 token 未落到 hits —— 自托管 LDAP 外带不可用"
        finally:
            lis.stop()

    def test_other_token_not_attributed(self, tmp_path):
        """无 token 的裸连接也会记录（连接事实），但**不得**包含别的 token。"""
        hits = str(tmp_path / "h.txt")
        lis = LocalLDAPListener(hits)
        port = lis.start()
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                s.sendall(b"\x30\x0c\x02\x01\x01")
            finally:
                try:
                    s.close()
                except OSError:
                    pass
            time.sleep(_SETTLE + 0.8)
            assert "vsomeothertoken" not in _read_hits(hits)
        finally:
            lis.stop()

    def test_stop_is_clean_and_idempotent(self, tmp_path):
        lis = LocalLDAPListener(str(tmp_path / "h.txt"))
        lis.start()
        lis.stop()
        lis.stop()


class TestSelfhostProviderWiring:
    """provider 层：确认 selfhost 分支确实接进了 OOBChannel 的注册/轮询入口。"""

    def test_request_domain_and_poll_have_selfhost_branch(self):
        """结构化验证：`request_domain` / `poll` 里存在 selfhost 分支。

        不做真实注册（那需要绑定固定端口且可能触发进程级熔断全局状态），
        而是断言"接线存在" —— 这正是本轮核查成员产出时确认的关键事实，
        用断言把它钉住，防止后续重构改回"只支持 interactsh/dnslog"。
        """
        import inspect

        import vulnclaw.core.oob_channel as m

        src_req = inspect.getsource(m.OOBChannel.request_domain)
        assert "selfhost" in src_req, "request_domain 缺少 selfhost 分支"
        src_poll = inspect.getsource(m.OOBChannel.poll)
        assert "selfhost" in src_poll, "poll 缺少 selfhost 分支"

    def test_selfhost_helpers_exist(self):
        """诊断辅助函数必须存在（健康检查 `get_oob_diagnostics` 依赖它们）。"""
        import vulnclaw.core.oob_channel as m

        assert callable(getattr(m, "is_selfhost_active", None))
        assert callable(getattr(m, "selfhost_authorities", None))
        assert callable(getattr(m, "_selfhost_callback_base", None))
