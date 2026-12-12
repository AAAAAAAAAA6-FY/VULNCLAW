# -*- coding: utf-8 -*-
"""tests/test_net_line.py — 「多协议面」net 线接线守卫 + tcp_lab 靶场实证（2026-11-23）。

覆盖（≥5 条）：
  1) phases_recon.py 源码守卫：net 线 network/ 切片登记（_net_slices + slices=_net_slices）
  2) network/ 路径真实存在性：声明的模板目录在运行时模板库下真实存在（假切片=0 收益）
  3) dast 假切片回归：net 线切片全部挂 network/ 且不含 dast（dast 需 -dast 才执行）
  4) tcp_lab 纯函数：ftp banner / redis PING、INFO、ERR 响应字节
  5) tcp_lab 集成：真实 socket 起 ftp 靶点收 220 banner；起 redis 发 PING 收 +PONG
"""
import importlib.util
import os
import pathlib
import re
import socket
import subprocess
import sys
import time

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
_RECON = _REPO / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_recon.py"
_TCP_LAB = _REPO / "scripts" / "tcp_lab.py"
from tests.lab import LAB_BASE  # P1-5：靶场基址单一事实源


def _recon_src() -> str:
    return _RECON.read_text(encoding="utf-8")


def _net_slices_literal() -> tuple:
    """从 phases_recon.py 源码抽 _net_slices 元组字面量（字符串元素）。"""
    src = _recon_src()
    m = re.search(r"_net_slices\s*=\s*\(([^()]*)\)", src, re.S)
    assert m, "phases_recon.py 缺少 _net_slices 元组声明（net 线未接线？）"
    items = re.findall(r"""['"]([^'"]+)['"]""", m.group(1))
    assert items, "_net_slices 解析为空（守卫自身失效）"
    return tuple(items)


def _template_root() -> pathlib.Path:
    """与 cve_nuclei.run_nuclei_async 同口径解析运行时模板库根。"""
    from vulnclaw.core.settings import settings
    raw = str(getattr(settings, "nuclei_template_dir", "") or "~/nuclei-templates").strip()
    root = pathlib.Path(os.path.expanduser(raw))
    if not root.is_absolute():
        root = _REPO / root
    return root


# ---------------------------------------------------------------- 源码守卫

def test_net_line_slices_registered_in_recon():
    """net 线切片登记：具名元组声明 + record_hits 消费点 + host:port 调用形态成对出现。"""
    src = _recon_src()
    assert "_net_slices = (" in src, "net 线切片元组未登记"
    assert "slices=_net_slices" in src, "net 线 record_hits 未登记 slices（假接线）"
    assert "template_dirs=list(_net_slices)" in src, "net 线 template_dirs 未挂 _net_slices"
    assert "_net_target, severity=" in src, "net 线没有以 origin host:port 形态调用 run_nuclei_async"
    # 单请求超时口径：net 线 30（≤30）；既有线 15 不得被顺带改掉
    vals = set(re.findall(r"per_call_timeout=(\d+)", src))
    assert "30" in vals, "net 线 per_call_timeout=30 缺失"
    assert set(vals) <= {"15", "30"}, f"per_call_timeout 出现口径外取值: {vals}"
    assert 'exclude_severity="",\n                        per_call_timeout=30,' in src, \
        "net 线未沿用面板线口径（exclude_severity 空串 + per_call_timeout=30 成对出现）"


def test_net_template_dirs_exist_in_template_root():
    """声明的每个 network/ 子目录必须在运行时模板库下真实存在（否则=恒不执行的假切片）。"""
    root = _template_root()
    assert root.is_dir(), f"运行时模板库不存在: {root}（NUCLEI_TEMPLATE_DIR 配置漂移？）"
    assert (root / "network").is_dir(), f"模板库缺 network/: {root / 'network'}"
    missing = [s for s in _net_slices_literal() if not (root / s.replace("/", os.sep)).is_dir()]
    assert not missing, f"假切片回归：声明但模板库不存在的目录 {missing}（root={root}）"


def test_net_line_no_dast_slices_regression():
    """net 线切片必须全部挂 network/ 且不含 dast（dast 模板需 -dast 才执行 ⇒ 假覆盖）。"""
    src = _recon_src()
    slices = _net_slices_literal()
    assert slices, "net 线切片为空（守卫自身失效）"
    for s in slices:
        assert s.startswith("network/"), f"net 线切片越界（应全部挂 network/）: {s}"
        assert "dast" not in s.lower(), f"net 线混入 dast 假切片: {s}"
    assert "network/dast" not in src, "net 线不得引入 network/dast 假切片"


# ---------------------------------------------------------------- tcp_lab 纯函数

def _load_tcp_lab():
    spec = importlib.util.spec_from_file_location("tcp_lab_mod", _TCP_LAB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_tcp_lab_ftp_pure_functions():
    m = _load_tcp_lab()
    assert _TCP_LAB.is_file(), f"scripts/tcp_lab.py 缺失: {_TCP_LAB}"
    assert m.ftp_banner() == b"220 ftp.local FTP server ready\r\n"
    assert m.ftp_banner().startswith(b"220")
    assert m.ftp_reply(b"USER anon\r\n").startswith(b"331")
    assert m.ftp_reply(b"PASS x\r\n").startswith(b"530")
    assert m.ftp_reply(b"QUIT\r\n").startswith(b"530")


def test_tcp_lab_redis_pure_functions():
    m = _load_tcp_lab()
    assert m.redis_reply(b"PING\r\n") == b"+PONG\r\n"
    info = m.redis_reply(b"INFO\r\n")
    head = info.split(b"\r\n", 1)[0]
    assert head.startswith(b"$"), f"INFO 响应缺 bulk 长度头: {head!r}"
    assert int(head[1:]) == len(m.REDIS_INFO_PAYLOAD), "INFO bulk 长度与 payload 不一致"
    assert m.REDIS_INFO_PAYLOAD + b"\r\n" in info
    assert b"redis_version" in info, "INFO payload 缺 redis_version（exposed-redis 匹配锚点）"
    assert m.redis_reply(b"GET x\r\n").startswith(b"-ERR")
    assert m.redis_reply(b"UNKNOWN\r\n").startswith(b"-ERR")


# ---------------------------------------------------------------- tcp_lab 集成（真实 socket）

def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _start_lab(proto: str, port: int) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, str(_TCP_LAB), "--port", str(port), "--proto", proto],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        cwd=str(_REPO),
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )


def _wait_ready(port: int) -> socket.socket:
    """轮询连接直到 tcp_lab 就绪，返回已连接 socket。"""
    deadline = time.time() + 10
    last_err = None
    while time.time() < deadline:
        try:
            conn = socket.create_connection(("127.0.0.1", port), timeout=2)
            conn.settimeout(3)
            return conn
        except OSError as e:
            last_err = e
            time.sleep(0.2)
    raise AssertionError(f"tcp_lab 未在 10s 内就绪: {last_err}")


def test_tcp_lab_ftp_integration():
    port = _free_port()
    proc = _start_lab("ftp", port)
    try:
        conn = _wait_ready(port)
        try:
            banner = conn.recv(256)
            assert banner.startswith(b"220"), f"ftp banner 异常: {banner!r}"
            conn.sendall(b"USER anon\r\n")
            assert conn.recv(256).startswith(b"331"), "USER 未回 331"
        finally:
            conn.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_tcp_lab_redis_integration():
    port = _free_port()
    proc = _start_lab("redis", port)
    try:
        conn = _wait_ready(port)
        try:
            conn.sendall(b"PING\r\n")
            resp = conn.recv(256)
            assert resp == b"+PONG\r\n", f"redis PING 响应异常: {resp!r}"
            conn.sendall(b"INFO\r\n")
            assert conn.recv(1024).startswith(b"$"), "redis INFO 未回 bulk"
        finally:
            conn.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)

# ---------------------------------------- net 切片下游消费者（2026-11-24 接线）

_CONSUMER = _REPO / "src" / "vulnclaw" / "engines" / "exposure_fingerprint_engine.py"


def test_net_line_has_downstream_consumer():
    """net 线不再只入索引：exposure_fingerprint_engine 必须以 _NET_REQUIRED_SLICES 消费。"""
    src = _CONSUMER.read_text(encoding="utf-8")
    assert "_NET_REQUIRED_SLICES" in src, "exposure_fingerprint_engine 缺 net 切片消费声明"
    assert "require_slices=self._NET_REQUIRED_SLICES" in src, "net 消费者未把声明传给 exposure_findings"
    assert "def _net_tool_findings" in src, "net 消费者方法缺失"
    assert src.count("_net_tool_findings") >= 2, "net 消费者未在 scan() 接线（只有定义没有调用）"


def test_net_consumer_slices_match_recon_literal():
    """消费者 require_slices 必须与 phases_recon._net_slices 逐字一致（漂移 = 假覆盖）。"""
    import vulnclaw.engines.exposure_fingerprint_engine as efe
    assert tuple(efe.ExposureFingerprintEngine._NET_REQUIRED_SLICES) == _net_slices_literal()


def test_net_consumer_three_state(monkeypatch):
    """三态行为：[..] 原样交出 tool_finding；None/[]/空目标 不产出。"""
    import vulnclaw.core.tool_judges as tj
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    eng = ExposureFingerprintEngine()
    captured = {}

    def _fake(target, **kw):
        captured["target"] = target
        captured["require_slices"] = tuple(kw.get("require_slices") or ())
        return _fake.rows

    monkeypatch.setattr(tj, "exposure_findings", _fake)

    _fake.rows = [{"url": "tcp://127.0.0.1:6379", "type": "Nuclei:exposed-redis",
                   "severity": "high", "judged_by": "tool:nuclei",
                   "template_id": "exposed-redis"}]
    rows = eng._net_tool_findings(target=LAB_BASE + "/")
    assert rows and rows[0]["judged_by"] == "tool:nuclei"
    assert rows[0]["template_id"] == "exposed-redis"
    assert set(captured["require_slices"]) == set(_net_slices_literal())

    _fake.rows = None  # net 线没跑过
    assert eng._net_tool_findings(target=LAB_BASE + "/") == []
    _fake.rows = []  # 跑过且该面干净
    assert eng._net_tool_findings(target=LAB_BASE + "/") == []
    assert eng._net_tool_findings(target="") == []  # 空目标 fail-closed
