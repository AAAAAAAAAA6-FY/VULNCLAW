#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
"""授权靶场 A/B 对比：量化"侦察车道开关"对扫描行为的影响。

## 为什么有这个脚本

`.env` 里 `ENABLE_SUBDOMAIN_ENUM=0` / `ENABLE_PORT_SCAN=0` / `SCAN_PARAM_MINING=false`
是 2026-09-24 一次 burp-led 任务留下的**残留**（代码默认值均为 True）。要决定是否恢复，
需要**数据**而不是感觉 —— 本脚本产出三组可比数字：**finding 数 / 耗时 / 请求数**。

## 两种用法

1. **零风险自测（默认）**：脚本在 `127.0.0.1` 上**自己拉起**一个 HTTP 服务 + 两个 TCP
   端口监听，然后扫它。**授权由构造保证**（自己的机器、自己的服务、仅回环地址）。
   ```bash
   python scripts/authorized_target_ab_compare.py
   ```
2. **真实授权靶标**：显式传入你**有书面授权**的目标。脚本会要求二次确认。
   ```bash
   python scripts/authorized_target_ab_compare.py --target https://authorized.example --i-am-authorized
   ```

## 设计纪律（踩过的坑，别再踩）

- **开关按次传入**（子进程 env），**绝不改写 `.env`** —— 这样跑完环境原样，
  也顺便示范了"任务级开关不该常驻 `.env`"的正确形态。
- **ON/OFF 各自独立进程**：同进程切开关会受 settings 单例缓存影响（今天实测过：
  `importlib.reload` 会重建 `Settings` 类，让别的测试持有失效引用）。
- **只报告，不判定**：脚本不替你决定"该开还是该关"，只把数字摆出来。
- 本地靶标**只绑回环**，不做任何外部请求。
"""
from __future__ import annotations

import argparse
import contextlib
import http.server
import json
import os
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = ROOT / "venv" / "Scripts" / "python.exe"
if not PY.exists():  # 非 Windows 或未用 venv
    PY = Path(sys.executable)

# 被测的三项"侦察车道"开关及其"关闭"取值
SWITCHES = {
    "ENABLE_SUBDOMAIN_ENUM": ("1", "0"),
    "ENABLE_PORT_SCAN": ("1", "0"),
    "SCAN_PARAM_MINING": ("true", "false"),
}


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    """最小靶标：首页 + 带参数的搜索页（给 param_mining 一点可爬的东西）。"""

    def do_GET(self):  # noqa: N802 - stdlib 接口
        body = (
            b"<html><body><h1>vulnclaw ab-target</h1>"
            b"<a href='/search?q=1&id=2'>search</a>"
            b"<a href='/item?id=3'>item</a></body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # 静音，避免刷屏
        return


def _free_port() -> int:
    with contextlib.closing(socket.socket()) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _QuietTCPServer(socketserver.ThreadingTCPServer):
    """Threading + 静默良性断连（2026-10-06 修）。

    🔴 原用`socketserver.TCPServer`（**单线程**），扫描器并发探测时
    请求排队 → 客户端超时先断开 → 服务端 `handle_error` 把
    `ConnectionResetError` / `BrokenPipeError` 打成traceback
    ⇒ 单次实验刷出 **41 KB** 无用日志，且淹没真实输出。

    两处都要改：
    ① Threading ⇒ 并发探测不会互相阻塞（也更接近真实靶标）
    ② `handle_error` 静默**良性**断连；非良性异常仍要打
       （全静默会把真实故障也藏起来 —— 那是另一种失能）。
    """

    daemon_threads = True
    allow_reuse_address = True

    #: 客户端主动断开属正常现象（扫描器超时后不等响应）。
    #: 这些 errno 不值得打 traceback。
    _BENIGN_ERRNOS = {
        10054,  # WSAECONNRESET - Windows: 对端强制关闭
        10053,  # WSAECONNABORTED
        32,     # EPIPE  - Unix: 管道已关闭
        54,     # ECONNRESET (BSD/macOS)
        104,    # ECONNRESET (Linux)
    }

    def handle_error(self, request, client_address):  # noqa: D102
        import errno as _errno
        import sys as _sys

        exc = _sys.exc_info()[1]
        eno = getattr(exc, "errno", None)
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):
            return
        if eno in self._BENIGN_ERRNOS:
            return
        super().handle_error(request, client_address)


def _start_http() -> tuple[socketserver.ThreadingTCPServer, int]:
    srv = _QuietTCPServer(("127.0.0.1", 0), _QuietHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _start_tcp_listeners(n: int = 2) -> tuple[list[socket.socket], list[int]]:
    """起几个只监听、不应答的端口 —— 给 port_scan 制造"开放端口"的靶子。"""
    socks, ports = [], []
    for _ in range(n):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        socks.append(s)
        ports.append(s.getsockname()[1])
    return socks, ports


def _run_scan(target: str, on: bool, extra_env: dict, timeout: int) -> dict:
    """以子进程跑一次扫描，返回 {exit, seconds, stdout_tail}。"""
    env = dict(os.environ)
    env["PYTHONPATH"] = "src"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    for k, (v_on, v_off) in SWITCHES.items():
        env[k] = v_on if on else v_off
    env.update(extra_env)

    cmd = [str(PY), str(ROOT / "scan.py"), "scan", "-t", target,
           "--profile", "fast", "--no-proxy"]

    # 2026-10-06 修「报告串号」缺陷：扫描**前后**各拍一次报告目录快照，
    # 本 arm 结束后新增的 report_*.json 才是它自己的产出。
    # ⚠️ 原实现是 `_extract` 里 `sorted(glob, key=mtime)[-1]`（全局最新）
    #    ⇒ **两个 arm 会拿到同一份报告** ⇒ 对比数字完全失真。
    #    本次实验恰好没出错，是因为 ON arm 超时、只生成 1 份报告
    #    ⇒ 这是「运气好」，不是「设计对」。
    rp = ROOT / "_runtime_cache" / "reports"
    before = {p.name for p in rp.glob("report_*.json")} if rp.is_dir() else set()

    t0 = time.time()
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                              text=True, timeout=timeout)
        out = (proc.stdout or "") + (proc.stderr or "")
        rc = proc.returncode
    except subprocess.TimeoutExpired as exc:
        out = ((exc.stdout or b"").decode("utf-8", "replace")
               if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
        rc = -1

    # 取本次新增的报告（按 mtime 排序取最新一份）
    produced: str | None = None
    if rp.is_dir():
        new_files = [p for p in rp.glob("report_*.json") if p.name not in before]
        if new_files:
            produced = str(max(new_files, key=lambda x: x.stat().st_mtime))
    return {"exit": rc, "seconds": round(time.time() - t0, 1), "out": out,
            "report": produced}


def _extract(out: str, report: str | None = None) -> dict:
    """从扫描输出里抽三项指标。抽不到就如实标 None，**不猜**。

    `report` 必须是**该 arm 自己产出的报告路径**（由 `_run_scan` 的
    前后快照算出）。传 None 时**不猜、不回退到"最新一份"** ——
    串号会让对比结论完全失真，宁可留 None。
    """
    res = {"findings": None, "requests": None}
    for line in out.splitlines():
        low = line.lower()
        if res["findings"] is None and "finding" in low and any(c.isdigit() for c in line):
            digits = "".join(c if c.isdigit() else " " for c in line).split()
            if digits:
                res["findings"] = int(digits[0])
        if res["requests"] is None and "request" in low and any(c.isdigit() for c in line):
            digits = "".join(c if c.isdigit() else " " for c in line).split()
            if digits:
                res["requests"] = int(digits[0])
    res["report_json"] = None
    res["report_name"] = None
    if report:
        rp = Path(report)
        res["report_name"] = rp.name
        try:
            data = json.loads(rp.read_text(encoding="utf-8", errors="replace"))
            for key in ("vulnerabilities", "findings", "results"):
                if isinstance(data.get(key), list):
                    res["report_json"] = len(data[key])
                    break
        except Exception:  # noqa: BLE001 - 报告损坏/不存在时如实留 None
            pass
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description="授权靶场侦察车道 A/B 对比")
    ap.add_argument("--target", help="已获授权的目标 URL（不传则用本地自建靶标）")
    ap.add_argument("--i-am-authorized", action="store_true",
                    help="确认你对 --target 有明确书面授权")
    ap.add_argument("--timeout", type=int, default=900, help="单次扫描超时秒数")
    ap.add_argument("--out", default="_runtime_cache/ab_compare.json")
    args = ap.parse_args()

    external = bool(args.target)
    if external and not args.i_am_authorized:
        print("⛔ 传入外部目标时必须同时加 --i-am-authorized（确认你有书面授权）。")
        return 2

    cleanup: list = []
    if external:
        target = args.target
        print(f"目标（外部·你已确认授权）: {target}")
    else:
        srv, http_port = _start_http()
        socks, tcp_ports = _start_tcp_listeners()
        cleanup = [srv, *socks]
        target = f"http://127.0.0.1:{http_port}/"
        print(f"目标（本地自建·授权由构造保证）: {target}")
        print(f"  附带开放端口: {tcp_ports}（给 port_scan 当靶子）")

    try:
        print("\n[1/2] 开关 OFF（当前 .env 残留值）…")
        off = _run_scan(target, False, {}, args.timeout)
        print(f"      exit={off['exit']}  耗时={off['seconds']}s")
        print("\n[2/2] 开关 ON（代码默认值）…")
        on = _run_scan(target, True, {}, args.timeout)
        print(f"      exit={on['exit']}  耗时={on['seconds']}s")

        mo = _extract(off["out"], off.get("report"))
        mn = _extract(on["out"], on.get("report"))
        rows = [
            ("finding 数", mo["findings"], mn["findings"]),
            ("报告 JSON 条数", mo["report_json"], mn["report_json"]),
            ("HTTP 请求数", mo["requests"], mn["requests"]),
            ("耗时(s)", off["seconds"], on["seconds"]),
        ]
        print("\n" + "=" * 62)
        print(f"{'指标':<16}{'OFF':>12}{'ON':>12}{'差':>16}")
        print("-" * 62)
        for name, a, b in rows:
            if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                print(f"{name:<16}{a:>12}{b:>12}{b - a:>+16}")
            else:
                print(f"{name:<16}{str(a):>12}{str(b):>12}{'—':>16}")
        print("=" * 62)
        print("\n⚠️ 本脚本**只报告不判定**。要恢复某项，在 .env 里删掉对应行即为代码默认"
              "（ENABLE_* 默认 true/false 见 settings.py）；"
              "或**按次用环境变量临时覆盖**（不改 .env）："
              "`ENABLE_PORT_SCAN=1 ENABLE_SUBDOMAIN_ENUM=1 ./venv/Scripts/python.exe scan.py ...`。"
              # ⚠️ 2026-10-07 订正：原文此处写的是「或改用 --profile safe」，**两个错**：
              #   ① `--profile safe` 档位**不存在**（--profile 的合法值只有 PROFILES 的 8 个键）。
              #   ② `--profile`（预算档）**根本不碰** enable_* 车道开关，接上它也恢复不了。
              #   ③ `SCAN_PROFILE=safe` 是另一条轴，且方向**相反**——它强制把
              #      port_scan/subdomain_enum 关掉（settings._apply_profile），不是恢复。
              #   ⇒ ENABLE_* 无 CLI flag，只能走 env 临时覆盖或直接改 .env。
              )

        payload = {"target": target, "external": external,
                   "off": {**mo, "seconds": off["seconds"], "exit": off["exit"]},
                   "on": {**mn, "seconds": on["seconds"], "exit": on["exit"]}}
        outp = ROOT / args.out
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n结果已落盘: {outp.relative_to(ROOT)}")
        return 0
    finally:
        for c in cleanup:
            with contextlib.suppress(Exception):
                c.close() if isinstance(c, socket.socket) else c.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
