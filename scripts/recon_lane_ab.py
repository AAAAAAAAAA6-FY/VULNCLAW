#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""P1-4 单车道 recon-only A/B：只测「三项残留配置」对**侦察段**的影响。

## 为什么不再用 `authorized_target_ab_compare.py` 跑完整扫描

实测（2026-10-08）：
  · 完整扫描的耗时被 **AI 模型限流等待**（27.6s×N）与 **nuclei**（240s 批量）
    主导 —— 这两者与三项配置**毫无关系** ⇒ 用总时长做 A/B 会被噪声淹没。
  · 实测 600s / 900s 超时下两个 arm **全部超时**，三项指标全是 None（零产出）。
  · 三项配置（子域枚举/端口扫描/参数挖掘）**只作用于侦察段**，
    而 recon 在完整扫描里 **~60s 就跑完了**。

⇒ 正确粒度：**只跑 recon**，单次秒级~几十秒，且测量对象正是被开关影响的那一段。

## 单车道（验收判据要求：一次只动一项）

    --switch ENABLE_PORT_SCAN        # 只切端口扫描
    --switch ENABLE_SUBDOMAIN_ENUM   # 只切子域枚举
    --switch SCAN_PARAM_MINING       # 只切参数挖掘

每项 ON/OFF 各跑一次**独立进程**（settings 是单例，同进程切开关会互相污染）。

## 诚实边界（不许粉饰）

⛔ **子域名枚举在回环靶标下测不出**：`recon` 里对 IP 目标**直接跳过**
   （日志原话："目标为 IP 地址，跳过子域名枚举（无意义且会挂起外部 API）"）。
   ⇒ 本脚本对 `ENABLE_SUBDOMAIN_ENUM` 会**如实报 "not_measurable"**，
   绝不编一个数字交差。要测它必须用**有书面授权的真实域名靶标**。

## 用法

    python scripts/recon_lane_ab.py --switch ENABLE_PORT_SCAN
    python scripts/recon_lane_ab.py --target http://127.0.0.1:8099 --switch ENABLE_PORT_SCAN
"""
from __future__ import annotations

import argparse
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

# 三项配置：env key -> (ON 值, OFF 值)。**代码默认值全是 ON**。
SWITCHES = {
    "ENABLE_SUBDOMAIN_ENUM": ("1", "0"),
    "ENABLE_PORT_SCAN": ("1", "0"),
    "SCAN_PARAM_MINING": ("true", "false"),
}

# 一个**只跑 recon** 的最小探针：导入 recon 模块，跑与开关相关的三件事，
# 打印结构化结果。子进程里跑 ⇒ settings 单例天然隔离。
PROBE = r'''
import asyncio, json, os, sys, time
sys.path.insert(0, "src")
from vulnclaw.modules import recon

res = {"target": os.environ["_AB_TARGET"]}
t0 = time.time()

# ---- ① 子域名枚举（仅域名靶标有意义）----
try:
    host = os.environ["_AB_TARGET"].split("://", 1)[-1].split("/")[0].split(":")[0]
    subs = asyncio.run(recon.run_subfinder_async(host, timeout=30)) or []
    res["subdomains"] = len(subs)
except Exception as e:
    res["subdomains"] = {"error": f"{type(e).__name__}: {e}"}

# ---- ② 端口扫描 ----
# 签名核实过：`port_scan(ip, compliant=True) -> List[int]`（**无 timeout 参数**），
# 且入参是 **ip**（不是 URL）⇒ 要先把 host 摘出来。
try:
    if getattr(recon, "port_scan", None):
        ports = recon.port_scan(host) or []
        res["open_ports"] = sorted(ports)[:20]
        res["open_ports_n"] = len(ports)
    else:
        res["open_ports"] = {"error": "recon.port_scan 不存在"}
except Exception as e:
    res["open_ports"] = {"error": f"{type(e).__name__}: {e}"}

# ---- ③ 参数挖掘（消费侧开关，看它是否被读取）----
# 注意导入路径是 `vulnclaw.core.settings`，不是 `vulnclaw.config`
try:
    from vulnclaw.core.settings import settings as _s
    res["param_mining_setting"] = bool(getattr(_s, "scan_param_mining", None))
    res["port_scan_setting"] = bool(getattr(_s, "enable_port_scan", None))
    res["subdomain_setting"] = bool(getattr(_s, "enable_subdomain_enum", None))
except Exception as e:
    res["param_mining_setting"] = {"error": f"{type(e).__name__}: {e}"}

res["seconds"] = round(time.time() - t0, 2)
print("__AB_RESULT__" + json.dumps(res, ensure_ascii=False))
'''


class _QuietHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.recv(1024)
            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except Exception:  # noqa: BLE001 - [cleanup] 自建靶机连接异常断开属预期，不是缺陷
            pass


class _QuietTCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_http():
    srv = _QuietTCPServer(("127.0.0.1", 0), _QuietHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


# ⚠️ 必须起在 `settings.port_scan_ports` **这个固定列表里**的端口上：
#    `PortScanner` 只扫该列表（默认 14 个：80,443,8080,8443,3000,5000,7000,8000,
#    9000,3306,5432,6379,9200,27017），**不做全端口扫描**。
#    第一版我起的是随机高位端口 ⇒ 两边 open_ports 都是 [] ⇒ A/B 差异恒为 0，
#    测了等于没测（这是"测量靶标与被测对象不匹配"，不是工具坏了）。
_PORT_SCAN_PORTS = [80, 443, 8080, 8443, 3000, 5000, 7000, 8000,
                    9000, 3306, 5432, 6379, 9200, 27017]


def _start_tcp_listeners():
    """在 port_scan_ports 列表里挑 **2 个当前空闲** 的端口起监听器。"""
    socks, ports = [], []
    for p in _PORT_SCAN_PORTS:
        if len(ports) >= 2:
            break
        try:
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            s.listen(1)
        except OSError:
            s.close()
            continue  # 已被占用 ⇒ 换下一个（占用本身也会被扫成 open，不干净）
        socks.append(s)
        ports.append(s.getsockname()[1])
    return socks, ports


def _run_one(target: str, switch: str, on: bool, timeout: int) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = "src"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["_AB_TARGET"] = target
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    # **其余两项保持 .env 现状**（单车道：一次只动一项）
    v_on, v_off = SWITCHES[switch]
    env[switch] = v_on if on else v_off

    probe = ROOT / "_runtime_cache" / "verify" / "_ab_probe.py"
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(PROBE, encoding="utf-8")

    t0 = time.time()
    try:
        p = subprocess.run([str(PY), str(probe)], cwd=str(ROOT), env=env,
                           capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or "") + (p.stderr or "")
        rc = p.returncode
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or "")
        rc = -1
    dur = round(time.time() - t0, 2)

    data = None
    for line in out.splitlines():
        if line.startswith("__AB_RESULT__"):
            try:
                data = json.loads(line[len("__AB_RESULT__"):])
            except Exception:  # noqa: BLE001 - [default_val] 单车道指标不可读时置 None
                data = None
    return {"exit": rc, "seconds": dur, "data": data, "raw_tail": out[-400:]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--switch", choices=sorted(SWITCHES), required=True)
    ap.add_argument("--target", default=None)
    ap.add_argument("--timeout", type=int, default=180)
    args = ap.parse_args()

    target = args.target
    tcp_ports = []
    if not target:
        srv, port = _start_http()
        socks, tcp_ports = _start_tcp_listeners()
        target = f"http://127.0.0.1:{port}/"
        print(f"目标（本地自建·授权由构造保证）: {target}")
        print(f"  附带开放端口: {tcp_ports}（给 port_scan 当靶子）")
    else:
        print(f"目标（外部·须自行确认授权）: {target}")

    print(f"\n单车道开关: {args.switch}\n")
    out = {"switch": args.switch, "target": target, "tcp_ports": tcp_ports}

    for label, on in (("OFF（.env 残留值）", False), ("ON（代码默认值）", True)):
        print(f"  [{label}] …", flush=True)
        r = _run_one(target, args.switch, on, args.timeout)
        out["on" if on else "off"] = r
        print(f"      exit={r['exit']}  耗时={r['seconds']}s  数据={r['data']}", flush=True)

    d_off = (out["off"].get("data") or {})
    d_on = (out["on"].get("data") or {})

    print("\n" + "=" * 62)
    print(f"{'指标':<22}{'OFF':>14}{'ON':>14}")
    print("-" * 62)
    for key in ("subdomains", "open_ports", "param_mining_setting", "seconds"):
        a, b = d_off.get(key), d_on.get(key)
        sa = a if not isinstance(a, dict) else "ERR:" + str(list(a.values())[0])[:8]
        sb = b if not isinstance(b, dict) else "ERR:" + str(list(b.values())[0])[:8]
        print(f"{key:<22}{str(sa):>14}{str(sb):>14}")
    print("=" * 62)

    # 子域名项：回环靶标下代码直接跳过 ⇒ 必须如实标"不可测"，不许编数字
    host = target.split("://", 1)[-1].split("/")[0].split(":")[0]
    is_ip = all(c.isdigit() or c == "." for c in host)
    if args.switch == "ENABLE_SUBDOMAIN_ENUM" and is_ip:
        out["measurable"] = False
        out["not_measurable_reason"] = (
            "目标是 IP ⇒ recon 直接跳过子域名枚举（日志：'目标为 IP 地址，"
            "跳过子域名枚举（无意义且会挂起外部 API）'）。"
            "要测本项必须换**有书面授权的真实域名靶标**，本脚本不编造数字。"
        )
        print("\n⛔ " + out["not_measurable_reason"])
    else:
        out["measurable"] = True

    p = ROOT / "_runtime_cache" / f"recon_ab_{args.switch}.json"
    p.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n结果已落盘: {p.relative_to(ROOT)}")
    print("⚠️ 本脚本只报告不判定；ON/OFF 取舍请结合业务（足迹/耗时/授权范围）决定。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
