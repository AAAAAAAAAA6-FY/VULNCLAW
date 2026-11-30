#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tcp_lab — 本地最小 TCP 靶场（独立脚本，不碰 local_lab.py）。

用途：给 nuclei network/ 模板与 net 多协议面线提供可达 TCP 服务做本地实证；
只起极小协议面，不是通用靶场。

用法：
    python scripts/tcp_lab.py                          # 默认双端口都起：8093 ftp / 8094 redis
    python scripts/tcp_lab.py --port 8100 --proto ftp  # 单协议单端口
    python scripts/tcp_lab.py --port 6379 --proto redis  # 对齐模板钉扎端口（exposed-redis=6379）

协议行为（与 tests/test_net_line.py 钉死）：
    ftp:   连接即发 "220 ftp.local FTP server ready\r\n"；读一行命令，USER→331，其他→530
    redis: PING→+PONG\r\n；INFO→$n\r\n<payload>\r\n（payload 含 redis_version）；其他→-ERR
"""
import argparse
import socket
import sys
import threading
import time

FTP_BANNER = b"220 ftp.local FTP server ready\r\n"
FTP_OK = b"331 User name okay, need password\r\n"
FTP_DENY = b"530 Please login with USER and PASS\r\n"
REDIS_INFO_PAYLOAD = b"# Server\r\nredis_version:7.0.11\r\ntcp_lab:1\r\nredis_mode:standalone\r\n"
DEFAULT_FTP_PORT = 8093
DEFAULT_REDIS_PORT = 8094


def ftp_banner() -> bytes:
    """连接即发的 FTP 横幅（220 前缀）。"""
    return FTP_BANNER


def ftp_reply(line: bytes) -> bytes:
    """一行 FTP 命令 → 一行响应：USER→331，其他→530。"""
    if line.strip().upper().startswith(b"USER"):
        return FTP_OK
    return FTP_DENY


def redis_reply(line: bytes) -> bytes:
    """一行（inline/RESP 统一按行处理）redis 命令 → RESP 响应字节。"""
    cmd = line.strip().upper()
    if cmd == b"PING":
        return b"+PONG\r\n"
    if cmd == b"INFO":
        return (b"$" + str(len(REDIS_INFO_PAYLOAD)).encode("ascii")
                + b"\r\n" + REDIS_INFO_PAYLOAD + b"\r\n")
    return b"-ERR unknown command\r\n"


def _line_session(conn, reply_fn, first=b""):
    """按行会话：可选先发 first（如 ftp banner），之后每行回一包；EOF/异常即关。"""
    try:
        if first:
            conn.sendall(first)
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                break
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                conn.sendall(reply_fn(raw))
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _ftp_session(conn):
    _line_session(conn, ftp_reply, first=ftp_banner())


def _redis_session(conn):
    _line_session(conn, redis_reply)


def serve(host: str, port: int, proto: str) -> socket.socket:
    """起一个协议监听，返回监听 socket（accept 循环跑在 daemon 线程）。调用方负责 close。"""
    handler = {"ftp": _ftp_session, "redis": _redis_session}[proto]
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(16)

    def _accept_loop():
        while True:
            try:
                conn, _addr = srv.accept()
            except OSError:
                return  # 监听 socket 已被关闭
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=_accept_loop, daemon=True).start()
    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="本地最小 TCP 靶场（ftp/redis），供 net 线实证")
    ap.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    ap.add_argument("--port", type=int, default=None, help="单协议模式监听端口")
    ap.add_argument("--proto", choices=("ftp", "redis"), default=None, help="单协议模式")
    args = ap.parse_args(argv)
    if (args.port is None) != (args.proto is None):
        ap.error("--port 与 --proto 必须成对给出；缺省则双端口都起（8093 ftp / 8094 redis）")
    if args.port is None:
        pairs = (("ftp", DEFAULT_FTP_PORT), ("redis", DEFAULT_REDIS_PORT))
    else:
        pairs = ((args.proto, args.port),)
    servers = []
    for proto, port in pairs:
        srv = serve(args.host, port, proto)
        servers.append(srv)
        print(f"[tcp_lab] {proto} listening on {args.host}:{port}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("[tcp_lab] bye", flush=True)
    finally:
        for s in servers:
            try:
                s.close()
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
