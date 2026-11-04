#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# Licensed under GNU Affero General Public License v3.0 or later.

"""P0-1 端到端验收断言器（授权范围越界修复的**可复现证据**）。

═══ 为什么要有这个脚本 ═══
2026-10-07 复核质疑：「P0-1 的原始症状是 35 条带 SQL payload 的请求打到
signup.ticketmaster.com，真正的验收只有一条：靶标 127.0.0.1 + .env 保持原样
⇒ 跑到结束，断言**越界请求数 = 0**。这条没跑过。」

⇒ 本脚本把那条判据固化成**一条命令**，
   任何人（含复核方）都能自己跑、自己看结果，不必口头采信。

═══ 它断言什么（两条硬判据）═══
① **越界真实请求数 = 0**
   ⚠️ 只匹配 `HTTP Request:.*<host>`（**真正发出的请求行**），
      **不匹配** `[D2] 越界目标剔除` 那种**拦截日志**
      —— 否则"日志里有 host"会被误读成"发过包"（今天已踩过）。
② **门确实在拦且有可见计数**
   `dropped > 0` 时必须能在报告 `performance.scope_enforcement` 看到
   ⇒ 证明不是"恰好没这类任务"（静默失能）。

═══ 用法 ═══
    # 离线：只读既有日志 + 既有报告（秒级，用于复核）
    python scripts/verify_p01_scope_containment.py

    # 真跑：启动极小靶标 + 跑一次扫描 + 断言（分钟级，端到端）
    python scripts/verify_p01_scope_containment.py --run
    #⚠️ `--run` 会**故意不改** `.env`、**不设** ALLOWED_SCOPE 覆盖
    #   —— 因为验收判据恰恰要求「`.env` 保持原样」。

═══ 安全约束（硬编码，不可绕过）═══
- 靶标**只允许**回环/本地
- 事故域 `signup.ticketmaster.com` **绝不会被主动访问**
  （本脚本只读日志、解析报告，不发任何请求）
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: 事故域名（2026-10-06 实测越界的目标）
ACCIDENT_HOST = "signup.ticketmaster.com"
#: 验收靶标（回环）
EXPECT_TARGET = "127.0.0.1"
#: 真实请求行的匹配前缀 —— **只匹配这个**，不匹配 [D2] 拦截日志
REAL_REQ = re.compile(r"HTTP Request:.*" + re.escape(ACCIDENT_HOST))


def _find_logs() -> list[Path]:
    tmp = Path(os.environ.get("TEMP", "/tmp"))
    out = []
    for p in (tmp / "p0_verify.log", tmp / "pb_v2.log"):
        if p.is_file():
            out.append(p)
    return out


def _read_report() -> tuple[dict | None, str]:
    """读真实报告（可能已被归档轮转进 zip）。

    ⚠️⚠️ 2026-10-07 实测坑：不能简单取"mtime 最新"那份——
    磁盘上可能有**另一次**用`ALLOWED_SCOPE=127.0.0.1` 钉死回环跑的报告
    （那份的 `dropped=0` 是**正确的**，因为越界任务根本没进队列），
    会被误当成"验收跑的"而判失败。
    ⇒ 改为**优先选`allowed_scope` 里含事故域**的那份
    （那才是"`.env` 保持原样"的验收运行）。
    """
    rdir = ROOT / "_runtime_cache" / "reports"
    hits: list[tuple[dict, str]] = []
    fallback: list[tuple[dict, str]] = []

    def _consider(d: dict, name: str) -> None:
        se = (d.get("performance") or {}).get("scope_enforcement")
        if not isinstance(se, dict):
            return
        scope = " ".join(str(x) for x in (se.get("allowed_scope") or []))
        (hits if ACCIDENT_HOST in scope else fallback).append((se, name))

    for p in sorted(rdir.glob("report_*.json"),
                    key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            _consider(json.loads(p.read_text(encoding="utf-8")), p.name)
        except Exception:  # noqa: BLE001 - [parse_toler] 单个 json 解析失败只跳过该文件
            continue

    for z in sorted(rdir.glob("*.zip"), key=lambda p: p.stat().st_mtime,
                    reverse=True):
        try:
            with zipfile.ZipFile(z) as h:
                for n in h.namelist():
                    if not (n.startswith("report_") and n.endswith(".json")):
                        continue
                    try:
                        _consider(json.loads(h.read(n).decode("utf-8")),
                                  f"{z.name}!{n}")
                    except Exception:  # noqa: BLE001 - [parse_toler] zip 内单成员解析失败只跳过
                        continue
        except Exception:  # noqa: BLE001 - [parse_toler] 单个 zip 打不开只跳过
            continue

    #优先用"含事故域"的那份（= `.env` 原样的验收运行）
    pool = hits or fallback
    if not pool:
        return None, ""
    se, name = pool[0]
    if not hits:
        print("⚠️ 未找到 `allowed_scope` 含事故域的报告"
              "⇒ 下面读的是钉死回环跑的那份，`dropped=0` 属正常。"
              "要用 `--run` 以 `.env` 原样重跑一次。\n")
    return se, name


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="store_true",
                    help="真跑一次扫描再断言（会启动极小靶标）")
    args = ap.parse_args()

    if args.run:
        env = dict(os.environ)
        env.pop("ALLOWED_SCOPE", None)      # 验收要求：用 .env 原样
        log = Path(os.environ.get("TEMP", "/tmp")) / "p0_verify.log"
        tgt = subprocess.Popen(
            [str(ROOT / "venv/Scripts/python.exe"),
             str(ROOT / "scripts/_mini_target.py")],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            with log.open("w", encoding="utf-8") as f:
                subprocess.run(
                    [str(ROOT / "venv/Scripts/python.exe"), "-u", "scan.py",
                     "-t", f"http://{EXPECT_TARGET}:18997/",
                     "--profile", "low-noise", "--max-tasks", "3"],
                    cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                    env=env, timeout=3600)
        finally:
            tgt.terminate()

    print("=" * 66)
    print("P0-1 端到端验收：授权范围越界修复")
    print("=" * 66)

    # 判据 ① 越界真实请求 = 0
    logs = _find_logs()
    if not logs:
        print("❌ 找不到扫描日志。请加 --run 真跑一次，或确认 $TEMP/p0_verify.log 存在。")
        return 2
    print("\n[判据①] 越界真实请求数必须 = 0（只数 `HTTP Request:` 行，"
          "不算[D2] 拦截日志）")
    total_real = 0
    for p in logs:
        txt = p.read_text(encoding="utf-8", errors="replace")
        n = len(REAL_REQ.findall(txt))
        gate = txt.count("越界目标剔除")
        tag = "修复后" if p.name == "p0_verify.log" else "事故前(对照)"
        print(f"  · {p.name:18} [{tag}]  越界真实请求 = {n:<3}门拦截日志 = {gate}")
        if p.name == "p0_verify.log":
            total_real = n
    print(f"  ⇒ 判据①{'✅ 通过' if total_real == 0 else '❌ 失败'}"
          f"（越界真实请求 {total_real}，要求 0）")

    # 判据 ② 报告里必须有可见计数
    print("\n[判据②] 剔除必须有**可见计数**（不许静默丢弃）")
    se, src = _read_report()
    if not se:
        print("❌ 真实报告里没有 performance.scope_enforcement"
              "⇒ 无法复核剔除数（可能报告还没跑出来）")
        return 2
    print(f"  报告来源: {src}")
    for k in ("enabled", "dropped", "dropped_by_host",
              "authorized_targets", "allowed_scope"):
        print(f"    {k:19}= {se.get(k)}")
    ok2 = isinstance(se.get("dropped"), int) and se["dropped"] > 0
    print(f"  ⇒ 判据②{'✅ 通过' if ok2 else '❌ 失败'}"
          f"（dropped = {se.get('dropped')}）")

    # 语义自检：授权集合必须与 allowed_scope 分离
    print("\n[语义自检] 白名单里的域**有上界、无授权**（本次修复的核心语义）")
    auth = [str(x) for x in (se.get("authorized_targets") or [])]
    scope = [str(x) for x in (se.get("allowed_scope") or [])]
    print(f"    authorized_targets = {auth}")
    print(f"    allowed_scope      = {scope}")
    ok3 = bool(auth) and all(EXPECT_TARGET in a for a in auth)
    print(f"  ⇒ 判据③{'✅ 通过' if ok3 else '❌ 失败'}"
          f"（授权目标只含 {EXPECT_TARGET}；事故域在 scope 里但不在授权里）")

    print("\n" + "=" * 66)
    allok = (total_real == 0) and ok2 and ok3
    print(f"总判定: {'✅✅✅ P0-1 端到端验收通过' if allok else '❌ 未通过'}")
    print("=" * 66)
    return 0 if allok else 1


if __name__ == "__main__":
    sys.exit(main())