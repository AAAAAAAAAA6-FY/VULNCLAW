#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
"""多智能体腿：探测 / 中转站验证 / 任务派发。

配套文档：`_runtime_cache/handoffs/AGENT_LEGS.md`（状态板，唯一真源）
         `_runtime_cache/handoffs/TODO_TO_100_20261006.md`（任务清单，唯一真源）

## 为什么有这个脚本

多腿并行时最容易出事的是「两只手同时写」——今天已实测：变异持有 `utils.py` 时
DSH 连一行都不能改。所以：

**硬约束：同一时刻只有一个"写入者"。** 本脚本只做三件**只读/协调**的事：
  1. `probe`        —— 逐腿探测可用性，失败的**自动跳过并写 `[LEG-SKIP]` 日志**
  2. `verify-relay` —— 中转站**付款前**验证是否真支持 Responses API（Codex 硬门槛）
  3. `brief`        —— 为某条腿生成任务书（从 TODO 唯一真源派生）

## 用法

    # 1) 探测所有腿（含代理端口动态发现）
    python scripts/agent_legs.py probe

    # 2) 付款前验证候选中转站（**必须直连，中文站走代理会 000**）
    python scripts/agent_legs.py verify-relay https://e3s8.com/v1 <KEY>

    # 3) 给某条腿生成任务书
    python scripts/agent_legs.py brief vscode
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HANDOFFS = ROOT / "_runtime_cache" / "handoffs"
SKIP_LOG = HANDOFFS / "LEG_SKIPS.log"
TODO = HANDOFFS / "TODO_TO_100_20261006.md"

# Windows 系统代理（GreenHub 每次启动**端口随机**，必须动态读）
_IES = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def current_proxy() -> str | None:
    """读当前系统代理（权威口径）。GreenHub 用随机端口 —— 硬编码必错。"""
    if os.name != "nt":
        return os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _IES) as k:
            enable, _ = winreg.QueryValueEx(k, "ProxyEnable")
            server, _ = winreg.QueryValueEx(k, "ProxyServer")
        return f"http://{server}" if enable and server else None
    except Exception:  # noqa: BLE001
        return None


def _skip(leg: str, reason: str) -> None:
    """不可用即跳过 —— 但**必须留痕**，不许静默。"""
    line = (f"[LEG-SKIP] {leg} 不可用 · 原因：{reason} · "
            f"日期：{time.strftime('%Y-%m-%d %H:%M')} · 处置：跳过，任务转派其余腿\n")
    HANDOFFS.mkdir(parents=True, exist_ok=True)
    with SKIP_LOG.open("a", encoding="utf-8") as fh:
        fh.write(line)
    print("  " + line.strip())


def probe_legs() -> dict:
    """逐腿探测。任一条失败都不阻塞其余腿。"""
    result: dict[str, dict] = {}

    # ---- DSH（本体，恒可用）----
    result["dsh"] = {"ok": True, "detail": "本体 · 写入者"}

    # ---- 代理（GreenHub，端口随机）----
    proxy = current_proxy()
    if not proxy:
        result["proxy"] = {"ok": False, "detail": "系统代理未启用"}
        _skip("proxy", "系统代理未启用（GreenHub 未启动？）")
    else:
        code = _probe_http("https://api.openai.com/v1/models", proxy=proxy)
        ok = code == "401"          # 401 = 通了，只差认证；000 = 不通
        result["proxy"] = {"ok": ok, "detail": f"{proxy} → api.openai.com = {code}"}
        if not ok:
            _skip("proxy", f"经 {proxy} 访问 api.openai.com 返回 {code}（期望 401）")

    # ---- Codex CLI ----
    codex = Path(os.environ.get("APPDATA", "")) / "npm" / "codex.cmd"
    if not codex.exists():
        result["codex"] = {"ok": False, "detail": "CLI 未安装"}
        _skip("codex", "codex.cmd 不存在")
    else:
        try:
            out = subprocess.run([str(codex), "--version"], capture_output=True,
                                 text=True, timeout=30).stdout.strip()
            logged = "Not logged in" not in subprocess.run(
                [str(codex), "login", "status"], capture_output=True,
                text=True, timeout=30).stderr
            result["codex"] = {"ok": bool(out) and logged,
                               "detail": f"{out} · logged_in={logged}"}
            if not logged:
                _skip("codex", "未登录（CLI 正常，缺凭据）")
        except Exception as exc:  # noqa: BLE001
            result["codex"] = {"ok": False, "detail": f"{type(exc).__name__}: {exc}"}
            _skip("codex", f"探测异常 {type(exc).__name__}")

    # ---- VS Code（MarsCode 扩展）----
    ext = Path(os.environ.get("USERPROFILE", "")) / ".vscode" / "extensions"
    found = list(ext.glob("*marscode*")) if ext.is_dir() else []
    result["vscode"] = {"ok": bool(found),
                        "detail": found[0].name if found else "未发现 MarsCode 扩展"}
    if not found:
        _skip("vscode", "未发现 MarsCode 扩展")

    # ---- Trae（新号到位前恒 SKIP）----
    result["trae"] = {"ok": False, "detail": "⛔ 暂不可用（2026-10-06 标记，待新号）"}
    _skip("trae", "积分不足，待新号（明日）")

    return result


def _probe_http(url: str, proxy: str | None = None, method: str = "GET",
                body: bytes | None = None, headers: dict | None = None,
                timeout: int = 15) -> str:
    """返回 HTTP 状态码字符串；异常返回 '000'。"""
    req = urllib.request.Request(url, data=body, method=method,
                                 headers=headers or {})
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))   # 显式禁代理
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return str(resp.status)
    except urllib.error.HTTPError as exc:
        return str(exc.code)
    except Exception:  # noqa: BLE001
        return "000"


def verify_relay(base_url: str, key: str) -> int:
    """付款前验证中转站是否**真**支持 Responses API（Codex 的硬门槛）。

    ⚠️ 只回 401 **不等于能用** —— 401 只证明"端点存在且要认证"。
    本函数做**带 key 的真实请求**，判据是响应体里出现 Responses 的结构字段
    （`output` / `output_text` / `id` 前缀 `resp_`），而不是只看状态码。
    """
    base = base_url.rstrip("/")
    print(f"验证中转站: {base}")
    print("⚠️ 中文站必须**直连**（走代理会 000）—— 已显式禁用代理\n")

    # 0) 端点存在性（无 key）
    for path in ("/responses", "/models"):
        code = _probe_http(base + path, proxy=None, method="POST",
                           body=b"{}", headers={"Content-Type": "application/json"})
        note = "端点存在（需认证）" if code.startswith("4") and code != "404" else \
               ("**不存在**" if code in ("404", "405") else code)
        print(f"  [存在性] POST {base}{path} -> {code}  {note}")

    # 1) 带 key 的真实 Responses 请求
    print("\n  [语义] 带 key 发真实 Responses 请求…")
    payload = json.dumps({
        # 模型名必须用该站**真实存在**的（价格表口径），否则 4xx 会被误读成"不兼容"
        "model": os.environ.get("RELAY_TEST_MODEL", "gpt-6.1-sol"),
        "input": "reply with the single word: ok",
    }).encode()
    hdrs = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    req = urllib.request.Request(base + "/responses", data=payload, method="POST",
                                 headers=hdrs)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=60) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw, status = exc.read().decode("utf-8", "replace"), exc.code
    except Exception as exc:  # noqa: BLE001
        print(f"  ❌ 请求失败: {type(exc).__name__}: {exc}")
        return 2

    print(f"  HTTP {status}")
    print(f"  响应前 240 字符: {raw[:240]}")
    try:
        data = json.loads(raw)
    except Exception:  # noqa: BLE001
        print("  ❌ 响应不是 JSON ⇒ 不是标准 Responses 实现")
        return 2

    has_shape = any(k in data for k in ("output", "output_text")) or \
        str(data.get("id", "")).startswith("resp_")
    if status == 200 and has_shape:
        print("\n  ✅ **兼容 Codex**（响应含 Responses 结构字段）")
        return 0
    if status == 200:
        print("\n  ⚠️ 200 但**响应体不含 Responses 结构** ⇒ 大概率是"
              "「把 chat completions 套了个壳」，Codex 可能仍然跑不起来")
        return 1
    print(f"\n  ❌ 未通过（HTTP {status}）—— 常见原因：key 无效 / 模型名不被支持 / 额度不足")
    print("     注意：模型名不对也会 4xx，先确认该站支持的模型再重试")
    return 2


def brief(leg: str) -> None:
    """为某条腿生成任务书（从 TODO 唯一真源派生）。"""
    if not TODO.is_file():
        print(f"⛔ 任务清单不存在: {TODO}")
        return
    todo = TODO.read_text(encoding="utf-8", errors="replace")
    items = re.findall(r"^### (P\d-\d+.*)$", todo, re.M)
    role = {
        "vscode": "只读 · IDE 内代码审查（**禁止改文件**）",
        "trae": "只读 · 批量存活审计（**禁止改文件**）",
        "codex": "只读 · 终局独立检测（**禁止改文件**）",
    }.get(leg, "只读")
    print(f"# 任务书 · {leg}\n\n**角色**：{role}\n")
    print("**唯一真源**：`_runtime_cache/handoffs/TODO_TO_100_20261006.md`\n")
    print("**输出格式（必须，缺一不可）**：")
    print("```")
    print("file:line ｜ 你实际看过的代码/跑过的命令 ｜ 结论(真问题/不是问题/不确定) ｜ 理由")
    print("```")
    print("**禁止**：只写「建议改进」这类无定位意见；**禁止改任何文件**")
    print("**硬约束**：同一时刻只有一个写入者 —— 你只产出发现，写入由 DSH 做\n")
    print("**清单条目（挑不依赖源码编辑的）**：")
    for it in items:
        print(f"  - {it}")
    print("\n**验收**：产出直接交给 DSH，逐条真机复现；只有复现成功的才入档。")


def main() -> int:
    ap = argparse.ArgumentParser(description="多智能体腿：探测 / 中转站验证 / 派发")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probe", help="逐腿探测（失败自动跳过并留痕）")
    v = sub.add_parser("verify-relay", help="付款前验证中转站 Responses 兼容性")
    v.add_argument("base_url")
    v.add_argument("key")
    b = sub.add_parser("brief", help="生成某腿的任务书")
    b.add_argument("leg", choices=["vscode", "trae", "codex"])
    args = ap.parse_args()

    if args.cmd == "probe":
        print("=== 多腿探测 ===")
        res = probe_legs()
        print("\n=== 状态 ===")
        for k, val in res.items():
            print(f"  {'✅' if val['ok'] else '⛔'} {k:8} {val['detail']}")
        ok = sum(1 for x in res.values() if x["ok"])
        print(f"\n可用 {ok}/{len(res)} 条腿"
              f"{'（失败项已写入 ' + str(SKIP_LOG.relative_to(ROOT)) + '）' if ok < len(res) else ''}")
        return 0
    if args.cmd == "verify-relay":
        return verify_relay(args.base_url, args.key)
    brief(args.leg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
