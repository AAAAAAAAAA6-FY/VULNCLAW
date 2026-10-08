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
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HANDOFFS = ROOT / "_runtime_cache" / "handoffs"
SKIP_LOG = HANDOFFS / "LEG_SKIPS.log"
TODO = HANDOFFS / "TODO_TO_100_20261006.md"

# 已完成条目（**显式登记**，因为 TODO 文件本身没有状态标记）。
# 维护规则：完成一项就把编号加进来，并在下面写清**验收依据**（可回溯，不许凭记忆）。
_DONE_ITEMS = frozenset({
    "P0-1",  # 授权 = 上界 ∧ 显式目标；事故档案 docs/records/incidents/2026-10-07-allowed-scope-treated-as-authorization.md
    # 2026-10-08 修引用：原 junitxml `_runtime_cache/regression_confirm_20261007.xml`
    # **已被过程文件归档 zip 走**（`_runtime_cache/misc_archive.zip`，
    # 见 docs/records/incidents/2026-10-07-regression-evidence-recycled.md）。
    # 该文件仍在 zip 内、可解开救回；但**现行验收一律以入 git 的凭证摘要为准**
    # （docs/reports/REGRESSION_CREDENTIAL_*.md，含 sha256，永久可复核）。
    "P0-2",  # 全量回归 7 → 0（tests=3751 failures=0；原 junitxml 已归档，见上）
    "P0-3",  # 非 DAG 路径三段埋点 + phase_breakdown 台账（core/phase_timer.py）
})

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
    # ⚠️ 2026-10-07 修两处缺陷（本探测曾报**假阴性**：说"未登录"，实际可用）：
    #  ① **路径**：原先只找 `%APPDATA%\npm\codex.cmd`。实测的可用入口是
    #     `C:\npm\node_modules\@openai\codex\bin\codex.js`
    #     （为绕开 Windows 长路径导致的 `os error 206`，用
    #      `npm install --prefix C:\npm @openai/codex` 装的，**不在 APPDATA**）。
    #  ② **判据**：原先查 `codex login status` 的 **状态字段**（logged_in）。
    #     本机走的是**自定义 provider + bearer token**
    #     （`~/.codex/config.toml`: requires_openai_auth=false）⇒ 该字段**恒为 False**，
    #     但 CLI **实际能跑**（实测读文件 + 独立核对 13 个 sources，80,041 tokens）。
    #     ⇒ 改为**行为验证**：实跑一次最小调用，看它是否真能产出。
    # 这条与 `docs/records/incidents/2026-10-07-guards-text-matching-two-failure-modes.md`
    # 同族 —— **"状态字段"冒充"行为验证"** 与 "文本匹配"冒充"语义分析" 是一回事。
    #  ③ **选择判据**（2026-10-07 二次修复）：上一版用
    #     `next(c for c in candidates if c.exists())` —— **又是"存在性"冒充"可用性"**。
    #     实测 `%APPDATA%\npm\codex.cmd` **确实存在但挂死**（180s 超时），
    #     于是它被选中、真正的可用入口 `C:\npm\...\codex.js` 根本没被试。
    #     ⇒ 现改为**逐个候选真跑行为探测，取第一个通过的**；坏的跳过、不放弃整条腿。
    codex_candidates = [
        Path("C:/npm/node_modules/@openai/codex/bin/codex.js"),
        Path(os.environ.get("APPDATA", "")) / "npm" / "codex.cmd",
        Path(os.environ.get("APPDATA", "")) / "npm" / "node_modules" / "@openai" / "codex" / "bin" / "codex.js",
    ]
    probe_dir = Path(tempfile.gettempdir())
    probe_file = probe_dir / "_dsh_leg_probe.txt"
    probe_file.write_text("LEG-PROBE-OK\n", encoding="utf-8")
    tried: list[str] = []
    codex, version = None, ""
    try:
        for cand in codex_candidates:
            if not cand.exists():
                continue
            base = ["node", str(cand)] if cand.suffix.lower() == ".js" else [str(cand)]
            try:
                ver = subprocess.run(base + ["--version"], capture_output=True,
                                     text=True, timeout=60).stdout.strip()
                # **行为验证**：从非仓库目录（仓库内无文件读取工具面）实跑一次最小读取。
                r = subprocess.run(
                    base + ["exec", "--skip-git-repo-check",
                            f"Read {probe_file} and reply with its exact contents only."],
                    capture_output=True, text=True, timeout=180, cwd=str(probe_dir))
                if "LEG-PROBE-OK" in (r.stdout or ""):
                    codex, version = cand, ver
                    break
                tried.append(f"{cand.name}:探测未产出")
            except subprocess.TimeoutExpired:
                tried.append(f"{cand.name}:超时")
            except Exception as exc:  # noqa: BLE001
                tried.append(f"{cand.name}:{type(exc).__name__}")
    finally:
        probe_file.unlink(missing_ok=True)

    if codex is None:
        result["codex"] = {
            "ok": False,
            "detail": "无可用入口（逐个行为探测均失败：" + ("; ".join(tried) or "候选都不存在") + "）",
        }
        _skip("codex", f"无可用入口（{'/'.join(tried) or '候选都不存在'}）")
    else:
        result["codex"] = {
            "ok": True,
            "detail": f"{version} · 入口={codex} · 行为探测=OK"
                      + (f" · 已跳过={tried}" if tried else ""),
        }

    # ---- VS Code（MarsCode 扩展）----
    ext = Path(os.environ.get("USERPROFILE", "")) / ".vscode" / "extensions"
    found = list(ext.glob("*marscode*")) if ext.is_dir() else []
    result["vscode"] = {"ok": bool(found),
                        "detail": found[0].name if found else "未发现 MarsCode 扩展"}
    if not found:
        _skip("vscode", "未发现 MarsCode 扩展")

    # ---- WorkBuddy（GUI 腿；本仓库这一轮实际在用的外部智能体）----
    # ⚠️ 2026-10-07 补：原先 probe 根本没有这条腿，而它才是实际在跑全量回归、
    #    改 scope 语义、写 SAST 的那条。GUI 腿无法 CLI 驱动，探测口径 = **进程在跑** +
    #    安装存在（与 vscode 的"扩展存在"同口径，都是**存在性/运行性**，不代表能力）。
    #    ⇒ 任务书由 `brief workbuddy` 生成，经用户转交（脚本不能自动派发）。
    wb_exe = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "WorkBuddy" / "WorkBuddy.exe"
    wb_running = False
    try:
        wb_running = "WorkBuddy" in subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq WorkBuddy.exe", "/NH"],
            capture_output=True, text=True, timeout=30).stdout
    except Exception:  # noqa: BLE001
        pass
    if wb_exe.exists() or wb_running:
        result["workbuddy"] = {
            "ok": True,
            "detail": f"{'运行中' if wb_running else '已安装未运行'} · GUI 腿（须人工转交任务书）",
        }
        if not wb_running:
            _skip("workbuddy", "已安装但未运行（GUI 腿需人工打开）")
    else:
        result["workbuddy"] = {"ok": False, "detail": "未安装 WorkBuddy.exe"}
        _skip("workbuddy", "未安装")

    # ---- Trae ----
    # ⚠️ 2026-10-08 修：原先是**硬编码常量**（`ok=False` + "⛔ 待新号"），
    #    与环境无关 —— 状态板显示的信息不反映任何事实，且"待新号（明日）"
    #    **永远不会自己变**（10-06 写的，10-08 了还是"明日"）。
    #    这与本文件已在 codex 腿修掉的两个缺陷同族：
    #      「存在性冒充可用性」（:48）与「状态字段冒充行为验证」（:42）。
    #    ⇒ 改为**存在性探测**，并如实标注口径：**只验证存在，不代表能力**
    #    （与 workbuddy 腿同口径，见 :180-181）。
    #    本机实测（2026-10-08）：下列入口**全部不存在** ⇒ 当前确实无 Trae CLI。
    trae_candidates = [
        Path(os.environ.get("APPDATA", "")) / "npm" / "trae.cmd",
        Path("C:/npm/node_modules/@trae/cli/bin/trae.js"),
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Trae" / "Trae.exe",
    ]
    trae_found = [str(c) for c in trae_candidates if c.exists()]
    if trae_found:
        result["trae"] = {
            "ok": True,
            "detail": f"发现入口 {trae_found[0]} · **存在性探测（未做行为验证）**",
        }
        _skip("trae", "仅验证存在性，未做行为验证")
    else:
        result["trae"] = {
            "ok": False,
            "detail": "未发现 Trae CLI 入口（已查 npm 全局 / C:/npm / %LOCALAPPDATA%/Programs）",
        }
        _skip("trae", "未发现 CLI 入口")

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
    """为某条腿生成任务书（从 TODO 唯一真源派生）。

    ⚠️ 2026-10-07 两处修正：
    ① 补 **workbuddy** 腿（原 `role` 字典只有 vscode/trae/codex，而本仓库这一轮
       实际在用的外部智能体**就是 WorkBuddy**；item 4 明写要给它生成任务书）。
    ② **剔除已完成条目**。`TODO_TO_100_20261006.md` **只有 `### Px-y 标题`、没有状态标记**，
       原先会把 P0 已完成项照样派发出去 ⇒ 对方做已完成的工作。
       完成状态改为在脚本里**显式登记**（见 `_DONE_ITEMS`），带验收依据可回溯。
    """
    if not TODO.is_file():
        print(f"⛔ 任务清单不存在: {TODO}")
        return
    todo = TODO.read_text(encoding="utf-8", errors="replace")
    items = re.findall(r"^### (P\d-\d+.*)$", todo, re.M)
    pending = [it for it in items if it.split()[0] not in _DONE_ITEMS]
    role = {
        "vscode": "只读 · IDE 内代码审查（**禁止改文件**）",
        "trae": "只读 · 批量存活审计（**禁止改文件**）",
        "codex": "只读 · 终局独立检测（**禁止改文件**）",
        "workbuddy": "只读 · 长跑验证与实测定性（**禁止改文件**）",
    }.get(leg, "只读")
    print(f"# 任务书 · {leg}\n\n**角色**：{role}\n")
    print("**唯一真源**：`_runtime_cache/handoffs/TODO_TO_100_20261006.md`\n")
    print("**输出格式（必须，缺一不可）**：")
    print("```")
    print("file:line ｜ 你实际看过的代码/跑过的命令 ｜ 结论(真问题/不是问题/不确定) ｜ 理由")
    print("```")
    print("**禁止**：只写「建议改进」这类无定位意见；**禁止改任何文件**")
    print("**硬约束**：同一时刻只有一个写入者 —— 你只产出发现，写入由 DSH 做\n")
    if _DONE_ITEMS:
        print(f"**已完成、不要再做**（{len(_DONE_ITEMS)} 项）：{'、'.join(sorted(_DONE_ITEMS))}\n")
    print(f"**待办清单（{len(pending)} 条，挑不依赖源码编辑的）**：")
    for it in pending:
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
    b.add_argument("leg", choices=["vscode", "trae", "codex", "workbuddy"])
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
