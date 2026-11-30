#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""PURGE 桥：把 vulnclaw 的关键能力封装成机器可读、输出稳定的 JSON 子命令。

存在理由
--------
dsh-purge 的红队模式（presets/redteam + skills/redteam + lib/redteam/store.js）与
vulnclaw 是两套互不相通的系统：purge 的执行角色（recon / assess / vuln-scan /
exploit / internal）只会**执行 shell 命令**与**读写 md 技能**，它既不接 MCP 客户端，
也没有能力理解 vulnclaw 的中文日志。所以接线只能落在我们这一侧：
给 purge 一个「一条命令 -> 一坨稳定 JSON」的 CLI 契约。

本脚本**不重造能力**，只做三件事：
  1. 把既有实现（core.scanner.run_engine / core.utils.detect_waf /
     phases_recon._detect_tech / core.adjudication.build_evidence_package /
     core.adjudication.import_external_finding）按角色需要串起来；
  2. 把输出压成固定 schema（键恒存在，坏输入也不缺键）；
  3. 把退出码语义钉死，并保证**任何情况下都不静默失败**。

输出纪律（这是被 purge 消费的前提）
----------------------------------
  - stdout **只有**一坨 JSON；人读信息 / 日志 / 警告全部走 stderr。
    执行期把 sys.stdout 重定向到 stderr，最后再写真正的 stdout => 扫描器内部
    任何 print 都不会污染 JSON。
  - 显式 UTF-8 写出（Windows 控制台默认 cp936，直接 print 中文会碎）。
  - 每条命令的返回键集合恒定；失败也返回同形信封 + 非空 errors。

退出码语义（写死，不随实现漂移）
--------------------------------
  0 = 成功且有结果
  1 = 成功但无结果（没扫到东西 / 没有确认过的 finding；**不是**错误）
  2 = 用法错误（参数缺失、文件不可读、子命令不认识）
  3 = scope 拒绝（目标不在 ALLOWED_SCOPE / 授权书白名单内）
  4 = 执行错误（内部异常、引擎全失败）—— 0-3 之外的扩展码：
      "工具跑崩了"不是"用法错"，混进 2 会让 purge 侧误判成自己参数写错。

子命令（对应 purge 的五个执行角色）
----------------------------------
  scope     : 授权/范围闸门（其余命令在真正发包前都会先过这一关）
  recon     : 单目标活体侦察（状态/标题/技术栈/WAF/资产分）-> recon 角色
  assess    : 批量资产指纹 + 易打性排序（"先打谁"）-> assess 角色
  vulnscan  : 引擎候选队列 + 证据包 -> vuln-scan 角色
  findings  : 已确认 finding + PoC/复现命令 -> exploit 角色
  ingest    : purge 产出的 finding 回流裁决层（复用 C1 入站桥）-> 所有角色

internal（内网渗透）角色**不在本契约内**：vulnclaw 不做后渗透。

用法示例
--------
  ./venv/Scripts/python.exe scripts/purge_bridge.py recon --target http://127.0.0.1:18101/
  ./venv/Scripts/python.exe scripts/purge_bridge.py assess --urls urls.txt --top 10
  ./venv/Scripts/python.exe scripts/purge_bridge.py vulnscan --target http://127.0.0.1:18101/ \
      --engines security_headers,exposure_fingerprint
  ./venv/Scripts/python.exe scripts/purge_bridge.py findings --report _runtime_cache/reports/report_x.json
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import re
import sys
import time
import traceback
from pathlib import Path

# -- 与 scan.py 同款引导：src 必须优先于 site-packages ------------------------
_ROOT = Path(__file__).resolve().parent.parent
_SRC = str((_ROOT / "src").resolve())
while _SRC in sys.path:
    sys.path.remove(_SRC)
sys.path.insert(0, _SRC)

#: 真实 stdout 只在最后写 JSON 时用；执行期 sys.stdout 被重定向到 stderr。
_REAL_STDOUT = sys.stdout

SCHEMA = "vulnclaw.purge_bridge/1"

#: 退出码（与模块 docstring 逐字一致；改这里必须同步改文档）。
EXIT_OK = 0
EXIT_EMPTY = 1
EXIT_USAGE = 2
EXIT_SCOPE = 3
EXIT_ERROR = 4

#: 每条结果都必须带这些键（坏输入也一样），purge 侧才能写无分支的解析器。
ENVELOPE_KEYS = (
    "schema", "ok", "capability", "exit_code", "target", "generated_at",
    "elapsed_ms", "result_count", "data", "errors", "warnings",
)

#: 角色 -> 允许的能力（文档与实现共用同一张表，避免"文档说能用、代码没实现"）。
ROLE_CAPABILITIES = {
    "recon": ["scope", "recon", "assess"],
    "assess": ["scope", "assess", "recon"],
    "vuln-scan": ["scope", "vulnscan", "ingest"],
    "exploit": ["scope", "findings", "ingest"],
    "internal": [],  # vulnclaw 不做后渗透：内网渗透走 purge 自己的 fscan/gogo/suo5
}

#: recon / assess 落进 JSON 的响应头白名单（稳定、可枚举、不含 Cookie 值）。
_HEADER_WHITELIST = (
    "server", "x-powered-by", "content-type", "content-length", "location",
    "via", "x-cache", "x-generator",
)


# ============================================================
# 信封与错误
# ============================================================

class BridgeUsageError(Exception):
    """用法错误（-> EXIT_USAGE）。"""


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _envelope(capability: str, *, target: str = "", data=None,
              errors=None, warnings=None, result_count=None,
              code: int = EXIT_OK, ok: bool = True, elapsed_ms: int = 0) -> dict:
    """构造固定形状信封。**所有**键恒存在（purge 侧不写 if-分支）。"""
    errs = list(errors or [])
    warns = list(warnings or [])
    if result_count is None:
        result_count = 0
        if isinstance(data, dict):
            for key in ("items", "candidates", "findings", "assets", "results"):
                if isinstance(data.get(key), list):
                    result_count = len(data[key])
                    break
        elif isinstance(data, list):
            result_count = len(data)
    return {
        "schema": SCHEMA,
        "ok": bool(ok) and not errs,
        "capability": capability,
        "exit_code": int(code),
        "target": str(target or ""),
        "generated_at": _now_iso(),
        "elapsed_ms": int(elapsed_ms),
        "result_count": int(result_count),
        "data": data if data is not None else {},
        "errors": errs,
        "warnings": warns,
    }


def _err(stage: str, exc, **extra) -> dict:
    """错误条目：stage/message 恒存在，长文本截断但绝不吞掉。"""
    return {"stage": str(stage), "message": str(exc)[:800], **extra}


def _emit(payload: dict, code: int, ascii_only: bool = False) -> int:
    """唯一出口：**始终 UTF-8 字节**写 stdout。

    WHY 必须走 buffer：Windows 控制台 / 重定向文件默认 cp936，`stream.write(中文)`
    会写出 **GBK 字节**（不是 UTF-8），purge 侧 `json.load` 直接 UnicodeDecodeError。
    实测踩过：`... 1>vulnscan.json` 得到的文件在 position 969 处非 UTF-8。
    """
    payload["exit_code"] = int(code)
    payload["ok"] = bool(payload.get("ok")) and int(code) in (EXIT_OK, EXIT_EMPTY)
    text = json.dumps(payload, ensure_ascii=bool(ascii_only), indent=2, default=str)
    data = (text + "\n").encode("utf-8", "replace")
    buf = getattr(_REAL_STDOUT, "buffer", None)
    try:
        if buf is not None:
            buf.write(data)
            buf.flush()
        else:  # 极少见：流被替换成无 buffer 的对象
            _REAL_STDOUT.write(data.decode("utf-8", "replace"))
            _REAL_STDOUT.flush()
    except Exception:  # noqa: BLE001 - 连 buffer 写都失败：只能放弃，但绝不返回成功码
        try:
            sys.stderr.write("[purge_bridge] stdout 写入失败，JSON 未输出\n")
        except Exception:  # noqa: BLE001
            pass
        return EXIT_ERROR
    return int(code)


# ============================================================
# 引导 vulnclaw（懒加载：scope 不该为跑闸门而加载 95 个引擎）
# ============================================================

def _bootstrap() -> None:
    """numpy 兼容桩必须早于任何 vulnclaw 子模块（3.13+/Windows 防 import 段错误）。"""
    from vulnclaw.core.numpy_compat import install_numpy_compat_stub_if_needed
    install_numpy_compat_stub_if_needed()


# ============================================================
# scope 闸门（EXIT_SCOPE 的唯一来源）
# ============================================================

def check_scope(target: str, authz_file: str = "") -> dict:
    """目标是否在范围内。口径由 vulnclaw 自己给出，本函数不另立标准。

    复用：
      - core.http_client.url_in_scope —— ALLOWED_SCOPE 口径（域名/子域/CIDR/回环豁免）；
      - core.authz_doc.target_in_authorization —— 授权书白名单（空白名单 = 不构成授权）。
    """
    out = {
        "target": str(target or ""),
        "in_scope": False,
        "reason": "",
        "scope_entries": [],
        "scope_source": "",
        "authz_file": str(authz_file or ""),
        "authz_ok": None,
        "authz_reason": "",
    }
    tgt = str(target or "").strip()
    if not tgt:
        out["reason"] = "empty_target"
        return out
    try:
        from vulnclaw.core.http_client import parse_scope, url_in_scope
    except Exception as exc:  # noqa: BLE001 - 读不到口径 => 拒绝（不能假设"无需授权"）
        out["reason"] = "scope_unavailable: " + str(exc)[:200]
        return out

    if authz_file:
        try:
            from vulnclaw.core import authz_doc as _ad
            ok, reason, doc = _ad.load_and_verify(authz_file)
            out["authz_ok"] = bool(ok)
            out["authz_reason"] = str(reason or "")[:300]
            if not ok:
                out["reason"] = "authz_invalid: " + str(reason or "")[:200]
                return out
            entries = _ad.authorization_targets(doc)
            out["scope_entries"] = list(entries)
            out["scope_source"] = "authz_file"
            hit = _ad.target_in_authorization(tgt, entries=entries)
            out["in_scope"] = bool(hit)
            out["reason"] = "" if hit else "not_in_authz_whitelist"
            return out
        except Exception as exc:  # noqa: BLE001 - 授权书路径异常 => 拒绝
            out["reason"] = "authz_error: " + str(exc)[:200]
            return out

    try:
        entries = parse_scope()
    except Exception as exc:  # noqa: BLE001
        out["reason"] = "scope_parse_error: " + str(exc)[:200]
        return out
    out["scope_entries"] = list(entries)
    if not entries:
        out["scope_source"] = "unconfigured"
        out["in_scope"] = True
        out["reason"] = "scope_not_configured: ALLOWED_SCOPE 为空，按既有口径不限制"
        return out
    out["scope_source"] = "allowed_scope"
    try:
        hit = url_in_scope(tgt, entries)
    except Exception as exc:  # noqa: BLE001
        out["reason"] = "scope_check_error: " + str(exc)[:200]
        return out
    out["in_scope"] = bool(hit)
    out["reason"] = "" if hit else "not_in_allowed_scope"
    return out


def _gate(target: str, authz_file: str = "") -> dict:
    """发包类命令的前置闸门。"""
    return check_scope(target, authz_file)


# ============================================================
# 共享小工具
# ============================================================

def _pick_headers(headers) -> dict:
    """白名单抽取响应头（小写键、稳定排序、不回传 Cookie 值）。"""
    picked = {}
    try:
        items = dict(headers or {})
    except Exception:  # noqa: BLE001
        return picked
    lowered = {str(k).lower(): v for k, v in items.items()}
    for name in _HEADER_WHITELIST:
        if name in lowered and lowered[name] is not None:
            picked[name] = str(lowered[name])[:300]
    return dict(sorted(picked.items()))


def _title_of(body: str) -> str:
    """轻量取 <title>（purge 侧只要一个可读标签）。"""
    try:
        import re as _re
        m = _re.search(r"<title[^>]*>(.*?)</title>", str(body or ""), _re.I | _re.S)
        if not m:
            return ""
        return " ".join(m.group(1).split())[:160]
    except Exception:  # noqa: BLE001
        return ""


def _tech_stack(headers: dict, body: str) -> list:
    """复用 vulnclaw 自己的技术栈识别（phases_recon._detect_tech），不自造指纹表。"""
    try:
        from vulnclaw.ai.orchestration.phases.phases_recon import _detect_tech
        techs = _detect_tech(None, dict(headers or {}), str(body or ""))
        return [str(t) for t in (techs or [])][:10]
    except Exception:  # noqa: BLE001 - 复用失败就只用两个头，绝不编造
        out = []
        h = {str(k).lower(): v for k, v in dict(headers or {}).items()}
        if h.get("server"):
            out.append(str(h["server"])[:80])
        if h.get("x-powered-by"):
            out.append(str(h["x-powered-by"])[:80])
        return out


def _waf_of(headers: dict, body: str) -> str:
    try:
        from vulnclaw.core.utils import detect_waf
        return str(detect_waf(dict(headers or {}), str(body or "")) or "")
    except Exception:  # noqa: BLE001
        return ""


def _asset_score(url: str, status: int, ctype: str, clen: int,
                 techs: list, headers: dict, params: list) -> int:
    """复用 core.scanner.score_asset_enhanced（0-100），不另造评分口径。"""
    try:
        from vulnclaw.core.scanner import score_asset_enhanced
        return int(score_asset_enhanced(
            url=url, status=int(status or 0), content_type=str(ctype or ""),
            content_length=int(clen or 0), tech_stack=list(techs or []),
            headers=dict(headers or {}), has_auth=False, params=list(params or []),
        ))
    except Exception:  # noqa: BLE001 - 评分失败记 0（不让它变成假高分）
        return 0


def _priority(score: int) -> str:
    if score >= 70:
        return "P0"
    if score >= 50:
        return "P1"
    if score >= 30:
        return "P2"
    return "P3"


def _normalize_target(url: str) -> str:
    t = str(url or "").strip()
    if not t:
        return ""
    if "://" not in t:
        t = "http://" + t
    return t


async def _probe(url: str, timeout: float = 10.0, attempts: int = 2) -> dict:
    """单 URL 活体探测。任何异常都进 notes，绝不返回空壳假装探测过。

    attempts>1：单发探测在回环/本机靶场上会被上一轮连接或 QPS 限速撞掉（实测
    status=0 但服务是活的），而 purge 把 status=0 读成"目标不可达" -> 会整条线
    误判。**重试是收集侧的责任**：宁可多花 1 个 RTT，也不返回假阴性。
    """
    res = {
        "url": url, "status": 0, "ok_http": False,
        "content_type": "", "content_length": 0, "title": "",
        "server": "", "powered_by": "", "tech_stack": [], "waf": "",
        "headers": {}, "elapsed_ms": 0, "notes": [],
    }
    started = time.monotonic()
    last_exc = None
    payload = None
    for attempt in range(max(1, int(attempts))):
        try:
            from vulnclaw.core.utils import async_get
            payload = await async_get(url, timeout=timeout, no_retry=True)
            if payload and int(payload[0] or 0) > 0:
                break
            last_exc = "status=0"
        except Exception as exc:  # noqa: BLE001 - 记录最后一次异常，按 attempts 重试
            last_exc = exc
            payload = None
        if attempt + 1 < max(1, int(attempts)):
            await asyncio.sleep(0.4 * (attempt + 1))
    try:
        if payload is None or int(payload[0] or 0) <= 0:
            raise RuntimeError("probe_failed: " + str(last_exc)[:200])
        status, text, headers = payload
        body = text or ""
        hdrs = dict(headers or {})
        lowered = {str(k).lower(): v for k, v in hdrs.items()}
        res.update({
            "status": int(status or 0),
            "ok_http": 200 <= int(status or 0) < 400,
            "content_type": str(lowered.get("content-type") or "")[:120],
            "content_length": len(body.encode("utf-8", "replace")),
            "title": _title_of(body),
            "server": str(lowered.get("server") or "")[:120],
            "powered_by": str(lowered.get("x-powered-by") or "")[:120],
            "tech_stack": _tech_stack(hdrs, body),
            "waf": _waf_of(hdrs, body),
            "headers": _pick_headers(hdrs),
        })
    except Exception as exc:  # noqa: BLE001 - 探测失败必须可见
        res["notes"].append("probe_failed: " + str(exc)[:300])
    res["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return res


# ============================================================
# 能力 1：scope
# ============================================================

def cmd_scope(args):
    targets = [t for t in ([args.target] if args.target else []) + list(args.targets or []) if t]
    if not targets:
        raise BridgeUsageError("scope 需要 --target 或 --targets（空格分隔）")
    items = [check_scope(t, args.authz_file or "") for t in targets]
    denied = [i for i in items if not i["in_scope"]]
    data = {"items": items, "denied": len(denied), "allowed": len(items) - len(denied)}
    if denied:
        errs = [_err("scope", "目标不在范围内: " + i["target"], reason=i["reason"])
                for i in denied]
        return _envelope("scope", target=",".join(targets), data=data,
                         errors=errs, result_count=len(items), code=EXIT_SCOPE), EXIT_SCOPE
    return _envelope("scope", target=",".join(targets), data=data,
                     result_count=len(items)), EXIT_OK


# ============================================================
# 能力 2：recon（-> recon 角色）
# ============================================================

def cmd_recon(args):
    if not args.target:
        raise BridgeUsageError("recon 需要 --target <url>")
    target = _normalize_target(args.target)
    gate = _gate(target, args.authz_file or "")
    if not gate["in_scope"]:
        return _envelope("recon", target=target, data={"scope": gate},
                         errors=[_err("scope", "目标不在范围内", reason=gate["reason"])],
                         code=EXIT_SCOPE), EXIT_SCOPE

    async def _run():
        return await _probe(target, float(args.timeout))

    probe = asyncio.run(_run())
    probe["asset_score"] = _asset_score(
        probe["url"], probe["status"], probe["content_type"], probe["content_length"],
        probe["tech_stack"], probe["headers"], [])
    probe["priority"] = _priority(probe["asset_score"])
    data = {"scope": gate, "asset": probe}
    warnings = list(probe.get("notes") or [])
    code = EXIT_OK if probe["status"] else EXIT_EMPTY
    errors = [] if probe["status"] else [
        _err("http", "探测无响应（status=0）：该目标不得被当作已扫过")]
    return _envelope("recon", target=target, data=data, errors=errors,
                     warnings=warnings, result_count=1 if probe["status"] else 0,
                     code=code), code


# ============================================================
# 能力 3：assess（-> assess 角色：资产/指纹 + 先打谁）
# ============================================================

def _read_urls(args) -> list:
    urls = []
    for u in (args.url or []):
        if str(u).strip():
            urls.append(str(u).strip())
    src = args.urls or ""
    if src:
        try:
            if src == "-":
                text = sys.stdin.read()
            else:
                p = Path(src)
                if not p.is_file():
                    raise BridgeUsageError("--urls 文件不存在: " + src)
                text = p.read_text(encoding="utf-8", errors="replace")
        except BridgeUsageError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise BridgeUsageError("--urls 读取失败: " + str(exc)) from exc
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            urls.append(line)
    seen, out = set(), []
    for u in urls:
        n = _normalize_target(u)
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def cmd_assess(args):
    urls = _read_urls(args)
    if not urls:
        raise BridgeUsageError("assess 需要 --urls <file|-> 或 --url <u>（可重复）")
    try:
        limit = int(args.limit or 64)
    except (TypeError, ValueError) as exc:
        raise BridgeUsageError("--limit 必须是整数") from exc
    urls = urls[:limit]

    denied = []
    for u in urls:
        g = _gate(u, args.authz_file or "")
        if not g["in_scope"]:
            denied.append({"url": u, "scope": g})
    if denied:
        return _envelope("assess", target="", data={"denied": denied, "assets": []},
                         errors=[_err("scope", "批量中有越界目标，整批拒绝",
                                      count=len(denied))],
                         code=EXIT_SCOPE), EXIT_SCOPE

    async def _run():
        sem = asyncio.Semaphore(max(1, int(args.concurrency or 4)))

        async def _one(u):
            async with sem:
                return await _probe(u, float(args.timeout))

        return await asyncio.gather(*[_one(u) for u in urls], return_exceptions=True)

    raw = asyncio.run(_run())
    assets, notes = [], []
    for u, item in zip(urls, raw):
        if isinstance(item, BaseException):
            notes.append("probe_error: " + str(item)[:200])
            assets.append({"url": u, "status": 0, "asset_score": 0, "priority": "P3",
                           "tech_stack": [], "title": "", "waf": "",
                           "notes": ["probe_exception"]})
            continue
        item["asset_score"] = _asset_score(
            item["url"], item["status"], item["content_type"], item["content_length"],
            item["tech_stack"], item["headers"], [])
        item["priority"] = _priority(item["asset_score"])
        notes.extend(item.get("notes") or [])
        assets.append(item)
    # 先打谁：分数降序，同分按 URL 字典序（稳定排序，结果可复现）
    assets.sort(key=lambda a: (-int(a.get("asset_score") or 0), str(a.get("url") or "")))
    if args.top:
        assets = assets[: max(1, int(args.top))]
    alive = [a for a in assets if int(a.get("status") or 0)]
    code = EXIT_OK if alive else EXIT_EMPTY
    data = {"assets": assets, "alive": len(alive), "requested": len(urls)}
    return _envelope("assess", target="", data=data, result_count=len(assets),
                     warnings=notes[:50], code=code), code


# ============================================================
# 能力 4：vulnscan（-> vuln-scan 角色：候选队列 + 证据包）
# ============================================================

#: 默认候选引擎：覆盖"暴露面 + 参数型"两条最常用起点，全部是确定性引擎。
DEFAULT_ENGINES = (
    "security_headers", "exposure_fingerprint", "info_leak",
    "cors", "crlf", "open_redirect", "csrf", "idor_dual_session",
)


def _evidence_package(finding: dict, target: str) -> dict:
    """复用 core.adjudication.build_evidence_package（唯一证据口径）。

    引擎 finding 通常不带 url（scan_runner 出报告时才补），这里补的 url 是
    **我们实际请求的那个 target** —— 属已记录事实，不是推断；来源写在
    candidate.url_origin 里，复核者可分辨。
    """
    f = dict(finding or {})
    url_origin = "finding"
    if not str(f.get("url") or "").strip():
        f["url"] = target
        url_origin = "request_target"
    try:
        from vulnclaw.core.adjudication import build_evidence_package
        pkg = build_evidence_package(f)
    except Exception as exc:  # noqa: BLE001 - 证据包失败必须可见
        pkg = {"case_id": "", "claim": "", "reconstructable": False,
               "missing": [], "error": str(exc)[:300]}
    pkg["_url_origin"] = url_origin
    return pkg


def cmd_vulnscan(args):
    if not args.target:
        raise BridgeUsageError("vulnscan 需要 --target <url>")
    target = _normalize_target(args.target)
    gate = _gate(target, args.authz_file or "")
    if not gate["in_scope"]:
        return _envelope("vulnscan", target=target, data={"scope": gate, "candidates": []},
                         errors=[_err("scope", "目标不在范围内", reason=gate["reason"])],
                         code=EXIT_SCOPE), EXIT_SCOPE

    engines = [e.strip() for e in (args.engines or "").split(",") if e.strip()]
    if not engines:
        engines = list(DEFAULT_ENGINES)

    # 引擎名先校验：拼错名字是**用法错**（rc=2），不是"跑崩了"（rc=4）。
    # 不校验的话 run_engine 抛 ValueError -> 全部引擎失败 -> rc=4，purge 侧会把
    # "我把引擎名写错了"误读成"扫描器坏了"。
    try:
        from vulnclaw.core.scanner import get_all_engines
        known = set()
        for _eng in get_all_engines():
            known.add(_eng.name)
    except Exception as exc:  # noqa: BLE001 - 引擎清单都取不到 => 执行错误
        return _envelope("vulnscan", target=target,
                         data={"scope": gate, "candidates": []},
                         errors=[_err("engine_inventory", exc)],
                         code=EXIT_ERROR), EXIT_ERROR
    unknown = [e for e in engines if e not in known]
    if unknown:
        raise BridgeUsageError(
            "未知引擎: " + ", ".join(unknown)
            + "（共 " + str(len(known)) + " 个可用引擎；见 MCP engine.list / tools 清单）")

    async def _run():
        from vulnclaw.core.scanner import run_engine
        results = []
        for name in engines:
            t0 = time.monotonic()
            try:
                out = await asyncio.wait_for(
                    run_engine(name, target=target, param=(args.param or None)),
                    timeout=float(args.timeout))
                results.append({"engine": name, "ok": True, "count": len(out or []),
                                "findings": list(out or []),
                                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                                "error": ""})
            except asyncio.TimeoutError:
                results.append({"engine": name, "ok": False, "count": 0, "findings": [],
                                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                                "error": "timeout>" + str(args.timeout) + "s"})
            except Exception as exc:  # noqa: BLE001 - 单引擎失败不影响其它（但必须报）
                results.append({"engine": name, "ok": False, "count": 0, "findings": [],
                                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                                "error": str(exc)[:300]})
        return results

    try:
        results = asyncio.run(_run())
    except Exception as exc:  # noqa: BLE001 - 连引擎层都起不来 => 执行错误
        return _envelope("vulnscan", target=target, data={"scope": gate, "candidates": []},
                         errors=[_err("engine_runtime", exc)],
                         code=EXIT_ERROR), EXIT_ERROR

    candidates, errors = [], []
    engines_run, engines_failed = [], []
    for r in results:
        if r["ok"]:
            engines_run.append(r["engine"])
        else:
            engines_failed.append({"engine": r["engine"], "error": r["error"]})
            errors.append(_err("engine:" + r["engine"], r["error"]))
        for idx, f in enumerate(r["findings"]):
            pkg = _evidence_package(f, target)
            ev = pkg.get("evidence") or {}
            cand = {
                "candidate_id": pkg.get("case_id") or (r["engine"] + "#" + str(idx)),
                "engine": r["engine"],
                "url": str(ev.get("url") or target),
                "url_origin": pkg.get("_url_origin", "finding"),
                "type": str(ev.get("type") or f.get("type") or ""),
                "severity": str(f.get("severity") or
                                (pkg.get("context") or {}).get("severity") or ""),
                "parameter": str(ev.get("parameter") or ""),
                "verdict": str(f.get("verdict") or ""),
                "confidence": str(f.get("confidence") or ""),
                "claim": str(pkg.get("claim") or ""),
                "reconstructable": bool(pkg.get("reconstructable")),
                "missing": list(pkg.get("missing") or []),
                "evidence_package": {k: v for k, v in pkg.items()
                                     if not str(k).startswith("_")},
            }
            candidates.append(cand)

    candidates.sort(key=lambda c: (c["engine"], c["candidate_id"]))
    data = {
        "scope": gate,
        "engines_requested": engines,
        "engines_run": engines_run,
        "engines_failed": engines_failed,
        "candidates": candidates,
        "reconstructable_count": sum(1 for c in candidates if c["reconstructable"]),
    }
    code = EXIT_OK if candidates else EXIT_EMPTY
    if not engines_run:
        code = EXIT_ERROR  # 一个引擎都没跑成：执行错误，不是"没扫到"
    return _envelope("vulnscan", target=target, data=data, errors=errors,
                     result_count=len(candidates), code=code), code


# ============================================================
# 能力 5：findings（-> exploit 角色：已确认 finding + PoC）
# ============================================================

#: 认定"已确认"的标志位（任一为真）。与报告的 verified_findings 口径一致。
_CONFIRM_FLAGS = ("verified", "reproduced", "cross_confirmed", "oob_success")
_CONFIRM_VERDICTS = ("confirmed", "verified", "reproduced")


def _is_confirmed(f: dict) -> bool:
    for k in _CONFIRM_FLAGS:
        if bool(f.get(k)):
            return True
    return str(f.get("verdict") or "").strip().lower() in _CONFIRM_VERDICTS


def _load_json_arg(path: str):
    if not path:
        raise BridgeUsageError("需要 --report / --queue / --input <path>")
    try:
        if path == "-":
            return json.loads(sys.stdin.read())
        p = Path(path)
        if not p.is_file():
            raise BridgeUsageError("输入文件不存在: " + path)
        return json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except BridgeUsageError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise BridgeUsageError("输入不是合法 JSON: " + str(exc)) from exc


def cmd_findings(args):
    payload = _load_json_arg(args.report or args.queue or "")
    target = ""
    raw = []
    # 允许直接喂 vulnscan 的信封输出：先解包 data，再按 candidates 处理。
    if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        target = str(payload.get("target") or "")
        payload = payload["data"]
    if isinstance(payload, dict):
        target = str(payload.get("target") or target or "")
        raw = (payload.get("vulnerabilities") or payload.get("findings")
               or payload.get("candidates") or [])
    elif isinstance(payload, list):
        raw = payload
    else:
        raise BridgeUsageError("输入结构不认识：需要报告对象或 findings 数组")
    if not isinstance(raw, list):
        raise BridgeUsageError("vulnerabilities/findings 不是数组")

    confirmed, skipped = [], 0
    for f in raw:
        if not isinstance(f, dict):
            skipped += 1
            continue
        if not _is_confirmed(f):
            continue
        pkg = _evidence_package(f, target or str(f.get("url") or ""))
        ev = pkg.get("evidence") or {}
        confirmed.append({
            "case_id": pkg.get("case_id") or "",
            "url": str(ev.get("url") or f.get("url") or ""),
            "type": str(f.get("type") or ""),
            "severity": str(f.get("severity") or ""),
            "parameter": str(f.get("parameter") or ""),
            "engine": str(f.get("engine") or f.get("source") or ""),
            "verdict": str(f.get("verdict") or ""),
            "verified": bool(f.get("verified")),
            "reproduced": bool(f.get("reproduced")),
            "cross_confirmed": bool(f.get("cross_confirmed")),
            "oob_success": bool(f.get("oob_success")),
            "poc_file": str(f.get("poc_file") or ""),
            "poc_sha256": str(f.get("poc_sha256") or ""),
            "reproduce_command": str(f.get("curl_command")
                                     or f.get("reproduce_command") or ""),
            "observed_evidence": str(ev.get("observed_evidence") or ""),
            "reconstructable": bool(pkg.get("reconstructable")),
            "missing": list(pkg.get("missing") or []),
            "evidence_package": {k: v for k, v in pkg.items()
                                 if not str(k).startswith("_")},
        })
    # 有 PoC / 复现命令的排前面（exploit 角色第一眼要能直接复现）
    confirmed.sort(key=lambda c: (not bool(c["poc_file"] or c["reproduce_command"]),
                                  c["case_id"]))
    if args.top:
        confirmed = confirmed[: max(1, int(args.top))]
    code = EXIT_OK if confirmed else EXIT_EMPTY
    data = {"source_file": args.report or args.queue or "",
            "total_in_report": len(raw), "skipped_non_object": skipped,
            "findings": confirmed}
    warnings = []
    if not confirmed and raw:
        warnings.append("报告有 " + str(len(raw)) +
                        " 条记录，但没有一条带 confirmed 标志"
                        "（verified/reproduced/cross_confirmed/oob_success）—— 别把候选当成果")
    return _envelope("findings", target=target, data=data,
                     result_count=len(confirmed), warnings=warnings,
                     code=code), code


# ============================================================
# 能力 6：ingest（回流裁决层，复用 C1 入站桥）
# ============================================================

LEDGER_NAME = "purge_ingest.jsonl"


def _ingest_ledger_path() -> Path:
    from vulnclaw.paths import RUNTIME_DIR
    p = Path(RUNTIME_DIR) / "audit"
    p.mkdir(parents=True, exist_ok=True)
    return p / LEDGER_NAME


def _hypotheses_path() -> Path:
    """与 MCP hypothesis.create 落盘同一份台账（消费侧 phases_report 已在读）。"""
    from vulnclaw.core.policy_ledger import LEDGER_DIR
    return Path(LEDGER_DIR) / "agent_hypotheses.jsonl"


def cmd_ingest(args):
    if not args.input:
        raise BridgeUsageError("ingest 需要 --input <file|->")
    role = str(args.role or "unknown").strip().lower()
    if role not in ROLE_CAPABILITIES:
        raise BridgeUsageError("不认识的 --role: " + role +
                               "（合法值: " + ", ".join(ROLE_CAPABILITIES) + "）")
    payload = _load_json_arg(args.input)
    bridge_source = "purge-redteam/" + role

    try:
        from vulnclaw.core.adjudication import import_external_finding
        result = import_external_finding(payload, agent_default=bridge_source,
                                         strict=bool(args.strict))
    except Exception as exc:  # noqa: BLE001 - 导入器起不来必须可见
        return _envelope("ingest", data={"accepted": 0, "items": []},
                         errors=[_err("importer", exc)],
                         code=EXIT_ERROR), EXIT_ERROR

    items = result.get("items") or []
    for it in items:
        if isinstance(it, dict):
            # 来源标记：bridge_source 由本桥写死，不取外部自述（防洗白）
            it["bridge_source"] = bridge_source
            prov = it.get("external_agent_provenance")
            if isinstance(prov, dict):
                # 外部自述的 agent 保留在 declared_agent（原始记录），bridge_source 才是
                # 权威来源标记 —— 外部 JSON 里写 agent="internal" 也不能洗白自己。
                declared = str(prov.get("agent") or "")
                if declared and declared != bridge_source:
                    prov["declared_agent"] = declared
                prov["agent"] = bridge_source
                prov["bridge"] = "scripts/purge_bridge.py"
                prov["purge_role"] = role
                prov["bridge_source"] = bridge_source

    accepted = [i for i in items if isinstance(i, dict) and not i.get("rejected")]
    errors = []
    if result.get("rejected_count"):
        errors.append(_err("importer", "有记录被拒（见 items[].reject_reason）",
                           rejected=result.get("rejected_count")))

    hypotheses_written = 0
    ledger_written = 0
    ledger_path = _ingest_ledger_path()
    hyp_path = _hypotheses_path()
    try:
        with open(ledger_path, "a", encoding="utf-8") as fh:
            for it in accepted:
                row = {
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "source": bridge_source,
                    "source_origin": it.get("source_origin") or "external_agent",
                    "role": role,
                    "case_id": it.get("case_id") or "",
                    "claim": it.get("claim") or "",
                    "reconstructable": bool(it.get("reconstructable")),
                    "missing": list(it.get("missing") or []),
                    "input_sha256": it.get("input_sha256") or "",
                    "target": args.target or "",
                }
                fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
                ledger_written += 1
    except Exception as exc:  # noqa: BLE001 - 台账写不进必须报
        errors.append(_err("ledger", exc, path=str(ledger_path)))

    if args.to_hypotheses and accepted:
        try:
            with open(hyp_path, "a", encoding="utf-8") as fh:
                for it in accepted:
                    ev = it.get("evidence") or {}
                    if not (ev.get("url") and ev.get("type")):
                        continue  # 消费侧要 url+type 才能推进状态机
                    row = {
                        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                        "hypothesis_id": (it.get("case_id") or "").replace("case_ext_", "purge_"),
                        "kind": "finding",
                        "reason": "agent_hypothesis",
                        "scan_id": "",
                        "target": args.target or "",
                        "url": ev.get("url") or "",
                        "param": ev.get("parameter") or "",
                        "vuln_type": ev.get("type") or "",
                        "payload": ev.get("payload_or_poc") or "",
                        "rationale": (it.get("aux_text") or "")[:500],
                        "confidence": None,
                        "extra": {
                            "source": bridge_source,
                            "source_origin": "external_agent",
                            "case_id": it.get("case_id") or "",
                            "purge_role": role,
                            "reconstructable": bool(it.get("reconstructable")),
                        },
                        "note": "purge 桥回流；落台账前不验证，由下一次扫描的验证层推进。",
                    }
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                    hypotheses_written += 1
        except Exception as exc:  # noqa: BLE001
            errors.append(_err("hypotheses", exc, path=str(hyp_path)))

    data = {
        "role": role,
        "bridge_source": bridge_source,
        "source_origin": result.get("source_origin"),
        "payload_shape": result.get("payload_shape"),
        "count": result.get("count", 0),
        "accepted": result.get("accepted", 0),
        "rejected_count": result.get("rejected_count", 0),
        "summary": result.get("summary") or {},
        "ledger": str(ledger_path),
        "ledger_rows": ledger_written,
        "hypotheses_ledger": str(hyp_path),
        "hypotheses_rows": hypotheses_written,
        "items": items,
    }
    if not accepted:
        code = EXIT_EMPTY
    elif result.get("ok") is False:
        code = EXIT_ERROR
    else:
        code = EXIT_OK
    return _envelope("ingest", target=args.target or "", data=data, errors=errors,
                     result_count=len(accepted), code=code), code


# ============================================================
# 能力 7：verify —— purge 覆盖元数据的契约自检（P2-7）
# ============================================================
#
# 病灶（docs/design/TOOL_FUSION_AND_UPDATE_POLICY.md §5）：
#   `$DSH_HOME/dsh-purge/override-state.json` 里写 `customized:false`（= "没被用户改过，
#   可以安全覆盖"），而磁盘上 `$DSH_HOME/prompt-inject.md` 的正文可能**确实已被改动**。
#   元数据与真实文件状态一矛盾，任何"更新/覆盖"决定就建立在假前提上：
#   一次 update 就能把本地补丁**静默回滚**，而且事后没有任何东西会报错。
#
# 本能力只做**读**：把元数据声称的 sha256 与磁盘实际 sha256 逐文件比对，不一致就报
# MISMATCH + 非零退出码（EXIT_ERROR）。它**不修**任何东西 —— 修法（保留谁、重写
# override-state）必须由人决定，脚本只负责让矛盾**可见**。
#
# ⚠️ 边界（如实写在这里，不靠记忆）：
#   - 只覆盖 `customized` 语义所指向的那**一个**文件（prompt-inject.md）。
#   - 不覆盖 `update.js` 的 `COPY_NAMES`（含 "lib" ⇒ rm -rf lib）这一类**更新期**风险：
#     那个文件在 dsh 宿主安装目录里（`.../dsh-purge-community/lib/update-install.js`），
#     不在本仓库，本脚本无法也不应去改它。要在本仓守住这条，只能靠"更新前自检"这件事
#     本身：本命令就是那个可被更新流程/CI 调用的检查点。

#: 默认的 purge 元数据文件相对 $DSH_HOME 的路径（与 dsh-purge 的
#: `core.js:overrideStatePath` 同一位置；改这里必须两边对得上）。
PURGE_OVERRIDE_STATE_REL = ("dsh-purge", "override-state.json")


def _dsh_home_default() -> str:
    """$DSH_HOME 的默认值：环境变量优先，否则 ~/.dsh（dsh 宿主的既有约定）。"""
    try:
        env = str(os.environ.get("DSH_HOME") or "").strip()
    except Exception:  # noqa: BLE001
        env = ""
    if env:
        return env
    try:
        return str(Path(os.path.expanduser("~")) / ".dsh")
    except Exception:  # noqa: BLE001
        return ""


def _sha256_of_file(path: Path) -> str:
    """文件的 sha256（小写 hex）。读不到 ⇒ 空串（**不**用异常表达"读不到"）。

    为什么读不到要返回空串而不是抛：调用方必须能区分
    "文件不存在 / 不可读（unverifiable）" 与 "有文件但 hash 不符（MISMATCH）"。
    这两件事的处置完全不同（前者是缺证据，后者是证据与声明冲突）。
    """
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:  # noqa: BLE001
        return ""


def _normalize_override(text: str) -> str:
    """**必须与 dsh-purge `core.js:normalizeOverride` 逐字同义**。

    那边是 `String(text ?? "").replace(/\\r\\n/g, "\\n").trim()`。
    这里的口径差异会直接变成假 MISMATCH：Windows 上文件是 CRLF、那边先在内存里归一，
    所以**必须**先 CRLF→LF 再 trim，否则本机恒报不符。实测（2026-10-25）：
    磁盘 raw sha256 = 1757f177…，元数据 hash = 111bcf3a…；
    归一后 sha256 = 111bcf3a… 与元数据一致 ⇒ 归一这一步是必需的，不是讲究。
    """
    return str(text or "").replace("\r\n", "\n").strip()


def _sha256_of_normalized_text(path: Path) -> str:
    """按 dsh-purge 的口径（CRLF→LF + trim）算文本 sha256。读不到 ⇒ 空串。"""
    try:
        raw = path.read_bytes()
    except Exception:  # noqa: BLE001
        return ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        # 非 UTF-8：按 replace 解码会让 hash 无意义 ⇒ 宁可如实报"不可校验"。
        return ""
    return hashlib.sha256(_normalize_override(text).encode("utf-8")).hexdigest()


def verify_purge_metadata(*, dsh_home: str = "", state_file: str = "",
                          override_file: str = "") -> dict:
    """purge 覆盖元数据 vs 磁盘真实文件的**契约自检**（只读）。

    判定（每一条都显式落进返回值，不做隐含推断）：
      status="MISMATCH"     元数据 hash 与磁盘归一后 sha256 **不等** ⇒ 元数据在撒谎
      status="MATCH"        两者相等 ⇒ 自检通过
      status="UNVERIFIABLE" 元数据文件 / 目标文件 / hash 字段缺失、或文件不可读
                            ⇒ **不是通过**（缺证据 ≠ 没问题），但也不是"冲突"
      status="NO_METADATA"  元数据文件不存在（该机器没装 purge 或从未写入）

    关键设计：`customized:false` **不**参与"是否通过"的判定。
      `customized` 是"用户有没有手改"的**意图声明**；hash 一致才是"磁盘内容 == 元数据
      声称的内容"的**事实**。P2-7 的病灶恰恰是"customized 说没改、文件已改"，
      所以自检必须锚在 hash 上，不能锚在 customized 上 —— 否则守卫会和病灶一起说谎。

    返回（键恒存在）：
      ok            status == "MATCH"（**只有 MATCH 算通过**）
      status        上面四档之一
      checked_at    ISO 时间戳
      dsh_home / state_path / override_path
      claimed / actual / actual_raw_sha256 / normalized
      customized    元数据里的原始值（只回报，不参与判定）
      reasons[]     人可读的原因（MISMATCH 时必有一条写明两边 hash）
      files[]       逐文件核对明细（供上层/报告直接渲染）
    """
    started = time.monotonic()
    home = str(dsh_home or "").strip() or _dsh_home_default()
    out = {
        "ok": False,
        "status": "UNVERIFIABLE",
        "checked_at": _now_iso(),
        "dsh_home": home,
        "state_path": "",
        "override_path": "",
        "claimed": "",
        "actual": "",
        "actual_raw_sha256": "",
        "normalized": True,
        "customized": None,
        "reasons": [],
        "files": [],
        "elapsed_ms": 0,
    }
    try:
        # ---- 定位元数据文件 ----
        state_path = Path(state_file) if str(state_file or "").strip() else (
            Path(home).joinpath(*PURGE_OVERRIDE_STATE_REL) if home else None)
        if state_path is None:
            out["reasons"].append("无法确定 override-state.json 路径（DSH_HOME 为空且无可传 --state-file）")
            return out
        out["state_path"] = str(state_path)
        if not state_path.exists():
            out["status"] = "NO_METADATA"
            out["reasons"].append("元数据文件不存在: %s" % state_path)
            return out

        # ---- 读元数据（JSON 坏 ⇒ UNVERIFIABLE，不能当 MATCH） ----
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            out["reasons"].append("元数据不是可解析的 JSON: %s" % str(exc)[:200])
            return out
        if not isinstance(state, dict):
            out["reasons"].append("元数据顶层不是对象: %r" % (type(state).__name__,))
            return out

        claimed = str(state.get("hash") or "").strip().lower()
        out["claimed"] = claimed
        out["customized"] = state.get("customized")

        # ---- 定位目标文件 ----
        override_path = Path(override_file) if str(override_file or "").strip() else (
            Path(home) / "prompt-inject.md" if home else None)
        if override_path is None:
            out["reasons"].append("无法确定 prompt-inject.md 路径（DSH_HOME 为空且无可传 --override-file）")
            return out
        out["override_path"] = str(override_path)
        if not override_path.exists():
            out["reasons"].append("目标文件不存在: %s" % override_path)
            return out
        if not claimed:
            out["reasons"].append("元数据缺 hash 字段 ⇒ 无从比对（缺证据 ≠ 没问题）")
            return out

        # ---- 算磁盘 hash（**按 dsh-purge 口径归一**） ----
        actual = _sha256_of_normalized_text(override_path)
        if not actual:
            out["reasons"].append("目标文件不可读或不是 UTF-8 ⇒ 无法校验: %s" % override_path)
            return out
        out["actual"] = actual
        try:
            out["actual_raw_sha256"] = _sha256_of_file(override_path)
        except Exception:  # noqa: BLE001
            out["actual_raw_sha256"] = ""

        file_row = {
            "path": str(override_path),
            "claimed": claimed,
            "actual": actual,
            "actual_raw_sha256": out["actual_raw_sha256"],
            "match": actual == claimed,
            "declared_customized": state.get("customized"),
            "state_updated_at": str(state.get("updatedAt") or ""),
            "mtime_iso": "",
            "size_bytes": None,
        }
        try:
            st = override_path.stat()
            file_row["size_bytes"] = int(st.st_size)
            file_row["mtime_iso"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(st.st_mtime))
        except Exception:  # noqa: BLE001
            pass
        out["files"].append(file_row)

        # ---- 判决：**只看 hash**（customized 不参与） ----
        if actual == claimed:
            out["status"] = "MATCH"
            out["ok"] = True
            out["reasons"].append("元数据 hash 与磁盘归一后 sha256 一致")
        else:
            out["status"] = "MISMATCH"
            out["reasons"].append(
                "元数据声称 hash=%s，磁盘实际（CRLF→LF+trim 后）=%s ⇒ 元数据与真实文件矛盾"
                % (claimed[:16] + "…", actual[:16] + "…"))
        return out
    except Exception as exc:  # noqa: BLE001 - 自检自身异常 ⇒ 不可校验（绝不是通过）
        out["status"] = "UNVERIFIABLE"
        out["ok"] = False
        out["reasons"].append("自检内部异常: %s" % str(exc)[:300])
        return out
    finally:
        out["elapsed_ms"] = int((time.monotonic() - started) * 1000)


def cmd_verify(args):
    """`verify` 子命令：purge 覆盖元数据契约自检（MISMATCH ⇒ exit 4）。"""
    result = verify_purge_metadata(
        dsh_home=str(getattr(args, "dsh_home", "") or ""),
        state_file=str(getattr(args, "state_file", "") or ""),
        override_file=str(getattr(args, "override_file", "") or ""),
    )
    status = str(result.get("status") or "UNVERIFIABLE")
    surface = inspect_update_surface(
        dsh_home=str(getattr(args, "dsh_home", "") or ""),
        install_dir=str(getattr(args, "install_dir", "") or ""),
    )
    data = {"status": status, "detail": result, "update_surface": surface}
    warnings = []
    if status == "MATCH":
        code = EXIT_OK
        errs = []
    elif status == "MISMATCH":
        # 冲突不是"执行错误"而是**契约违背**：用 EXIT_ERROR 而不是 EXIT_EMPTY，
        # 因为 1 在既有口径里是"成功但没有结果"（= 没问题）。把冲突塞进 1 会让
        # 调用方把"元数据撒谎"读成"一切正常"。
        code = EXIT_ERROR
        errs = [_err("verify", "元数据与磁盘文件矛盾（MISMATCH）",
                     status=status, reasons=result.get("reasons") or [],
                     claimed=result.get("claimed"), actual=result.get("actual"),
                     override_path=result.get("override_path"))]
    elif status == "UNVERIFIABLE":
        code = EXIT_ERROR
        errs = [_err("verify", "无法校验（缺元数据/缺文件/不可读）",
                     status=status, reasons=result.get("reasons") or [])]
    else:  # NO_METADATA
        code = EXIT_EMPTY
        warnings.append("该机器没有 purge 覆盖元数据（%s）：不构成通过，只是没东西可校验"
                        % (result.get("state_path") or "?"))
        errs = []
    # 覆盖面是**独立告警**（不改变 verify 的退出码）：它陈述的是"下一次 update 会做什么"，
    # 不是"当前元数据对不对"。混进同一个 ok 会让两件事互相掩护。
    for w in (surface.get("warnings") or []):
        warnings.append(w)
    return _envelope("verify", target=str(result.get("override_path") or ""),
                     data=data, errors=errs, warnings=warnings,
                     result_count=1 if status in ("MATCH", "MISMATCH") else 0,
                     code=code), code


def cmd_preflight(args):
    """`preflight` 子命令：更新前适用性校验（P2-7 的「更新前校验」）。

    退出码口径（与 verify 的 MATCH/MISMATCH 明确分开）：
      0  SAFE         没有会被覆盖的已证实补丁面
      4  WILL_LOSE    有本地补丁面会被覆盖（契约违背级：更新会毁掉本机改动）
      1  UNMEASURABLE 探测不可达 ⇒ **不构成结论**（既不是安全也不是危险）
    """
    out = preflight_update(
        dsh_home=str(getattr(args, "dsh_home", "") or ""),
        install_dir=str(getattr(args, "install_dir", "") or ""),
    )
    result = str(out.get("result") or PREFLIGHT_UNMEASURABLE)
    errs = []
    warnings = []
    if result == PREFLIGHT_SAFE:
        code = EXIT_OK
        warnings.append(out.get("next_action") or "")
    elif result == PREFLIGHT_WILL_LOSE:
        code = EXIT_ERROR
        errs = [_err("preflight", "更新会覆盖本机补丁面",
                     result=result, reason=out.get("reason"),
                     local_patches=out.get("local_patches"))]
    else:  # UNMEASURABLE
        code = EXIT_EMPTY
        warnings.append(out.get("reason") or "更新覆盖面不可测")
        warnings.append(out.get("next_action") or "")
    warnings = [w for w in warnings if w]
    return _envelope("preflight", target=str(getattr(args, "install_dir", "") or ""),
                     data=out, errors=errs, warnings=warnings,
                     result_count=1 if result in (PREFLIGHT_SAFE, PREFLIGHT_WILL_LOSE) else 0,
                     code=code), code


#: 更新器源码的候选位置（**只读**；不在本仓库，见 inspect_update_surface 的说明）。
_UPDATE_INSTALL_CANDIDATES: tuple = (
    (Path("~") / ".dsh" / "profiles" / "desktop" / "node_modules"
     / "dsh-purge-community" / "lib" / "update-install.js"),
    (Path("~") / ".dsh" / "profiles" / "node_modules"
     / "dsh-purge-community" / "lib" / "update-install.js"),
)

#: `COPY_NAMES` 里会被 `removeTreeNoFollow()` 先删后拷的条目（update-install.js:296
#: 原文 `if (name === "lib" || name === "docs" || name === "bin" || name ===
#: "presets" || name === "skills")`）。写死在本地是为了**对照**，不是复述：
#: 一旦上游改了这份名单，`measured_rm_tree_names` 与这里不等 ⇒ 会如实报 drift。
_KNOWN_RM_TREE_NAMES: tuple = ("lib", "docs", "bin", "presets", "skills")


def inspect_update_surface(*, dsh_home: str = "", install_dir: str = "") -> dict:
    """**只读**探测「一次 update 会覆盖掉哪些本地补丁」（P2-7 的适用性校验）。

    为什么要在本仓库里做这件事
    --------------------------
    `update.js` / `update-install.js` 在 **dsh 宿主安装目录**（不在本仓库），
    按任务边界不能改。但"更新前校验补丁适用性"这个**判定**可以、也应该放在本仓库：
    桥接脚本是 purge 侧唯一会在更新前后被调用的检查点。本函数因此只做两件事：
      1. 从**实际存在**的 `update-install.js` 源码里解析 `COPY_NAMES`（正则，非硬编码）；
      2. 把其中**本地已存在且与上游不同**的条目列出来，标注它会先 `rm -rf` 还是直接覆盖。
    `update-install.js` 不存在 ⇒ 整个 section 标 reachable=false 并说明，
    **绝不**用硬编码名单假装"检查过了"。

    判定口径（每条都能落到磁盘）：
      would_delete_tree  COPY_NAMES ∩ RM_TREE 名单 ⇒ 先删目录再拷（本地新增文件全丢）
      would_overwrite    其余条目 ⇒ 直接 cp 覆盖（本地改动丢）
      has_local_backup   同目录有 `.dshpurge.bak` ⇒ 说明本地确实打过补丁（有证据）

    返回键恒存在；任何异常 ⇒ reachable=false + reason（不抛）。
    """
    out = {
        "reachable": False,
        "source_path": "",
        "copy_names": [],
        "rm_tree_names": [],
        "drift_vs_known": [],
        "entries": [],
        "local_patches": [],
        "warnings": [],
        "reason": "",
    }
    try:
        src = None
        for cand in _UPDATE_INSTALL_CANDIDATES:
            try:
                p = Path(str(cand)).expanduser()
            except Exception:  # noqa: BLE001
                continue
            if p.is_file():
                src = p
                break
        if src is None:
            out["reason"] = ("update-install.js 不在候选位置（%s）⇒ 无法测量 COPY_NAMES；"
                             "该部分不可达，未做" % "、".join(str(c) for c in _UPDATE_INSTALL_CANDIDATES))
            out["warnings"].append("更新覆盖面不可测（update-install.js 不可达）")
            return out
        out["reachable"] = True
        out["source_path"] = str(src)
        text = src.read_text(encoding="utf-8", errors="replace")

        # ---- 解析 COPY_NAMES（真正的来源是文件，不是本脚本的常量） ----
        names: list = []
        m = re.search(r"export\s+const\s+COPY_NAMES\s*=\s*\[(.*?)\]", text, re.S)
        if m:
            names = re.findall(r'"([^"]+)"', m.group(1))
        out["copy_names"] = list(names)
        if not names:
            out["warnings"].append("在 %s 里没解析到 COPY_NAMES（源码结构可能已变）" % src)

        rm_names = re.findall(
            r'name\s*===\s*"([^"]+)"', text)
        out["rm_tree_names"] = sorted(set(rm_names))
        out["drift_vs_known"] = sorted(set(out["rm_tree_names"]) ^ set(_KNOWN_RM_TREE_NAMES))
        if out["drift_vs_known"]:
            out["warnings"].append(
                "update-install.js 的 rm-tree 名单与本脚本的记录不一致（drift: %s）"
                % ",".join(out["drift_vs_known"]))

        # ---- 测量本地安装目录 ----
        inst = Path(install_dir).expanduser() if str(install_dir or "").strip() else src.parent.parent
        for name in names:
            target = inst / name
            is_dir = bool(target.is_dir())
            row = {
                "name": name,
                "is_directory": is_dir,
                "exists_locally": bool(target.exists()),
                "would_delete_tree": name in set(out["rm_tree_names"]),
                # 「本地有没有补丁」必须**有证据**：只有找到 .dshpurge.bak（本地改前快照）
                # 才敢这么说。仅凭「目录存在」断言补丁存在 = 过度声明（本机实测就踩过：
                # purge 包的 lib/ 是正常安装内容，不是补丁）。
                "local_patch_evidence": "none",
                "local_sha256": "",
                "backup_sha256": "",
                "differs_from_backup": None,
            }
            if is_dir:
                baks = sorted(p.name for p in target.glob("*.dshpurge.bak"))
                if baks:
                    row["local_patch_evidence"] = "backup_in_dir:%s" % ",".join(baks[:5])
                    row["backup_sha256"] = _sha256_of_file(target / baks[0])
            elif target.is_file():
                row["local_sha256"] = _sha256_of_file(target)
                bak = inst / (name + ".dshpurge.bak")
                if bak.is_file():
                    row["local_patch_evidence"] = "backup_sibling:%s" % bak.name
                    row["backup_sha256"] = _sha256_of_file(bak)
                    if row["local_sha256"] and row["backup_sha256"]:
                        row["differs_from_backup"] = row["local_sha256"] != row["backup_sha256"]
            out["entries"].append(row)
            if row["local_patch_evidence"] != "none":
                out["local_patches"].append({
                    "name": name,
                    "path": str(target),
                    "effect_on_update": ("rm -rf 后重拷（本地新增文件丢失）"
                                         if row["would_delete_tree"] else "直接覆盖（本地改动丢失）"),
                    "evidence": {
                        "local_sha256": row["local_sha256"],
                        "backup_sha256": row["backup_sha256"],
                        "differs_from_backup": row["differs_from_backup"],
                        "local_patch_evidence": row["local_patch_evidence"],
                    },
                })
            elif row["would_delete_tree"]:
                # 会 rm -rf，但本机没有补丁证据 ⇒ 只记录"更新行为"，不报风险。
                out.setdefault("deleted_without_patch_evidence", []).append(name)

        # ---- 另一层补丁面：$DSH_HOME/cordis.patch.yml（**不受 COPY_NAMES 影响**） ----
        # 实测（2026-10-25）：$DSH_HOME/cordis.patch.yml（用户级，300B，内容是 rea-mcp insert）
        # 与插件 dist 里的 cordis.patch.yml（12ee4c53…）**是两个不同的文件**。
        # update 只覆盖插件安装目录，所以用户级那份不会被 update 回滚。
        # 把它混进 local_patches 会把"不会丢的东西"报成"会丢" —— 那是虚假告警，
        # 与虚假的"没问题"同样有害。因此单列一层，并在 warnings 里说明它**安全**。
        try:
            user_home = (Path(dsh_home).expanduser() if str(dsh_home or "").strip()
                         else Path(_dsh_home_default()))
            user_patch = user_home / "cordis.patch.yml"
            if user_patch.is_file():
                out["user_level_patch"] = {
                    "path": str(user_patch),
                    "sha256": _sha256_of_file(user_patch),
                    "covered_by_copy_names": False,
                    "reason": ("用户级补丁在 $DSH_HOME 根，不在插件安装目录 ⇒ COPY_NAMES 覆盖不到，"
                               "update 不会回滚它"),
                }
        except Exception:  # noqa: BLE001
            pass

        if out["local_patches"]:
            out["warnings"].append(
                "更新会覆盖 %d 个本地补丁面且**无适用性校验**：%s"
                % (len(out["local_patches"]),
                   ",".join(sorted({str(x.get("name")) for x in out["local_patches"]}))))
        return out
    except Exception as exc:  # noqa: BLE001 - 探测失败 ⇒ 如实报不可测
        out["reachable"] = False
        out["reason"] = "探测异常: %s" % str(exc)[:300]
        out["warnings"].append("更新覆盖面探测异常，按不可测处理")
        return out


#: `preflight_update` 的判定结果码（与 verify 的 MATCH/MISMATCH 分开，语义不同）。
PREFLIGHT_SAFE = "SAFE"                # 无本地补丁面会被覆盖 ⇒ 更新安全
PREFLIGHT_WILL_LOSE = "WILL_LOSE"      # 有本地补丁面会被覆盖，且无可用重建证据
PREFLIGHT_UNMEASURABLE = "UNMEASURABLE"  # 探测不可达 ⇒ 不构成任何结论


def preflight_update(*, dsh_home: str = "", install_dir: str = "") -> dict:
    """**更新前适用性校验**（P2-7 设计要求的「更新前校验补丁适用性」）。

    ## 为什么这是本仓库该做的事

    设计文档 P2-7 写「更新前校验补丁适用性（`update.js:20-32` COPY_NAMES 含 "lib"
    ⇒ 更新会 `rm -rf lib` 覆盖）」。上游 `update-install.js` 在 dsh 宿主目录，
    按任务边界**改不了**；但「这次更新会不会毁掉本机补丁」这个**判定**属于 purge 侧，
    而 `purge_bridge.py` 正是 update 前后唯一会被调用的检查点。

    前一轮已经把**测量**做完（`inspect_update_surface`：解析真实源码、drift 检测、
    逐条标注删除/覆盖），但只停在一堆 `entries` 与一句告警。本函数把它收成一个
    **可执行判定**：三种结果码 + 明确的下一步动作。

    ## 判定口径（全部落到磁盘证据，不含主观判断）

    | 结果 | 条件 |
    |---|---|
    | `UNMEASURABLE` | `update-install.js` 不可达 ⇒ **不构成任何结论**（既不说安全也不说危险）|
    | `WILL_LOSE` | 存在 `local_patches`（有 `.dshpurge.bak` 等磁盘证据）⇒ 更新会覆盖它们 |
    | `SAFE` | 可达且无本地补丁证据 ⇒ 更新不会丢任何已证实的本机改动 |

    **刻意保守**：`SAFE` 只说"没有会被覆盖的**已证实**补丁"，不说"更新绝对无害"。
    用户级补丁（`$DSH_HOME/cordis.patch.yml`）不受 COPY_NAMES 影响，单列说明。

    ## 返回

    `{result, reason, next_action, local_patches, user_level_patch, reachable}`，
    恒不抛异常（探测异常 ⇒ UNMEASURABLE）。
    """
    try:
        surface = inspect_update_surface(dsh_home=dsh_home, install_dir=install_dir)
    except Exception as exc:  # noqa: BLE001 - 判定入口绝不抛
        return {
            "result": PREFLIGHT_UNMEASURABLE,
            "reason": "覆盖面探测异常: %s" % str(exc)[:300],
            "next_action": "修复探测后再判断；不要凭猜测执行 update",
            "local_patches": [],
            "user_level_patch": None,
            "reachable": False,
        }

    patches = surface.get("local_patches") or []
    user_patch = surface.get("user_level_patch")
    base = {
        "local_patches": patches,
        "user_level_patch": user_patch,
        "reachable": bool(surface.get("reachable")),
        "copy_names": surface.get("copy_names") or [],
        "drift_vs_known": surface.get("drift_vs_known") or [],
    }

    if not surface.get("reachable"):
        return dict(base, result=PREFLIGHT_UNMEASURABLE,
                    reason=surface.get("reason") or "更新安装器源码不可达",
                    next_action=("更新器源码不可达 ⇒ 无法判断这次更新会覆盖什么。"
                                 "先修好路径（或用 --install-dir 指定），不要盲跑 update。"))

    if patches:
        names = sorted({str(p.get("name")) for p in patches})
        effects = sorted({str(p.get("effect_on_update")) for p in patches})
        return dict(
            base,
            result=PREFLIGHT_WILL_LOSE,
            reason=("更新会覆盖 %d 个**有磁盘证据**的本地补丁面（%s）；覆盖方式：%s"
                    % (len(patches), ",".join(names), "；".join(effects))),
            next_action=("先备份这些补丁面的当前内容（或确认 .dshpurge.bak 可重建），"
                         "再执行 update；否则本地改动会被静默回滚。"),
        )

    return dict(
        base,
        result=PREFLIGHT_SAFE,
        reason=("更新器可达，且**没有**任何有磁盘证据的本地补丁面会被覆盖"
                + ("（用户级 %s 不受 COPY_NAMES 影响）" % user_patch.get("path")
                   if user_patch else "")),
        next_action=("可以执行 update。注意：本判定只说「没有会被覆盖的**已证实**补丁」，"
                     "不等于「更新绝对无害」——未生成 .dshpurge.bak 的手改仍可能覆盖。"),
    )





# ============================================================
# argparse
# ============================================================

def _add_common(p) -> None:
    """所有子命令共用的稳定参数（purge 侧命令模板只用这一套）。"""
    p.add_argument("--authz-file", default="",
                   help="签名授权书 JSON（给了就按授权书白名单判范围，覆盖 ALLOWED_SCOPE）")
    p.add_argument("--json", action="store_true", default=True,
                   help="总是输出 JSON（默认开；保留以便命令模板统一写 --json）")
    p.add_argument("--ascii", action="store_true",
                   help="JSON 用 \\uXXXX 转义（控制台编码可疑时用）")
    p.add_argument("--timeout", type=float, default=15.0, help="单次网络/引擎超时（秒）")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="purge_bridge.py",
        description="vulnclaw -> dsh-purge 红队模式桥：稳定 JSON + 明确退出码。",
        epilog=("退出码: 0=成功有结果 / 1=成功无结果 / 2=用法错 / 3=scope拒绝 / "
                "4=执行错误。stdout 只有 JSON，日志走 stderr。"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("scope", help="授权/范围闸门（越界即 exit 3）")
    sp.add_argument("--target", default="", help="单个目标（URL / 域名 / IP）")
    sp.add_argument("--targets", nargs="*", default=[], help="多个目标")
    _add_common(sp)
    sp.set_defaults(func=cmd_scope)

    rp = sub.add_parser("recon", help="单目标活体侦察（状态/标题/技术栈/WAF/资产分）")
    rp.add_argument("--target", required=True, help="目标 URL")
    _add_common(rp)
    rp.set_defaults(func=cmd_recon)

    ap = sub.add_parser("assess", help="批量资产指纹 + 易打性排序（先打谁）")
    ap.add_argument("--urls", default="", help="URL 清单文件（- 表 stdin，每行一个）")
    ap.add_argument("--url", action="append", default=[], help="单个 URL（可重复）")
    ap.add_argument("--limit", type=int, default=64, help="最多探测多少个（默认 64）")
    ap.add_argument("--top", type=int, default=0, help="只回传前 N 条（0=全部）")
    ap.add_argument("--concurrency", type=int, default=4, help="并发探测数（默认 4）")
    _add_common(ap)
    ap.set_defaults(func=cmd_assess)

    vp = sub.add_parser("vulnscan", help="引擎候选队列 + 证据包（不判定真伪）")
    vp.add_argument("--target", required=True, help="目标 URL")
    vp.add_argument("--engines", default="",
                    help="逗号分隔的引擎名（默认一组确定性引擎）")
    vp.add_argument("--param", default="",
                    help="参数名（仅参数型/check 型引擎需要；不给则如实记录跳过）")
    _add_common(vp)
    vp.set_defaults(func=cmd_vulnscan)

    fp = sub.add_parser("findings", help="已确认 finding + PoC/复现命令")
    fp.add_argument("--report", default="", help="扫描报告 report_*.json")
    fp.add_argument("--queue", default="", help="vulnscan 输出的 JSON（结构与报告兼容）")
    fp.add_argument("--top", type=int, default=0, help="只回传前 N 条（0=全部）")
    _add_common(fp)
    fp.set_defaults(func=cmd_findings)

    ip = sub.add_parser("ingest", help="purge 产出回流裁决层（复用 C1 入站桥）")
    ip.add_argument("--input", required=True, help="purge 产出的 JSON（- 表 stdin）")
    ip.add_argument("--role", default="unknown",
                    help="产出角色: recon|assess|vuln-scan|exploit|internal")
    ip.add_argument("--target", default="", help="该批次对应的靶标（写进台账）")
    ip.add_argument("--to-hypotheses", action="store_true",
                    help="同时写 agent_hypotheses.jsonl（供扫描验证层消费）")
    ip.add_argument("--strict", action="store_true", help="有记录被拒即视为失败（exit 4）")
    _add_common(ip)
    ip.set_defaults(func=cmd_ingest)

    # P2-7：purge 覆盖元数据的契约自检（MISMATCH ⇒ exit 4）
    yp = sub.add_parser(
        "verify",
        help="purge 覆盖元数据自检：元数据声称的 sha256 vs 磁盘实际（MISMATCH ⇒ exit 4）")
    yp.add_argument("--dsh-home", default="",
                    help="DSH_HOME（默认取环境变量，否则 ~/.dsh）")
    yp.add_argument("--state-file", default="",
                    help="直接指定 override-state.json（给了就不按 --dsh-home 拼路径）")
    yp.add_argument("--override-file", default="",
                    help="直接指定被覆盖的正文文件（默认 <DSH_HOME>/prompt-inject.md）")
    yp.add_argument("--install-dir", default="",
                    help="dsh 安装目录（默认从 update-install.js 的位置推；用于测量更新覆盖面）")
    _add_common(yp)
    yp.set_defaults(func=cmd_verify)

    pp = sub.add_parser(
        "preflight",
        help="更新前适用性校验：这次 update 会不会覆盖本机补丁面（P2-7）")
    pp.add_argument("--install-dir", default="",
                    help="dsh 安装目录（默认从 update-install.js 的位置推）")
    _add_common(pp)
    pp.set_defaults(func=cmd_preflight)
    return parser


# ============================================================
# main
# ============================================================

def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = int(exc.code or 0)
        if code == 0:
            return 0
        _emit(_envelope("usage", data={"argv": argv},
                        errors=[_err("argparse", "参数解析失败（详见 stderr）")],
                        code=EXIT_USAGE), EXIT_USAGE)
        return EXIT_USAGE

    started = time.monotonic()
    capability = str(getattr(args, "command", "") or "unknown")
    target = str(getattr(args, "target", "") or "")

    # 执行期把所有 print / 日志挡到 stderr：stdout 只留最后一坨 JSON。
    _ensure_utf8_stderr()
    try:
        with contextlib.redirect_stdout(sys.stderr):
            _bootstrap()
            payload, code = args.func(args)
    except BridgeUsageError as exc:
        payload, code = _envelope(capability, target=target,
                                  errors=[_err("usage", exc)],
                                  code=EXIT_USAGE), EXIT_USAGE
    except SystemExit as exc:
        payload, code = _envelope(capability, target=target,
                                  errors=[_err("exit", "SystemExit(" + str(exc.code) + ")")],
                                  code=EXIT_ERROR), EXIT_ERROR
    except BaseException as exc:  # noqa: BLE001 - 异常必须变成可读 JSON，不许裸 traceback
        tb = traceback.format_exc()
        sys.stderr.write(tb)
        payload, code = _envelope(capability, target=target,
                                  errors=[_err("unhandled", exc),
                                          _err("traceback", tb[-1200:])],
                                  code=EXIT_ERROR), EXIT_ERROR

    payload["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    payload["exit_code"] = int(code)
    # 信封键顺序固定（ENVELOPE_KEYS 是契约；多出来的键排在后面不删）
    ordered = {k: payload.get(k) for k in ENVELOPE_KEYS}
    ordered.update({k: v for k, v in payload.items() if k not in ordered})
    return _emit(ordered, code, ascii_only=bool(getattr(args, "ascii", False)))


def _ensure_utf8_stderr() -> None:
    """stderr 是给人/日志看的：Windows cp936 下宁可替换字符，也不许抛 UnicodeError。"""
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - 老 Python / 非常规流：忽略即可
        pass


if __name__ == "__main__":
    sys.exit(main())
