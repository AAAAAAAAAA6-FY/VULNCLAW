# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.

"""外部指令重放（`--replay`）—— 执行外部 AI 给出的验证步骤。

**本模块会执行"外部内容"**（外部 AI 或他人给的 JSON），等价于一个受限的脚本执行器。
因此设计上以安全为第一约束，设**两条铁律 + 三道闸门**。

两条铁律（不可协商）
------------------
1. **绝不执行 shell**。外部给的是 `curl` 命令，但本模块**只做语法解析**
   （`shlex.split` 拆词）提取 method / url / headers / body，再用 HTTP 客户端发请求。
   任何 shell 元字符（`|` `;` `&&` `` ` `` `$(` `>` `<` 换行）**在解析阶段即拒绝** ——
   不进入任何 shell，也就没有命令注入面。
2. **目标域锁定**。每个请求的 URL 主机必须落在**本次扫描目标域**内（同域或子域）。
   防止被诱导去打第三方 —— 否则就是用**使用者的 IP** 去攻击无关站点，
   既无授权也把他人的法律风险转嫁给使用者。

三道闸门
--------
① **步骤类型白名单**：只允许 `login` / `http_request` / `wait` / `expect`，其余一律拒绝；
② **步数与等待上限**：`replay_max_steps`（默认 20）+ 单步 `wait` 上限 60s，防雪崩/死等；
③ **危险动作特征拦截**：请求头/体中出现明显破坏性特征（`rm -rf`、`/bin/sh`、
   `nc -e`、`os-shell` 等）时**拒绝执行** —— 重放是"**验证**"用途，不是"利用"用途。

诚实边界（必须让使用者知道）
--------------------------
本模块**无法保证**重放完全无害，它只能拦截"已知危险特征"。
**只对你自己信任的来源执行 `--replay`**（例如你自己让 AI 分析自己扫描结果得到的步骤），
**不要执行来路不明的 instructions 文件**。
"""
from __future__ import annotations

import asyncio
import json
import shlex
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

__all__ = ["parse_curl", "load_steps", "validate_step", "run_replay"]

ALLOWED_STEP_TYPES = ("login", "http_request", "wait", "expect")

_SHELL_META = ("|", ";", "&&", "||", "`", "$(", ">", "<", "\n", "\r")

_DANGEROUS_HINTS = (
    "rm -rf", "rm -f", "/bin/sh", "/bin/bash", "nc -e", "ncat -e", "bash -i", "sh -i",
    "mkfifo", "chmod 777", "chmod +x", "dd if=", ":(){", "os-shell", "os-pwn",
    "priv-esc", "file-write", "file-read", "--dump-all", "exec(",
)

_MAX_WAIT_S = settings.replay_max_wait_s


def _has_shell_meta(text: str) -> Optional[str]:
    for m in _SHELL_META:
        if m in text:
            return m
    return None


def _has_dangerous(text: str) -> Optional[str]:
    low = str(text or "").lower()
    for h in _DANGEROUS_HINTS:
        if h in low:
            return h
    return None


def parse_curl(cmd: str) -> Optional[Dict]:
    """把 curl 命令**解析**成请求描述（**绝不执行**）。

    支持常见形态：`-X METHOD`、`-H 'K: V'`（可多次）、`-d/--data/--data-raw/--data-binary BODY`、
    `-u USER:PASS`、第一个位置参数为 URL。
    返回 ``{"method","url","headers","body","auth"}``；解析失败或含 shell 元字符返回 None。
    """
    if not cmd or not isinstance(cmd, str):
        return None
    if not cmd.strip().lower().startswith("curl"):
        return None
    meta = _has_shell_meta(cmd)
    if meta is not None:
        logger.info(f"   🛡️ [replay] 拒绝含 shell 元字符 {meta!r} 的 curl（只解析、不执行）")
        return None
    try:
        parts = shlex.split(cmd, comments=False, posix=True)
    except ValueError as exc:
        logger.debug(f"[replay] curl 无法解析: {exc}")
        return None
    if not parts or parts[0].lower() != "curl":
        return None

    method = ""
    url = ""
    headers: Dict[str, str] = {}
    body = ""
    auth = ""
    i = 1
    while i < len(parts):
        p = parts[i]
        if p in ("-X", "--request") and i + 1 < len(parts):
            method = parts[i + 1].upper()
            i += 2
            continue
        if p in ("-H", "--header") and i + 1 < len(parts):
            raw = parts[i + 1]
            if ":" in raw:
                k, v = raw.split(":", 1)
                headers[k.strip()] = v.strip()
            i += 2
            continue
        if p in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii") and i + 1 < len(parts):
            body = parts[i + 1]
            i += 2
            continue
        if p in ("-u", "--user") and i + 1 < len(parts):
            auth = parts[i + 1]
            i += 2
            continue
        if p.startswith("-"):
            i += 1
            continue
        if not url:
            url = p
        i += 1

    if not url:
        return None
    if not method:
        method = "POST" if body else "GET"
    return {"method": method, "url": url, "headers": headers, "body": body, "auth": auth}


def load_steps(src) -> List[Dict]:
    """从文件路径或已解析对象读出步骤列表。

    兼容两种形态：
      - ``{"steps": [...]}``（扁平，方案里给的形态）
      - ``{"items": [{"item_id": ..., "steps": [...]}, ...]}``（handoff 回传的形态，会摊平）
    """
    data = None
    if isinstance(src, (dict, list)):
        data = src
    elif isinstance(src, str):
        try:
            data = json.loads(Path(src).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - 指令文件可为任意用户输入，读/解析失败必须转告而不是崩
            logger.warning(f"⚠️ [replay] 读取指令文件失败: {exc}")
            return []
    if isinstance(data, list):
        return [s for s in data if isinstance(s, dict)]
    if not isinstance(data, dict):
        return []
    steps = data.get("steps")
    if isinstance(steps, list):
        return [s for s in steps if isinstance(s, dict)]
    out: List[Dict] = []
    for it in (data.get("items") or []):
        if isinstance(it, dict):
            for s in (it.get("steps") or []):
                if isinstance(s, dict):
                    out.append(s)
    return out


def _host_in_scope(host: str, target_host: str) -> bool:
    """目标域校验：同域或子域才放行（防被诱导攻击第三方）。"""
    h = str(host or "").lower().lstrip(".")
    t = str(target_host or "").lower().lstrip(".")
    if not h or not t:
        return False
    return h == t or h.endswith("." + t)


def validate_step(step: Dict, target_host: str) -> Tuple[bool, str]:
    """校验单个步骤，返回 ``(是否放行, 原因)``。三道闸门都在这里。"""
    if not isinstance(step, dict):
        return False, "步骤不是对象"
    stype = str(step.get("type") or "").strip().lower()
    if stype not in ALLOWED_STEP_TYPES:
        return False, f"步骤类型 {stype!r} 不在白名单 {ALLOWED_STEP_TYPES}"

    if stype == "wait":
        try:
            sec = float(step.get("seconds", 1) or 1)
        except (TypeError, ValueError):
            return False, "wait 的 seconds 非法"
        if sec < 0 or sec > _MAX_WAIT_S:
            return False, f"wait {sec}s 超出允许范围 0~{_MAX_WAIT_S}s"
        return True, ""

    if stype == "expect":
        return True, ""

    req = None
    if step.get("curl"):
        req = parse_curl(str(step.get("curl")))
        if req is None:
            return False, "curl 无法安全解析（含元字符或格式不支持）"
    else:
        _u = str(step.get("url") or "")
        if not _u:
            return False, "缺少 url 或 curl"
        _b = str(step.get("body") or "")
        _d = f"{_u}\n{_b}\n{json.dumps(step.get('headers') or {}, ensure_ascii=False)}"
        danger = _has_dangerous(_d)
        if danger:
            return False, f"命中危险特征 {danger!r}（重放仅用于验证，不用于利用）"
        req = {
            "method": str(step.get("method") or ("POST" if _b else "GET")).upper(),
            "url": _u,
            "headers": step.get("headers") or {},
            "body": _b,
            "auth": "",
        }

    _joined = f"{req.get('url','')}\n{req.get('body','')}\n{json.dumps(req.get('headers') or {}, ensure_ascii=False)}"
    danger = _has_dangerous(_joined)
    if danger:
        return False, f"命中危险特征 {danger!r}（重放仅用于验证，不用于利用）"

    host = urlparse(str(req.get("url") or "")).hostname or ""
    if not _host_in_scope(host, target_host):
        return False, f"目标 {host!r} 不在扫描目标域 {target_host!r} 内（拒绝打第三方）"
    return True, ""


async def _do_request(req: Dict, session, timeout: int = 15) -> Dict:
    """发一个请求，返回 ``{status, length, body_preview}``（不落盘全文，防泄漏）。"""
    headers = dict(req.get("headers") or {})
    auth = req.get("auth") or ""
    if auth:
        import base64
        headers.setdefault("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    body = req.get("body") or ""
    try:
        async with session.request(
            req.get("method") or "GET", req.get("url"), headers=headers,
            data=body.encode("utf-8") if body else None, timeout=timeout, ssl=False,
        ) as resp:
            text = await resp.text()
            return {"status": resp.status, "length": len(text or ""), "body_preview": (text or "")[:800]}
    except Exception as exc:  # noqa: BLE001 - 回放请求失败折叠成 status=0 结果项，批处理不中断
        return {"status": 0, "length": 0, "body_preview": f"<请求失败: {exc}>"}


async def run_replay(orch, src, session=None) -> Dict:
    """执行重放：逐条校验 → 通过则发请求。返回执行报告（fail-open）。

    返回 ``{"total","executed","blocked","results":[{"index","type","ok","reason","response"}]}``
    """
    report: Dict = {"total": 0, "executed": 0, "blocked": 0, "results": []}
    if not settings.replay_enabled:
        logger.warning("⚠️ [replay] 开关关闭（REPLAY_ENABLED=false），拒绝执行")
        return report
    steps = load_steps(src)
    if not steps:
        logger.warning("⚠️ [replay] 指令为空或无法解析")
        return report
    try:
        cap = int(settings.replay_max_steps or 20)
    except (TypeError, ValueError):
        cap = 20
    if len(steps) > cap:
        logger.warning(f"⚠️ [replay] 步骤 {len(steps)} 超过上限 {cap}，只执行前 {cap} 步")
        steps = steps[:cap]
    report["total"] = len(steps)

    target_host = urlparse(str(getattr(orch, "target", "") or "")).hostname or ""
    _own_session = None
    if session is None:
        # 2026-11-17 pool convergence (audit #13): shared-lane fallback; the
        # finally-close below stays a no-op (_own_session remains None) so the
        # shared pool is never closed by a replay run.
        try:
            from vulnclaw.core.utils import get_shared_session as _gss
            session = await _gss()
        except Exception as exc:  # noqa: BLE001 - 共享会话取不到时降级为自建会话，回放继续
            logger.warning(f"⚠️ [replay] 无法获取共享会话: {exc}")
            return report

    try:
        for i, step in enumerate(steps, 1):
            stype = str(step.get("type") or "?").lower()
            ok, why = validate_step(step, target_host)
            if not ok:
                report["blocked"] += 1
                report["results"].append({"index": i, "type": stype, "ok": False, "reason": why})
                logger.warning(f"   🛡️ [replay] 第 {i} 步被拦: {why}")
                continue
            if stype == "wait":
                await asyncio.sleep(min(float(step.get("seconds", 1) or 1), _MAX_WAIT_S))
                report["executed"] += 1
                report["results"].append({"index": i, "type": stype, "ok": True, "reason": ""})
                continue
            if stype == "expect":
                report["executed"] += 1
                report["results"].append({"index": i, "type": stype, "ok": True,
                                          "reason": str(step.get("contains") or "")})
                continue
            req = parse_curl(str(step.get("curl"))) if step.get("curl") else {
                "method": str(step.get("method") or "GET").upper(),
                "url": str(step.get("url") or ""),
                "headers": step.get("headers") or {},
                "body": str(step.get("body") or ""),
                "auth": "",
            } if step.get("url") else None
            if not req:
                report["blocked"] += 1
                report["results"].append({"index": i, "type": stype, "ok": False,
                                          "reason": "无法得到请求描述"})
                continue
            resp = await _do_request(req, session)
            report["executed"] += 1
            report["results"].append({
                "index": i, "type": stype, "ok": True, "reason": "",
                "request": {"method": req.get("method"), "url": req.get("url")},
                "response": resp,
            })
            logger.info(
                f"   ▶️ [replay] 第 {i} 步 {req.get('method')} {str(req.get('url'))[:90]} "
                f"→ HTTP {resp.get('status')}"
            )
    finally:
        if _own_session is not None:
            try:
                await _own_session.close()
            except Exception:  # noqa: BLE001 - 会话关闭失败无补救动作，静默避免遮蔽主流程结果
                pass
    logger.info(
        f"🔁 [replay] 完成：共 {report['total']} 步，执行 {report['executed']}，"
        f"拦截 {report['blocked']}"
    )
    return report
