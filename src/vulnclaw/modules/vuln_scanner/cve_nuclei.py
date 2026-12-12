# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

from vulnclaw.core.tool_registry import run_tool, load_tool_config, tool_available
from vulnclaw.core.task_ledger import ledger_tool_degraded
from vulnclaw.core.settings import settings
from typing import Dict, List, Optional

# ============================================================

# ============================================================


# modules/tools.py
"""工具调用封装：Arjun、Nuclei、FFUF、Interactsh 等"""

import asyncio  # noqa: E402 - Deliberate env/sys.path precedence before import
import tempfile  # noqa: E402 - Deliberate env/sys.path precedence before import
import os  # noqa: E402 - Deliberate env/sys.path precedence before import
import json  # noqa: E402 - Deliberate env/sys.path precedence before import
import time  # noqa: E402 - Deliberate env/sys.path precedence before import

from vulnclaw.core.timeout_resolver import resolve_timeout  # noqa: E402 - Deliberately prepend env/sys.path before import
from vulnclaw.core.logger import audit_suppressed, logger  # noqa: E402 - Deliberately prepend env/sys.path before import


# ============================================================
# ============================================================
def _extract_arjun_params(data) -> List[str]:
    """从 arjun 的 JSON 输出提取参数名（兼容单目标/多目标/裸键多种结构）。

    arjun JSON 实测形态（thirdparty/arjun/arjun.exe）：
      {"<url>": {"params": ["debug"], "method": "GET", "headers": {...}, ...}}
    注意键名是 **params**（不是 "parameters"）——早期实现只认 "parameters"，
    会导致 arjun 明明扫出结果却被解析成空列表。两种键名一并兼容。
    """
    _PARAM_KEYS = ("params", "parameters")

    def _pick(d) -> List[str]:
        if not isinstance(d, dict):
            return []
        out: List[str] = []
        for key in _PARAM_KEYS:
            val = d.get(key)
            if isinstance(val, list):
                out.extend(str(p) for p in val if p)
        return out

    if isinstance(data, list):
        return [str(p) for p in data if p]
    if not isinstance(data, dict):
        return []

    found = _pick(data)
    if not found:
        for value in data.values():
            found.extend(_pick(value))
    return list(dict.fromkeys(found))


def _extract_arjun_params_from_text(text: str) -> List[str]:
    """stdout 兜底解析：抓 "Parameters found: a, b" 一行。"""
    for line in (text or "").splitlines():
        if "parameters found" in line.lower():
            _, _, tail = line.partition(":")
            return [p.strip() for p in tail.split(",") if p.strip()]
    return []


async def run_arjun(url: str, timeout: int = 30) -> List[str]:
    """
    调用 Arjun 发现隐藏参数，返回参数名列表。

    实测 three-party/arjun/arjun.exe -h 的参数约定（早期实现三处都写错，导致
    即使门禁通过也必然失败）：
      · HTTP 超时是 `-T`（不存在 `--timeout` 长选项，传了会被 argparse 直接拒绝）
      · 静默是 `-q`（不存在 `--silent`）
      · 结果 JSON 用 `-o <file>` 落盘最稳（stdout 以进度条/表格为主，不是 JSON）
    """
    # Access control must be consistent with run_tool: arjun is under thirdparty/arjun/ and not in the system PATH
    if not tool_available("arjun"):
        logger.warning("⚠️ arjun 未安装，跳过参数发现")
        return []

    # Magnification factor 4+60 is a legitimate magnification set historically for 'arjun to send hundreds of requests', not a hardcoded floor.
    _arjun_auth_s, _arjun_src = resolve_timeout("arjun", None)
    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="arjun_")
    os.close(out_fd)
    try:
        result = await run_tool(
            "arjun",
            args=["-u", url, "-T", str(timeout), "-q", "-o", out_path],
            # See docs/records/incidents/2026-09-20-arjun-timeout-breaker.md - The default `timeout+30` (60s) is too short for parameter brute force: arjun sends hundreds of requests (-T is just the single req...
            # But the floor value must come from the system (arjun timeout_s=12s),
            # Otherwise, tools.yaml writes 30s but runs 180s, **mismatched metrics**.
            # Magnification factor 4+60 retained: arjun needs to send hundreds of requests, -T is just the single request limit
            timeout=max(_arjun_auth_s * 4 + 60, 30),
        )

        params: List[str] = []
        try:
            if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
                with open(out_path, "r", encoding="utf-8", errors="ignore") as f:
                    params = _extract_arjun_params(json.load(f))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            logger.debug(f"Arjun JSON 解析失败，回退 stdout: {exc}")

        if not params:
            params = _extract_arjun_params_from_text(result.get("stdout", ""))

        if not params and not result.get("success"):
            err = str(result.get("stderr") or result.get("error") or "")
            logger.debug(f"Arjun 执行失败: {err[:200]}")
        return params
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
        # Originally was 'logger.debug' ⇒ Failure is only visible at debug level, while this function is **output-oriented**
        logger.warning(f"Arjun 运行异常（fail-closed，未产出任何发现）: {e}")
        return []
    finally:
        try:
            if os.path.exists(out_path):
                os.unlink(out_path)
        except OSError:
            logger.debug("arjun 临时输出清理失败（忽略）")


# ============================================================
# ============================================================
_TECH_TAG_MAP: Dict[str, List[str]] = {
    "spring": ["spring", "springboot"],
    "tomcat": ["tomcat", "apache"],
    "nginx": ["nginx"],
    "apache": ["apache"],
    "php": ["php"],
    "java": ["java"],
    "python": ["python"],
    "node": ["node", "javascript"],
    "wordpress": ["wordpress", "wp"],
    "joomla": ["joomla"],
    "drupal": ["drupal"],
    "iis": ["iis", "microsoft"],
    "asp.net": ["microsoft", "asp"],
    "jenkins": ["jenkins"],
    "jboss": ["jboss"],
    "weblogic": ["weblogic", "oracle"],
    "websphere": ["websphere"],
    "grafana": ["grafana"],
    "kibana": ["kibana", "elastic"],
    "elasticsearch": ["elastic"],
    "redis": ["redis"],
    "mongodb": ["mongodb"],
    "mysql": ["mysql"],
    "postgres": ["postgres"],
    "kubernetes": ["k8s", "kubernetes"],
    "docker": ["docker"],
    "git": ["git", "exposure"],
    "graphql": ["graphql"],
    "laravel": ["laravel"],
    "django": ["django"],
    "flask": ["flask"],
    "swagger": ["swagger", "api"],
}


def _select_nuclei_template_dirs(
    tdir_abs: str,
    subs: list,
    *,
    include_cve: bool,
    needs_cve_dir: bool,
) -> list:
    """选择要传给 nuclei `-t` 的模板目录集合（模块级纯函数，production 与测试共用）。

    ## 两个互相矛盾的诉求（2026-11-01 vs 2026-11-05）

    - **性能**：`http/cves` 独占 4320 条模板，含它 398.7s、不含它 17.7s
      （见 `docs/records/incidents/2026-11-01-nuclei-cves-subdir-dominates-runtime.md`）
      ⇒ 默认**剔除** cves，把 http 拆成二级目录逐个 `-t`。
    - **正确性**：CVE 定向复扫用 `-id CVE-xxxx`，而那些模板**全在** `http/cves` 里
      ⇒ 若 `-t` 集合不含 cves，`-id` 就是空指令，nuclei 直接
      `[FTL] Could not run nuclei: no templates provided for scan`、requests=0，
      平台却把「没跑」渲染成「12 个 CVE 模板均无匹配」（实测 2026-11-05 03:19:51）。

    本函数的规则：**只要 `needs_cve_dir` 为真（即调用方给了 `-id`），就把 cves 加进集合**。
    此时模板集合由 `-id` 精确裁剪，不会退化成扫 4320 条全量 —— 性能取舍仍然成立。

    Args:
        tdir_abs: 模板库根目录的绝对路径。
        subs: 要展开的协议子目录名（如 `["http"]` 或 `["http", "ssl"]`）。
        include_cve: `NUCLEI_INCLUDE_CVE_TEMPLATES` 开关；为真时无条件保留 cves。
        needs_cve_dir: 调用方是否指定了模板 id（真 ⇒ 必须让 cves 可见）。

    Returns:
        目录绝对路径列表（可能为空，调用方据此回退到整库 `-t tdir_abs`）。
    """
    out: list[str] = []
    for sub in subs:
        abs_sub = os.path.join(tdir_abs, sub)
        kids = ([d for d in sorted(os.listdir(abs_sub))
                 if os.path.isdir(os.path.join(abs_sub, d))] if sub == "http" else [])
        if not kids:
            out.append(abs_sub)
            continue
        if not include_cve:
            kids = [d for d in kids if d != "cves"]
        out.extend(os.path.join(abs_sub, d) for d in kids)

    if needs_cve_dir:
        cves_dir = os.path.join(tdir_abs, "http", "cves")
        if os.path.isdir(cves_dir):
            already = any(os.path.normcase(p) == os.path.normcase(cves_dir) for p in out)
            if not already:
                out.append(cves_dir)
    return out


def nuclei_template_health(min_count: int = 300) -> tuple:
    """统计 ~/nuclei-templates 下 yaml 模板数。返回 (count, 是否健康)。

    模板库缺失/0 模板/计数低于阈值 → (count, False)：调用方必须 fail-closed
    并打醒目 WARNING（不产出、绝不向报告写无模板支撑的扫描结论）。
    """
    try:
        base = os.path.expanduser(settings.nuclei_template_dir or "~/nuclei-templates")
        if not os.path.isdir(base):
            return 0, False
        count = 0
        for _root, _dirs, files in os.walk(base):
            count += sum(1 for f in files if f.endswith(('.yaml', '.yml')))
        ok = count >= int(min_count or 0)
        return count, ok
    except Exception:  # noqa: BLE001 - Health check failure is considered unhealthy fail-closed
        return 0, False


async def collect_line_targets(brief: dict, budget: int = 0) -> list:
    """从 recon brief 收集社区线目标：存活资产优先，其次 js/apis/found_dirs。

    返回归一化 http(s) URL 列表（去重、按预算截断）。budget<=0 → []（仅主域根）。
    """
    if int(budget or 0) <= 0:
        return []
    from urllib.parse import urlparse as _up
    seen: set = set()
    out: list = []
    brief = brief or {}
    sources = [
        brief.get("alive_assets", []) or [],
        brief.get("js_endpoints", []) or [],
        brief.get("apis", []) or [],
        brief.get("found_dirs", []) or [],
        brief.get("crawled_endpoints", []) or [],
    ]
    for lst in sources:
        for u in lst:
            if isinstance(u, dict):
                # alive_assets may be a dict list ({url,status,...}), the url field must be taken
                u = u.get("url", "")
            if not isinstance(u, str) or not u:
                continue
            u = u.strip()
            if not u.startswith(("http://", "https://")):
                continue
            try:
                from vulnclaw.core.utils import _is_calibration_endpoint as _is_calib
                if _is_calib(u):
                    continue
            except Exception:  # noqa: BLE001 - Import failure does not block target collection
                pass
            try:
                p = _up(u)
                nu = p._replace(fragment="", query="").geturl().rstrip("/")
            except Exception:  # noqa: BLE001 - Discard malformed URLs
                continue
            key = nu.encode("utf-8", "replace")
            if key in seen:
                continue
            seen.add(key)
            out.append(nu)
            if len(out) >= int(budget or 0):
                return out
    return out


async def run_nuclei_community_line(
    target: str,
    brief: dict,
    severity: str = "critical,high",
    timeout: int = 300,
    budget: int = 0,
    min_templates: int = 300,
    deadline_ts: float = 0.0,  # 全局墙钟截止(time.time() 口径;0=不限,保持旧行为)
) -> list:
    """C 方案社区线核心：模板健康检查 + 主域根 + 端点预算扫描。

    健康失败/扫描异常 → []（fail-closed，绝不产出）。结果带 line_target 字段
    供证据链定位。复用 run_nuclei_async 的 -o json 解析，零 TLS/代理改造。
    """
    try:
        count, ok = nuclei_template_health(min_templates)
        if not ok:
            logger.warning(
                f"🚨 [Nuclei社区线] 模板健康检查未通过（{count} 个 < 阈值 {min_templates}），"
                f"整线 fail-closed 跳过（不产出、不误报）"
            )
            return []
    except Exception as e:  # noqa: BLE001 - Health check exceptions fail-closed
        logger.warning(f"🚨 [Nuclei社区线] 模板健康检查异常: {e}（fail-closed）")
        return []
    targets = [str(target or "").rstrip("/")]
    try:
        extra = await collect_line_targets(brief or {}, budget)
        targets += [t for t in extra if t and t.rstrip("/") != (target or "").rstrip("/")]
    except Exception:  # noqa: BLE001 - Target collection failure does not affect the main domain root
        audit_suppressed()
    # (Each round 240s timeout, constant 0 results). This content is retained only once; targets that cannot be fingerprinted (non-200/Non-HTML,
    # Timeout) are all **retained** (fail-open, never delete by mistake).
    try:
        if len(targets) > 2 and bool(int(settings.content_fold_enable or 0)):
            from vulnclaw.core.catch_all import (
                fingerprint_urls, fold_plan, same_content_groups,
            )
            _probe = int(settings.nuclei_content_fold_probe or 16)
            _fp = await fingerprint_urls(targets, limit=_probe)
            _plan = fold_plan(same_content_groups(_fp))
            if _plan:
                _before = len(targets)
                targets = [t for t in targets if t not in _plan]
                logger.info(
                    "🔬 [Nuclei社区线] 内容折叠: %s → %s 个目标（%s 个同内容端点归并到代表）",
                    _before, len(targets), len(_plan),
                )
    except Exception:  # noqa: BLE001 - Collapsed failures do not affect scanning
        audit_suppressed()

    logger.info(f"🧬 [Nuclei社区线] 模板健康 OK({count}), 准备扫描 {len(targets)} 个目标(severity={severity}, timeout={timeout}s)")
    # Audit M: nuclei often times out on local/mini sites (actual evidence: each endpoint 300s, exit=-1,
    # ① Single endpoint timeout capped at 120s (default);
    # ② Continuous 'suspected timeout' reaches threshold to trip this round's remaining targets, no longer wait individually.
    #
    # Retain historical reasons for capping (retrying each endpoint would exhaust the entire round's budget) by **circuit breaking**,
    # Not by a hardcoded number conflicting with the treatment goal.
    _auth_s, _auth_src = resolve_timeout("nuclei", None)
    _cap = int(settings.nuclei_community_timeout_cap or 0)
    if _cap > 0 and _cap < _auth_s:
        _eff_s, _eff_src = _cap, "caller_safety_cap"
    else:
        _eff_s, _eff_src = _auth_s, _auth_src
    if timeout > _eff_s:
        logger.info(f"🧬 [Nuclei社区线] 单端点超时封顶: {timeout}s → {_eff_s}s (来源={_eff_src})")
        timeout = _eff_s
    elif timeout < _eff_s:
        logger.info(f"🧬 [Nuclei社区线] 单端点超时沿用调用值: {timeout}s (治目={_auth_s}s 来源={_eff_src})")
    _fail = {"n": 0, "aborted": False}
    _max_fail = max(1, int(settings.nuclei_community_max_fail or 3))

    out: list = []
    seen_key: set = set()
    sem = asyncio.Semaphore(4)

    async def _scan_one(url: str) -> None:
        if _fail["aborted"]:
            return
        async with sem:
            if _fail["aborted"]:
                return
            _t0 = time.monotonic()
            try:
                rs = await run_nuclei_async(url, severity=severity, timeout=timeout)
            except Exception:  # noqa: BLE001 - Skip single endpoint failure individually, do not block the entire line
                logger.debug(f"[Nuclei社区线] 目标异常跳过: {url}")
                _fail["n"] += 1
                if _fail["n"] >= _max_fail:
                    _fail["aborted"] = True
                    logger.warning(
                        f"🧬 [Nuclei社区线] 连续失败 {_fail['n']} 次，熔断本轮剩余目标"
                    )
                return
            _elapsed = time.monotonic() - _t0
            # No result and time close to timeout limit → judged as 'suspected timeout', not 'target is indeed clean'
            if not rs and _elapsed >= timeout * 0.9:
                _fail["n"] += 1
                if _fail["n"] >= _max_fail:
                    _fail["aborted"] = True
                    logger.warning(
                        f"🧬 [Nuclei社区线] 连续疑似超时 {_fail['n']} 次"
                        f"({_elapsed:.0f}s/个)，熔断本轮剩余目标"
                        f"（nuclei 对该目标大概率不可用）"
                    )
                return
            if rs:
                _fail["n"] = 0
            for r in rs or []:
                k = (r.get("template") or "", r.get("matched") or "", r.get("url") or "")
                kk = (k[0].encode("utf-8", "replace"), k[1].encode("utf-8", "replace"), k[2].encode("utf-8", "replace"))
                if kk in seen_key:
                    continue
                seen_key.add(kk)
                r = dict(r)
                r["line_target"] = url
                out.append(r)

    # Zero-behavior change: default off, off goes completely through the original single endpoint path (retaining its circuit breaking semantics)
    _batch_on = bool(settings.nuclei_batch_targets) and len(targets) > 1
    if _batch_on:
        _bto = max(int(timeout), min(int(timeout) * 2, int(settings.nuclei_run_timeout or 600)))
        # R102 预算服从:批量 -l 是单次长调用,240s 原样发会把硬墙钟后的报告渲染段吞光
        # （Round101 实证:8 目标 240s → 370s 硬墙钟强收,五件套未产）。
        # deadline_ts>0 时收敛到「剩余-60s 报告预留」,下限 30s;剩余不足 90s 直接跳过批量线。
        if deadline_ts and deadline_ts > 0:
            import time as _t_mod
            _left = deadline_ts - _t_mod.time()
            if _left < 90.0:
                logger.info(f"🧬 [Nuclei社区线] 批量线跳过:墙钟剩余 {_left:.0f}s < 90s 预留底线")
                return out
            _bto = min(_bto, max(30, int(_left) - 60))
            logger.info(f"🧬 [Nuclei社区线] 批量 timeout 预算收敛: 墙钟剩余 {_left:.0f}s → timeout={_bto}s")
        logger.info(
            f"🧬 [Nuclei社区线] 批量模式: {len(targets)} 个目标 → 单次 -l 调用(timeout={_bto}s)"
        )
        _brs: list = []
        try:
            _brs = await run_nuclei_async(
                targets[0], severity=severity, timeout=_bto, targets=targets[1:]
            )
        except Exception as _be:  # noqa: BLE001 - Handle batch failures as 'no results this round' (do not block main process)
            logger.warning(f"🧬 [Nuclei社区线] 批量调用失败: {_be}")
        for r in _brs or []:
            _k = (r.get("template") or "", r.get("matched") or "", r.get("url") or "")
            _kk = (_k[0].encode("utf-8", "replace"), _k[1].encode("utf-8", "replace"),
                   _k[2].encode("utf-8", "replace"))
            if _kk in seen_key:
                continue
            seen_key.add(_kk)
            r = dict(r)
            # In batch mode, line_target takes the URL of the result itself (nuclei results include it), otherwise revert to the first target
            r["line_target"] = str(r.get("url") or "").rstrip("/") or targets[0]
            out.append(r)
    else:
        await asyncio.gather(*(_scan_one(u) for u in targets), return_exceptions=True)

    # Use the same verify_nuclei_with_ai_async verification (FP security). Missing, timed out, or crashed all fail-closed.
    if tool_available("nikto"):
        try:
            # Consistent with other call points: the treatment goal is authoritative, the call point retains only 'not higher than treatment goal' security valves.
            _nikto_auth_s, _nikto_src = resolve_timeout("nikto", None)
            _nikto_out_s = int(timeout or 0)
            if _nikto_out_s > 0 and _nikto_out_s < _nikto_auth_s:
                # Take the stricter one given by the outer layer (nuclei batch), but **do not raise it in reverse**
                _nikto_eff_s, _nikto_eff_src = _nikto_out_s, "caller_tighter_budget"
            else:
                _nikto_eff_s, _nikto_eff_src = _nikto_auth_s, _nikto_src
            logger.debug(
                f"🧬 [Nikto] timeout={_nikto_eff_s}s (来源={_nikto_eff_src})"
            )
            nikto_rs = await run_nikto(
                str(target or "").rstrip("/"),
                timeout=_nikto_eff_s,
            )
            root = str(target or "").rstrip("/")
            for r in nikto_rs or []:
                k = (r.get("template") or "", r.get("matched") or "", r.get("url") or "")
                kk = (k[0].encode("utf-8", "replace"),
                      k[1].encode("utf-8", "replace"),
                      k[2].encode("utf-8", "replace"))
                if kk in seen_key:
                    continue
                seen_key.add(kk)
                r = dict(r)
                r["line_target"] = root
                out.append(r)
            if nikto_rs:
                logger.info(f"🧬 [Nikto补充] 主域根 → {len(nikto_rs)} 条候选并入社区线")
        except Exception:  # noqa: BLE001 - Additional scan exceptions do not affect the community line
            logger.debug("[Nikto] 补充扫描异常跳过")

    logger.info(f"🧬 [Nuclei社区线] 完成：{len(targets)} 目标 → {len(out)} 条候选")
    return out


# ============================================================


def pick_workflow(tech_stack: Optional[List[str]] = None) -> str:
    """按技术栈挑选本地 Nuclei workflow（返回路径；无匹配返回空串）。

    背景（2026-09-17）：`thirdparty/nuclei-templates/workflows/` 本地**已有 207 个**
    workflow（apache / jenkins / activemq / … 的"版本探测 → 对应 CVE → 后续利用"多步编排），
    但项目**从未传过 `-w`** —— 整个多步攻击链引擎被闲置。
    （外部论断称"无 workflows 目录"是误判，实测 207 个。）

    设计（保守，三条）：
      1. **只在技术栈明确命中同名 workflow 时才选** —— workflow 内部会串多个模板，
         耗时远高于单模板扫描；若配一个"通用 workflow"会给每个目标都跑一遍全量链；
      2. **只接受本地真实存在**的文件（防路径/名字写错）；
      3. 无匹配 → 返回空串，调用方退回原来的 `-tags/-id` 单模板路径（**零行为变化**）。
    """
    try:
        from pathlib import Path as _P
        wf_dir = None
        for base in _P(__file__).resolve().parents:
            cand = base / "thirdparty" / "nuclei-templates" / "workflows"
            if cand.is_dir():
                wf_dir = cand
                break
        if wf_dir is None:
            return ""
        have = {p.name.lower(): p for p in wf_dir.glob("*.yaml")}
        for raw in (tech_stack or []):
            key = str(raw or "").strip().lower()
            if not key:
                continue
            for cand in (f"{key}-workflow.yaml", f"{key.replace(' ', '-')}-workflow.yaml"):
                _p = have.get(cand)
                if _p is not None:
                    logger.info(f"🧬 [Nuclei] 技术栈 {key} 命中 workflow: {_p.name}")
                    return str(_p)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[Nuclei] workflow 选型跳过: {exc}")
    return ""


def turbo_tag_whitelist(raw: Optional[str] = None) -> List[str]:
    """R13-1 turbo 档 Nuclei 高命中 tag 白名单（纯函数，可单测）。

    解析 ``profile_nuclei_tag_whitelist``（逗号分隔）；空/未配置返回 []
    （= 不过滤，非 turbo 档恒为空 ⇒ 零行为变化）。白名单只做**交集过滤**，
    非白名单项不会改变显式 tags 的相对顺序。
    """
    src = settings.profile_nuclei_tag_whitelist if raw is None else (raw or "")
    return [s.strip() for s in str(src or "").split(",") if s.strip()]


def build_tags_from_tech(tech_stack: Optional[List[str]], limit: int = 6) -> List[str]:
    """P4-3: 从 reconnaissance 技术栈构建 Nuclei -tags 列表。"""
    if not tech_stack:
        return []
    blob = " ".join(str(t).lower() for t in tech_stack)
    tags: List[str] = []
    for key, vals in _TECH_TAG_MAP.items():
        if key in blob:
            for v in vals:
                if v not in tags:
                    tags.append(v)
    return tags[:limit]


async def update_nuclei_templates(timeout: int = 300) -> bool:
    """P4-3: 后台执行 nuclei -update-templates -silent。

    扫描启动时作为后台协程调用，失败仅告警，不阻塞主流程。
    """
    if not settings.nuclei_auto_update:
        logger.info("🧬 [Nuclei] 模板自动更新已关闭（NUCLEI_AUTO_UPDATE=false）")
        return False
    if not load_tool_config("nuclei"):
        logger.info("🧬 [Nuclei] 未安装，跳过模板更新")
        return False
    try:
        tool_result = await run_tool(
            "nuclei", args=["-update-templates", "-silent"], timeout=timeout
        )
        ok = bool(tool_result.get("success"))
        if ok:
            logger.info("🧬 [Nuclei] 已更新模板")
        else:
            logger.warning(
                f"🧬 [Nuclei] 模板更新失败: "
                f"{(tool_result.get('stderr') or tool_result.get('error') or '')[:200]}"
            )
        return ok
    except asyncio.TimeoutError:
        logger.warning(f"🧬 [Nuclei] 模板更新超时 ({timeout}s)")
        return False
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"🧬 [Nuclei] 模板更新异常: {e}")
        return False


# ============================================================
# ============================================================
async def _native_template_audit(
    target: str,
    nuclei_hit_ids: set,
    timeout: int = 120,
    max_templates: int = 50,
) -> None:
    """原生解释器 vs nuclei 二进制双跑对比（只审计不改变主结果）。

    对模板目录递归取前 max_templates 个可解释模板，用 core.native_templates
    的纯 Python 解释器跑同一目标，按 template-id 与 nuclei 实际命中对比，
    输出 一致/仅原生命中/仅nuclei命中 计数。仅原生命中属预期内差异来源：
    nuclei 侧受 severity/tags 档位过滤——本函数只给数据，不下结论。
    """
    try:
        from vulnclaw.core.native_templates import load_template, run_template
    except Exception:  # noqa: BLE001
        return
    base = os.path.expanduser(settings.nuclei_template_dir or "~/nuclei-templates")
    if not os.path.isdir(base):
        logger.debug("🧬 [原生模板审计] 模板目录不存在，跳过")
        return
    files: List[str] = []
    for root, _dirs, names in os.walk(base):
        for n in sorted(names):
            if n.lower().endswith((".yaml", ".yml")):
                files.append(os.path.join(root, n))
                if len(files) >= max_templates * 4:
                    break
        if len(files) >= max_templates * 4:
            break
    if not files:
        return
    native_hits: Dict[str, Dict] = {}
    try:
        # 2026-11-17 pool convergence (audit #15): shared lane; per-request
        # timeout lives in run_template (20s kwarg at the call site below).
        from vulnclaw.core.utils import get_shared_session as _gss
        session = await _gss()
        if True:
            attempted = 0
            for path in files:
                if attempted >= max_templates:
                    break
                tmpl = load_template(path)
                if not isinstance(tmpl, dict):
                    continue
                attempted += 1
                res = await run_template(tmpl, target.rstrip("/"), session, timeout=20)
                if res:
                    native_hits[str(res.get("template_id") or res.get("type") or "?")] = res
    except Exception as e:  # noqa: BLE001 - Auditing must not affect the main chain
        logger.debug(f"🧬 [原生模板审计] 执行异常（忽略）: {e}")
        return
    if not native_hits:
        logger.info("🧬 [原生模板审计] 原生解释器 0 命中（无一致性差异可报告）")
        return
    both = [tid for tid in native_hits if tid in nuclei_hit_ids]
    native_only = [tid for tid in native_hits if tid not in nuclei_hit_ids]
    logger.info(
        f"🧬 [原生模板审计] 原生命中 {len(native_hits)} 条 | "
        f"与 nuclei 一致 {len(both)} | 仅原生命中 {len(native_only)}"
        f"（预期内：nuclei 受 severity/tags 过滤）"
    )
    for tid in both[:5]:
        logger.info(f"🧬 [原生模板审计] 一致样例: {tid}")


def _parse_nuclei_stats(stderr: str) -> List[Dict]:
    """解析 nuclei `-sj`（stats-json）在 stderr 上的覆盖度快照。

    见 docs/records/incidents/2026-11-01-nuclei-cves-subdir-dominates-runtime.md ——
    修复前平台把「覆盖只剩 4% 就 exit 0」读成「扫完无发现 + success=true」，
    因为它只看 `-o` 的字节数，从不问「模板跑完了吗」。`-sj` 每 `-si N` 秒往
    **stderr** 写一行 JSON（实测 `-silent` 不影响），取最后一行即终态。

    返回按到达顺序的 dict 列表；任何异常退化为空列表（绝不抛出）。
    """
    out: List[Dict] = []
    try:
        for line in str(stderr or "").splitlines():
            line = line.strip()
            if not line.startswith("{") or "percent" not in line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(d, dict) and "percent" in d:
                out.append(d)
    except Exception:  # noqa: BLE001 - Statistics failure does not affect the scan results
        audit_suppressed()
    return out


def _nuclei_stats_usage(stats: List[Dict]) -> Dict:
    """把最后一条 stats 快照压成 tool_usage.jsonl 的附加字段。"""
    if not stats:
        return {}
    last = stats[-1]

    def _int(key: str):
        try:
            return int(last.get(key))
        except (TypeError, ValueError):
            return None

    _cov = _int("percent")
    _req = _int("requests")
    _err = _int("errors")
    if _req is None or _req <= 0:
        _verdict = "unknown"
    elif _err is not None and _err >= _req:
        _verdict = "unreachable"
    elif _cov is not None and _cov < 90:
        _verdict = "partial"
    else:
        _verdict = "complete"
    return {
        "coverage_percent": _cov,
        "requests": _req,
        "request_total": _int("total"),
        "request_errors": _err,
        "matched": _int("matched"),
        "templates_loaded": _int("templates"),
        "coverage_verdict": _verdict,
    }


def _parse_nuclei_output(output_file: str) -> List[Dict]:
    """解析 nuclei `-o`(jsonl) 输出为统一结果列表。

    见 docs/records/incidents/2026-09-19-nuclei-timeout-drop-partial.md —— 本函数抽出（原为 run_nuclei_async 内联块）就是为了让**超时路径也能解析**：nuclei 的 `-o` 是**增量写**，进程被超时杀掉前已命中的结果就在文件里；原先 `except asyncio.TimeoutError: return []` 会把它们一并丢掉 = 纯漏报。任何解析异常都退化为"返回已解析部分"，绝不抛出。
    """
    results: List[Dict] = []
    try:
        if not os.path.exists(output_file):
            return results
        if os.path.getsize(output_file) == 0:
            logger.warning("🧬 [Nuclei] 输出文件为空，跳过解析（未发现漏洞或工具未写入结果）")
            return results
        with open(output_file, 'r', encoding='utf-8') as f:
            line_no = 0
            for line in f:
                line_no += 1
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    info = data.get('info', {}) or {}
                    results.append({
                        'template': data.get('template-id', ''),
                        # 2026-11-24 (cve-repro checklist #7) targeted fix: nuclei 3.x
                        # JSONL puts severity under info.severity; the top-level key
                        # is absent, so every parsed finding carried severity='' and
                        # downstream severity attribution broke. Fall back to info.
                        'severity': data.get('severity', '') or info.get('severity', ''),
                        'info': info.get('description', '') or info.get('name', ''),
                        'matched': data.get('matched-at', ''),
                        'url': data.get('host', ''),
                        'raw': data
                    })
                except json.JSONDecodeError as e:
                    logger.warning(
                        f"🧬 [Nuclei] JSON 解析失败（L{line_no}）: {e} line[:120]={line[:120]}"
                    )
    except Exception as e:  # noqa: BLE001 - Parse exceptions are handled as 'return parsed part'
        logger.warning(f"🧬 [Nuclei] 结果解析异常（返回已解析部分 {len(results)} 条）: {e}")
    return results




# ==== 2026-10-25 (List 4: Explicit downgrade of single-point dependencies) ====
# ③ run_tool throws exception / process communication timeout and -o no output → warning;
#
# engine_allowlist scheduling, zero binary dependencies) + cross_verify rules-based comparison.
_NUCLEI_CAPABILITY = "template_scan"
_NUCLEI_FALLBACK_PATH = (
    "local_engines: vulnclaw.engines 的本地检测引擎池（engine_allowlist_for 调度，"
     "零外部二进制）+ CVE 索引直连（core/data/cve_index_builder）；"
    "nuclei 覆盖的 2.7 万模板面本轮为 0"
)


def _nuclei_degrade(reason: str, *, target: str = "", call_site: str = "") -> None:
    """nuclei 不可用/失败时的显式降级记账（永不 raise，绝不中断主流程）。

    与目录爆破侧同构：账本落 skipped + detail.kind=tool_degraded（不进任务级
    恒等式），并写清降级到哪条**可执行**路径。日志保持 warning 级。
    """
    _NUCLEI_DEGRADED.append({"reason": str(reason)[:200],
                             "target": str(target)[:200],
                             "fallback": _NUCLEI_FALLBACK_PATH})
    # 2026-11-20 修复（假覆盖来源）：降级路径原来**不写**质量快照，于是调用方
    # `last_nuclei_quality()` 读到的是**上一次成功运行**留下的 degraded=False
    # ⇒ record_hits(degraded=False) ⇒ 面板线的"0 命中"被当成"工具说干净" ⇒ 引擎闭嘴。
    # 超时/异常/二进制缺失/目录缺失都走这里，所以在这里统一把快照置为 degraded=True。
    try:
        global _LAST_QUALITY
        _LAST_QUALITY = {
            "requests": 0, "errors": 0, "coverage": 0.0, "matched": 0,
            "degraded": True, "reason": str(reason)[:200],
            "call_site": str(call_site or ""),
        }
    except Exception:  # noqa: BLE001 - 快照写入失败不得影响降级记账
        pass
    logger.warning(
        f"🧬 [Nuclei] 降级：{reason}"
        f"（能力 {_NUCLEI_CAPABILITY} 无第二候选 ⇒ 本轮模板扫描产出为 0，"
        f"改由本地引擎池 + CVE 索引承担；报告不得据此断言「无 CVE/无模板命中」）"
        + (f" call_site={call_site}" if call_site else "")
    )
    try:
        ledger_tool_degraded(
            "nuclei", _NUCLEI_CAPABILITY, _NUCLEI_FALLBACK_PATH,
            reason=str(reason)[:300], engine="nuclei",
            target=str(target or ""), source="cve_nuclei",
            call_site=str(call_site or ""),
        )
    except Exception:  # noqa: BLE001 - Account failure must not affect scanning
        audit_suppressed()


_NUCLEI_DEGRADED: List[dict] = []


def nuclei_degraded_events() -> List[dict]:
    """返回本进程内 nuclei 的降级记录（只读副本；供诊断与单测断言）。"""
    return [dict(x) for x in _NUCLEI_DEGRADED]

#: 最近一次 nuclei 运行的**质量快照**（run_nuclei_async 每次覆盖写）。
#: 调用方用它决定命中索引是否可信：degraded=True ⇒ 只登记"跑过"，不许登记"干净"。
_LAST_QUALITY: Dict = {}


def last_nuclei_quality() -> Dict:
    """返回最近一次 nuclei 运行的质量快照（requests/errors/coverage/degraded/reason）。"""
    try:
        return dict(_LAST_QUALITY)
    except Exception:  # noqa: BLE001 - 快照读取失败按"未知"处理（调用方会按 degraded 兜底）
        return {}


async def run_nuclei_async(
    target: str,
    severity: str = "critical,high,medium,low",
    timeout: int = 120,
    tags: Optional[List[str]] = None,
    tech_stack: Optional[List[str]] = None,
    exclude_severity: str = "info",
    template_ids: Optional[List[str]] = None,
    workflow: Optional[str] = None,
    targets: Optional[List[str]] = None,
    template_dirs: Optional[List[str]] = None,
    per_call_timeout: Optional[int] = None,
) -> List[Dict]:
    """
    异步运行 Nuclei 扫描，返回结果列表。
    本修复：
      - 输出完整命令、返回码、stdout/stderr、输出文件大小，便于定位 0 结果根因
      - 所有异常升级为 warning 级日志（原来 debug 级在默认日志级别下不可见）
      - 即使 returncode != 0 也尝试解析输出（nuclei 发现漏洞时非 0 退出）
    Z1.2：新增 template_ids 参数——指定 CVE 模板 ID（-id），用于情报驱动的专项扫描。
    2026-09-17（workflow）：新增 `workflow` 参数——传本地 workflow yaml 路径时用 `-w`，
    走 Nuclei 的多步攻击链引擎（版本探测 → 对应 CVE → 后续利用），而不是"单模板单请求"。
    实测：`thirdparty/nuclei-templates/workflows/` **本地已有 207 个** workflow，
    但此前从未接线 `-w`（原论断称"不存在"是误判）。workflow 与 `-id`/`-tags` 互斥：
    指定 workflow 时不再叠加 tags（避免两套模板选择逻辑互相干扰）。
    """
    if not load_tool_config("nuclei"):
        _nuclei_degrade(
            f"未找到 nuclei 可执行文件（PATH={os.environ.get('PATH','')[:120]}...）",
            target=target, call_site="cve_nuclei.run_nuclei_async",
        )
        return []

    tag_list = [str(t).strip() for t in (tags or []) if str(t).strip()]
    if not tag_list and settings.nuclei_tags_from_stack and tech_stack:
        tag_list = build_tags_from_tech(tech_stack)
    # R13-① turbo 模板集减半/高命中子集：配置 profile_nuclei_tag_whitelist
    # （逗号分隔，空 = 不过滤；该字段默认空串，非 turbo 档恒为空 ⇒ 逐位不变）。
    # 命中语义：调用方显式传入 tags 时只保留命中白名单的 tag——
    # 这是 nuclei 模板选择的 tag 级过滤（等效高命中子集，不依赖 -itags）。
    try:
        _tag_wl = str(settings.profile_nuclei_tag_whitelist or "").strip()
        if _tag_wl and tag_list:
            _wl_set = {t.lower() for t in turbo_tag_whitelist(_tag_wl)}
            _kept = [t for t in tag_list if t.lower() in _wl_set]
            if _kept:
                logger.info(
                    f"🧬 [Nuclei] turbo 高命中子集: tags {tag_list} -> {_kept}"
                    f"（白名单={len(_wl)} 项）"
                )
                tag_list = _kept
    except Exception:  # noqa: BLE001 - 白名单故障不改变模板选择
        pass

    if severity == "critical,high,medium,low":
        _tier_sev = {
            "fast": "critical,high",
            "balanced": "critical,high,medium",
            "full": "critical,high,medium,low",
        }.get(str(settings.nuclei_template_tier or "balanced").lower(),
              "critical,high,medium")
        if _tier_sev and _tier_sev != severity:
            severity = _tier_sev
            logger.info(f"🧬 [Nuclei] 按模板档位 {settings.nuclei_template_tier} 收窄 severity -> {severity}")

    # See docs/records/incidents/2026-09-19-nuclei-missing-template-dir.md —— Previously never passed `-t`, nuclei used default `~/nuclei-templates`, while scan_main redirected HOME/USERPROFILE to `_ru...
    _tdir = str(settings.nuclei_template_dir or "").strip()
    _tdir_abs = os.path.expanduser(_tdir) if _tdir else ""
    if _tdir_abs and not os.path.isabs(_tdir_abs):
        try:
            from vulnclaw.paths import PROJECT_ROOT as _PROJECT_ROOT_DIR

            _tdir_abs = os.path.join(str(_PROJECT_ROOT_DIR), _tdir_abs)
        except Exception:  # noqa: BLE001 - Handle parsing failure as not configured (fail-closed)
            _tdir_abs = ""
    if not _tdir_abs or not os.path.isdir(_tdir_abs):
        _nuclei_degrade(
            f"模板目录缺失/不可用（fail-closed，绝不空跑）: "
            f"{_tdir_abs or '(未配置 NUCLEI_TEMPLATE_DIR)'}",
            target=target, call_site="cve_nuclei.run_nuclei_async",
        )
        return []

    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as f:
        output_file = f.name

    code = -999
    out = err = ""
    cmd = ""  # Pre-initialization: Exception branches (such as timeout/run_tool throwing errors directly) will also refer to it
    target_file = ""
    try:
        _tlist = [str(t).strip() for t in (targets or []) if str(t).strip()]
        if _tlist:
            _base_t = str(target).strip()
            _tlist = [_base_t] + [t for t in _tlist if t != _base_t]
        if len(_tlist) > 1:
            _tf = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
            _tf.write("\n".join(_tlist))
            _tf.close()
            target_file = _tf.name
            _target_arg = ["-l", target_file]
            logger.info(
                f"🧬 [Nuclei] 批量模式：{len(_tlist)} 个目标经 `-l` 单次调用"
                f"（省 {len(_tlist) - 1} 次模板元数据加载）"
            )
        else:
            _target_arg = ["-u", target]
        # If both are constrained, change neither to modify RPS —— hence both `-c` must be explicitly given here.
        args = _target_arg + [
            "-severity", severity,
            "-o", output_file,
            # 2026-11-22：per_call_timeout 供"低档/大目录"调用方单独压低单请求超时
            # （实测：http/miscellaneous 整目录若遇 /security.txt 类挂起，120s 会把整条
            #  线掐掉且 nuclei -o 只在结束时写盘 ⇒ 结果全丢；15s ⇒ 最坏 36.1s 全部落地）。
            # 默认 None ⇒ 沿用全局 settings.nuclei_per_host_timeout（不改变既有调用行为）。
            "-timeout", str(int(per_call_timeout) if per_call_timeout else settings.nuclei_per_host_timeout),
            "-retries", str(settings.nuclei_retries),
            "-rl", str(settings.nuclei_rate_limit),
            "-c", str(max(1, int(settings.nuclei_concurrency or 1))),
        ]
        # 2026-10-31-nuclei-protocol-dirs-collapse-rps.md）：
        # And branches unrelated to protocols will loop to timeout on HTTP targets, dragging down the entire RPS round.
        # ⇒ The `ssl` subdirectory is the main drag (individual TLS handshake + timeout retry for http:// targets),
        _tl = str(target or "").strip().lower()
        _want = ["http"]
        if _tl.startswith("https://"):
            _want.append("ssl")
        if "://" not in _tl:
            _want.extend(["dns", "network"])
        _extra_dirs = [
            s.strip() for s in str(
                settings.nuclei_extra_protocol_dirs or ""
            ).split(",")
            if s.strip()
        ]
        for _e in _extra_dirs:
            if _e not in _want:
                _want.append(_e)
        _tpl_subs = [d for d in _want if os.path.isdir(os.path.join(_tdir_abs, d))]
        #
        # Production and testing use the same implementation. Reason: Early testing could only grep strings in source code,
        # Variations (`if not _has_cves` → `if False`) still pass all guards green —— false positive.
        _include_cve = bool(settings.nuclei_include_cve_templates)
        _id_list_pre = [str(i).strip() for i in (template_ids or []) if str(i).strip()]
        # 2026-11-19：允许调用方**显式指定模板目录**（相对模板库根的路径，如
        # "http/exposed-panels"）。用途：暴露面板线要跑 medium/low 档的 panels/exposures，
        # 而 CVE 线的 critical,high 会把它们全过滤掉。显式目录不存在时退回自动选择，
        # 绝不静默跑成"整库"或"零模板"（后者会让平台把「没跑」渲染成「没洞」）。
        _explicit_dirs = []
        for _d in (template_dirs or []):
            _rel = str(_d or "").strip().replace("/", os.sep)
            if not _rel:
                continue
            _abs_d = os.path.join(_tdir_abs, _rel)
            # 2026-11-20：接受**单个模板文件**（nuclei -t 本来就支持文件）。
            # 只认目录 ⇒ 文件路径被 logger 静默丢弃 ⇒ "定向行"接 technologies/ 这类
            # 目录外模板时，加载 0 条还看不到异常（假覆盖第三形态）。
            if os.path.isdir(_abs_d) or os.path.isfile(_abs_d):
                _explicit_dirs.append(_abs_d)
            else:
                logger.warning("🧬 [Nuclei] 指定的模板目录不存在，忽略: %s", _abs_d)
        _tpl_paths = _explicit_dirs or _select_nuclei_template_dirs(
            _tdir_abs, _tpl_subs, include_cve=_include_cve,
            needs_cve_dir=bool(_id_list_pre),
        )
        if _tpl_paths:
            for _p in _tpl_paths:
                args.extend(["-t", _p])
            logger.info(
                f"🧬 [Nuclei] 模板按子目录细化加载 {len(_tpl_paths)} 个"
                f"（含 cves={_include_cve}；http/cves 独占 4320 模板，默认走 -id 定向复扫）"
            )
        else:
            args.extend(["-t", _tdir_abs])
        # Target field/targets with WAF have thousands of errors, this circuit breaker must be turned off for complete coverage.
        if bool(settings.nuclei_disable_max_host_error):
            args.append("-nmhe")
        args.extend(["-sj", "-si", "5"])
        args.append("-disable-update-check")
        if bool(settings.nuclei_no_interactsh):
            args.append("-no-interactsh")
            logger.info("🧬 [Nuclei] 已禁用内置 interactsh OOB 注册"
                        "（NUCLEI_NO_INTERACTSH=1；避免卡在不可达的境外 OOB 服务端）")
        # First record a command string: Exception/timeout branches must be used before run_tool returns
        cmd = "nuclei " + " ".join(args)
        _wf = str(workflow or "").strip()
        if _wf:
            if not os.path.exists(_wf):
                logger.warning(f"⚠️ [Nuclei] workflow 路径不存在，忽略: {_wf}")
            else:
                args.extend(["-w", _wf])
                logger.info(f"🧬 [Nuclei] 使用 workflow 多步编排: {_wf}")
        id_list = [str(i).strip() for i in (template_ids or []) if str(i).strip()]
        if id_list and not _wf:
            # By default, exclude http/cves when loading by subdirectory (2026-11-01 performance incident's established choice),
            logger.info(
                "🧬 [Nuclei] 指定了 %d 个模板 id ⇒ 模板集合已含 http/cves"
                "（否则 -id 指向的 CVE 模板不在集合内，工具会 FTL 退出）",
                len(id_list),
            )
            args.extend(["-id", ",".join(id_list[:50])])
        if tag_list and not id_list and not _wf:
            args.extend(["-tags", ",".join(tag_list)])
        else:
            # R13-① turbo 模板集减半/高命中子集：无显式 tags 且无 -id/-w 时，
            # 按白名单（profile_nuclei_tag_whitelist，逗号分隔，默认空 = 不过滤）
            # 注入 -tags —— nuclei 只加载命中 tag 的模板，等效「模板集减半」。
            # 默认恒空串 ⇒ 非 turbo 档零行为变化；白名单故障 fail-open 不拦截扫描。
            try:
                _tag_wl2 = str(settings.profile_nuclei_tag_whitelist or "").strip()
                if not id_list and not _wf and _tag_wl2:
                    _wl2 = turbo_tag_whitelist(_tag_wl2)
                    if _wl2:
                        args.extend(["-tags", ",".join(_wl2)])
                        logger.info(f"🧬 [Nuclei] turbo 高命中模板子集: -tags {','.join(_wl2)}（白名单 {len(_wl2)} 项）")
            except Exception:  # noqa: BLE001 - 白名单故障不改变模板选择
                pass
        if exclude_severity:
            args.extend(["-exclude-severity", exclude_severity])
        logger.info(
            f"🧬 [Nuclei] 启动: target={target} severity={severity} "
            f"ids={','.join(id_list[:8]) if id_list else '全部'} "
            f"tags={','.join(tag_list) or '全部'} timeout={timeout}s"
        )
        if tag_list:
            logger.info(
                f"🧬 [Nuclei] 本次启用 tags: {', '.join(tag_list)}"
                + (f"（跳过 {exclude_severity} 级模板）" if exclude_severity else "")
            )
        def _usage_of(_res):
            try:
                _r = _res or {}
                return _nuclei_stats_usage(_parse_nuclei_stats(
                    str(_r.get("stderr") or "") + "\n"
                    + str(_r.get("stderr_tail") or "")
                ))
            except Exception:  # noqa: BLE001 - Failure metrics do not affect the main return
                return {}

        tool_result = await run_tool("nuclei", args=args, timeout=timeout,
                                     usage_extra=_usage_of)
        # 2026-10-25 (List 4): run_tool fails and -o results in zero bytes ⇒ The tool did not run at all.
        if not tool_result.get("success") \
                and not (os.path.exists(output_file) and os.path.getsize(output_file) > 0):
            _nuclei_degrade(
                f"run_tool 判定失败且无输出：{str(tool_result.get('error') or tool_result.get('stderr') or 'rc!=0')[:200]}",
                target=target, call_site="cve_nuclei.run_nuclei_async",
            )
        code = tool_result.get("returncode", -1)
        out = tool_result.get("stdout", "")
        err = tool_result.get("stderr", "")
        cmd = tool_result.get("cmd", "nuclei " + " ".join(args))
        _stats = _parse_nuclei_stats(
            str(err or "") + "\n" + str(tool_result.get("stderr_tail") or "")
        )
        _usage = _nuclei_stats_usage(_stats)
        _cov = _usage.get("coverage_percent")
        _req = _usage.get("requests")
        _errn = _usage.get("request_errors")
        # 2026-11-19：把本轮「运行质量」记到模块级，供调用方登记进命中索引。
        # 为什么必须有这道闸：实测 1278 请求 / errors=1025 / matched=0 —— 工具名义上
        # 「跑过」，实际八成请求失败；若把这种运行当成「覆盖且干净」，下游引擎会闭嘴
        # ⇒ 假阴性。degraded 的判定口径：拿不到统计(未知)、报错率 >=50%、覆盖 <90%。
        _degraded = True
        _reason = ""
        if not _stats:
            _reason = "未拿到 -sj 统计（覆盖率未知）"
        elif _req and _errn is not None and _req > 0 and (_errn / float(_req)) >= 0.5:
            _reason = "报错率 %.0f%%（%d/%d 请求失败）" % (100.0 * _errn / _req, _errn, _req)
        elif _cov is not None and _cov < 90:
            _reason = "覆盖仅 %s%%" % _cov
        else:
            _degraded = False
        global _LAST_QUALITY
        _LAST_QUALITY = {
            "target": str(target or ""),
            "requests": int(_req or 0),
            "errors": int(_errn or 0),
            "coverage": _cov,
            "degraded": _degraded,
            "reason": _reason,
            "ts": time.time(),
        }
        if not _stats:
            logger.warning("🧬 [Nuclei] 未拿到 -sj 统计（stderr 无 stats 行）"
                           "⇒ 本轮无法判断覆盖度，0 命中只能记为「未知」")
        elif _req is not None and _req > 0 and _errn is not None and _errn >= _req:
            _nuclei_degrade(
                f"目标不可达：{_req} 个请求全部失败（errors={_errn}，matched=0）"
                f"⇒ 与「扫完无发现」不是一回事",
                target=target, call_site="cve_nuclei.run_nuclei_async",
            )
        elif _cov is not None and _cov < 90:
            _nuclei_degrade(
                f"模板未跑完：覆盖仅 {_cov}%（{_req}/{_usage.get('request_total')} 请求，"
                f"errors={_errn}，templates={_usage.get('templates_loaded')}）"
                f"⇒ 本轮「0 命中」不成立，不得据此断言无漏洞",
                target=target, call_site="cve_nuclei.run_nuclei_async",
            )
        if _usage:
            logger.info(
                "🧬 [Nuclei] 覆盖度 %s%%（%s/%s 请求，errors=%s，matched=%s）"
                % (_cov, _req, _usage.get("request_total"),
                   _errn, _usage.get("matched"))
            )
        results = []
        file_size = os.path.getsize(output_file) if os.path.exists(output_file) else 0
        if code == 0:
            logger.info(f"🧬 [Nuclei] 执行成功 exit=0，输出文件 {output_file} size={file_size}B")
        else:
            logger.warning(
                f"🧬 [Nuclei] exit={code}；stdout_len={len(out or '')}；"
                f"stderr[:300]={(err or '')[:300]}；output_file_exists={os.path.exists(output_file)}，size={file_size}B"
            )
        if os.path.exists(output_file):
            if file_size == 0:
                logger.warning("🧬 [Nuclei] 输出文件为空，跳过解析（未发现漏洞或工具未写入结果）")
            else:
                results = _parse_nuclei_output(output_file)
        logger.info(f"🧬 [Nuclei] 解析完成，共 {len(results)} 条结果")
        if settings.native_templates_compare:
            try:
                await _native_template_audit(
                    target, {str(r.get("template") or "") for r in results}, timeout=timeout
                )
            except Exception as e:  # noqa: BLE001
                logger.debug(f"🧬 [原生模板审计] 未执行: {e}")
        return results
    except asyncio.TimeoutError:
        # See docs/records/incidents/2026-09-19-nuclei-timeout-drop-partial.md —— Timeout no longer directly discards results: nuclei's `-o` is **incremental write**, the original `return []` would discard...
        logger.warning(
            f"🧬 [Nuclei] 进程通信超时 (> {timeout + 30}s)；保留已写入的部分结果"
            f"（-o 为增量写）；cmd={' '.join(cmd)}"
        )
        _partial = _parse_nuclei_output(output_file)
        if _partial:
            logger.warning(f"🧬 [Nuclei] 超时前已写入 {len(_partial)} 条命中，已保留（未丢弃）")
        # 2026-10-26 P1 (Re-examination of Health Check Report): Timeout branch originally did not log **degradation events** ⇒ Timeout returns
        # []/partial results are the same as 'target is clean' —— and timeout is the most common failure form of nuclei
        # (History: just loading template metadata might take 600s). This also applies to the timeout branch of directory_ffuf
        if not _partial:
            _nuclei_degrade(
                f"进程通信超时 (> {timeout + 30}s) 且无部分结果可保留；"
                f"cmd[:200]={' '.join(cmd)[:200]}",
                target=target, call_site="cve_nuclei.run_nuclei_async",
            )
        return _partial
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(
            f"🧬 [Nuclei] 运行异常: {e} (exit={code})；stderr[:300]={(err or '')[:300]}"
        )
        # 2026-10-25 (List 4): Exceptional return [] is the same as 'actually ran and clean' —— must log degradation events,
        # otherwise the template scan fails completely without a trace in the ledger/report.
        _nuclei_degrade(
            f"运行异常 {type(e).__name__}: {e}；stderr[:200]={(err or '')[:200]}",
            target=target, call_site="cve_nuclei.run_nuclei_async",
        )
        return []
    finally:
        if os.path.exists(output_file):
            try:
                os.unlink(output_file)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                audit_suppressed()
        if target_file and os.path.exists(target_file):
            try:
                os.unlink(target_file)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                audit_suppressed()


# ============================================================
# ============================================================
# Must inject LC_ALL=C and other environment variables into the subprocess (via run_tool's env parameter, only affects this process,
_NIKTO_ENV = {
    "LC_ALL": "C",
    "LANG": "C",
    "LC_NUMERIC": "C",
    "LC_CTYPE": "C",
    "PERL_BADLANG": "0",
}


async def run_nikto(target: str, timeout: int = 180) -> List[Dict]:
    """Nikto Web 漏洞扫描（补充引擎）。

    tool_directory.yaml 把 nikto 列在 web_probe 能力（candidates: [curl, nikto]），
    但此前**没有任何代码调用 nikto**——与 arjun/gitleaks 同类「声明未接线」。
    Nikto 本质是 Web 漏洞扫描器（curl 才是探针），故接在 web 漏洞扫描阶段，
    产出并入社区线同一 results 流，经 verify_nuclei_with_ai_async 走同一套 AI 验证
    （FP 安全：非真实漏洞不会入报告）。

    实测旗标（nikto v2.6.1 -H）：`-h <host>` / `-o <file>` / `-Format json` /
    `-ask no`（避免更新回传交互卡死）/ `-maxtime <s>` / `-timeout <s>` / `-Display V`。
    JSON 结构：`[{"host","port","vulnerabilities":[{"id","method","url","msg",...}]}]`；
    连接失败等扫描器自身错误表现为 `id=="FAIL"`，**不是漏洞**，必须过滤。
    """
    if not tool_available("nikto"):
        logger.debug("⚠️ nikto 未安装，跳过 Web 漏洞补充扫描")
        return []

    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="nikto_")
    os.close(out_fd)
    try:
        args = [
            "-h", str(target).rstrip("/"),
            "-o", out_path,
            "-Format", "json",
            "-ask", "no",
            "-maxtime", str(timeout),
            "-timeout", "10",
            "-Display", "V",
        ]
        result = await run_tool(
            "nikto", args=args, timeout=timeout + 30, env=_NIKTO_ENV)

        findings: List[Dict] = []
        if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
            try:
                with open(out_path, "r", encoding="utf-8", errors="ignore") as f:
                    data = json.load(f)
            except (OSError, json.JSONDecodeError, ValueError):
                data = []
            for host in (data if isinstance(data, list) else []):
                if not isinstance(host, dict):
                    continue
                host_url = host.get("host") or str(target)
                for v in host.get("vulnerabilities", []) or []:
                    if not isinstance(v, dict):
                        continue
                    msg = (v.get("msg") or "").strip()
                    # Connection failure/scanner error is not a vulnerability, filter out
                    if not msg or v.get("id") == "FAIL" \
                            or "unable to connect" in msg.lower():
                        continue
                    vid = v.get("id") or "generic"
                    findings.append({
                        "template": f"nikto:{vid}",
                        "severity": (v.get("severity") or "low"),
                        "info": msg,
                        "matched": v.get("url") or host_url,
                        "url": host_url,
                        "raw": v,
                    })
        elif not result.get("success"):
            logger.debug(
                f"[Nikto] 执行失败: {str(result.get('stderr') or result.get('error'))[:200]}")
        return findings
    except Exception as e:  # noqa: BLE001 - Supplement scan exceptions fail-closed without affecting the main process
        # Originally `logger.debug` ⇒ Failure is only visible at debug level (Nikto is a **supplementary scan source**,
        logger.warning(f"[Nikto] 运行异常（fail-closed，未产出任何发现）: {e}")
        return []
    finally:
        try:
            if os.path.exists(out_path):
                os.unlink(out_path)
        except OSError:
            audit_suppressed()


# ============================================================


__all__ = [
    'run_arjun',
    'run_nuclei_async',
    'run_nikto',
    'update_nuclei_templates',
    'build_tags_from_tech',
    'nuclei_template_health',
    'collect_line_targets',
    'run_nuclei_community_line',
]
