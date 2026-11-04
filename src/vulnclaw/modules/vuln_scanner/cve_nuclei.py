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

# 合并自: modules/tools.py
# ============================================================


# modules/tools.py
"""工具调用封装：Arjun、Nuclei、FFUF、Interactsh 等"""

import asyncio  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import tempfile  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import os  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import json  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import time  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

from vulnclaw.core.timeout_resolver import resolve_timeout  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.core.logger import audit_suppressed, logger  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


# ============================================================
# Arjun - 隐藏参数发现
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
    # 门禁必须与 run_tool 同口径：arjun 在 thirdparty/arjun/ 下，不在系统 PATH，
    # 早期用 shutil.which("arjun") 判定会让本函数每次都提前返回空，
    # 使治理目录声明的 param_discovery 能力（candidates: [arjun]）形同虚设。
    if not tool_available("arjun"):
        logger.warning("⚠️ arjun 未安装，跳过参数发现")
        return []

    # 2026-10-25 P1-2：arjun 的 timeout 下限由**治目**决定（timeout_s=12s）。
    # 放大倍数 4+60 是历史上为「arjun 要发几百个请求」定的正当放大，不是硬编码地板。
    _arjun_auth_s, _arjun_src = resolve_timeout("arjun", None)
    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="arjun_")
    os.close(out_fd)
    try:
        result = await run_tool(
            "arjun",
            args=["-u", url, "-T", str(timeout), "-q", "-o", out_path],
            # 见 docs/records/incidents/2026-09-20-arjun-timeout-breaker.md —— 原来 `timeout+30`（默认 60s）对参数爆破**太短**：arjun 要发几百个请求（`-T` 只是**单请求**上限）⇒ pornbox 真扫 `arjun 超时(60s)` ×10 → ToolGov 熔断 600s、全程零产出。故总超时随单请求上限同步放大：timeout × 4 + 60，地板 180s。
            # 2026-10-25 P1-2：地板不再写死 180s —— 改由治目驱动。
            # arjun 的放大是**正当的**（要发几百个请求，-T 只是单请求上限），
            # 但地板值必须来自治目（arjun timeout_s=12s），
            # 否则 tools.yaml 写 30s 而实际跑 180s，**口径分裂**。
            # 地板来自治目值 × 放大倍数，**不再有写死的 180s** ——
            # 写死地板会让 max() 永远取 180，治目的声明就完全失效。
            # 放大倍数 4+60 保留：arjun 要发几百个请求，-T 只是单请求上限
            # （见 docs/records/incidents/2026-09-20-arjun-timeout-breaker.md）。
            timeout=max(_arjun_auth_s * 4 + 60, 30),
        )

        params: List[str] = []
        # 优先读 JSON 落盘文件（最可靠）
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        # ⚠️ 2026-10-09 修（审计 `docs/records/SWALLOW_AUDIT_20261009.md`）：
        #   原为 `logger.debug` ⇒ 失败只在 debug 级可见，而本函数是**产出型**
        #   （返回 findings 喂给上层）⇒ Arjun 没跑/崩了，报告上完全看不出来。
        #   ⚠️ **同文件 `:791 run_nuclei_async` 用的是 `logger.warning`** ⇒ 原本不一致。
        logger.warning(f"Arjun 运行异常（fail-closed，未产出任何发现）: {e}")
        return []
    finally:
        try:
            if os.path.exists(out_path):
                os.unlink(out_path)
        except OSError:
            logger.debug("arjun 临时输出清理失败（忽略）")


# ============================================================
# Nuclei - 漏洞扫描
# ============================================================
# P4-3: 技术栈 → Nuclei tags 映射（按指纹只加载相关模板，避免全量扫描）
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
    except Exception:  # noqa: BLE001 - 健康检查失败按不健康 fail-closed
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
                # alive_assets 可能是 dict 列表（{url,status,...}），必须取 url 字段
                u = u.get("url", "")
            if not isinstance(u, str) or not u:
                continue
            u = u.strip()
            # 相对路径/非 http(s) scheme 交由调用方/上游处理（此处不拼接，避免双归一）
            if not u.startswith(("http://", "https://")):
                continue
            # 2026-10-30：校准端点闸门——/__baseline__ 这类 ground-truth 路由不进
            # 扫描目标池（与 core/utils.merge_endpoints 的 _is_calibration_endpoint
            # 同口径）。硬靶 8091 实测：baseline JSON 响应被 CVE 模板关键词弱匹配
            # （Shellshock/Struts2），AI 复核又按"涉及已知 CVE"误判真实 ⇒ 2 条 FP。
            try:
                from vulnclaw.core.utils import _is_calibration_endpoint as _is_calib
                if _is_calib(u):
                    continue
            except Exception:  # noqa: BLE001 - 导入失败不阻断目标收集
                pass
            try:
                p = _up(u)
                # 端点级扫描目标：剥离 query/fragment，同一路径不同 query 视为同一端点
                nu = p._replace(fragment="", query="").geturl().rstrip("/")
            except Exception:  # noqa: BLE001 - 畸形 URL 直接丢弃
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
    except Exception as e:  # noqa: BLE001 - 健康检查异常按 fail-closed
        logger.warning(f"🚨 [Nuclei社区线] 模板健康检查异常: {e}（fail-closed）")
        return []
    targets = [str(target or "").rstrip("/")]
    try:
        extra = await collect_line_targets(brief or {}, budget)
        targets += [t for t in extra if t and t.rstrip("/") != (target or "").rstrip("/")]
    except Exception:  # noqa: BLE001 - 目标收集失败不影响主域根
        audit_suppressed()
    # 见 docs/records/incidents/2026-09-22-nuclei-content-fold.md —— **内容折叠**：
    # `collect_line_targets` 只做 URL 级去重（剥 query 后按路径），而同内容（body sha256
    # 相同）的不同路径会全部进清单 ⇒ 11 目标 × 13786 模板 = 对**同一份内容**重复跑 11 遍
    # （每轮 240s 超时、恒 0 结果）。此处同内容只保留 1 个代表；取不到指纹（非 200/非 HTML/
    # 超时）的目标**一律保留**（fail-open，绝不误删）。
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
    except Exception:  # noqa: BLE001 - 折叠失败绝不影响扫描
        audit_suppressed()

    logger.info(f"🧬 [Nuclei社区线] 模板健康 OK({count}), 准备扫描 {len(targets)} 个目标(severity={severity}, timeout={timeout}s)")
    # 审计M：nuclei 在本机/小站点常整体超时（真扫实证：每端点 300s、exit=-1、
    # 输出 0B、0 结果），逐端点重试会把整轮预算烧光（extras 曾自适应给到 1704s，
    # 而 nuclei 一条结果都没产出）。对策：
    #   ① 单端点超时封顶（默认 120s）；
    #   ② 连续"疑似超时"达阈值即熔断本轮剩余目标，不再逐个白等。
    # 2026-10-25 P1-2：timeout 的**唯一权威是治目**（core/data/tool_directory.yaml
    # 的 timeout_s，实测建议 599s = p95 夹逼下界）。
    # 此前此处用 settings.nuclei_community_timeout_cap=120 硬封顶，
    # 压过了 yaml 的 600s ⇒ **只改 yaml 永远不生效**（实测 204 条 "Timeout after 120s"）。
    #
    # 现在：治目值为上限，调用点只能调低（安全阀）不能调高。
    # 保留封顶的历史理由（逐端点重试会烧光整轮预算）由**熔断**承担，
    # 而不是靠一个与治目矛盾的硬编码数字。
    _auth_s, _auth_src = resolve_timeout("nuclei", None)
    _cap = int(settings.nuclei_community_timeout_cap or 0)
    if _cap > 0 and _cap < _auth_s:
        # 调用点封顶值比治目更短 ⇒ 尊重它（安全阀），但如实标注这不是治目值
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
            except Exception:  # noqa: BLE001 - 单端点失败单独跳过，不阻断整线
                logger.debug(f"[Nuclei社区线] 目标异常跳过: {url}")
                _fail["n"] += 1
                if _fail["n"] >= _max_fail:
                    _fail["aborted"] = True
                    logger.warning(
                        f"🧬 [Nuclei社区线] 连续失败 {_fail['n']} 次，熔断本轮剩余目标"
                    )
                return
            _elapsed = time.monotonic() - _t0
            # 无结果且耗时逼近超时上限 → 判为"疑似超时"，而非"目标确实干净"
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

    # 2026-09-19：多目标批量路径（NUCLEI_BATCH_TARGETS=1 且目标>1 时启用）。
    # 逐端点调用的问题不是"并发不够"，而是**每个端点都要重新加载 2.7 万模板元数据**——
    # 目标一多，固定开销线性叠加；批量 `-l` 让 nuclei 自己并发，启动只付一次。
    # 零行为变更：默认关闭，关闭时完全走原逐端点路径（保留其熔断语义）。
    _batch_on = bool(settings.nuclei_batch_targets) and len(targets) > 1
    if _batch_on:
        _bto = max(int(timeout), min(int(timeout) * 2, int(settings.nuclei_run_timeout or 600)))
        logger.info(
            f"🧬 [Nuclei社区线] 批量模式: {len(targets)} 个目标 → 单次 -l 调用(timeout={_bto}s)"
        )
        _brs: list = []
        try:
            _brs = await run_nuclei_async(
                targets[0], severity=severity, timeout=_bto, targets=targets[1:]
            )
        except Exception as _be:  # noqa: BLE001 - 批量失败按"本轮无结果"处理（不阻断主流程）
            logger.warning(f"🧬 [Nuclei社区线] 批量调用失败: {_be}")
        for r in _brs or []:
            _k = (r.get("template") or "", r.get("matched") or "", r.get("url") or "")
            _kk = (_k[0].encode("utf-8", "replace"), _k[1].encode("utf-8", "replace"),
                   _k[2].encode("utf-8", "replace"))
            if _kk in seen_key:
                continue
            seen_key.add(_kk)
            r = dict(r)
            # 批量模式下 line_target 取该结果自己的 url（nuclei 结果自带），否则退回首个目标
            r["line_target"] = str(r.get("url") or "").rstrip("/") or targets[0]
            out.append(r)
    else:
        await asyncio.gather(*(_scan_one(u) for u in targets), return_exceptions=True)

    # D 方案补充：Nikto Web 漏洞扫描（声明未接线的 web_probe 能力）。
    # 仅在主域根跑一次（不摊到端点预算，避免耗时爆炸）；结果与 nuclei 同源去重 +
    # 走同一 verify_nuclei_with_ai_async 验证（FP 安全）。缺失/超时/崩溃均 fail-closed。
    if tool_available("nikto"):
        try:
            # 2026-10-25 P1-2 补漏：此处原为 max(60, min(int(timeout or 120), 300))，
            # 是**同一病灶的最后一处遗漏** —— 治目给 nikto 声明 timeout_s=30，
            # 但 max(60, ...) 把地板抬到 60s，且 min(..., 300) 又把上限压到 300s
            # ⇒ 治目声明**两头都失效**（写 30 得 60；写 599 得 300）。
            # 改法与其他调用点一致：治目是权威，调用点只保留「不高于治目」的安全阀。
            _nikto_auth_s, _nikto_src = resolve_timeout("nikto", None)
            _nikto_out_s = int(timeout or 0)
            if _nikto_out_s > 0 and _nikto_out_s < _nikto_auth_s:
                # 外层（nuclei 批量）给的更紧预算时取更紧者，但**不得反向抬高**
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
        except Exception:  # noqa: BLE001 - 补充扫描异常不影响社区线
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
        # 从本文件向上找含 thirdparty/nuclei-templates/workflows 的目录
        # （不写死 parents[N]，避免目录层级调整后静默失效）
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"🧬 [Nuclei] 模板更新异常: {e}")
        return False


# ============================================================
# P1-5：原生 YAML 模板解释器一致性审计（开关 native_templates_compare，默认关）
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
    # 递归收集体积内的 .yaml/.yml
    files: List[str] = []
    for root, _dirs, names in os.walk(base):
        for n in sorted(names):
            if n.lower().endswith((".yaml", ".yml")):
                files.append(os.path.join(root, n))
                if len(files) >= max_templates * 4:  # 预放大：部分会被 MVP 边界跳过
                    break
        if len(files) >= max_templates * 4:
            break
    if not files:
        return
    native_hits: Dict[str, Dict] = {}
    try:
        import aiohttp
        to = aiohttp.ClientTimeout(total=max(5, min(timeout, 30)))
        async with aiohttp.ClientSession(timeout=to) as session:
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
    except Exception as e:  # noqa: BLE001 - 审计绝不影响主链路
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
    except Exception:  # noqa: BLE001 - 统计串坏掉不影响扫描结果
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
    # 裁决口径（实测依据见 _runtime_cache/tmp/stats_probe.txt）：
    # 死端口也会报 percent=100，所以「不可达」只能靠 errors >= requests 认定；
    # 反过来 percent<90 说明模板没跑完 —— 这两种都不能被读成「扫完无发现」。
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
        # complete = 可以当「扫完无发现」用；其余三种一律不能。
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
                        'severity': data.get('severity', ''),
                        'info': info.get('description', '') or info.get('name', ''),
                        'matched': data.get('matched-at', ''),
                        'url': data.get('host', ''),
                        'raw': data
                    })
                except json.JSONDecodeError as e:
                    logger.warning(
                        f"🧬 [Nuclei] JSON 解析失败（L{line_no}）: {e} line[:120]={line[:120]}"
                    )
    except Exception as e:  # noqa: BLE001 - 解析异常按"返回已解析部分"处理
        logger.warning(f"🧬 [Nuclei] 结果解析异常（返回已解析部分 {len(results)} 条）: {e}")
    return results




# ==== 2026-10-25（清单4：单点依赖显式降级）====
# 事实（实测）：template_scan 能力在 tool_directory.yaml 里 candidates 只有
# [nuclei]，builtin_fallback: none。run_nuclei_async 在三种情况下 return []：
#   ① nuclei 不可执行（:630 load_tool_config 为空）→ 只打 warning；
#   ② 模板目录缺失/不可用（:663 fail-closed）→ 只打 warning；
#   ③ run_tool 抛异常 / 进程通信超时且 -o 无产出 → warning；
# 三者返回的 [] 与「nuclei 真跑了、目标确实干净」**完全同形**，上层
# （phases_recon.recon_nuclei / dag.executor）无法区分 ⇒ 静默漏报。
#
# 降级目的地刻意**不是**另一个外部工具（没有第二候选），而是**已在跑的**
# 本地检测引擎池（engines/ 下 100 个 Engine 类，经 phases_executor 的
# engine_allowlist 调度，零二进制依赖）+ cross_verify 的规则化对照。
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
    except Exception:  # noqa: BLE001 - 账本故障不得影响扫描
        audit_suppressed()


# 进程内降级记录（诊断/单测用；不参与任何控制流判定）
_NUCLEI_DEGRADED: List[dict] = []


def nuclei_degraded_events() -> List[dict]:
    """返回本进程内 nuclei 的降级记录（只读副本；供诊断与单测断言）。"""
    return [dict(x) for x in _NUCLEI_DEGRADED]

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

    # P4-3: 按技术栈构建 tags（显式传入 tags 优先级最高）
    tag_list = [str(t).strip() for t in (tags or []) if str(t).strip()]
    if not tag_list and settings.nuclei_tags_from_stack and tech_stack:
        tag_list = build_tags_from_tech(tech_stack)

    # E2: nuclei 模板分档 —— 按 nuclei_template_tier 收窄默认 severity，控制扫描耗时。
    # 仅当调用方沿用默认全量 severity 时才应用档位；显式指定窄 severity 的调用
    # （如定向 CVE 复扫 severity="critical,high"）保持原样，不受影响。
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

    # 见 docs/records/incidents/2026-09-19-nuclei-missing-template-dir.md —— 此前**从不传 `-t`**，nuclei 乃用默认 `~/nuclei-templates`，而 scan_main 把 HOME/USERPROFILE 重定向到 `_runtime_cache/tools` ⇒ 目录不存在 ⇒ 退化为联网找模板并静默等到被超时杀掉（实测 >75s 零输出、5/5 目标复现）。故显式传 `-t <模板目录>` + `-disable-update-check`，目录不可用则 fail-closed。
    _tdir = str(settings.nuclei_template_dir or "").strip()
    _tdir_abs = os.path.expanduser(_tdir) if _tdir else ""
    if _tdir_abs and not os.path.isabs(_tdir_abs):
        try:
            from vulnclaw.paths import PROJECT_ROOT as _PROJECT_ROOT_DIR

            _tdir_abs = os.path.join(str(_PROJECT_ROOT_DIR), _tdir_abs)
        except Exception:  # noqa: BLE001 - 解析失败按未配置处理（fail-closed）
            _tdir_abs = ""
    if not _tdir_abs or not os.path.isdir(_tdir_abs):
        _nuclei_degrade(
            f"模板目录缺失/不可用（fail-closed，绝不空跑）: "
            f"{_tdir_abs or '(未配置 NUCLEI_TEMPLATE_DIR)'}",
            target=target, call_site="cve_nuclei.run_nuclei_async",
        )
        return []

    # 创建临时输出文件
    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as f:
        output_file = f.name

    code = -999
    out = err = ""
    cmd = ""  # 提前初始化：异常分支（如超时/run_tool 直接抛错）也会引用它
    target_file = ""  # 批量模式（-l）的临时目标清单；finally 中清理
    try:
        # 多目标批量（`-l`）：nuclei 每次启动都要加载 2.7 万模板的元数据（Windows 上数十秒），
        # 逐目标起进程等于把这份**固定开销重复付 N 次**；批量一次只付一次（内部自带并发）。
        # 单目标/未传 targets 时保持 `-u` 原行为（零行为变更）。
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
        # 见 docs/records/incidents/2026-10-31-nuclei-rate-limit-starves-scan.md ——
        # `-c` 此前**从不传**，nuclei 只能吃默认并发 25。实测同一端点（critical,high，
        # 4252 模板 / 10205 请求）：并发 25 ⇒ RPS 38（288s）；并发 50 ⇒ RPS 47（218s）；
        # 并发 150 且 `-rl 300` ⇒ RPS 95（109s）。限流 `-rl` 是天花板、并发是实际吞吐，
        # 两个都受制时改任意一个都不动 RPS —— 故此处必须同时显式给 `-c`。
        args = _target_arg + [
            "-severity", severity,
            "-o", output_file,
            "-timeout", str(settings.nuclei_per_host_timeout),
            "-retries", str(settings.nuclei_retries),
            "-rl", str(settings.nuclei_rate_limit),
            "-c", str(max(1, int(settings.nuclei_concurrency or 1))),
        ]
        # 见 docs/records/incidents/2026-09-20-nuclei-template-not-recursive.md —— `-t <模板库根目录>` **不递归**：根目录下只有协议子目录（实测 top_level_yaml=0）⇒ nuclei 报 `no templates found`、整轮全灭，而平台自检是**递归**统计报 OK(13786)，两套口径不一致长期掩盖了这个 P1。故逐个显式传协议子目录（workflows 走 `-w`；helpers/profiles/cve_index 排除）。
        # 2026-10-31（第二道瓶颈，实测数据见 docs/records/incidents/
        # 2026-10-31-nuclei-protocol-dirs-collapse-rps.md）：
        # 原来**无差别**加载 8 个协议子目录，但绝大多数模板与本目标协议无关，
        # 且无关协议的分支在 HTTP 目标上会**空转到超时**，把整轮 RPS 拖死。
        #   http 单独          ⇒ 10205 请求 / RPS 206 / 53.7s
        #   http + ssl         ⇒ 10250 请求 / RPS  28 / 370.9s   （+317s！）
        #   8 个子目录全挂      ⇒ 10556 请求 / RPS  26 / 401.4s
        # ⇒ `ssl` 子目录是主要拖累（对 http:// 目标逐个 TLS 握手 + 超时重试），
        #   其余 dns/network/cloud/headless/javascript/file 同理。
        # 修法：按目标 scheme 选协议子目录（http 恒选；https 追加 ssl；
        # 裸主机名才追加 dns/network）。file/cloud/headless/javascript 与
        # 常规 http(s) 目标无关，默认不加载，需要时用
        # `NUCLEI_EXTRA_PROTOCOL_DIRS` 显式追加（逗号分隔）。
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
        # 见 docs/records/incidents/2026-11-01-nuclei-cves-subdir-dominates-runtime.md ——
        # `http/cves` 独占 4320 条模板，是整轮耗时来源：含 cves 398.7s（平台路径实测，
        # 超 120s cap 三倍），排除后其余 16 子目录仅 17.7s / 3532 请求 / percent=100。
        # 故按子目录细化加载：http 拆成它下面的二级目录逐个 `-t`，默认剔除 cves；
        # CVE 由 `-id` 定向复扫承担（recon 已知组件版本时精确命中）。
        #
        # 2026-11-05：选择逻辑抽到模块级纯函数 `_select_nuclei_template_dirs()`，
        # 生产与测试**共用同一份实现**。原因：早先测试只能在源码里 grep 字符串，
        # 变异（`if not _has_cves` → `if False`）时守卫照样全绿 —— 假通过。
        _include_cve = bool(settings.nuclei_include_cve_templates)
        _id_list_pre = [str(i).strip() for i in (template_ids or []) if str(i).strip()]
        # ⚠️ `_wf` 在**后面**（约 :1019）才定义（workflow 优先、与 -id 互斥），
        # 这里不能引用它 —— 引用了就是 `UnboundLocalError`（本会话刚踩过一次）。
        # 因此判据只用 `template_ids`：有 id 就一定要让 cves 可见；
        # 若同时给了 workflow，后面的 `if id_list and not _wf` 会跳过 `-id`，
        # 此时多加载一个 cves 目录无害（workflow 自带 flow，`-t` 不会生效）。
        _tpl_paths = _select_nuclei_template_dirs(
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
        # 见 docs/records/incidents/2026-11-01-nuclei-max-host-error-aborts-scan.md ——
        # nuclei 默认 `-mhe 30`，命中 30 个请求错误就**跳过整台主机**并正常退出，
        # 平台只看到 exit=0 + 空 `-o`，误判为"扫完无发现"（实测覆盖只剩 4%）。
        # 靶场/带 WAF 的目标错误量上千，必须关掉这个熔断，覆盖才完整。
        if bool(settings.nuclei_disable_max_host_error):
            args.append("-nmhe")
        # 见 docs/records/incidents/2026-11-01-nuclei-cves-subdir-dominates-runtime.md ——
        # `-sj` 让 nuclei 把 {percent, requests, total, errors, matched} 写到 stderr，
        # 这是平台唯一能判断「模板真的跑完了吗」的信号源。缺了它，
        # 「覆盖 4% 就 exit 0」与「扫完无发现」在平台侧完全同形。
        # 实测（_runtime_cache/tmp/stats_probe.txt）：`-silent` 不影响 stderr 输出。
        args.extend(["-sj", "-si", "5"])
        args.append("-disable-update-check")
        # 见 docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md —— nuclei 启动即向**境外 interactsh OOB** 注册客户端，本环境不可达 ⇒ 卡在 `178.128.212.209:443` 握手：进程活着、CPU 78s 只 +0.7s、**一个目标请求都不发**（平台侧即"卡死"，且让整轮扫描在 recon 阶段白等）。NUCLEI_NO_INTERACTSH=1 ⇒ 传 `-no-interactsh` 跳过注册（代价：放弃 OOB 型模板）。
        if bool(settings.nuclei_no_interactsh):
            args.append("-no-interactsh")
            logger.info("🧬 [Nuclei] 已禁用内置 interactsh OOB 注册"
                        "（NUCLEI_NO_INTERACTSH=1；避免卡在不可达的境外 OOB 服务端）")
        # 先落一份命令串：异常/超时分支要在 run_tool 返回之前就用到它
        cmd = "nuclei " + " ".join(args)
        # 2026-09-17：workflow 优先 —— `-w` 走 Nuclei 的多步攻击链引擎
        # （版本探测 → 对应 CVE → 后续利用），而不是"单模板单请求"。
        # 与 -id/-tags **互斥**：workflow 自带 flow 编排，叠加模板选择逻辑会互相干扰。
        _wf = str(workflow or "").strip()
        if _wf:
            if not os.path.exists(_wf):
                logger.warning(f"⚠️ [Nuclei] workflow 路径不存在，忽略: {_wf}")
            else:
                args.extend(["-w", _wf])
                logger.info(f"🧬 [Nuclei] 使用 workflow 多步编排: {_wf}")
        # Z1.2：指定模板 ID 时用 -id 精确命中（覆盖 tags 无法匹配的 CVE 模板）
        id_list = [str(i).strip() for i in (template_ids or []) if str(i).strip()]
        if id_list and not _wf:
            # 2026-11-05 修（实测 testasp 03:19:51 `[FTL] Could not run nuclei: no templates provided for scan`）：
            # 按子目录细化加载时**默认剔除 http/cves**（2026-11-01 性能事故的既定取舍），
            # 但 CVE 定向复扫恰恰是 `-id CVE-xxxx` 指名的那些模板 —— 它们**全在** http/cves 里。
            # 于是同一份 args 里 `-t …（不含 cves）` + `-id CVE-..` ⇒ nuclei 找不到能匹配的
            # 模板 ⇒ 立刻 FTL 退出、requests=0、percent 溢出成 2^63。平台侧表现是
            # 「12 个 CVE 模板均无匹配」——把「没跑」谎报成「没洞」。
            # 选择逻辑已由 `_select_nuclei_template_dirs(needs_cve_dir=True)` 保证
            # cves 目录在 `-t` 集合里（见上方调用），这里只需追加 `-id`。
            logger.info(
                "🧬 [Nuclei] 指定了 %d 个模板 id ⇒ 模板集合已含 http/cves"
                "（否则 -id 指向的 CVE 模板不在集合内，工具会 FTL 退出）",
                len(id_list),
            )
            args.extend(["-id", ",".join(id_list[:50])])
        if tag_list and not id_list and not _wf:
            args.extend(["-tags", ",".join(tag_list)])
        if exclude_severity:
            # P4-3: Info 级模板默认跳过，减少无效噪声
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
        # 覆盖度只能进程跑完才拿到 ⇒ 传 callable，run_tool 在 finally 里求值。
        def _usage_of(_res):
            try:
                _r = _res or {}
                return _nuclei_stats_usage(_parse_nuclei_stats(
                    str(_r.get("stderr") or "") + "\n"
                    + str(_r.get("stderr_tail") or "")
                ))
            except Exception:  # noqa: BLE001 - 度量失败绝不影响主返回
                return {}

        tool_result = await run_tool("nuclei", args=args, timeout=timeout,
                                     usage_extra=_usage_of)
        # 2026-10-25（清单4）：run_tool 判失败且 -o 一个字节都没有 ⇒ 工具根本没跑成。
        # 判据用 file_size==0 而不是 exists()：output_file 已被 NamedTemporaryFile
        # 预创建，路径恒存在；也不能用 code!=0（nuclei 发现漏洞时本就非 0 退出）。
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
        # ---- 覆盖度裁决（2026-11-01）：把「跑完了吗」和「有发现吗」分开 ----
        # 判据只认 -sj 的终态快照，不看 -o 字节数（空文件既可能是干净也可能是没跑）。
        # `stderr` 被 `_STDERR_LIMIT=500` 砍了头部，终态 stats 在 `stderr_tail` 里；
        # 两段拼起来解析，`_parse_nuclei_stats` 取最后一条即终态快照。
        _stats = _parse_nuclei_stats(
            str(err or "") + "\n" + str(tool_result.get("stderr_tail") or "")
        )
        _usage = _nuclei_stats_usage(_stats)
        _cov = _usage.get("coverage_percent")
        _req = _usage.get("requests")
        _errn = _usage.get("request_errors")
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
        # P1-5：原生模板一致性审计（开关默认关；只读对比，不影响主结果）
        if settings.native_templates_compare:
            try:
                await _native_template_audit(
                    target, {str(r.get("template") or "") for r in results}, timeout=timeout
                )
            except Exception as e:  # noqa: BLE001
                logger.debug(f"🧬 [原生模板审计] 未执行: {e}")
        return results
    except asyncio.TimeoutError:
        # 见 docs/records/incidents/2026-09-19-nuclei-timeout-drop-partial.md —— 超时不再直接丢弃结果：nuclei 的 `-o` 是**增量写**，原先 `return []` 会把已确认的命中一起丢掉（纯漏报，且与模板选择无关）。这里解析已写入的部分结果，模板/severity/tags 一律不动（不漏报、不改误报面）。
        logger.warning(
            f"🧬 [Nuclei] 进程通信超时 (> {timeout + 30}s)；保留已写入的部分结果"
            f"（-o 为增量写）；cmd={' '.join(cmd)}"
        )
        _partial = _parse_nuclei_output(output_file)
        if _partial:
            logger.warning(f"🧬 [Nuclei] 超时前已写入 {len(_partial)} 条命中，已保留（未丢弃）")
        # 2026-10-26 P1（体检报告复核）：超时分支原**不落降级事件** ⇒ 超时返回的
        # []/部分结果与「目标真干净」同形 —— 而超时恰是 nuclei 最常见的失败形态
        # （历史：光模板元数据加载就可能耗 600s）。这也和 directory_ffuf 的超时分支
        # **有**落事件不一致。修法：空结果时照常落 `_nuclei_degrade`（有部分结果时
        # 不落，避免把"跑了一半"记成"整线失效"——与异常分支的语义一致）。
        if not _partial:
            _nuclei_degrade(
                f"进程通信超时 (> {timeout + 30}s) 且无部分结果可保留；"
                f"cmd[:200]={' '.join(cmd)[:200]}",
                target=target, call_site="cve_nuclei.run_nuclei_async",
            )
        return _partial
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(
            f"🧬 [Nuclei] 运行异常: {e} (exit={code})；stderr[:300]={(err or '')[:300]}"
        )
        # 2026-10-25（清单4）：异常返回的 [] 与「真跑且干净」同形 —— 必须落降级事件，
        # 否则模板扫描整段失效在账本/报告里查无此事。
        _nuclei_degrade(
            f"运行异常 {type(e).__name__}: {e}；stderr[:200]={(err or '')[:200]}",
            target=target, call_site="cve_nuclei.run_nuclei_async",
        )
        return []
    finally:
        if os.path.exists(output_file):
            try:
                os.unlink(output_file)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
        if target_file and os.path.exists(target_file):
            try:
                os.unlink(target_file)  # 批量模式临时目标清单
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()


# ============================================================
# Nikto - Web 漏洞扫描补充引擎（web_probe 能力，声明未接线 → 本函数接线）
# ============================================================
# 中文 Windows 下 perl 会因 locale(936) 在数值比较处崩（nikto.pl:155 `numeric ne`），
# 必须给子进程注入 LC_ALL=C 等环境变量（经 run_tool 的 env 参数，仅作用于本次进程、
# 且与 os.environ 合并不覆盖 PATH，perl 才能被解析到）。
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
                    # 连接失败/扫描器自身错误不是漏洞，过滤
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
    except Exception as e:  # noqa: BLE001 - 补充扫描异常 fail-closed，不影响主流程
        # ⚠️ 2026-10-09 修（审计 `docs/records/SWALLOW_AUDIT_20261009.md`）：
        #   原为 `logger.debug` ⇒ 失败只在 debug 级可见（Nikto 是**补充扫描源**，
        #   崩了之后报告上完全看不出来）。同文件 `:791` 用的是 `logger.warning`。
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
