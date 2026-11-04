# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""扫描主流程 runner（R2 拆分自 scan_main.py）。

包含 main_async 主扫描逻辑及其专属辅助函数：
- Cookie 获取链路（_get_cookie_file_path / _try_default_login / _try_browser_cookies /
  _manual_cookie_input / auto_fetch_cookie / extract_target_cookies）
- 启动前环境检查 check_environment
- 扫描入口 main_async
"""

import datetime
import json
import os
import re
import sys
import time
import traceback
from pathlib import Path
import threading
from typing import List, Optional
from urllib.parse import urlparse

from vulnclaw.ai.core import close_llm_client
from vulnclaw.ai.v100 import run_v100_scan
from vulnclaw.config import PROJECT_CACHE_DIR, settings
from vulnclaw.core.auth.instruction_auth import try_instruction_login
from vulnclaw.core.instructions import load_instruction
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.utils import close_all_registered_sessions, close_shared_session, ensure_thirdparty_tools, get_shared_session, normalize_target_url
from vulnclaw.runners.code_audit_runner import run_code_audit

COOKIE_DIR = Path(PROJECT_CACHE_DIR) / "cookies"
REPORT_DIR = Path(PROJECT_CACHE_DIR) / "reports"

def check_environment():



    """启动前环境检查"""



    print("🔍 检查环..")

    # 2026-09-19：清理上一轮遗留的工具孤儿进程（扫描被强杀时 Python finally 不会执行，
    # 子工具会继续在后台跑）。只处理 thirdparty/ 下**父进程已消失**的进程，
    # 父进程仍存活的（= 正在跑的其它扫描）一律跳过，绝不误杀。
    try:
        from vulnclaw.core.tool_registry import reap_orphan_tools

        reap_orphan_tools()
    except Exception:  # noqa: BLE001 - 清理是增强项，绝不影响启动
        pass







    # 检Nuclei 模板



    try:



        template_dir = settings.nuclei_template_dir



        if os.path.exists(template_dir):



            print(f"   Nuclei 模板目录: {template_dir}")



        else:



            print(f"   ⚠️ Nuclei 模板目录不存 {template_dir}")



            print("      运行 'nuclei -update-templates' 下载")



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"   ⚠️ 无法检Nuclei 模板: {e}")







    # 检查运行时目录



    for directory in [REPORT_DIR, Path(PROJECT_CACHE_DIR) / "logs", Path(PROJECT_CACHE_DIR) / "tmp"]:



        directory.mkdir(parents=True, exist_ok=True)



    print("   目录结构已创")








    # 检AI 模型配置



    try:



        from vulnclaw.ai.core import get_llm_client



        client = get_llm_client()



        if client.models:



            print(f"   AI 模型已配 {len(client.models)} ")




        else:



            print("   ⚠️ 未配AI 模型，请检.env")



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"   ⚠️ AI 配置检查失 {e}")







    print("")

    # 方案②：工具体检——缺失的第三方工具尽力而为自动安装（失败降级，不阻塞扫描）
    try:
        ensure_thirdparty_tools()
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        audit_suppressed()

def _get_cookie_file_path(domain: str) -> Path:



    """获取目标专属Cookie 文件路径"""



    COOKIE_DIR.mkdir(parents=True, exist_ok=True)



    return COOKIE_DIR / f"{domain}.json"

def parse_cookie_str(cookie_str: str) -> dict:
    """解析内联 Cookie 字符串（name=value; name=value，兼容分号/逗号分隔）。"""
    cookies: dict = {}
    if not cookie_str:
        return cookies
    for part in cookie_str.replace(",", ";").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, _, value = part.partition("=")
        name, value = name.strip(), value.strip()
        if not name or name.lower() in {"path", "domain", "expires", "max-age",
                                        "httponly", "secure", "samesite", "priority"}:
            continue
        if value:
            cookies[name] = value
    return cookies

def seed_cookie_for_domain(domain: str, cookie_str: str) -> bool:
    """把 CLI 直传的内联 Cookie 写入目标专属 Cookie 文件（与浏览器导出同一落点）。

    优先级高于任何历史导出的 Cookie 文件：用户显式指定的 Cookie 直接生效，
    供 get_shared_session / extract_target_cookies 统一读取。
    """
    if not domain or not cookie_str:
        return False
    cookies = parse_cookie_str(cookie_str)
    if not cookies:
        print("⚠️ --cookie 解析无有效键值对，请以 name=value; name=value 格式提供")
        return False
    cookie_file = _get_cookie_file_path(domain)
    # 跨进程互斥锁包住「读→合并→原子写」全序列：多开/并发写同一目标域时
    # 既避免 JSON 损坏（原子 replace），也避免丢更新（读改写竞态）。
    from vulnclaw.core.utils import (HAS_PORTALOCKER, _atomic_write_json,
                                     decode_cookie_store, encode_cookie_store)
    lock_fh = None
    try:
        if HAS_PORTALOCKER:
            import portalocker
            # 2026-10-04：显式 encoding。Windows 上 `open()` 文本模式默认用locale
            # 编码（GBK），跨机器/跨 locale 行为不一致；此处虽只写 1 字节锁标记，
            # 但显式声明可避免"换台机器就炸"这类环境相关故障。
            lock_fh = open(cookie_file.with_suffix(".lock"), "a+", encoding="utf-8")
            # Windows msvcrt 锁按字节范围生效：空文件锁不住 → 先保证有 1 字节
            try:
                lock_fh.seek(0, os.SEEK_END)
                if lock_fh.tell() == 0:
                    lock_fh.write("\0")
                    lock_fh.flush()
                lock_fh.seek(0)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass
            portalocker.lock(lock_fh, portalocker.LOCK_EX)
        existing = {}
        if cookie_file.exists():
            try:
                with open(cookie_file, "r", encoding="utf-8") as f:
                    existing = json.load(f)
                existing = decode_cookie_store(existing)  # 密文信封自动解密
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass
        existing.update(cookies)
        ok = _atomic_write_json(cookie_file, encode_cookie_store(existing))
        if ok:
            print(f"🍪 --cookie 已按目标域 {domain} 保存 {len(cookies)} 个键（{cookie_file}）")
            return True
        print(f"⚠️ 保存 --cookie 失败（原子写入未成功）: {cookie_file}")
        return False
    except Exception as e:  # noqa: BLE001
        print(f"⚠️ 保存 --cookie 失败: {e}")
        return False
    finally:
        if lock_fh is not None:
            try:
                import portalocker
                portalocker.unlock(lock_fh)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass
            try:
                lock_fh.close()
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass

async def _try_default_login(target_url: str, domain: str) -> bool:



    """尝试使用默认凭证登录目标"""



    try:



        from vulnclaw.modules.vuln_scanner import check_default_credentials



        print(f"🔐 尝试使用默认凭证登录 {target_url}...")



        session = await get_shared_session(target=target_url)



        results = await check_default_credentials(



            target_url,



            session,



            tech_stack=[],



            timeout=10,



            max_attempts=10



        )



        if results:



            print(f"默认凭证登录成功！发{len(results)} 个有效凭")



            # Cookie 写入文件



            cookie_file = _get_cookie_file_path(domain)



            try:



                cookies = session.cookie_jar.filter_cookies(urlparse(target_url))



                cookie_dict = {k: v.value for k, v in cookies.items()}



                if cookie_dict:



                    existing = {}



                    if cookie_file.exists():



                        try:



                            with open(cookie_file, 'r', encoding='utf-8') as f:



                                existing = json.load(f)



                        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                            pass



                    existing[domain] = cookie_dict



                    with open(cookie_file, 'w', encoding='utf-8') as f:



                        json.dump(existing, f, indent=2, ensure_ascii=False)



                    print(f"Cookie 已保存到 {cookie_file}")



                    return True



            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                print(f"⚠️ 保存 Cookie 失败: {e}")



            return True



        return False



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"⚠️ 自动登录失败: {e}")



        return False

async def _try_browser_cookies(domain: str) -> bool:



    """尝试从浏览器导入 Cookie"""



    try:



        from vulnclaw.core.auth.browser_cookie import get_browser_cookies



        print(f"🍪 尝试从浏览器读取 {domain} Cookie...")



        cookies = get_browser_cookies(domain)



        if cookies:



            cookie_file = _get_cookie_file_path(domain)



            existing = {}



            if cookie_file.exists():



                try:



                    with open(cookie_file, 'r', encoding='utf-8') as f:



                        existing = json.load(f)



                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                    pass



            existing[domain] = cookies



            with open(cookie_file, 'w', encoding='utf-8') as f:



                json.dump(existing, f, indent=2, ensure_ascii=False)



            print(f"从浏览器读取{len(cookies)} Cookie（已保存{cookie_file}")



            return True



        else:



            print(f"⚠️ 未从浏览器找{domain} Cookie")



            return False



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"⚠️ 读取浏览Cookie 失败: {e}")



        return False

def _stdin_is_usable() -> bool:
    """判定 stdin 是否可安全用于交互式提问。

    2026-10-23（r27-stdin）根因：上一轮 R27 用 `pwsh run_in_background` 起扫描，
    ConPTY 让 `sys.stdin.isatty()` 返回 **True**，但没有任何人在写 stdin，
    于是 `input("Cookie: ")` 死锁 **3 小时 45 分**（日志 02:32:08 → 06:15:44 全空白），
    直接吃掉 recon 阶段 1500s 预算，ffuf / nuclei 被取消，整轮 recon 不完整。
    `isatty()` 在 ConPTY / 伪终端下不可信。

    判据（任一成立即视为不可用）：
      * PYTHONUNBUFFERED/CI/VULNCLAW_NONINTERACTIVE 等非交互环境变量
      * stdin 已被重定向为普通文件或 /dev/null
    """
    import os as _os
    for _k in ("VULNCLAW_NONINTERACTIVE", "CI", "GITHUB_ACTIONS", "TF_BUILD"):
        if str(_os.environ.get(_k, "")).strip().lower() in ("1", "true", "yes"):
            return False
    try:
        if sys.stdin is None or sys.stdin.closed:
            return False
        if not sys.stdin.isatty():
            return False
    except (ValueError, OSError):
        return False
    return True


def _prompt_line(prompt: str, timeout_s: float = 20.0) -> str:
    """带超时的单行输入。读取在规定时间内没有结果时抛 EOFError。

    用守护线程而不是 signal.alarm：Windows 上后者不可用，且信号会打断主线程的
    异步事件循环。守护线程在超时后自行退出，不会阻止进程结束。
    """
    if not _stdin_is_usable():
        raise EOFError("stdin 不可用于交互")
    _box: List[str] = []

    def _reader() -> None:
        try:
            _box.append(sys.stdin.readline())
        except Exception:  # noqa: BLE001 - 读取线程不得把异常抛给调用方
            _box.append("")

    _t = threading.Thread(target=_reader, name="stdin-prompt", daemon=True)
    _t.start()
    _t.join(timeout_s)
    if not _box:
        raise EOFError(f"等待输入超过 {timeout_s:.0f}s")
    return _box[0].rstrip("\r\n")


async def _manual_cookie_input(domain: str) -> bool:



    """手动输入 Cookie - 修复：写入文件供 get_shared_session 读取"""



    # 非交互环境（后台运行/CI/输出重定向）下跳过手动输入，避免 EOFError



    if not sys.stdin.isatty():



        print("ℹ️ 非交互环境（stdin 非终端），跳过手Cookie 输入")



        return False







    print("\n" + "=" * 60)



    print("🍪 请手动输Cookie（从浏览器开发者工具复制）")



    print("=" * 60)



    print("格式：name1=value1; name2=value2; ...")



    print("或直接粘贴完整的 Cookie 字符")



    print("（输入空行取消）")



    print()







    # 双重保护：即使 isatty() 为真，后台/无输入流环境仍可能 EOF
    try:
        cookie_str = _prompt_line("Cookie: ").strip()
    except (EOFError, OSError):
        print("ℹ️ 无可用输入流，跳过手动 Cookie 输入")
        return False



    if not cookie_str:



        print("已取")



        return False







    cookies = {}



    for part in cookie_str.split(';'):



        part = part.strip()



        if '=' in part:



            key, value = part.split('=', 1)



            cookies[key.strip()] = value.strip()







    if not cookies:



        print("无法解析 Cookie，请检查格")



        return False







    # 修复：写入文件，get_shared_session 读取



    cookie_file = _get_cookie_file_path(domain)



    try:



        existing = {}



        if cookie_file.exists():



            try:



                with open(cookie_file, 'r', encoding='utf-8') as f:



                    existing = json.load(f)



            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                pass







        existing[domain] = cookies



        with open(cookie_file, 'w', encoding='utf-8') as f:



            json.dump(existing, f, indent=2, ensure_ascii=False)



        print(f"已保{len(cookies)} Cookie {cookie_file}")



        return True



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"保存 Cookie 失败: {e}")



        return False

async def auto_fetch_cookie(target_url: str, domain: str) -> bool:



    """自动获取 Cookie（增强版 修复：写入文件）"""



    print(f"\n🍪 正在获取 {domain} Cookie...")







    # 1. 尝试浏览器导出



    print("   [1/3] 尝试从浏览器导入...")



    if await _try_browser_cookies(domain):



        return True







    # 2. 尝试默认凭证登录



    print("   [2/3] 尝试默认凭证登录...")



    if await _try_default_login(target_url, domain):



        return True







    # 3. 提示手动输入



    print("   [3/3] 请手动输Cookie...")



    return await _manual_cookie_input(domain)

async def extract_target_cookies(target_url: str):



    """



    从各种来源提取目Cookie（修复：写入文件



    """







    parsed = urlparse(target_url)



    host = parsed.hostname



    if not host:



        return



    if host.startswith('www.'):



        host = host[4:]







    target_file = _get_cookie_file_path(host)

    # 目标专属文件不存在时回退到父域名文件（app.box.com -> box.com.json）
    if not target_file.exists():
        parts = host.split(".")
        for _i in range(1, len(parts)):
            parent = ".".join(parts[_i:])
            candidate = _get_cookie_file_path(parent)
            if candidate.exists():
                target_file = candidate
                print(f"📂 使用父域名 Cookie 文件: {candidate}")
                break









    # 如果已有 Cookie 文件，直接加载（不更新）



    if target_file.exists():



        try:



            mtime = target_file.stat().st_mtime



            if time.time() - mtime < 7 * 24 * 3600:



                print(f"ℹ️ Cookie 文件已存在: {target_file}")



                return



            else:



                print("ℹ️ Cookie 文件已过期（超过7天），但不重新写入，将仅使用内存中的 Cookie")



                return



        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            pass







    print(f"📂 Cookie 文件不存 {target_file}")







    # 尝试自动获取



    success = await auto_fetch_cookie(target_url, host)



    if success:



        print("Cookie 获取成功（已保存到文件）")



    else:



        print("⚠️ Cookie 获取失败，扫描将使用无认证模")

def scope_preflight(target: str, scope_entries: Optional[list] = None) -> Optional[str]:
    """E5 启动自检：目标不在 ``allowed_scope`` 内时返回**错误说明文本**，否则 None。

    2026-09-20 真扫实证（同一晚连踩两轮才发现，故前置 fail-fast）：
      HackerOne 官方 scope 常写成 `https://www.X/` 形态 ⇒ `.env ALLOWED_SCOPE=www.X`；
      而扫描目标写成裸域 `X`（或反过来）⇒ `http_client.url_in_scope()` 为 False ⇒
      **平台自己的 HTTP 客户端层把全部目标请求拦掉**：抓包侧零流量、引擎/FFUF 全 0 结果、
      心跳长时间无活动 —— 典型的"看起来在跑，其实完全空转"。
    本地/私网目标（靶场 / local_lab）豁免：scope 是给外部目标用的。
    """
    try:
        from urllib.parse import urlparse as _urlparse

        from vulnclaw.core.http_client import parse_scope, url_in_scope

        entries = list(scope_entries) if scope_entries is not None else parse_scope()
        tgt = str(target or "").strip()
        if not entries or not tgt:
            return None
        host = (_urlparse(tgt).hostname or "").lower()
        if not host:
            return None
        try:
            import ipaddress as _ia

            _ip = _ia.ip_address(host)
            if _ip.is_private or _ip.is_loopback or _ip.is_link_local:
                return None          # 靶场/内网豁免
        except ValueError:
            if host in ("localhost",) or host.endswith(".local"):
                return None
        if url_in_scope(tgt, entries):
            return None
        return (
            "❌ [E5 启动自检] 目标不在 allowed_scope 内 ⇒ 平台 HTTP 客户端会拦截"
            "**所有**目标请求（扫描必然空转）\n"
            f"    目标         : {tgt}\n"
            f"    allowed_scope: {', '.join(entries)}\n"
            "    处置：① 改用 in-scope 的形态（scope 写 www.X 时目标就用 https://www.X/）；"
            "或 ② 把该域名按**官方授权范围**加进 .env 的 ALLOWED_SCOPE"
            "（官方 scope 无通配符时，擅自加 apex/子域属越界，别乱加）。"
        )
    except Exception:  # noqa: BLE001 - 自检本身绝不影响扫描
        return None


# ---------- 2026-10-20（子代理 C）：预算耗尽 ⇒ 报告里如实标注 coverage gaps ----------
# 事故（第六轮 8090 实测）：per-host HTTP 预算 16:41:13 耗尽后，剩余 (engine,url,param)
# 任务被跑成 ran/findings=0（实为 (0,哨兵) 基线），而报告里
# confirmation_funnel_summary.failure_reasons.budget_exhausted 恒为 0
# ⇒ 「预算耗尽没测」被渲染成「测过了、没漏洞」。
# 这里把账本里的 budget 型 skipped 汇总成显式未覆盖块，并如实累加进漏斗原因计数。
# 只统计 skipped 且 reason 含 token 的行：breaker/killswitch/egress 等瞬时拦截不算未覆盖。
_BUDGET_SKIP_TOKEN = "budget"


# ---------- 2026-11-05：漏洞列表里的 verdict 标记 ----------
# 事故：`漏洞列表（前 10 条）` 只打 `[severity]`，不打 verdict ⇒ 用户看到的
# `[High] Security Headers 综合评分` 实际是 `verdict=pending_review`（未获 AI 背书），
# 与已确认的那两条 `[High] .NET 反序列化` 看起来一模一样。
# 实测同一份报告 verdict 分布 `{confirm: 2, pending_review: 12}` —— 14 条里 12 条待复核，
# 列表却一条都标不出来。
# 只在**非 confirm**时追加标记：绝大多数已确认的报告输出逐字不变（零视觉噪音）。
#
# ⚠️ 常量写在函数体内（不是模块级）：`tests/test_scan_runner_phases.py::test_no_new_mutable_module_globals`
# 明确禁止新增 module-level 全局（"跨阶段一律参数 + 返回值"）。本处不是可变容器、
# 但守卫按 `ast.Assign` 的白名单判，写在模块级一样会被判红 —— 遵守它，别改守卫。


def _verdict_tag(vuln) -> str:
    """给漏洞列表行尾追加 `verdict` 标记；已确认（confirm）时不追加任何内容。"""
    if not isinstance(vuln, dict):
        return ""
    _vd = str(vuln.get("verdict") or "").strip()
    if not _vd or _vd in ("confirm", "confirmed"):
        return ""
    _label = {"pending_review": "待人工复核",
              "suspicious": "存疑",
              "likely": "待确认"}.get(_vd, _vd)
    return f" ⇢ {_label}"


def _coverage_gaps_from_rows(rows, skipped_reason_token: str = _BUDGET_SKIP_TOKEN) -> dict:
    """从覆盖账本行里汇总**预算耗尽型**未覆盖（零副作用，可对垃圾输入空转）。

    返回键（下游可直接消费，缺失即视为无未覆盖）：
      exhausted         : bool —— 是否存在预算型 skipped
      skipped_task_count: int  —— 条数
      reason_counts     : dict —— reason 原文 → 条数
      engines           : list —— 受影响引擎（排序去重）
      targets           : list —— 受影响目标（排序去重；账本缺 target 时为空）
      source / token    : 溯源（账本来源、判定 token）
    """
    token = str(skipped_reason_token or "").lower()
    reason_counts: dict = {}
    engines = set()
    targets = set()
    count = 0
    try:
        _rows = list(rows or [])
    except Exception:  # noqa: BLE001 - 垃圾入参不得让报告侧炸
        _rows = []
    for row in _rows:
        if not isinstance(row, dict):
            continue
        if str(row.get("status") or "") != "skipped":
            continue
        reason = str(row.get("reason") or "")
        if token and token not in reason.lower():
            continue
        count += 1
        reason_counts[reason] = reason_counts.get(reason, 0) + 1
        _eng = str(row.get("engine") or "").strip()
        if _eng:
            engines.add(_eng)
        _tgt = str(row.get("target") or "").strip()
        if _tgt:
            targets.add(_tgt)
    return {
        "exhausted": count > 0,
        "skipped_task_count": count,
        "reason_counts": reason_counts,
        "engines": sorted(engines),
        "targets": sorted(targets),
        "source": "coverage_ledger",
        "token": token,
    }


def _apply_coverage_gaps(report: dict, rows=None) -> dict:
    """把 coverage_gaps 写进报告，并**如实累加**漏斗的 budget_exhausted 计数。

    向后兼容：report 无 `confirmation_funnel_summary`（老报告/子流程）时只加
    `coverage_gaps`，**不新建**漏斗键；既有原因计数（dedup 等）只读不改。
    """
    gaps = _coverage_gaps_from_rows(rows)
    if not isinstance(report, dict):
        return gaps
    report["coverage_gaps"] = gaps
    _n = int(gaps.get("skipped_task_count") or 0)
    _funnel = report.get("confirmation_funnel_summary")
    if isinstance(_funnel, dict):
        _fr = _funnel.get("failure_reasons")
        if isinstance(_fr, dict):
            try:
                _fr["budget_exhausted"] = int(_fr.get("budget_exhausted") or 0) + _n
            except Exception:  # noqa: BLE001
                _fr["budget_exhausted"] = _n
    return gaps




# ======================================================================
# 阶段函数（2026-10-26 由 main_async 拆出：逐字迁移，零逻辑改动）
#
# 口径（与 tests/test_scan_runner_phases.py 的守卫一致）：
#   * main_async 只保留编排骨架；每个阶段一个模块级 async def，放在其之前。
#   * 跨阶段变量一律「显式参数传入 + 返回值传出」，不新增 module-level 可变全局。
#   * 原 `try:`（原第 1748 行）连同 `except KeyboardInterrupt` / `except Exception`
#     / `finally` **留在 main_async 里**，只把 try 的 body 换成两个阶段调用 ——
#     于是「哪个 try 包住哪几行」与拆分前逐行等价（守卫测试固定此选择）。
#   * 三处原 `return`（原 1704 / 1811 / 1835）改为显式返回值，由 main_async
#     立即 `return`，语义等价（finally 照常执行）。
# ======================================================================


async def _phase_startup_selfcheck(args):
    """启动自检（E5 fail-fast）+ 出站防护提示 + 增长摄入 + 本地 OOB 回环。

    ⚠️ 逐字迁移自 main_async 原第 1399..1439 行（41 行），仅整体缩进 -0。
    """
    # E5 启动自检（fail-fast）：目标不在 allowed_scope ⇒ 全部请求会被 HTTP 客户端层拦掉，
    # 扫描必然空转（真扫实证）。这里直接中止，避免"跑一晚上什么都没扫到"。
    _scope_err = scope_preflight(str(getattr(args, "target", "") or ""))
    if _scope_err:
        logger.error(_scope_err)
        print("❌ 启动中止：目标与 ALLOWED_SCOPE 不匹配（详见上方日志；修正后重跑）")
        raise SystemExit(2)

    # 出站防护状态提示（纯告警零行为变化）：平台级 SSRF/DNS-rebinding 与出站白名单默认关闭
    # 系内网/靶场主用途的刻意选择；公网扫描场景提醒用户当前出站请求不受平台收敛。
    try:
        from vulnclaw.core.http_client import _truthy
        _ssrf_off = not _truthy(settings.ssrf_guard)
        _egress_off = not str(settings.egress_allowlist or "").strip()
        if _ssrf_off:
            if _egress_off:
                logger.warning(
                    "⚠️ 平台级 SSRF/DNS-rebinding 防护未开启（SSRF_GUARD 非真值）且出站白名单为空："
                    "公网扫描如需防护，请设 SSRF_GUARD=1（配合 SSRF_ALLOW_PRIVATE 放行授权网段）"
                )
            else:
                logger.warning("⚠️ 平台级 SSRF/DNS-rebinding 防护未开启（SSRF_GUARD 非真值），仅靠出站白名单约束")
    except Exception:  # noqa: BLE001 纯提示失败不影响扫描
        pass

    # 自动成长-方向1：CVE 情报增量摄入 -> 规则草稿（默认关，enable_growth_ingest=False 不摄入）
    try:
        from vulnclaw.growth.bridges import maybe_ingest_cves
        maybe_ingest_cves()
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"growth ingest 跳过: {exc}")

    # 本地 OOB 回环（reproduced 闭环）：目标为本机/私网时自动启用本地监听
    # （设置 settings.oob_base_url / oob_hits_file），让盲 SSRF/盲命令注入等
    # OOB 声明可闭环证伪；外部目标回连不到本机 → 自动跳过（不白等）。
    # 监听线程为 daemon，进程退出自动回收。
    try:
        from vulnclaw.core.oob_channel import maybe_enable_local_oob_for_target
        maybe_enable_local_oob_for_target(str(getattr(args, "target", "") or ""))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"本地 OOB 回环跳过: {exc}")


async def _phase_metrics_and_http2(args):
    """Prometheus 指标端口 + HTTP/2 开关。

    ⚠️ 逐字迁移自 main_async 原第 1441..1455 行（15 行），仅整体缩进 -0。
    """
    # P0-5: --metrics-port 启动 Prometheus 指标服务器
    metrics_port = getattr(args, 'metrics_port', 0) or settings.metrics_port
    # P0-5b: ENABLE_METRICS=true 且未显式指定端口时使用默认 9090（默认开后的接线）
    if not metrics_port and settings.enable_metrics:
        metrics_port = int(settings.metrics_port or 9090)
    if metrics_port:
        try:
            from vulnclaw.core_modules.metrics import start_metrics_server
            start_metrics_server(int(metrics_port))
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"⚠️ 指标服务器启动失败: {e}")

    # P0-1: --http2 启用 HTTP/2（httpx 后端，默认关闭）
    if getattr(args, 'http2', False):
        settings.http2 = True


async def _phase_network_preflight(target):
    """代理池初始化 / 单代理可用性预检 / SQLMap API 守护进程。

    ⚠️ 逐字迁移自 main_async 原第 1459..1497 行（39 行），仅整体缩进 -0。
    """
    # P3-4: 启动时代理池健康检查（探测 proxy_list 并剔除坏代理）
    try:
        from vulnclaw.core.proxy_pool import init_proxy_pool
        await init_proxy_pool()
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"⚠️ 代理池初始化跳过: {exc}")

    # 单代理（settings.proxy，如本地抓包代理）可用性预检 —— 死代理会让整轮扫描**静默零结果**：
    # 请求全部失败，而失败在结果里与"目标干净"无法区分（真实目标实测踩过）。
    # 只告警、不改路由决策，把"静默空转"变成"显性可处置"。
    try:
        _pxy = settings.proxy
        if _pxy and isinstance(target, str) and target.startswith(("http://", "https://")):
            from vulnclaw.core.utils import async_get as _ag
            _via = await _ag(target, timeout=10, no_retry=True)
            if not (_via and _via[0]):
                _saved = settings.proxy
                try:
                    settings.proxy = None
                    _direct = await _ag(target, timeout=10, no_retry=True)
                finally:
                    settings.proxy = _saved
                if _direct and _direct[0]:
                    logger.error(
                        f"🚨 代理不可用：经 {_pxy} 访问 {target} 失败，但直连成功。"
                        f"继续跑只会得到零结果（请求失败与'目标干净'不可区分）。"
                        f"处置：① 启动代理；② 注释掉 .env 的 PROXY；③ 用 --no-proxy 直连。"
                    )
                else:
                    logger.warning(f"⚠️ 目标不可达（代理与直连均失败）：{target}")
    except Exception as exc:  # noqa: BLE001 - 预检失败不影响扫描
        logger.debug(f"代理预检跳过: {exc}")

    # P4-4: 启动 SQLMap API 守护进程（sqlmapapi），失败则自动回退 CLI 模式
    try:
        from vulnclaw.deepsec.sqlmap_wrapper import ensure_sqlmap_api
        await ensure_sqlmap_api()
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"SQLMap API 守护进程未启动: {exc}")


async def _phase_resolve_target(args, target):
    """目标归一：多目标占位 + 缺目标早退（返回 None = 原实现 return）。

    ⚠️ 逐字迁移自 main_async 原第 1505..1525 行（21 行），仅整体缩进 -0。
    """
    if args.target_list and not target:



        target = "(multi-target)"







    if not target:



        print("缺少目标，请使用 -t -l 指定")



        return

    return target


async def _phase_prepare_cookies(args, target):
    """Cookie 获取 + SP27 指令凭据登录。

    ⚠️ 逐字迁移自 main_async 原第 1545..1570 行（26 行），仅整体缩进 -0。
    """
    # 修复：Cookie 获取（写入文件）



    if args.target:

        await extract_target_cookies(target)

        # ---- SP27 指令凭据登录（第 0 步：优先于既有 cookie 流程；失败自动回退）----
        _ins = load_instruction(
            getattr(args, "instruction", None),
            getattr(args, "instruction_file", None),
        )
        if _ins and _ins.has_credentials and not getattr(args, "no_auth", False):
            _host = urlparse(target).hostname or ""
            if _host.startswith("www."):
                _host = _host[4:]
            try:
                _logged = await try_instruction_login(target, _host, _ins)
                if _logged:
                    settings.instruction_context = _ins
                    print(f"🔐 指令登录成功：认证会话已就绪（{_ins.masked_summary}）")
                else:
                    print("⚠️ 指令登录失败，回退现有 Cookie 流程")
            except Exception as _exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.warning(f"指令登录异常（回退现有流程）: {_exc}")


async def _phase_print_banner(args, target):
    """启动横幅与认证态展示（纯打印）。

    ⚠️ 逐字迁移自 main_async 原第 1578..1680 行（103 行），仅整体缩进 -0。
    """
    print("=" * 70)



    print("🧠 v100 限流感知- 渗透测试系(完整功能")



    print("=" * 70)



    print(f"目标: {target}")



    print(f"最大任 {args.max_tasks}")



    print(f"初始QPS: {args.initial_qps}")



    # 真实认证态：以「目标 Cookie 文件是否实际落盘」为准，而非仅看 --no-auth 开关，
    # 避免「cookie 获取失败却显示已认证」的误导（tm_scan.log 第29行 vs 第36行矛盾）。
    _auth_real = False
    try:
        from urllib.parse import urlparse as _up
        _t = str(getattr(args, "target", "") or "")
        _h = (_up(_t).hostname or "").lower()
        if _h.startswith("www."):
            _h = _h[4:]
        if _h:
            _cf = _get_cookie_file_path(_h)
            if _cf and _cf.exists():
                _auth_real = True
    except Exception:  # noqa: BLE001 - 仅影响显示，绝不中断扫描
        _auth_real = False
    if not _auth_real and not args.no_auth:
        print("认证模式: 未认证（Cookie 未实际加载，将按无认证运行）")
    else:
        print(f"认证模式: {'已认证' if not args.no_auth else '未认证'}")



    if args.auth_mode:



        print(f"认证模式: {args.auth_mode}")



    print("")



    print("组件:")



    print("   ⏱️ 自适应限流 - 避免429，动态调整QPS")



    print("   📦 智能批处理器  - 合并任务，减少API调用")



    print("   🔍 本地预筛选器  - 0成本规则检查，减少80%调用")



    print("   📋 智能任务队列  - 按优先级调度")



    print("   ⚔️ 28个检测引 - 全部保留")



    print("   🌐 完整信息收集  - 子域存活/Nuclei/JS/端口/目录爆破")



    print("")



    if args.proxy:



        print(f"代理: {args.proxy}")



    print("=" * 70)



    print()


async def _phase_select_session(args, target):
    """会话选择；返回 (session, 是否走了代码审计, 审计结果)。

    ⚠️ 逐字迁移自 main_async 原第 1688..1730 行（43 行），仅整体缩进 -0。
    """
    # 会话管理



    if args.dag and args.target_list:



        session = None



    elif args.code is not False and args.code is not None:



        return None, True, await run_code_audit(args)



    elif args.no_auth:



        print("🔒 使用未认证模式（跳过 Cookie 加载")



        session = await get_shared_session(target=target)



        session.cookie_jar.clear()



    else:



        session = await get_shared_session(target=target)



    return session, False, None


async def _phase_dag_scan(args, _ptimer):
    """DAG 调度模式（原 `if args.dag:` 体）；返回 (report, 是否原实现早退)。

    ⚠️ 逐字迁移自 main_async 原第 1756..2564 行（809 行），仅整体缩进 -8。
    """
    from vulnclaw.dag.scheduler import DAGScheduler



    from vulnclaw.dag.graph import DAG, DAGNode, NodeType



    from vulnclaw.dag.context import DAGContext



    from vulnclaw.dag.executor import _ctx_key







    targets = []



    if args.target_list:



        try:



            with open(args.target_list, 'r', encoding='utf-8') as f:



                _raw_targets = [line.strip() for line in f if line.strip() and not line.strip().startswith('#')]
                # 2026-09-19：列表内每行与 -t 同口径归一化（无前缀/错协议/大小写都不再出错）
                targets = []
                for _ln in _raw_targets:
                    try:
                        targets.append(normalize_target_url(_ln))
                    except ValueError as _exc:
                        print(f"⚠️ 跳过无法解析的目标 {_ln!r}: {_exc}")



        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            print(f"读取目标列表失败: {e}")



            return None, True



    if args.target:



        targets.append(args.target)







    if not targets:



        print("无有效目")



        return None, True







    logger.info(f"🔀 使用 DAG 调度模式 (Agent={args.agents}, 目标{len(targets)})")







    dag = DAG()



    context = DAGContext()







    for idx, tgt in enumerate(targets):



        prefix = f"t{idx}" if len(targets) > 1 else ""



        # (P0-4 移除的无效 re.sub 死代码行)



        domain = urlparse(tgt).netloc







        if len(targets) > 1:
            # P0-4: 多目标 → 共享"批量子域名收集"节点（subfinder -dL + 跨目标限并发）
            if idx == 0:
                batch_sub_node = DAGNode(
                    node_id="batch_recon_sub",
                    node_type=NodeType.RECON_SUB,
                    name="批量子域名收集",
                    target=",".join(targets),
                    params={
                        'targets': [(f"t{i}", urlparse(t).netloc) for i, t in enumerate(targets)],
                        'prefix': '',
                    },
                )
                dag.add_node(batch_sub_node)
            recon_sub_id = "batch_recon_sub"
            recon_sub = None
        else:
            recon_sub_id = f"{prefix}recon_sub"
            recon_sub = DAGNode(
                node_id=recon_sub_id,
                node_type=NodeType.RECON_SUB,
                name="子域名收",
                target=tgt,
                params={'domain': domain, 'prefix': prefix},
            )



        recon_alive = DAGNode(



            node_id=f"{prefix}recon_alive",



            node_type=NodeType.RECON_ALIVE,



            name="存活探测",



            target=tgt,



            params={'prefix': prefix},



            depends_on=[recon_sub_id]



        )



        recon_nuclei = DAGNode(



            node_id=f"{prefix}recon_nuclei",



            node_type=NodeType.RECON_NUCLEI,



            name="Nuclei扫描",



            target=tgt,



            params={'prefix': prefix}



        )



        recon_js = DAGNode(



            node_id=f"{prefix}recon_js",



            node_type=NodeType.RECON_JS,



            name="JS分析",



            target=tgt,



            params={'prefix': prefix}



        )



        recon_port = DAGNode(



            node_id=f"{prefix}recon_port",



            node_type=NodeType.RECON_PORT,



            name="端口扫描",



            target=tgt,



            params={'domain': domain, 'prefix': prefix}



        )



        recon_ffuf = DAGNode(



            node_id=f"{prefix}recon_ffuf",



            node_type=NodeType.RECON_FFUF,



            name="目录爆破",



            target=tgt,



            params={'prefix': prefix}



        )



        attack_node = DAGNode(



            node_id=f"{prefix}attack",



            node_type=NodeType.ATTACK,



            name="攻击",



            target=tgt,



            params={'prefix': prefix, 'max_tasks': args.max_tasks, 'initial_qps': args.initial_qps},



            depends_on=[



                recon_sub_id, f"{prefix}recon_alive",



                f"{prefix}recon_nuclei", f"{prefix}recon_js",



                f"{prefix}recon_port", f"{prefix}recon_ffuf"



            ]



        )



        verify_node = DAGNode(



            node_id=f"{prefix}verify",



            node_type=NodeType.VERIFY,



            name="验证",



            target=tgt,



            params={'prefix': prefix},



            depends_on=[f"{prefix}attack"]



        )



        exploit_node = DAGNode(



            node_id=f"{prefix}exploit",



            node_type=NodeType.EXPLOIT,



            name="利用",



            target=tgt,



            params={'prefix': prefix},



            depends_on=[f"{prefix}verify"]



        )







        # Sprint 3: --deep 时在 exploit 之后追加深度利用链节



        deep_node = None



        if args.deep:



            deep_node = DAGNode(



                node_id=f"{prefix}exploit_deep",



                node_type=NodeType.EXPLOIT_DEEP,



                name="深度利用",



                target=tgt,



                params={



                    'prefix': prefix,



                    'dangerous': args.dangerous,



                    'findings_key': _ctx_key(prefix, 'verified_findings'),



                },



                depends_on=[f"{prefix}exploit"]



            )







        report_node = DAGNode(



            node_id=f"{prefix}report",



            node_type=NodeType.REPORT,



            name="报告",



            target=tgt,



            params={'prefix': prefix},



            depends_on=[f"{prefix}exploit_deep" if deep_node else f"{prefix}exploit"]



        )







        if recon_sub is not None:
            dag.add_node(recon_sub)
        for n in [recon_alive, recon_nuclei, recon_js,



                  recon_port, recon_ffuf, attack_node, verify_node,



                  exploit_node, report_node]:



            dag.add_node(n)



        if deep_node is not None:



            dag.add_node(deep_node)







        dag.add_edge(recon_sub_id, f"{prefix}recon_alive")



        for recon_id in [recon_sub_id, f"{prefix}recon_alive",



                         f"{prefix}recon_nuclei", f"{prefix}recon_js",



                         f"{prefix}recon_port", f"{prefix}recon_ffuf"]:



            dag.add_edge(recon_id, f"{prefix}attack")



        dag.add_edge(f"{prefix}attack", f"{prefix}verify")



        dag.add_edge(f"{prefix}verify", f"{prefix}exploit")



        if deep_node is not None:



            dag.add_edge(f"{prefix}exploit", f"{prefix}exploit_deep")



            dag.add_edge(f"{prefix}exploit_deep", f"{prefix}report")



        else:



            dag.add_edge(f"{prefix}exploit", f"{prefix}report")







    scheduler = DAGScheduler(
        dag, max_concurrent=args.agents, context=context,
        scan_id=f"scan_{time.strftime('%Y%m%d_%H%M%S')}",
    )







    from vulnclaw.dag.executor import NODE_EXECUTORS



    for nt, exec_fn in NODE_EXECUTORS.items():



        scheduler.register_executor(nt, exec_fn)







    results = await scheduler.run()







    if len(targets) == 1:



        prefix = ""



        report = await context.get(_ctx_key(prefix, 'report'), {})



    else:



        report = {'multi_target': True, 'targets': []}



        for idx, tgt in enumerate(targets):



            prefix = f"t{idx}"



            tgt_report = await context.get(_ctx_key(prefix, 'report'), {})



            if tgt_report:



                report['targets'].append(tgt_report)







    # DAG Scheduler 产出的画资源/并发指标合并进最终报告，便于离线复盘



    # （单JSON 报告中直接即可得最3 节点 / 并发峰/ 资源限额"）



    if isinstance(results, dict) and "dag_profile" in results:



        report["dag_profile"] = results["dag_profile"]






        # 2026-10-06：把 DAG 的**真实节点耗时**折算进阶段台账。
        # 缺陷背景：原先唯一的 `ai_orchestrate` 埋点挂在**非 DAG 分支**
        # （`else:` 里）⇒ `--dag` 模式下整个台账恒为全 0
        # （“看起来有台账，实则一个数都没有”，与归档事故同型）。
        # 数据源 `dag_profile.nodes[*].duration_ms` 由 scheduler 已算好，
        # 这里零额外开销。失败只记录、不阻断扫描。
        try:
            _absorbed = _ptimer.absorb_dag_profile(results["dag_profile"])
            if _absorbed:
                logger.info(f"阶段台账：已折算 {_absorbed} 个 DAG 节点的真实耗时")
        except Exception as _ad_exc:  # noqa: BLE001 - 台账绝不阻断
            logger.debug(f"阶段台账折算 DAG 耗时跳过（忽略）: {_ad_exc}")

        # 结果摘要里同步一Top3 慢节点视图，避免扫描结束时再全量 grep 日志



        nodes = results["dag_profile"].get("nodes") or {}



        ranked = sorted(



            (



                (nid, info.get("duration_ms") or 0, info.get("type"), info.get("status"))



                for nid, info in nodes.items()



            ),



            key=lambda x: x[1],



            reverse=True,



        )[:3]



        report["dag_profile"]["slowest_3_nodes"] = [



            {



                "node_id": nid,



                "duration_ms": dur,



                "type": typ,



                "status": st,



            }



            for nid, dur, typ, st in ranked



        ]



        # 总耗时兜底：非 dag 异常report.elapsed_seconds 取的是报告内部字段，



        # 这里DAG 级总耗时再镜像一份到根字段，保证 summary 打印一致



        if "elapsed_seconds" in results["dag_profile"] and not report.get("elapsed_seconds"):



            report["elapsed_seconds"] = results["dag_profile"]["elapsed_seconds"]







    if not report:



        report = {"target": str(targets), "error": "DAG 执行未生成报告", "vulnerabilities": []}

    return report, False


async def _phase_v100_scan(args, target, session, _ptimer):
    """v100 编排模式（原 `else:` 体）；返回 report。

    ⚠️ 逐字迁移自 main_async 原第 2572..2698 行（127 行），仅整体缩进 -8。
    """
    # 阶段：ai_orchestrate（v100 编排：引擎调用 + AI 决策）
    _ai_t0 = time.perf_counter()
    report = await run_v100_scan(



        target=target,



        session=session,



        max_tasks=args.max_tasks,



        initial_qps=args.initial_qps,

        resume=getattr(args, "resume_scan", False),
        profile=getattr(args, "profile", ""),
        adaptive=getattr(args, "adaptive", False),



    )
    # 阶段耗时：ai_orchestrate
    # 2026-10-30：SH17.1 阶段预算超时时 V100Orchestrator.run() 返回 None（正常返回，
    # 不是异常）=> 原样透传会让 _phase_persist_json 写出 4 字节 "null" 主报告、
    # HTML/降级报告全炸（'NoneType' object has no attribute 'get'），整轮 findings
    # 全丢（实测事故：第 6 次 8791 扫描 report 阶段卡 900s 超时）。这里与
    # KeyboardInterrupt / except 分支同构造 stub，保证下游永远拿到可落盘的 dict。
    if not isinstance(report, dict):
        logger.warning(
            "v100 编排返回非 dict（report 阶段超时或异常吞没）—— 已造 error stub 保住落盘路径"
        )
        report = {
            "target": target,
            "error": "v100 orchestration returned non-dict (report phase likely timed out)",
            "scan_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "vulnerabilities": [],
            "severity_stats": {},
            "elapsed_seconds": 0,
        }
    _ptimer.add_duration("ai_orchestrate", time.perf_counter() - _ai_t0)
    # 2026-10-06（P0-3）：折算编排层逐阶段耗时 ⇒ 补齐 recon/verify/report。
    # 缺陷：唯一埋点是 `ai_orchestrate` 的整段墙钟，
    #   而编排层 `V100Orchestrator._phase_timings` 里**本来就有**
    #   recon/verify/report 的真实耗时（只是没进报告、台账也读不到）
    #   ⇒ 端到端实测报告里 `unmeasured_phases` 含这三项。
    # 数据源零额外开销（编排层本来就记了）。
    try:
        _pt = (report or {}).get("phase_timings") if isinstance(report, dict) else None
        if isinstance(_pt, dict) and _pt:
            _n = _ptimer.absorb_phase_timings(_pt)
            if _n:
                logger.info(f"阶段台账：已折算编排层 {_n} 个阶段（phase_timings）")
    except Exception as _pt_exc:  # noqa: BLE001 - 台账绝不阻断
        logger.debug(f"阶段台账折算 phase_timings 跳过（忽略）: {_pt_exc}")



    # Sprint 3: DAG 模式的深度利用链-deep 时对扫描发现执行



    if args.deep and isinstance(report, dict) and report.get('vulnerabilities'):



        try:



            from vulnclaw.deepsec.exploit_chain import ExploitChain



            chain = ExploitChain(



                target=target,



                session=session,



                dangerous=args.dangerous,



            )



            deep_results = await chain.execute(report['vulnerabilities'])



            report['deep_exploit_results'] = deep_results



            report['deep_exploit_stats'] = {



                'total_findings': len(report['vulnerabilities']),



                'exploited': len([r for r in deep_results if r.get('success')]),



                'dangerous_mode': args.dangerous,



            }



            logger.info(



                f"⛓️ [EXPLOIT_DEEP] DAG 模式完成: {len(deep_results)} 条链"



            )



        except Exception as deep_err:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            logger.warning(f"⚠️ [EXPLOIT_DEEP] 深度利用失败（不影响扫描报告 {deep_err}")

    return report


async def _phase_persist_json(args, target, report, _ptimer):
    """报告 JSON 落盘；返回 (safe_target, json_path)。

    ⚠️ 逐字迁移自 main_async 原第 2827..3004 行（178 行），仅整体缩进 -0。
    """
    # 保存 JSON 报告



    # 2026-10-04：加长度上限。原实现把**完整 URL** 逐字符替换成 `_`，几百字符的目标
    # 会产出同样长的文件名，`report_{safe_target}_{ts}_{uniq}.json` 叠上报告目录后可能
    # 突破 Windows MAX_PATH(260) ⇒ 落盘失败（异常又被下方容错吞掉，表现为"报告没生成"）。
    # 截断时补目标串的短哈希，保证不同目标**不会撞名**（撞名会让后一次扫描静默覆盖
    # 前一次的报告，数据丢失）。
    _safe_raw = re.sub(r'[^a-zA-Z0-9]', '_', target)
    if len(_safe_raw) > 80:
        import hashlib
        _h = hashlib.sha1(_safe_raw.encode("utf-8")).hexdigest()[:10]
        _safe_raw = _safe_raw[:69] + '_' + _h
    safe_target = _safe_raw



    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')



    REPORT_DIR.mkdir(parents=True, exist_ok=True)



    # P0：OOB 熔断状态入报告——排障时可直接看出"本轮为何没有带外实锤"
    try:
        from vulnclaw.core.oob_channel import oob_state_snapshot
        if isinstance(report, dict):
            report["oob_breaker"] = oob_state_snapshot()
    except Exception as e:  # noqa: BLE001 - 快照是增强项，绝不影响报告落盘
        logger.debug(f"OOB 熔断快照写入失败（忽略）: {e}")

    # 工作流10：扫描模式 + 成本估算入报告（增强项，绝不影响报告落盘）
    try:
        _pname = str(getattr(args, "profile", "") or "")
        if isinstance(report, dict) and _pname:
            from vulnclaw.core.cost_model import estimate_report_cost, estimate_scan_cost
            from vulnclaw.core.scan_profiles import get_profile
            _prof = get_profile(_pname)
            if _prof is not None:
                report["scan_profile"] = _prof.name
                _cost = {}
                _est = estimate_scan_cost(engines=_prof.engine_spec(), targets=1,
                                          concurrency=_prof.concurrency)
                if hasattr(_est, "as_dict"):
                    _cost["scan"] = _est.as_dict()
                _rep = estimate_report_cost(len(report.get("vulnerabilities") or []),
                                            _prof.report_detail)
                if hasattr(_rep, "as_dict"):
                    _cost["report"] = _rep.as_dict()
                report["cost_estimate"] = _cost
    except Exception as e:  # noqa: BLE001 - 成本估算为增强项，绝不影响报告落盘
        logger.debug(f"成本估算写入失败（忽略）: {e}")

    # 2026-10-06：挂载阶段耗时台账（**必须在报告 JSON 落盘之前**，
    # 否则台账自己也会被压进归档、读者看不到 —— 那就等于没有）。
    # 放在 `cost_estimate` 之后：此时 `elapsed_seconds` 已定稿。
    try:
        from vulnclaw.core.phase_timer import install_on_report as _install_pb

        if not _install_pb(report, _ptimer):
            logger.warning("阶段耗时台账挂载失败：report 不是 dict")
    except Exception as _pb_exc:  # noqa: BLE001 - 台账绝不阻断报告落盘
        logger.warning(f"阶段耗时台账挂载失败（忽略）: {_pb_exc}")

    # 工作流8：扫描结局指标（成功率 = success / 全部结局）
    try:
        from vulnclaw.core_modules.metrics import get_metrics
        _outcome = "success"
        if not isinstance(report, dict) or report.get("error"):
            _outcome = "failed"
        elif not (report.get("vulnerabilities") or report.get("alive_assets")):
            _outcome = "partial"
        get_metrics().inc_scan_result(_outcome)
    except Exception as e:  # noqa: BLE001 - 指标是增强项，绝不影响报告落盘
        logger.debug(f"扫描结局指标写入失败（忽略）: {e}")

    # 2026-09-18：文件名必须唯一。原实现只到秒级 ⇒ 同一目标在同一秒内跑两次
    # （并行评测 / 回归脚本 / 重跑）会算出**完全相同**的路径，后一次扫描静默覆盖
    # 前一次报告（数据丢失，且 maybe_diff_baseline 会拿被覆盖后的内容做 diff）。
    # 后缀 = PID + 微秒取模：跨进程、同进程重复调用均不重名。
    # 下游消费方（detect_regression / failure_rootcause_audit / engine_audit /
    # run_code_audit）一律 glob("report_*.json") + mtime 排序取最新，**不解析**
    # 文件名中的时间戳 ⇒ 追加后缀不破坏"取最新报告"逻辑。
    _uniq = f"{os.getpid()}{time.time_ns() % 1000000:06d}"
    json_path = REPORT_DIR / f"report_{safe_target}_{timestamp}_{_uniq}.json"

    # 自动成长-读取端兜底（2026-09-15）：报告写盘前按账本强误报指纹再滤一遍。
    # 引擎双端（scanner.run_engine / executor._execute_engine_check）已过滤过一轮，
    # 此处兜底覆盖非引擎主链路的 finding 来源（规则/直连/脚本等），并记录抑制统计。
    # 默认关零影响；失败静默，绝不影响报告落盘。
    _growth_suppressed = 0
    try:
        if isinstance(report, dict) and report.get("vulnerabilities"):
            from vulnclaw.growth.bridges import suppress_findings
            _kept, _suppressed = suppress_findings(report["vulnerabilities"])
            if _suppressed:
                _growth_suppressed = len(_suppressed)
                report["vulnerabilities"] = _kept
                logger.info(f"growth: 报告兜底抑制 {_growth_suppressed} 条强误报指纹")
            report["growth_stats_suppressed"] = _growth_suppressed
    except Exception as _gs:  # noqa: BLE001 - 兜底抑制绝不影响报告落盘
        logger.debug(f"growth 兜底抑制跳过: {_gs}")

    # P3-④ 证据出证：①先落 PoC 产物（修顺序缺陷——旧代码在 HTML 阶段才生成，
    # 导致 JSON 报告里没有 poc_file/poc_artifacts）→ ②算证据 Merkle 根入报告。
    # 仅新增顶层字段（evidence_root / evidence_chain），不改任何既有键。
    try:
        from vulnclaw.core.report_generator import generate_poc_artifacts
        from vulnclaw.core.evidence_merkle import build_evidence_chain
        generate_poc_artifacts(report, os.path.dirname(str(json_path)))
        _chain = build_evidence_chain(report)
        if _chain.get("root"):
            report["evidence_root"] = _chain["root"]
            report["evidence_chain"] = {
                "algo": _chain["algo"], "count": _chain["count"],
                "created_at": _chain["created_at"], "levels": _chain["levels"],
            }
            logger.info(f"证据链已出证: {_chain['count']} 片叶子 root={_chain['root'][:16]}...")
    except Exception as _e:  # noqa: BLE001 - 出证为增强项，绝不影响报告落盘
        logger.debug(f"证据链出证失败（忽略）: {_e}")



    # 2026-09-21 用户需求："对于扫描器本身难以判定或者存疑的，统一记录在扫描报告里面，
    # 方便类似你这样的 AI agent 来再次验证"。除 `report["pending_review"]`（结构化明细）外，
    # 再落两份**给复核方直接消费**的产物：
    #   needs_review_<target>_<ts>.md   —— 人/AI 一屏看懂：按原因分组 + 建议动作 + 复现命令
    #   needs_review_<target>_<ts>.jsonl —— 机器逐条消费（便于批量重跑验证/喂给 agent）
    # 失败静默：台账产物绝不影响报告落盘。
    try:
        _pr = list((report or {}).get("pending_review") or [])
        if _pr:
            from vulnclaw.core.pending_review import to_markdown

            _base = f"needs_review_{safe_target}_{timestamp}_{_uniq}"
            _rp_md = REPORT_DIR / f"{_base}.md"
            _rp_jl = REPORT_DIR / f"{_base}.jsonl"
            _meta = {"target": str(target), "ts": timestamp,
                     "summary": (report or {}).get("pending_review_summary") or {}}
            _rp_md.write_text(to_markdown(_pr, target=str(target), meta=_meta), encoding="utf-8")
            with open(_rp_jl, "w", encoding="utf-8") as _prf:
                for _e in _pr:
                    _prf.write(json.dumps(_e, ensure_ascii=False, default=str) + "\n")
            report["needs_review_files"] = [str(_rp_md), str(_rp_jl)]
            logger.info(f"🧾 待复核台账已落盘: {len(_pr)} 条 → {_rp_md.name} / {_rp_jl.name}")
    except Exception as _pr_e:  # noqa: BLE001 - 台账产物绝不影响报告落盘
        logger.debug(f"待复核台账落盘失败（忽略）: {_pr_e}")

    # 2026-10-20（子代理 C）：把「预算耗尽导致没测」落成报告里的显式未覆盖。
    # 原实现该信息只进账本、不进报告 ⇒ 整族静默 MISS（funnel.budget_exhausted 恒 0）。
    # 失败静默：覆盖标注绝不影响主报告落盘。
    try:
        from vulnclaw.core.coverage import get_coverage_ledger as _gcl_cg
        _cg_rows = (_gcl_cg(target=str(report.get("target", ""))).snapshot() or {}).get("rows") or []
        _cg = _apply_coverage_gaps(report, _cg_rows)
        if _cg.get("exhausted"):
            logger.warning(
                f"   🧯 [覆盖缺口] 预算耗尽导致 {_cg.get('skipped_task_count')} 个任务未执行"
                f"（引擎: {', '.join(_cg.get('engines') or []) or '-'}）"
            )
    except Exception as _cg_e:  # noqa: BLE001 - 覆盖标注失败不得中断出报告
        logger.debug(f"coverage_gaps 汇总失败（忽略）: {_cg_e}")
    # 2026-10-04：主报告改**原子写**。原实现 `open(json_path,'w')` 会**立即截断**
    # 目标文件、再增量 `json.dump`，且无 tmp+os.replace、整段不在任何 try 内
    # ⇒ 中断/磁盘满会在盘上留**半截 JSON**。而同函数上游的待复核台账落盘
    # （:2785-2792）是有 try/except 优雅降级的 ⇒ 次要产物有保护、主报告反而裸写。
    # 危害已确认：下游消费方（detect_regression / failure_rootcause_audit /
    # engine_audit / run_code_audit）一律 `glob("report_*.json")` + mtime 取最新，
    # **不解析文件名** ⇒ 半截文件会被选中，故障延迟到下游解析时才炸、且看不出
    # 是写入截断。范本：`ai/v100/bandit.py::save_state`、`core/utils.atomic_write_text`。
    # 写不出主产物必须让上层看见（原实现同样是裸奔抛异常）⇒ 不加静默降级。
    from vulnclaw.core.utils import atomic_write_text as _awt
    _awt(json_path, json.dumps(report, indent=2, ensure_ascii=False, default=str))

    print(f"📄 JSON报告: {json_path}")

    return safe_target, json_path


async def _phase_render_reports(args, target, report, safe_target, json_path):
    """HTML / SARIF / scan_diff / coverage.json / growth 回灌 / 影子统计。

    ⚠️ 逐字迁移自 main_async 原第 3012..3130 行（119 行），仅整体缩进 -0。
    """
    # 生成 HTML 报告

    # 2026-10-12：**先把覆盖账本标记为「扫描完整结束」再出报告**。
    # 原因：`report_generator` 的三处断言现在会读账本判定（`coverage_verdict`），
    # 而完整性标记此前只在下方 :2952 的 `_ledger.write(complete=True)` 里被设置，
    # 即**渲染时恒为 False** ⇒ 每份干净报告都会被误判成"未完整结束"。
    # 误报必然导致整类警告被忽略（教训见 `tests/test_sp20_worker.py:298-313`）。
    # 此处已在报告落盘阶段 ⇒ 扫描闸门确实已结束，标记是事实而非乐观假设。
    try:
        from vulnclaw.core.coverage import get_coverage_ledger as _gcl
        _gcl(target=str(report.get("target", ""))).mark_scan_complete()
    except Exception as _mc_e:  # noqa: BLE001 - 标记失败不得中断出报告
        logger.debug(f"覆盖账本完整性标记失败（报告将按「未获覆盖证据」处理）: {_mc_e}")



    try:



        from vulnclaw.core.report_generator import generate_html_report



        html_path = json_path.with_suffix('.html')



        # 工作流10：模式可覆盖报告详细度（未指定模式时保持 args.report_detail）
        _detail = args.report_detail
        _pname = str(getattr(args, "profile", "") or "")
        if _pname:
            try:
                from vulnclaw.core.scan_profiles import get_profile as _get_profile
                _prof = _get_profile(_pname)
                if _prof is not None and _prof.report_detail:
                    _detail = _prof.report_detail
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass
        success = generate_html_report(
            report,
            html_path,
            detail=_detail,
            max_findings=args.report_max_findings,
            max_evidence=args.report_max_evidence,
        )



        if success:



            print(f"📄 HTML报告: {html_path}")



        else:



            print("⚠️ HTML报告生成失败")



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"⚠️ HTML报告生成异常: {e}")

    # P4-1: SARIF 2.1.0 输出（CI/DevSecOps 消费；异常绝不影响主报告）
    # 2026-10-03：接 `settings.report_sarif`（此前无条件生成 ⇒ 设 REPORT_SARIF=false 无效）。
    # 声明默认 True，故接线对默认行为零影响，只是让开关真正生效。
    if settings.report_sarif:
        try:
            from vulnclaw.core.report_generator import generate_sarif
            sarif_path = json_path.with_suffix('.sarif')
            generate_sarif(report, str(sarif_path))
            print(f"📄 SARIF报告: {sarif_path}")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            print(f"⚠️ SARIF报告生成异常（忽略）: {e}")

    # P4-6: scan_diff 自动基线（报告后存基线 + 增量 diff；异常绝不影响主报告）
    try:
        from vulnclaw.core.report_diff import maybe_diff_baseline
        maybe_diff_baseline(report, str(target), safe_target, json_path)
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        print(f"⚠️ scan_diff 基线处理异常（忽略）: {e}")

    # P4-2: 机器事实覆盖账本 coverage.json（审计口径：检查了什么/谁被跳过失败）
    try:
        from vulnclaw.core.coverage import get_coverage_ledger
        from vulnclaw.core.scanner import get_all_engines
        _fullset = [getattr(e, "name", type(e).__name__) for e in get_all_engines()]
        _ledger = get_coverage_ledger(target=str(report.get("target", "")))
        _cov_path = json_path.parent / "coverage.json"
        _ledger.write(out_path=str(_cov_path), engine_fullset=_fullset, complete=True)
        print(f"📄 覆盖账本: {_cov_path}")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        print(f"⚠️ 覆盖账本落盘异常（忽略）: {e}")

    # 自动成长-方向2：实战回灌——吸收本次扫描经验（默认关，enable_growth_feedback=False 不落数据）
    try:
        from vulnclaw.growth.bridges import maybe_absorb_scan
        maybe_absorb_scan(report)
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"growth absorb 跳过: {exc}")

    # T11 影子期统计落盘（2026-09-18 接线）：主开关关闭时 bridges 仍照常【计算】推荐/抑制
    # 判定，但只在进程内存累计（_SHADOW_STATS）—— 而 shadow_report()/shadow_stats()
    # 此前全仓零调用 ⇒ 进程一退统计即丢，"先影子、有数据再翻转 enable_growth_feedback"
    # 的设计从未拿到数据背书。此处扫描收尾落盘快照（含推荐/抑制两个命中率 + 当前开关值）。
    # 失败静默，绝不影响报告落盘。
    try:
        from vulnclaw.growth.bridges import shadow_report
        shadow_report()
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"growth shadow 落盘跳过: {exc}")


async def _phase_print_summary(report, error_info):
    """终端收尾摘要（异常 / 覆盖判定 / 严重性分布 / 漏洞前 10）。

    ⚠️ 逐字迁移自 main_async 原第 3138..3318 行（181 行），仅整体缩进 -0。
    """
    print("\n" + "=" * 70)



    print("📊 扫描结果")



    print("=" * 70)



    if error_info:



        print(f"⚠️ 异常: {error_info}")



    else:



        vuln_count = len(report.get('vulnerabilities', []))



        summary = report.get('summary', {})


        # 2026-10-12：原为 `report.get('performance', {})` —— 取到**整个** performance
        # 字典后**直接丢弃**（表达式语句）。其中 `performance.scope_enforcement`
        # 带着"因越界剔除 N 个任务（未发任何请求）"的说明，生产点在
        # `ai/v100/phases/phases_report.py:865`。既然这里已经改用进程级
        # `coverage_verdict()` 取权威覆盖判定，这行死取值就删掉，不再留
        # 「看起来取过数据」的痕迹。scope_enforcement 仍然落进 report.json，
        # 需要它的下游照旧从 report 里读。







        print(f"   ⏱️ 耗时: {report.get('elapsed_seconds', 0)} ")




        print(f"   📋 任务: {report.get('processed_tasks', 0)} ")




        print(f"   🔧 引擎调用: {report.get('total_engine_calls', 0)} ")




        print(f"   🔴 漏洞: {vuln_count} ")


        # 2026-10-12：把覆盖证据接进 CLI 收尾。此前本文件 :3025 有一行
        # `report.get('performance', {})` —— 取到了**整个** performance 字典
        # （其中 `performance.scope_enforcement` 就带着"越界剔除 N 个任务"的说明，
        # 生产点 ai/v100/phases/phases_report.py:865）**然后直接丢弃**，
        # 而终端只印「🔴 漏洞: 0」+「完成」。用户看到的就是"扫完了、0 个漏洞"，
        # 而实际可能是 0 个引擎跑成功（合规模式拦下 / 预算砍掉 / 超时）。
        # 证据同进程可取（coverage_verdict 是只读零副作用的）。
        _cov_note = ""
        _cov_info = ""
        try:
            from vulnclaw.core.coverage import coverage_verdict as _cv
            from vulnclaw.core.coverage import profile_engine_fullset as _pfs
            # 2026-11-04：fullset 从注册表全集收敛到「本次档位应跑集」。此前 `_cv()`
            # 不带 fullset ⇒ never_ran 恒空 ⇒ 「按档位该跑但一个都没跑」的引擎在终端
            # 完全不可见（实测一次 fast 扫描：全集口径 62 个、档位口径 1 个）。
            _pf = str((report or {}).get("scan_profile") or "")
            _cov = _cv(engine_fullset=(_pfs(_pf) or None))
            _nr = list((_cov or {}).get("never_ran") or [])
            if _cov is None:
                _cov_note = "⚠️ 本次未产生覆盖账本 ⇒ 漏洞数为 0 **不构成「目标无漏洞」的结论**"
            elif not _cov.get("clean_claim_allowed"):
                _bits = []
                if not _cov.get("available"):
                    _bits.append("覆盖账本为空（无任何引擎执行记录）")
                elif not _cov.get("complete"):
                    _bits.append("扫描被标记为未完整结束")
                else:
                    if _cov.get("failed"):
                        _bits.append(f"失败引擎 {len(_cov['failed'])} 个")
                    if _cov.get("blocked"):
                        _bits.append(f"被拦下引擎 {len(_cov['blocked'])} 个")
                    if _nr:
                        _bits.append(
                            f"按档位未执行引擎 {len(_nr)} 个（如 {'、'.join(_nr[:5])}）"
                        )
                    if not _bits:
                        _bits.append("覆盖账本存在缺口")
                _cov_note = ("⚠️ 覆盖面未经证实（" + "、".join(_bits)
                             + "）⇒ 漏洞数为 0 **不构成「目标无漏洞」的结论**"
                             + "（明细见 coverage.json 的 gaps 段）")
            elif _nr:
                # 2026-11-04：干净结论成立（无失败/无拦下/已完整结束），但档位应跑的
                # 引擎里有未执行的 ⇒ 如实披露，不再静默。**不进** `clean_claim_allowed`
                # （口径见 core/coverage.py::verdict docstring：拿它当闸门会让每份干净
                # 报告都带警告 ⇒ 噪音 ⇒ 被忽略），所以这里是 info 而非 ⚠️。
                _cov_info = (
                    f"ℹ️ 覆盖提示（档位 {_pf or '?'}）："
                    f"{len(_nr)} 个应跑引擎未执行（如 {'、'.join(_nr[:5])}）"
                )
        except Exception as _cov_e:  # noqa: BLE001 - 取证据失败不得阻断 CLI 收尾
            logger.debug(f"覆盖账本判定不可用（按「未获覆盖证据」提示）: {_cov_e}")
            _cov_note = "⚠️ 覆盖证据不可用 ⇒ 漏洞数为 0 **不构成「目标无漏洞」的结论**"
        if _cov_note:
            print("")
            print(f"   {_cov_note}")
        if _cov_info:
            print(f"   {_cov_info}")




        print("")



        print("   严重性分")



        print(f"      Critical: {summary.get('critical', 0)}")



        print(f"      High:     {summary.get('high', 0)}")



        print(f"      Medium:   {summary.get('medium', 0)}")



        print(f"      Low:      {summary.get('low', 0)}")



        print(f"      Info:     {summary.get('info', 0)}")

        # 2026-11-05：并列打印「其中已确认」—— headline 的严重度分布不过滤 verdict，
        # 把「待人工复核」也算进去了（实测 testasp 02:23：High=5，其中已确认只有 2）。
        # 上面前五行的语义**保持不变**（它们是「报告里出现的严重度分布」），
        # 这里补上真正回答「有几个已确认高危」的那组数字。缺键时静默跳过（fail-open），
        # 老报告 / 外部导入数据没有分轨字段也不会崩。
        try:
            _conf = report.get("severity_stats_confirmed")
            _vds = report.get("verdict_stats")
            if isinstance(_conf, dict) and _conf:
                print("")
                print("   严重性分（其中已确认）")
                for _k, _kk in (("Critical", "critical"), ("High", "high"),
                                ("Medium", "medium"), ("Low", "low"), ("Info", "info")):
                    print(f"      {_k}: {_conf.get(_k, 0)}")
            if isinstance(_vds, dict) and _vds:
                _pend = int(_vds.get("pending_review", 0) or 0)
                if _pend:
                    print(f"      ⚠️ 待人工复核: {_pend} 条（未计入上面的「已确认」）")
        except Exception:  # noqa: BLE001 - 打印增强项，失败不得影响收尾
            pass







        if vuln_count > 0:



            print("")



            print("   漏洞列表（前 10 条）:")



            for i, v in enumerate(report.get('vulnerabilities', [])[:10], 1):



                vtype = v.get('type', '未知')



                sev = str(v.get('severity', 'Low')).strip().capitalize()
                if sev not in ('Critical', 'High', 'Medium', 'Low', 'Info'):
                    sev = 'Low'



                param = v.get('parameter', '')



                print(f"      {i}. [{sev}] {vtype} (参数: {param}){_verdict_tag(v)}")







    print("=" * 70)



    print("完成")



    print("=" * 70)


# ======================================================================
# main_async 编排骨架（原 1389..3318 行的逐字迁移目标）
# ======================================================================
async def main_async(args):

    # 2026-10-06：阶段耗时台账（**只加观测，不改任何判定/控制流**）。
    # 事故背景见 docs/records/SCAN_TIME_ATTRIBUTION_20261006.md：
    # 一次 1708s 的扫描里，AI 调用节流只占 140s（8.2%），
    # **剩下 1568s（26 分钟）无处可查** —— 报告只有一个 `elapsed_seconds`。
    from vulnclaw.core.phase_timer import PhaseTimer as _PhaseTimer

    _ptimer = _PhaseTimer()

    await _phase_startup_selfcheck(args)

    await _phase_metrics_and_http2(args)

    target = args.target

    await _phase_network_preflight(target)







    target = await _phase_resolve_target(args, target)
    if target is None:
        return







    # 环境检



    check_environment()







    await _phase_prepare_cookies(args, target)







    await _phase_print_banner(args, target)







    session, _code_audit_ran, _code_audit_result = await _phase_select_session(args, target)
    if _code_audit_ran:
        return _code_audit_result





    report = None



    error_info = None







    try:



        if args.dag:



            report, _dag_early = await _phase_dag_scan(args, _ptimer)
            if _dag_early:
                return



        else:



            report = await _phase_v100_scan(args, target, session, _ptimer)



    except KeyboardInterrupt:
        print("\n⚠️ 用户中断")
        error_info = "用户中断"
        # 2026-10-04：**不再 return**。原实现裸 return，而报告落盘段在其后
        # ⇒「跑太久所以 Ctrl+C」恰恰是最需要保留已获发现的那一刻，却成了唯一
        # 拿不到报告的路径（紧邻的 except Exception 分支同位置会造 stub 并落盘）。
        # report 由 `report = await run_v100_scan(...)` 一次性赋值；中断发生在该
        # await 期间时 report 仍是 None ⇒ 只在非 dict 时补 stub，绝不覆盖已经
        # 跑出来的完整报告。
        if not isinstance(report, dict):
            report = {"target": target, "error": error_info,
                      "scan_time": datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                      "vulnerabilities": [], "severity_stats": {}, "elapsed_seconds": 0}



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"\n扫描异常: {e}")



        traceback.print_exc()



        error_info = str(e)



        report = {



            "target": target,



            "error": error_info,



            "scan_time": datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),



            "vulnerabilities": [],



            "severity_stats": {},



            "elapsed_seconds": 0



        }



    finally:



        # P4-4: 停止 SQLMap API 守护进程（sqlmapapi）
        try:
            from vulnclaw.deepsec.sqlmap_wrapper import stop_sqlmap_api
            await stop_sqlmap_api()
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"SQLMap API 守护进程停止异常: {exc}")

        # 2026-09-19 资源泄漏收口（"Unclosed client session" 每站收尾必出）：
        # ① 原实现挂在 `if session is not None:` 上 —— DAG/多目标路径该变量恒为 None
        #    （见本函数上方 `if args.dag and args.target_list: session = None`），
        #    导致共享会话（含引擎内部经 get_shared_session() 自建的）从不关闭；
        # ② 自建会话登记簿统一收尾（会话管理器换角色留下的旧会话、身份矩阵匿名会话等）。
        # 两者都 try/except 静默 + 幂等，**关闭失败绝不影响出报告**。
        try:



            await close_shared_session()

        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程

            logger.debug(f"共享会话关闭异常（忽略）: {exc}")

        try:

            await close_all_registered_sessions()

        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程

            logger.debug(f"自建会话关闭异常（忽略）: {exc}")



        # 关闭全局 AI 客户端，释放aiohttp 会话



        try:



            await close_llm_client()



        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            pass







    safe_target, json_path = await _phase_persist_json(args, target, report, _ptimer)







    await _phase_render_reports(args, target, report, safe_target, json_path)







    await _phase_print_summary(report, error_info)
