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
import atexit
import asyncio
import signal
from pathlib import Path
import threading
from typing import List, Optional
from urllib.parse import urlparse

from vulnclaw.ai.core import close_llm_client
from vulnclaw.ai.orchestration import run_v100_scan
from vulnclaw.config import PROJECT_CACHE_DIR, settings
from vulnclaw.core.auth.instruction_auth import try_instruction_login
from vulnclaw.core.instructions import load_instruction
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.utils import close_all_registered_sessions, close_shared_session, ensure_thirdparty_tools, get_shared_session, normalize_target_url
from vulnclaw.runners.code_audit_runner import run_code_audit

COOKIE_DIR = Path(PROJECT_CACHE_DIR) / "cookies"
REPORT_DIR = Path(PROJECT_CACHE_DIR) / "reports"

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# HCS-3: trailing-edge partial snapshot interval (seconds).
_PARTIAL_SNAPSHOT_MIN_INTERVAL_S = 20.0


def _partial_state():
    """进程级 partial 快照状态（SIGTERM / atexit 回调无参，须惰性持有）。
    用函数属性而非 module-level 可变全局：遵守
    test_no_new_mutable_module_globals 的「跨阶段显式数据流」守卫。"""
    if not hasattr(_partial_state, "_st"):
        _partial_state._st = {"last_ts": 0.0, "full_landed": False, "target": None, "registered": False}
    return _partial_state._st


def _partial_report_path(target):
    safe = re.sub(r'[^a-zA-Z0-9]', '_', str(target or "scan"))
    return REPORT_DIR / ("report_%s_partial.json" % safe)


def _partial_findings_for_stub():
    """error stub 的 vulnerabilities 回填（无活跃扫描时返回 []，守卫保持绿）。"""
    try:
        from vulnclaw.ai.orchestration.orchestrator import snapshot_partial_findings
        return snapshot_partial_findings()
    except Exception:  # noqa: BLE001 - Bottom path must not throw exceptions
        return []


def _schedule_partial_flush(st, delay_s):
    """Schedule one deferred partial-snapshot write after a throttled finding burst."""
    try:
        if st.get("_flush_scheduled"):
            return
        st["_flush_scheduled"] = True
    except Exception:  # noqa: BLE001
        return

    def _flush():
        try:
            st["_flush_scheduled"] = False
            write_partial_snapshot("finding_landed_tail", force=True)
        except Exception:  # noqa: BLE001 - deferred flush must never raise in a timer thread
            pass

    try:
        _t = threading.Timer(max(0.2, float(delay_s or 0.2)), _flush)
        _t.daemon = True
        _t.start()
    except Exception:  # noqa: BLE001
        try:
            st["_flush_scheduled"] = False
        except Exception:  # noqa: BLE001
            pass


def write_partial_snapshot(reason="interrupt", force=False):
    """把当前 v100 已落地 finding 落一份 partial 报告；完整报告已落盘则不再写。"""
    st = _partial_state()
    if st["full_landed"]:
        return False
    now = time.time()
    if not force and (now - float(st["last_ts"])) < _PARTIAL_SNAPSHOT_MIN_INTERVAL_S:
        _schedule_partial_flush(st, _PARTIAL_SNAPSHOT_MIN_INTERVAL_S - (now - float(st["last_ts"])))
        return False
    findings = _partial_findings_for_stub()
    if not findings and not force:
        return False
    # R14（2026-12-16）：partial 快照落盘前同样做确定性去重折叠——
    # benchmark 墙钟到点走本路径（full 报告未落盘），5039 条同 host 目录
    # 字典洪水曾原样写入 partial 报告污染 finding_count。fail-soft 同主链。
    try:
        from vulnclaw.core.dedupe import deterministic_dedupe as _dd14p
        _kept, _amb14p = _dd14p(findings)
        if _kept and len(_kept) < len(findings):
            findings = _kept
    except Exception:  # noqa: BLE001 - 折叠失败不得影响 partial 落盘
        pass
    try:
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        payload = {
            "target": st["target"],
            "partial": True,
            "reason": reason,
            "scan_time": datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "vulnerabilities": findings,
            "severity_stats": {},
            "elapsed_seconds": 0,
        }
        try:
            from types import SimpleNamespace as _HCS3NS
            from vulnclaw.ai.orchestration.phases.phases_report import (
                _finalize_report_sections as _hcs3_finalize,
            )
            _hcs3_funnel = None
            try:
                from vulnclaw.ai.orchestration.orchestrator import (
                    snapshot_funnel_ledger as _hcs3_ledger,
                )
                _hcs3_funnel = _hcs3_ledger()
            except Exception:  # noqa: BLE001
                _hcs3_funnel = None
            _hcs3_orch = _HCS3NS(
                _funnel=_hcs3_funnel if isinstance(_hcs3_funnel, dict) else {},
                _starved_engine_skips=0,
            )
            payload["pending_review"] = []
            _hcs3_finalize(_hcs3_orch, payload)
        except Exception:  # noqa: BLE001 - sections attach must never break partial write
            pass
        _partial_report_path(st["target"]).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        # 2026-12-07（Round86）：partial 落盘顺带 append 命中漏斗账本行——
        # SIGKILL 场景 _funnel_summary()（终稿门尾部）永不执行，账本整轮丢失；
        # 此处保证"被杀轮"也有 partial_snapshot 语义的账本记录可对账。
        try:
            from vulnclaw.ai.orchestration.orchestrator import snapshot_funnel_ledger
            _frow = snapshot_funnel_ledger()
            if _frow:
                _fp = os.path.join(str(PROJECT_CACHE_DIR), "metrics", "finding_funnel.jsonl")
                os.makedirs(os.path.dirname(_fp), exist_ok=True)
                with open(_fp, "a", encoding="utf-8") as _fw:
                    _fw.write(json.dumps(_frow, ensure_ascii=False, default=str) + "\n")
        except Exception:  # noqa: BLE001 - 账本补记失败不得影响 partial 报告
            pass
        st["last_ts"] = now
        return True
    except Exception:  # noqa: BLE001 - Bottom path must not throw exceptions
        return False


def _register_partial_snapshot_hooks(target):
    """在 main_async 运行时注册（不在 import 期，避免污染 pytest 进程信号）。"""
    st = _partial_state()
    st["target"] = target
    st["full_landed"] = False
    if st["registered"]:
        return
    st["registered"] = True
    try:
        from vulnclaw.ai.orchestration.orchestrator import register_finding_snapshot_hook
        register_finding_snapshot_hook(lambda: write_partial_snapshot("finding_landed"))
    except Exception:  # noqa: BLE001 - Registration failure does not affect the main process
        pass

    def _on_sigterm(signum, frame):
        try:
            write_partial_snapshot("sigterm", force=True)
        except Exception:  # noqa: BLE001 - Snapshot failure in signal callback must not block exit
            pass
        try:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGTERM)
        except Exception:  # noqa: BLE001 - If signal retransmission fails, exit directly with code 143
            raise SystemExit(143)

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except (ValueError, OSError, AttributeError):
        pass
    atexit.register(lambda: write_partial_snapshot("atexit", force=True))

def check_environment():



    """启动前环境检查"""



    print("🔍 检查环..")

    try:
        from vulnclaw.core.tool_registry import reap_orphan_tools

        reap_orphan_tools()
    except Exception:  # noqa: BLE001 - Cleanup is an enhancement, it never affects startup
        pass










    try:



        template_dir = settings.nuclei_template_dir



        if os.path.exists(template_dir):



            print(f"   Nuclei 模板目录: {template_dir}")



        else:



            print(f"   ⚠️ Nuclei 模板目录不存 {template_dir}")



            print("      运行 'nuclei -update-templates' 下载")



    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process



        print(f"   ⚠️ 无法检Nuclei 模板: {e}")










    for directory in [REPORT_DIR, Path(PROJECT_CACHE_DIR) / "logs", Path(PROJECT_CACHE_DIR) / "tmp"]:



        directory.mkdir(parents=True, exist_ok=True)



    print("   目录结构已创")











    try:



        from vulnclaw.ai.core import get_llm_client



        client = get_llm_client()



        if client.models:



            print(f"   AI 模型已配 {len(client.models)} ")




        else:



            print("   ⚠️ 未配AI 模型，请检.env")



    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process



        print(f"   ⚠️ AI 配置检查失 {e}")







    print("")

    # Plan 2: Tool Inspection - Attempt to automatically install missing third-party tools with best effort (degrade on failure, do not block scan)
    try:
        ensure_thirdparty_tools()
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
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
    from vulnclaw.core.utils import (HAS_PORTALOCKER, _atomic_write_json,
                                     decode_cookie_store, encode_cookie_store)
    lock_fh = None
    try:
        if HAS_PORTALOCKER:
            import portalocker
            lock_fh = open(cookie_file.with_suffix(".lock"), "a+", encoding="utf-8")
            try:
                lock_fh.seek(0, os.SEEK_END)
                if lock_fh.tell() == 0:
                    lock_fh.write("\0")
                    lock_fh.flush()
                lock_fh.seek(0)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                pass
            portalocker.lock(lock_fh, portalocker.LOCK_EX)
        existing = {}
        if cookie_file.exists():
            try:
                with open(cookie_file, "r", encoding="utf-8") as f:
                    existing = json.load(f)
                existing = decode_cookie_store(existing)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                pass
        existing.update(cookies)
        ok = _atomic_write_json(cookie_file, encode_cookie_store(existing))
        if ok:
            # 凭据权限收口（八点之2）：登录态文件收紧到 owner-only。
            # POSIX 直接 0600；Windows 上 chmod 只影响只读位，实际隔离靠
            # %USERPROFILE% 目录默认 ACL（仅本用户+SYSTEM+Administrators 可读）。
            try:
                os.chmod(cookie_file, 0o600)
                lock_path = cookie_file.with_suffix(".lock")
                if lock_path.exists():
                    os.chmod(lock_path, 0o600)
            except Exception:  # noqa: BLE001 - 权限收紧失败不阻断保存
                pass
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
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                pass
            try:
                lock_fh.close()
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                pass

async def _try_default_login(target_url: str, domain: str) -> bool:



    """尝试使用默认凭证登录目标"""



    try:



        from vulnclaw.modules.vuln_scanner import check_default_credentials



        print(f"🔐 尝试使用默认凭证登录 {target_url}...")



        session = await get_shared_session(target=target_url)

        # 2026-11-16 P1(baseline ordering): this runs in the pre-recon cookie
        # bootstrap, long before the recon phase learns the anti-scan baseline.
        # Without a baseline, AntiScanDetector.is_fake_404 has no page-size peak
        # to exempt and flags every >5000B 404 on this login-path sweep as a
        # soft-404 (measured: 19 warnings + 2 slump alarms, zero signal).
        # Learn it here first, on the same shared session.
        try:
            from vulnclaw.core.target_anti_scan_baseline import ensure_anti_scan_baseline

            await asyncio.wait_for(
                ensure_anti_scan_baseline(target_url, session=session),
                timeout=int(settings.target_probe_timeout_s or 45),
            )
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            audit_suppressed()



        results = await check_default_credentials(



            target_url,



            session,



            tech_stack=[],



            timeout=10,



            max_attempts=10



        )



        if results:



            print(f"默认凭证登录成功！发{len(results)} 个有效凭")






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



                        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



                            pass



                    existing[domain] = cookie_dict



                    with open(cookie_file, 'w', encoding='utf-8') as f:



                        json.dump(existing, f, indent=2, ensure_ascii=False)



                    print(f"Cookie 已保存到 {cookie_file}")



                    return True



            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



                print(f"⚠️ 保存 Cookie 失败: {e}")



            return True



        return False



    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process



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



                except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process



                    pass



            existing[domain] = cookies



            with open(cookie_file, 'w', encoding='utf-8') as f:



                json.dump(existing, f, indent=2, ensure_ascii=False)



            print(f"从浏览器读取{len(cookies)} Cookie（已保存{cookie_file}")



            return True



        else:



            print(f"⚠️ 未从浏览器找{domain} Cookie")



            return False



    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process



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
        except Exception:  # noqa: BLE001 - Reading thread must not throw exceptions to the caller
            _box.append("")

    _t = threading.Thread(target=_reader, name="stdin-prompt", daemon=True)
    _t.start()
    _t.join(timeout_s)
    if not _box:
        raise EOFError(f"等待输入超过 {timeout_s:.0f}s")
    return _box[0].rstrip("\r\n")


async def _manual_cookie_input(domain: str) -> bool:



    """手动输入 Cookie - 修复：写入文件供 get_shared_session 读取"""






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










    cookie_file = _get_cookie_file_path(domain)



    try:



        existing = {}



        if cookie_file.exists():



            try:



                with open(cookie_file, 'r', encoding='utf-8') as f:



                    existing = json.load(f)



            except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process



                pass







        existing[domain] = cookies



        with open(cookie_file, 'w', encoding='utf-8') as f:



            json.dump(existing, f, indent=2, ensure_ascii=False)



        print(f"已保{len(cookies)} Cookie {cookie_file}")



        return True



    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process



        print(f"保存 Cookie 失败: {e}")



        return False

async def auto_fetch_cookie(target_url: str, domain: str) -> bool:



    """自动获取 Cookie（增强版 修复：写入文件）"""



    print(f"\n🍪 正在获取 {domain} Cookie...")










    print("   [1/3] 尝试从浏览器导入...")



    if await _try_browser_cookies(domain):



        return True










    print("   [2/3] 尝试默认凭证登录...")



    if await _try_default_login(target_url, domain):



        return True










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

    if not target_file.exists():
        parts = host.split(".")
        for _i in range(1, len(parts)):
            parent = ".".join(parts[_i:])
            candidate = _get_cookie_file_path(parent)
            if candidate.exists():
                target_file = candidate
                print(f"📂 使用父域名 Cookie 文件: {candidate}")
                break












    if target_file.exists():



        try:



            mtime = target_file.stat().st_mtime



            if time.time() - mtime < 7 * 24 * 3600:



                print(f"ℹ️ Cookie 文件已存在: {target_file}")



                return



            else:



                print("ℹ️ Cookie 文件已过期（超过7天），但不重新写入，将仅使用内存中的 Cookie")



                return



        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process



            pass







    print(f"📂 Cookie 文件不存 {target_file}")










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
                return None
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
    except Exception:  # noqa: BLE001 - Self-check itself must not affect the scan
        return None


# Incident (6th round 8090 test): After per-host HTTP budget 16:41:13 is exhausted, remaining (engine,url,param)
# Here, the skipped budget entries in the ledger are summarized into explicit uncovered blocks and added to the funnel cause count as truthfully.
_BUDGET_SKIP_TOKEN = "budget"


# Incident: Only `[severity]` from `vulnerability list (top 10)`, not verdict ⇒ what users see
#
# Explicitly prohibit adding module-level global variables ("cross-phase parameters + return values"). This is not a mutable container,
# But guards are judged by the whitelist of `ast.Assign`, and writing at module level will be marked red as well —— comply with it, do not change the guard.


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
    except Exception:  # noqa: BLE001 - Garbage input parameters must not cause the report side to explode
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
#
# Scope (consistent with guards in tests/test_scan_runner_phases.py):
# * main_async retains code restructuring; one module-level async def per stage, placed before it.
# Thus, the `which try block covers which lines` is equivalent to line-by-line splitting before (guard testing fixes this choice).
# ======================================================================


async def _phase_startup_selfcheck(args):
    """启动自检（E5 fail-fast）+ 出站防护提示 + 增长摄入 + 本地 OOB 回环。

    ⚠️ 逐字迁移自 main_async 原第 1399..1439 行（41 行），仅整体缩进 -0。
    """
    _scope_err = scope_preflight(str(getattr(args, "target", "") or ""))
    if _scope_err:
        logger.error(_scope_err)
        print("❌ 启动中止：目标与 ALLOWED_SCOPE 不匹配（详见上方日志；修正后重跑）")
        raise SystemExit(2)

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
    except Exception:  # noqa: BLE001 Pure prompt failure does not affect scanning
        pass

    try:
        from vulnclaw.growth.bridges import maybe_ingest_cves
        maybe_ingest_cves()
    except Exception as exc:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.debug(f"growth ingest 跳过: {exc}")

    try:
        from vulnclaw.core.oob_channel import maybe_enable_local_oob_for_target
        maybe_enable_local_oob_for_target(str(getattr(args, "target", "") or ""))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"本地 OOB 回环跳过: {exc}")


async def _phase_metrics_and_http2(args):
    """Prometheus 指标端口 + HTTP/2 开关。

    ⚠️ 逐字迁移自 main_async 原第 1441..1455 行（15 行），仅整体缩进 -0。
    """
    metrics_port = getattr(args, 'metrics_port', 0) or settings.metrics_port
    if not metrics_port and settings.enable_metrics:
        metrics_port = int(settings.metrics_port or 9090)
    if metrics_port:
        try:
            from vulnclaw.core_modules.metrics import start_metrics_server
            start_metrics_server(int(metrics_port))
        except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"⚠️ 指标服务器启动失败: {e}")

    if getattr(args, 'http2', False):
        settings.http2 = True


async def _phase_network_preflight(target):
    """代理池初始化 / 单代理可用性预检 / SQLMap API 守护进程。

    ⚠️ 逐字迁移自 main_async 原第 1459..1497 行（39 行），仅整体缩进 -0。
    """
    try:
        from vulnclaw.core.proxy_pool import init_proxy_pool
        await init_proxy_pool()
    except Exception as exc:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"⚠️ 代理池初始化跳过: {exc}")

    # Failure request, and failure cannot be distinguished from 'target clean' in the results (truly tested and failed).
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
    except Exception as exc:  # noqa: BLE001 - Pre-check failure does not affect the scan
        logger.debug(f"代理预检跳过: {exc}")

    # P4-4: Start the SQLMap API daemon (sqlmapapi), fallback to CLI mode if failed
    try:
        from vulnclaw.deepsec.sqlmap_wrapper import ensure_sqlmap_api
        await ensure_sqlmap_api()
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process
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



    if args.target:

        await extract_target_cookies(target)

        # ---- SP27 Instruction credential login (Step 0: Prior to existing cookie process; fallback on failure) ----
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
            except Exception as _exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process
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



    # Avoid misleading display of 'cookie acquisition failed but authenticated shown' (tm_scan.log lines 29 vs 36 contradiction).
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
    except Exception:  # noqa: BLE001 - Only affects display, never interrupts the scan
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
                targets = []
                for _ln in _raw_targets:
                    try:
                        targets.append(normalize_target_url(_ln))
                    except ValueError as _exc:
                        print(f"⚠️ 跳过无法解析的目标 {_ln!r}: {_exc}")



        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process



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






        domain = urlparse(tgt).netloc







        if len(targets) > 1:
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













    if isinstance(results, dict) and "dag_profile" in results:



        report["dag_profile"] = results["dag_profile"]






        # ('Looks like there are records, but actually none', similar to archived incidents).
        # Zero additional cost here. Failure only logs, does not block the scan.
        try:
            _absorbed = _ptimer.absorb_dag_profile(results["dag_profile"])
            if _absorbed:
                logger.info(f"阶段台账：已折算 {_absorbed} 个 DAG 节点的真实耗时")
        except Exception as _ad_exc:  # noqa: BLE001 - The ledger must never block
            logger.debug(f"阶段台账折算 DAG 耗时跳过（忽略）: {_ad_exc}")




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









        if "elapsed_seconds" in results["dag_profile"] and not report.get("elapsed_seconds"):



            report["elapsed_seconds"] = results["dag_profile"]["elapsed_seconds"]







    if not report:



        report = {"target": str(targets), "error": "DAG 执行未生成报告", "vulnerabilities": []}

    return report, False


async def _phase_v100_scan(args, target, session, _ptimer):
    """v100 编排模式（原 `else:` 体）；返回 report。

    ⚠️ 逐字迁移自 main_async 原第 2572..2698 行（127 行），仅整体缩进 -8。
    """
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
    # 2026-10-30: When the stage budget timeout occurs in V100Orchestrator.run(), it returns None (normal return,
    # All data is lost (actual incident: the 6th time, 8791 scan report stage is stuck for 900s timeout). Here it is related to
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
    try:
        _pt = (report or {}).get("phase_timings") if isinstance(report, dict) else None
        if isinstance(_pt, dict) and _pt:
            _n = _ptimer.absorb_phase_timings(_pt)
            if _n:
                logger.info(f"阶段台账：已折算编排层 {_n} 个阶段（phase_timings）")
    except Exception as _pt_exc:  # noqa: BLE001 - The ledger must never block
        logger.debug(f"阶段台账折算 phase_timings 跳过（忽略）: {_pt_exc}")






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



        except Exception as deep_err:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



            logger.warning(f"⚠️ [EXPLOIT_DEEP] 深度利用失败（不影响扫描报告 {deep_err}")

    return report


async def _phase_persist_json(args, target, report, _ptimer):
    """报告 JSON 落盘；返回 (safe_target, json_path)。

    ⚠️ 逐字迁移自 main_async 原第 2827..3004 行（178 行），仅整体缩进 -0。
    """



    # Break Windows MAX_PATH(260) ⇒ Disk write failure (exception is swallowed by the below error handling, manifested as 'report not generated').
    _safe_raw = re.sub(r'[^a-zA-Z0-9]', '_', target)
    if len(_safe_raw) > 80:
        import hashlib
        _h = hashlib.sha1(_safe_raw.encode("utf-8")).hexdigest()[:10]
        _safe_raw = _safe_raw[:69] + '_' + _h
    safe_target = _safe_raw



    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')



    REPORT_DIR.mkdir(parents=True, exist_ok=True)



    try:
        from vulnclaw.core.oob_channel import oob_state_snapshot
        if isinstance(report, dict):
            report["oob_breaker"] = oob_state_snapshot()
    except Exception as e:  # noqa: BLE001 - Snapshots are an enhancement, do not affect report disk write.
        logger.debug(f"OOB 熔断快照写入失败（忽略）: {e}")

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
    except Exception as e:  # noqa: BLE001 - Cost estimation is an enhancement, do not affect report disk write.
        logger.debug(f"成本估算写入失败（忽略）: {e}")

    # —— 攻击链候选聚合（2026-11-24 R9 接线）：JSON 报告落盘前的唯一出口。
    # R8 在 enrich_report（渲染侧富化点）接线，但 scan 流程的 JSON 写入路径
    # （本方法）不经过 enrich_report ⇒ 真实报告缺键（E2E 实测抓出）。此处与
    # oob_breaker/cost_estimate 同款 fail-soft：聚合异常不影响报告落盘；
    # 零命中不写键 ⇒ 无链报告字节不变。
    try:
        if isinstance(report, dict):
            from vulnclaw.core.chain_orchestrator import aggregate_chains
            _chains = aggregate_chains(report)
            if _chains:
                report["attack_chain_candidates"] = _chains
    except Exception as _chain_exc:  # noqa: BLE001 - 链聚合失败不影响报告落盘
        logger.debug(f"攻击链候选聚合失败（忽略）: {_chain_exc}")

    # —— 重验证计划挂载（2026-11-24 R13）：chain_verifier 第一砖——候选 ⇒ 机器可读
    # 重验证清单（不改 verdict，static_only 永不升级）。与聚合同款 fail-soft。
    try:
        if isinstance(report, dict):
            from vulnclaw.core.chain_verifier_plan import attach_verify_plans
            attach_verify_plans(report)
    except Exception as _vp_exc:  # noqa: BLE001 - 计划挂载失败不影响报告落盘
        logger.debug(f"verify plan 挂载失败（忽略）: {_vp_exc}")
    # —— chain_verifier 执行层开关（R17）：VERIFY_CHAIN_CANDIDATES=1 ⇒ 落盘前对
    # static_only 链候选真跑重验证（staleness 记账；verdict 永不升级）。默认关：
    # 执行消耗请求预算，按项目治理 opt-in。
    if isinstance(report, dict) and settings.verify_chain_candidates \
            and report.get("attack_chain_candidates"):
        from vulnclaw.core.chain_verifier_plan import execute_for_report
        _exec_n = await execute_for_report(report)
        report["chain_verify_executed"] = _exec_n
        logger.info(f"chain_verifier: 重验证执行 {_exec_n} 条候选（staleness 记账落盘）")

    # 2026-10-06: Time log during mount phase (**must be before JSON report disk write**,
    # Otherwise the log itself will be archived, and readers cannot see it — which is equivalent to none).
    try:
        from vulnclaw.core.phase_timer import install_on_report as _install_pb

        if not _install_pb(report, _ptimer):
            logger.warning("阶段耗时台账挂载失败：report 不是 dict")
    except Exception as _pb_exc:  # noqa: BLE001 - The ledger must not interrupt report writing
        logger.warning(f"阶段耗时台账挂载失败（忽略）: {_pb_exc}")

    try:
        from vulnclaw.core_modules.metrics import get_metrics
        _outcome = "success"
        if not isinstance(report, dict) or report.get("error"):
            _outcome = "failed"
        elif not (report.get("vulnerabilities") or report.get("alive_assets")):
            _outcome = "partial"
        get_metrics().inc_scan_result(_outcome)
    except Exception as e:  # noqa: BLE001 - Metrics are enhancement items, they do not affect report writing
        logger.debug(f"扫描结局指标写入失败（忽略）: {e}")

    # 2026-09-18: File names must be unique. Original implementation only to second level ⇒ Runs twice in the same second for the same target
    # (Parallel evaluation / regression script / rerun) will calculate **identical** paths, the latter scan will silently overwrite
    _uniq = f"{os.getpid()}{time.time_ns() % 1000000:06d}"
    json_path = REPORT_DIR / f"report_{safe_target}_{timestamp}_{_uniq}.json"

    # Default zeroing impact; failure is silent, it does not affect report writing.
    _growth_suppressed = 0
    try:
        if isinstance(report, dict) and report.get("vulnerabilities"):
            from vulnclaw.growth.bridges import suppress_findings
            _kept, _suppressed = suppress_findings(report["vulnerabilities"])
            if _suppressed:
                _growth_suppressed = len(_suppressed)
                report["vulnerabilities"] = _kept
                logger.info(f"growth: 报告兜底抑制 {_growth_suppressed} 条强误报指纹")
            try:
                from vulnclaw.growth.bridges import _LIVE_SUPPRESSED_TOTAL
                _growth_suppressed += _LIVE_SUPPRESSED_TOTAL.get("count", 0)
            except Exception:  # noqa: BLE001
                pass
            report["growth_stats_suppressed"] = _growth_suppressed
    except Exception as _gs:  # noqa: BLE001 - Bottom-line suppression does not affect report writing
        logger.debug(f"growth 兜底抑制跳过: {_gs}")

    # P3-④ Evidence production: ①First write PoC output (fix sequence defects - old code generates in HTML stage only)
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
    except Exception as _e:  # noqa: BLE001 - Evidence production is an enhancement item, it does not affect report writing
        logger.debug(f"证据链出证失败（忽略）: {_e}")



    # needs_review_<target>_<ts>.md - Human/AI one-screen understanding: grouped by cause + suggested actions + reproduction commands
    # Silent failure: Ledger products must not affect report writing.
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
            from vulnclaw.core.utils import atomic_write_text as _awt_jl  # 2026-12-08 atomic write
            _awt_jl(_rp_jl, "".join(json.dumps(_e, ensure_ascii=False, default=str) + "\n" for _e in _pr))
            report["needs_review_files"] = [str(_rp_md), str(_rp_jl)]
            logger.info(f"🧾 待复核台账已落盘: {len(_pr)} 条 → {_rp_md.name} / {_rp_jl.name}")
    except Exception as _pr_e:  # noqa: BLE001 - Ledger output does not affect report writing
        logger.debug(f"待复核台账落盘失败（忽略）: {_pr_e}")

    # Silent failure: Overlapping annotations must not affect main report writing.
    try:
        from vulnclaw.core.coverage import get_coverage_ledger as _gcl_cg
        _cg_rows = (_gcl_cg(target=str(report.get("target", ""))).snapshot() or {}).get("rows") or []
        _cg = _apply_coverage_gaps(report, _cg_rows)
        if _cg.get("exhausted"):
            logger.warning(
                f"   🧯 [覆盖缺口] 预算耗尽导致 {_cg.get('skipped_task_count')} 个任务未执行"
                f"（引擎: {', '.join(_cg.get('engines') or []) or '-'}）"
            )
    except Exception as _cg_e:  # noqa: BLE001 - Overlapping annotation failure must not interrupt report generation
        logger.debug(f"coverage_gaps 汇总失败（忽略）: {_cg_e}")
    # —— R14（2026-12-16）：落盘前确定性去重折叠（per-host 目录发现洪水收敛）。
    # scan 流程 JSON 写入路径不经过 phases_report 的 dedupe 接线 ⇒ 此前 pico 本地题
    # finding_count ~5000 全是同 host 目录字典逐条洪水。fail-soft：折叠异常不影响落盘。
    try:
        if isinstance(report, dict) and report.get('vulnerabilities'):
            from vulnclaw.core.dedupe import deterministic_dedupe as _dd14
            _kept, _amb14 = _dd14(report['vulnerabilities'])
            if len(_kept) < len(report['vulnerabilities']):
                _pre = len(report['vulnerabilities'])
                report['vulnerabilities'] = _kept
                report['dedupe_merged_count'] = _pre - len(_kept)
                logger.info(f"dedupe: 报告落盘前折叠 {_pre} -> {len(_kept)} 条 finding")
    except Exception as _dd14_e:  # noqa: BLE001 - 折叠失败不影响报告落盘
        logger.debug(f"落盘前 dedupe 折叠跳过: {_dd14_e}")
    # If the main product cannot be written, the upper layer must be informed (the original implementation is also running wild and throwing exceptions) ⇒ No silent downgrade.
    from vulnclaw.core.utils import atomic_write_text as _awt
    _awt(json_path, json.dumps(report, indent=2, ensure_ascii=False, default=str))

    print(f"📄 JSON报告: {json_path}")

    return safe_target, json_path


async def _phase_render_reports(args, target, report, safe_target, json_path):
    """HTML / SARIF / scan_diff / coverage.json / growth 回灌 / 影子统计。

    ⚠️ 逐字迁移自 main_async 原第 3012..3130 行（119 行），仅整体缩进 -0。
    """

    # Reason: The three assertions in `report_generator` now read the ledger to determine (coverage_verdict),
    # False positives will inevitably lead to the entire category of warnings being ignored (see `tests/test_sp20_worker.py:298-313`).
    try:
        from vulnclaw.core.coverage import get_coverage_ledger as _gcl
        _gcl(target=str(report.get("target", ""))).mark_scan_complete()
    except Exception as _mc_e:  # noqa: BLE001 - Marking failure must not interrupt report generation
        logger.debug(f"覆盖账本完整性标记失败（报告将按「未获覆盖证据」处理）: {_mc_e}")



    try:



        from vulnclaw.core.report_generator import generate_html_report



        html_path = json_path.with_suffix('.html')



        _detail = args.report_detail
        _pname = str(getattr(args, "profile", "") or "")
        if _pname:
            try:
                from vulnclaw.core.scan_profiles import get_profile as _get_profile
                _prof = _get_profile(_pname)
                if _prof is not None and _prof.report_detail:
                    _detail = _prof.report_detail
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                pass
        # Round41b：执行摘要 AI 建议增强（fail-soft；写回 report 供 build_executive_summary 消费）
        try:
            from vulnclaw.core.report_generator import ai_enhance_executive_summary as _ai_es
            await _ai_es(report)
        except Exception as _ai_es_e:  # noqa: BLE001 - AI 增强失败不阻断报告渲染
            logger.debug(f"[ExecSummary] AI 建议增强异常（忽略）: {_ai_es_e}")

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



    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



        print(f"⚠️ HTML报告生成异常: {e}")

    if settings.report_sarif:
        try:
            from vulnclaw.core.report_generator import generate_sarif
            sarif_path = json_path.with_suffix('.sarif')
            generate_sarif(report, str(sarif_path))
            print(f"📄 SARIF报告: {sarif_path}")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            print(f"⚠️ SARIF报告生成异常（忽略）: {e}")

    # Round47：Markdown 版客户报告（默认开，REPORT_MARKDOWN=false 关）——
    # HTML 是交互面，Markdown 是交付/归档/工单贴付面（此前函数齐备但无人调用）。
    if settings.report_markdown:
        try:
            from vulnclaw.core.report_generator import generate_markdown_report
            md_path = json_path.with_suffix('.md')
            generate_markdown_report(report, str(md_path))
            print(f"📄 Markdown报告: {md_path}")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            print(f"⚠️ Markdown报告生成异常（忽略）: {e}")

    try:
        from vulnclaw.core.report_diff import maybe_diff_baseline
        maybe_diff_baseline(report, str(target), safe_target, json_path)
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        print(f"⚠️ scan_diff 基线处理异常（忽略）: {e}")

    # P4-2: Machine fact coverage ledger coverage.json (audit criteria: what was checked/who was skipped failed)
    try:
        from vulnclaw.core.coverage import get_coverage_ledger
        from vulnclaw.core.scanner import get_all_engines
        _fullset = [getattr(e, "name", type(e).__name__) for e in get_all_engines()]
        _ledger = get_coverage_ledger(target=str(report.get("target", "")))
        _cov_path = json_path.parent / "coverage.json"
        _ledger.write(out_path=str(_cov_path), engine_fullset=_fullset, complete=True)
        print(f"📄 覆盖账本: {_cov_path}")
        # 2026-12-09 GT 覆盖对账守卫（端点级「该测的测了没有」）：
        # coverage.json 只记引擎×资产（裸基址）——回答不了「已知注入端点上注入
        # 引擎跑没跑」。目标自描述真值（/__lab_gt__）存在时做端点×引擎对账，
        # missed 端点终端 WARNING（回归 24h 内必被抓的机制），结果落盘
        # gt_reconcile.json 与报告同目录。
        try:
            from vulnclaw.core.gt_reconcile import (
                fetch_gt_manifest_async as _fgt,
                gt_has_endpoints as _gthas,
                reconcile as _gtrec,
                log_reconcile_warning as _gtwarn,
            )
            _gt_manifest = await _fgt(str(report.get("target", "")))
            if _gthas(_gt_manifest):
                _gt_rows = (_ledger.snapshot() or {}).get("rows") or []
                _gt_result = _gtrec(_gt_manifest, _gt_rows,
                                    list(report.get("vulnerabilities") or []))
                _gtwarn(_gt_result)
                _gt_path = json_path.parent / "gt_reconcile.json"
                from vulnclaw.core.utils import atomic_write_text as _gt_awt
                _gt_awt(str(_gt_path), json.dumps(_gt_result, indent=2, ensure_ascii=False, default=str))
                print(f"🎯 GT对账: {int(_gt_result['summary']['reached'])}/{int(_gt_result['summary']['gt_endpoints'])}"
                      f" 覆盖 / {int(_gt_result['summary']['confirmed'])} 确认 → {_gt_path}")
        except Exception as _gt_e:  # noqa: BLE001 - T15: 对账失败不构成扫描失败
            logger.debug(f"GT 覆盖对账跳过: {_gt_e}")
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        print(f"⚠️ 覆盖账本落盘异常（忽略）: {e}")

    try:
        from vulnclaw.growth.bridges import maybe_absorb_scan
        maybe_absorb_scan(report)
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.debug(f"growth absorb 跳过: {exc}")

    # Silent failure, must not affect report writing.
    try:
        from vulnclaw.growth.bridges import shadow_report
        shadow_report()
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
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









        print(f"   ⏱️ 耗时: {report.get('elapsed_seconds', 0)} ")




        print(f"   📋 任务: {report.get('processed_tasks', 0)} ")




        print(f"   🔧 引擎调用: {report.get('total_engine_calls', 0)} ")




        print(f"   🔴 漏洞: {vuln_count} ")


        # It is actually possible that 0 engines run successfully (compliance mode blocked / budget cut / timeout).
        _cov_note = ""
        _cov_info = ""
        try:
            from vulnclaw.core.coverage import coverage_verdict as _cv
            from vulnclaw.core.coverage import profile_engine_fullset as _pfs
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
                # 2026-11-04: Clean conclusion established (no failure/no blocking/completed), but the reports that should be run at the level
                # All reports with warnings ⇒ Noise ⇒ Ignored), so this is info rather than ⚠️.
                _cov_info = (
                    f"ℹ️ 覆盖提示（档位 {_pf or '?'}）："
                    f"{len(_nr)} 个应跑引擎未执行（如 {'、'.join(_nr[:5])}）"
                )
        except Exception as _cov_e:  # noqa: BLE001 - Failure to collect evidence should not interrupt CLI completion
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
        except Exception:  # noqa: BLE001 - Print enhancements, failure should not affect completion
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
# ======================================================================
async def main_async(args):

    # Incident background in docs/records/SCAN_TIME_ATTRIBUTION_20261006.md:
    from vulnclaw.core.phase_timer import PhaseTimer as _PhaseTimer

    _ptimer = _PhaseTimer()

    await _phase_startup_selfcheck(args)

    await _phase_metrics_and_http2(args)

    target = args.target

    await _phase_network_preflight(target)







    target = await _phase_resolve_target(args, target)
    if target is None:
        return










    check_environment()







    await _phase_prepare_cookies(args, target)







    await _phase_print_banner(args, target)







    session, _code_audit_ran, _code_audit_result = await _phase_select_session(args, target)
    if _code_audit_ran:
        return _code_audit_result





    _register_partial_snapshot_hooks(target)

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
        # ⇒ 'Running too long so Ctrl+C' is exactly the moment that needs to retain the discovered, but it became the only one
        if not isinstance(report, dict):
            report = {"target": target, "error": error_info,
                      "scan_time": datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                      "vulnerabilities": [], "severity_stats": {}, "elapsed_seconds": 0}



    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process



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



        try:
            from vulnclaw.deepsec.sqlmap_wrapper import stop_sqlmap_api
            await stop_sqlmap_api()
        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process
            logger.debug(f"SQLMap API 守护进程停止异常: {exc}")

        # Both try/except silent + idempotent, **failure should never affect report generation**.
        try:



            await close_shared_session()

        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process

            logger.debug(f"共享会话关闭异常（忽略）: {exc}")

        try:

            await close_all_registered_sessions()

        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process

            logger.debug(f"自建会话关闭异常（忽略）: {exc}")






        try:



            await close_llm_client()



        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception should not interrupt the main process



            pass







    if isinstance(report, dict) and not report.get("vulnerabilities") and report.get("error"):
        _partial = _partial_findings_for_stub()
        if _partial:
            report["vulnerabilities"] = _partial
    _partial_state()["full_landed"] = True

    safe_target, json_path = await _phase_persist_json(args, target, report, _ptimer)







    await _phase_render_reports(args, target, report, safe_target, json_path)







    await _phase_print_summary(report, error_info)
