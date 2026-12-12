# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

#!/usr/bin/env python3
# ruff: noqa: F401
# R2 Split this file into a compatibility stub: retain historical import area + argparse + main();



"""



v100 限流感知- 入口（最终修复版 v3.0



修复



1. .env 配置解析失败时捕获异常，友好提示并退



2. 增加 --auth --no-auth 模式，控制认证状



3. 启动时环境检查（Nuclei模板、关键目录）



4. 增强 Cookie 获取的错误处



5. 修复：手动输Cookie 写入文件，供 get_shared_session 读取



6. 修复：临时文件统一存于 _runtime_cache/（Cookie、调试等



"""







import os



import sys







# ============================================================



# Global bytecode cache prohibition (highest priority);



# ============================================================



# Note: Must be placed before any import; sys.dont_write_bytecode is not enough —









# Key: The parent process must set PYTHONDONTWRITEBYTECODE=1 environment variable before calling scan.py;






os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")



os.environ.setdefault("PYTHONPYCACHEPREFIX", "")







# ============================================================



# Prohibit external tools from writing garbage to HOME directory in project root (Nuclei / uncover);



# ============================================================















from vulnclaw.paths import PROJECT_ROOT as _PROJECT_ROOT_DIR  # noqa: E402

_PROJECT_ROOT = str(_PROJECT_ROOT_DIR)



_RUNTIME_TOOLS = os.path.join(_PROJECT_ROOT, "_runtime_cache", "tools")



for _d in (_RUNTIME_TOOLS,



          os.path.join(_RUNTIME_TOOLS, "nuclei"),



          os.path.join(_RUNTIME_TOOLS, "uncover")):



    try:



        os.makedirs(_d, exist_ok=True)



    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process;



        pass



os.environ["HOME"] = _RUNTIME_TOOLS



os.environ["USERPROFILE"] = _RUNTIME_TOOLS



os.environ["NUCLEI_CONFIG_DIR"] = os.path.join(_RUNTIME_TOOLS, "nuclei")



os.environ["UNCOVER_CONFIG_DIR"] = os.path.join(_RUNTIME_TOOLS, "uncover")



os.environ["GITHUB_ACTIONS_FORCE_COLORS"] = "0"







# ============================================================






# ============================================================



sys.dont_write_bytecode = True



if sys.platform.startswith("win"):



    import io as _io



    for _name in ("stdout", "stderr"):



        _stream = getattr(sys, _name)



        try:



            if hasattr(_stream, "reconfigure"):



                _stream.reconfigure(encoding="utf-8", errors="replace")



                continue



        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process;



            pass



        if hasattr(_stream, "buffer"):



            try:



                setattr(sys, _name,



                        _io.TextIOWrapper(_stream.buffer, encoding="utf-8",



                                          errors="replace", line_buffering=True))



            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process;



                pass



    os.environ.setdefault("TQDM_DISABLE", "1")



    os.environ.setdefault("FORCE_COLOR", "0")
    # Empirical A/B (real module content, only change platform guard condition to False):
    # A unchanged guard -> IMPORT_OK; B guard=False -> NameError: name '_name' is not defined
    del _name, _stream







# Release temporary variables (Note: Never del os/sys, there are many os.*** later in scan.py)



# Release temporary variables (Note: Never del os/sys, there are many os.*** later in scan.py)
del _RUNTIME_TOOLS, _d







import asyncio  # noqa: E402 - Deliberately prepend env/sys.path before import



import argparse  # noqa: E402 - Deliberately prepend env/sys.path before import



import datetime  # noqa: E402 - Deliberately prepend env/sys.path before import



import json  # noqa: E402 - Deliberately prepend env/sys.path before import



import re  # noqa: E402 - Deliberately prepend env/sys.path before import



import time  # noqa: E402 - Deliberately prepend env/sys.path before import



import traceback  # noqa: E402 - Deliberately prepend env/sys.path before import



from pathlib import Path  # noqa: E402 - Deliberately prepend env/sys.path before import



from urllib.parse import urlparse  # noqa: E402 - Deliberately prepend env/sys.path before import







from dotenv import load_dotenv  # noqa: E402 - Deliberately prepend env/sys.path before import
from pathlib import Path as _P  # noqa: E402 - Deliberately prepend env/sys.path before import
from vulnclaw.cli import _profile_help_text  # noqa: E402 - --profile help derived from PROFILES
load_dotenv(str(_P(__file__).resolve().parent.parent.parent / ".env"))



load_dotenv()










try:



    from vulnclaw.core.logger import logger



    from vulnclaw.config import settings, PROJECT_CACHE_DIR



    from vulnclaw.core.utils import get_shared_session, close_shared_session



    from vulnclaw.ai.orchestration import run_v100_scan



    from vulnclaw.ai.core import close_llm_client



except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process



    print("=" * 70)



    print("启动失败：配置加载异")



    print("=" * 70)



    print(f"错误信息: {e}")



    print("")



    print("可能的原")



    print("  1. .env 文件中的 JSON 配置有语法错误（如多余的逗号")



    print("  2. 缺少必要的环境变")



    print("  3. pydantic 配置验证失败")



    print("")



    print("修复建议:")



    print("  1. 检.env 文件中的 AI_MODEL_CONFIGS AI_MODELS 配置")



    print("  2. 确保 JSON 格式正确（没有尾部逗号")



    print("  3. 或删.env 文件使用默认配置")



    print("  4. 运行 tools_menu.py 重新配置")



    print("=" * 70)



    sys.exit(1)







# ============================================================
#     COOKIE_DIR = Path(PROJECT_CACHE_DIR) / "cookies"
# ============================================================



# 2026-10-04: The original REPORT_DIR definition here was verified as a dead definition (0 read points, 0 string references) by AST and has been removed; the real source of report disk writing is p...












from vulnclaw.runners.scan_runner import (  # noqa: F401, E402
    main_async,
    check_environment,
    _get_cookie_file_path,
)
from vulnclaw.runners.health_runner import run_health_check  # noqa: F401, E402
from vulnclaw.runners.code_audit_runner import run_code_audit  # noqa: F401, E402
from vulnclaw.runners.distributed_runner import (  # noqa: F401, E402
    run_distributed_master,
    run_distributed_scan,
    run_distributed_worker,
)

def run_resume(scan_id: str) -> int:
    """P1-3: 从死信队列重放失败节点（python scan.py resume --scan-id xxx）。

    读取 _runtime_cache/dag_dead_letter/{scan_id}.jsonl，逐条重建节点并调用
    dag.executor 对应执行器。依赖前序上下文的节点（attack/verify/report）
    会因 context 为空而失败，此类任务需在完整 DAG 上下文中重跑。
    """
    import asyncio as _asyncio
    from vulnclaw.core.logger import logger as _logger
    from vulnclaw.dag.context import DAGContext
    from vulnclaw.dag.executor import NODE_EXECUTORS, read_dead_letter
    from vulnclaw.dag.graph import DAGNode, NodeType

    records = read_dead_letter(scan_id)
    if not records:
        _logger.info(f"💀 [RESUME] 死信队列为空或不存在: {scan_id}")
        return 0

    _logger.info(f"💀 [RESUME] 发现 {len(records)} 条死信任务，开始重放: {scan_id}")
    context = DAGContext()
    succeeded = failed = 0
    for rec in records:
        try:
            nt = NodeType(rec.get("node_type", ""))
            node = DAGNode(
                node_id=rec.get("node_id", f"dlq_{rec.get('ts', '')}"),
                node_type=nt,
                name=rec.get("name") or rec.get("node_id", "dlq"),
                target=rec.get("target", ""),
                params=rec.get("params") or {},
            )
            executor = NODE_EXECUTORS.get(nt)
            if executor is None:
                _logger.warning(f"💀 [RESUME] 无执行器，跳过: {nt}")
                continue
            from vulnclaw.core.utils import run_sync as _run_sync_resume
            result = _run_sync_resume(executor(node, context))
            succeeded += 1
            _logger.info(f"✅ [RESUME] 重放成功: {node.node_id} → {str(result)[:120]}")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            failed += 1
            _logger.error(f"❌ [RESUME] 重放失败: {rec.get('node_id')}: {e}")
    _logger.info(f"💀 [RESUME] 完成: {succeeded} 成功 / {failed} 失败")
    return 0


def _apply_diff_flag(args) -> bool:
    """E3.2: --diff → 启用 A3.2 画像增量扫描（只测相对上次目标画像的变化面）。

    返回 True 表示本次按增量模式跑；返回 False 表示未开启或开启失败（按全量兜底）。
    """
    if not getattr(args, "diff", False):
        return False
    try:
        settings.incremental_scan = True
        print("[E3.2] 增量扫描已启用（--diff）：只测相对上次目标画像的变化面")
    except Exception as _de:  # noqa: BLE001 - CLI startup option failure only alerts without interrupting the scan
        print(f"⚠️ 启用增量扫描失败（忽略，继续全量扫描）: {_de}")
        return False
    return True

async def _progress_heartbeat(stop_evt: "asyncio.Event", interval: float = 60.0) -> None:
    """周期性进度心跳（2026-09-20，真扫实证驱动）。

    为什么需要：收尾阶段（AI 分析 / PoC 生成 / 报告渲染）按设计**不发目标请求**，
    而文件日志走的是 ``MemoryHandler(capacity=50)`` 缓冲（瓶颈6 优化）——两者叠加时
    外部看到的是"10 分钟没有任何请求、``logs/scan_*.log`` 还是 0 字节"，被误判为卡死
    （pornbox 真扫用户实证）。心跳把「运行时长 + 距上次目标请求秒数」写进日志并**立即刷盘**，
    让"正常收尾"与"真卡死"一眼可分。任何异常都静默，绝不影响扫描。
    """
    import time as _time

    # ⚠️ Imports must also be in a try (2026-09-30 fix): This function is a **background task** started by `asyncio.create_task`,
    # its contract is "any exception is silent, never affects the scan". The original implementation placed three imports outside any try -
    try:
        from vulnclaw.core.logger import audit_suppressed, flush_logs, logger
        from vulnclaw.core.utils import seconds_since_last_request
    except Exception:  # noqa: BLE001 - Exit silently if heartbeat dependency cannot be loaded
        return

    t0 = _time.monotonic()
    while not stop_evt.is_set():
        try:
            await asyncio.wait_for(stop_evt.wait(), timeout=interval)
            return
        except asyncio.TimeoutError:
            pass
        except Exception:  # noqa: BLE001 - Heartbeat never throws
            return
        try:
            idle = seconds_since_last_request()
            idle_txt = "尚未发出请求" if idle == float("inf") else f"{idle:.0f}s 前"
            logger.info(
                f"⏳ [心跳] 运行 {int(_time.monotonic() - t0)}s | "
                f"最近一次网络活动(平台客户端/外部工具): {idle_txt}"
            )
            try:
                from vulnclaw.core.utils import target_health_snapshot, transport_health_snapshot
                _health = target_health_snapshot()
                for _host, _st in sorted(_health.items()):
                    if _st.get("in_cooldown"):
                        _remain = max(0, int(float(_st.get("until", 0.0)) - _time.time()))
                        logger.warning(
                            f"🚨 [目标失联] {_host} 处于失败熔断冷却（剩余 {_remain}s）——目标大概率不可达"
                            f"（容器停止/端口转发残留/网络断开）；该窗口内扫描在空转重试，"
                            f"期间产出不可信，请检查 docker ps 与端口监听"
                        )
                # 2026-12-12 R12-③：熔断之前的传输层连击预警（loopback 也覆盖）——
                # 容器死亡在熔断豁免目标上没有熔断信号，靠这条提前浮出。
                _transport = transport_health_snapshot()
                for _host, _st in sorted(_transport.items()):
                    _tier = int(_st.get("tier", 0.0) or 0)
                    if _tier <= 0:
                        continue
                    _since = int(max(0.0, _time.time() - float(_st.get("since", 0.0) or 0.0)))
                    if _tier >= 2:
                        logger.warning(
                            f"🚨 [目标失联预警·重] {_host} 传输层连续失败 {_st.get('streak', 0):.0f} 次"
                            f"（持续 {_since}s）——容器大概率已停止/端口转发残留；"
                            f"期间产出不可信，请检查 docker ps"
                        )
                    else:
                        logger.warning(
                            f"⚠️ [目标失联预警] {_host} 传输层连续失败 {_st.get('streak', 0):.0f} 次"
                            f"（持续 {_since}s）——若为目标主动下线可忽略；持续增长请检查目标状态"
                        )
            except Exception:  # noqa: BLE001 - 失联告警失败不影响心跳
                audit_suppressed()
            flush_logs()
        except Exception:  # noqa: BLE001 - Heartbeat failure should not affect scanning
            audit_suppressed()


async def _run_replay_only(args) -> int:
    """SP-REPLAY: `--replay <file.json>` 独立模式——执行外部验证步骤并落盘结果，不跑整轮扫描。

    为什么补这个分支（2026-09-29 修「声明≠接线」）：`--replay` 自 2026-09-17 起只有
    CLI 形参（cli.py）与执行器（ai/orchestration/replay.py::run_replay），**全仓库无消费点、
    run_replay 零调用**；且 cli.py 的 `scan` 子命令按**白名单**拼转发参数，`--replay`
    不在名单里 ⇒ 即使传了也被静默丢弃。最终表现：handoff 文档教外部 AI 执行的
    `vulnclaw scan --replay <file.json>` **跑不通**。
    接线＝三处齐备：cli.py 转发 + 本模块 parser 声明 + 本函数消费（缺一处即失效）。

    语义：重放是**验证**动作（不需要整轮扫描），故执行完直接退出。三道闸门与目标域锁定
    由 `validate_step` 负责（见 ai/orchestration/replay.py），本函数只做编排、打印与落盘。
    退出码：0=有步骤执行成功；1=全部被拦/失败；2=用法错误（缺目标或文件不存在）。
    """
    import types as _types

    from vulnclaw.ai.orchestration.replay import run_replay

    src = str(getattr(args, "replay", "") or "").strip()
    target = str(getattr(args, "target", "") or "").strip()
    if not target:
        print("⚠️ [replay] 需要 -t/--target：它用于**目标域锁定**"
              "（只允许打目标域及其子域，防被诱导去打第三方）")
        return 2
    if not src or not Path(src).is_file():
        print(f"❌ [replay] 指令文件不存在: {src}")
        return 2

    print(f"🔁 [replay] 执行验证步骤: {src}")
    print(f"   目标域锁定: {target}（同域/子域才放行）")
    report = await run_replay(_types.SimpleNamespace(target=target), src)
    for r in (report.get("results") or []):
        _resp = r.get("response") if isinstance(r.get("response"), dict) else {}
        _extra = f" → HTTP {_resp.get('status')} / {_resp.get('length')}B" if _resp else ""
        _why = f"  ({r.get('reason')})" if r.get("reason") else ""
        print(f"   {'✅' if r.get('ok') else '🚫'} #{r.get('index')} {r.get('type')}{_extra}{_why}")
    print(f"🔁 [replay] 完成：共 {report.get('total')} 步，执行 {report.get('executed')}，"
          f"被拦/失败 {report.get('blocked')}")
    try:
        out_dir = Path(PROJECT_CACHE_DIR) / "handoffs"
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / f"replay_result_{time.strftime('%Y%m%d_%H%M%S')}.json"
        out.write_text(
            json.dumps({"target": target, "src": src, **report}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"📄 [replay] 结果已落盘: {out}")
    except Exception as _exc:  # noqa: BLE001 - Disk write failure does not affect replay itself
        print(f"⚠️ [replay] 结果落盘失败（忽略）: {_exc}")
    return 0 if int(report.get("executed") or 0) > 0 else 1


def _resolve_hard_wall_s(args) -> float:
    """整轮**进程级**硬上限（秒）：档位墙钟 + 收尾(25%) + grace 90s；0=不限。

    2026-11-18 实测：即使把 max_scan_time 当墙钟夹进阶段预算，仍有一条路能跑出去——
    某个阶段内部的 await（ReAct 深挖 / StreamVerify 收尾 flush）不受阶段预算约束，
    r7（1200s 档）在 13:57:46 之后就再无输出，整轮拖到 30+ 分钟。
    ⇒ 进程边界必须再兜一层"最后保险"，且超时要**留下部分产出**（见 _dump_hard_wall_snapshot）。
    """
    try:
        from vulnclaw.config.settings import settings
        from vulnclaw.core.scan_profiles import get_profile

        _wall = 0
        _name = str(getattr(args, "profile", "") or "")
        if _name:
            try:
                _wall = int(get_profile(_name).scan_timeout_s or 0)
            except ValueError:
                _wall = 0
        _ovr = int(settings.profile_scan_timeout_override or 0)
        if _ovr > 0:
            _wall = _ovr
        if _wall <= 0:
            _wall = int(settings.max_scan_time or 0)
        if _wall <= 0:
            return 0.0
        _tail = min(600.0, max(120.0, _wall * 0.25))
        return float(_wall) + float(_tail) + 90.0
    except Exception:  # noqa: BLE001 - 算不出来就当不限，绝不误杀正常扫描
        return 0.0


def _dump_hard_wall_snapshot(target: str, budget: float) -> str:
    """硬墙钟到点：把当前已落地/待验证的 finding 落成 partial JSON（不静默丢证据）。"""
    try:
        import json as _json

        from vulnclaw.ai.orchestration.orchestrator import (
            snapshot_partial_findings,
            snapshot_pending_review,
        )
        from vulnclaw.core.utils import _runtime_cache_dir

        _finds = snapshot_partial_findings()
        # Round99: 台账条目（含 reason/hint/extra）随 partial 落盘，不再随进程死蒸发。
        _pr_rows = snapshot_pending_review()
        # Round83: 进程被硬墙钟 cancel 后 findings 可能已被阶段消费/清空（实测 partial 0 条
        # 但命中漏斗账本有完整收敛账）。回读漏斗尾行注入账面披露——「0 条」不等于「没产出」。
        _funnel_line = None
        try:
            _funnel_path = os.path.join(
                _runtime_cache_dir(), "metrics", "finding_funnel.jsonl")
            if os.path.exists(_funnel_path):
                _tgt_norm = re.sub(r"[^A-Za-z0-9._-]+", "_", str(target or ""))
                with open(_funnel_path, "r", encoding="utf-8", errors="replace") as _fh:
                    _lines = _fh.readlines()
                for _ln in reversed(_lines[-50:]):
                    try:
                        _row = _json.loads(_ln)
                    except Exception:
                        continue
                    if _tgt_norm and _tgt_norm not in re.sub(
                            r"[^A-Za-z0-9._-]+", "_", str(_row.get("target") or "")):
                        continue
                    _funnel_line = {
                        "ts": _row.get("ts"),
                        "engine_hits": _row.get("engine_hits"),
                        "published": _row.get("published"),
                        "report_findings": _row.get("report_findings"),
                        "queued_for_verify": _row.get("queued_for_verify"),
                        "stream_verified": _row.get("stream_verified"),
                        "dropped": _row.get("dropped"),
                    }
                    break
        except Exception:  # noqa: BLE001 - 账面披露失败不得影响 partial 落盘
            _funnel_line = None
        _dir = os.path.join(_runtime_cache_dir(), "reports")
        os.makedirs(_dir, exist_ok=True)
        _host = re.sub(r"[^A-Za-z0-9._-]+", "_", str(target or "unknown"))
        _path = os.path.join(
            _dir, f"hardwall_partial_{_host}_{time.strftime('%Y%m%d_%H%M%S')}.json")
        with open(_path, "w", encoding="utf-8") as fh:
            _json.dump({
                "target": str(target or ""),
                "reason": "hard_wall_clock",
                "budget_s": budget,
                "note": "进程级硬上限触发，本轮产出不完整（阶段/验证可能未跑完）；"
                        "这些是当时已落地或待验证的条目，未经终稿收敛，不能当结论。"
                        "partial_findings 为空时以 funnel_ledger 账面为准（收敛产出已入账本/持久化）。",
                "partial_findings": _finds,
                "pending_review": _pr_rows,
                "pending_review_note": (
                    "台账条目含 reason/hint/extra 复核元数据；数量>0 时复核 AI 应"
                    "逐条二次验证，不得静默丢弃。"
                ),
                "funnel_ledger": _funnel_line,
            }, fh, ensure_ascii=False, indent=2)
        if _finds:
            logger.warning(
                "💾 [硬墙钟] 已落盘部分产出: %s（%d 条，未收敛）", _path, len(_finds))
        elif _funnel_line:
            logger.warning(
                "💾 [硬墙钟] 已落盘部分产出: %s（内存快照 0 条；漏斗账面 published=%s 条，"
                "pending_review 台账 %s 条）", _path, _funnel_line.get("published"),
                len(_pr_rows))
        else:
            logger.warning(
                "💾 [硬墙钟] 已落盘部分产出: %s（0 条，未收敛）", _path)
        return _path
    except Exception as _e:  # noqa: BLE001 - 兜底落盘失败不得再抛
        try:
            logger.error("💾 [硬墙钟] 部分产出落盘失败: %s", _e)
        except Exception:  # noqa: BLE001 - 日志收口自身失败时只能吞掉（不得再抛）
            pass
        return ""


def _ensure_writable_tempdir() -> str:
    """把进程的临时目录钉到**可写**位置（本机 TEMP 不可写时会静默回退到 cwd）。

    2026-11-19 实测（本机）：`C:/Users/<u>/AppData/Local/Temp` 目录存在，但当前进程**不可写**，
    于是 Python 的 `tempfile.gettempdir()` 静默回退到**当前工作目录**（仓库根）。后果一串：
      · pytest 的捕获文件、sqlmap 的 `sqlmapdlp*` 临时目录都落在仓库根 ⇒ layout 守卫变红；
      · Playwright `launch_persistent_context` 直接 `EPERM` ⇒ **被动爬虫整段失效**（覆盖缺口）。
    这里在入口处探测一次，不可写就改到 `_runtime_cache/tmp` 并同步改 `tempfile.tempdir`。
    返回最终使用的目录（便于日志/测试断言）。
    """
    import os as _os
    import tempfile as _tf

    def _writable(path: str) -> bool:
        try:
            _os.makedirs(path, exist_ok=True)
            _probe = _os.path.join(path, '.wc_probe')
            with open(_probe, 'w', encoding='utf-8') as _fh:
                _fh.write('x')
            _os.remove(_probe)
            return True
        except Exception:  # noqa: BLE001 - 探测失败即视为不可写（写探测的异常类型无法穷举）
            return False

    _cur = _tf.gettempdir()
    if _writable(_cur):
        return _cur
    _base = _os.path.join(_os.getcwd(), '_runtime_cache', 'tmp')
    try:
        _os.makedirs(_base, exist_ok=True)
    except Exception:  # noqa: BLE001 - 连运行目录都不可写就只能认了
        return _cur
    _os.environ['TMPDIR'] = _os.environ['TEMP'] = _os.environ['TMP'] = _base
    _tf.tempdir = _base
    try:
        logger.warning(
            '⚠️ [tempdir] 系统临时目录不可写（%s）⇒ 已改用 %s（否则 pytest/sqlmap/Playwright 会往仓库根写垃圾）',
            _cur, _base)
    except Exception:  # noqa: BLE001 - 日志降级失败不得影响目录切换结果
        pass
    return _base




# src-layout: src/vulnclaw/scan_main.py -> parent=vulnclaw -> parent=src -> parent=项目根
_SCAN_ALIVE_SENTINEL = _P(__file__).resolve().parent.parent.parent / "_runtime_cache" / "scan_alive.json"


def _write_scan_alive_sentinel() -> None:
    """写入扫描进程存活哨兵（SIGKILL 缺口收口 2026-12-07）。

    背景：扫描进程被 SIGKILL（任务管理器/外部 job_kill）时，_run_scan_with_exit_cleanup
    的 finally 全部跳过，账本缺「终止事件」→ 对账器 I1/I2 把该轮当缺口。本哨兵在下次
    扫描启动时被 _reap_stale_scan_sentinel 检测并补写 scan_abnormal_exit。
    永不 raise：哨兵失败不得影响扫描主流程。
    """
    try:
        _SCAN_ALIVE_SENTINEL.parent.mkdir(parents=True, exist_ok=True)
        _SCAN_ALIVE_SENTINEL.write_text(
            json.dumps({"pid": os.getpid(), "started_ts": round(time.time(), 3)}),
            encoding="utf-8")
    except Exception:  # noqa: BLE001 - 哨兵失败静默
        pass


def _clear_scan_alive_sentinel() -> None:
    """正常收口后删除哨兵（只在 finally 内调用）。永不 raise。"""
    try:
        _SCAN_ALIVE_SENTINEL.unlink(missing_ok=True)
    except Exception:  # noqa: BLE001 - 哨兵清理失败静默，绝不阻塞扫描收口（永不 raise）
        pass


def _reap_stale_scan_sentinel() -> None:
    """下次扫描启动时收上次被杀扫描的账本缺口（SIGKILL 缺口收口 2026-12-07）。

    哨兵存在 + 其中 pid 已死 ⇒ 上轮扫描被外部强杀（finally 全跳过）→
    补写 ledger_emit("scan_abnormal_exit") 再清哨兵。永不 raise。
    """
    try:
        if not _SCAN_ALIVE_SENTINEL.exists():
            return
        info = json.loads(_SCAN_ALIVE_SENTINEL.read_text(encoding="utf-8"))
        pid = int(info.get("pid", 0))
        started = float(info.get("started_ts", 0.0))
        dead = False
        if pid > 0:
            try:
                os.kill(pid, 0)
                # 进程存在；但若是**本进程复用 pid**（极小概率）则 started 不匹配自己
                dead = (pid != os.getpid())
            except OSError:
                dead = True
        if dead and started > 0:
            try:
                from vulnclaw.core.task_ledger import ledger_emit  # noqa: E402

                ledger_emit(
                    "scan_abnormal_exit", "NO_TASK_ID",
                    detail={"reason": "stale_sentinel", "pid": pid,
                            "started_ts": started,
                            "reaped_ts": round(time.time(), 3)},
                )
            except Exception:  # noqa: BLE001 - 账本失败静默
                pass
        _clear_scan_alive_sentinel()
    except Exception:  # noqa: BLE001 - 收割失败静默
        pass
async def _run_scan_with_exit_cleanup(args) -> None:
    """扫描主流程 + **进程退出级**会话收口（2026-09-19 资源泄漏收尾第二段）。

    为什么收在这里：`SessionManager` 是**进程级单例**（`get_session_manager()` 全局缓存），
    其 `close_all()` 在生产路径**零调用点** ⇒ 当前角色会话活到进程退出才被 GC，
    aiohttp `ClientSession.__del__` 报「Unclosed client session」。

    **不能**放进「每站收尾」（`scan_runner` 的 finalize）：同进程后续扫描/目标会拿到
    已关闭的角色会话，`session.request` 抛 `RuntimeError: Session is closed`，被兜底
    `except` 降级成 `(0, err, {})` ⇒ IDOR 等依赖多角色的检测**静默失效**。
    本函数挂在 CLI 单次调用的进程边界上（`asyncio.run` 只跑一次，见下方 main()），
    此时已无任何后续扫描，关闭是安全的。

    收口失败一律静默：绝不影响已产出的报告、退出码与 stdout。
    """
    _write_scan_alive_sentinel()
    stop_evt = asyncio.Event()
    heartbeat = asyncio.create_task(_progress_heartbeat(stop_evt))
    try:
        _ensure_writable_tempdir()
    except Exception:  # noqa: BLE001 - 修补失败不得阻断扫描
        pass
    _hard = _resolve_hard_wall_s(args)
    try:
        if _hard > 0:
            logger.info(
                "⛔ [硬墙钟] 进程级上限 %.0fs（档位墙钟 + 收尾 25%% + 90s grace）", _hard)
            await asyncio.wait_for(main_async(args), timeout=_hard)
        else:
            await main_async(args)
    except asyncio.TimeoutError:
        logger.error(
            "⛔ [硬墙钟] 整轮超过 %.0fs 上限 ⇒ 强制收尾（本轮产出不完整，"
            "已落盘 partial 供人工接续；这是'没跑完'，不是'没漏洞'）", _hard)
        _dump_hard_wall_snapshot(str(getattr(args, "target", "") or ""), _hard)
    finally:
        stop_evt.set()
        heartbeat.cancel()
        try:
            from vulnclaw.core.auth.session_manager import get_session_manager

            await get_session_manager().close_all()
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception should not interrupt main process
            try:
                from vulnclaw.core.logger import audit_suppressed

                audit_suppressed()
            except Exception:  # noqa: BLE001 - If the log is not available, it must be completely silent (the end must not throw again)
                pass
        try:
            import gc

            import aiohttp
            from vulnclaw.core.logger import logger as _lg

            _stray = [o for o in gc.get_objects()
                      if isinstance(o, aiohttp.ClientSession) and not o.closed]
            for _s in _stray:
                try:
                    await _s.close()
                except Exception:  # noqa: BLE001 - A single session cannot be closed without affecting others
                    pass
            if _stray:
                _lg.info(f"🔒 退出兜底：已关闭 {len(_stray)} 个残留 aiohttp 会话（防连接泄漏）")
        except Exception:  # noqa: BLE001 - Bottom cleaning must not affect the exit code and report
            pass
        # Note: The checkpoint DB (`persistence/*.db`) was still being written just now ⇒ Still within the protection window, will not be passive,
        # `--resume-scan` is unaffected. Failures are silent, will not affect the generated report or exit code.
        try:
            from vulnclaw.core.logger import flush_logs

            flush_logs()
        except Exception:  # noqa: BLE001 - Flush failure during exit period has no recoverable action, silently skip
            pass
        try:
            from vulnclaw.core.utils import compact_runtime_artifacts

            compact_runtime_artifacts(junk_max_age_h=0.5, live_grace_s=60)
        except Exception:  # noqa: BLE001 - Failure to clean up workpieces during exit period does not block process exit
            pass
        _clear_scan_alive_sentinel()


def _bounded_asyncio_run(coro, executor_shutdown_timeout: float = 10.0) -> None:
    """**Windows 退出收口**：asyncio.run 的有界退出版（2026-10-19）。

    背景：Windows 上 scan.py --profile fast 扫完打印"完成"后进程不退出。
    卡点：loop.shutdown_default_executor() 内 ThreadPoolExecutor.shutdown(wait=True)
    无限 join——主流程里 run_in_executor(None, ...) 提交的同步调用若被外层 wait_for
    超时放弃（orchestrator.py ChromaDB 初始化、ai/core.py 本地 LLM 打分等），
    底层线程仍在卡死执行，join 无期限。

    修法（非 os._exit 掩盖，给卡住资源明确关闭点）：
      1. 主协程正常跑完（报告/退出码/stdout 在此之前已产出）；
      2. 显式取消残留任务并 await gather；
      3. 默认 executor shutdown(wait=False, cancel_futures=True)——不再 join 卡死线程；
      4. 对仍存活的 executor 工作线程标记 daemon（_threads 为 CPython 稳定内部属性），
         避免 concurrent.futures atexit 钩子 / threading._shutdown 再次 join 阻塞退出；
      5. asyncgens 有界关闭后 loop.close()。
    """
    loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(coro)
    finally:
        try:
            asyncio.set_event_loop(None)
            pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
            for t in pending:
                t.cancel()
            if pending:
                loop.run_until_complete(
                    asyncio.gather(*pending, return_exceptions=True)
                )
            executor = getattr(loop, "_default_executor", None)
            if executor is not None:
                try:
                    executor.shutdown(wait=False, cancel_futures=True)
                except TypeError:
                    executor.shutdown(wait=False)
                for _t in getattr(executor, "_threads", ()):
                    try:
                        _t.daemon = True
                    except Exception:  # noqa: BLE001 - Thread objects may have exited, the daemon flag tries its best
                        pass
            try:
                loop.run_until_complete(asyncio.wait_for(
                    loop.shutdown_asyncgens(), timeout=executor_shutdown_timeout
                ))
            except Exception:  # noqa: BLE001 - The closure must not throw
                pass
        finally:
            try:
                loop.close()
            except Exception:  # noqa: BLE001 - loop.close() throwing an error for a stopped loop is a normal path
                pass



def main():

    _reap_stale_scan_sentinel()


    parser = argparse.ArgumentParser(description="v100 限流感知版渗透测试系")



    parser.add_argument('-t', '--target', help='目标URL')

    parser.add_argument(
        '--artifact', action='append', default=[], metavar='PATH',
        help='本地样本文件路径（PE/ELF/APK/DEX），可重复；交给离线静态逆向引擎分析',
    )



    parser.add_argument('--health', action='store_true', help='健康检查（工具/AI配置/模板/缓存目录）并退出')



    parser.add_argument('--max-tasks', type=int, default=200, help='最大任务数')



    parser.add_argument('--initial-qps', type=int, default=3, help='初始QPS')
    parser.add_argument('--profile', default='',
                        # Two help texts at the same origin cannot drift apart after derivation.
                        help=_profile_help_text())
    parser.add_argument('--adaptive', dest='adaptive', default=True,
                        action='store_true',
                        help='启用自适应并发（**默认已开启**；用 --no-adaptive 关闭）')
    parser.add_argument('--no-adaptive', dest='adaptive', action='store_false',
                        help='关闭自适应并发（固定速率）')



    parser.add_argument('--proxy', help='HTTP代理')
    parser.add_argument('--no-proxy', dest='no_proxy', action='store_true',
                        help='本次直连（忽略 .env 的 PROXY；.env 里配了未启动的代理时用）')
    parser.add_argument('--no-passive', dest='no_passive', action='store_true',
                        help='禁用浏览器被动爬虫（不自动启动 Playwright 采集流量）')
    parser.add_argument('--replay', default='',
                        help='外部验证步骤重放（JSON 文件路径）：逐条执行白名单步骤'
                             '（login/http_request/wait/expect）并落盘结果；执行完即退出，'
                             '不跑整轮扫描。安全约束：curl 只解析不执行（禁 shell）+ '
                             '请求目标必须落在 -t 目标域内（同域/子域）。')



    parser.add_argument('--log-level', default='INFO', help='日志级别')










    parser.add_argument('--no-auth', action='store_true', help='使用未认证模式（不加 Cookie）')



    parser.add_argument('--auth-mode', choices=['auth', 'no-auth'], help='认证模式')



    parser.add_argument('--cookie-file', help='手动指定 Cookie 文件路径')
    parser.add_argument('--cookie', help='内联 Cookie 直传（name=value; name=value），'
                                         '按目标域写入并优先于历史导出的 Cookie 文件生效')



    parser.add_argument('--dag', action='store_true', help='使用 DAG 调度模式')



    parser.add_argument('--agents', type=int, default=3, help='并行 Agent 数量（DAG 模式）')

    parser.add_argument('--metrics-port', type=int, default=0, help='启动 Prometheus 指标服务器端口（0=禁用）')

    parser.add_argument('--http2', action='store_true', help='启用 HTTP/2（需 httpx[http2]，默认关闭）')
    parser.add_argument(
        '--report-detail',
        choices=['full', 'summary', 'compact'],
        default='full',
        help='HTML 报告详细度：full、summary 或 compact（默认 full）',
    )
    parser.add_argument(
        '--report-max-findings',
        type=int,
        default=50,
        help='HTML 报告最多保留的漏洞条数（默认 50）',
    )
    parser.add_argument(
        '--report-max-evidence',
        type=int,
        default=5000,
        help='HTML 报告每条 evidence 的最大字符数（默认 5000）',
    )
    parser.add_argument('--instruction', default=None,
                        help='SP27: 内联扫描指令（可直接写账号密码，如 "Login with email: admin@x.com, password: Pass123"）')
    parser.add_argument('--instruction-file', dest='instruction_file', default=None,
                        help='SP27: 指令文件路径（UTF-8，与 --instruction 二选一）')

    parser.add_argument('--resume', action='store_true', help='从死信队列重放任务（需 --scan-id）')
    parser.add_argument('--resume-scan', dest='resume_scan', action='store_true',
                        help='P5-1: 从 SQLite 断点恢复扫描（kill -9 后续跑，跳过已完成阶段；与上者相互独立）')
    parser.add_argument('--diff', action='store_true',
                        help='E3.2: 增量扫描——只测相对上次目标画像的变化面（复用 A3.2 画像；无历史画像时自动全量建立基线）')

    parser.add_argument('--scan-id', default='', help='扫描 ID（resume 重放死信任务时使用）')



    parser.add_argument('-l', '--list', dest='target_list', help='从文件读取目标列表（每行一个 URL）')










    parser.add_argument('--update-plugins', action='store_true', help='更新插件市场列表')



    parser.add_argument('--install', help='安装指定插件，如 --install slack_notifier')



    parser.add_argument('--list-plugins', action='store_true', help='列出已安装插件')



    parser.add_argument('--auto-install', action='store_true', help='自动安装所有官方插件')










    parser.add_argument('--code', action='store_true', help='启用代码安全扫描（Semgrep + CodeQL + AI 审计）')



    parser.add_argument('--repo', help='指定代码仓库 URL（配合 --code 使用）')



    parser.add_argument('--lang', default='python', help='代码扫描语言（python/javascript/java/go）')










    parser.add_argument('--deep', action='store_true', help='启用深度利用链（POC 生成 + 漏洞利用）')


    parser.add_argument('--agent-coordinator', action='store_true', help='启用多智能体协调器（strix 式 agent 树：recon/analysis/exploit/verify 并发 + 共享黑板知识融合）')



    parser.add_argument('--dangerous', action='store_true', help='危险模式：实际执行利用（默认仅生成 POC）')
    parser.add_argument('--dangerous-confirm', dest='dangerous_confirm', action='store_true',
                        help='双因子确认：非交互/CI 环境下配合 --dangerous 才真正放行，'
                             '防止自动化脚本误带 --dangerous 真实攻击目标（也可用环境变量 DANGEROUS_CONFIRM=1）')










    parser.add_argument('--distributed', action='store_true', help='启用分布式模式')



    parser.add_argument('--master', action='store_true', help='Master 节点运行')



    parser.add_argument('--worker', action='store_true', help='Worker 节点运行')



    parser.add_argument('--redis-url', default='redis://localhost:6379/0', help='Redis 连接 URL')







    args = parser.parse_args()

    # Or DANGEROUS_CONFIRM=1) to truly allow, otherwise stay deny and print a warning to prevent unattended
    if args.dangerous:
        # Note: Importing os/sys is strictly prohibited here —— already globally imported at the module top;
        from vulnclaw.core.danger_guard import guard

        interactive = bool(sys.stdin and sys.stdin.isatty())
        second_factor = getattr(args, "dangerous_confirm", False) or os.environ.get("DANGEROUS_CONFIRM") == "1"
        if interactive or second_factor:
            guard.set_mode("allow")
            guard.set_compliance(False)
            print("⚠️ [合规模式] 因 --dangerous（+双因子）已退出合规模式："
                  "将真实执行利用验证/利用链/MSF/提权验证/远程载荷 —— 请确认目标在授权范围内。")
        else:
            print("⚠️ [DangerGuard] 检测到 --dangerous 但处于非交互环境且缺第二因子"
                  "(--dangerous-confirm / DANGEROUS_CONFIRM=1)，已自动保持 deny 模式，"
                  "不会真实执行利用。如需突破只读，请在交互终端运行或显式传递第二因子。")

    try:
        from vulnclaw.config.settings import settings as _s
        from vulnclaw.core import danger_guard as _dg

        _g = _dg.guard
        _scope_raw = str(_s.allowed_scope or "").strip()
        _scope_n = len([e for e in _scope_raw.split(",") if e.strip()])
        _scope_txt = (f"{_scope_n} 条白名单（越界请求被 HTTP 客户端层硬拦）"
                      if _scope_raw else "未配置 = 不限制（建议显式配置）")
        print("=" * 72)
        print("🛡️  启动总览")
        print(f"    授权范围 : {_scope_txt}")
        print(f"    危险门卫 : mode={_g.mode} | 合规上限={'ON（危险动作一律拒绝）' if _g.compliance else 'OFF（可真实执行利用）'}")
        print(f"    执法动作 : {'仅 PoC/只读验证（安全）' if (_g.compliance or _g.mode != 'allow') else '真实利用执行（需授权！）'}")
        try:
            from vulnclaw.core.sandbox_runner import docker_available as _dock_ok

            _docker_txt = "可用" if _dock_ok() else "不可用（未装 Docker / 未开虚拟化）"
        except Exception:  # noqa: BLE001 - Detection failure only affects display
            _docker_txt = "探测失败"
        _msf_txt = ("已配置（未探测连通性）"
                    if str(_s.msf_rpc_password or "") else "不可用（未配置 MSF_RPC_PASSWORD）")
        print(f"    危险能力 : Docker 隔离={_docker_txt} | MSF RPC={_msf_txt}")
        try:
            from vulnclaw.core.tool_registry import unavailable_capabilities as _unav

            _un = _unav()
            if _un:
                print("    已标禁用 : " + "；".join(f"{k}={v}" for k, v in list(_un.items())[:3]))
        except Exception:  # noqa: BLE001 - Failure to display self-check information does not affect main scanning process
            pass
        print("    提示     : 范围门与危险门相互独立 —— 即使 --dangerous 也无法越界扫描；"
              "COMPLIANCE_MODE=0 等价于退出合规上限")
        print("=" * 72)
    except Exception:  # noqa: BLE001 - Failure to print overview does not affect scanning
        pass

    try:
        from vulnclaw.core.utils import compact_runtime_artifacts

        _merged = compact_runtime_artifacts(
            junk_max_age_h=float(settings.runtime_junk_max_age_h or 2),
            keep_persistence=int(settings.runtime_keep_persistence or 3),
            keep_cookies=int(settings.runtime_keep_cookies or 4),
            live_grace_s=float(settings.runtime_live_grace_s or 3600),
        )
        if any(_merged.values()):
            print(f"🧹 [合并] 过程文件无损归档: {_merged}")
    except Exception:  # noqa: BLE001 - Failure to merge does not affect scanning
        pass

    if getattr(args, "deep", False):
        try:
            settings.enable_react_dive = True
        except Exception as _de:  # noqa: BLE001 - Optional enhancement switch failure only alerts, scanning continues
            print(f"⚠️ 启用 ReAct 深挖失败（忽略，继续扫描）: {_de}")

    if getattr(args, "agent_coordinator", False):
        try:
            settings.agent_coordinator_enabled = True
        except Exception as _ace:  # noqa: BLE001 - Optional coordinator switch failure only alerts, scanning continues
            print(f"⚠️ 启用多智能体协调器失败（忽略，继续扫描）: {_ace}")

    if _apply_diff_flag(args):
        try:
            _tgt = getattr(args, "target", None) or ""
            if _tgt:
                from vulnclaw.core_modules.asset_profile import load_prev_profile
                try:
                    if not load_prev_profile(_tgt):
                        print("   [E3.2] 该目标暂无历史画像 → 本次全量扫描并建立基线，二次扫描起生效")
                except Exception as _dbl:  # noqa: BLE001 - Historical image reading unavailable will degrade to full scan
                    print("   [E3.2] 画像读取不可用 → 本次按全量扫描处理")
        except Exception as _dfe:  # noqa: BLE001 - Incremental pre-inspection failure rolls back to full scan, designed as a downgrade
            print(f"⚠️ 增量扫描预检失败（忽略，继续扫描）: {_dfe}")










    if args.health:



        sys.exit(run_health_check())










    if args.master or args.worker:



        if args.master and args.worker:



            parser.error("--master --worker 不能同时使用")



        try:



            exit_code = 0



            if args.master:



                exit_code = asyncio.run(run_distributed_master(args))



            else:



                exit_code = asyncio.run(run_distributed_worker(args))



            sys.exit(exit_code)



        except KeyboardInterrupt:



            print("\n⚠️ 用户中断")



            sys.exit(1)



        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception should not interrupt main process



            print(f"\n分布式节点启动失 {e}")



            traceback.print_exc()



            sys.exit(1)



    if args.distributed:

        if not args.master and not args.worker and getattr(args, "target", None):
            exit_code = asyncio.run(run_distributed_scan(args))
            sys.exit(exit_code)

        parser.error("--distributed 需配合 --master/--worker 或 -t <target> 使用")







    from vulnclaw.core.utils import normalize_target_url as _normalize_target_url
    if getattr(args, 'target', None):
        try:
            args.target = _normalize_target_url(args.target)
        except ValueError as _exc:
            parser.error(f"-t/--target 无法解析为合法目标: {_exc}")
    if getattr(args, 'target_list', None):
        args.target_list = str(args.target_list).strip()

    # ⚠️ Only assign when **explicitly** given `--artifact`: if not given, retain the original value of settings, otherwise "not written
    # --artifact" will clear ARTIFACT_PATHS in .env - a classic pitfall of "default value overrides configuration".
    _art_args = [
        str(p).strip() for p in (getattr(args, 'artifact', None) or []) if str(p or '').strip()
    ]
    if _art_args:
        try:
            from vulnclaw.core.logger import logger as _art_logger
            from vulnclaw.core.settings import settings as _art_settings
            _art_settings.artifact_paths = _art_args
            _art_logger.info(f"🧬 样本静态分析目标 {len(_art_args)} 个: {_art_args}")
        except Exception as _art_exc:  # noqa: BLE001 - Failure to connect cannot cause the entire round of scanning to fail, but it must be visible
            from vulnclaw.core.logger import logger as _art_logger
            _art_logger.warning(
                f"样本路径写入 settings 失败，--artifact 将被忽略: {_art_exc}"
            )

    # P1-3: Resume message requeueing (optional -t, exit directly after execution)
    if getattr(args, 'resume', False):
        sys.exit(run_resume(getattr(args, 'scan_id', '') or ''))

    if getattr(args, 'replay', ''):
        sys.exit(asyncio.run(_run_replay_only(args)))

    _plugin_cli = (
        getattr(args, 'list_plugins', False) or getattr(args, 'update_plugins', False)
        or getattr(args, 'auto_install', False) or getattr(args, 'install', None)
    )
    if not args.target and not args.target_list and not getattr(args, 'code', False) and not _plugin_cli:



        parser.error("缺少 -t/--target -l/--list（或使用 --health 只做健康检查）")










    if args.cookie_file:



        parsed = urlparse(args.target)



        host = parsed.hostname



        if host:



            if host.startswith('www.'):



                host = host[4:]



            try:



                with open(args.cookie_file, 'r', encoding='utf-8') as f:



                    cookies = json.load(f)



                cookie_file = _get_cookie_file_path(host)



                existing = {}



                if cookie_file.exists():



                    try:



                        with open(cookie_file, 'r', encoding='utf-8') as f:



                            existing = json.load(f)



                    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



                        pass



                existing.update(cookies)



                with open(cookie_file, 'w', encoding='utf-8') as f:



                    json.dump(existing, f, indent=2, ensure_ascii=False)



                print(f"已从 {args.cookie_file} 导入 Cookie {cookie_file}")



            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



                print(f"⚠️ 读取 Cookie 文件失败: {e}")







    if getattr(args, 'cookie', None):
        _host = (urlparse(args.target).hostname or "").lower()
        if _host.startswith('www.'):
            _host = _host[4:]
        if _host:
            from vulnclaw.runners.scan_runner import seed_cookie_for_domain
            seed_cookie_for_domain(_host, args.cookie)

    if args.no_auth:



        print("🔒 使用未认证模式（--no-auth")



    elif args.auth_mode == 'no-auth':



        args.no_auth = True



        print("🔒 使用未认证模")







    if getattr(args, 'no_proxy', False):
        settings.proxy = None
        settings.proxy_list = []
        print("🌐 已按 --no-proxy 关闭代理（本次直连）")
    elif args.proxy:
        settings.proxy = args.proxy

    if getattr(args, 'no_passive', False):
        settings.no_passive = True
        print("🕵️ 已按 --no-passive 禁用浏览器被动爬虫")







    import logging



    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO))







    try:






        if getattr(args, 'list_plugins', False):



            from vulnclaw.core.plugin_market import list_installed_plugins



            plugins = list_installed_plugins()



            if not plugins:



                print("未安装任何插")



            for p in plugins:



                print(f"  {p['name']} v{p.get('version', '')} - {p.get('path', '')}")



            sys.exit(0)







        if getattr(args, 'update_plugins', False):



            from vulnclaw.core.plugin_market import list_available_plugins



            try:
                plugins = list_available_plugins()
            except Exception as e:  # noqa: BLE001 - Graceful degradation when market source is unreachable (unreleased Release/network issue)
                print(f"⚠️ 插件市场暂不可用: {e}")
                print("   （市场索引随开源版发布后可用；也可手动放置插件到插件目录）")
                sys.exit(0)

            print(f"可用插件 ({len(plugins)} :")
            for p in plugins:



                print(f"  {p['name']} v{p['version']} - {p['description'][:60]}")



            sys.exit(0)







        if getattr(args, 'install', None):



            from vulnclaw.core.plugin_market import install_plugin



            result = install_plugin(args.install)



            if result['success']:



                print(f"安装成功: {result.get('path', '')}")



            else:



                print(f"安装失败: {result.get('error', '')}")



            sys.exit(0)







        if getattr(args, 'auto_install', False):



            from vulnclaw.core.plugin_market import list_available_plugins, install_plugin



            available = list_available_plugins()



            for p in available:



                print(f"安装 {p['name']}...")



                install_plugin(p['name'])



            print("自动安装完成")



            sys.exit(0)










        if getattr(args, 'code', False):



            sys.exit(asyncio.run(run_code_audit(args)))







        _bounded_asyncio_run(_run_scan_with_exit_cleanup(args))



    except KeyboardInterrupt:



        print("\n⚠️ 用户中断")



        sys.exit(1)



    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process



        print(f"\n启动失败: {e}")



        traceback.print_exc()



        sys.exit(1)


if __name__ == "__main__":
    main()