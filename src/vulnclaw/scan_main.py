# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

#!/usr/bin/env python3
# ruff: noqa: F401
# R2 拆分后本文件为兼容存根：保留历史 import 区 + argparse + main()，
# 实际实现已迁移至 vulnclaw.runners.*_runner，未使用的 import 由转发层承担。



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



# 一、全局字节码缓存禁止（优先级最高）



# ============================================================



# 说明：必须放在任import 之前；光sys.dont_write_bytecode 不够 —



#   因为 `python -m py_compile scan.py` scan.py 被作为模import



#   CPython 在执scan.py 1 行代*之前**就会.pyc



#   关键：父进程调用 scan.py 之前必须PYTHONDONTWRITEBYTECODE=1 环境变量



#   这里是对 "scan.py 直接被外python 调用" 的场景兜底



os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")



os.environ.setdefault("PYTHONPYCACHEPREFIX", "")







# ============================================================



# 二、禁止外部工具写 HOME 目录垃圾到项目根（Nuclei / uncover



# ============================================================



# 根目录反复出现的 `.config/nuclei/`、`.config/uncover/` 来自 nuclei-cli



#   nuclei Windows 下如`%HOME%` 没设会把 `$PWD` home



#   导致$PWD/.config/...。把 nuclei/uncover 的配置和运行目录



#   全部重定向到 _runtime_cache/tools/ 下



from vulnclaw.paths import PROJECT_ROOT as _PROJECT_ROOT_DIR  # noqa: E402

_PROJECT_ROOT = str(_PROJECT_ROOT_DIR)



_RUNTIME_TOOLS = os.path.join(_PROJECT_ROOT, "_runtime_cache", "tools")



for _d in (_RUNTIME_TOOLS,



          os.path.join(_RUNTIME_TOOLS, "nuclei"),



          os.path.join(_RUNTIME_TOOLS, "uncover")):



    try:



        os.makedirs(_d, exist_ok=True)



    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        pass



os.environ["HOME"] = _RUNTIME_TOOLS



os.environ["USERPROFILE"] = _RUNTIME_TOOLS



os.environ["NUCLEI_CONFIG_DIR"] = os.path.join(_RUNTIME_TOOLS, "nuclei")



os.environ["UNCOVER_CONFIG_DIR"] = os.path.join(_RUNTIME_TOOLS, "uncover")



os.environ["GITHUB_ACTIONS_FORCE_COLORS"] = "0"







# ============================================================



# 三、stdout/stderr UTF-8 强制（Windows PowerShell 乱码修复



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



        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            pass



        if hasattr(_stream, "buffer"):



            try:



                setattr(sys, _name,



                        _io.TextIOWrapper(_stream.buffer, encoding="utf-8",



                                          errors="replace", line_buffering=True))



            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                pass



    os.environ.setdefault("TQDM_DISABLE", "1")



    os.environ.setdefault("FORCE_COLOR", "0")
    # ⚠️ 2026-10-12 修复：_name / _stream 只在本 win32 分支内绑定（上面 for/_stream），
    #   而文件末尾那句是**模块级** del ⇒ 非 Windows 上 import vulnclaw.scan_main
    #   会抛 NameError: name '_name' is not defined（模块级，非某条分支）。
    #   故这两个名字就地在这里释放：win32 最终状态与原先逐字相同；非 win32 上它们
    #   本就不存在，无需释放，且不再被触碰。
    #   实证 A/B（真实模块正文，仅把平台守卫条件改为 False）：
    #     A 未改守卫 -> IMPORT_OK；B 守卫=False -> NameError: name '_name' is not defined
    #   探针：_runtime_cache/verify/acc/del_nameerror_probe.py（可复跑）
    del _name, _stream







# 释放临时变量（注意：绝不del os/sys，scan.py 后面大量 os.xxx



# 释放临时变量（注意：绝不del os/sys，scan.py 后面大量 os.xxx
# ⚠️ 2026-10-12 修复勘误：这里原先还 del 了 _name / _stream，但这两个名字只在上面
#   if sys.platform.startswith("win"): 分支内绑定 ⇒ 非 Windows 上本行必然 NameError。
#   已把它们移到该 win 分支内释放（见上），此处只释放**无条件绑定**的临时变量。
del _RUNTIME_TOOLS, _d







import asyncio  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import



import argparse  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import



import datetime  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import



import json  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import



import re  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import



import time  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import



import traceback  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import



from pathlib import Path  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import



from urllib.parse import urlparse  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import







from dotenv import load_dotenv  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from pathlib import Path as _P  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.cli import _profile_help_text  # noqa: E402 - --profile help 与 PROFILES 同源派生
load_dotenv(str(_P(__file__).resolve().parent.parent.parent / ".env"))  # 强制项目根 .env，防 cwd 漂移漏加载



load_dotenv()







# 捕获 settings 导入异常，防.env 损坏导致启动崩溃



try:



    from vulnclaw.core.logger import logger



    from vulnclaw.config import settings, PROJECT_CACHE_DIR  # 修改：导PROJECT_CACHE_DIR



    from vulnclaw.core.utils import get_shared_session, close_shared_session



    from vulnclaw.ai.v100 import run_v100_scan



    from vulnclaw.ai.core import close_llm_client



except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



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
# ⚠️ 死定义已清理（2026-10-04）：本模块下方曾重复定义
#     COOKIE_DIR = Path(PROJECT_CACHE_DIR) / "cookies"
#   但**零消费** —— AST 逐符号核实：本模块内无任何读取点（既无函数使用，
#   也无 from vulnclaw.scan_main import COOKIE_DIR）⇒ 已删除，避免"两处
#   真相"误导后来人以为改这里就能改 cookie 落盘位置。
#   cookie 目录的真实读写方是 core/utils.py:254（_get_cookie_file_path /
#   _cookie_key_path）；runners/scan_runner.py:36 与
#   core/auth/instruction_auth.py:36 也各自重复推导同一个值（已活体核实四者
#   恒等，路径中枢见 paths.py:16）。
# ⚠️ 紧邻的 REPORT_DIR 经同样核实也是**零消费**死定义，属同类残留，
#   **已一并移除**（见下方 :486 注释）。
# ============================================================



# 2026-10-04：此处原有 REPORT_DIR 定义，经 AST 逐符号核实为真死定义（本模块0 读取点、0 字符串引用），已移除；报告落盘真实来源是 paths.REPORT_DIR。⚠️ 本行必须保持 1:1 等行数替换——dag/executor.py:37 按行号引用本文件 :543，docs/THREAT_MODEL.md:31 引用 774-786，任何行数变动都会让这些交叉引用失效。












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
            # P3-12：run_sync 安全包装（事件循环内调用不再炸）
            from vulnclaw.core.utils import run_sync as _run_sync_resume
            result = _run_sync_resume(executor(node, context))
            succeeded += 1
            _logger.info(f"✅ [RESUME] 重放成功: {node.node_id} → {str(result)[:120]}")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
    except Exception as _de:  # noqa: BLE001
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

    # ⚠️ import 也必须进 try（2026-09-30 修）：本函数是 `asyncio.create_task` 起的**后台任务**，
    # 其契约是"任何异常都静默，绝不影响扫描"。而原实现把三条 import 放在任何 try 之外 ——
    # 一旦 import 期抛异常（实测长测试会话下出现 `OSError: [WinError 6] 句柄无效`，与
    # pytest 临时目录/本机清理钩子叠加有关），异常会留在任务里、在事件循环收尾时冒出来，
    # 污染完全无辜的用例。这里把全部逻辑纳入 try。
    try:
        from vulnclaw.core.logger import audit_suppressed, flush_logs, logger
        from vulnclaw.core.utils import seconds_since_last_request
    except Exception:  # noqa: BLE001 - 心跳连依赖都导不进时静默退出
        return

    t0 = _time.monotonic()
    while not stop_evt.is_set():
        try:
            await asyncio.wait_for(stop_evt.wait(), timeout=interval)
            return
        except asyncio.TimeoutError:
            pass
        except Exception:  # noqa: BLE001 - 心跳永不抛
            return
        try:
            idle = seconds_since_last_request()
            idle_txt = "尚未发出请求" if idle == float("inf") else f"{idle:.0f}s 前"
            logger.info(
                f"⏳ [心跳] 运行 {int(_time.monotonic() - t0)}s | "
                f"最近一次网络活动(平台客户端/外部工具): {idle_txt}"
            )
            flush_logs()
        except Exception:  # noqa: BLE001 - 心跳失败不得影响扫描
            audit_suppressed()


async def _run_replay_only(args) -> int:
    """SP-REPLAY: `--replay <file.json>` 独立模式——执行外部验证步骤并落盘结果，不跑整轮扫描。

    为什么补这个分支（2026-09-29 修「声明≠接线」）：`--replay` 自 2026-09-17 起只有
    CLI 形参（cli.py）与执行器（ai/v100/replay.py::run_replay），**全仓库无消费点、
    run_replay 零调用**；且 cli.py 的 `scan` 子命令按**白名单**拼转发参数，`--replay`
    不在名单里 ⇒ 即使传了也被静默丢弃。最终表现：handoff 文档教外部 AI 执行的
    `vulnclaw scan --replay <file.json>` **跑不通**。
    接线＝三处齐备：cli.py 转发 + 本模块 parser 声明 + 本函数消费（缺一处即失效）。

    语义：重放是**验证**动作（不需要整轮扫描），故执行完直接退出。三道闸门与目标域锁定
    由 `validate_step` 负责（见 ai/v100/replay.py），本函数只做编排、打印与落盘。
    退出码：0=有步骤执行成功；1=全部被拦/失败；2=用法错误（缺目标或文件不存在）。
    """
    import types as _types

    from vulnclaw.ai.v100.replay import run_replay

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
    # run_replay 只用 orch.target 做域校验 ⇒ 给最小 shim 即可，无需整轮扫描实例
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
    except Exception as _exc:  # noqa: BLE001 - 落盘失败不影响重放本身
        print(f"⚠️ [replay] 结果落盘失败（忽略）: {_exc}")
    return 0 if int(report.get("executed") or 0) > 0 else 1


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
    stop_evt = asyncio.Event()
    heartbeat = asyncio.create_task(_progress_heartbeat(stop_evt))
    try:
        await main_async(args)
    finally:
        stop_evt.set()
        heartbeat.cancel()
        try:
            from vulnclaw.core.auth.session_manager import get_session_manager

            await get_session_manager().close_all()
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            try:
                from vulnclaw.core.logger import audit_suppressed

                audit_suppressed()
            except Exception:  # noqa: BLE001 - 连日志都不可用时彻底静默（收尾绝不能再抛）
                pass
        # --- 2026-09-21 退出级会话兜底：消除 `Unclosed client session`（真扫实证 ×2）---
        # 为什么还需要这一步：`SessionManager.close_all()` 只管**平台自己的角色会话**，
        # 而 `modules/recon.py`、`modules/collectors.py`、`ai/v100/replay.py`、
        # `phases_taskgen.py`（裸会话补爬）等会各自 `aiohttp.ClientSession()`——
        # 异常路径上提前 return 时 `async with` 覆盖不到 ⇒ GC 时报 Unclosed client session，
        # 既是噪音，也是**真实的连接/套接字泄漏**。
        # 这里在事件循环仍存活的退出点做一次兜底收口（gc 扫一遍，一次性，退出后无并发）。
        try:
            import gc

            import aiohttp
            from vulnclaw.core.logger import logger as _lg

            _stray = [o for o in gc.get_objects()
                      if isinstance(o, aiohttp.ClientSession) and not o.closed]
            for _s in _stray:
                try:
                    await _s.close()
                except Exception:  # noqa: BLE001 - 单个会话关不掉不影响其它
                    pass
            if _stray:
                _lg.info(f"🔒 退出兜底：已关闭 {len(_stray)} 个残留 aiohttp 会话（防连接泄漏）")
        except Exception:  # noqa: BLE001 - 兜底清理绝不影响退出码与报告
            pass
        # --- 2026-09-21 退出级**无损合并**（用户："把这些文件合并就行了"）---
        # 启动时那次合并受 `live_grace_s`（默认 1h）保护，**本轮刚写的**过程文件动不了；
        # 而进程退出时已无并发写者（Burp 桥 / ffuf 缓存不在合并范围内），故此处用
        # 很短的 60s 保护窗再合一次：本轮 logs/metrics/http_archive/PoC/报告 一并归档 ⇒
        # 一轮跑完目录立刻收敛，不必等下一轮启动。
        # 注意：checkpoint DB（`persistence/*.db`）刚才还在写 ⇒ 仍在保护窗内，不会被动，
        # `--resume-scan` 不受影响。失败一律静默，绝不影响已产出的报告与退出码。
        try:
            from vulnclaw.core.logger import flush_logs

            flush_logs()
        except Exception:  # noqa: BLE001
            pass
        try:
            from vulnclaw.core.utils import compact_runtime_artifacts

            compact_runtime_artifacts(junk_max_age_h=0.5, live_grace_s=60)
        except Exception:  # noqa: BLE001
            pass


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
            # 1) 取消本 loop 上所有残留任务（含心跳等），给它们一个收尾机会
            pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
            for t in pending:
                t.cancel()
            if pending:
                loop.run_until_complete(
                    asyncio.gather(*pending, return_exceptions=True)
                )
            # 2) 默认 executor：明确关闭点——不再等待卡死的工作线程
            executor = getattr(loop, "_default_executor", None)
            if executor is not None:
                try:
                    executor.shutdown(wait=False, cancel_futures=True)
                except TypeError:
                    # Python<3.9 无 cancel_futures
                    executor.shutdown(wait=False)
                # 3) 存活工作线程标记 daemon：卡死线程不再阻塞解释器退出
                for _t in getattr(executor, "_threads", ()):
                    try:
                        _t.daemon = True
                    except Exception:  # noqa: BLE001
                        pass
            # 4) asyncgens 有界关闭
            try:
                loop.run_until_complete(asyncio.wait_for(
                    loop.shutdown_asyncgens(), timeout=executor_shutdown_timeout
                ))
            except Exception:  # noqa: BLE001 - 收口绝不抛
                pass
        finally:
            try:
                loop.close()
            except Exception:  # noqa: BLE001
                pass



def main():



    parser = argparse.ArgumentParser(description="v100 限流感知版渗透测试系")



    parser.add_argument('-t', '--target', help='目标URL')

    # 2026-10-09：样本型引擎（re_static / mobile_static）的输入 —— 本地样本文件路径。
    # 可重复指定；离线静态分析（PE/ELF/APK/DEX），**不发任何网络请求**，因此可以与
    # `-t` 无关地单独使用。解析后写入 `settings.artifact_paths`，由 taskgen 发
    # artifact_scan 任务、phases_executor._execute_artifact_scan 消费。
    parser.add_argument(
        '--artifact', action='append', default=[], metavar='PATH',
        help='本地样本文件路径（PE/ELF/APK/DEX），可重复；交给离线静态逆向引擎分析',
    )



    parser.add_argument('--health', action='store_true', help='健康检查（工具/AI配置/模板/缓存目录）并退出')



    parser.add_argument('--max-tasks', type=int, default=200, help='最大任务数')



    parser.add_argument('--initial-qps', type=int, default=3, help='初始QPS')
    parser.add_argument('--profile', default='',
                        # ⚠️ 2026-10-07：档位列表改为**从 PROFILES 派生**（复用 cli._profile_help_text），
                        #   不再手写。原文案列了 fast/standard/deep/low-noise/oob/api
                        #   —— 漏了 `budget` **和 `burp-led`**（`--help` 拼不出来的档位 = 事实不存在）。
                        #   同源派生后两处 help 文本不可能再各自漂移。
                        help=_profile_help_text())
    parser.add_argument('--adaptive', action='store_true',
                        help='启用自适应并发（按目标 RTT/错误率动态调节；默认关闭）')



    parser.add_argument('--proxy', help='HTTP代理')
    parser.add_argument('--no-proxy', dest='no_proxy', action='store_true',
                        help='本次直连（忽略 .env 的 PROXY；.env 里配了未启动的 Burp 代理时用）')
    parser.add_argument('--no-passive', dest='no_passive', action='store_true',
                        help='禁用浏览器被动爬虫（Burp 不可用时不自动启动 Playwright 采集流量）')
    # 2026-09-29：--replay 接线（此前只有 cli.py 形参 + replay.py 执行器，**无消费点**）
    parser.add_argument('--replay', default='',
                        help='外部验证步骤重放（JSON 文件路径）：逐条执行白名单步骤'
                             '（login/http_request/wait/expect）并落盘结果；执行完即退出，'
                             '不跑整轮扫描。安全约束：curl 只解析不执行（禁 shell）+ '
                             '请求目标必须落在 -t 目标域内（同域/子域）。')



    parser.add_argument('--log-level', default='INFO', help='日志级别')







    # 认证模式控制



    parser.add_argument('--no-auth', action='store_true', help='使用未认证模式（不加 Cookie）')



    parser.add_argument('--auth-mode', choices=['auth', 'no-auth'], help='认证模式')



    parser.add_argument('--cookie-file', help='手动指定 Cookie 文件路径')
    parser.add_argument('--cookie', help='内联 Cookie 直传（name=value; name=value），'
                                         '按目标域写入并优先于 Burp 文件生效')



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







    # --- Sprint 1: 插件市场 CLI ---



    parser.add_argument('--update-plugins', action='store_true', help='更新插件市场列表')



    parser.add_argument('--install', help='安装指定插件，如 --install slack_notifier')



    parser.add_argument('--list-plugins', action='store_true', help='列出已安装插件')



    parser.add_argument('--auto-install', action='store_true', help='自动安装所有官方插件')







    # --- Sprint 2: 代码扫描 ---



    parser.add_argument('--code', action='store_true', help='启用代码安全扫描（Semgrep + CodeQL + AI 审计）')



    parser.add_argument('--repo', help='指定代码仓库 URL（配合 --code 使用）')



    parser.add_argument('--lang', default='python', help='代码扫描语言（python/javascript/java/go）')







    # --- Sprint 3: 深度利用 ---



    parser.add_argument('--deep', action='store_true', help='启用深度利用链（POC 生成 + 漏洞利用）')


    parser.add_argument('--agent-coordinator', action='store_true', help='启用多智能体协调器（strix 式 agent 树：recon/analysis/exploit/verify 并发 + 共享黑板知识融合）')



    parser.add_argument('--dangerous', action='store_true', help='危险模式：实际执行利用（默认仅生成 POC）')
    parser.add_argument('--dangerous-confirm', dest='dangerous_confirm', action='store_true',
                        help='双因子确认：非交互/CI 环境下配合 --dangerous 才真正放行，'
                             '防止自动化脚本误带 --dangerous 真实攻击目标（也可用环境变量 DANGEROUS_CONFIRM=1）')







    # --- Sprint 4: 分布式模---



    parser.add_argument('--distributed', action='store_true', help='启用分布式模式')



    parser.add_argument('--master', action='store_true', help='Master 节点运行')



    parser.add_argument('--worker', action='store_true', help='Worker 节点运行')



    parser.add_argument('--redis-url', default='redis://localhost:6379/0', help='Redis 连接 URL')







    args = parser.parse_args()

    # --- 危险操作权限门卫：--dangerous 显式放行（默认 deny） ---
    # H.3 双因子：交互环境直接放行；非交互/CI 环境需第二因子（--dangerous-confirm
    # 或 DANGEROUS_CONFIRM=1）才真正 allow，否则停留 deny 并打印警告，防止无人值守
    # 脚本误带 --dangerous 真实攻击目标（安全红线）。
    if args.dangerous:
        # 注意：此处绝不能 import os / sys —— 模块顶部已全局导入；
        # 函数内 import 会把 os/sys 标记为局部变量，导致本函数后续
        # （如 sys.exit(run_health_check())）抛 UnboundLocalError。
        from vulnclaw.core.danger_guard import guard

        interactive = bool(sys.stdin and sys.stdin.isatty())
        second_factor = getattr(args, "dangerous_confirm", False) or os.environ.get("DANGEROUS_CONFIRM") == "1"
        if interactive or second_factor:
            guard.set_mode("allow")
            # 2026-09-20：合规模式默认开（危险动作硬拦截）。`--dangerous` 是**显式退出**：
            # 语义 = "我知道我在做什么，允许真实执行利用"。没有这一步，--dangerous 会被
            # 合规上限完全覆盖 ⇒ 变成空开关（用户实测指出）。
            guard.set_compliance(False)
            print("⚠️ [合规模式] 因 --dangerous（+双因子）已退出合规模式："
                  "将真实执行利用验证/利用链/MSF/提权验证/远程载荷 —— 请确认目标在授权范围内。")
        else:
            print("⚠️ [DangerGuard] 检测到 --dangerous 但处于非交互环境且缺第二因子"
                  "(--dangerous-confirm / DANGEROUS_CONFIRM=1)，已自动保持 deny 模式，"
                  "不会真实执行利用。如需突破只读，请在交互终端运行或显式传递第二因子。")

    # --- 2026-09-20 启动总览：把"边界到底在哪"打在脸上，避免再出现"这个开关到底有没有用"的疑问 ---
    # 说明：scope（授权范围）与危险模式是**两个独立维度**——dangerous 只解审批门，不解范围门。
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
        # 危险能力可用性：Docker 落地（write/destructive 强制隔离）与 MSF RPC。环境不具备时
        # **明确标"不可用"**，与"被权限拒绝"区分开——前者给权限也做不到（2026-09-20）。
        try:
            from vulnclaw.core.sandbox_runner import docker_available as _dock_ok

            _docker_txt = "可用" if _dock_ok() else "不可用（未装 Docker / 未开虚拟化）"
        except Exception:  # noqa: BLE001 - 探测失败只影响展示
            _docker_txt = "探测失败"
        _msf_txt = ("已配置（未探测连通性）"
                    if str(_s.msf_rpc_password or "") else "不可用（未配置 MSF_RPC_PASSWORD）")
        print(f"    危险能力 : Docker 隔离={_docker_txt} | MSF RPC={_msf_txt}")
        try:
            from vulnclaw.core.tool_registry import unavailable_capabilities as _unav

            _un = _unav()
            if _un:
                print("    已标禁用 : " + "；".join(f"{k}={v}" for k, v in list(_un.items())[:3]))
        except Exception:  # noqa: BLE001
            pass
        print("    提示     : 范围门与危险门相互独立 —— 即使 --dangerous 也无法越界扫描；"
              "COMPLIANCE_MODE=0 等价于退出合规上限")
        print("=" * 72)
    except Exception:  # noqa: BLE001 - 总览打印失败绝不影响扫描
        pass

    # --- 2026-09-21 过程文件**无损合并**（用户："我要完整的过程，只是把这些文件合并就行了"）---
    # 语义：同类多个小文件 → 单归档（先写归档成功再删源），**不丢内容**；
    # 运行中的活文件（Burp 桥/当前轮 DB/cookie jar，mtime < RUNTIME_LIVE_GRACE_S）一律不动。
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
    except Exception:  # noqa: BLE001 - 合并失败绝不影响扫描
        pass

    # --- S1: --deep 开启 ReAct 深挖（对本地判定模糊的参数做 LLM 多轮深度渗透） ---
    if getattr(args, "deep", False):
        try:
            settings.enable_react_dive = True
        except Exception as _de:  # noqa: BLE001
            print(f"⚠️ 启用 ReAct 深挖失败（忽略，继续扫描）: {_de}")

    # --- P2: --agent-coordinator 开启多智能体协调器（strix 式 agent 树 + 共享黑板知识融合） ---
    if getattr(args, "agent_coordinator", False):
        try:
            settings.agent_coordinator_enabled = True
        except Exception as _ace:  # noqa: BLE001
            print(f"⚠️ 启用多智能体协调器失败（忽略，继续扫描）: {_ace}")

    # --- E3.2: --diff 增量扫描（复用 A3.2 目标画像，只测变化面） ---
    if _apply_diff_flag(args):
        try:
            _tgt = getattr(args, "target", None) or ""
            if _tgt:
                from vulnclaw.core_modules.asset_profile import load_prev_profile
                try:
                    if not load_prev_profile(_tgt):
                        print("   [E3.2] 该目标暂无历史画像 → 本次全量扫描并建立基线，二次扫描起生效")
                except Exception as _dbl:  # noqa: BLE001
                    print("   [E3.2] 画像读取不可用 → 本次按全量扫描处理")
        except Exception as _dfe:  # noqa: BLE001
            print(f"⚠️ 增量扫描预检失败（忽略，继续扫描）: {_dfe}")







    # 健康检查子命令：不做扫描，直接输出检查结果退



    if args.health:



        sys.exit(run_health_check())







    # --- Sprint 4: 分布式模式（Master / Worker，无需 -t 目标---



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



        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



            print(f"\n分布式节点启动失 {e}")



            traceback.print_exc()



            sys.exit(1)



    if args.distributed:

        if not args.master and not args.worker and getattr(args, "target", None):
            # P3-3: 分布式提交端（带 -t 目标；小目标自动降级单机）
            exit_code = asyncio.run(run_distributed_scan(args))
            sys.exit(exit_code)

        parser.error("--distributed 需配合 --master/--worker 或 -t <target> 使用")







    # 2026-09-08: 目标 URL 清洗——剥掉聊天/终端复制带来的反引号、引号、首尾空格。
    # 2026-09-19: 升级为完整归一化（core.utils.normalize_target_url）：无前缀/错协议/
    # 大小写/多余斜杠/`host:port` 一律吃掉，保证后续 urlparse().hostname 必非空
    # （此前 `-t pornbox.com` 会得到 hostname=None，Cookie 就绪检查与请求 URL 全废）。
    from vulnclaw.core.utils import normalize_target_url as _normalize_target_url
    if getattr(args, 'target', None):
        try:
            args.target = _normalize_target_url(args.target)
        except ValueError as _exc:
            parser.error(f"-t/--target 无法解析为合法目标: {_exc}")
    if getattr(args, 'target_list', None):
        args.target_list = str(args.target_list).strip()

    # 2026-10-09：**样本型引擎的输入接线** —— `--artifact` → `settings.artifact_paths`。
    # 这是那条"生产者"链路的第 ①环（② taskgen 发 artifact_scan 任务，③
    # phases_executor._execute_artifact_scan 消费并委托 _execute_global_scan 记账）。
    # 为什么在这里赋值：CLI 是唯一入口，args 与 settings 之间在本文件没有自动桥接
    # （--target 等同样是走 args 传递）；settings 的 alias `ARTIFACT_PATHS` 是给
    # .env / 环境变量留的第二入口。`vulnclaw.core.settings` 与 taskgen 用的是
    # **同一个单例**（见 core/settings.py 的兼容包装说明）。
    # ⚠️ 只在**显式给出** `--artifact` 时赋值：不给就保留 settings 原值，否则"没写
    #    --artifact"会把 .env 里的 ARTIFACT_PATHS 清空 —— "默认值覆盖配置"的经典坑。
    # ⚠️ 已知边界（如实写在这里，不假装支持）：本轮**仍要求同时给 `-t/--target`**。
    #    样本分析在扫描轮次内执行（复用调度/去重/账本/凭证）。做"纯离线、无目标"
    #    的独立子命令需要改 recon/scope 等一整条假设 target 必存在的链路，不在本次范围。
    _art_args = [
        str(p).strip() for p in (getattr(args, 'artifact', None) or []) if str(p or '').strip()
    ]
    if _art_args:
        try:
            from vulnclaw.core.logger import logger as _art_logger
            from vulnclaw.core.settings import settings as _art_settings
            _art_settings.artifact_paths = _art_args
            _art_logger.info(f"🧬 样本静态分析目标 {len(_art_args)} 个: {_art_args}")
        except Exception as _art_exc:  # noqa: BLE001 - 接线失败不能让整轮扫描崩，但必须可见
            from vulnclaw.core.logger import logger as _art_logger
            _art_logger.warning(
                f"样本路径写入 settings 失败，--artifact 将被忽略: {_art_exc}"
            )

    # P1-3: resume 重放死信队列（不要求 -t，执行完直接退出）
    if getattr(args, 'resume', False):
        sys.exit(run_resume(getattr(args, 'scan_id', '') or ''))

    # SP-REPLAY: --replay 独立重放模式（2026-09-29 接线）。放在目标归一化之后
    # （域锁定要的是 normalize 过的 args.target），执行完直接退出、不跑整轮扫描。
    if getattr(args, 'replay', ''):
        sys.exit(asyncio.run(_run_replay_only(args)))

    # 插件市场 CLI 子命令不需要 -t 目标（与 --health 同理豁免）
    _plugin_cli = (
        getattr(args, 'list_plugins', False) or getattr(args, 'update_plugins', False)
        or getattr(args, 'auto_install', False) or getattr(args, 'install', None)
    )
    if not args.target and not args.target_list and not getattr(args, 'code', False) and not _plugin_cli:



        parser.error("缺少 -t/--target -l/--list（或使用 --health 只做健康检查）")







    # 如果指定Cookie 文件，复制到目标目录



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



                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                        pass



                existing.update(cookies)



                with open(cookie_file, 'w', encoding='utf-8') as f:



                    json.dump(existing, f, indent=2, ensure_ascii=False)



                print(f"已从 {args.cookie_file} 导入 Cookie {cookie_file}")



            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



                print(f"⚠️ 读取 Cookie 文件失败: {e}")







    if getattr(args, 'cookie', None):
        _host = (urlparse(args.target).hostname or "").lower()
        if _host.startswith('www.'):
            _host = _host[4:]
        if _host:
            from vulnclaw.runners.scan_runner import seed_cookie_for_domain
            seed_cookie_for_domain(_host, args.cookie)

    # Cookie 就绪度自检：burp 文件存在但目标域无匹配 / 文件老化 -> 警示
    try:
        import json as _json
        import os as _os
        from vulnclaw.core.utils import resolve_burp_cookies_path
        import time as _time
        _bf = resolve_burp_cookies_path()
        if _os.path.exists(_bf):
            _age = (time.time() - _os.path.getmtime(_bf)) / 86400
            try:
                with open(_bf, "r", encoding="utf-8") as f:
                    _bk = _json.load(f)
                _targ = (urlparse(args.target).hostname or "").lower()
                if _targ.startswith("www."):
                    _targ = _targ[4:]
                _hits = {k for k in _bk if _targ and (k.lstrip(".") == _targ or k.lstrip(".").endswith("." + _targ))}
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                _hits, _age = set(), 99.0
            if _targ and not _hits:
                if _age > 3:
                    _plugin = Path(_PROJECT_ROOT) / "thirdparty" / "extensions" / "BurpExtender.py"
                    if not _plugin.exists():
                        print(f"⚠️ burp_cookies.json 已 {_age:.0f} 天未更新，且 Burp 插件尚未生成："
                              f"先运行  python scan.py setup  生成 thirdparty/extensions/BurpExtender.py，"
                              f"再到 Burp → Extender → Add 加载它并重新代理目标流量；"
                              f"或直接 --cookie \"name=value; name=value\" 直传登录态")
                    else:
                        print(f"⚠️ burp_cookies.json 已 {_age:.0f} 天未更新（Burp 插件可能未加载）："
                              f"1) 在 Burp → Extender 确认 Cookie Exporter 已加载并重新代理目标流量; "
                              f"2) 或直接 --cookie \"name=value; name=value\" 直传; 3) 或 --cookie-file 指定导出文件")
                else:
                    print(f"ℹ️ burp_cookies.json 中未找到 {args.target} 的 Cookie（最近 {_age:.0f} 天更新过）。"
                          f"如已登录目标，可用 --cookie 直传登录态")
            elif not _targ:
                print("⚠️ 无法从目标解析域名，跳过 Cookie 就绪度检查")
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        pass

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



        # --- Sprint 1: 插件市场 CLI 分支 ---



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
            except Exception as e:  # noqa: BLE001 — 市场源不可达（未发布 Release/网络问题）时友好降级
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







        # --- Sprint 2: 代码扫描分支 ---



        if getattr(args, 'code', False):



            sys.exit(asyncio.run(run_code_audit(args)))







        # 进程边界收口：主流程 + 会话管理器当前角色会话（见 _run_scan_with_exit_cleanup）。
        # 2026-10-19：Windows 进程不退出取证修——用有界退出版替代 asyncio.run
        # （卡点：shutdown_default_executor 对卡死 run_in_executor 线程无限 join）
        _bounded_asyncio_run(_run_scan_with_exit_cleanup(args))



    except KeyboardInterrupt:



        print("\n⚠️ 用户中断")



        sys.exit(1)



    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程



        print(f"\n启动失败: {e}")



        traceback.print_exc()



        sys.exit(1)


if __name__ == "__main__":
    main()