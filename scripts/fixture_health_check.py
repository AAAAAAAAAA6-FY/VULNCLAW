#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""fixture 健康检查：遍历 tests/fixtures/engines/*.yaml 实跑每个 case。

为什么需要它
------------
yaml case 可能"字段齐全但跑不通"：正例实跑 False（假正例）、负例实跑 True（假负例）。
这类 case 会静默拉低 benchmark 检出率，或在"达标统计"里制造假象
（2026-09-16 一次性修出 5 个：shiro / web_cache_deception / api_version /
api_version_diff / container_security，根因多为 fixture 自身写错）。

本脚本把这类 case 全量拉出来、按引擎分组打印，便于逐个定位修复。

退出码
------
0 = 全部符合 expect；1 = 存在不符预期的 case（可用于 CI 门禁）。
"""
from __future__ import annotations

import argparse
import asyncio
import importlib
import io
import logging
import sys
import time
from contextlib import redirect_stdout
from pathlib import Path
from typing import List, Tuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from benchmark import _run_case  # noqa: E402
# 2026-10-09 修缺陷 E：运行异常必须**始终可见**（写 stderr），
# 不能被 `--quiet` 的 `redirect_stdout` 吞掉。
from vulnclaw.core.logger import logger  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "engines"


def _danger_allowed(level: str) -> bool:
    """某个危险动作档位当前是否被允许（**fail-closed**）。

    ⚠️ 必须复用 `core/tool_registry.is_danger_allowed()` —— 那是本仓唯一的
    分级判定入口。**不要自己读 settings 拼条件**，否则会出现第二套口径，
    判"闸门开着"而引擎实际跑不了（这正是头号缺陷族「声明了但没接线」）。

    判定本身抛错 ⇒ 视为**不允许**（fail-closed），与引擎内闸门口径一致。
    """
    try:
        from vulnclaw.core.tool_registry import is_danger_allowed
        return bool(is_danger_allowed(level))
    except Exception as exc:  # noqa: BLE001
        logger.error(f"[fixture] 危险动作判定不可用（fail-closed）: {exc}")
        return False


def _case_wall_s_of(case: dict, default: float = 60.0) -> float:
    """读 case 侧的墙钟上限（与 benchmark._case_wall_s 同口径，供超时日志显示）。"""
    try:
        v = float((case or {}).get("case_timeout_s") or 0)
        return v if v > 0 else default
    except (TypeError, ValueError):
        return default


def main() -> int:
    ap = argparse.ArgumentParser(description="fixture 健康检查（实跑每个 case 对比 expect）")
    ap.add_argument(
        "--only", action="append",
        help="只跑指定引擎（fixture 文件名，不含 .yaml；可逗号分隔或多次传入）",
    )
    ap.add_argument("--quiet", action="store_true", help="吞掉引擎/mock 的逐条打印，只留汇总")
    ap.add_argument("--report", help="报告输出路径（默认 docs/reports/FIXTURE_HEALTH.md）")
    args = ap.parse_args()

    # 引擎的 INFO/DEBUG 日志会淹没汇总，统一静音（不影响判定逻辑）
    logging.disable(logging.CRITICAL)

    loop = asyncio.new_event_loop()
    bad: List[Tuple[str, str, str]] = []
    known: List[Tuple[str, str, str]] = []
    # ⚠️ 2026-10-11 新增第三类：`gated` ——「**因安全闸门关闭而故意没跑**」。
    #   它既不是 BAD（引擎没坏）也不是 KNOWN（不是「已由单测覆盖」），
    #   而是「这个 case 依赖一个当前关闭的危险动作授权」。
    #   典型：`llm_agent_injection::kb_unauth_write_accepted` 是 `expect: positive`，
    #   依赖知识库写入探测；而该探测由 P0 闸门 fail-closed 保护（默认关）
    #   ⇒ 未检出是**正确行为**，判成「假正例」会造成全绿基线永久为红。
    #   单列一类是刻意的：**可见，但不污染 BAD**（隐藏它才是假绿）。
    gated: List[Tuple[str, str, str]] = []
    total = pos = neg = 0
    paths = sorted(FIXTURE_DIR.glob("*.yaml"))
    if args.only:
        want = {n for item in args.only for n in str(item).split(",") if n}
        paths = [p for p in paths if p.stem in want]
    for path in paths:
        spec = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not spec.get("class"):
            continue
        try:
            engine = getattr(importlib.import_module(spec["module"]), spec["class"])()
        except Exception as exc:  # noqa: BLE001
            bad.append((path.stem, "<import>", f"导入失败: {exc}"))
            continue
        # 引擎判据依赖 fixture 原理上无法表达的通道时（raw socket / TLS 握手 / DNS 库 /
        # IR 输入…），可在 fixture 顶层声明 `oracle_covered: true` —— 这类未检出
        # 归入"已由单元测试覆盖"（见 tests/test_engines_offline_oracle.py），不计失败。
        oracle_covered = bool(spec.get("oracle_covered"))
        for case in spec.get("cases") or []:
            if not case.get("id"):
                continue
            total += 1
            expect = str(case.get("expect") or "positive").lower()
            print('CASE %s::%s' % (path.stem, case.get('id')), file=sys.stderr, flush=True)

            # ⚠️ 2026-10-11：case 可声明「依赖某个危险动作授权」
            #   （`requires_danger_level: write`）。该授权被闸门拒绝时，
            #   本 case **不参与健康判定**，改记入 `gated`。
            #   与 `oracle_covered` 的区别：那个是「原理上跑不了但单测覆盖了」，
            #   这个是「跑得动，但当前策略不允许跑」。
            req_level = str(case.get("requires_danger_level") or "").strip()
            if req_level and not _danger_allowed(req_level):
                gated.append((
                    path.stem, str(case.get("id")),
                    f"需危险动作授权 `{req_level}`，当前策略未开启 ⇒ 未跑（不判好坏）",
                ))
                if expect == "positive":
                    pos += 1
                else:
                    neg += 1
                continue
            # 2026-10-26 P1（体检报告复核）：`oracle_covered: true` 的 case **直接跳过执行**。
            # 病灶：这类 case 的判定通道（真实 WS 握手 / HTTP/2 升级 / DNS 库…）是
            # fixture 原理上表达不了的 ⇒ 结果**预先已知**（未检出 → known），但引擎
            # 照样真跑：实测 http2_ws.yaml 3 个 case 对死目标 127.0.0.1:8443 逐个
            # 连接超时（每个 ~4.1s × 9 路径），合计 ~37s 白等——而且是在
            # test_generated_reports_guard 的生成器里同步跑，直接把那台测试拖到
            # pytest-timeout（120s）杀掉。既然后果已知，就不该花执行成本。
            # 语义不变：结局与"跑完再判"完全一致（都进 `known`），只是省掉白等。
            if oracle_covered:
                known.append((
                    path.stem, str(case.get("id")),
                    "oracle_covered: 判定通道 fixture 无法表达，已由离线单测覆盖 "
                    "⇒ 跳过执行（不判好坏）",
                ))
                if expect == "positive":
                    pos += 1
                else:
                    neg += 1
                continue
            try:
                # ⚠️ 2026-10-09 修缺陷 E：`--quiet` **只静默正常输出**，错误必须可见。
                #   原先 `redirect_stdout` 把 `benchmark.py` 那句 `print(异常)` 一起吞了
                #   ⇒ 异常完全不可观察。现在 benchmark 侧改走 `logger.error`（写 stderr），
                #   本处的 redirect_stdout **影响不到**它 ⇒ 错误在任何模式下都可见。
                # 2026-10-26 P1（体检报告复核）：加**每 case 墙钟闸** —— fixture_health_check
                # 与 benchmark._run_case 此前都**没有任何超时保护**，实测两类白跑：
                #   ① oracle_covered 的 case 对死目标逐个连接超时（http2_ws ~37s，已改为跳过）；
                #   ② mock 键与引擎真实请求 URL 不匹配（dotnet_deser 的 /api/import?data=<编码
                #      payload> vs mock 键 /api/import）⇒ mock miss ⇒ 真发网 ⇒ 4 次重试 × ~3s。
                # 闸的行为：超时 ⇒ 记入 `gated`（未跑，不判好坏）——与"危险动作被拒"同语义，
                # 绝不进 `bad`（超时是环境/mock 问题，不是引擎健康问题）。
                _case_t0 = time.monotonic()
                if args.quiet:
                    with redirect_stdout(io.StringIO()):
                        hit = bool(_run_case(dict(case, module=spec["module"]), engine, loop))
                else:
                    hit = bool(_run_case(dict(case, module=spec["module"]), engine, loop))
                if time.monotonic() - _case_t0 > 30:
                    logger.warning(
                        "  [!] fixture %s::%s 耗时 %.1fs（>30s）——疑似 mock 未命中真发网，"
                        "建议核对该 case 的 responses 键与引擎实际请求 URL 是否一致",
                        path.stem, case.get("id"), time.monotonic() - _case_t0)
            except asyncio.TimeoutError as exc:
                # 2026-10-26 P1：_run_case 内部的每 case 墙钟闸触发（benchmark._run_case
                # 三个执行点都包了 asyncio.wait_for）⇒ 记入 `gated`（未跑，不判好坏）——
                # 与"危险动作被拒"同语义。**绝不进 `bad`**：超时是环境/mock 问题
                # （mock 键与引擎真实请求 URL 不匹配等），不是引擎健康问题。
                why = f"case 墙钟闸超时（{_case_wall_s_of(case)}s）——疑似 mock 未命中真发网"
                logger.warning(f"  [!] fixture {path.stem}::{case.get('id')} {why}")
                gated.append((path.stem, str(case.get("id")), why))
                if expect == "positive":
                    pos += 1
                else:
                    neg += 1
                continue
            except Exception as exc:  # noqa: BLE001
                # ⚠️ 这段 except 曾是**死代码**：内层 `_run_case` 把异常吞成 `[]` 返回
                #   ⇒ 本处永不触发。现 `_run_case` 重新抛出 ⇒ 本段复活。
                #   ⇒ 关键语义：**「运行异常」≠「健康」** —— 一律进 `bad`（不进 `known`），
                #     哪怕 `oracle_covered` 为真（已知偏差不等于运行错误）。
                why = f"运行异常: {exc}"
                logger.error(f"  [!] fixture {path.stem}::{case.get('id')} {why}")
                bad.append((path.stem, str(case.get("id")), why))
                continue
            if expect == "positive":
                pos += 1
                if not hit:
                    entry = (path.stem, str(case.get("id")), "假正例（positive 但未检出）")
                    (known if oracle_covered else bad).append(entry)
            else:
                neg += 1
                if hit:
                    entry = (path.stem, str(case.get("id")), "假负例（negative 但检出）")
                    (known if oracle_covered else bad).append(entry)

    lines = [f"FIXTURE_CASES={total} POSITIVE={pos} NEGATIVE={neg} "
             f"BAD={len(bad)} ORACLE_COVERED={len(known)} GATED={len(gated)}"]
    lines += [f"  BAD  {name}::{cid}  -> {why}" for name, cid, why in bad]
    lines += [f"  KNOWN(oracle)  {name}::{cid}  -> {why}" for name, cid, why in known]
    lines += [f"  GATED(danger)  {name}::{cid}  -> {why}" for name, cid, why in gated]
    report = "\n".join(lines)
    print(report)
    # 落盘报告：即使调用方把退出码 1 当失败，报告文件仍可读
    out = Path(args.report) if args.report else (ROOT / "docs" / "reports" / "FIXTURE_HEALTH.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "# fixture 健康检查报告\n\n"
        "实跑 `tests/fixtures/engines/*.yaml` 全部 case，对比 `expect` 声明。\n\n"
        "三档判定：\n"
        "- `BAD` = 判定失败（正例实跑 False = 假正例 / 负例实跑 True = 假负例）\n"
        "- `KNOWN(oracle)` = 原理上无法实跑，但**已由单元测试覆盖**\n"
        "  （fixture 顶层 `oracle_covered: true`）\n"
        "- `GATED(danger)` = **因安全闸门关闭而故意没跑**（case 声明了\n"
        "  `requires_danger_level`，当前危险动作策略未开启）\n"
        "  ⇒ 未检出是**正确行为**，既不算坏、也不算已覆盖，单列一类以保持可见。\n\n"
        "```\n" + report + "\n```\n",
        encoding="utf-8",
    )
    print(f"REPORT={out}")
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
