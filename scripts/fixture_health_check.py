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
            try:
                # ⚠️ 2026-10-09 修缺陷 E：`--quiet` **只静默正常输出**，错误必须可见。
                #   原先 `redirect_stdout` 把 `benchmark.py` 那句 `print(异常)` 一起吞了
                #   ⇒ 异常完全不可观察。现在 benchmark 侧改走 `logger.error`（写 stderr），
                #   本处的 redirect_stdout **影响不到**它 ⇒ 错误在任何模式下都可见。
                if args.quiet:
                    with redirect_stdout(io.StringIO()):
                        hit = bool(_run_case(dict(case, module=spec["module"]), engine, loop))
                else:
                    hit = bool(_run_case(dict(case, module=spec["module"]), engine, loop))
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

    lines = [f"FIXTURE_CASES={total} POSITIVE={pos} NEGATIVE={neg} BAD={len(bad)} ORACLE_COVERED={len(known)}"]
    lines += [f"  BAD  {name}::{cid}  -> {why}" for name, cid, why in bad]
    lines += [f"  KNOWN(oracle)  {name}::{cid}  -> {why}" for name, cid, why in known]
    report = "\n".join(lines)
    print(report)
    # 落盘报告：即使调用方把退出码 1 当失败，报告文件仍可读
    out = Path(args.report) if args.report else (ROOT / "docs" / "reports" / "FIXTURE_HEALTH.md")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "# fixture 健康检查报告\n\n"
        "实跑 `tests/fixtures/engines/*.yaml` 全部 case，对比 `expect` 声明。\n"
        "BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。\n\n"
        "```\n" + report + "\n```\n",
        encoding="utf-8",
    )
    print(f"REPORT={out}")
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
