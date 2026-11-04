#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L3 离线聚合：把影子判据的归因账本变成「候选补丁该不该落地」的证据。

## 为什么需要这个脚本

`src/vulnclaw/core/shadow_predicate.py` 只做两件事：跑候选判据、把分歧写进
`_runtime_cache/attribution/predicate_attribution.jsonl`。**它刻意不判断候选判据
好坏**——那是这个脚本的活。

三层设计的完整链条是：

    L1 归因落盘（扫描期，零污染）
      ↓ 本脚本（离线，不碰 src/）
    L2 聚合出分歧样本与方向
      ↓ 人工 review + 定向 fixture
    L3 候选补丁 → scripts/predicate_mutation.py → scripts/benchmark.py
      ↓ 只有 benchmark Δ0 且分歧方向被确认才写回

## 它明确不做的事

- **不写 `src/`**。它只读 jsonl、只写 `docs/reports/` 与 stdout。
  改判据永远是人的动作，且必须配 benchmark 差分——这条分界线是
  2026-11-03 mutator 事故（`ast.unparse` 改写 `http_engines.py`，1696→1007 行）
  留下的直接教训。
- **不把 `divergence_rate` 当质量分**。候选判据与生产判据分歧 100% 不代表候选更好，
  只代表**这两套判据在打架**，需要人看样本。分歧 0% 反而更常见的原因是候选判据
  根本没生效（全 degraded 或采样全被跳过）。
- **不跨会话累计**。账本是 append-only，但这个脚本默认只统计**最近一次运行**
  对应的时间窗（`--since-minutes`），因为跨运行混统计会把「改了判据之后的分歧」
  和「改之前的分歧」加在一起，得出一个没有意义的平均值。

用法：
    python scripts/shadow_attribution_report.py
    python scripts/shadow_attribution_report.py --since-minutes 30 --md
    python scripts/shadow_attribution_report.py --ledger PATH --out PATH
输出：
    默认打印摘要；`--md` 或 `--out` 时输出 Markdown 报告。

## 为什么默认落在 `_runtime_cache/` 而不是 `docs/reports/`

`docs/reports/` 的入库政策是「能从当前树确定性再生」（见
`tests/test_generated_reports_guard.py` 的 A/B/C 分类）。这份报告的数字**取决于
本机跑过多少次扫描**，同一棵树在两台机器上必然不同 ⇒ 属于 B 类机器状态快照，
**入库只会让 git 长期携带一份"读到时已经是错的"数字**。
所以默认写 `_runtime_cache/attribution/SHADOW_ATTRIBUTION.md`（gitignored），
要入库必须显式 `--out docs/reports/...`，并自行承担登记分类的责任。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core.shadow_predicate import (  # noqa: E402
    ledger_path,
    summarize_records,
)

DEFAULT_OUT = ROOT / "_runtime_cache" / "attribution" / "SHADOW_ATTRIBUTION.md"


def load_records(path: Path) -> List[Dict[str, Any]]:
    """读 jsonl，**容忍坏行**（并发写可能撞出半行）。

    坏行不能静默吞掉：计数后写进报告，否则「账本 2000 行」和「解析出 12 行」
    之间那 1988 行就凭空消失了。
    """
    if not path.exists():
        return []
    records: List[Dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            records.append({"_corrupt": True, "raw": line[:120]})
            continue
        if isinstance(obj, dict):
            records.append(obj)
        else:
            records.append({"_corrupt": True, "raw": str(obj)[:120]})
    return records


def _ts(obj: Dict[str, Any]) -> float:
    """取记录时间戳（秒）。解析不出来返回 0 —— 让 --since 过滤把它排除。

    `attribute()` 写的是 `time.time()` 浮点秒；早期手工样本可能是 ISO 字符串，
    这里都兜住，兜不住就当 0。
    """
    ts = obj.get("ts")
    if isinstance(ts, (int, float)):
        return float(ts)
    if isinstance(ts, str):
        try:
            return float(ts)
        except ValueError:
            return 0.0
    return 0.0


def filter_since(records: Iterable[Dict[str, Any]], minutes: float) -> List[Dict[str, Any]]:
    if minutes <= 0:
        return list(records)
    cutoff = time.time() - minutes * 60.0
    return [r for r in records if _ts(r) >= cutoff]


def group_by_predicate(records: Iterable[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    buckets: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rec in records:
        if rec.get("_corrupt"):
            continue
        buckets[str(rec.get("predicate") or "<unnamed>")].append(rec)
    out: Dict[str, Dict[str, Any]] = {}
    for name, rows in buckets.items():
        stat = summarize_records(rows)
        # `summarize_records` 自己会带一份 by_predicate，按判据分解时再带一层
        # 会让输出变成「每个判据里又有全部判据」，第一版就是这样：
        # 单条记录打出了两层嵌套的 by_predicate。
        stat.pop("by_predicate", None)
        out[name] = stat
    return out


def divergence_samples(records: Iterable[Dict[str, Any]], limit: int = 10) -> List[Dict[str, Any]]:
    """把「生产判 False、影子判 True」和反方向分开列 —— 这两个方向的行动计划不同。

    - `primary=False → shadow=True`：生产漏报。候选更宽 ⇒ 需要确认新命中的是真漏洞
      （错报代价高）。
    - `primary=True → shadow=False`：生产误报。候选更窄 ⇒ 需要确认被排除的确实是噪声
      （漏报代价高）。
    把它们混在一个列表里看，会得到「分歧 40%」这种没有行动含义的数字。
    """
    widened: List[Dict[str, Any]] = []
    narrowed: List[Dict[str, Any]] = []
    for rec in records:
        if rec.get("_corrupt") or not rec.get("divergence"):
            continue
        if rec.get("primary") is False and rec.get("shadow") is True:
            widened.append(rec)
        elif rec.get("primary") is True and rec.get("shadow") is False:
            narrowed.append(rec)
    out = [{"direction": "生产漏报（候选更宽）", "rows": widened[:limit]}]
    out.append({"direction": "生产误报（候选更窄）", "rows": narrowed[:limit]})
    return out


def render_markdown(
    *,
    ledger: Path,
    total: int,
    corrupt: int,
    windowed: int,
    overall: Dict[str, Any],
    by_pred: Dict[str, Dict[str, Any]],
    samples: List[Dict[str, Any]],
    since_minutes: float,
) -> str:
    lines: List[str] = []
    lines.append("# 影子判据归因报告")
    lines.append("")
    lines.append(
        "> 本文件由 `scripts/shadow_attribution_report.py` 生成。"
        "它只读归因账本、只写报告，**不修改任何判据**。"
    )
    lines.append("")
    lines.append("## 一、账本概况")
    lines.append("")
    lines.append("| 项 | 值 |")
    lines.append("|---|---|")
    lines.append(f"| 账本路径 | `{ledger}` |")
    lines.append(f"| 时间窗 | {'全部' if since_minutes <= 0 else f'最近 {since_minutes:g} 分钟'} |")
    lines.append(f"| 解析出记录 | {total} |")
    lines.append(f"| 窗口内记录 | {windowed} |")
    lines.append(f"| 坏行（并发撞出的半行） | {corrupt} |")
    lines.append("")
    if not overall or int(overall.get("seen", 0) or 0) == 0:
        # 注意：`summarize_records([])` 返回的是**全零字典**不是空字典，
        # 所以只判 `not overall` 永远为假 —— 第一版就是这样，空账本打出一张
        # 全零表，看起来像"跑了但没分歧"，而真相是"根本没记录"。
        lines.append("**窗口内没有任何记录** ⇒ 无法判断候选判据。")
        lines.append("")
        lines.append("常见原因（按概率排序）：")
        lines.append("")
        lines.append("1. `SHADOW_PREDICATE_ENABLED=0` —— 影子判据被关掉了；")
        lines.append("2. 该路径根本没被扫描触发（没扫到带事件处理器反射的目标）；")
        lines.append("3. 采样档位过稀 —— `RECORD_SUMMARY` 只在分歧/降级或每 N 次才落一条；")
        lines.append("4. `--since-minutes` 窗口太窄，记录都在窗口之外。")
        lines.append("")
        return "\n".join(lines)

    lines.append("## 二、总体")
    lines.append("")
    lines.append("| 指标 | 值 | 含义 |")
    lines.append("|---|---|---|")
    lines.append(
        f"| seen | {overall.get('seen', 0)} | 候选判据被求值的次数 |"
    )
    lines.append(
        f"| concluded | {overall.get('concluded', 0)} | 成功给出布尔值的次数 |"
    )
    lines.append(
        f"| degraded | {overall.get('degraded', 0)} | 候选判据自己出错、无法判断的次数 |"
    )
    lines.append(
        f"| divergent | {overall.get('divergent', 0)} | 两套判据结论不一致的次数 |"
    )
    lines.append(
        f"| divergence_rate | {overall.get('divergence_rate', 0.0):.4f} | 分歧 / concluded，"
        "**不是质量分** |"
    )
    lines.append("")
    degraded = int(overall.get("degraded", 0))
    seen = int(overall.get("seen", 0)) or 1
    # 阈值取 `>= 0.5` 而不是 `> 0.5`：降级一半时，剩下那一半算出的 divergence_rate
    # 只代表一半样本，已经不能用来判断候选判据整体——此时该先修候选判据。
    if degraded / seen >= 0.5:
        lines.append(
            f"> ⚠️ **降级率 {degraded}/{seen} 达到一半以上** —— 先修候选判据，"
            "再看分歧。降级多说明样本根本走不到判定逻辑，此刻任何 divergence_rate 都不可信。"
        )
        lines.append("")

    lines.append("## 三、按判据分解")
    lines.append("")
    lines.append("| 判据 | seen | concluded | degraded | divergent | rate | 生产判真 | 影子判真 |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for name, stat in sorted(by_pred.items()):
        lines.append(
            f"| `{name}` | {stat.get('seen', 0)} | {stat.get('concluded', 0)} "
            f"| {stat.get('degraded', 0)} | {stat.get('divergent', 0)} "
            f"| {stat.get('divergence_rate', 0.0):.4f} "
            f"| {stat.get('primary_true', 0)} | {stat.get('shadow_true', 0)} |"
        )
    lines.append("")

    lines.append("## 四、分歧样本（按方向分开）")
    lines.append("")
    lines.append(
        "两个方向的行动计划不同：**生产漏报**要防错报（候选更宽），"
        "**生产误报**要防漏报（候选更窄）。混在一起看只会得到「分歧 40%」这种"
        "没有行动含义的数字。"
    )
    lines.append("")
    for group in samples:
        rows = group["rows"]
        lines.append(f"### {group['direction']} —— {len(rows)} 条样本")
        lines.append("")
        if not rows:
            lines.append("（窗口内无此类分歧）")
            lines.append("")
            continue
        lines.append("| 输入摘要 | 字符数 | 上下文 | 判据 |")
        lines.append("|---|---|---|---|")
        for rec in rows:
            lines.append(
                f"| `{rec.get('input_digest', '')}` | {rec.get('input_chars', 0)} "
                f"| {str(rec.get('context', ''))[:80]} | `{rec.get('predicate', '')}` |"
            )
        lines.append("")

    lines.append("## 五、下一步该做什么（本脚本不给结论，只给检查项）")
    lines.append("")
    lines.append("1. **先看降级**：`degraded > 0` 时先修候选判据，样本说明不了问题；")
    lines.append("2. **按方向抽样本**：从上表挑 3–5 条 digest，用 `--ledger` 原文件找回对应"
                 "输入（账本里存了 `input_digest` 前 12 位 sha256）；");
    lines.append("3. **定向 fixture**：把确认过的样本写进 `tests/fixtures/engines/*.yaml` 的"
                 "`cases:`，先让它**在旧判据上通过**（记录当前行为），再改判据；")
    lines.append("4. **差分**：`python scripts/predicate_mutation.py --run` 确认改动被杀得掉，"
                 "`python scripts/benchmark.py` 确认 `368 TP / 25 FN / 0 FP / 189 TN / 1 SKIP` 的 Δ0；")
    lines.append("5. **写回**：以上全部通过才动 `src/`。任何一步没做就写回，等于把"
                 "「猜测」直接部署成「判据」。")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "**口径边界**：本报告只统计账本里的采样记录，不是全量扫描结果；"
        "账本多进程并发写时可能出现行交错（每行仍完整）；"
        "`divergence_rate` 衡量的是两套判据的分歧程度，与「哪套更对」无关。"
    )
    lines.append("")
    return "\n".join(lines)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="影子判据归因账本的离线聚合报告")
    parser.add_argument("--ledger", default=None, help="归因账本路径（默认走 shadow_predicate.ledger_path()）")
    parser.add_argument("--since-minutes", type=float, default=0.0,
                        help="只统计最近 N 分钟（0 = 全部）")
    parser.add_argument("--limit", type=int, default=10, help="每个方向最多列多少条样本")
    parser.add_argument("--md", action="store_true", help="输出 Markdown（否则只打印一行摘要）")
    parser.add_argument("--out", default=None,
                        help=f"写入文件（默认 {DEFAULT_OUT.relative_to(ROOT)}，配合 --md）")
    args = parser.parse_args(argv)

    ledger = Path(args.ledger) if args.ledger else ledger_path()
    raw = load_records(ledger)
    corrupt = sum(1 for r in raw if r.get("_corrupt"))
    windowed = filter_since([r for r in raw if not r.get("_corrupt")], args.since_minutes)
    overall = summarize_records(windowed)
    by_pred = group_by_predicate(windowed)
    samples = divergence_samples(windowed, limit=max(1, args.limit))

    if not args.md and not args.out:
        print(f"LEDGER={ledger}")
        print(f"RECORDS={len(raw)} CORRUPT={corrupt} WINDOW={len(windowed)}")
        print(json.dumps(overall, ensure_ascii=False, sort_keys=True))
        for name, stat in sorted(by_pred.items()):
            print(f"  {name}: {json.dumps(stat, ensure_ascii=False, sort_keys=True)}")
        return 0

    text = render_markdown(
        ledger=ledger,
        total=len(raw),
        corrupt=corrupt,
        windowed=len(windowed),
        overall=overall,
        by_pred=by_pred,
        samples=samples,
        since_minutes=args.since_minutes,
    )
    target = Path(args.out) if args.out else DEFAULT_OUT
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(target)
    print(f"WROTE {target} ({len(text.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
