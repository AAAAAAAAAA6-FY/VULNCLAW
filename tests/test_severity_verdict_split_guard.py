# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：headline 严重度必须分「全部」与「已确认」两轨，且漏洞列表要标出待复核。

## 事故（2026-11-05 testasp 实扫，02:23 与 03:42 两轮）

同一个数字在报告里被读成两个不同意思：

```
Cross verification complete: 11/11 confirmed     ← 读起来像「11 条全确认」
Critical: 0 / High: 4 / Medium: 3 / Low: 6       ← 不分 verdict，把待复核也算进去
漏洞列表（前 10 条）:
   3. [High] .NET 反序列化注入-Json.NET …          ← verdict=confirm
   4. [High] 缺少安全头: Strict-Transport-Security ← verdict=pending_review，但看不出来
```

**三处口径断裂**（`文件:行号` 均可核对）：

1. `verified_count` 在 **9 个分支**都 `+= 1`（含「证据不足保留」「SQL 规则兜底」
   「验证异常兜底」），但总结文案写的是 `N/M confirmed` ⇒ 文案在说谎。
2. `phases_report.py` 的 `severity_stats` 三次重算（`:758-769` / `:1185-1197` / `:994`）
   **零处读 `verdict`** ⇒ 上游终稿门明明把条目分成了 `confirm` / `pending_review`
   （`phases_verify.py:3370`），headline 却没分桶。实测：`High=5` 里只有 **2** 条
   `verdict="confirm"`。
3. `report_generator.py::_is_pending_review` **只扫文本**、不读 `verdict` 字段 ⇒
   HTML「待人工复核」卡片显示 **1** 条，实际 **12** 条（漏判 11/12）。

## 判据为什么这么写

- **不能只断言「新键存在」** —— 那用 `report["severity_stats_confirmed"] = {}` 也能过。
  必须断言**数值关系**：`confirmed[High] == len([v for v in vulns if verdict=="confirm"
  and severity=="High"])`，且 `confirmed[k] <= all[k]`。
- **必须有反向对照**：`verdict=confirm` 的条目在两个口径里都必须被计入，
  否则「把所有条目都排除」这种改法也能让 `confirmed` 变小而看起来"修好了"。
- **`_is_pending_review` 两路取并集**，所以还要测「只有文本、没有 verdict」的老数据
  仍然判 True（否则兼容性被破坏，老报告与外部导入数据会突然不再标待复核）。

零外网依赖：全部本地字典 + 直接调生产函数。
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
REPORT_PY = REPO_ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_report.py"
GEN_PY = REPO_ROOT / "src" / "vulnclaw" / "core" / "report_generator.py"
VERIFY_PY = REPO_ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_verify.py"
RUNNER_PY = REPO_ROOT / "src" / "vulnclaw" / "runners" / "scan_runner.py"


def _vuln(sev, verdict, vtype="x"):
    return {"type": vtype, "severity": sev, "verdict": verdict,
            "url": "http://t/", "parameter": "id"}


# ---------------------------------------------------------------------------
# 1) `_is_pending_review`：结构化字段与文本两路取并集
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("vuln,expected", [
    (_vuln("High", "pending_review"), True),          # 结构化字段（终稿门写的就是这个）
    (_vuln("High", "confirm"), False),                # 已确认的不得被判成待复核
    (_vuln("High", "likely"), False),
    ({"type": "x", "severity": "High", "ai_verdict": "待人工复核（LLM降级）"}, True),
    ({"type": "x", "severity": "High", "verification_method": "local_fallback"}, False),
    ({}, False),
])
def test_is_pending_review_reads_verdict_field(vuln, expected):
    """事故形态：12 条 `verdict=pending_review` 只有 1 条被认出来。

    两路都钉住：漏「结构化字段」＝卡上只显示 1 条；漏「中文文本」＝老数据不再标待复核。
    """
    from vulnclaw.core.report_generator import _is_pending_review

    assert _is_pending_review(vuln) is expected, (
        f"_is_pending_review({vuln}) 应为 {expected} —— "
        "漏掉 verdict 字段会让 12 条待复核只显示 1 条"
    )


# ---------------------------------------------------------------------------
# 2) severity 分轨：直接跑生产的分轨代码，断言数值关系
# ---------------------------------------------------------------------------
def _run_split(monkeypatch, vulns):
    """直接调**生产的分轨纯函数**。

    ⚠️ 早期版本想用 `ast.get_source_segment` 把 `_generate_report` 里的分轨块抠出来
    `exec`，结果 `IndentationError: unindent does not match any outer indentation level`
    —— 嵌套 try 块的源码切片不保证可独立编译。教训：**测生产函数，不要切生产源码**。
    """
    from vulnclaw.ai.orchestration.phases.phases_report import split_severity_by_verdict

    sc_conf, vs = split_severity_by_verdict(vulns)
    return {"severity_stats_confirmed": sc_conf, "verdict_stats": vs,
            "severity_stats": _all_stats(vulns)}


def _all_stats(vulns):
    from vulnclaw.ai.orchestration.phases.phases_report import _norm_severity, _SEVERITY_BUCKETS

    out = dict.fromkeys(_SEVERITY_BUCKETS, 0)
    for v in vulns:
        if isinstance(v, dict):
            out[_norm_severity(v.get("severity"))] += 1
    return out


def test_confirmed_split_is_a_true_subset(monkeypatch):
    """分轨必须是「全部」的**真子集**，且逐档可核对。

    只断言「键存在」没用（`{}` 也能过）。这里断言：
      ① 每档 confirmed <= all；
      ② High 档 confirmed == `verdict=="confirm" and severity=="High"` 条数；
      ③ 至少一档 confirmed < all（否则等于没分桶）。
    """
    vulns = [
        _vuln("High", "confirm"), _vuln("High", "confirm"),
        _vuln("High", "pending_review"), _vuln("High", "pending_review"),
        _vuln("High", "pending_review"),
        _vuln("Medium", "pending_review"),
        _vuln("Low", "pending_review"),
    ]
    rep = _run_split(monkeypatch, vulns)

    allsc = rep["severity_stats"]
    conf = rep["severity_stats_confirmed"]
    assert allsc["High"] == 5, allsc
    assert conf["High"] == 2, (
        f"已确认 High 应为 2（只有两条 verdict=confirm），实得 {conf['High']}"
    )
    for k in allsc:
        assert conf.get(k, 0) <= allsc.get(k, 0), (k, allsc, conf)
    assert conf["High"] < allsc["High"], "分轨没有比总数小 ⇒ 实际上没分桶"

    # 反向对照：verdict=confirm 的条目**必须**被计入（不是「全都排除」的粗暴改法）
    rep2 = _run_split(monkeypatch, [_vuln("Critical", "confirm")])
    assert rep2["severity_stats_confirmed"]["Critical"] == 1, rep2
    assert rep2["severity_stats"]["Critical"] == 1, rep2


def test_verdict_stats_covers_all_four_buckets(monkeypatch):
    """`verdict_stats` 四个桶都要在，且总数等于条目数（不许静默丢档）。"""
    vulns = [_vuln("High", "confirm"), _vuln("High", "pending_review"),
             _vuln("High", "likely"), _vuln("High", "suspicious")]
    rep = _run_split(monkeypatch, vulns)
    vs = rep["verdict_stats"]
    assert vs["confirm"] == 1 and vs["pending_review"] == 1
    assert vs["likely"] == 1 and vs["suspicious"] == 1
    assert sum(vs.values()) == len(vulns), (vs, len(vulns))


# ---------------------------------------------------------------------------
# 3) 静态层：三处改动都必须在源码里（防止被回滚）
# ---------------------------------------------------------------------------
def test_report_writes_confirmed_split():
    src = REPORT_PY.read_text(encoding="utf-8")
    assert 'report["severity_stats_confirmed"]' in src
    assert 'report["verdict_stats"]' in src
    # 旧键语义不得被改写（dashboard/mcp 四个消费方还在读它）
    assert 'report["severity_stats"] = _sc' in src


def test_verified_count_vs_confirmed_count_are_distinct():
    """`verified_count` 与 `confirmed_count` 必须各存在，且确认计数只加一次。

    事故：9 个分支都 `verified_count += 1`，文案却写成 `N/M confirmed`。
    """
    src = VERIFY_PY.read_text(encoding="utf-8")
    assert "confirmed_count = 0" in src, "没有独立的确认计数 ⇒ 文案仍会虚高"
    # 只允许在真确认分支（verify_passed 那段）加一次，并带差分降级守卫
    bumps = re.findall(r"confirmed_count \+= 1", src)
    assert len(bumps) == 1, f"confirmed_count 被加了 {len(bumps)} 次（应只 1 次）"
    assert "if not _differential_demoted:" in src, (
        "缺差分降级守卫 ⇒ 降级条目会被数成已确认（历史上出现过 2/1 不可能值）"
    )
    assert "验证收口口径" in src, "缺补充口径行 ⇒ 「N/M confirmed」仍会被读成「全确认」"


def test_runner_tags_pending_review_in_vuln_list():
    """漏洞列表必须能看出哪条是待复核（只打 severity 等于把两类混在一起）。"""
    src = RUNNER_PY.read_text(encoding="utf-8")
    assert "_verdict_tag(" in src, "列表行没有 verdict 标记"
    assert '"pending_review": "待人工复核"' in src
    # 反向对照：已确认时**不得**追加标记（否则绝大多数报告的输出都会变）
    assert '_vd in ("confirm", "confirmed")' in src, (
        "缺「已确认不追加标记」的短路 ⇒ 大量报告输出会凭空多出后缀"
    )
    # 且不得为此新增 module-level 全局（`test_scan_runner_phases.py` 的铁律）
    tree = ast.parse(src)
    mod_level = {t.id for stmt in tree.body if isinstance(stmt, ast.Assign)
                 for t in stmt.targets if isinstance(t, ast.Name)}
    assert "_VERDICT_TAG_SKIP" not in mod_level, (
        "为了这个标记新增了 module-level 全局 —— 违反 test_no_new_mutable_module_globals"
    )
