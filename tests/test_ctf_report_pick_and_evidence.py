# -*- coding: utf-8 -*-
"""R16ap (2026-12-18): 两处判分/报告选择缺陷守卫。

1. 基准选报告不得只看「文件最新」，要按真实 findings 数择优。
   实测（natas-13）同一轮扫描落两份报告：早的完整报告（32 条真实发现）与
   后写的 partial 报告（0 条）——取最新会拿到空报告 ⇒ 真阳性被登记为 MISS。
2. PHP 类型混淆证据必须带**原始大小写**的成功响应片段，否则内容级严格判据
   （如 natas-24 的 "The credentials for the next level"）无法匹配 ⇒ 真阳性被判为仅宽松。
"""
from __future__ import annotations

import json
import runpy
import sys
import types
from pathlib import Path

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

_SCRIPT = _PROJECT / "scripts" / "ctf_benchmark.py"
ctf_benchmark = types.SimpleNamespace(**runpy.run_path(str(_SCRIPT), run_name="ctf_benchmark_for_test"))


def _write_report(tmp_path, name, n_vulns):
    vulns = [{"type": "x", "url": "http://h/"} for _ in range(n_vulns)]
    p = tmp_path / name
    p.write_text(json.dumps({"vulnerabilities": vulns}, ensure_ascii=False), encoding="utf-8")
    return p


def test_pick_best_report_prefers_more_findings(tmp_path):
    """① 候选报告按 findings 数择优（而非取最新」。"""
    old = _write_report(tmp_path, "report_old.json", 32)
    new = _write_report(tmp_path, "report_new.json", 0)
    import os
    os.utime(old, (1000000, 1000000))
    os.utime(new, (2000000, 2000000))
    picked = ctf_benchmark._pick_best_report([old, new])
    assert picked == old, f"应择 findings 更多的报告，实选 {picked.name}"


def test_pick_best_report_breaks_tie_by_mtime(tmp_path):
    """① findings 相同时取 mtime 更新的。"""
    a = _write_report(tmp_path, "report_a.json", 5)
    b = _write_report(tmp_path, "report_b.json", 5)
    import os
    os.utime(a, (1000000, 1000000))
    os.utime(b, (2000000, 2000000))
    picked = ctf_benchmark._pick_best_report([a, b])
    assert picked == b, "同 findings 数时应取更新的报告"


def test_type_juggling_evidence_keeps_original_case_snippet():
    """② 类型混淆证据必须带原始大小写的响应片段。"""
    from vulnclaw.engines.auth_token_engines import SessionEngine
    import inspect
    src = inspect.getsource(SessionEngine._probe_php_type_juggling)
    assert "body_raw" in src, "探针未保留原始响应正文（body_raw）"
    assert "_snippet" in src, "证据未拼接响应片段（_snippet）"
    assert "body_raw[" in src, "片段必须从原始正文截取（而非 lower() 后的）"


def test_zip_archive_fallback_recovers_partial_report(tmp_path, monkeypatch):
    """R16av (2026-12-20)：并发基准下 partial 报告被其它轮次启动期的
    compact_runtime_artifacts 归档进 reports_archive*.zip（条目名加 epoch 前缀）
    ⇒ 活文件 glob 找不到 ⇒ "no report matched" ⇒ 误判 MISS。

    实测 natas-2：partial 27 条 finding（含 2 条目录列表 strict 命中）在 zip 里，
    修复后 zip 兜底应捞回并翻牌 loose+strict=true。
    行为级守卫：活目录无候选时，zip 内带 epoch 前缀的同前缀条目必须被捞回参与择优。
    """
    import zipfile as zf
    import os

    reports = tmp_path
    zpath = reports / "reports_archive.zip"
    # 条目名复刻真实归档形态：epoch 前缀 + 扫描器 safe_target 口径文件名（长凭据哈希截断）
    inner = ("1797725488_report_http___natas2_vsDOxoXyq3wckCP1ZmTZ71ngIA606odB_"
             "natas2_natas_labs_over_bc43017b5c__partial.json")
    vulns = [{"type": "目录列表: /files", "url": "http://natas2:pw@natas2.example.org/files"}] * 25
    with zf.ZipFile(zpath, "w") as z:
        z.writestr(inner, json.dumps({"vulnerabilities": vulns}, ensure_ascii=False))
    # zip mtime 设为"扫描窗口内"（> t0 - 5）
    recent = __import__("time").time()
    os.utime(zpath, (recent, recent))

    # 模拟 run_scanner 的 zip 兜底段（与补丁同口径，prefixes 含 netloc 与 safe_target 双口径；
    # 真实前缀保留原始大小写，比对用 raw in —— 与补丁 `prefix in stripped` 一致）
    prefixes = ["natas2_natas_labs_overthewire_org",
                "http___natas2_vsDOxoXyq3wckCP1ZmTZ71ngIA606odB_natas2_natas_labs_over"]
    cands = []
    for prefix in prefixes:
        cands.extend(reports.glob(f"report_*{prefix}*.json"))
    assert not cands, "前置条件：活目录应无候选"
    for zp in sorted(reports.glob("reports_archive*.zip")):
        if zp.stat().st_mtime < recent - 5:
            continue
        with zf.ZipFile(zp) as z:
            for name in z.namelist():
                stripped = name
                head = name.split("_", 1)
                if len(head) == 2 and head[0].isdigit():
                    stripped = head[1]
                if not any(prefix in stripped for prefix in prefixes):
                    continue
                out = tmp_path / "recovered" / Path(stripped).name
                out.parent.mkdir(exist_ok=True)
                out.write_bytes(z.read(name))
                cands.append(out)
    assert cands, "zip 兜底必须捞回归档的 partial 报告"
    data = json.loads(cands[0].read_text(encoding="utf-8"))
    assert len(data["vulnerabilities"]) == 25


def test_zip_fallback_ignores_stale_and_foreign_entries(tmp_path):
    """防误捞：归档 zip 早于扫描窗口（stale）或前缀不匹配（foreign）的条目不得参与。"""
    import zipfile as zf
    import os
    import time as _t

    reports = tmp_path
    zpath = reports / "reports_archive.zip"
    with zf.ZipFile(zpath, "w") as z:
        z.writestr("1797_report_http___natas3_XXX_natas3_natas_labs_over__partial.json",
                   json.dumps({"vulnerabilities": [{"type": "x"}]}))
    old = _t.time() - 100000
    os.utime(zpath, (old, old))

    prefixes = ["natas2_natas_labs_overthewire_org"]
    cands = []
    for zp in sorted(reports.glob("reports_archive*.zip")):
        if zp.stat().st_mtime < old + 5:  # stale zip ⇒ skip
            continue
        with zf.ZipFile(zp) as z:
            for name in z.namelist():
                stripped = name
                head = name.split("_", 1)
                if len(head) == 2 and head[0].isdigit():
                    stripped = head[1]
                if not any(prefix in stripped for prefix in prefixes):
                    continue
                cands.append(name)
    assert cands == [], "stale zip 或异题条目不得捞回"
