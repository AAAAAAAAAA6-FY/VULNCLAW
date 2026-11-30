# -*- coding: utf-8 -*-
"""守卫：资产增量监控编排（scripts/asset_monitor.py）。

覆盖闭环清单「增量/资产监控」的最小验收面（≥6 条）：
  1. 两份相同报告 ⇒ 零产出物（无告警、无复扫清单）且退出码 0
  2. 新增端点 ⇒ 复扫任务清单包含该 URL（每端点一行）
  3. 新增 finding ⇒ 告警 JSONL 可解析且带 ts / kind=findings_delta
  4. rescan 默认 dry-run ⇒ 不产生子进程副作用
  5. alert 文件逐行合法 JSON（追加语义，两轮两行）
  6. CLI --help 退出 0
  7. 输入缺文件 ⇒ 退出码 2
  8. --exec 才真正执行复扫命令（dry-run 的反例对照）
  9. diff 口径与 report_generator._scan_diff_vs_baseline 对齐（防口径漂移守卫）
"""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "asset_monitor.py"
REPORT_GENERATOR = REPO_ROOT / "src" / "vulnclaw" / "core" / "report_generator.py"

BASE_ENDPOINTS = [
    {"url": "http://demo.local/"},
    {"url": "http://demo.local/login"},
]
BASE_JS_ENDPOINTS = ["http://demo.local/static/app.js"]
BASE_VULNS = [
    {"url": "http://demo.local/login", "type": "sqli", "severity": "High"},
]


def _write_json(path: Path, obj) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, ensure_ascii=False)


def _report(crawled=None, js=None, vulns=None, scan_time="2026-11-23T10:00:00"):
    return {
        "target": "http://demo.local",
        "scan_time": scan_time,
        "crawled_endpoints": list(BASE_ENDPOINTS) if crawled is None else crawled,
        "js_endpoints": list(BASE_JS_ENDPOINTS) if js is None else js,
        "vulnerabilities": list(BASE_VULNS) if vulns is None else vulns,
    }


def _run(args, cwd=None):
    return subprocess.run(
        [sys.executable, str(SCRIPT)] + [str(a) for a in args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(cwd) if cwd else str(REPO_ROOT),
        timeout=180,
    )


def _load_module():
    spec = importlib.util.spec_from_file_location("asset_monitor_under_test", str(SCRIPT))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rescan_files(rescan_dir: Path):
    return sorted(rescan_dir.glob("rescan_targets_*.txt"))


def test_1_identical_reports_zero_artifacts_no_alert(tmp_path):
    rep = _report()
    prev, curr = tmp_path / "prev.json", tmp_path / "curr.json"
    _write_json(prev, rep)
    _write_json(curr, rep)
    alert = tmp_path / "alerts.jsonl"
    rescan_dir = tmp_path / "rescan"
    r = _run(["--prev", prev, "--curr", curr, "--rescan-dir", rescan_dir, "--alert-file", alert])
    assert r.returncode == 0, r.stderr
    assert "NO_DIFF" in r.stdout
    assert not alert.exists(), "相同报告不得产生告警文件"
    assert not rescan_dir.exists() or not _rescan_files(rescan_dir), "相同报告不得产生复扫清单"


def test_2_new_endpoint_creates_rescan_task_with_url(tmp_path):
    prev, curr = tmp_path / "prev.json", tmp_path / "curr.json"
    _write_json(prev, _report())
    _write_json(curr, _report(crawled=BASE_ENDPOINTS + [{"url": "http://demo.local/admin"}]))
    rescan_dir = tmp_path / "rescan"
    r = _run(["--prev", prev, "--curr", curr, "--rescan-dir", rescan_dir])
    assert r.returncode == 0, r.stderr
    assert "DIFF" in r.stdout
    files = _rescan_files(rescan_dir)
    assert len(files) == 1, "新增端点应恰好产生一份复扫清单"
    lines = [l for l in files[0].read_text(encoding="utf-8").splitlines() if l.strip()]
    assert lines == ["http://demo.local/admin"], "清单应每端点一行且只含新增 URL"


def test_3_new_finding_writes_parseable_alert_with_ts(tmp_path):
    prev, curr = tmp_path / "prev.json", tmp_path / "curr.json"
    _write_json(prev, _report())
    _write_json(curr, _report(vulns=BASE_VULNS + [
        {"url": "http://demo.local/admin", "type": "xss", "severity": "High"}]))
    alert = tmp_path / "alerts.jsonl"
    r = _run(["--prev", prev, "--curr", curr, "--alert-file", alert])
    assert r.returncode == 0, r.stderr
    assert alert.exists(), "有差异时必须写告警"
    rec = json.loads(alert.read_text(encoding="utf-8").splitlines()[-1])
    assert rec.get("kind") == "findings_delta"
    assert isinstance(rec.get("ts"), str) and rec["ts"], "告警必须带 ts"
    assert rec.get("findings_new") == 1
    assert {"url": "http://demo.local/admin", "type": "xss", "severity": "High"} in rec.get("findings_new_list", [])
    assert len(rec.get("findings_new_list", [])) <= 200


def test_4_rescan_default_dry_run_no_subprocess_side_effect(tmp_path):
    prev, curr = tmp_path / "prev.json", tmp_path / "curr.json"
    _write_json(prev, _report())
    _write_json(curr, _report(crawled=BASE_ENDPOINTS + [{"url": "http://demo.local/admin"}]))
    marker = tmp_path / "marker_dryrun.txt"
    py = str(sys.executable).replace("\\", "/")
    out = str(marker).replace("\\", "/")
    template = ('"' + py + '" -c "import sys,pathlib; '
                'pathlib.Path(sys.argv[1]).write_text(sys.argv[2])" ' + out + ' {url}')
    r = _run(["--prev", prev, "--curr", curr, "--rescan-dir", tmp_path / "rescan",
              "--rescan-cmd", template])
    assert r.returncode == 0, r.stderr
    assert "[dry-run]" in r.stdout, "默认必须是 dry-run"
    assert "http://demo.local/admin" in r.stdout, "dry-run 打印的命令应已含 {url} 替换结果"
    assert not marker.exists(), "默认 dry-run 不产生子进程副作用"


def test_5_alert_file_lines_all_valid_json_append(tmp_path):
    prev = tmp_path / "prev.json"
    _write_json(prev, _report())
    alert = tmp_path / "alerts.jsonl"
    for i, (vurl, vtype) in enumerate([("http://demo.local/a", "xss"), ("http://demo.local/b", "ssrf")]):
        curr = tmp_path / ("curr%d.json" % i)
        _write_json(curr, _report(vulns=BASE_VULNS + [{"url": vurl, "type": vtype, "severity": "High"}]))
        r = _run(["--prev", prev, "--curr", curr, "--alert-file", alert])
        assert r.returncode == 0, r.stderr
    lines = [l for l in alert.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(lines) == 2, "JSONL 追加语义：两轮两行，不覆盖"
    recs = [json.loads(l) for l in lines]  # 逐行合法 JSON（解析失败即测试失败）
    assert all(rec.get("kind") == "findings_delta" and rec.get("ts") for rec in recs)


def test_6_cli_help_exit_zero():
    r = _run(["--help"])
    assert r.returncode == 0
    assert "asset_monitor" in r.stdout


def test_7_missing_input_file_exit_2(tmp_path):
    r = _run(["--prev", tmp_path / "nope.json", "--curr", tmp_path / "curr.json"])
    assert r.returncode == 2, "输入缺文件必须退出码 2"
    assert "ERROR" in r.stderr


def test_8_exec_mode_actually_runs_command(tmp_path):
    prev, curr = tmp_path / "prev.json", tmp_path / "curr.json"
    _write_json(prev, _report())
    _write_json(curr, _report(crawled=BASE_ENDPOINTS + [{"url": "http://demo.local/admin"}]))
    marker = tmp_path / "marker_exec.txt"
    py = str(sys.executable).replace("\\", "/")
    out = str(marker).replace("\\", "/")
    template = ('"' + py + '" -c "import sys,pathlib; '
                'pathlib.Path(sys.argv[1]).write_text(sys.argv[2])" ' + out + ' {url}')
    r = _run(["--prev", prev, "--curr", curr, "--rescan-dir", tmp_path / "rescan",
              "--rescan-cmd", template, "--exec"])
    assert r.returncode == 0, r.stderr
    assert marker.exists(), "--exec 必须真正执行命令"
    assert "http://demo.local/admin" in marker.read_text(encoding="utf-8"), "{url} 必须被替换"


def test_9_diff_caliber_matches_report_generator():
    """口径防漂移：asset_monitor 的 diff 必须与 _scan_diff_vs_baseline 同口径。"""
    src = REPORT_GENERATOR.read_text(encoding="utf-8")
    for marker in ('"crawled_endpoints"', '"js_endpoints"', '"vulnerabilities"',
                   '"endpoints_new_list"', '"findings_new_list"', "_scan_diff_vs_baseline"):
        assert marker in src, "口径漂移：report_generator 缺 " + marker
    mod = _load_module()
    prev = _report()
    curr = _report(
        crawled=BASE_ENDPOINTS + [{"url": "http://demo.local/admin"}],
        vulns=BASE_VULNS + [{"url": "http://demo.local/login", "type": "xss", "severity": "Medium"}],
    )
    d = mod.diff_reports(prev, curr)
    assert d["endpoints_new"] == 1 and d["endpoints_new_list"] == ["http://demo.local/admin"]
    assert d["findings_new"] == 1
    d2 = mod.diff_reports(curr, prev)
    assert d2["endpoints_lost"] == 1 and d2["endpoints_lost_list"] == ["http://demo.local/admin"]
    assert d2["findings_lost"] == 1
    for k in ("endpoints_new", "endpoints_lost", "findings_new", "findings_lost",
              "endpoints_new_list", "endpoints_lost_list", "findings_new_list",
              "findings_lost_list", "baseline_scan_time", "current_scan_time"):
        assert k in d, "缺同口径字段 " + k
    assert d["baseline_scan_time"] == prev["scan_time"]
    assert d["current_scan_time"] == curr["scan_time"]
