# -*- coding: utf-8 -*-
"""tests/test_gt_matrix_plan.py —— 基线矩阵计划器 + gt_check 噪声闸门。

为什么要测这两件事：
  · 矩阵计划器**必须默认不扫描**（用户明确要求暂不扫描），但要把
    (target, wall) 的 env/cmd 算对，否则真跑那天整张表都是错的；
  · gt_check 的召回闸门只管「有没有找到」，还要一条独立的「噪声预算」闸门，
    否则 疑似/OOB 噪声涨到 50 条也能拿 recall=100% 当合格。
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable


def _run(args, cwd=ROOT):
    return subprocess.run([PY, '-X', 'utf8'] + args, cwd=str(cwd),
                          capture_output=True, text=True,
                              stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
                          encoding='utf-8', errors='replace')


def test_plan_json_is_dry_run_and_carries_wall_env():
    proc = _run(['scripts/gt_matrix.py', '--walls', '900,1800',
                 '--targets', 'scripts/gt/testasp.json', '--plan-json'])
    assert proc.returncode == 0, proc.stderr
    plan = json.loads(proc.stdout)
    assert plan['execute'] is False, '默认必须是 dry-run，不能因为参数缺失就真扫'
    rows = plan['rows']
    assert len(rows) == 2, '每个墙钟一行'
    assert [r['wall_s'] for r in rows] == [900, 1800]
    for r in rows:
        assert r['env']['PROFILE_SCAN_TIMEOUT_S'] == str(r['wall_s']), \
            '墙钟必须真的进 env，否则矩阵跑出来的点不是这个墙钟'
        assert r['env']['SCAN_COMPLETENESS_MODE'] == '1', '基线必须在完整性模式下跑（否则不可比）'
        assert '--no-proxy' in r['cmd'] and 'scan.py' in r['cmd'][-1] or 'scan.py' in r['cmd']
        assert r['target'].startswith('http'), r['target']


def test_dry_run_prints_no_execution_marker():
    proc = _run(['scripts/gt_matrix.py', '--walls', '900',
                 '--targets', 'scripts/gt/testasp.json'])
    assert proc.returncode == 0, proc.stderr
    assert '未执行任何扫描' in proc.stdout
    assert 'matrix] ' not in proc.stdout, 'dry-run 不得进入执行路径'


def _mk_case(tmp_path, vulns):
    rep = tmp_path / 'report.json'
    rep.write_text(json.dumps({'target': 'http://t/', 'vulnerabilities': vulns},
                              ensure_ascii=False), encoding='utf-8')
    gt = tmp_path / 'gt.json'
    gt.write_text(json.dumps({'target': 'http://t/', 'expected': [
        {'id': 'A', 'type': 'XSS', 'url_contains': '/search'}],
        'excluded': []}, ensure_ascii=False), encoding='utf-8')
    return rep, gt


def test_gt_check_noise_gate_exit_codes(tmp_path):
    hit = {'type': 'XSS(反射)', 'url': 'http://t/search', 'severity': 'High'}
    noise = [{'type': 'SSRF-OOB盲打待确认(DNS外带)', 'url': 'http://t/x',
              'severity': 'Medium'} for _ in range(3)]
    rep, gt = _mk_case(tmp_path, [hit] + noise)
    ok = _run(['scripts/gt_check.py', '--report', str(rep), '--gt', str(gt),
               '--min-recall', '1.0', '--max-noise', '10'])
    assert ok.returncode == 0, ok.stderr + ok.stdout
    assert 'noise gate ok' in ok.stdout
    bad = _run(['scripts/gt_check.py', '--report', str(rep), '--gt', str(gt),
                '--min-recall', '1.0', '--max-noise', '1'])
    assert bad.returncode == 2, '噪声超预算必须退出码 2（与召回失败 1 区分）'
    assert 'NOISE GATE FAILED' in bad.stderr


def test_gt_check_json_out_writes_payload(tmp_path):
    hit = {'type': 'XSS(反射)', 'url': 'http://t/search', 'severity': 'High'}
    rep, gt = _mk_case(tmp_path, [hit])
    out = tmp_path / 'score.json'
    proc = _run(['scripts/gt_check.py', '--report', str(rep), '--gt', str(gt),
                 '--json', '--json-out', str(out)])
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(out.read_text(encoding='utf-8'))
    assert payload['recall'] == 1.0 and payload['tp'] == 1

def test_resume_skips_only_successful_points(tmp_path):
    """--resume 只跳过 note=='ok' 的点；失败点必须重跑（否则矩阵永远缺洞）。"""
    out = tmp_path / 'prev.json'
    out.write_text(json.dumps({'rows': [
        {'target': 'http://testasp.vulnweb.com', 'wall_s': 900, 'note': 'ok', 'recall': 1.0},
        {'target': 'http://testasp.vulnweb.com', 'wall_s': 1800, 'note': 'no_report'},
    ]}, ensure_ascii=False), encoding='utf-8')
    proc = _run(['scripts/gt_matrix.py', '--walls', '900,1800',
                 '--targets', 'scripts/gt/testasp.json',
                 '--out-json', str(out), '--resume', '--plan-json'])
    assert proc.returncode == 0, proc.stderr
    plan = json.loads(proc.stdout)
    walls = [r['wall_s'] for r in plan['rows']]
    assert walls == [1800], f'只应补跑失败点，实际 {walls}'