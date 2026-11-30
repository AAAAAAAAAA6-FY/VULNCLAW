#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""墙钟 x GT 基线矩阵（P0-2）。

为什么要这张表
---------------
实测同一目标 testasp：1834s / 2053s 两轮召回 100%（1/1），2400s 一轮召回 0/1。
召回不是墙钟的单调函数，而是「队列有没有 drain 完」的函数；只报单轮成绩
无法区分「扫描器能力」与「预算编排失误」。
⇒ 必须成矩阵跑，把 (target, wall) → (recall, noise, findings, elapsed) 钉成基线，
  之后任何编排改动都用同一矩阵复跑比对，回归才有数而不是靠感觉。

安全默认
--------
**默认 dry-run**：只打印计划，不发起任何扫描（用户 2026-11-19 明确要求暂不扫描）。
真跑必须显式 `--execute`，会串行发起 len(targets) x len(walls) 次扫描，
总耗时约 Σ墙钟 + 收尾，请在无人使用机器时执行。

用法
----
  python scripts/gt_matrix.py --plan-json                 # 计划（机器可读）
  python scripts/gt_matrix.py --walls 1200,1800,2400       # 计划（人读）
  python scripts/gt_matrix.py --walls 1800,2400 --execute   # 真跑并写基线表
"""
import sys as _sys

# Layout guard (tests/test_layout_guard.py) forbids __pycache__ in scripts/.
_sys.dont_write_bytecode = True

import argparse  # noqa: E402
import glob  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
GT_DIR = ROOT / 'scripts' / 'gt'
REPORT_DIR = ROOT / '_runtime_cache' / 'reports'
MD_OUT = ROOT / 'docs' / 'reports' / 'GT_WALL_MATRIX.md'
JSON_OUT = ROOT / '_runtime_cache' / 'tmp' / 'gt_matrix.json'


def _slug(target: str) -> str:
    return ''.join(ch if ch.isalnum() or ch in '-_' else '_' for ch in target).strip('_')[:60]


def _load_gt(path: Path) -> dict:
    with open(path, encoding='utf-8') as fh:
        return json.load(fh)


def build_plan(targets, walls, profile='fast') -> list:
    plan = []
    for gt_path in targets:
        gt = _load_gt(Path(gt_path))
        target = str(gt.get('target') or '').strip()
        if not target:
            continue
        for wall in walls:
            plan.append({
                'gt': str(gt_path),
                'target': target,
                'wall_s': int(wall),
                'profile': profile,
                'env': {
                    'PROFILE_SCAN_TIMEOUT_S': str(int(wall)),
                    'SCAN_COMPLETENESS_MODE': '1',
                    'PYTHONUTF8': '1',
                },
                'cmd': [_sys.executable, '-X', 'utf8', 'scan.py',
                        '-t', target, '--profile', profile, '--no-proxy'],
            })
    return plan


def load_done(out_json: str) -> set:
    """读上一轮矩阵结果，返回「已成功跑过」的 (target, wall) 集合。

    为什么需要：矩阵是真跑扫描，一次 3 目标 x 4 墙钟要几小时。中途失败/中断后
    重建整张表既浪费配额也会拖长回归窗口；只补没成功的点才可持续。
    只把 `note == 'ok'` 视为完成 —— `no_report` / `score_failed` 必须重跑。
    """
    p = Path(out_json)
    if not p.exists():
        return set()
    try:
        data = json.loads(p.read_text(encoding='utf-8'))
    except Exception:  # noqa: BLE001 - 旧结果损坏按「没有已完成项」处理
        return set()
    done = set()
    for row in (data.get('rows') or []):
        if str(row.get('note') or '') == 'ok' and row.get('target'):
            try:
                done.add((str(row['target']), int(row.get('wall_s'))))
            except Exception:  # noqa: BLE001 - 单行坏数据不影响其它行
                continue
    return done


def _reports_before() -> set:
    if not REPORT_DIR.exists():
        return set()
    return {str(p) for p in REPORT_DIR.glob('report_*.json')}


def _newest_report(before: set):
    after = {str(p) for p in REPORT_DIR.glob('report_*.json')}
    fresh = sorted(after - before, key=lambda p: os.path.getmtime(p))
    return fresh[-1] if fresh else None


def _score(report_path: str, gt_path: str):
    """调用 gt_check 打分，返回 (payload|None, returncode)。"""
    tmp = ROOT / '_runtime_cache' / 'tmp' / ('gt_score_' + _slug(os.path.basename(report_path)) + '.json')
    tmp.parent.mkdir(parents=True, exist_ok=True)
    cmd = [_sys.executable, '-X', 'utf8', 'scripts/gt_check.py',
           '--report', report_path, '--gt', gt_path, '--json', '--json-out', str(tmp)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding='utf-8', errors='replace')
    payload = None
    if tmp.exists():
        try:
            payload = json.loads(tmp.read_text(encoding='utf-8'))
        except Exception:  # noqa: BLE001 - 打分文件损坏不得中断整张矩阵
            payload = None
    if payload is None:
        try:
            payload = json.loads(proc.stdout)
        except Exception:  # noqa: BLE001
            payload = None
    return payload, proc.returncode


def run_plan(plan) -> list:
    rows = []
    for item in plan:
        before = _reports_before()
        env = dict(os.environ)
        env.update(item['env'])
        t0 = time.time()
        print('▶️  [matrix] %s wall=%ss' % (item['target'], item['wall_s']), flush=True)
        proc = subprocess.run(item['cmd'], cwd=str(ROOT), env=env,
                              capture_output=True, text=True,
                              encoding='utf-8', errors='replace')
        elapsed = round(time.time() - t0, 1)
        report = _newest_report(before)
        row = dict(item)
        row.pop('cmd', None)
        row['elapsed_s'] = elapsed
        row['exit'] = proc.returncode
        row['report'] = os.path.basename(report) if report else None
        if report is None:
            row['recall'] = None
            row['note'] = 'no_report'
        else:
            payload, rc = _score(report, item['gt'])
            if payload is None:
                row['recall'] = None
                row['note'] = 'score_failed rc=%s' % rc
            else:
                row['recall'] = payload.get('recall')
                row['findings'] = payload.get('total_findings')
                row['noise'] = payload.get('noise')
                row['tp'] = payload.get('tp')
                row['fn'] = payload.get('fn')
                # 2026-11-19：召回与出处必须一起看。tool_share 缺失（老报告）就不写，
                # 免得矩阵里出现「0.0%」被读成「全是自研猜的」。
                _jp = payload.get('judge_provenance') or {}
                if _jp:
                    row['tool_share'] = _jp.get('tool_share')
                    row['by_tool'] = _jp.get('by_tool')
                row['note'] = 'ok'
        rows.append(row)
        _ts = row.get('tool_share')
        print('   ⇒ recall=%s findings=%s tool_share=%s elapsed=%.0fs exit=%s' % (
              row.get('recall'), row.get('findings'),
              ('%.0f%%' % (_ts * 100)) if isinstance(_ts, (int, float)) else '-',
              elapsed, proc.returncode), flush=True)
    return rows


def render_md(rows) -> str:
    head = ('# 墙钟 x GT 召回基线矩阵\n\n'
            '由 `scripts/gt_matrix.py` 生成，**不要手改**。\n\n'
            '| 目标 | 墙钟(s) | GT 条数 | 命中 | 召回 | findings | 噪声(probe/other) | 工具出处 | 实测耗时 | 备注 |\n'
            '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n')
    body = []
    for r in rows:
        noise = r.get('noise') or {}
        recall = r.get('recall')
        _ts = r.get('tool_share')
        _ts_s = ('%.0f%%' % (_ts * 100)) if isinstance(_ts, (int, float)) else '-'
        body.append('| %s | %s | %s | %s | %s | %s | %s/%s | %s | %ss | %s |' % (
            r.get('target'), r.get('wall_s'), '',
            '%s/%s' % (r.get('tp'), (r.get('tp') or 0) + (r.get('fn') or 0)) if r.get('tp') is not None else '-',
            ('%.1f%%' % (recall * 100)) if isinstance(recall, (int, float)) else '-',
            r.get('findings', '-'), noise.get('probe', '-'), noise.get('other', '-'),
            _ts_s, r.get('elapsed_s', '-'), r.get('note', '')))
    return head + '\n'.join(body) + '\n'


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description='墙钟 x GT 基线矩阵（默认 dry-run，不扫描）')
    ap.add_argument('--targets', nargs='*', default=None,
                    help='GT 夹具路径列表（默认 scripts/gt/*.json 全量）')
    ap.add_argument('--walls', default='1200,1800,2400,3600',
                    help='墙钟列表，逗号分隔（秒）')
    ap.add_argument('--profile', default='fast', help='档位（默认 fast）')
    ap.add_argument('--execute', action='store_true',
                    help='真的发起扫描（默认只打印计划）')
    ap.add_argument('--plan-json', action='store_true', help='以 JSON 打印计划')
    ap.add_argument('--resume', action='store_true',
                    help='读 --out-json 里已成功的点，本次只补跑未完成的（失败点会重跑）')
    ap.add_argument('--out-md', default=str(MD_OUT))
    ap.add_argument('--out-json', default=str(JSON_OUT))
    args = ap.parse_args(argv)

    targets = args.targets or sorted(glob.glob(str(GT_DIR / '*.json')))
    walls = [int(x) for x in str(args.walls).replace(' ', '').split(',') if x]
    plan = build_plan(targets, walls, profile=args.profile)
    if args.resume:
        done = load_done(args.out_json)
        if done:
            _before = len(plan)
            plan = [it for it in plan if (it['target'], it['wall_s']) not in done]
            # 提示走 stderr：--plan-json 时 stdout 必须只有 JSON（否则消费方解析失败）。
            print('断点续跑：已完成 %d 个点，本次只跑 %d 个（原计划 %d）'
                  % (len(done), len(plan), _before), file=_sys.stderr)

    if args.plan_json:
        print(json.dumps({'rows': plan, 'execute': bool(args.execute)},
                         ensure_ascii=False, indent=2))
        return 0

    if not args.execute:
        total = sum(item['wall_s'] for item in plan)
        print('计划共 %d 次扫描（%d 目标 x %d 墙钟），理论总耗时 ≈ %ds + 收尾'
              % (len(plan), len(walls), len(targets), total))
        for item in plan:
            print('  · %-32s wall=%-5ss env PROFILE_SCAN_TIMEOUT_S=%s SCAN_COMPLETENESS_MODE=1'
                  % (item['target'], item['wall_s'], item['env']['PROFILE_SCAN_TIMEOUT_S']))
        print('\n未执行任何扫描。要真跑请加 --execute（会串行发起上述扫描）。')
        return 0

    rows = run_plan(plan)
    md_path = Path(args.out_md)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(render_md(rows), encoding='utf-8')
    json_path = Path(args.out_json)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps({'rows': rows}, ensure_ascii=False, indent=2), encoding='utf-8')
    print('\n基线表已写入 %s 与 %s' % (md_path, json_path))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())