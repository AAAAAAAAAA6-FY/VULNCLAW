# -*- coding: utf-8 -*-
"""tests/test_engine_tool_coverage.py —— 覆盖率表必须覆盖全部引擎，不许静默漏映射。

为什么要有这条守卫：覆盖率表是用来决定「哪些引擎该改调现成工具」的决策依据。
如果某个引擎**没登记进 MAP**，脚本会把它默认算成 none（无现成实现）——
这会让「其实有工具可接」的引擎被永久埋掉，且从表上看不出异常。
⇒ 断言：每个引擎都有显式映射，且三档计数之和 == 引擎总数。
"""

import ast
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable


def _run(tmp_out, tmp_json):
    return subprocess.run(
        [PY, '-X', 'utf8', 'scripts/engine_tool_coverage.py',
         '--out', str(tmp_out), '--json-out', str(tmp_json)],
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
        cwd=str(ROOT), capture_output=True, text=True, encoding='utf-8', errors='replace')


def test_every_engine_has_an_explicit_mapping(tmp_path):
    out = ROOT / '_runtime_cache' / 'tmp' / 'coverage_test.md'
    js = ROOT / '_runtime_cache' / 'tmp' / 'coverage_test.json'
    proc = _run(out, js)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(js.read_text(encoding='utf-8'))
    levels = payload['levels']
    assert payload['engines'] >= 80, payload['engines']
    # 未登记映射会落到 none，并在说明里带固定文案；这里直接查表里的默认文案
    md = out.read_text(encoding='utf-8')
    assert '未登记映射' not in md, (
        '有引擎没登记进 scripts/engine_tool_coverage.py 的 MAP —— 先去补映射再谈替换')
    counts = {}
    for v in levels.values():
        counts[v] = counts.get(v, 0) + 1
    assert sum(counts.values()) == payload['engines']
    assert set(counts) <= {'full', 'partial', 'none', 'ungated'}, counts


def test_every_wired_engine_has_verified_template(tmp_path):
    """已接线的引擎**必须**在 `VERIFIED_TEMPLATE` 里 —— 否则就是"接了但没核对"。

    2026-11-19 三次撞车（prometheus 撞 /graph 面板 UI、admin 撞弱口令、backup 撞备份产品登录页）
    全是"接了但没核对模板测的是不是同一件事"。这条把三问第①问变成机器可查的一致性约束。
    """
    out = ROOT / '_runtime_cache' / 'tmp' / 'coverage_test3.md'
    js = ROOT / '_runtime_cache' / 'tmp' / 'coverage_test3.json'
    proc = _run(out, js)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(js.read_text(encoding='utf-8'))
    wired = set(payload['wired'])
    verified = set(payload['verified_template'])
    stray = wired - verified
    assert not stray, (
        '这些引擎源码里已调工具但没有模板核对结论（先核对 path+matcher 再写进 VERIFIED_TEMPLATE）: %s'
        % sorted(stray))


def test_table_reports_template_inventory_and_tools(tmp_path):
    out = ROOT / '_runtime_cache' / 'tmp' / 'coverage_test2.md'
    js = ROOT / '_runtime_cache' / 'tmp' / 'coverage_test2.json'
    proc = _run(out, js)
    assert proc.returncode == 0, proc.stderr
    md = out.read_text(encoding='utf-8')
    payload = json.loads(js.read_text(encoding='utf-8'))
    assert payload['declared_tools'] >= 20, payload['declared_tools']
    assert 'http/takeovers' in md, '必须列本地模板存量（否则表看不出「有现成可抄」）'
    assert '| 引擎 | 档位 | 主判据工具 | 实测接线 | 模板核对 | 说明 |' in md
    assert '模板核对' in md, '必须报「模板是否人工核对过同类」——否则又按 id 子串乱接'
    assert '## 实测接线（源码级，可证伪）' in md, (
        '必须报「声称该用工具」与「源码里真有调用点」的差额 —— 这是工具复用率唯一可信的数')
    for lv in ('full', 'partial', 'none'):
        assert lv in md


def test_map_and_verified_template_have_no_duplicate_keys():
    """MAP / VERIFIED_TEMPLATE 里同一个 key 写两遍 ⇒ 后者静默覆盖前者。

    2026-11-22 实测事故：'shiro_rememberme' 在 VERIFIED_TEMPLATE 里被写了两遍
    （一次在 TLS 段、一次在 websocket 段），后者措辞更短且把「永不命中=假覆盖」
    这条关键告警写丢了 —— 表里看不出有人改过，读者只会以为一直如此。
    ⇒ 用 AST 静态查重（不执行脚本，避免副作用）。
    """
    src = (ROOT / 'scripts' / 'engine_tool_coverage.py').read_text(encoding='utf-8')
    tree = ast.parse(src)
    checked = 0
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        tgt = getattr(node.targets[0], 'id', '')
        if tgt not in ('MAP', 'VERIFIED_TEMPLATE'):
            continue
        keys = [k.value for k in node.value.keys if isinstance(k, ast.Constant)]
        dups = sorted({k for k in keys if keys.count(k) > 1})
        assert not dups, '%s 里同一个 key 写了两遍（后者静默覆盖前者）: %s' % (tgt, dups)
        checked += 1
    assert checked == 2, '没找到 MAP / VERIFIED_TEMPLATE 两个字典（脚本结构变了？）checked=%d' % checked