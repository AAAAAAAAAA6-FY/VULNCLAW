# -*- coding: utf-8 -*-
"""capability_audit.py — 全能扫描器缺口总清单终局审计（可重建报表）。
逐项验证：引擎注册 / 档位归属 / cost 登记。用法:
venv/Scripts/python.exe scripts/capability_audit.py
"""
import json, sys, os
from datetime import datetime, timezone
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from vulnclaw.engines import ENGINE_REGISTRY
from vulnclaw.core.scan_profiles import PROFILES, PRIORITY_P0, PRIORITY_P1
from vulnclaw.core.cost_model import engine_cost_profile

fast = set(PROFILES['fast'].engines)
standard = set(PROFILES['standard'].engines) if 'standard' in PROFILES else set()

# standard−fast 差集逐个理由（2026-12-06 Round 6 登记；改档位时必须同步这里）
NOT_IN_FAST_REASONS = {
    'metamorphic': '样本型变异验证引擎，面向评测流水线而非实扫',
    'parsing_shadow': '解析器差异影子引擎，面向评测流水线而非实扫',
    'spring4shell': 'P0 但重负载（高 payload 密度），fast 快档取舍不进',
    'admin_console_exposure': '容器/中间件暴露面：fast 实扫目标面（Web 应用）罕见',
    'backend_component_cve': '中间件 CVE 指纹：重负载低命中率，standard 语义',
    'cloud_container_exposure': '云/容器暴露面：fast 实扫目标面罕见',
    'confluence_exposure': 'Confluence 专项：目标面窄',
    'container_platform_exposure': '容器平台暴露面：fast 实扫目标面罕见',
    'container_security': '容器安全：fast 实扫目标面罕见',
    'nacos_exposure': 'Nacos 专项：目标面窄',
    'solr_exposure': 'Solr 专项：目标面窄',
    'spring_cloud_gateway': 'SCG 专项：目标面窄',
}
rows = []
for name in sorted(ENGINE_REGISTRY.keys()):
    prof = engine_cost_profile(name)
    rows.append({
        'engine': name,
        'in_fast': name in fast,
        'in_standard': name in standard,
        'priority': 'P0' if name in PRIORITY_P0 else ('P1' if name in PRIORITY_P1 else 'unlisted'),
        'cost_registered': prof is not None,
        'not_in_fast_reason': NOT_IN_FAST_REASONS.get(name, ''),
    })
counts = {
    'registry_total': len(ENGINE_REGISTRY),
    'fast_total': len(fast),
    'standard_total': len(standard),
    'fast_no_cost': sum(1 for r in rows if r['in_fast'] and not r['cost_registered']),
    'unlisted_engines': sum(1 for r in rows if r['priority'] == 'unlisted'),
}
out = {'generated_at': datetime.now(timezone.utc).isoformat(), 'counts': counts, 'engines': rows}
os.makedirs('docs/reports', exist_ok=True)
with open('docs/reports/capability_audit.json', 'w', encoding='utf-8') as f:
    json.dump(out, f, ensure_ascii=False, indent=1)

# Markdown 报表（同口径重建）
md = [
    '# 全能扫描器能力审计（capability_audit）',
    '',
    '> 本报表由 `scripts/capability_audit.py` 生成（勿手改，可随时重建）。',
    '',
    '## 总账',
    '',
    '| 指标 | 值 |',
    '| --- | --- |',
    f"| 引擎注册总数 | {counts['registry_total']} |",
    f"| fast 档引擎数 | {counts['fast_total']} |",
    f"| standard 档引擎数 | {counts['standard_total']} |",
    f"| fast 中缺 cost 登记数 | {counts['fast_no_cost']} |",
    f"| 未入档引擎数（豁免成员） | {counts['unlisted_engines']} |",
    '',
    '## 未入档引擎（全部应为 taskgen 直驱/豁免成员）',
    '',
]
for r in rows:
    if r['priority'] == 'unlisted':
        md.append(f"- `{r['engine']}`")
md += ['', '## fast 档引擎清单', '', '| 引擎 | 档位 | cost 登记 |', '| --- | --- | --- |']
for r in rows:
    if r['in_fast']:
        mark = 'yes' if r['cost_registered'] else 'NO'
        md.append(f"| `{r['engine']}` | {r['priority']} | {mark} |")
md += ['', '## standard−fast 差集（standard 语义正确，不进 fast）', '']
md += ['| 引擎 | 留在 standard 的理由 |', '| --- | --- |']
for r in rows:
    if r['in_standard'] and not r['in_fast']:
        md.append(f"| `{r['engine']}` | {r['not_in_fast_reason'] or '未登记'} |")
with open('docs/reports/capability_audit.md', 'w', encoding='utf-8') as f:
    f.write('\n'.join(md) + '\n')
print('AUDIT_OK', json.dumps(counts))