# -*- coding: utf-8 -*-
def test_mark_fp_end_to_end_suppression(monkeypatch):
    """suppress P0 端到端：fp 标记 2 条 ⇒ live 下同签名被抑制（2026-11-22）。"""
    import json
    from pathlib import Path

    # mark_fp.py 入口必须存在（P0）
    assert Path('scripts/mark_fp.py').exists()

    # 用全局单例账本（与 _active_signatures 同源）——seed 2 条 fp
    from vulnclaw.growth.feedback_ledger import get_feedback_ledger
    lg = get_feedback_ledger()
    rows = [
        {'type': 'SQLi盲注e2e', 'parameter': 'q1', 'url': 'http://e2e.local/a'},
        {'type': 'SQLi盲注e2e', 'parameter': 'q1', 'url': 'http://e2e.local/b'},
    ]
    for r in rows:
        lg.absorb_finding(r, verdict='fp')
    sigs = lg.suppressed_signatures(min_shadow=2)
    assert any('sqli盲注e2e' in s.lower() for s in sigs), sigs

    # live 强开 ⇒ suppress_findings 拦截同签名
    import vulnclaw.growth.bridges as bridges_mod
    monkeypatch.setattr(bridges_mod, '_flag', lambda key, default=False: True)
    kept, suppressed = bridges_mod.suppress_findings([
        {'type': 'SQLi盲注e2e', 'parameter': 'q1'},
    ], min_shadow=2)
    assert len(kept) == 0 and len(suppressed) == 1, (kept, suppressed)
