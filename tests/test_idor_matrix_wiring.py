"""P1 接线守卫（2026-12-06）：idor_matrix 流水线接入的机械化防线。

覆盖四个历史事故模式：
1. phases 方法必须在 __all__ 绑定白名单内（嵌套函数事故）;
2. 新 settings 键必须被代码读取（防死配置）;
3. 未启用时矩阵线必须静默返回 0（fail-closed）;
4. 配置了不存在的清单文件时必须早退且不抛异常。
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PHASES = ROOT / "src/vulnclaw/ai/orchestration/phases/phases_taskgen.py"
SETTINGS = ROOT / "src/vulnclaw/config/settings.py"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def test_matrix_line_in_all_binding_whitelist():
    src = _read(PHASES)
    assert "'_run_idor_matrix_line'" in src.replace('"', "'")


def test_matrix_line_called_from_scan_idor():
    src = _read(PHASES)
    assert "await self._run_idor_matrix_line()" in src


def test_settings_keys_declared():
    src = _read(SETTINGS)
    assert "idor_matrix_enabled: bool" in src
    assert 'alias="IDOR_MATRIX_ENABLED"' in src
    assert "idor_matrix_inventory: str" in src
    assert 'alias="IDOR_MATRIX_INVENTORY"' in src


def test_settings_keys_are_read_not_dead():
    """声明了就必须被读（守卫：防死配置）。"""
    phases_src = _read(PHASES)
    assert "idor_matrix_enabled" in phases_src
    assert "idor_matrix_inventory" in phases_src


@pytest.mark.asyncio
async def test_matrix_line_disabled_returns_zero(monkeypatch):
    """未启用 → 静默 0，不抛异常、不读清单。"""
    from vulnclaw.ai.orchestration.phases import phases_taskgen as pt

    monkeypatch.setattr(pt, "settings", type("S", (), {"idor_matrix_enabled": False, "idor_matrix_inventory": ""})(), raising=False)

    class _FakeSelf:
        target = "https://example.com"

    assert await pt._run_idor_matrix_line(_FakeSelf()) == 0


@pytest.mark.asyncio
async def test_matrix_line_missing_inventory_fails_closed(monkeypatch):
    """启用但清单文件不存在 → 早退 0（fail-closed），不抛异常。"""
    from vulnclaw.ai.orchestration.phases import phases_taskgen as pt

    monkeypatch.setattr(pt, "settings", type("S", (), {"idor_matrix_enabled": True, "idor_max_probes": 40, "idor_matrix_inventory": "Z:/no/such/inventory.json"})(), raising=False)

    class _FakeSelf:
        target = "https://example.com"

    assert await pt._run_idor_matrix_line(_FakeSelf()) == 0

class _FakeRow:
    """G6a 测试用 confirmed MatrixRow 替身（duck-typed，无需真实探测）。"""

    def __init__(self, endpoint, resource_id, direction, owner, sig):
        self.endpoint = endpoint
        self.owner = owner
        self.resource_id = resource_id
        self.direction = direction
        self.verdict = "confirmed"
        self.sig = sig
        self.note = ""


@pytest.mark.asyncio
async def test_matrix_confirmed_rows_become_findings(monkeypatch):
    """G6a：confirmed 行（双向对称）必须构造 finding 并经 _add_finding 入管线，
    带 technical_confirmed=True（deep_dive HARD_PROOF_KEYS 判据）。"""
    import vulnclaw.core.idor_matrix as idm
    import vulnclaw.core.auth.session_manager as sm_mod
    from vulnclaw.ai.orchestration.phases import phases_taskgen as pt

    _row = _FakeRow("https://example.com/api/threads/{X}", "res-123", "a_reads_b", "identity_b", {"body_sim": 0.97, "b_private": {"title"}})

    async def _fake_run_matrix(base_url, inventory_path, **kwargs):
        return {"probes": 3, "reconciled": {"confirmed": [_row], "candidates": []}}

    def _fake_gsm():
        return object()

    class _FakeSelf:
        target = "https://example.com"
        findings = []

        def _add_finding(self, finding, source=''):
            finding.setdefault('source', source)
            self.findings.append(finding)

    monkeypatch.setattr(idm, "run_matrix", _fake_run_matrix)
    monkeypatch.setattr(sm_mod, "get_session_manager", _fake_gsm)
    monkeypatch.setattr(pt, "settings", type("S", (), {"idor_matrix_enabled": True, "idor_max_probes": 40, "idor_matrix_inventory": "docs/reports/x.json"})(), raising=False)

    inv = ROOT / "docs/reports/x.json"
    inv.parent.mkdir(parents=True, exist_ok=True)
    inv.write_text("{" + chr(34) + "endpoints" + chr(34) + ": {}}", encoding="utf-8")
    try:
        self = _FakeSelf()
        made = await pt._run_idor_matrix_line(self)
        assert made == 1
        assert len(self.findings) == 1
        f = self.findings[0]
        assert f["technical_confirmed"] is True
        assert f["method"] == "idor_matrix"
        assert f["severity"] == "High"
        assert f["source"] == "idor_matrix"
        assert "res-123" in f["evidence"]
    finally:
        if inv.exists():
            inv.unlink()


@pytest.mark.asyncio
async def test_matrix_candidates_not_emitted(monkeypatch):
    """G6a 判据纪律：candidate 单向命中不进 finding 管线（只进台账）。"""
    import vulnclaw.core.idor_matrix as idm
    import vulnclaw.core.auth.session_manager as sm_mod
    from vulnclaw.ai.orchestration.phases import phases_taskgen as pt

    _cand = _FakeRow("https://example.com/api/threads/{X}", "res-9", "b_reads_a", "identity_a", {"body_sim": 0.9})
    async def _fake_run_matrix(base_url, inventory_path, **kwargs):
        return {"probes": 2, "reconciled": {"confirmed": [], "candidates": [_cand]}}
    def _fake_gsm():
        return object()
    class _FakeSelf:
        target = "https://example.com"
        findings = []
        def _add_finding(self, finding, source=''):
            self.findings.append(finding)

    monkeypatch.setattr(idm, "run_matrix", _fake_run_matrix)
    monkeypatch.setattr(sm_mod, "get_session_manager", _fake_gsm)
    monkeypatch.setattr(pt, "settings", type("S", (), {"idor_matrix_enabled": True, "idor_max_probes": 40, "idor_matrix_inventory": "docs/reports/x.json"})(), raising=False)

    inv = ROOT / "docs/reports/x.json"
    inv.parent.mkdir(parents=True, exist_ok=True)
    inv.write_text("{" + chr(34) + "endpoints" + chr(34) + ": {}}", encoding="utf-8")
    try:
        self = _FakeSelf()
        made = await pt._run_idor_matrix_line(self)
        assert made == 0
        assert len(self.findings) == 0
    finally:
        if inv.exists():
            inv.unlink()