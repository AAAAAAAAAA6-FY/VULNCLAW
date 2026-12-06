# -*- coding: utf-8 -*-
"""t18 第三形态：recon 挖参 path-segment 枚举 + idor 引擎接线（2026-12-01）。

覆盖面（对应 _runtime_cache/pathseg_report.md）：
  - recon._pathseg_target / _probe_pathseg_forms：第三形态探测与内容差分判定
  - mine_params 三形态共存（append/replace/path_seg，止损闩兼容）
  - 池契约：_PARAM_SIGNALS 扩容 path_seg，append/load/brief 往返
  - IDOREngine.check 的 _pathseg_adjacency 接线：finding 字段/判据/守卫红线
真值面（scripts/hard_lab.py /idor 路由）：1001=Alice，其余数字=other-user+email。
"""
import asyncio

import vulnclaw.core.utils as core_utils
from vulnclaw.engines.auth_idor_engines import IDOREngine
from vulnclaw.modules import recon as recon_mod
from vulnclaw.modules.recon import (
    _PATHSEG_PROBE_VALUES,
    _pathseg_target,
    append_param_candidates,
    brief_param_mining,
    load_param_candidates,
    mine_params,
)

ALICE = '{"name": "Alice"}'
OTHER = '{"name": "other-user", "email": "secret@x"}'
BASE_URL = "http://t.example.com/idor/profile/1"


def _install_transport(monkeypatch, router):
    """探针传输桩：挂在 core.utils.async_get（挖参与引擎都在调用点动态导入）。"""
    calls = []

    async def fake_get(url, **kw):
        calls.append(str(url))
        st, txt = router(str(url))
        return (st, txt, {})

    monkeypatch.setattr(core_utils, "async_get", fake_get)
    return calls


def _lab_router(url):
    """hard_lab 8091 /idor 真值面：/idor/profile/1001=Alice，其余=other-user+email。"""
    if url.split("?")[0].rstrip("/").endswith("/idor/profile/1001"):
        return (200, ALICE)
    if "/idor/profile/" in url:
        return (200, OTHER)
    return (200, "index page")


# ============================================================
# recon 侧：路径段目标解析
# ============================================================
class TestPathsegTarget:
    def test_identity_path_last_digit_segment(self):
        tpl, param, orig = _pathseg_target(BASE_URL)
        assert tpl == "http://t.example.com/idor/profile/{seg}"
        assert param == "uid" and orig == "1"

    def test_multi_digit_takes_last(self):
        tpl, param, orig = _pathseg_target("http://t.example.com/x/1/orders/77")
        assert param == "order_id" and orig == "77"
        assert tpl.endswith("/orders/{seg}")

    def test_non_identity_path_rejected(self):
        assert _pathseg_target("http://t.example.com/static/1") is None

    def test_non_numeric_segment_rejected(self):
        assert _pathseg_target("http://t.example.com/idor/profile/alice") is None


# ============================================================
# recon 侧：mine_params 第三形态
# ============================================================
class TestReconPathsegForm:
    def test_hit_differential(self, monkeypatch):
        _install_transport(monkeypatch, _lab_router)
        out = asyncio.run(mine_params(BASE_URL, wordlist=["debug"]))
        hits = [c for c in out if c.get("signal") == "path_seg"]
        assert hits, f"path_seg 候选缺失: {out}"
        assert hits[0]["param"] == "uid"
        assert hits[0]["probe_url"].endswith("/idor/profile/1001")
        assert hits[0]["base_len"] == len(OTHER)

    def test_no_differential_not_reported(self, monkeypatch):
        # 探针响应与基线同文 ⇒ 无差分不报（诚实红线）
        _install_transport(monkeypatch, lambda u: (200, ALICE))
        out = asyncio.run(mine_params(BASE_URL, wordlist=["debug"]))
        assert [c for c in out if c.get("signal") == "path_seg"] == []

    def test_noise_status_skipped(self, monkeypatch):
        # 404/5xx 探针跳过（与 query 两形态同口径），第三个 probe 值差分命中
        def router(u):
            if u.endswith("/idor/profile/1001"):
                return (404, "not found")
            if u.endswith("/idor/profile/1002"):
                return (500, "boom")
            if u.endswith("/idor/profile/999999"):
                return (200, ALICE)
            return (200, OTHER)

        _install_transport(monkeypatch, router)
        out = asyncio.run(mine_params(BASE_URL, wordlist=["debug"]))
        hits = [c for c in out if c.get("signal") == "path_seg"]
        assert hits and hits[0]["probe_url"].endswith("/999999")

    def test_stop_loss_latch_compatible(self, monkeypatch):
        # query 词全部与基线同文 ⇒ 止损闩在第 3 词后停发 w4/w5；
        # 第三形态独立于闩（_same_base 只归 query 词表）⇒ path_seg 照常产出
        calls = _install_transport(monkeypatch, _lab_router)
        out = asyncio.run(
            mine_params(BASE_URL, wordlist=["w1", "w2", "w3", "w4", "w5"]))
        assert not [c for c in calls if "w4=" in c or "w5=" in c], "止损闩失效"
        hits = [c for c in out if c.get("signal") == "path_seg"]
        assert hits and hits[0]["param"] == "uid"


# ============================================================
# 池契约：signal 白名单扩容 path_seg
# ============================================================
class TestPoolContract:
    def test_signal_whitelist_accepts_path_seg(self, monkeypatch, tmp_path):
        monkeypatch.setattr(recon_mod, "param_pool_path",
                            lambda: str(tmp_path / "pool.jsonl"))
        assert "path_seg" in recon_mod._PARAM_SIGNALS
        assert "1001" in _PATHSEG_PROBE_VALUES and "999999" in _PATHSEG_PROBE_VALUES
        cand = {
            "param": "uid", "url": BASE_URL, "base_len": len(OTHER),
            "signal": "path_seg",
            "probe_url": "http://t.example.com/idor/profile/1001",
            "probe_values": list(_PATHSEG_PROBE_VALUES),
        }
        assert append_param_candidates([cand]) == 1
        loaded = load_param_candidates()
        assert loaded and loaded[0]["param"] == "uid" \
            and loaded[0]["signal"] == "path_seg"
        merged = brief_param_mining({"target": "http://t.example.com"}, [cand])
        assert any(it["param"] == "uid" and it["signal"] == "path_seg"
                   for it in merged)


# ============================================================
# 引擎侧：IDOREngine.check 的 _pathseg_adjacency 接线
# ============================================================
class TestEnginePathsegAdjacency:
    def test_finding_full_fields(self, monkeypatch):
        # 基线 Alice（零标记分支）+ 探针 other-user ⇒ High finding，字段完整
        calls = _install_transport(monkeypatch, lambda u: (200, OTHER))
        eng = IDOREngine()
        r = asyncio.run(eng.check(BASE_URL, "uid", (200, ALICE, {}), "", None))
        assert isinstance(r, dict), f"期望 finding，得到 {r}"
        assert r["method"] == "idor_adjacency"
        assert r["matched_param"] == "uid"
        assert r["param_source"] == "path_seg"
        assert r["type"] == "IDOR/BOLA-顺序ID越权"
        assert r["severity"] == "High"
        assert r["value"] == "1" and r["mutated_value"] == "1001"
        # 2026-12-02 t25 一公里第二刀：finding url = 原始身份路径（探针值在 probe_url）
        assert r["url"].endswith("/idor/profile/1")
        assert r["probe_url"].endswith("/idor/profile/1001")
        assert r["manual_review"] is True
        ev = r["evidence"]
        assert "matched_param=uid" in ev and "差分文本" in ev
        assert "Alice" in ev and "other-user" in ev
        # 首探即差分命中 ⇒ 只发 1001 一个探针（止损语义）
        assert calls == ["http://t.example.com/idor/profile/1001"]

    def test_real_lab_base_other_direction(self, monkeypatch):
        # hard_lab 实向：基线 /idor/profile/1 = other-user+email（marks 非空分支）
        _install_transport(monkeypatch, _lab_router)
        eng = IDOREngine()
        r = asyncio.run(eng.check(BASE_URL, "uid", (200, OTHER, {}), "", None))
        assert isinstance(r, dict) and r["matched_param"] == "uid"
        assert r["mutated_value"] == "1001" and r["value"] == "1"

    def test_no_differential_zero_mark_veto(self, monkeypatch):
        # 基线与探针全同文（Alice）+ 零身份标记 ⇒ 不产出
        _install_transport(monkeypatch, lambda u: (200, ALICE))
        eng = IDOREngine()
        r = asyncio.run(eng.check(BASE_URL, "uid", (200, ALICE, {}), "", None))
        assert r is None

    def test_no_differential_marks_branch_no_pathseg(self, monkeypatch):
        # marks 非空基线（真实 email 需带点域名）但探针与基线同文（无差分）
        # ⇒ pathseg 让路，落到既有观测线索分支（method=idor_candidate）
        BOB = '{"name": "bob", "email": "bob@example.com"}'
        _install_transport(monkeypatch, lambda u: (200, BOB))
        eng = IDOREngine()
        r = asyncio.run(eng.check(BASE_URL, "uid", (200, BOB, {}), "", None))
        assert isinstance(r, dict)
        assert "param_source" not in r
        assert r.get("method") == "idor_candidate"

    def test_identity_re_mismatch_no_trigger(self, monkeypatch):
        # IDENTITY_PATH_RE 不命中（/static/1）即便差分含敏感模式也不触发
        _install_transport(monkeypatch, lambda u: (200, "leak secret@x"))
        eng = IDOREngine()
        r = asyncio.run(eng.check("http://t.example.com/static/1", "uid",
                                  (200, ALICE, {}), "", None))
        assert r is None

    def test_non_numeric_path_no_trigger(self, monkeypatch):
        # 路径无数字段（/idor/profile/alice）不触发
        _install_transport(monkeypatch, lambda u: (200, "leak secret@x"))
        eng = IDOREngine()
        r = asyncio.run(eng.check("http://t.example.com/idor/profile/alice",
                                  "uid", (200, ALICE, {}), "", None))
        assert r is None

    def test_404_5xx_probes_skipped_fallback_hits(self, monkeypatch):
        def router(u):
            if u.endswith("/idor/profile/1001"):
                return (404, "not found")
            if u.endswith("/idor/profile/1002"):
                return (500, "boom")
            return (200, OTHER)

        _install_transport(monkeypatch, router)
        eng = IDOREngine()
        r = asyncio.run(eng.check(BASE_URL, "uid", (200, ALICE, {}), "", None))
        assert isinstance(r, dict) and r["mutated_value"] == "999999"
