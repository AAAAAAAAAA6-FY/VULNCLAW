# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""`core/policy_ledger.py` 的守卫测试。

本文件的重点是**能失败**：如果一个"防篡改台账"验不出篡改，它就是装饰。
所以除了"链自洽 → True"，每条篡改形态（改 / 删 / 换 / 删归档 / 断首行）
都必须有独立断言证明 `verify_ledger()` 返回 False。
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core import policy_ledger as PL  # noqa: E402


@pytest.fixture()
def ledger(tmp_path):
    """隔离台账路径（绝不碰默认的 _runtime_cache/audit/）。"""
    return tmp_path / "policy_ledger.jsonl"


def _rows(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _rewrite(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


# ---------------------------------------------------------------- 基本写入/读回

def test_record_decision_writes_real_row_to_disk(ledger):
    row = PL.record_decision("scope", "http://t.local/api", "allowed", "in scope", "allow",
                             path=ledger)
    assert row is not None
    assert ledger.exists(), "台账文件必须真的落盘"
    on_disk = _rows(ledger)
    assert len(on_disk) == 1
    assert on_disk[0]["kind"] == "scope"
    assert on_disk[0]["subject"] == "http://t.local/api"
    assert on_disk[0]["verdict"] == "allowed"
    assert on_disk[0]["mode"] == "allow"
    assert on_disk[0]["seq"] == 0
    assert on_disk[0]["prev"] == PL.GENESIS == "0" * 64
    assert len(on_disk[0]["hash"]) == 64


def test_sequence_is_monotonic_and_timestamp_is_iso_utc(ledger):
    for i in range(4):
        PL.record_decision("egress", f"h{i}", "denied", "no egress", "deny", path=ledger)
    rows = _rows(ledger)
    assert [r["seq"] for r in rows] == [0, 1, 2, 3]
    for r in rows:
        assert r["ts"].endswith("Z") and "T" in r["ts"], r["ts"]


def test_each_row_chains_to_previous(ledger):
    for i in range(3):
        PL.record_decision("ssrf", f"s{i}", "denied", "loopback", "deny", path=ledger)
    rows = _rows(ledger)
    assert rows[1]["prev"] == rows[0]["hash"]
    assert rows[2]["prev"] == rows[1]["hash"]


@pytest.mark.parametrize("kind", PL.KINDS)
def test_every_declared_kind_is_recordable(ledger, kind):
    assert PL.record_decision(kind, "subj", "denied", "r", "deny", path=ledger) is not None
    assert _rows(ledger)[0]["kind"] == kind

def test_execution_control_kinds_are_declared(ledger):
    """执行面新增类别必须在 KINDS 声明且真能落盘（2026-10-16，外部评审缺口 ①②）。

    budget 有生产者（core/http_client.py::check_request_budget）；
    kill 有生产者（core/http_client.py::check_kill_switch，配置 kill_switch_file）。
    """
    assert "budget" in PL.KINDS, "预算执行点的判定类别必须在 KINDS 内"
    assert "kill" in PL.KINDS, "急停判定类别必须预留（否则急停命中无处落账）"
    for kind in ("budget", "kill"):
        assert PL.record_decision(kind, "http://t.test/a", "denied", "r", "budget",
                                  path=ledger) is not None
    assert [r["kind"] for r in _rows(ledger)] == ["budget", "kill"]
    assert PL.verify_ledger(path=ledger)[0] is True


# ------------------------------------------------------------------ 完整性通过

def test_verify_ledger_passes_on_intact_chain(ledger):
    for i in range(6):
        PL.record_decision("danger", f"op{i}", "allowed", "mode allow", "allow", path=ledger)
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is True, reason
    assert reason == "一致"


def test_verify_ledger_signature_is_tuple_bool_str(ledger):
    """返回契约必须与 evidence_merkle.verify_evidence_chain 一致：永不抛。"""
    PL.record_decision("scope", "x", "allowed", "r", "allow", path=ledger)
    result = PL.verify_ledger(path=ledger)
    assert isinstance(result, tuple) and len(result) == 2
    assert isinstance(result[0], bool) and isinstance(result[1], str)


# ---------------------------------------------------------------- 篡改必须被检出

def test_edit_one_row_is_detected(ledger):
    for i in range(5):
        PL.record_decision("scope", f"n{i}", "allowed", f"reason {i}", "allow", path=ledger)
    assert PL.verify_ledger(path=ledger)[0] is True
    raw = ledger.read_text(encoding="utf-8")
    ledger.write_text(raw.replace('"reason": "reason 1"', '"reason": "reason 1-TAMPERED"', 1),
                      encoding="utf-8", newline="\n")
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is False, "改动一行内容必须被检出"
    assert "第 2 行" in reason and "哈希" in reason


def test_change_verdict_allowed_to_denied_is_detected(ledger):
    """最危险的一类篡改：把 denied 改成 allowed（伪造"当时放行了"）。"""
    PL.record_decision("egress", "evil.example", "denied", "not allowlisted", "deny", path=ledger)
    PL.record_decision("scope", "ok.local", "allowed", "in scope", "allow", path=ledger)
    raw = ledger.read_text(encoding="utf-8")
    ledger.write_text(raw.replace('"denied"', '"allowed"', 1), encoding="utf-8", newline="\n")
    assert PL.verify_ledger(path=ledger)[0] is False


def test_delete_a_middle_row_is_detected(ledger):
    for i in range(5):
        PL.record_decision("egress", f"h{i}", "denied", f"d{i}", "deny", path=ledger)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    del lines[2]
    _rewrite(ledger, lines)
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is False, "删除中间一行必须被检出"
    assert "断链" in reason or "序号" in reason


def test_delete_the_last_row_is_detected_by_row_count(ledger):
    """删末行不会断链（其后无行），但行数/序号会对不上 —— 调用方按真实行数判定。"""
    for i in range(4):
        PL.record_decision("scope", f"n{i}", "allowed", "r", "allow", path=ledger)
    before = len(PL.read_decisions(limit=100, path=ledger))
    lines = ledger.read_text(encoding="utf-8").splitlines()
    _rewrite(ledger, lines[:-1])
    after_rows = _rows(ledger)
    assert len(after_rows) == before - 1, "末行确实被删掉（台账行数是可观测证据）"
    assert after_rows[-1]["seq"] == before - 2, "序号缺口暴露末行缺失"


def test_swap_two_rows_is_detected(ledger):
    for i in range(4):
        PL.record_decision("ssrf", f"t{i}", "denied", "loopback", "deny", path=ledger)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    _rewrite(ledger, lines)
    assert PL.verify_ledger(path=ledger)[0] is False, "调换两行必须被检出"


def test_reordering_by_seq_is_detected(ledger):
    for i in range(3):
        PL.record_decision("scope", f"n{i}", "allowed", "r", "allow", path=ledger)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    _rewrite(ledger, [lines[0], lines[2], lines[1]])
    assert PL.verify_ledger(path=ledger)[0] is False


def test_garbage_line_is_detected(ledger):
    PL.record_decision("scope", "n0", "allowed", "r", "allow", path=ledger)
    with open(ledger, "a", encoding="utf-8", newline="\n") as fh:
        fh.write("{not json at all\n")
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is False and "JSON" in reason


def test_forged_first_row_prev_is_detected(ledger):
    """把首行 prev 伪造成别的值（想嫁接到另一条链）必须被检出。"""
    PL.record_decision("scope", "n0", "allowed", "r", "allow", path=ledger)
    row = _rows(ledger)[0]
    row["prev"] = "a" * 64
    _rewrite(ledger, [json.dumps(row, ensure_ascii=False, sort_keys=True)])
    assert PL.verify_ledger(path=ledger)[0] is False


# ------------------------------------------------------------------- 轮转/有界

def test_rotation_keeps_chain_valid_and_bounds_the_file(ledger, monkeypatch):
    monkeypatch.setattr(PL, "_MAX_ROWS", 5)
    for i in range(12):
        PL.record_decision("scope", f"n{i}", "allowed", "r", "allow", path=ledger)
    stats = PL.ledger_stats(path=ledger)
    assert stats["rows"] <= 5, f"当前段必须被行数上限约束，实为 {stats['rows']}"
    assert stats["rotated"] is True
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is True, f"轮转必须续链而不是断链：{reason}"


def test_rotation_continues_sequence_and_prev(ledger, monkeypatch):
    monkeypatch.setattr(PL, "_MAX_ROWS", 3)
    for i in range(8):
        PL.record_decision("scope", f"n{i}", "allowed", "r", "allow", path=ledger)
    arc_rows = _rows(PL.archive_path(ledger))
    cur_rows = _rows(ledger)
    assert cur_rows[0]["prev"] == arc_rows[-1]["hash"], "新段首行必须续到归档尾行"
    assert cur_rows[0]["seq"] == arc_rows[-1]["seq"] + 1


def test_deleting_one_archived_generation_is_detected(ledger, monkeypatch):
    """删掉一代归档 ⇒ 相邻代首行 prev 失去落点，必须报错。"""
    monkeypatch.setattr(PL, "_MAX_ROWS", 3)
    for i in range(9):
        PL.record_decision("scope", f"n{i}", "allowed", "r", "allow", path=ledger)
    assert PL.ledger_stats(path=ledger)["generations"] >= 2
    assert PL.verify_ledger(path=ledger)[0] is True
    PL.archive_path(ledger).unlink()          # 删掉**最后一代**
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is False, "删除一代归档必须被检出"
    assert "断链" in reason or "链锚" in reason, reason


def test_deleting_every_generation_is_detected(ledger, monkeypatch):
    """把所有前代都删掉，当前段首行 prev 便无从安放 —— 不得被当成创世。"""
    monkeypatch.setattr(PL, "_MAX_ROWS", 3)
    for i in range(7):
        PL.record_decision("scope", f"n{i}", "allowed", "r", "allow", path=ledger)
    assert PL.generations(ledger)
    for gen in PL.generations(ledger):
        gen.unlink()
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is False, "删光前代必须被检出（否则等于允许整段历史凭空消失）"
    assert "prev" in reason or "链锚" in reason


def test_pruning_generations_writes_anchor_and_stays_verifiable(ledger, monkeypatch):
    """代数量超上限时裁掉最老一代 ⇒ 写链锚，剩余链仍自洽（有界的代价是历史不可验）。"""
    monkeypatch.setattr(PL, "_MAX_ROWS", 2)
    monkeypatch.setattr(PL, "_MAX_GENERATIONS", 3)
    for i in range(20):
        PL.record_decision("scope", f"n{i}", "allowed", "r", "allow", path=ledger)
    gens = PL.generations(ledger)
    assert len(gens) <= 3, f"代数必须被上限约束，实为 {len(gens)}"
    assert PL.anchor_path(ledger).exists(), "裁代后必须留下链锚"
    anchor = json.loads(PL.anchor_path(ledger).read_text(encoding="utf-8"))
    assert anchor["pruned_generations"] >= 1 and len(anchor["tip_hash"]) == 64
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is True, f"裁代后剩余链必须仍可验：{reason}"


def test_forged_anchor_is_detected(ledger, monkeypatch):
    """伪造链锚（想把被裁掉的历史换成别的内容）⇒ 最老一代首行 prev 对不上。"""
    monkeypatch.setattr(PL, "_MAX_ROWS", 2)
    monkeypatch.setattr(PL, "_MAX_GENERATIONS", 2)
    for i in range(10):
        PL.record_decision("scope", f"n{i}", "allowed", "r", "allow", path=ledger)
    assert PL.anchor_path(ledger).exists()
    assert PL.verify_ledger(path=ledger)[0] is True
    anchor = json.loads(PL.anchor_path(ledger).read_text(encoding="utf-8"))
    anchor["tip_hash"] = "b" * 64
    PL.anchor_path(ledger).write_text(
        json.dumps(anchor, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    ok, reason = PL.verify_ledger(path=ledger)
    assert ok is False, "伪造链锚必须被检出"
    assert "断链" in reason or "链锚" in reason


def test_rotation_also_triggers_on_byte_cap(ledger, monkeypatch):
    monkeypatch.setattr(PL, "_MAX_BYTES", 200)
    for i in range(6):
        PL.record_decision("scope", f"n{i}", "allowed", "x" * 40, "allow", path=ledger)
    assert PL.ledger_stats(path=ledger)["rotated"] is True


# ------------------------------------------------------------------ 异常吞噬

def test_record_decision_never_raises_on_unwritable_path():
    assert PL.record_decision("scope", "x", "allowed", "r", "allow",
                              path="Z:\\nonexistent\\drive\\led.jsonl") is None


def test_swallow_is_not_vacuous_inner_writer_does_raise(tmp_path):
    """**防假绿**：证明"吞异常"不是空壳 —— 内层写入器在坏路径上确实会抛。

    否则 `record_decision` 返回 None 可能只是因为"它根本没打算写"。
    """
    target = Path("Z:\\nonexistent\\drive\\led.jsonl")
    with pytest.raises(Exception):
        PL._record_row(target, "scope", "x", "allowed", "r", "allow")


def test_verify_ledger_on_missing_file_returns_false_not_raise(tmp_path):
    ok, reason = PL.verify_ledger(path=tmp_path / "never_written.jsonl")
    assert ok is False and "未出账" in reason


def test_read_decisions_and_stats_never_raise_on_bad_path():
    assert PL.read_decisions(path="Z:\\nope\\x.jsonl") == []
    stats = PL.ledger_stats(path="Z:\\nope\\x.jsonl")
    assert stats["exists"] is False and stats["rows"] == 0


def test_odd_inputs_do_not_break_the_line_protocol(ledger):
    """subject/reason 里的换行绝不能撕裂 JSONL（台账是行协议）。"""
    PL.record_decision("scope", "line1\nline2\r\nline3", "denied", "r\nreason", "deny", path=ledger)
    PL.record_decision("scope", "ok", "allowed", "r", "allow", path=ledger)
    assert len(_rows(ledger)) == 2, "换行必须被压平，否则多出一行坏 JSON"
    assert PL.verify_ledger(path=ledger)[0] is True
    assert "\n" not in _rows(ledger)[0]["subject"]


def test_long_fields_are_truncated(ledger):
    PL.record_decision("scope", "S" * 5000, "denied", "R" * 5000, "deny", path=ledger)
    row = _rows(ledger)[0]
    assert len(row["subject"]) <= 200
    assert len(row["reason"]) <= 300


def test_none_and_empty_inputs_are_tolerated(ledger):
    assert PL.record_decision(None, None, None, None, None, path=ledger) is not None
    row = _rows(ledger)[0]
    assert row["kind"] == "unknown" and row["verdict"] == "denied"
    assert PL.verify_ledger(path=ledger)[0] is True


# ------------------------------------------------------------------- 默认路径

def test_default_path_derives_from_runtime_dir_not_hardcoded():
    """默认路径必须由 paths.RUNTIME_DIR 派生（禁止硬编码绝对路径 / 新增配置项）。"""
    from vulnclaw.paths import RUNTIME_DIR

    p = PL.ledger_path()
    assert p == RUNTIME_DIR / "audit" / "policy_ledger.jsonl"
    assert p.is_absolute()
    PL.LEDGER_DIR.relative_to(RUNTIME_DIR)          # 必须落在 RUNTIME_DIR 之内
    # 源码里不得出现写死的盘符/用户目录（路径只能来自 RUNTIME_DIR）
    source = (ROOT / "src" / "vulnclaw" / "core" / "policy_ledger.py").read_text(
        encoding="utf-8")
    body = "\n".join(x for x in source.splitlines() if not x.strip().startswith("#"))
    assert "C:\\" not in body, "policy_ledger.py 不得硬编码 Windows 绝对路径"
    assert "Users" not in body.replace("__future__", ""), "不得写死用户目录"


def test_no_new_settings_key_is_read():
    """必须零配置项：不得出现 settings / getattr(settings, ...)（本仓有死配置守卫）。"""
    source = (ROOT / "src" / "vulnclaw" / "core" / "policy_ledger.py").read_text(
        encoding="utf-8")
    body = "\n".join(x for x in source.splitlines() if not x.strip().startswith("#"))
    assert "settings" not in body.split('"""')[-1], "policy_ledger 不得读 settings"
    assert "getattr(settings" not in body


def test_no_subprocess_import():
    """不得引入 subprocess（本仓钉死直连 subprocess 基线）。"""
    source = (ROOT / "src" / "vulnclaw" / "core" / "policy_ledger.py").read_text(
        encoding="utf-8")
    assert "import subprocess" not in source


def test_archive_path_sits_next_to_ledger():
    """归档路径必须与主账本**同目录**，且指向一个**存在或即将创建**的代号。

    2026-10-27 修：原断言写死 `== "policy_ledger.1.jsonl"`，但 `archive_path()`
    的语义是「已有归档则返回**最后一代**，否则返回即将创建的第 1 代」——
    只要本地存在任何一代归档（开发机/CI 缓存都可能留下），第 1 代断言就假红。

    实测病灶：本机存在 `policy_ledger.2.jsonl` ⇒ 原断言红，而功能完全正常。
    改为断言**语义**而非**具体代号**：同目录 + 文件名匹配 `policy_ledger.N.jsonl`。
    """
    ap = PL.archive_path()
    assert ap.parent == PL.ledger_path().parent, "归档必须与主账本同目录"
    import re as _re
    assert _re.fullmatch(r"policy_ledger\.\d+\.jsonl", ap.name), (
        f"归档文件名不符合 policy_ledger.<代>.jsonl 约定: {ap.name}")
    # 无任何归档时，必须是第 1 代（这条才是原断言真正想守的东西）
    if not PL.generations():
        assert ap.name == "policy_ledger.1.jsonl", (
            "没有任何归档时，archive_path() 应返回即将创建的第 1 代")


def test_stats_reports_real_path_and_counts(ledger):
    PL.record_decision("scope", "a", "allowed", "r", "allow", path=ledger)
    PL.record_decision("scope", "b", "denied", "r", "deny", path=ledger)
    stats = PL.ledger_stats(path=ledger)
    assert stats["exists"] is True
    assert stats["rows"] == 2
    assert stats["bytes"] == ledger.stat().st_size > 0
    assert Path(stats["path"]) == ledger
