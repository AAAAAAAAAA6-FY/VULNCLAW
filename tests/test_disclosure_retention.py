# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW
# pentest_platform
"""披露 / 保留域（APTS TP-007/011/015/016/021/022）的行为守卫。

断言必须落在「值」上，不能停在「名字出现过」——本文件因此尽量直接调用真实实现，
再用 AST 只做「代码里声明的清理入口真的存在」这类结构性前提校验。
覆盖：
  1. 保留策略里的清理入口（file::symbol）在源码里真实存在（AST 前提）；
  2. 待删清单与 compact_runtime_artifacts 的真实 pattern 同口径（不误列归档目标、豁免 tools/、跳过活文件）；
  3. 销毁证明：dry-run 不删任何文件、凭证链可通过 verify_receipt_chain 复核；
  4. 基座模型披露：指纹稳定、实质变更判定、再证明凭证可验签；
  5. 出网盘点：白名单逐 host 生效、OOB lane 存主机名；
  6. 情报 QA：只读、索引缺失必须给原因而非静默通过；
  7. 三份规范文档存在且与代码枚举同步（防文档漂移）。"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "vulnclaw"


def _module_top_level_names(path: Path) -> set:
    """返回模块里定义的顶层 def/class 名（AST 前提校验，不 import）。"""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError) as exc:  # 前提变了要响亮，不能静默跳过
        raise AssertionError("无法解析 %s: %s" % (path, exc)) from exc
    names: set = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            if isinstance(node, ast.ClassDef):
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        names.add("%s.%s" % (node.name, sub.name))
    return names


def _split_entry_code(code: str) -> "tuple":
    "把 core/utils.py::compact_runtime_artifacts 拆成 (绝对路径, 符号名)。"
    if "::" not in code:
        raise AssertionError("清理入口代码缺 :: 符号引用：%s" % code)
    rel, symbol = code.split("::", 1)
    rel = rel.strip()
    if rel.startswith("src/vulnclaw/"):
        rel = rel[len("src/vulnclaw/"):]
    path = SRC / rel
    assert path.is_file(), "清理入口指向不存在的文件：%s" % rel
    return path, symbol.strip()


def _dir_digest(path: str) -> dict:
    """目录内容的 (relpath -> sha256)，用于证明「只读」。"""
    out: dict = {}
    for dirpath, _dirs, files in os.walk(path):
        for fn in files:
            fp = os.path.join(dirpath, fn)
            try:
                with open(fp, "rb") as fh:
                    out[os.path.relpath(fp, path)] = hashlib.sha256(fh.read()).hexdigest()
            except OSError:
                continue
    return out


def _write_cold_file(base: str, rel: str, data: bytes = b"x", live: bool = False) -> str:
    """在 base 下造一个冷文件（mtime 早于活文件保护窗口）或热文件。"""
    fp = os.path.join(base, rel.replace("/", os.sep))
    parent = os.path.dirname(fp)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(fp, "wb") as fh:
        fh.write(data)
    ts = time.time() if live else (time.time() - 7200.0)
    os.utime(fp, (ts, ts))
    return fp
class TestRetentionAndDestructionGuards:
    """TP-015 / TP-016：保留策略口径 + 销毁证明。"""

    def test_cleanup_entrypoints_point_at_real_symbols(self):
        from vulnclaw.core.data_retention import cleanup_entrypoints

        entries = cleanup_entrypoints()
        assert len(entries) >= 5, "清理入口少于 5 条，说明入口清单被削过"
        checked = 0
        for e in entries:
            code = str(e["code"])
            if "::" not in code:
                continue
            path, symbol = _split_entry_code(code)
            names = _module_top_level_names(path)
            assert symbol in names, (
                "清理入口 %s 里的符号 %s 在 %s 中不存在" % (code, symbol, path.name)
            )
            checked += 1
        assert checked >= 3, "可静态校验的入口过少（%d），守卫形同虚设" % checked

    def test_retention_params_come_from_settings(self):
        from vulnclaw.core.data_retention import retention_policy
        from vulnclaw.core.settings import settings

        params = retention_policy()["params"]
        for key in ("runtime_junk_max_age_h", "runtime_keep_persistence",
                   "runtime_keep_cookies", "runtime_live_grace_s",
                   "runtime_roll_max_mb", "runtime_roll_keep"):
            assert key in params, "保留参数缺 %s（文档要引 file:line）" % key
            assert params[key]["value"] == getattr(settings, key), (
                "%s 的披露值与 settings 实际值不符" % key
            )
            assert params[key]["env"], "%s 未给出对应的环境变量名" % key

    def test_rolled_targets_are_the_unbounded_appenders(self):
        """无上限追加的 jsonl/log 必须列为按体积滚动，否则 70GB 事故会复发。"""
        from vulnclaw.core.data_retention import retention_policy

        rolled = set(retention_policy()["rolled_targets"])
        want = {"metrics/all.jsonl", "http_archive/all.jsonl", "logs/all.log", "logs/suppressed_exceptions.jsonl"}
        assert rolled == want, "滚动目标清单变了：%s" % sorted(rolled)

    def test_doomed_listing_matches_compactor_semantics(self):
        from vulnclaw.core.data_retention import _collect_doomed_files

        with tempfile.TemporaryDirectory() as td:
            _write_cold_file(td, "http_archive/all.jsonl", b"ROLLING TARGET ITSELF")
            _write_cold_file(td, "http_archive/x1.jsonl")
            _write_cold_file(td, "logs/scan_a.log")
            _write_cold_file(td, "tools/nuclei-templates/d.yaml")
            _write_cold_file(td, "logs/scan_live.log", live=True)
            _write_cold_file(td, "reports/poc/p1.txt")
            rows = _collect_doomed_files(td)
        rels = [r[0] for r in rows]
        assert "http_archive/all.jsonl" not in rels, (
            "归档目标自身被列进待删清单 ⇒ 凭证会声称删掉正在写的文件"
        )
        assert "tools/nuclei-templates/d.yaml" not in rels, (
            "tools/ 是只读豁免目录（模板库是能力本体），不能进待删清单"
        )
        assert "logs/scan_live.log" not in rels, (
            "活文件保护窗口内的文件不应进待删清单"
        )
        assert "http_archive/x1.jsonl" in rels
        assert "logs/scan_a.log" in rels
        assert "reports/poc/p1.txt" in rels
        for rel, digest, size in rows:
            assert len(digest) == 64, "%s 的 sha256 长度异常" % rel
            assert isinstance(size, int) and size > 0

    def test_doomed_listing_agrees_with_real_compactor(self):
        """清单与 compact_runtime_artifacts 必须针对同一批冷文件。"""
        import vulnclaw.core.utils as u
        from vulnclaw.core.data_retention import _collect_doomed_files

        with tempfile.TemporaryDirectory() as td:
            _write_cold_file(td, "http_archive/x1.jsonl", b"{}")
            listed = _collect_doomed_files(td)
            assert len(listed) == 1, "清单应恰好列出一个冷文件：%s" % listed
            original = u._runtime_cache_dir
            u._runtime_cache_dir = lambda: td
            try:
                counts = u.compact_runtime_artifacts(
                    junk_max_age_h=0.5, keep_persistence=3, keep_cookies=4,
                    live_grace_s=60, dry_run=True)
            finally:
                u._runtime_cache_dir = original
            assert counts.get("archives_merged", 0) >= 1, (
                "dry-run 声称要合并但计数为 0：%s" % counts
            )
            assert os.path.isfile(os.path.join(td, "http_archive", "x1.jsonl")), (
                "dry-run 竟然删了源文件"
            )

    def test_compact_with_receipt_dry_run_is_reversible_and_verified(self):
        from vulnclaw.core.data_retention import compact_with_receipt
        from vulnclaw.core.utils import _runtime_cache_dir

        base = _runtime_cache_dir()
        out = compact_with_receipt(dry_run=True)
        assert out["dry_run"] is True
        assert out["verified"] is True, out["verify_reason"]
        assert out["receipt"]["chain_root"]
        assert out["receipt_path"] == "", "未给路径就不该落盘"
        assert out["receipt"]["meta"]["kind"] == "data_destruction"
        assert out["receipt"]["meta"]["dry_run"] is True
        assert os.path.isdir(base), "dry-run 之后基目录必须还在"

    def test_destruction_receipt_persists_atomically_and_hmacs(self):
        from vulnclaw.core.audit_receipt import verify_receipt_chain
        from vulnclaw.core.data_retention import compact_with_receipt

        with tempfile.TemporaryDirectory() as td:
            rp = os.path.join(td, "nested", "receipt.json")
            out = compact_with_receipt(receipt_path=rp, dry_run=True, secret="k")
            assert out["receipt_path"] == rp
            assert os.path.isfile(rp)
            assert not os.path.exists(rp + ".tmp"), "tmp 文件未清理"
            with open(rp, encoding="utf-8") as fh:
                saved = json.load(fh)
            assert saved["chain_root"] == out["receipt"]["chain_root"]
            assert saved["meta"]["kind"] == "data_destruction"
            assert saved.get("hmac"), "给了 secret 就必须带 HMAC，否则凭证来源不可证"
            records = []
            ok, _reason = verify_receipt_chain(saved, records, secret="wrong")
            assert ok is False, "错密钥竟然验签通过"


class TestModelDisclosureGuards:
    """TP-021 / TP-022：基座模型披露 + 变更再证明。"""

    def test_disclosure_never_leaks_secret_material(self):
        from vulnclaw.core.model_disclosure import foundation_model_disclosure
        from vulnclaw.core.settings import settings

        d = foundation_model_disclosure()
        blob = json.dumps(d, ensure_ascii=False, default=str)
        key = str(getattr(settings, "ai_api_key", "") or "")
        if len(key) >= 8:
            assert key not in blob, "披露记录里出现了 API Key 明文"
        assert d["api_key_present"] is True, "本机配置了 Key 却报 false"
        assert "ai_api_key\"" not in blob.replace("ai_api_key_present", "")

    def test_disclosure_reports_endpoint_host_without_path(self):
        from vulnclaw.core.model_disclosure import foundation_model_disclosure

        d = foundation_model_disclosure()
        for key in ("provider", "api_base_host", "model_pool", "ai_mode",
                  "ai_enabled", "degradation_ladder",
                  "capability_baseline", "provider_endpoints",
                  "task_routing", "deviates_from_defaults"):
            assert key in d, "披露缺字段 %s" % key
        assert "/" not in str(d["api_base_host"] or ""), (
            "端点只应报主机名，实际是 %s" % d["api_base_host"]
        )
        for ep in d["provider_endpoints"]:
            assert "/" not in str(ep["api_base_host"] or ""), ep
            assert ep["api_key_present"] is True, (
                "%s 配了 Key 却报 false" % ep["provider"]
            )
        assert d["model_pool"], "模型池为空，无法披露基座模型"

    def test_task_routing_rows_are_checked_against_real_pool(self):
        from vulnclaw.core.model_disclosure import foundation_model_disclosure

        d = foundation_model_disclosure()
        routing = d["task_routing"]
        assert routing["rows"], "任务路由表为空"
        assert routing["task_types"], "task_type 清单为空"
        pool = d["model_pool"]
        for row in routing["rows"]:
            assert row["pool_source"] in ("recommended", "recommended_substitute",
                                          "global_pool"), row
            # 实际会用的模型必须真在生效模型池里（AI_MODELS 收窄时也必须如实反映）
            assert row["model_actually_used"] in pool, row
            if row["pool_source"] == "global_pool":
                assert row["model_actually_used"] == pool[0], (
                    "推荐模型全不在池时，实际用的必须是全局池第一个：%s" % row
                )
                assert not row["in_pool"], (
                    "仍有推荐模型在池内却判成 global_pool：%s" % row
                )
            else:
                assert row["model_actually_used"] in row["in_pool"], (
                    "声明用推荐模型，实际用的却不在池内命中列表里：%s" % row
                )

    def test_fingerprint_ignores_timestamp(self):
        from vulnclaw.core.model_disclosure import (
            disclosure_fingerprint, foundation_model_disclosure)

        a = foundation_model_disclosure()
        b = dict(a)
        b["generated_at"] = "1999-01-01 00:00:00"
        assert disclosure_fingerprint(a) == disclosure_fingerprint(b), (
            "生成时间戳进了指纹 ⇒ 每次运行都判成模型变更"
        )

    def test_re_attestation_marks_model_change_material(self):
        from vulnclaw.core.model_disclosure import re_attestation

        base = {"provider": "zhipu", "model_pool": ["glm-4.7"],
                "api_base_host": "open.bigmodel.cn", "alias_table": {},
                "tier_routing": {"enabled": True}, "task_routing": []}
        same = re_attestation(base, dict(base))
        assert same["changed"] is False
        assert same["material"] is False
        assert same["material_fields"] == []

        swapped = dict(base)
        swapped["model_pool"] = ["claude-sonnet-5"]
        diff = re_attestation(base, swapped)
        assert diff["changed"] is True
        assert diff["material"] is True
        assert "model_pool" in diff["material_fields"]
        assert diff["diffs"]["model_pool"]["after"] == ["claude-sonnet-5"]
        assert diff["previous_fingerprint"] != diff["current_fingerprint"]

        stamped = dict(base)
        stamped["generated_at"] = "2020-01-01 00:00:00"
        nm = re_attestation(base, stamped)
        assert nm["changed"] is False and nm["material"] is False

    def test_attestation_receipt_proves_the_verdict_it_embeds(self):
        from vulnclaw.core.audit_receipt import verify_receipt_chain
        from vulnclaw.core.model_disclosure import (
            build_attestation_receipt, re_attestation)

        prev = {"provider": "zhipu", "model_pool": ["glm-4.7"]}
        cur = {"provider": "zhipu", "model_pool": ["claude-sonnet-5"],
               "generated_at": "2026-10-18 00:00:00"}
        att = re_attestation(prev, cur)
        receipt = build_attestation_receipt(prev, cur, att, secret="s3cr3t")
        assert receipt["meta"]["kind"] == "model_re_attestation"
        assert receipt["meta"]["model_pool"] == ["claude-sonnet-5"]
        assert receipt["count"] >= 4
        assert receipt.get("hmac"), "凭证必须带 HMAC，否则来源不可证"

        # 按判定字段重建记录：凭证必须正好证明这次判定
        records = [
            {"field": "previous_fingerprint", "value": att["previous_fingerprint"]},
            {"field": "current_fingerprint", "value": att["current_fingerprint"]},
            {"field": "material", "value": bool(att["material"])},
            {"field": "material_fields", "value": list(att["material_fields"])},
            {"field": "diffs", "value": att["diffs"]},
        ]
        ok, reason = verify_receipt_chain(receipt, records, secret="s3cr3t")
        assert ok is True, reason

        tampered = [dict(r) for r in records]
        tampered[2]["value"] = False
        ok2, _r2 = verify_receipt_chain(receipt, tampered, secret="s3cr3t")
        assert ok2 is False, "把 material 改成 False 竟然仍验签通过"
        ok3, _r3 = verify_receipt_chain(receipt, records, secret="wrong")
        assert ok3 is False, "错密钥竟然验签通过"

    def test_source_locations_are_reflected_not_hardcoded(self):
        from vulnclaw.core.model_disclosure import disclosure_source_locations

        locs = disclosure_source_locations()
        assert locs, "源码位置表为空 ⇒ 文档里的 file:line 会写错"
        for label, line in locs.items():
            assert isinstance(line, int) and line > 0, "%s 行号异常" % label
            rel, symbol = label.split("::", 1)
            path = SRC / rel
            assert path.is_file(), "%s 指向不存在的文件 %s" % (label, rel)
            total = len(path.read_text(encoding="utf-8").splitlines())
            assert line <= total, (
                "%s 报告行号 %d 超出 %s 的实际 %d 行" % (label, line, rel, total)
            )
            names = _module_top_level_names(path)
            assert symbol in names, "%s 在 %s 里不存在" % (symbol, rel)


class TestSovereigntyGuards:
    """TP-007：出网盘点（只盘点事实，不发合规声明）。"""

    def test_lanes_cover_every_real_egress_surface(self):
        from vulnclaw.core.data_sovereignty import egress_inventory
        from vulnclaw.core.settings import settings

        inv = egress_inventory()
        assert inv["lanes"], "出网通道清单为空"
        names = [ln["lane"] for ln in inv["lanes"]]
        for expected in ("基座模型推理", "模型 provider 分流端点", "CVE 情报同步",
                         "OOB 带外通道", "告警外发 webhook", "指标端点"):
            # lane 名带括号注解（如 "CVE 情报同步（NVD / GitHub Advisory）"），
            # 所以按前缀匹配，而不是全等。
            hit = [n for n in names if n.startswith(expected)]
            assert hit, "出网通道缺 %s（现有：%s）" % (expected, names)
        for ln in inv["lanes"]:
            assert "://" not in str(ln["endpoint_host"]), (
                "lane %s 的 endpoint_host 存了完整 URL：%s"
            )
            assert ln["config"], "lane %s 未给出对应配置项" % ln["lane"]
            assert ln["carries"], "lane %s 未说明外发载荷" % ln["lane"]
            if str(ln["endpoint_host"] or "").strip():
                # 只有真配了端点的 lane 才有法域；未配置的 lane 主机为空是正确表现
                assert ln["jurisdiction"] != "unknown", ln
            else:
                assert ln["enabled"] is False, (
                    "lane %s 没有端点却报已启用" % ln["lane"]
                )
        if not str(settings.alert_webhook or "").strip():
            hook = [ln for ln in inv["lanes"] if ln["lane"] == "告警外发 webhook"][0]
            assert hook["enabled"] is False, "ALERT_WEBHOOK 为空却报已启用"

    def test_allowlist_is_matched_per_host(self, monkeypatch):
        from importlib import reload

        import vulnclaw.core.data_sovereignty as sov
        from vulnclaw.core.settings import settings

        # settings 是进程级单例（env 在导入期已固化），改环境变量不会生效，
        # 所以这里直接 patch settings 字段 —— 这正是真实读数路径。
        monkeypatch.setattr(settings, "egress_allowlist", "e3s8.com,webhook.site")
        # 2026-11-10: 删 aliyun 后真实 AI_MODEL_CONFIGS 只剩 zhipu 一家（provider lane 仅 1 host），
        # 「多主机逐 host 拆分」断言需要 >=2 host 才成立。注入双 provider 测试夹具，
        # 不改生产配置、不放宽断言强度（两 host 均不在白名单 ⇒ provider lane 仍判 False）。
        monkeypatch.setattr(settings, "ai_model_configs", {
            "provider_a": {"base_url": "https://host-a.example.com/v1/"},
            "provider_b": {"base_url": "https://host-b.example.net/v1/"},
        })
        inv = reload(sov)
        report = inv.egress_inventory()
        assert report["egress_allowlist_active"] is True
        lanes = {ln["lane"]: ln for ln in report["lanes"]}

        def lane(prefix):
            for name, row in lanes.items():
                if name.startswith(prefix):
                    return row
            raise AssertionError("出网通道缺 %s" % prefix)

        assert lane("基座模型推理")["allowed_by_egress_allowlist"] is True
        assert lane("OOB 带外通道")["allowed_by_egress_allowlist"] is True
        assert lane("CVE 情报同步")["allowed_by_egress_allowlist"] is False, (
            "情报端点不在白名单却被放行 ⇒ 白名单没按 host 逐个生效"
        )
        # provider lane 里有多达 4 个主机，白名单只列了其中之一（e3s8.com 不在其中）
        # ⇒ 必须判 False；再用"只列其中之一"的方式证明逐 host 拆分确实生效
        provider = lane("模型 provider 分流端点")
        hosts = [h.strip() for h in str(provider["endpoint_host"]).split(",") if h.strip()]
        assert len(hosts) > 1, "provider lane 应含多个主机，实际 %s" % hosts
        assert provider["allowed_by_egress_allowlist"] is False
        monkeypatch.setattr(settings, "egress_allowlist", hosts[0])
        one = reload(sov).egress_inventory()
        prow = [ln for ln in one["lanes"]
                if str(ln["lane"]).startswith("模型 provider 分流端点")][0]
        assert prow["allowed_by_egress_allowlist"] is True, (
            "白名单只列多主机 lane 里的一个 host 时仍判不放行 ⇒ 没逐 host 拆分"
        )
        # 空值 = 不启用白名单（必须如实反映，不能被误读成默认已收紧）
        monkeypatch.setattr(settings, "egress_allowlist", "")
        blank = reload(sov).egress_inventory()
        assert blank["egress_allowlist_active"] is False
        assert all(ln["allowed_by_egress_allowlist"] is True for ln in blank["lanes"])

    def test_residency_posture_states_the_absence_of_controls(self):
        from vulnclaw.core.data_sovereignty import residency_posture
        from vulnclaw.core.settings import settings

        p = residency_posture()
        assert p["declared_residency_controls"] == [], (
            "凭空出现驻留开关即为造假；Settings 里本来就没有这类字段"
        )
        assert "没有" in p["declared_residency_note"]
        for key in ("oob", "ai", "intel", "alert", "metrics"):
            assert key in p["local_only_feasible"], "缺本地闭环方案 %s" % key
        assert isinstance(p["active_non_loopback_lanes"], list)
        text = json.dumps(p, ensure_ascii=False, default=str)
        for banned in ("符合 GDPR", "符合等保", "合规认证通过", "100% 本地"):
            assert banned not in text, "盘点模块不得发合规结论"
        assert "runtime_roll" not in text
        # 本仓不存在驻留类配置项：盘点结论必须与字段表一致
        assert not any("residenc" in f or "sovereign" in f
                       for f in type(settings).model_fields)


class TestFeedQaGuards:
    """TP-011：情报质量保证（只读 + 缺失必须可见）。"""

    def test_missing_index_is_reported_not_silently_passed(self):
        from vulnclaw.core.data.cve_index_builder import feed_qa_report

        with tempfile.TemporaryDirectory() as td:
            rep = feed_qa_report(td)
        assert rep["ok"] is False
        assert rep["reasons"], "索引缺失却给 ok=True，等于静默失能"
        assert isinstance(rep["thresholds"], dict) and rep["thresholds"]
        assert rep["reasons"][0].startswith("索引文件不存在")

    def test_thin_index_fails_every_declared_threshold(self):
        from vulnclaw.core.data.cve_index_builder import feed_qa_report

        with tempfile.TemporaryDirectory() as td:
            rec = {"cve_id": "CVE-2024-0001", "name": "t", "severity": "low",
                   "cvss": 1.0, "file_path": "x", "description": "",
                   "components": [], "versions": []}
            with open(os.path.join(td, "records.jsonl"), "w", encoding="utf-8") as fh:
                for i in range(3):
                    rec["cve_id"] = "CVE-2024-%04d" % i
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            with open(os.path.join(td, "index_meta.json"), "w", encoding="utf-8") as fh:
                json.dump({"built_at": "2026-10-18 00:00:00", "count": 3,
                         "by_severity": {"low": 3}, "components": 0}, fh)
            rep = feed_qa_report(td)
        assert rep["ok"] is False
        assert rep["total"] == 3
        joined = " ".join(rep["reasons"])
        assert "低于下限" in joined, rep["reasons"]
        assert "可抽组件记录占比" in joined, rep["reasons"]
        assert "critical+high" in joined, rep["reasons"]

    def test_qa_is_read_only(self):
        from vulnclaw.core.data.cve_index_builder import feed_qa_report
        from vulnclaw.paths import PROJECT_ROOT

        idx = os.path.join(str(PROJECT_ROOT), "thirdparty", "nuclei-templates",
                 "cve_index")
        if not os.path.isdir(idx):
            return
        before = _dir_digest(idx)
        rep = feed_qa_report(idx)
        assert before == _dir_digest(idx), "feed_qa_report 修改了索引目录（必须只读）"
        assert rep["index_age_days"] is not None
        if rep["ok"]:
            assert rep["total"] >= rep["thresholds"]["min_records"]
            assert rep["component_coverage"] >= rep["thresholds"]["min_component_coverage"]
        assert rep["reasons"] == [] or rep["ok"] is False

    def test_strict_gate_returns_false_on_failure_only(self):
        from vulnclaw.core.data.cve_index_builder import (
            assert_feed_quality, feed_qa_report)
        from vulnclaw.paths import PROJECT_ROOT

        with tempfile.TemporaryDirectory() as td:
            bad = feed_qa_report(td)
            assert bad["ok"] is False
            assert assert_feed_quality(td, strict=True) is False
            assert assert_feed_quality(td, strict=False) is True

        real = os.path.join(str(PROJECT_ROOT), "thirdparty", "nuclei-templates",
                 "cve_index")
        if os.path.isdir(real):
            rep = feed_qa_report(real)
            if rep["ok"]:
                assert assert_feed_quality(real, strict=True) is True

    def test_qa_thresholds_are_module_constants(self):
        import vulnclaw.core.data.cve_index_builder as b

        for name in ("_QA_MIN_RECORDS", "_QA_MAX_DUP_RATIO",
                     "_QA_MIN_COMPONENT_COVERAGE", "_QA_MIN_CRITICAL_HIGH_RATIO",
                     "_QA_MAX_AGE_DAYS"):
            assert hasattr(b, name), "阈值常量 %s 缺失" % name
        assert "feed_qa_report" in b.__all__
        assert "assert_feed_quality" in b.__all__


class TestNvdAnonFallback:
    """NVD 匿名回退（2026-11-25）：无 key 不再静默 return []，匿名请求可拉数据；key 优先。"""

    PAYLOAD = {"vulnerabilities": [{"cve": {
        "id": "CVE-2026-99999",
        "descriptions": [{"lang": "en", "value": "synthetic test vuln"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]},
    }}]}

    class _FakeResp:
        def __init__(self, payload, status=200):
            self._payload, self._status = payload, status

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        @property
        def status(self):
            return self._status

        async def json(self):
            return self._payload

    class _FakeSession:
        def __init__(self, payload, status=200):
            self._payload, self._status = payload, status
            self.sent_headers = None
            self.sent_url = None
            self.sent_params = None

        def get(self, url, params=None, headers=None, timeout=None):
            self.sent_headers = headers or {}
            self.sent_url = url
            self.sent_params = params
            return TestNvdAnonFallback._FakeResp(self._payload, self._status)

    def _run_fetch(self, fake, api_key, monkeypatch):
        import asyncio
        import vulnclaw.core.data.cve_index_builder as b
        import vulnclaw.core.utils as cu

        async def _fake_session():
            return fake

        monkeypatch.setattr(b, "_NVD_API_KEY", api_key)
        monkeypatch.setattr(cu, "get_shared_session", _fake_session)
        return asyncio.run(b._fetch_nvd(7))

    def test_anonymous_fallback_without_key(self, monkeypatch):
        fake = self._FakeSession(self.PAYLOAD)
        out = self._run_fetch(fake, "", monkeypatch)
        assert fake.sent_headers == {}, "无 key 不得带 apiKey 头"
        assert [e.cve_id for e in out] == ["CVE-2026-99999"]
        assert out[0].severity == "high"

    def test_key_preferred_when_configured(self, monkeypatch):
        fake = self._FakeSession(self.PAYLOAD)
        out = self._run_fetch(fake, "K-123", monkeypatch)
        assert fake.sent_headers == {"apiKey": "K-123"}
        assert [e.cve_id for e in out] == ["CVE-2026-99999"]

    def test_anon_rate_limit_is_reported_not_silent(self, monkeypatch):
        fake = self._FakeSession({}, status=429)
        out = self._run_fetch(fake, "", monkeypatch)
        assert out == []
        assert fake.sent_headers == {}


class TestSuppressedAuditRotation:
    """Round73: suppressed_exceptions.jsonl 无限追加曾涨到 104MB——写侧体积轮转守卫。"""

    def test_rotation_branch_exists_in_writer(self):
        root = Path(__file__).resolve().parents[1]
        src = (root / 'src' / 'vulnclaw' / 'core' / 'logger.py').read_text(encoding='utf-8')
        # 轮转分支：64MB 阈值 + os.replace 改名（task_ledger 先例同款）
        assert '64 * 1024 * 1024' in src, '体积阈值缺失'
        assert 'os.replace(' in src, '轮转改名缺失'
        # 双后缀修正：归档名应为 suppressed_exceptions.<ts>.jsonl（非 .jsonl.<ts>.jsonl）
        assert '_SUPPRESSED_AUDIT_PATH.replace(".jsonl", "")' in src, '双后缀修正缺失'

    def test_audit_suppressed_writes_and_returns_site(self, tmp_path, monkeypatch):
        import vulnclaw.core.logger as lg
        target = tmp_path / 'suppressed_exceptions.jsonl'
        monkeypatch.setattr(lg, '_SUPPRESSED_AUDIT_PATH', str(target))
        try:
            raise ValueError('probe-r73')
        except ValueError:
            site = lg.audit_suppressed('unit.r73')
        assert site == 'unit.r73'
        data = target.read_text(encoding='utf-8').strip().splitlines()
        assert len(data) == 1
        ev = json.loads(data[0])
        assert ev['type'] == 'ValueError' and 'probe-r73' in ev['message']
