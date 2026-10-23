# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""签名授权书（core/authz_doc.py）+ 执行点（cli.py authz / 扫描前置闸门）的守卫。

外部评审缺口 ④ 的验收：把「授权」从**提示词文案**（ai/core.py:726 /
ai/prompt_registry.py:1785 的「已获得目标属主书面授权」）升级为**可验证凭据**，
并且**真的接线**（本仓最恨「声明≠接线」）。

覆盖清单（逐条对应任务要求）：
  ① 正确签名 ⇒ ok
  ② 改一个字节的 targets ⇒ 签名不符 ⇒ 失败
  ③ 过期 ⇒ 失败
  ④ 未生效（not_before 在未来）⇒ 失败
  ⑤ 缺 AUTHZ_HMAC_KEY ⇒ 失败（fail-closed，不静默放行）
  ⑥ 目标匹配：子域命中 / 非子域不命中 / CIDR 命中 / 通配命中
     —— **逐项与 http_client.url_in_scope 对照**（防"两套口径"）
  ⑦ authz_require=1 且无授权书 ⇒ scan 入口拒绝（真跑 cli.main，不只断言配置值）
  ⑧ authz_require=0（默认）⇒ 行为与改动前一致（闸门零副作用）

测试密钥一律由 monkeypatch / env 注入，**不写死任何真实密钥**。
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from vulnclaw.core import authz_doc as AD

#: 测试专用密钥（一次性字符串，非真实密钥；只在本文件内使用）。
_TEST_KEY = "unit-test-key-not-a-real-secret"


# ==================================================================
# 夹具
# ==================================================================


@pytest.fixture()
def key(monkeypatch):
    """把测试密钥注入 env（**不写死真实密钥**，也不依赖外部 .env）。"""
    monkeypatch.setenv(AD.KEY_ENV, _TEST_KEY)
    return _TEST_KEY


@pytest.fixture()
def doc_factory(tmp_path):
    """产出 (路径, 文档 dict)；默认是一份 30 天有效、签名正确的授权书。"""

    def _make(targets=None, days=30, not_before=None, signed=True, name="authz.json"):
        targets = ["example.com", "*.wild.example", "10.0.0.0/8"] if targets is None else targets
        doc = AD.build_document(
            issuer="ACME Corp",
            subject="vulnclaw-test",
            targets=targets,
            days=days,
            not_before=not_before or "",
        )
        if signed:
            doc = AD.sign_document(doc, _TEST_KEY)
        path = Path(tmp_path) / name
        path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        return path, doc

    return _make


# ==================================================================
# ① 正确签名 ⇒ ok
# ==================================================================


class TestValidSignature:
    def test_signed_document_verifies(self, key, doc_factory):
        path, doc = doc_factory()
        ok, reason, loaded = AD.load_and_verify(str(path))
        assert ok is True, reason
        assert reason == "ok"
        assert loaded is not None
        assert AD.summary(loaded)["issuer"] == "ACME Corp"

    def test_signature_is_deterministic_and_key_bound(self, doc_factory):
        _path, doc = doc_factory(signed=False)
        a = AD.compute_signature(doc, _TEST_KEY)
        b = AD.compute_signature(doc, _TEST_KEY)
        c = AD.compute_signature(doc, _TEST_KEY + "-other")
        assert a == b, "同一输入两次签名不一致 ⇒ 规范化不稳定"
        assert a != c, "换密钥签名不变 ⇒ 密钥没进入签名"

    def test_signature_covers_non_signature_fields_only(self, doc_factory):
        """改 signature 字段本身不改变被签载荷；改别的字段必须改变载荷。"""
        _path, doc = doc_factory(signed=False)
        base = AD.canonical_payload(doc)
        with_sig = dict(doc, signature="deadbeef")
        assert AD.canonical_payload(with_sig) == base, "signature 不应参与被签载荷"
        assert AD.canonical_payload(dict(doc, issuer="Other")) != base, (
            "issuer 变了载荷却不变 ⇒ 该字段逃逸出签名覆盖"
        )
        assert AD.canonical_payload(dict(doc, targets=["evil.example"])) != base, (
            "targets 变了载荷却不变 ⇒ 范围字段逃逸出签名覆盖"
        )

    def test_canonicalization_matches_existing_evidence_chain(self, doc_factory):
        """规范化口径必须与 evidence_merkle / audit_receipt / policy_ledger 逐字一致。

        这是"不许造第二套规范化"的机械证明：三者的 _canon 与 AD._canon 必须同源。
        """
        from vulnclaw.core import audit_receipt, evidence_merkle, policy_ledger

        sample = {"b": 1, "a": "中文", "c": [1, 2, {"d": None}]}
        for mod in (audit_receipt, evidence_merkle, policy_ledger):
            assert mod._canon(sample) == AD._canon(sample), (
                "%s._canon 与 authz_doc._canon 口径分裂 ⇒ 出现第二套规范化" % mod.__name__
            )


# ==================================================================
# ② 改一个字节 ⇒ 签名不符 ⇒ 失败
# ==================================================================


class TestTamperDetection:
    def test_tampered_targets_fail_verification(self, key, doc_factory):
        path, doc = doc_factory()
        raw = path.read_text(encoding="utf-8")
        tampered = raw.replace("example.com", "example.org", 1)
        assert tampered != raw, "夹具没生效：targets 未被改动"
        path.write_text(tampered, encoding="utf-8")

        ok, reason, _doc = AD.load_and_verify(str(path))
        assert ok is False, "改了一个字节的 targets 竟然验签通过 ⇒ 签名没覆盖 targets"
        assert "签名不符" in reason

    def test_single_byte_change_in_issuer_fails(self, key, doc_factory):
        path, doc = doc_factory()
        obj = json.loads(path.read_text(encoding="utf-8"))
        obj["issuer"] = str(obj["issuer"]) + "X"
        path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        ok, reason, _ = AD.load_and_verify(str(path))
        assert ok is False and "签名不符" in reason

    def test_appended_field_also_fails(self, key, doc_factory):
        """新增字段必须进入签名覆盖（否则可用"加个 targets_extra"绕过）。"""
        path, _doc = doc_factory()
        obj = json.loads(path.read_text(encoding="utf-8"))
        obj["targets_extra"] = ["evil.example"]
        path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        ok, reason, _ = AD.load_and_verify(str(path))
        assert ok is False and "签名不符" in reason

    def test_wrong_key_fails(self, key, doc_factory):
        path, _doc = doc_factory()
        ok, reason, _ = AD.load_and_verify(str(path), key="a-different-key")
        assert ok is False and "签名不符" in reason

    def test_unsigned_document_fails(self, key, doc_factory):
        path, _doc = doc_factory(signed=False)
        ok, reason, _ = AD.load_and_verify(str(path))
        assert ok is False and "signature" in reason


# ==================================================================
# ③ 过期 / ④ 未生效
# ==================================================================


class TestValidityWindow:
    def test_expired_document_fails(self, key, doc_factory):
        path, _doc = doc_factory(days=1)
        obj = json.loads(path.read_text(encoding="utf-8"))
        past = datetime.now(timezone.utc) - timedelta(days=400)
        obj["not_before"] = AD._iso(past)
        obj["not_after"] = AD._iso(past + timedelta(days=1))
        obj = AD.sign_document(obj, _TEST_KEY)   # 重新签名：专门测有效期而非签名
        path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        ok, reason, _ = AD.load_and_verify(str(path))
        assert ok is False and "过期" in reason

    def test_not_yet_valid_document_fails(self, key, doc_factory):
        path, _doc = doc_factory(days=30)
        obj = json.loads(path.read_text(encoding="utf-8"))
        future = datetime.now(timezone.utc) + timedelta(days=5)
        obj["not_before"] = AD._iso(future)
        obj["not_after"] = AD._iso(future + timedelta(days=10))
        obj = AD.sign_document(obj, _TEST_KEY)
        path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        ok, reason, _ = AD.load_and_verify(str(path))
        assert ok is False and "尚未生效" in reason

    def test_boundary_inside_window_passes(self, key, doc_factory):
        """窗口边界内（now 严格在 not_before/not_after 之间）必须通过。"""
        now = datetime.now(timezone.utc)
        path, _doc = doc_factory(not_before=AD._iso(now - timedelta(minutes=1)))
        ok, reason, _ = AD.load_and_verify(str(path), now=now)
        assert ok is True, reason

    def test_bad_timestamp_fails_closed(self, key, doc_factory):
        path, _doc = doc_factory()
        obj = json.loads(path.read_text(encoding="utf-8"))
        obj["not_after"] = "not-a-date"
        obj = AD.sign_document(obj, _TEST_KEY)
        path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        ok, reason, _ = AD.load_and_verify(str(path))
        assert ok is False and "not_after" in reason


# ==================================================================
# ⑤ 缺密钥 ⇒ fail-closed（不静默放行）
# ==================================================================


class TestKeyMissingFailsClosed:
    def test_missing_key_fails(self, monkeypatch, doc_factory):
        monkeypatch.delenv(AD.KEY_ENV, raising=False)
        path, _doc = doc_factory()
        ok, reason, _ = AD.load_and_verify(str(path))
        assert ok is False, "缺密钥竟然放行 ⇒ 与「提示词文案」没有区别（静默放行）"
        assert AD.KEY_ENV in reason
        assert "fail-closed" in reason

    def test_blank_key_fails(self, monkeypatch, doc_factory):
        monkeypatch.setenv(AD.KEY_ENV, "   ")
        path, _doc = doc_factory()
        ok, reason, _ = AD.load_and_verify(str(path))
        assert ok is False and AD.KEY_ENV in reason

    def test_missing_file_fails(self, key, tmp_path):
        ok, reason, doc = AD.load_and_verify(str(Path(tmp_path) / "nope.json"))
        assert ok is False and doc is None
        assert "不存在" in reason

    def test_broken_json_fails(self, key, tmp_path):
        p = Path(tmp_path) / "broken.json"
        p.write_text("{not json", encoding="utf-8")
        ok, reason, doc = AD.load_and_verify(str(p))
        assert ok is False and doc is None and "JSON" in reason

    def test_non_object_top_level_fails(self, key, tmp_path):
        p = Path(tmp_path) / "list.json"
        p.write_text("[1, 2, 3]", encoding="utf-8")
        ok, reason, doc = AD.load_and_verify(str(p))
        assert ok is False and doc is None and "对象" in reason

    def test_missing_required_field_fails(self, key):
        doc = AD.sign_document({
            "issuer": "x", "subject": "y", "targets": ["example.com"],
            "not_before": AD._iso(datetime.now(timezone.utc)),
            "not_after": AD._iso(datetime.now(timezone.utc) + timedelta(days=1)),
        }, _TEST_KEY)   # 故意缺 nonce
        ok, reason = AD.verify_document(doc, key=_TEST_KEY)
        assert ok is False and "nonce" in reason

    def test_targets_not_a_list_fails(self, key):
        doc = AD.build_document("i", "s", "example.com", days=5)
        doc["targets"] = "example.com"
        doc = AD.sign_document(doc, _TEST_KEY)
        ok, reason = AD.verify_document(doc, key=_TEST_KEY)
        assert ok is False and "数组" in reason

    def test_unknown_algo_fails(self, key):
        doc = AD.build_document("i", "s", "example.com", days=5)
        doc["algo"] = "rsa-sha1"
        doc = AD.sign_document(doc, _TEST_KEY)
        ok, reason = AD.verify_document(doc, key=_TEST_KEY)
        assert ok is False and "算法" in reason


# ==================================================================
# ⑥ 目标匹配：与 http_client.url_in_scope **逐项对照**
# ==================================================================


class TestTargetMatchingParity:
    """防「两套口径」的关键：同一条目集合下，授权书判定 == url_in_scope 判定。

    唯一**刻意**的分歧是"条目为空"：url_in_scope 返回 True（未配置=不限制的旧
    行为兼容），授权书返回 False（空白名单不构成授权）—— 单独断言。
    """

    CASES = [
        # (条目, 目标, 期望命中)
        (["example.com"], "https://example.com/", True),
        (["example.com"], "https://sub.example.com/a?b=1", True),          # 子域命中
        (["example.com"], "https://deep.sub.example.com/", True),          # 多级子域
        (["example.com"], "https://evil-example.com/", False),             # 非子域（后缀陷阱）
        (["example.com"], "https://example.com.evil.test/", False),        # 后缀伪装
        (["example.com"], "https://notexample.com/", False),               # 非子域不命中
        (["*.example.com"], "https://sub.example.com/", True),             # 通配命中
        (["*.example.com"], "https://example.com/", True),                 # 通配=自身+子域
        (["*.example.com"], "https://other.test/", False),
        # ⚠️ 下面两条：url_in_scope 对**显式传入的 entries 不做归一化**（归一化只在
        # parse_scope()/authorization_targets() 里发生）⇒ 两侧都**不命中**。
        # 这正是"逐项对照"的价值：期望值必须照抄参照实现，而不是照抄直觉。
        ([".example.com"], "https://sub.example.com/", False),           # 原始写法未归一化
        (["https://WWW.Example.com/path"], "https://www.example.com/", False),  # 同上
        (["10.0.0.0/8"], "http://10.1.2.3/", True),                        # CIDR 命中
        (["10.0.0.0/8"], "http://11.1.2.3/", False),                       # CIDR 不命中
        (["192.168.1.0/24"], "http://192.168.1.55/", True),
        (["192.168.1.0/24"], "http://192.168.2.55/", False),
        (["1.2.3.4"], "http://1.2.3.4/", True),                            # 精确 IP
        (["1.2.3.4"], "http://1.2.3.5/", False),
        (["example.com", "10.0.0.0/8"], "http://10.9.9.9/", True),         # 多条目任一命中
    ]

    @pytest.mark.parametrize("entries,target,expected", CASES)
    def test_matches_url_in_scope(self, entries, target, expected):
        from vulnclaw.core.http_client import url_in_scope

        got = AD.target_in_authorization(target, entries=entries)
        ref = url_in_scope(target, entries)
        assert got == ref, (
            "授权书与 url_in_scope 口径分裂：entries=%r target=%r 授权书=%r url_in_scope=%r"
            % (entries, target, got, ref)
        )
        assert got is expected, (
            "entries=%r target=%r 期望 %r，实得 %r" % (entries, target, expected, got)
        )

    def test_bare_host_is_matched_not_fail_open(self):
        """裸域必须能被判定（url_in_scope 对无协议串会 hostname=None ⇒ 直接 True）。

        若授权书直接委派而不补协议，裸域会**恒放行**（fail-open）—— 这里钉住修复。
        """
        assert AD.target_in_authorization("sub.example.com", entries=["example.com"]) is True
        assert AD.target_in_authorization("other.test", entries=["example.com"]) is False

    def test_normalized_entries_are_used_on_the_doc_path(self):
        """扫描闸门走的是 doc 路径（内部先归一化）⇒ 原始写法必须被归一化后命中。

        与上一条对照：entries 显式传入时不归一化（对齐 url_in_scope），
        doc 传入时归一化（授权书自己的语义，也复用同一套 _normalize_scope_entry）。
        """
        assert AD.target_in_authorization(
            "https://sub.example.com/", doc={"targets": [".example.com"]}) is True
        assert AD.target_in_authorization(
            "https://www.example.com/",
            doc={"targets": ["https://WWW.Example.com/path"]}) is True
        assert AD.target_in_authorization(
            "https://other.test/", doc={"targets": [".example.com"]}) is False

    def test_normalization_delegates_to_http_client(self):
        from vulnclaw.core.http_client import _normalize_scope_entry

        doc = {"targets": ["https://WWW.X.com/", ".y.com", "*.z.com", "10.0.0.0/8", "  "]}
        assert AD.authorization_targets(doc) == [
            _normalize_scope_entry("https://WWW.X.com/"),
            _normalize_scope_entry(".y.com"),
            _normalize_scope_entry("*.z.com"),
            _normalize_scope_entry("10.0.0.0/8"),
        ]

    def test_empty_targets_fail_closed_while_url_in_scope_allows(self):
        """刻意的唯一分歧：空白名单 ⇒ 授权书 False，url_in_scope True（旧行为兼容）。"""
        from vulnclaw.core.http_client import url_in_scope

        assert AD.target_in_authorization("https://example.com/", entries=[]) is False
        assert AD.target_in_authorization("https://example.com/", doc={"targets": []}) is False
        assert url_in_scope("https://example.com/", []) is True

    def test_unusable_scope_helpers_fail_closed(self, monkeypatch):
        monkeypatch.setattr(AD, "_scope_helpers", lambda: (None, None))
        assert AD.target_in_authorization("https://example.com/", entries=["example.com"]) is False
        assert AD.authorization_targets({"targets": ["example.com"]}) == []

    def test_targets_cover_batch(self):
        doc = {"targets": ["example.com"]}
        ok, misses = AD.targets_cover(doc, ["https://example.com/", "https://sub.example.com/"])
        assert ok is True and misses == []
        ok, misses = AD.targets_cover(doc, ["https://example.com/", "https://evil.test/"])
        assert ok is False and misses == ["https://evil.test/"]
        assert AD.targets_cover(doc, []) == (False, [])


# ==================================================================
# ⑦⑧ 执行点：cli.py 的扫描前置闸门（真跑，不只断言配置值）
# ==================================================================


class TestScanGateWiring:
    def test_require_on_without_doc_rejects_scan(self, monkeypatch):
        """authz_require=1 且无授权书 ⇒ scan 入口拒绝执行（fail-closed）。"""
        import vulnclaw.cli as cli
        from vulnclaw.config.settings import settings

        monkeypatch.setattr(settings, "authz_require", True, raising=False)
        monkeypatch.setattr(settings, "authz_doc_file", "", raising=False)

        forwarded = {"called": False}

        def _fake_run_scan_main(argv):
            forwarded["called"] = True

        monkeypatch.setattr(cli, "_run_scan_main", _fake_run_scan_main)
        with pytest.raises(SystemExit) as exc:
            cli.main(["scan", "-t", "https://example.com"])
        assert exc.value.code == 2, "应 rc=2 拒绝执行"
        assert forwarded["called"] is False, "闸门失败却仍然转发了扫描 ⇒ 不是 fail-closed"

    def test_require_on_with_valid_doc_allows_scan(self, monkeypatch, doc_factory):
        """authz_require=1 + 有效授权书 + 目标在范围内 ⇒ 放行，且范围来自授权书。"""
        import vulnclaw.cli as cli
        from vulnclaw.config.settings import settings

        monkeypatch.setenv(AD.KEY_ENV, _TEST_KEY)
        path, _doc = doc_factory(targets=["example.com"])
        monkeypatch.setattr(settings, "authz_require", True, raising=False)
        monkeypatch.setattr(settings, "authz_doc_file", str(path), raising=False)
        monkeypatch.setattr(settings, "allowed_scope", "", raising=False)

        captured = {}

        def _fake_run_scan_main(argv):
            captured["argv"] = list(argv)
            captured["scope"] = settings.allowed_scope

        monkeypatch.setattr(cli, "_run_scan_main", _fake_run_scan_main)
        cli.main(["scan", "-t", "https://sub.example.com/"])
        assert captured["argv"][:2] == ["-t", "https://sub.example.com/"]
        assert captured["scope"] == "example.com", (
            "授权书的 targets 未成为该次扫描的范围来源：%r" % captured["scope"]
        )

    def test_require_on_with_out_of_scope_target_rejects(self, monkeypatch, doc_factory):
        import vulnclaw.cli as cli
        from vulnclaw.config.settings import settings

        monkeypatch.setenv(AD.KEY_ENV, _TEST_KEY)
        path, _doc = doc_factory(targets=["example.com"])
        monkeypatch.setattr(settings, "authz_require", True, raising=False)
        monkeypatch.setattr(settings, "authz_doc_file", str(path), raising=False)

        def _never(argv):
            raise AssertionError("越界目标竟然被转发给扫描")

        monkeypatch.setattr(cli, "_run_scan_main", _never)
        with pytest.raises(SystemExit) as exc:
            cli.main(["scan", "-t", "https://evil.test/"])
        assert exc.value.code == 2

    def test_require_on_with_tampered_doc_rejects(self, monkeypatch, doc_factory):
        import vulnclaw.cli as cli
        from vulnclaw.config.settings import settings

        monkeypatch.setenv(AD.KEY_ENV, _TEST_KEY)
        path, _doc = doc_factory(targets=["example.com"])
        raw = path.read_text(encoding="utf-8").replace("example.com", "evil.test", 1)
        path.write_text(raw, encoding="utf-8")
        monkeypatch.setattr(settings, "authz_require", True, raising=False)
        monkeypatch.setattr(settings, "authz_doc_file", str(path), raising=False)

        def _never(argv):
            raise AssertionError("签名不符竟然被转发给扫描")

        monkeypatch.setattr(cli, "_run_scan_main", _never)
        with pytest.raises(SystemExit) as exc:
            cli.main(["scan", "-t", "https://evil.test/"])
        assert exc.value.code == 2

    def test_default_require_off_is_zero_side_effect(self, monkeypatch):
        """⑧ 默认（authz_require=0）⇒ 闸门零副作用：不读文件、不 import authz_doc。

        "行为与改动前一致"的机械证明：即使 AUTHZ_DOC_FILE 指向一个**不存在**的文件、
        甚至 AUTHZ_HMAC_KEY 完全没配，扫描也照旧被转发（闸门立即返回）。
        """
        import sys

        import vulnclaw.cli as cli
        from vulnclaw.config.settings import settings

        assert type(settings).model_fields["authz_require"].default is False, (
            "authz_require 的默认值不是 False ⇒ 默认行为会改变"
        )
        monkeypatch.setattr(settings, "authz_require", False, raising=False)
        monkeypatch.setattr(settings, "authz_doc_file", "/nonexistent/authz.json", raising=False)
        monkeypatch.delenv(AD.KEY_ENV, raising=False)

        captured = {}

        def _fake_run_scan_main(argv):
            captured["argv"] = list(argv)

        monkeypatch.setattr(cli, "_run_scan_main", _fake_run_scan_main)
        # 闸门必须先于任何 authz 相关 import 返回 —— 把已加载的模块摘掉再验证。
        saved = sys.modules.pop("vulnclaw.core.authz_doc", None)
        try:
            cli.main(["scan", "-t", "https://example.com"])
            assert captured["argv"][:2] == ["-t", "https://example.com"]
            assert "vulnclaw.core.authz_doc" not in sys.modules, (
                "默认关闭时闸门仍 import 了 authz_doc ⇒ 不是零副作用"
            )
        finally:
            if saved is not None:
                sys.modules["vulnclaw.core.authz_doc"] = saved

    def test_compat_path_also_gated(self, monkeypatch):
        """旧风格 python scan.py -t URL（不经子命令）也必须过同一道闸门。"""
        import vulnclaw.cli as cli
        from vulnclaw.config.settings import settings

        monkeypatch.setattr(settings, "authz_require", True, raising=False)
        monkeypatch.setattr(settings, "authz_doc_file", "", raising=False)

        def _never(argv):
            raise AssertionError("兼容路径竟然绕过了授权闸门")

        monkeypatch.setattr(cli, "_run_scan_main", _never)
        with pytest.raises(SystemExit) as exc:
            cli.main(["-t", "https://example.com"])
        assert exc.value.code == 2

    def test_compat_path_offline_actions_not_gated(self, monkeypatch):
        """离线/只读动作（--health 等）不该被授权闸门拦住（默认关时更不该）。"""
        import vulnclaw.cli as cli

        captured = {}

        def _fake_run_scan_main(argv):
            captured["argv"] = list(argv)

        monkeypatch.setattr(cli, "_run_scan_main", _fake_run_scan_main)
        cli.main(["--health"])
        assert captured["argv"] == ["--health"]

    def test_looks_like_scan_classifier(self):
        import vulnclaw.cli as cli

        assert cli._looks_like_scan(["-t", "https://x"]) is True
        assert cli._looks_like_scan(["--target", "https://x"]) is True
        assert cli._looks_like_scan(["-l", "targets.txt"]) is True
        assert cli._looks_like_scan(["--health"]) is False
        assert cli._looks_like_scan(["--code", "--repo", "."]) is False
        assert cli._looks_like_scan([]) is False
        assert cli._looks_like_scan(["-t", "x", "--health"]) is False
        assert cli._extract_target(["-t", "https://x", "--deep"]) == "https://x"
        assert cli._extract_target(["--target=https://y"]) == "https://y"
        assert cli._extract_target(["--health"]) == ""


# ==================================================================
# CLI 子命令：authz verify / sign（真跑 main()，stdout 契约）
# ==================================================================


class TestAuthzCli:
    def test_verify_ok_rc0(self, monkeypatch, doc_factory, capsys):
        import vulnclaw.cli as cli

        monkeypatch.setenv(AD.KEY_ENV, _TEST_KEY)
        path, _doc = doc_factory()
        with pytest.raises(SystemExit) as exc:
            cli.main(["authz", "verify", "--file", str(path)])
        assert exc.value.code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["validity_ok"] is True
        assert "example.com" in payload["targets_normalized"]

    def test_verify_bad_rc2(self, monkeypatch, doc_factory, capsys):
        import vulnclaw.cli as cli

        monkeypatch.setenv(AD.KEY_ENV, _TEST_KEY)
        path, _doc = doc_factory()
        path.write_text(path.read_text(encoding="utf-8").replace("example.com", "evil.test", 1),
                        encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            cli.main(["authz", "verify", "--file", str(path)])
        assert exc.value.code == 2
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert "签名不符" in payload["reason"]

    def test_verify_missing_key_rc2(self, monkeypatch, doc_factory, capsys):
        import vulnclaw.cli as cli

        monkeypatch.delenv(AD.KEY_ENV, raising=False)
        path, _doc = doc_factory()
        with pytest.raises(SystemExit) as exc:
            cli.main(["authz", "verify", "--file", str(path)])
        assert exc.value.code == 2
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False and AD.KEY_ENV in payload["reason"]

    def test_verify_uses_env_doc_file_when_flag_absent(self, monkeypatch, doc_factory, capsys):
        import vulnclaw.cli as cli
        from vulnclaw.config.settings import settings

        monkeypatch.setenv(AD.KEY_ENV, _TEST_KEY)
        path, _doc = doc_factory()
        monkeypatch.setattr(settings, "authz_doc_file", str(path), raising=False)
        with pytest.raises(SystemExit) as exc:
            cli.main(["authz", "verify"])
        assert exc.value.code == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True

    def test_sign_then_verify_roundtrip(self, monkeypatch, tmp_path, capsys):
        """sign 真产出可用授权书（自签 → 验签闭环）。"""
        import vulnclaw.cli as cli

        monkeypatch.setenv(AD.KEY_ENV, _TEST_KEY)
        out = Path(tmp_path) / "signed.json"
        with pytest.raises(SystemExit) as exc:
            cli.main(["authz", "sign", "--issuer", "ACME", "--subject", "agent",
                      "--targets", "example.com,10.0.0.0/8", "--days", "7",
                      "--out", str(out)])
        assert exc.value.code == 0
        signed = json.loads(capsys.readouterr().out)
        assert signed["signature"]
        assert out.is_file()
        ok, reason, _doc = AD.load_and_verify(str(out))
        assert ok is True, reason
        assert AD.authorization_targets(signed) == ["example.com", "10.0.0.0/8"]

    def test_sign_without_key_rc2(self, monkeypatch, tmp_path, capsys):
        import vulnclaw.cli as cli

        monkeypatch.delenv(AD.KEY_ENV, raising=False)
        with pytest.raises(SystemExit) as exc:
            cli.main(["authz", "sign", "--targets", "example.com",
                      "--out", str(Path(tmp_path) / "x.json")])
        assert exc.value.code == 2
        assert AD.KEY_ENV in capsys.readouterr().err


# ==================================================================
# 守卫：子命令可达性 + 提示词未被本模块改动
# ==================================================================


class TestReachabilityAndScope:
    def test_authz_subcommand_is_dispatch_reachable(self):
        """authz 必须在 cli.py 的顶层分发白名单里（否则子命令不可达）。"""
        import ast

        root = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "cli.py"
        tree = ast.parse(root.read_text(encoding="utf-8"))
        whitelists = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Compare) and len(node.ops) == 1
                    and isinstance(node.ops[0], ast.NotIn)):
                continue
            left = node.left
            if not (isinstance(left, ast.Subscript)
                    and isinstance(left.value, ast.Name) and left.value.id == "argv"):
                continue
            cmp = node.comparators[0]
            if isinstance(cmp, ast.Tuple):
                whitelists.append({e.value for e in cmp.elts
                                   if isinstance(e, ast.Constant)})
        assert whitelists, "未找到分发白名单 ⇒ 守卫定位失效"
        assert any("authz" in wl for wl in whitelists), "authz 未进分发白名单 ⇒ 子命令不可达"

    def test_prompt_layer_is_not_touched_by_this_module(self):
        """本模块**不改**提示词（那是产品决策）；只如实声明二者不是一回事。

        反向对照：确认 core.authorized_context 文案仍在（没被本模块删改），
        且 authz_doc 的 docstring 明确写出「提示词层声明 ≠ 可验证凭据」。
        """
        text = (Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "ai"
                / "prompt_registry.py").read_text(encoding="utf-8")
        assert "core.authorized_context" in text, "提示词注册表被改动（不在本任务范围）"
        docstring = AD.__doc__ or ""
        assert "提示词层声明 ≠ 可验证凭据" in docstring, (
            "authz_doc 的模块 docstring 必须如实写明「提示词层声明 ≠ 可验证凭据」"
        )

    def test_module_has_no_third_party_dependency(self):
        """纯 stdlib（hmac/hashlib/json）—— 不引入新依赖。"""
        import ast

        src = (Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core"
               / "authz_doc.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                mods.add(node.module.split(".")[0])
        allowed = {
            "__future__", "hashlib", "hmac", "json", "os", "secrets",
            "datetime", "typing", "pathlib", "vulnclaw",
        }
        assert mods <= allowed, "authz_doc 引入了预期外依赖: %s" % sorted(mods - allowed)
        assert "hmac" in mods and "hashlib" in mods
