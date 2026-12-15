# -*- coding: utf-8 -*-
"""SP2 确定性去重前置：指纹去重 + 语义疑似分组 + LLM 裁决合并。"""
from vulnclaw.core.dedupe import (
    deterministic_dedupe,
    findings_fingerprint,
    merge_llm_verdict,
)


def _f(url="http://t.example.com/a.php", ftype="SQL Injection", param="id",
       method="GET", severity="High", verdict="likely", confidence="high",
       **extra):
    d = {
        "url": url, "type": ftype, "parameter": param, "method": method,
        "severity": severity, "verdict": verdict, "confidence": confidence,
        "evidence": "evidence-text",
    }
    d.update(extra)
    return d


class TestFingerprint:
    def test_query_stripped(self):
        a = findings_fingerprint(_f(url="http://t.example.com/a.php?id=1"))
        b = findings_fingerprint(_f(url="http://t.example.com/a.php?debug=1"))
        assert a == b

    def test_type_case_insensitive(self):
        a = findings_fingerprint(_f(ftype="SQL Injection"))
        b = findings_fingerprint(_f(ftype="sql injection"))
        assert a == b

    def test_param_differentiates(self):
        a = findings_fingerprint(_f(param="id"))
        b = findings_fingerprint(_f(param="name"))
        assert a != b


class TestDeterministicDedupe:
    def test_exact_dup_merged(self):
        kept, amb = deterministic_dedupe([_f(), _f()])
        assert len(kept) == 1
        assert amb == []

    def test_strongest_kept(self):
        weak = _f(severity="Low", verdict="suspicious", confidence="low")
        strong = _f(severity="Critical", verdict="confirm", confidence="high")
        kept, _ = deterministic_dedupe([weak, strong])
        assert kept[0]["severity"] == "Critical"
        assert kept[0]["verdict"] == "confirm"

    def test_different_param_not_merged(self):
        kept, amb = deterministic_dedupe([_f(param="id"), _f(param="name")])
        assert len(kept) == 2
        # 同位置同类型不同参数 -> 语义疑似组（供 LLM 裁决）
        assert len(amb) == 1
        assert amb[0]["count"] == 2

    def test_ambiguous_group_structure(self):
        kept, amb = deterministic_dedupe([_f(param="a"), _f(param="b")])
        g = amb[0]
        assert g["location"].endswith("/a.php")
        assert g["type"] == "sql injection"
        assert {c["parameter"] for c in g["candidates"]} == {"a", "b"}


class TestLLMMerge:
    def test_merge_drops_duplicates(self):
        f1 = _f(param="a")
        f2 = _f(param="b")
        kept, amb = deterministic_dedupe([f1, f2])
        loc = amb[0]["location"]
        # LLM 判 b 是 a 的重复 -> 保留 a（同强度保留先到），丢 b
        decided = {f"{loc}|sql injection|b": True}
        merged = merge_llm_verdict(kept, amb, decided)
        assert len(merged) == 1
        assert merged[0]["parameter"] == "a"

    def test_merge_keeps_when_not_duplicate(self):
        f1 = _f(param="a")
        f2 = _f(param="b")
        kept, amb = deterministic_dedupe([f1, f2])
        merged = merge_llm_verdict(kept, amb, {})  # 未裁决 -> 全部保留
        assert len(merged) == 2


class TestChineseConfidence:
    """H1: 引擎中文 confidence（高/中/低）必须参与合并选优（此前全部平权 0.5）。"""

    def test_confidence_rank_ordering(self):
        from vulnclaw.core.dedupe import _conf_of
        assert _conf_of({"confidence": "高"}) > _conf_of({"confidence": "中"})
        assert _conf_of({"confidence": "中"}) > _conf_of({"confidence": "低"})

    def test_float_01_confidence_supported(self):
        from vulnclaw.core.dedupe import _conf_of
        assert _conf_of({"confidence": 0.95}) >= 0.9
        assert _conf_of({"confidence": 0.7}) >= 0.6
        assert _conf_of({"confidence": 0.4}) < 0.6
        assert _conf_of({"confidence": 75}) == 0.7  # 0-100 尺度保持不变

    def test_strong_chinese_confidence_wins(self):
        weak = _f(severity="High", verdict="likely", confidence="中")
        strong = _f(severity="High", verdict="likely", confidence="高")
        kept, _ = deterministic_dedupe([weak, strong])
        assert kept[0]["confidence"] == "高"


class TestEvidenceMerge:
    """H2: 同强度合并不得丢弃后到者的场外证据/实锤字段。"""

    def test_same_strength_merges_evidence(self):
        a = _f()
        b = _f(nuclei_result="template-hit", cross_tool_confirmed=True)
        kept, _ = deterministic_dedupe([a, b])
        assert len(kept) == 1
        assert kept[0]["nuclei_result"] == "template-hit"
        assert kept[0]["cross_tool_confirmed"] is True

    def test_stronger_update_keeps_weak_hardproof(self):
        weak = _f(severity="Low", verdict="suspicious", confidence="low",
                  cross_confirmed=True)
        strong = _f(severity="Critical", verdict="confirm", confidence="high")
        kept, _ = deterministic_dedupe([weak, strong])
        assert kept[0]["severity"] == "Critical"
        assert kept[0]["cross_confirmed"] is True


class TestParamNorm:
    """H3: 参数名保留 _ - . 分隔符，不得因归一化误合并不同参数。"""

    def test_separators_do_not_merge(self):
        a = _f(param="user_id")
        b = _f(param="user.id")
        c = _f(param="user-id")
        assert findings_fingerprint(a) != findings_fingerprint(b)
        assert findings_fingerprint(b) != findings_fingerprint(c)
        kept, _ = deterministic_dedupe([a, b, c])
        assert len(kept) == 3


class TestLLMMergeKeyIncludesType:
    """H4: 裁决 key 含 type——裁删 sqli 不得误删同 param 的 xss。"""

    def test_same_param_different_type_not_dropped(self):
        f1 = _f(ftype="SQL Injection", param="id")
        f2 = _f(ftype="XSS", param="id")
        kept, _ = deterministic_dedupe([f1, f2])
        loc = "http://t.example.com/a.php"
        decided = {f"{loc}|sql injection|id": True}
        merged = merge_llm_verdict(kept, {}, decided)
        assert len(merged) == 1
        assert merged[0]["type"].lower() == "xss"

class TestPathVariantFold:
    """R11 (2026-12-12): 同簇路径变体折叠 —— struts2 复扫 47 条 CRLF 洪水实证。"""

    def _crlf(self, path):
        return _f(url=f"http://127.0.0.1:8081{path}", ftype="CRLF注入-响应拆分(响应拆分-Cookie)",
                  param="id", method="", severity="Critical", verdict="", confidence="")

    def test_flood_folded_to_one_rep(self):
        items = [self._crlf(p) for p in ("/session", "/deployment", "/profile", "/Products", "/access", "/admin")]
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 1
        assert kept[0].get("folded_count") == 6
        assert len(kept[0].get("variant_paths", [])) == 6
        assert any(g.get("fold_reason") == "path_variant_cluster" for g in amb)

    def test_small_cluster_not_folded(self):
        items = [self._crlf(p) for p in ("/a", "/b")]
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 2
        assert not any(g.get("fold_reason") == "path_variant_cluster" for g in amb)

    def test_verified_representative_wins(self):
        weak = self._crlf("/a")
        weak["verified"] = False
        strong = self._crlf("/b")
        strong["verified"] = True
        items = [weak] + [self._crlf(p) for p in ("/c", "/d", "/e", "/g")] + [strong]
        kept, _ = deterministic_dedupe(items)
        assert len(kept) == 1
        assert kept[0].get("url").endswith("/b")

    def test_different_type_not_folded(self):
        a = self._crlf("/a")
        b = self._crlf("/b")
        b["type"] = "SQL注入(报错型)"
        items = [a, b, self._crlf("/c"), self._crlf("/d"), self._crlf("/e"), self._crlf("/g")]
        kept, _ = deterministic_dedupe(items)
        crlf_kept = [k for k in kept if "CRLF" in str(k.get("type"))]
        assert len(crlf_kept) == 1

    def test_two_params_two_folds(self):
        items = []
        for p in ("/a", "/b", "/c", "/d", "/e"):
            items.append(self._crlf(p))
        for p in ("/f", "/g", "/h", "/i", "/j"):
            x = self._crlf(p)
            x["parameter"] = "name"
            items.append(x)
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 2
        folds = [g for g in amb if g.get("fold_reason") == "path_variant_cluster"]
        assert len(folds) == 2

class TestEndpointSignatureFold:
    """R13-③ (2026-12-13): 报告侧跨端点同签名折叠 —— 43 条 CRLF-Cookie 洪水实证。

    同一 finding 签名（type+method+param+description，端点无关）跨多端点重复时，
    主列表折叠为 1 条代表项（folded_count + folded_endpoints），明细进
    dedupe_ambiguous（fold_reason=signature_variant_cluster）不丢信息。
    """

    def _crlf(self, host, path):
        return _f(url=f"http://{host}{path}", ftype="CRLF注入-响应拆分(响应拆分-Cookie)",
                  param="id", method="", severity="Critical", verdict="", confidence="",
                  description="服务端未过滤 CRLF，攻击者可通过响应拆分注入任意 Set-Cookie 头，"
                              "实现会话固定与缓存投毒。")

    def test_flood_43_to_one(self):
        # 43 条同描述同签名打散 11 个 host（每 host 3-4 条，不触发 R11 同 host 路径折叠）
        items = []
        n = 0
        for i in range(10):
            for _ in range(4):
                n += 1
                items.append(self._crlf(f"h{i:02d}.example.com", f"/p{n}"))
        for _ in range(3):
            n += 1
            items.append(self._crlf("h10.example.com", f"/p{n}"))
        assert len(items) == 43
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 1
        assert kept[0].get("folded_count") == 43
        eps = kept[0].get("folded_endpoints", [])
        assert len(eps) == 43
        assert any("h00.example.com" in u for u in eps)
        assert any("h10.example.com" in u for u in eps)
        sig = [g for g in amb if g.get("fold_reason") == "signature_variant_cluster"]
        assert len(sig) == 1
        assert sig[0]["count"] == 43
        assert len(sig[0]["candidates"]) == 43  # 明细层保留全部条目
        assert not any(g.get("fold_reason") == "path_variant_cluster" for g in amb)

    def test_small_signature_cluster_not_folded(self):
        items = [self._crlf("a.example.com", "/x"), self._crlf("b.example.com", "/y")]
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 2
        assert not any(g.get("fold_reason") == "signature_variant_cluster" for g in amb)

    def test_different_description_not_folded(self):
        a = self._crlf("a.example.com", "/x")
        b = self._crlf("b.example.com", "/y")
        b["description"] = "另一种漏洞描述，与前者不同根因。"
        c = self._crlf("c.example.com", "/z")
        c["description"] = "第三种描述再不一样。"
        kept, amb = deterministic_dedupe([a, b, c])
        assert len(kept) == 3
        assert not any(g.get("fold_reason") == "signature_variant_cluster" for g in amb)

    def test_same_endpoint_path_flood_still_uses_r11(self):
        # 同 host 仅 path 变体的洪水仍走 R11 路径折叠，不落入签名折叠
        items = [self._crlf("app.example.com", p) for p in ("/a", "/b", "/c", "/d", "/e")]
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 1
        assert kept[0].get("folded_count") == 5
        assert any(g.get("fold_reason") == "path_variant_cluster" for g in amb)
        assert not any(g.get("fold_reason") == "signature_variant_cluster" for g in amb)

    def test_verified_representative_wins_across_endpoints(self):
        items = [self._crlf(f"h{i}.example.com", f"/p{i}") for i in range(4)]
        items[2]["verified"] = True
        kept, _ = deterministic_dedupe(items)
        assert len(kept) == 1
        assert kept[0].get("url") == "http://h2.example.com/p2"

    def test_settings_gate_respected(self):
        """配置族贯通：DEDUPE_FOLD_ENDPOINT_SIGNATURE=False 时折叠关闭。"""
        from vulnclaw.config.settings import settings as _settings
        from vulnclaw.core import dedupe as _dd
        original = _settings.dedupe_fold_endpoint_signature
        try:
            _settings.dedupe_fold_endpoint_signature = False
            assert _dd._signature_fold_threshold() == 0
            items = [self._crlf(f"h{i}.example.com", f"/p{i}") for i in range(4)]
            kept, amb = _dd.deterministic_dedupe(items)
            assert len(kept) == 4
            assert not any(g.get("fold_reason") == "signature_variant_cluster" for g in amb)
        finally:
            _settings.dedupe_fold_endpoint_signature = original

    def test_nested_with_r11_fold_counts_accumulate(self):
        # 组合语义：同 host 路径洪水（R11 折叠）+ 其他 host 同签名条目 —— 签名折叠
        # 把 R11 代表的 folded_count 累加进总承载条数，端点清单取并集
        items = [self._crlf("app.example.com", p) for p in ("/a", "/b", "/c", "/d", "/e")]
        items += [self._crlf("h1.example.com", "/x"), self._crlf("h2.example.com", "/y")]
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 1
        assert kept[0].get("folded_count") == 7
        assert len(kept[0].get("folded_endpoints", [])) == 7
        sig = [g for g in amb if g.get("fold_reason") == "signature_variant_cluster"]
        assert len(sig) == 1
        assert sig[0]["count"] == 7
        assert any(g.get("fold_reason") == "path_variant_cluster" for g in amb)

class TestDirDiscoveryFold:
    """2026-12-16 (R14): 目录发现 per-host 折叠 —— pico fixture 5039 条单 host 洪水实证。"""

    def _dir(self, host, path):
        return {
            "type": f"发现目录: {path}",
            "url": f"http://{host}{path}",
            "severity": "Info", "confidence": "high", "verdict": "suspicious",
            "evidence": f"Directory {path} is accessible", "source": "ffuf",
        }

    def test_flood_folded_to_alias_rep(self):
        # 同 host >= 20 条目录发现 ⇒ 折叠为 1 条代表，robots/info 信息类路径优先（保判分 HIT 别名）
        paths = [f"/p{i}" for i in range(20)] + ["/robots.txt"]
        items = [self._dir("app.example.com", p) for p in paths]
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 1
        assert kept[0]["type"] == "发现目录: /robots.txt"
        assert kept[0].get("folded_count") == 21
        assert len(kept[0].get("folded_paths", [])) == 21
        groups = [g for g in amb if g.get("fold_reason") == "dir_discovery_cluster"]
        assert len(groups) == 1
        assert groups[0]["count"] == 21
        assert len(groups[0]["candidates"]) == 21  # 明细层保留全部条目

    def test_small_cluster_not_folded(self):
        # 真实小站零影响：同 host < 20 条目录发现不折叠
        items = [self._dir("app.example.com", p) for p in ("/a", "/b", "/c")]
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 3
        assert not any(g.get("fold_reason") == "dir_discovery_cluster" for g in amb)

    def test_per_host_isolation(self):
        # 多 host 各自折叠，不跨 host 合并
        items = [self._dir("h1.example.com", f"/a{i}") for i in range(20)]
        items += [self._dir("h2.example.com", f"/b{i}") for i in range(20)]
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 2
        groups = [g for g in amb if g.get("fold_reason") == "dir_discovery_cluster"]
        assert len(groups) == 2

    def test_non_dir_findings_untouched(self):
        # 非 '发现目录: ' 前缀 finding 不参与 R14 折叠
        items = [self._dir("app.example.com", f"/a{i}") for i in range(20)]
        items.append({"type": "SQL Injection", "url": "http://app.example.com/x",
                      "severity": "High", "confidence": "high", "verdict": "likely"})
        kept, amb = deterministic_dedupe(items)
        assert len(kept) == 2
        assert any(v.get("type") == "SQL Injection" for v in kept)

    def test_settings_gate_respected(self):
        """配置族贯通：DEDUPE_FOLD_DIR_DISCOVERY=False 时折叠关闭。"""
        from vulnclaw.config.settings import settings as _settings
        from vulnclaw.core import dedupe as _dd
        original = _settings.dedupe_fold_dir_discovery
        try:
            _settings.dedupe_fold_dir_discovery = False
            assert _dd._dir_fold_threshold() == 0
            items = [self._dir("app.example.com", f"/p{i}") for i in range(25)]
            kept, amb = _dd.deterministic_dedupe(items)
            assert len(kept) == 25
            assert not any(g.get("fold_reason") == "dir_discovery_cluster" for g in amb)
        finally:
            _settings.dedupe_fold_dir_discovery = original

class TestPartialSnapshotFold:
    """R14 接线守卫：write_partial_snapshot（墙钟 partial 落盘路径）同样执行目录发现折叠。"""

    def test_write_partial_snapshot_folds_dir_flood(self, tmp_path, monkeypatch):
        import json as _json
        import vulnclaw.runners.scan_runner as sr
        findings = [
            {"type": "发现目录: /dir%d" % i, "url": "http://127.0.0.1:1/dir%d" % i,
             "source": "ffuf", "severity": "Info", "confidence": "High", "verdict": "suspicious"}
            for i in range(25)
        ] + [{"type": "SQL Injection", "url": "http://127.0.0.1:1/x",
              "severity": "High", "confidence": "High", "verdict": "verified"}]
        monkeypatch.setattr(sr, "_partial_findings_for_stub", lambda: findings)
        monkeypatch.setattr(sr, "REPORT_DIR", tmp_path)
        monkeypatch.setattr(sr, "_partial_state",
                            lambda: {"full_landed": False, "last_ts": 0.0,
                                     "target": "127.0.0.1:1", "registered": False})
        ok = sr.write_partial_snapshot("unit_test", force=True)
        assert ok is True
        files = list(tmp_path.glob("report_*_partial.json"))
        assert files, "partial report 未落盘"
        payload = _json.loads(files[0].read_text(encoding="utf-8"))
        vulns = payload.get("vulnerabilities") or []
        assert len(vulns) < len(findings), "折叠未生效: %d" % len(vulns)
        dir_kept = [v for v in vulns if str(v.get("type", "")).startswith("发现目录")]
        assert len(dir_kept) == 1, "目录 finding 应折叠为 1 条, 实得 %d" % len(dir_kept)
