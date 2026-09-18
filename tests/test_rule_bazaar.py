# -*- coding: utf-8 -*-
"""方向5 本地规则集市：导入校验/去重/排名/回灌/导出。"""

from vulnclaw.growth import rule_bazaar as rb

VALID_YAML = """id: test-xss-001
info:
  name: Test XSS
  severity: medium
  tags: xss
http:
  - method: GET
    path:
      - "{{BaseURL}}/?q={{payload}}"
    payload: "<script>alert(1)</script>"
matchers:
  - type: word
    words:
      - "<script>"
"""

BAD_YAML = "just: [broken\n  yaml: : :"

MISSING_SEG_YAML = """id: empty-rule
info:
  name: Empty
  severity: low
http:
  - method: GET
"""

DMG_YAML = """id: impact-rule
info:
  name: Impact
  severity: nonsense-level
http:
  - method: GET
matchers:
  - type: word
    words: ["x"]
"""


def _write(path, content):
    path.write_text(content, encoding="utf-8")


class TestImport:
    def test_valid_imported(self, tmp_path):
        src = tmp_path / "rules"
        src.mkdir()
        _write(src / "a.yaml", VALID_YAML)
        bz = rb.RuleBazaar(str(tmp_path / "pool"))
        res = bz.import_rules(str(src / "*.yaml"), source="community")
        assert res["scanned"] == 1
        assert res["imported"] == 1
        assert res["skipped"] == 0

    def test_duplicate_skipped(self, tmp_path):
        src = tmp_path / "rules"
        src.mkdir()
        p1, p2 = src / "a.yaml", src / "b.yaml"
        _write(p1, VALID_YAML)
        _write(p2, VALID_YAML)
        bz = rb.RuleBazaar(str(tmp_path / "pool"))
        first = bz.import_rules(str(src / "*.yaml"))
        assert first["imported"] == 2
        res = bz.import_rules(str(src / "*.yaml"))
        assert res["imported"] == 0
        assert res["duplicates"] == 2

    def test_fingerprint_ignores_volatile_fields(self):
        """回归（2026-09-18）：指纹只能由规则内容决定。

        原实现把 `added_ts` 也纳入指纹 ⇒ 同一规则**跨秒**再导入会算出不同指纹、
        被当成新规则重复入库（生产 bug）；测试侧则表现为 `test_duplicate_skipped`
        在全量并行（IO 压力大、两次导入易跨秒）时随机变红。
        这里直接对指纹函数断言，避免 monkeypatch 全局 time 带来的副作用。
        """
        base = {
            "path": "/x/a.yaml", "rule_id": "test-xss-001", "name": "Test XSS",
            "severity": "medium", "tags": "xss", "payload": "<script>",
            "raw_yaml": "id: test-xss-001",
        }
        f1 = rb._rule_fingerprint({**base, "added_ts": "2026-09-18T00:00:01+0800",
                                   "success_hits": 0, "fp_hits": 0, "source": "local",
                                   "reputation": 1})
        f2 = rb._rule_fingerprint({**base, "added_ts": "2026-09-18T00:00:59+0800",
                                   "success_hits": 9, "fp_hits": 3, "source": "community",
                                   "reputation": 3})
        assert f1 == f2, "指纹必须忽略 added_ts / 来源 / 成长统计等易变字段（否则去重跨秒失效）"

        f3 = rb._rule_fingerprint({**base, "path": "/x/b.yaml"})
        assert f1 != f3, "内容不同（路径不同）必须得到不同指纹，否则去重会误杀"

    def test_record_outcome_preserves_all_rows(self, tmp_path):
        """回归（2026-09-18）：成长回灌走**原子重写**，不得丢行、不得留 tmp。

        原实现用 `open(index,"w")` 整表覆盖，而 import_rules 走 `open(...,"a")` 追加
        写同一文件 ⇒ 并发时「读-改-写」会截断并覆盖对方刚追加的行。改为
        「唯一 tmp + os.replace」后，验证「导入 → 回灌 → 再导入」三轮数据齐全。
        """
        src = tmp_path / "rules"
        src.mkdir()
        _write(src / "a.yaml", VALID_YAML)
        pool = tmp_path / "pool"
        bz = rb.RuleBazaar(str(pool))
        assert bz.import_rules(str(src / "*.yaml"))["imported"] == 1
        fp = bz.rows()[0]["fingerprint"]
        assert bz.record_outcome(fp, "confirm") is True

        # 回灌之后再导入一条新规则（走追加写）：重写不得把它覆盖掉
        _write(src / "b.yaml", VALID_YAML.replace("test-xss-001", "test-xss-002"))
        assert bz.import_rules(str(src / "*.yaml"))["imported"] == 1

        rows = bz.rows()
        assert len(rows) == 2, "原子重写后两条规则都必须还在"
        assert {r["rule_id"] for r in rows} == {"test-xss-001", "test-xss-002"}
        arow = [r for r in rows if r["rule_id"] == "test-xss-001"][0]
        assert arow["success_hits"] == 1, "回灌计数必须被保留"
        assert not list(pool.glob("*.tmp")), "原子重写不得留下临时文件"

    def test_bad_and_invalid_skipped(self, tmp_path):
        src = tmp_path / "rules"
        src.mkdir()
        _write(src / "bad.yaml", BAD_YAML)
        _write(src / "seg.yaml", MISSING_SEG_YAML)
        _write(src / "dmg.yaml", DMG_YAML)
        _write(src / "ok.yaml", VALID_YAML)
        bz = rb.RuleBazaar(str(tmp_path / "pool"))
        res = bz.import_rules(str(src / "*.yaml"))
        assert res["scanned"] == 4
        assert res["imported"] == 1
        assert res["skipped"] == 3
        assert "缺必需段" in " | ".join(res["skip_reasons"])


class TestRank:
    def test_rank_orders_by_reputation_and_hits(self, tmp_path):
        src = tmp_path / "rules"
        src.mkdir()
        _write(src / "a.yaml", VALID_YAML)
        _write(src / "b.yaml", VALID_YAML.replace("test-xss-001", "test-xss-002"))
        bz = rb.RuleBazaar(str(tmp_path / "pool"))
        bz.import_rules(str(src / "*.yaml"))
        rows = bz.rows()
        rid = {r["rule_id"]: r for r in rows}
        fp_a = rid["test-xss-001"]["fingerprint"]
        bz.record_outcome(fp_a, "confirm")
        bz.record_outcome(fp_a, "confirm")
        ranked = bz.rank_rules(k=10)
        assert len(ranked) == 2
        # 命中多的排前面
        assert ranked[0]["rule_id"] == "test-xss-001"
        assert ranked[0]["score"] > ranked[1]["score"]

    def test_record_outcome_fp(self, tmp_path):
        src = tmp_path / "rules"
        src.mkdir()
        _write(src / "a.yaml", VALID_YAML)
        bz = rb.RuleBazaar(str(tmp_path / "pool"))
        bz.import_rules(str(src / "*.yaml"))
        fp = bz.rows()[0]["fingerprint"]
        assert bz.record_outcome(fp, "fp") is True
        assert bz.rows()[0]["fp_hits"] == 1
        assert bz.record_outcome("no-such-fp", "confirm") is False


class TestExport:
    def test_export_pool_writes_yaml(self, tmp_path):
        src = tmp_path / "rules"
        src.mkdir()
        _write(src / "a.yaml", VALID_YAML)
        bz = rb.RuleBazaar(str(tmp_path / "pool"))
        bz.import_rules(str(src / "*.yaml"))
        out_dir = tmp_path / "exported"
        res = bz.export_pool(str(out_dir), top_k=10)
        assert res["written"] == 1
        assert (out_dir / "test-xss-001.yaml").exists()


class TestCommunity:
    def test_community_publish_placeholder(self):
        res = rb.community_publish()
        assert res["supported"] is False

    def test_stats_shape(self, tmp_path):
        stats = rb.rule_bazaar_stats()
        assert "rules" in stats and "sources" in stats