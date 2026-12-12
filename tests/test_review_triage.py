"""守卫：scripts/review_triage.py 待审台账自动分诊（R13-②）。

闭环点：显式规则表分类计数（5 auto / 5 human）、未知类型保守转人工、
--out 路径守卫、离线复探收敛 Info、在线复探确认定级、坏行容忍、端到端 stdout/jsonl。
测试导入方式跟随 tests/test_bounty_export.py 的先例（sys.path 注入仓库根）。
"""
import http.server
import json
import socket
import sys
import threading
from pathlib import Path

import pytest

SYS = str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, SYS)

from scripts.review_triage import (  # noqa: E402
    PROBES,
    RULES,
    classify,
    load_entries,
    main,
    reprobe_entry,
    validate_out_path,
)


def _e(rid, type_, source="agent_coordinator", evidence="", **kw):
    d = {
        "review_id": rid,
        "kind": "finding",
        "type": type_,
        "source": source,
        "evidence": evidence,
        "url": "http://127.0.0.1:8983/",
        "reproduce_cmd": "curl -i -s -k -X GET 'http://127.0.0.1:8983/'",
    }
    d.update(kw)
    return d


def _ten_rows():
    """镜像 solr 台账 10 条的类型/来源组合（只造类型，不复制内容）。"""
    return [
        _e("RV-0001", "缓存策略未配置", source="cache_poison"),
        _e("RV-0002", "Apache Solr Admin 未授权访问", source="exposure_fingerprint",
           url="http://127.0.0.1:8983/solr/admin/cores?indexInfo=false&wt=json"),
        _e("RV-0003", "Apache Solr 版本/系统信息泄露", source="exposure_fingerprint",
           url="http://127.0.0.1:8983/solr/admin/info/system?wt=json"),
        _e("RV-0004", "Nuclei: missing HTTP security headers", source="nuclei",
           evidence="template=http-missing-security-headers; matched=x",
           url="127.0.0.1", parameter="http://127.0.0.1:8983/solr/"),
        _e("RV-0005", "Nuclei: Apache Solr admin panel was detected.", source="nuclei",
           evidence="template=solr-panel-exposure; matched=x",
           url="127.0.0.1", parameter="http://127.0.0.1:8983/solr/"),
        _e("RV-0006", "deep_chimera_encoded_injection", source="deep_chimera"),
        _e("RV-0007", "CRLF注入-响应拆分(响应拆分-Location)", source="crlf"),
        _e("RV-0008", "Host 头反射", source="agent_coordinator"),
        _e("RV-0009", "Host 头注入-反射", source="agent_coordinator"),
        _e("RV-0010", "参数探索发现", source="agent_coordinator", method="param_explorer"),
    ]


def test_rule_table_splits_five_five():
    verdicts = [classify(e) for e in _ten_rows()]
    auto = [v["rule_id"] for v in verdicts if v["cls"] == "auto"]
    human = [v["rule_id"] for v in verdicts if v["cls"] == "human_only"]
    assert auto == ["cache_policy_unset", "solr_admin_unauth", "solr_info_leak",
                    "missing_security_headers", "solr_panel_exposure"]
    assert human == ["deep_chimera", "crlf", "host_header", "host_header",
                     "param_explorer"]


def test_severity_ladder():
    by_rule = {}
    for e in _ten_rows():
        v = classify(e)
        by_rule[v["rule_id"]] = v["suggested_severity"]
    assert by_rule["solr_admin_unauth"] == "High"
    assert by_rule["solr_info_leak"] == "Low"
    assert by_rule["cache_policy_unset"] == "Info"
    assert by_rule["solr_panel_exposure"] == "Info"
    assert by_rule["missing_security_headers"] == "Info"


def test_unknown_type_defaults_to_human_only():
    v = classify({"type": "全新未登记类型", "source": "未来引擎"})
    assert v["cls"] == "human_only" and v["rule_id"] == "unmatched"


def test_every_auto_rule_has_probe():
    for rule, meta in RULES.items():
        if meta["cls"] == "auto":
            assert rule in PROBES, "A 类规则缺复探探针: " + rule


def test_load_entries_skips_bad_lines(tmp_path):
    p = tmp_path / "nr.jsonl"
    good1 = json.dumps(_e("RV-1", "X"), ensure_ascii=False)
    good2 = json.dumps({"review_id": "RV-2"})
    p.write_text(good1 + "\n\n{bad json\n" + good2 + "\n[1,2]\n",
                 encoding="utf-8")
    entries, skipped = load_entries(p)
    assert [e["review_id"] for e in entries] == ["RV-1", "RV-2"]
    assert len(skipped) == 2


def test_out_path_guard(tmp_path):
    inside = validate_out_path(str(tmp_path / "_runtime_cache" / "t.jsonl"),
                               root=tmp_path)
    assert inside.is_absolute()
    with pytest.raises(SystemExit) as ei:
        validate_out_path(str(tmp_path / "elsewhere" / "t.jsonl"), root=tmp_path)
    assert ei.value.code == 2


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_reprobe_offline_converges_to_info():
    port = _free_port()  # 有端口无服务 → 连接立即拒绝
    entry = _e("RV-X", "Apache Solr Admin 未授权访问",
               source="exposure_fingerprint",
               url="http://127.0.0.1:" + str(port) + "/solr/admin/cores?indexInfo=false&wt=json")
    tri = classify(entry)
    assert tri["suggested_severity"] == "High"
    rp = reprobe_entry(entry, tri)
    assert rp["skipped"] is False and rp["ok"] is False
    assert rp["severity_final"] == "Info"
    assert rp["detail"]  # 失败原因可读


def test_reprobe_non_local_skipped():
    entry = _e("RV-Y", "Apache Solr Admin 未授权访问",
               source="exposure_fingerprint",
               url="http://10.9.8.7:8983/solr/admin/cores")
    rp = reprobe_entry(entry, classify(entry))
    assert rp["skipped"] is True and "非本地" in rp["detail"]


class _SolrLikeHandler(http.server.BaseHTTPRequestHandler):
    """一个能同时喂 5 条 A 类指纹的本地假 solr。"""

    def do_GET(self):
        if self.path.startswith("/solr/admin/cores"):
            body = json.dumps({
                "responseHeader": {"status": 0, "QTime": 0},
                "status": {"demo": {"name": "demo"}},
            }).encode("utf-8")
        elif self.path.startswith("/solr/admin/info/system"):
            body = json.dumps({
                "responseHeader": {"status": 0},
                "mode": "std",
                "solr_home": "/opt/solr/server/solr",
                "lucene": {},
            }).encode("utf-8")
        else:
            body = b"<html><body><h1>Solr Admin</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def local_solr_like():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _SolrLikeHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield "http://127.0.0.1:" + str(port)
    srv.shutdown()
    srv.server_close()


def test_reprobe_live_confirms_all_five_auto_fingerprints(local_solr_like):
    base = local_solr_like
    cases = [
        (_e("RV-2", "Apache Solr Admin 未授权访问", source="exposure_fingerprint",
            url=base + "/solr/admin/cores?indexInfo=false&wt=json"), "High"),
        (_e("RV-3", "Apache Solr 版本/系统信息泄露", source="exposure_fingerprint",
            url=base + "/solr/admin/info/system?wt=json"), "Low"),
        (_e("RV-5", "Nuclei: Apache Solr admin panel was detected.",
            source="nuclei", evidence="template=solr-panel-exposure",
            url="127.0.0.1", parameter=base + "/solr/"), "Info"),
        (_e("RV-4", "Nuclei: missing HTTP security headers", source="nuclei",
            evidence="template=http-missing-security-headers",
            url="127.0.0.1", parameter=base + "/solr/"), "Info"),
        (_e("RV-1", "缓存策略未配置", source="cache_poison",
            url=base + "/"), "Info"),
    ]
    for entry, expected in cases:
        rp = reprobe_entry(entry, classify(entry))
        assert rp["skipped"] is False, rp["detail"]
        assert rp["ok"] is True, rp["detail"]
        assert rp["severity_final"] == expected


def test_main_end_to_end(tmp_path, capsys):
    p = tmp_path / "nr.jsonl"
    p.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in _ten_rows()) + "\n",
        encoding="utf-8")
    out = tmp_path / "_runtime_cache" / "reports" / "triage.jsonl"
    rc = main([str(p), "--out", str(out)], root=tmp_path)
    assert rc == 0
    text = capsys.readouterr().out
    assert "A 类 auto: 5" in text and "B 类 human_only: 5" in text
    assert "RV-0002" in text and "RV-0010" in text
    lines = out.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 10
    rec = json.loads(lines[1])
    assert rec["verdict"] == "auto" and rec["rule_id"] == "solr_admin_unauth"
    assert rec["entry"]["review_id"] == "RV-0002"
    for k in ("entry", "verdict", "reason", "suggested_action"):
        assert k in rec


def test_main_usage_errors(tmp_path):
    assert main([str(tmp_path / "ghost.jsonl")], root=tmp_path) == 2  # 输入不存在
    assert main(["a.jsonl", "b.jsonl"], root=tmp_path) == 2           # 参数个数错
    assert main(["--out"], root=tmp_path) == 2                        # --out 缺参
