# -*- coding: utf-8 -*-
"""tests/test_tool_hit_index.py —— 共享工具命中索引（一次工具运行、多引擎复用）。

守四件事：
  ① 键按 origin 归一（同一主机的不同路径必须共享同一条工具结论）；
  ② **None vs []** 的语义不能混：None=工具没跑过（调用方兜底），[]=跑过且干净（调用方闭嘴）；
  ③ 有界：超上界要计数，不许静默吃内存；
  ④ replaces 语义：同一工具在同一 origin 重跑，后跑为准（否则旧命中会一直"活着"）。
"""
import pytest

from vulnclaw.core import tool_hit_index as ix


@pytest.fixture(autouse=True)
def _clean():
    ix.reset()
    yield
    ix.reset()


def _hit(tid="prometheus-exposed-panel", url="http://h:8080/"):
    return {"template": tid, "url": url, "matched": url.rstrip("/") + "/metrics"}


def test_origin_key_normalizes_scheme_and_netloc():
    assert ix.origin_key("http://H:8080/a?x=1#f") == "http://h:8080"
    assert ix.origin_key("h:8080") == "http://h:8080"
    assert ix.origin_key("https://h") == "https://h"
    assert ix.origin_key("") == ""
    assert ix.origin_key(None) == ""


def test_lookup_none_means_not_run():
    """工具没跑过必须是 None（调用方据此兜底），不能是 []（那会被当成"干净"）。"""
    assert ix.lookup("nuclei", "http://h:8080") is None


def test_lookup_empty_list_means_ran_without_hits():
    ix.record_hits("nuclei", "http://h:8080", [])
    assert ix.tool_ran("nuclei", "http://h:8080") is True
    assert ix.lookup("nuclei", "http://h:8080") == []


def test_hits_shared_across_paths_of_same_origin():
    ix.record_hits("nuclei", "http://h:8080/recon/path", [_hit()])
    got = ix.lookup("nuclei", "http://h:8080/other")
    assert got is not None and len(got) == 1
    assert got[0]["template"] == "prometheus-exposed-panel"


def test_template_filters():
    ix.record_hits("nuclei", "http://h", [_hit(), _hit("spring-actuator-exposure")])
    assert len(ix.lookup("nuclei", "http://h", template_any=["spring-actuator-exposure"])) == 1
    assert len(ix.lookup("nuclei", "http://h", template_substrings=["prom"]) ) == 1
    assert ix.lookup("nuclei", "http://h", template_substrings=["nacos"]) == []


def test_bound_is_enforced_and_counted():
    many = [_hit("t%d" % i) for i in range(ix.MAX_HITS_PER_TARGET + 25)]
    kept = ix.record_hits("nuclei", "http://h", many)
    assert kept == ix.MAX_HITS_PER_TARGET
    snap = ix.snapshot()
    assert snap["dropped_hits"] == 25
    assert snap["total_hits"] == ix.MAX_HITS_PER_TARGET


def test_second_run_appends_and_dedupes():
    """同一工具多轮运行（recon/CVE 任务/社区线各跑一次）要累积，且重复命中只留一条。

    历史坑：第一版用 replaces=True，后跑的工具会清空前跑的结论 ⇒ 引擎看到"工具没跑过"
    就退回自研猜 —— 正好退回我们要消灭的旧行为。
    """
    ix.record_hits("nuclei", "http://h", [_hit("panel-a")])
    ix.record_hits("nuclei", "http://h", [_hit("panel-a"), _hit("panel-b")])
    got = ix.lookup("nuclei", "http://h")
    assert sorted(h["template"] for h in got) == ["panel-a", "panel-b"]


def test_duplicate_hits_do_not_grow_store():
    for _ in range(5):
        ix.record_hits("nuclei", "http://h", [_hit()])
    assert ix.snapshot()["total_hits"] == 1


def test_covered_slices_are_recorded_and_reported():
    ix.record_hits("nuclei", "http://h", [_hit()], slices=("http/exposed-panels", "http/exposures"))
    assert ix.covered_slices("nuclei", "http://h") == {"http/exposed-panels", "http/exposures"}
    assert ix.snapshot()["slices_by_tool"] == {"nuclei": ["http/exposed-panels", "http/exposures"]}


def test_require_slice_not_covered_returns_none():
    """跑过但没请求该切片 ⇒ None（未知），绝不能被读成「干净」。

    recon 的 nuclei 只跑 critical,high，面板模板多为 medium/low/info；这条不成立，
    暴露面引擎就会在「工具根本没看这一类」时闭嘴 ⇒ 静默漏报。
    """
    ix.record_hits("nuclei", "http://h", [], slices=("http/cves",))
    assert ix.lookup("nuclei", "http://h", require_slices=("http/exposed-panels",)) is None
    assert ix.lookup("nuclei", "http://h", require_slices=("http/cves",)) == []


def test_require_slice_unknown_when_no_slice_recorded():
    """调用方没说明覆盖范围（老记录）⇒ None：宁可回退兜底，也不许冒充覆盖。"""
    ix.record_hits("nuclei", "http://h", [])
    assert ix.lookup("nuclei", "http://h", require_slices=("http/exposed-panels",)) is None
    assert ix.lookup("nuclei", "http://h") == []


def test_degraded_run_is_treated_as_unknown():
    """运行质量不可信（八成请求失败）⇒ lookup 必须 None，不许当成「跑过且干净」。

    实证：本地 fixture 的 /metrics 明明暴露，nuclei 面板线 1278 请求 / errors=1025 /
    matched=0；若把这种运行当"覆盖且干净"，引擎会闭嘴 ⇒ 假阴性。
    """
    ix.record_hits("nuclei", "http://h", [], slices=("http/exposed-panels",), degraded=True)
    assert ix.lookup("nuclei", "http://h", require_slices=("http/exposed-panels",)) is None
    assert ix.snapshot()["degraded_by_tool"] == {"nuclei": True}


def test_degraded_run_still_returns_real_hits():
    """degraded 只否定「没有命中=干净」，不否定**已经拿到的命中**。

    实测：一次 nuclei 运行 errors=5140/5652（80% 报错）但同时带回 10 条真实命中；
    旧实现无脑 None ⇒ 把证据一起丢了，等于"为了保守而漏报"。
    """
    ix.record_hits("nuclei", "http://h", [{"template": "openapi", "matched": "http://h/openapi.json",
                                           "url": "http://h"}],
                   slices=("http/exposed-panels",), degraded=True)
    got = ix.lookup("nuclei", "http://h", require_slices=("http/exposed-panels",))
    assert got is not None and len(got) == 1, got
    assert got[0]["template"] == "openapi"


def test_later_clean_run_clears_degraded():
    """同一 origin 上后一次运行是干净的 ⇒ 以最后一次为准（不是永久拉黑）。"""
    ix.record_hits("nuclei", "http://h", [], slices=("http/exposed-panels",), degraded=True)
    ix.record_hits("nuclei", "http://h", [], slices=("http/exposed-panels",), degraded=False)
    assert ix.lookup("nuclei", "http://h", require_slices=("http/exposed-panels",)) == []


def test_producers_pass_degraded():
    """三处 nuclei 产出点必须把运行质量传给索引（否则 degraded 机制形同虚设）。"""
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai" / "orchestration" / "phases"
    for fname in ("phases_recon.py", "phases_executor.py", "phases_taskgen.py"):
        src = (root / fname).read_text(encoding="utf-8")
        assert "degraded=" in src, "%s 未把 degraded 传给 record_hits" % fname
        assert "last_nuclei_quality" in src, "%s 未读取运行质量快照" % fname


def test_recon_cve_line_declares_its_slice():
    """CVE 线必须把**实际过滤条件**登记成切片，否则所有 CVE 类引擎永远退回自研。

    2026-11-19：CVE 线是"整库 + -severity critical,high"，但 record_hits 没传 slices
    ⇒ 切片集合为空 ⇒ 任何依赖它的引擎永远拿到 None（安全但零收益，且看不出问题）。
    """
    import pathlib
    p = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai"
         / "orchestration" / "phases" / "phases_recon.py")
    src = p.read_text(encoding="utf-8")
    assert 'slices=("severity:critical,high",)' in src, (
        "CVE 线的 record_hits 必须声明它**实际**的过滤条件（整库 + critical,high）")
    assert '"http/cves"' not in src.split("record_hits(")[-1][:400], (
        "CVE 线不得声明 http/cves：默认配置下 _select_nuclei_template_dirs 会剔除 cves "
        "⇒ 那是过度声明覆盖（比漏记更危险，会让引擎拿不到证据还以为是脏数据）")


def test_mark_ran_false_reverts_to_not_run():
    ix.record_hits("nuclei", "http://h", [_hit()])
    ix.mark_ran("nuclei", "http://h", False)
    assert ix.tool_ran("nuclei", "http://h") is False
    assert ix.lookup("nuclei", "http://h") is None


def test_non_dict_hits_are_skipped():
    kept = ix.record_hits("nuclei", "http://h", [_hit(), "garbage", None])
    assert kept == 1


def test_snapshot_reports_by_tool():
    ix.record_hits("nuclei", "http://a", [_hit()])
    ix.record_hits("trivy", "http://a", [_hit("KSV-0001")])
    snap = ix.snapshot()
    assert snap["origins"] == 1 and snap["total_hits"] == 2
    assert snap["by_tool"] == {"nuclei": 1, "trivy": 1}

def test_multi_matcher_hits_are_not_collapsed():
    """一个模板带多个具名 matcher ⇒ 同一条 URL 会出多条结果，身份必须含 matcher。

    2026-11-19 实测：`http-missing-security-headers` 对没有安全头的站点，**一条 URL 出 10 条**
    （每缺一个头一条，各带自己的 matcher-name）。旧键 (template, matched-at) 把它们压成 1 条，
    而且不计入 dropped_hits —— 不是「超上界」，是「被当成重复」，最难发现的那一类丢数据。
    """
    same = "http://h:8080/"
    hits = [
        {"template": "http-missing-security-headers", "matched": same,
         "raw": {"matcher-name": m}}
        for m in ("strict-transport-security", "content-security-policy", "x-frame-options")
    ]
    assert ix.record_hits("nuclei", "http://h", hits) == 3
    got = ix.lookup("nuclei", "http://h")
    assert len(got) == 3
    # 幂等仍然成立：同样 3 条重放不再增长，也不会有任何"丢弃"计数
    assert ix.record_hits("nuclei", "http://h", hits) == 0
    assert ix.snapshot()["dropped_hits"] == 0


def test_same_matcher_is_still_deduped():
    """加 matcher 进键之后，"同模板+同 URL+同 matcher" 仍是同一条命中。"""
    one = {"template": "t", "matched": "http://h/x", "matcher": "m1"}
    assert ix.record_hits("nuclei", "http://h", [one]) == 1
    assert ix.record_hits("nuclei", "http://h", [one]) == 0
    assert ix.snapshot()["total_hits"] == 1

