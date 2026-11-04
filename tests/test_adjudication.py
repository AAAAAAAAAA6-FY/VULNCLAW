# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
"""独立裁决工作台（core/adjudication.py）回归锁 —— 8 例 + 「按类型适用的 missing」一组，全离线。

（2026-10-18 追加第 9-14 例：missing 只在该类型**适用**的字段上算 —— 反射型才要
reflection_location、越权型才要 cross_identity_evidence、类型未知则 fail-open 全列。）

锁的口径（对应 Astra / Opus 两条硬要求）：
  1-2. 证据包**可重建性**：齐全 ⇒ True；缺 observed_evidence ⇒ False 且 missing 点名。
       （这就是 Astra 的 falsifier："reviewer 若无法据记录的证据重建 case，本步作废"。）
  3-4. 强制署名 + 合法 verdict；且枚举里**不得**出现 auto_* 一类的机器结论
       （本模块绝不代替独立复核者下结论）。
  5-6. reviewer agreement **只跨人**算：两人不一致 ⇒ 计 1 组不一致；同一人重复 ⇒ 不计。
  7.   resolution_coverage = (confirmed + rejected) / 全部 case（indeterminate 会拉低它）。
  8.   分层抽样**确实包含低危/信息级**（否则 precision 的分母只覆盖高危）。
"""
import json

from vulnclaw.core import adjudication as adj


def _finding(**over):
    """一条"证据齐全"的合成 finding（字段名对齐真实报告的 vuln 记录）。"""
    base = {
        "url": "https://target.example/api/user?id=1",
        "type": "SQL Injection",
        "parameter": "id",
        "payload": "' OR 1=1 -- -",
        "evidence": "MySQL syntax error near 'OR 1=1' at line 1",
        "baseline_comparison": "id=1 -> HTTP 200 len=812 ; id=1' -> HTTP 500 len=1290",
        "curl_command": "curl -s -i 'https://target.example/api/user?id=1%27'",
        "severity": "High",
        "verdict": "confirm",
    }
    base.update(over)
    return base


# ----------------------------------------------------------------------
# 1) 字段齐全 ⇒ 可重建
# ----------------------------------------------------------------------
def test_evidence_package_reconstructable_when_fields_complete():
    pkg = adj.build_evidence_package(_finding())
    assert pkg["reconstructable"] is True
    assert pkg["missing"] == []
    assert pkg["why_not_reconstructable"] == []
    assert set(pkg["evidence"]) == set(adj.RECONSTRUCTABILITY_FIELDS)
    assert pkg["case_id"].startswith("case_")
    assert "SQL Injection" in pkg["claim"] and "target.example" in pkg["claim"]


# ----------------------------------------------------------------------
# 2) 缺 observed_evidence ⇒ 不可重建（Astra 的 falsifier 检查）
# ----------------------------------------------------------------------
def test_missing_observed_evidence_blocks_reconstruction():
    f = _finding()
    f.pop("evidence")
    # 关键：布尔标志位 response_evidence=True **不算**证据文本（否则 falsifier 被污染）。
    f["response_evidence"] = True
    pkg = adj.build_evidence_package(f)
    assert pkg["reconstructable"] is False
    assert "observed_evidence" in pkg["missing"]
    assert "observed_evidence" in pkg["why_not_reconstructable"]
    # url / type 仍在 ⇒ 只报缺的那一项，不误报其它
    assert "url" not in pkg["missing"] and "type" not in pkg["missing"]
    # 坏输入 fail-open：不得因异常而报"可重建"
    assert adj.build_evidence_package(None)["reconstructable"] is False
    assert adj.build_evidence_package("not-a-dict")["missing"] == list(adj.RECONSTRUCTABILITY_FIELDS)


# ----------------------------------------------------------------------
# 3) 无 reviewer ⇒ 拒绝（无署名无法算一致性）
# ----------------------------------------------------------------------
def test_record_rejects_missing_reviewer(tmp_path):
    p = tmp_path / "adj.jsonl"
    r = adj.record_adjudication("case_x", "confirmed", reviewer="   ", path=p)
    assert r["ok"] is False and r["reason"] == "reviewer_required"
    # 原始签名缺失时**一个字都不许落盘**
    assert not p.exists()


# ----------------------------------------------------------------------
# 4) 非法 verdict ⇒ 拒绝；枚举里不得有 auto_*
# ----------------------------------------------------------------------
def test_record_rejects_invalid_verdict(tmp_path):
    p = tmp_path / "adj.jsonl"
    r = adj.record_adjudication("case_x", "auto_confirmed", reviewer="alice", path=p)
    assert r["ok"] is False and r["reason"] == "invalid_verdict"
    assert r["allowed"] == list(adj.ADJUDICATION_VERDICTS)
    assert not p.exists()
    assert not any(v.startswith("auto_") for v in adj.ADJUDICATION_VERDICTS)


# ----------------------------------------------------------------------
# 5) 同 case 两个 reviewer 不一致 ⇒ 1 组不一致（且两条都保留）
# ----------------------------------------------------------------------
def test_reviewer_agreement_counts_cross_reviewer_disagreement(tmp_path):
    p = tmp_path / "adj.jsonl"
    assert adj.record_adjudication("case_1", "confirmed", reviewer="alice", path=p)["ok"]
    assert adj.record_adjudication("case_1", "rejected", reviewer="bob", note="no diff", path=p)["ok"]
    lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2                      # append-only：分歧两条都在
    rep = adj.adjudication_report(path=p)
    assert rep["records"] == 2 and rep["cases"] == 1
    ag = rep["reviewer_agreement"]
    assert ag["cases_with_multiple_reviewers"] == 1
    assert ag["inconsistent"] == 1 and ag["consistent"] == 0
    assert ag["agreement_rate"] == 0.0
    assert ag["disagreements"][0]["case_id"] == "case_1"
    assert ag["disagreements"][0]["votes"] == {"alice": "confirmed", "bob": "rejected"}


# ----------------------------------------------------------------------
# 6) 同一 reviewer 重复裁决 ⇒ 不计入跨人一致
# ----------------------------------------------------------------------
def test_same_reviewer_twice_is_not_agreement(tmp_path):
    p = tmp_path / "adj.jsonl"
    assert adj.record_adjudication("case_9", "confirmed", reviewer="alice", path=p)["ok"]
    assert adj.record_adjudication("case_9", "confirmed", reviewer="alice", note="re-check", path=p)["ok"]
    rep = adj.adjudication_report(path=p)
    ag = rep["reviewer_agreement"]
    assert rep["records"] == 2
    assert ag["cases_with_multiple_reviewers"] == 0
    assert ag["consistent"] == 0 and ag["inconsistent"] == 0
    assert ag["agreement_rate"] is None


# ----------------------------------------------------------------------
# 7) resolution_coverage = (confirmed + rejected) / all
# ----------------------------------------------------------------------
def test_resolution_coverage_denominator(tmp_path):
    p = tmp_path / "adj.jsonl"
    adj.record_adjudication("c_conf", "confirmed", reviewer="alice", path=p)
    adj.record_adjudication("c_rej", "rejected", reviewer="alice", path=p)
    adj.record_adjudication("c_indet", "indeterminate", reviewer="alice", path=p)
    adj.record_adjudication("c_insuf", "insufficient_evidence", reviewer="alice",
                            missing_fields=["baseline_comparison", "reproduce_command"], path=p)
    rep = adj.adjudication_report(path=p)
    assert rep["cases"] == 4 and rep["records"] == 4
    assert rep["resolved_cases"] == 2 and rep["unresolved_cases"] == 2
    assert rep["resolution_coverage"] == 0.5
    assert rep["confirmed_unique_issues"] == 1
    assert rep["insufficient_evidence_count"] == 1
    assert rep["insufficient_evidence_missing_top"][0]["field"] == "baseline_comparison"
    assert rep["per_verdict"] == {"confirmed": 1, "rejected": 1,
                                  "indeterminate": 1, "insufficient_evidence": 1}
    # 同一 case 被重复裁决时 coverage 用**最新** verdict（分歧不抹平）
    adj.record_adjudication("c_indet", "confirmed", reviewer="bob", path=p)
    rep2 = adj.adjudication_report(path=p)
    assert rep2["cases"] == 4 and rep2["resolved_cases"] == 3
    assert rep2["resolution_coverage"] == 0.75
    assert rep2["confirmed_unique_issues"] == 2      # 至少一条 confirmed 的唯一 case 数


# ----------------------------------------------------------------------
# 8) 分层抽样必须纳入低危/信息级
# ----------------------------------------------------------------------
def test_stratified_sample_includes_low_and_info():
    cases = [
        _finding(url="https://t.example/a", type="RCE", severity="Critical", verdict="confirm"),
        _finding(url="https://t.example/b", type="SQLi", severity="High", verdict="confirm"),
        _finding(url="https://t.example/c", type="SSRF", severity="Medium", verdict="confirm"),
        _finding(url="https://t.example/d", type="XSS", severity="Low", verdict="confirm"),
        _finding(url="https://t.example/e", type="CORS", severity="Low", verdict="suspect"),
        _finding(url="https://t.example/f", type="Headers", severity="Info", verdict="reject"),
        _finding(url="https://t.example/g", type="Tech", severity="Info", verdict=""),
    ]
    picked = adj.cases_needing_adjudication(cases, sample_per_stratum=5)
    sevs = {row["severity"] for row in picked}
    assert {"Low", "Info"} <= sevs, "低危/信息级必须入样（只抽高危＝抽样偏差）"
    strata = {row["stratum"] for row in picked if row["reason"] == "stratified_sample"}
    assert any(s.startswith("Low|") for s in strata)
    assert any(s.startswith("Info|") for s in strata)
    # high-consequence（>= Medium）全量入列，且不与抽样重复
    high = [r for r in picked if r["reason"] == "high_consequence"]
    assert len(high) == 3
    ids = [r["case_id"] for r in picked]
    assert len(ids) == len(set(ids))
    # 可复现：同输入同输出
    assert adj.cases_needing_adjudication(cases, sample_per_stratum=5) == picked
    # 每层上限生效：只取 1 条时 Low 只进 1 条
    one = adj.cases_needing_adjudication(cases, sample_per_stratum=1)
    assert len([r for r in one if r["stratum"] == "Low|confirm"]) == 1
    # fail-open：坏输入不抛
    assert adj.cases_needing_adjudication(None) == []
    assert adj.cases_needing_adjudication([1, "x", None]) == []


# ----------------------------------------------------------------------
# 附加（不属于 8 例契约，但守 fail-open：报告读不到/坏行不得抛）
# ----------------------------------------------------------------------
def test_report_fail_open_on_missing_and_bad_lines(tmp_path):
    p = tmp_path / "nope.jsonl"
    rep = adj.adjudication_report(path=p)
    assert rep["ok"] is True and rep["exists"] is False
    assert rep["cases"] == 0 and rep["resolution_coverage"] is None
    assert set(rep["per_verdict"]) == set(adj.ADJUDICATION_VERDICTS)
    p.write_text("{not json}\n" + json.dumps({"case_id": "c1", "verdict": "confirmed", "reviewer": "alice"}) + "\n",
                 encoding="utf-8")
    rep2 = adj.adjudication_report(path=p)
    assert rep2["records"] == 1 and rep2["malformed_lines"] == 1


# ----------------------------------------------------------------------
# 9-14) missing **按检测类型适用**（2026-10-18）
#
# 背景：reflection_location / cross_identity_evidence 是 2026-10-17 按检测类型补进来的
# （反射型 / 越权型的必要证据），但当时 missing 是**无条件全量**算的 ⇒ 每一条
# SQLi / RCE / 信息泄露 finding 都永久挂着这两项"缺口"。而 missing 的唯一用途是
# "告诉采集侧该补什么"：恒挂两项＝真信号被噪音淹没。本组钉住三件事：
#   ① 无关类型（SQLi）不得被标缺这两项；② 相关类型缺了**必须**报；
#   ③ 类型判不出来时 fail-open 全列（绝不少报缺口）。另附反证，防断言恒真。
# 口径不变量：reconstructable 仍只由 CRITICAL_RECONSTRUCTABILITY_FIELDS 决定。
# ----------------------------------------------------------------------
def _xss(**over):
    """反射型 finding（XSS）：reflection_location 对它**适用**。"""
    return _finding(type="Reflected XSS", parameter="q",
                    url="https://target.example/search?q=1", **over)


def _idor(**over):
    """越权型 finding（IDOR）：cross_identity_evidence 对它**适用**。"""
    return _finding(type="IDOR", parameter="uid",
                    url="https://target.example/api/user?uid=2", **over)


def test_sqli_missing_is_empty_because_type_specific_fields_do_not_apply():
    """SQLi ⇒ 不得被标缺 reflection_location / cross_identity_evidence。"""
    pkg = adj.build_evidence_package(_finding())          # _finding() 就是 SQL Injection
    assert pkg["missing"] == [], f"SQLi 被挂了无意义的缺口: {pkg['missing']}"
    assert pkg["reconstructable"] is True
    # 适用集如实收窄（复核者可据此核对 missing 的口径）
    assert "reflection_location" not in pkg["applicable_fields"]
    assert "cross_identity_evidence" not in pkg["applicable_fields"]
    # 超集契约不变：evidence / expected_fields 仍是全部 9 项
    assert len(pkg["expected_fields"]) == len(adj.RECONSTRUCTABILITY_FIELDS) == 9


def test_reflection_location_missing_only_for_reflective_types():
    """反射型缺 reflection_location ⇒ 必须进 missing；带上 ⇒ 必须不进。"""
    thin = adj.build_evidence_package(_xss())
    assert thin["missing"] == ["reflection_location"], thin["missing"]
    # 类型专属项缺失**不**否定可重建性（why 仍只由 CRITICAL 决定，口径不变）
    assert thin["reconstructable"] is True and thin["why_not_reconstructable"] == []

    full = adj.build_evidence_package(_xss(
        reflection_location="响应体原样回显 <svg/onload=alert(1)>（HTML body 内，非 JSON/注释）"))
    assert "reflection_location" not in full["missing"]
    assert full["missing"] == [] and full["reconstructable"] is True


def test_cross_identity_evidence_missing_only_for_authz_types():
    """越权型缺 cross_identity_evidence ⇒ 必须进 missing；带上 ⇒ 必须不进。"""
    thin = adj.build_evidence_package(_idor())
    assert thin["missing"] == ["cross_identity_evidence"], thin["missing"]
    assert thin["reconstructable"] is True

    full = adj.build_evidence_package(_idor(
        cross_identity_evidence="A(role=user) GET /api/user?uid=1 -> 200 len=812 ; "
                                "B(role=user2) GET /api/user?uid=1 -> 200 len=812（B 拿到了 A 的资源）"))
    assert "cross_identity_evidence" not in full["missing"] and full["missing"] == []


def test_unknown_type_fails_open_to_full_field_list():
    """类型未知（非 dict / type 缺失 / type 为空）⇒ fail-open，绝不因"判不出"少报缺口。"""
    for bad in (None, "not-a-dict", 123, []):
        pkg = adj.build_evidence_package(bad)
        assert pkg["missing"] == list(adj.RECONSTRUCTABILITY_FIELDS), bad
        assert pkg["applicable_fields"] == list(adj.RECONSTRUCTABILITY_FIELDS)
    # dict 但**没有 type** ⇒ 同样 fail-open：适用集仍是全部 9 项（已记录的那项照旧不算缺）
    partial = adj.build_evidence_package({"url": "https://t.example/x"})
    assert partial["applicable_fields"] == list(adj.RECONSTRUCTABILITY_FIELDS)
    assert partial["missing"] == [f for f in adj.RECONSTRUCTABILITY_FIELDS if f != "url"]
    no_type = _finding()
    no_type.pop("type")
    pkg_no_type = adj.build_evidence_package(no_type)
    # 适用集不因"判不出类型"收窄 ⇒ 两个类型专属项照旧被报缺（这就是 fail-open 的全部意义）
    assert pkg_no_type["applicable_fields"] == list(adj.RECONSTRUCTABILITY_FIELDS)
    assert pkg_no_type["missing"] == ["type", "reflection_location", "cross_identity_evidence"]
    # 反向对照：同一 fixture 只把 type 补回去 ⇒ missing 立刻收窄到空（不是"永远全列"）
    assert adj.build_evidence_package(_finding())["missing"] == []
    # type 是空串与"缺失"等价
    assert adj.build_evidence_package(_finding(type=""))["missing"] == [
        "type", "reflection_location", "cross_identity_evidence"]


def test_type_applicability_reads_recorded_type_text_only():
    """判定只吃**已记录**的 type 文本：大小写不敏感、中英文都认；无关类型一律不挂。"""
    assert adj.build_evidence_package(_finding(type="Stored XSS"))["missing"] == ["reflection_location"]
    assert adj.build_evidence_package(_finding(type="OPEN REDIRECT"))["missing"] == ["reflection_location"]
    assert adj.build_evidence_package(_finding(type="未授权访问"))["missing"] == ["cross_identity_evidence"]
    assert adj.build_evidence_package(_finding(type="水平越权"))["missing"] == ["cross_identity_evidence"]
    # 反向：反射 / 越权无关的类型不得被挂这两项（RCE / 信息泄露 / SSRF）
    for t in ("RCE", "信息泄露", "SSRF", "Security Headers"):
        assert adj.build_evidence_package(_finding(type=t))["missing"] == [], t


def test_type_based_missing_assertions_are_not_vacuous(monkeypatch):
    """反证（防恒真）：把适用性表清空 ⇒ 退化成旧的"无条件全量" ⇒ 上面的断言必须当场失败。"""
    assert adj.build_evidence_package(_finding())["missing"] == []     # 修好后：SQLi 无缺口
    monkeypatch.setattr(adj, "_FIELD_APPLICABILITY", {})
    degraded = adj.build_evidence_package(_finding())
    assert degraded["missing"] == ["reflection_location", "cross_identity_evidence"], (
        "适用性表没被真正读取：这条断言对实现不敏感，等于恒真")


# ----------------------------------------------------------------------
# 15-16) `_FIELD_ALIASES` 必须自含 canonical 名（2026-10-18）
#
# 背景：:194 的 payload_or_poc 元组漏了 canonical 名**自身**，而
# build_evidence_package 的 evidence 字典 key 就是 canonical 名
# （{f: _resolve_field(src, f) for f in RECONSTRUCTABILITY_FIELDS}），
# _FIELD_ALIASES 又是**唯一**取值入口 ⇒ 任何把 PoC 存在 canonical 键
# payload_or_poc 下的 finding（上游复算出的证据包、或把证据包输出再喂回来这条
# 自产自销路径）都被判成「缺 payload_or_poc」——凭空造出来的假缺口。
#
# 口径（本组钉住）：取值入口只认别名表 ⇒ **每个 canonical 名必须出现在它自己的
# 元组里**（放第一个位置，与其余各条同风格）。15 = 表级不变式（新增字段忘了写
# 自己就立刻红，并点名是哪个 key）；16 = 行为级牙齿 + 反证（防恒真）。
# ----------------------------------------------------------------------
def test_field_alias_table_keys_include_their_own_canonical_name():
    """表级不变式：_FIELD_ALIASES 的每个 key 都要出现在自己的 value 元组里。"""
    assert adj._FIELD_ALIASES, "别名表为空 ⇒ 下面的循环断言退化成恒真"
    for k, v in adj._FIELD_ALIASES.items():
        assert k in v, f"_FIELD_ALIASES[{k!r}] 未包含 canonical 名自身"


def _poc_in_canonical_key_only(**over):
    """PoC **只**写在 canonical 键 payload_or_poc 下（payload / poc 等别名键一个都不给）。"""
    f = _finding(**over)                 # _finding() 默认把 PoC 放在 payload 键上
    for alias in ("payload", "payloads", "poc", "poc_file", "poc_path",
                  "poc_sha256", "exploit", "reproduction"):
        f.pop(alias, None)
    f["payload_or_poc"] = "' UNION SELECT 1,version() -- -"
    return f


def test_poc_under_canonical_key_is_resolved_and_not_missing():
    """行为级：PoC 只存 canonical 键 ⇒ 必须取到值，且不得进 missing（含证据包回喂）。"""
    f = _poc_in_canonical_key_only()
    assert "payload" not in f and "poc" not in f, "前置失效：别名键还在，这条测试就没牙"

    pkg = adj.build_evidence_package(f)
    assert pkg["evidence"]["payload_or_poc"] == f["payload_or_poc"], repr(
        pkg["evidence"]["payload_or_poc"])
    assert "payload_or_poc" not in pkg["missing"], pkg["missing"]
    assert pkg["missing"] == [] and pkg["reconstructable"] is True

    # 自产自销路径：evidence 的 key 就是 canonical 名，喂回 build_evidence_package 必须自洽
    again = adj.build_evidence_package(pkg["evidence"])
    assert again["evidence"]["payload_or_poc"] == f["payload_or_poc"]
    assert "payload_or_poc" not in again["missing"], again["missing"]


def test_canonical_poc_resolution_is_not_vacuous(monkeypatch):
    """反证（防恒真）：别名表换回**修前的旧元组**（不含自身名）⇒ 上面的断言必须当场失败。"""
    assert adj.build_evidence_package(_poc_in_canonical_key_only())["evidence"]["payload_or_poc"]

    degraded_aliases = dict(adj._FIELD_ALIASES)
    degraded_aliases["payload_or_poc"] = (
        "payload", "payloads", "poc", "poc_file", "poc_path", "poc_sha256",
        "exploit", "reproduction")       # 2026-10-18 修前的旧元组（漏 canonical 名自身）
    monkeypatch.setattr(adj, "_FIELD_ALIASES", degraded_aliases)

    degraded = adj.build_evidence_package(_poc_in_canonical_key_only())
    assert degraded["evidence"]["payload_or_poc"] == "", (
        "旧元组下居然还取到了值：说明这条断言对实现不敏感，等于恒真")
    assert "payload_or_poc" in degraded["missing"], (
        "旧元组下没被判缺：行为级断言对别名表不敏感，等于恒真")


# ----------------------------------------------------------------------
# 17-19) parameter **按检测类型适用**（2026-10-18）
#
# 背景：parameter 此前是无条件通用项，实测归档（reports_archive.zip，1003 条 /
# unique case 347）缺 parameter 671 条（61.7%~66.9% 视口径）。逐类取证判定：
#   (a) 绝对主导 —— 安全头/点击劫持/信息泄露/DNS/CORS/传输层等类型的检测
#       目标本就无请求参数语义（87 条 Strict-Transport-Security、70 条 Frameable、
#       各 19 条 agent 安全头……），复核者重放它们不需要参数名；
#   (b) 仅 2 处真实漏传（见 tests/test_engines 侧与 report 口径）—— mobile_api
#       对象级越权（参数在路径上，引擎手里有 pair/url 可给）与 dispatcher 展平
#       未展开 data（observed_evidence 同源根因）；
#   (c) 0 条 —— alias_key_present=True 的 10 条值全是空串，属 (a)。
# 修法（按任务约束）：parameter 进 _FIELD_APPLICABILITY 白名单（参数型类型才要它），
# 并配 _FIELD_INAPPLICABILITY 黑名单排除字面假命中（"X-XSS-Protection" 含 "xss"、
# "cross-domain" 含 "dom"、"cross-origin resource sharing" 含 "rce"）。
# ----------------------------------------------------------------------
def test_parameter_missing_only_for_param_typed_types():
    """参数型缺 parameter ⇒ 必须进 missing；带上 ⇒ 不进。"""
    thin = adj.build_evidence_package(_finding(parameter=None))
    assert "parameter" in thin["missing"], thin["missing"]
    assert thin["reconstructable"] is True   # parameter 不在 CRITICAL 集，口径不变

    full = adj.build_evidence_package(_finding())
    assert "parameter" not in full["missing"] and full["missing"] == []


def test_parameter_not_missing_for_non_param_types():
    """无参数语义的类型 ⇒ 不因 parameter 进 missing（(a) 类合理缺失不再计缺口）。"""
    for t in ("Scanner: Strict transport security not enforced", "缺少安全头: X-Frame-Options",
              "Scanner: Frameable response (potential Clickjacking)", "Scanner: Source code disclosure",
              "日志文件泄露: /.git/logs/HEAD", "环境变量泄露: /.env", "WebSocket 未授权访问",
              "dns_dnssec_missing", "email_spf_missing", "CORS Max-Age 过长",
              "缓存策略未配置", "Scanner: Cacheable HTTPS response", "移动端明文传输",
              "Scanner: Strict transport security not enforced"):
        pkg = adj.build_evidence_package(_finding(type=t, parameter=None))
        assert "parameter" not in pkg["missing"], (t, pkg["missing"])


def test_parameter_blacklist_beats_literal_whitelist_hits():
    """黑名单优先：类型名字面命中白名单短词、但语义无参数 ⇒ 不得挂缺口。"""
    for t in ("建议添加安全头: X-XSS-Protection",      # 字面含 "xss"
              "Scanner: Cross-domain script include",     # 字面含 "dom"（domain ≠ DOM）
              "Scanner: Cross-origin resource sharing",   # 字面含 "rce"（resou-rce）
              "Scanner: Cookie manipulation (DOM-based)"):  # 该类样本不记参数名
        pkg = adj.build_evidence_package(_finding(type=t, parameter=None))
        assert "parameter" not in pkg["missing"], (t, pkg["missing"])


def test_parameter_applicability_fail_open_and_not_vacuous(monkeypatch):
    """type 判不出 ⇒ fail-open 全列；适用表清空 ⇒ 退回旧的全量行为（反证防恒真）。"""
    no_type = _finding(parameter=None)
    no_type.pop("type")
    pkg = adj.build_evidence_package(no_type)
    assert "parameter" in pkg["missing"]                    # fail-open：绝不因判不出而少报

    assert adj.build_evidence_package(_finding(type="", parameter=None))["missing"].count("parameter") == 1

    assert adj.build_evidence_package(_finding())["missing"] == []   # 修好后：SQLi 齐备无缺口
    monkeypatch.setattr(adj, "_FIELD_APPLICABILITY", {})             # 退化成旧的"无条件全量"
    monkeypatch.setattr(adj, "_FIELD_INAPPLICABILITY", {})
    degraded = adj.build_evidence_package(_finding(type="Scanner: Strict transport security not enforced",
                                                   parameter=None))
    assert "parameter" in degraded["missing"], (
        "适用表没被真正读取：这条断言对实现不敏感，等于恒真")


# ============================================================================
# 2026-10-18 · 价值感知变异算子分派（payload_mutator.operators_for）
# 借 vigolium 的 value-aware mutation 设计：按参数语义选算子组，语义不明回退全量。
# ============================================================================

def _pm():
    from vulnclaw.core.payload_mutator import PayloadMutator
    return PayloadMutator()


def _meta(inferred_type, confidence="high"):
    from vulnclaw.core.param_semantics import ParamMeta
    return ParamMeta(name="p", inferred_type=inferred_type, confidence=confidence)


def test_operators_for_id_param_gets_identity_operators():
    """ID 语义参数应拿到存在性/邻居 ID 类算子（越权与枚举的关键）。"""
    ops = _pm().operators_for(_meta("ID"))
    assert "existence_probe" in ops and "neighbor_id" in ops


def test_operators_for_amount_param_gets_boundary_operators():
    """金额语义参数应拿到边界/负数/溢出算子（业务逻辑绕过）。"""
    ops = _pm().operators_for(_meta("AMOUNT"))
    assert {"boundary", "negative", "overflow"} <= set(ops)


def test_operators_for_token_param_gets_jwt_operators():
    ops = _pm().operators_for(_meta("TOKEN"))
    assert {"alg_confusion", "claim_strip"} <= set(ops)


def test_operators_for_unknown_falls_back_to_full_dict():
    """语义不明 ⇒ 全字典（绝不因猜错语义而收窄覆盖面）。"""
    ops = _pm().operators_for(_meta("UNKNOWN"))
    assert {"case", "encoding", "comment", "whitespace", "keyword", "combine"} <= set(ops)


def test_operators_for_low_confidence_falls_back():
    """低置信推断同样回退全量 —— 半信半疑就不该收窄。"""
    ops = _pm().operators_for(_meta("ID", confidence="low"))
    assert "case" in ops and "combine" in ops


def test_operators_for_never_empty_even_on_garbage():
    """畸形/None 输入也不得返回空集（空集 = 静默漏测）。"""
    m = _pm()
    for bad in (None, object(), "not-a-meta", _meta("")):
        ops = m.operators_for(bad)
        assert ops and len(ops) > 0, f"空算子集：{bad!r}"


def test_operators_for_is_not_vacuous(monkeypatch):
    """反证：把语义表清空后，ID 参数不再拿到专用算子 ⇒ 证明表被真正读取。"""
    from vulnclaw.core import payload_mutator as pm_mod
    m = pm_mod.PayloadMutator()
    assert "existence_probe" in m.operators_for(_meta("ID"))
    monkeypatch.setattr(pm_mod.PayloadMutator, "_SEMANTIC_OPERATORS", {})
    assert "existence_probe" not in m.operators_for(_meta("ID")), (
        "语义表没被读取：断言对实现不敏感，等于恒真")


# ============================================================
# 执行深度门禁（execution_depth gate）—— 「证据齐」≠「证据硬」
# ============================================================
class TestExecutionDepthGate:
    """Med+ 且证据未在实际执行层取得 ⇒ 降级为 suspected；Low/Info 不受影响。"""

    def test_all_enum_values_writable_and_readable(self, tmp_path):
        """a) 四个枚举值都能写入并被 record_adjudication 原样读到。"""
        from vulnclaw.core import finding_schema as fs

        assert fs.EXECUTION_DEPTHS == ("static", "mock", "container", "live")
        expect_downgrade = {"static": True, "mock": True,
                          "container": False, "live": False}
        for depth in fs.EXECUTION_DEPTHS:
            r = adj.record_adjudication(
                "case_" + depth, "confirmed", reviewer="alice",
                severity="High", execution_depth=depth,
                path=tmp_path / ("ed_" + depth + ".jsonl"))
            assert r["ok"], r
            rec = r["record"]
            assert rec["execution_depth"] == depth
            assert rec["downgraded"] is expect_downgrade[depth], depth
            want = "suspected" if expect_downgrade[depth] else "confirmed"
            assert rec["effective_verdict"] == want, depth

    def test_medium_static_is_downgraded_to_suspected(self, tmp_path):
        """b) Medium + static ⇒ effective_verdict=suspected 且写明 why_downgraded。"""
        r = adj.record_adjudication(
            "case_b", "confirmed", reviewer="alice",
            severity="Medium", execution_depth="static", path=tmp_path / "b.jsonl")
        rec = r["record"]
        assert rec["verdict"] == "confirmed", "门禁不得改写 reviewer 原始 verdict"
        assert rec["downgraded"] is True
        assert rec["effective_verdict"] == "suspected"
        assert "execution_depth=static" in rec["why_downgraded"]
        assert "未在实际执行层取得" in rec["why_downgraded"]
        assert "severity=Medium" in rec["why_downgraded"]

    def test_medium_mock_also_downgraded(self, tmp_path):
        """b') Medium + mock 同属弱证据档，同样降级。"""
        r = adj.record_adjudication(
            "case_b2", "confirmed", reviewer="alice",
            severity="High", execution_depth="mock", path=tmp_path / "b2.jsonl")
        assert r["record"]["downgraded"] is True
        assert r["record"]["effective_verdict"] == "suspected"
        assert "execution_depth=mock" in r["record"]["why_downgraded"]

    def test_medium_live_and_container_not_downgraded(self, tmp_path):
        """c) Medium+ 且 live / container（真跑过）⇒ 不降级。"""
        for depth in ("live", "container"):
            r = adj.record_adjudication(
                "case_c_" + depth, "confirmed", reviewer="alice",
                severity="Critical", execution_depth=depth,
                path=tmp_path / ("c_" + depth + ".jsonl"))
            rec = r["record"]
            assert rec["downgraded"] is False, depth
            assert rec["effective_verdict"] == "confirmed", depth
            assert rec["why_downgraded"] == "", depth

    def test_low_and_info_static_not_downgraded(self, tmp_path):
        """d) Low / Info + static ⇒ 不降级（门禁只管 Med+，避免噪音）。"""
        for sev in ("Low", "Info"):
            r = adj.record_adjudication(
                "case_d_" + sev, "confirmed", reviewer="alice",
                severity=sev, execution_depth="static",
                path=tmp_path / ("d_" + sev + ".jsonl"))
            rec = r["record"]
            assert rec["downgraded"] is False, sev
            assert rec["effective_verdict"] == "confirmed", sev

    def test_unmarked_defaults_to_static_fail_safe(self, tmp_path):
        """e) 未打标 ⇒ 按 static（fail-safe）：Med+ 一律降级，不因缺记录而抬高。"""
        r = adj.record_adjudication(
            "case_e", "confirmed", reviewer="alice",
            severity="High", path=tmp_path / "e.jsonl")
        rec = r["record"]
        assert rec["execution_depth"] == "static"
        assert rec["downgraded"] is True
        assert rec["effective_verdict"] == "suspected"
        r2 = adj.record_adjudication(
            "case_e2", "confirmed", reviewer="alice", severity="High",
            execution_depth="not-a-depth", path=tmp_path / "e2.jsonl")
        assert r2["record"]["execution_depth"] == "static"
        assert r2["record"]["downgraded"] is True

    def test_depth_read_from_finding_object(self, tmp_path):
        """finding 传参时从中读 severity / execution_depth。"""
        r = adj.record_adjudication(
            "case_f", "confirmed", reviewer="alice",
            finding=_finding(severity="Medium", execution_depth="mock"),
            path=tmp_path / "f.jsonl")
        rec = r["record"]
        assert rec["severity"] == "Medium"
        assert rec["execution_depth"] == "mock"
        assert rec["downgraded"] is True

    def test_no_severity_keeps_legacy_behavior(self, tmp_path):
        """不传 severity（既有 10 处调用点）⇒ 按 Info 处理，门禁不触发。"""
        r = adj.record_adjudication(
            "case_legacy", "confirmed", reviewer="alice",
            path=tmp_path / "legacy.jsonl")
        rec = r["record"]
        assert rec["severity"] == "Info"
        assert rec["downgraded"] is False
        assert rec["effective_verdict"] == "confirmed"

    def test_gate_not_in_reconstructability_fields(self):
        """硬约束：门禁字段绝不污染「证据齐」口径。"""
        assert "execution_depth" not in adj.RECONSTRUCTABILITY_FIELDS
        assert "execution_depth" not in adj.CRITICAL_RECONSTRUCTABILITY_FIELDS
        assert len(adj.RECONSTRUCTABILITY_FIELDS) == 9
        assert len(adj.CRITICAL_RECONSTRUCTABILITY_FIELDS) == 3

