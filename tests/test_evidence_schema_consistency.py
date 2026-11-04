# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
"""两套 finding 证据口径的一致性契约测试（离线，纯函数，不触网）。

为什么要这个文件
----------------
同一个 finding 在报告链路上会被**两套口径各写一次**：

  - G 组 ``core.models.apply_evidence_schema``（渲染口径）
    → ``verified`` / ``reproduced`` 徽标，``report_generator.py`` 的 HTML 直接消费；
  - schema v1 ``core.finding_schema.to_schema_v1``（语义口径）
    → ``status``（candidate/suspected/verified/reproduced/oob_confirmed）。

两套的判据**刻意不同**（G 组允许跨级推断，schema v1 禁止），于是同一条 finding
会出现"G 组说已验证 / schema 说疑似"这类自相矛盾。两侧各自**在不同方向宽松**：

  - G 组宽松处：``rule_hit`` 单独命中 ⇒ ``verified=True``（schema 只给 candidate）；
    ``exploited``/``probe_confirmed``/``oob_confirmed`` 也算 ``reproduced``；
  - schema 宽松处：``verification_method`` 里含 ``browser``/``oob`` 等**措辞**即升级
    （G 组不看 method 文本，反而判 False）。

报告只渲染 G 组徽标 ⇒ G 宽松处用户看得过大、schema 宽松处用户看不到。

本文件的定位（重要）
--------------------
``SNAPSHOT`` 是**当前行为的快照，不是期望值**。它存在的意义是：任一侧判据被改动，
本测试立刻变红，强制改动者**同时**确认另一侧并同步更新这里 —— 防止"只修第一处＝
假闭环"（铁律 12）。修判据属产品决策，**不要**把它当成"必须马上修好"的失败断言。

基线一律用 dict（键为用例名），不存有序列表 —— 工具输出顺序非确定（铁律 4）。
"""
import pytest

from vulnclaw.core import finding_schema as fs
from vulnclaw.core.models import apply_evidence_schema

# ============================================================
# 用例（键为用例名，值为入参 finding）
# ============================================================
CASES = {
    "rule_hit_method_only": {
        "type": "SQLi", "url": "https://t/a", "parameter": "id", "evidence": "",
        "verification_method": "local_rule:sql_error_marker",
    },
    "rule_hit_bool_only": {
        "type": "SQLi", "url": "https://t/a", "parameter": "id", "evidence": "",
        "rule_hit": True,
    },
    "evidence_text_only": {
        "type": "SQLi", "url": "https://t/a", "parameter": "id", "evidence": "resp len diff",
    },
    "oob_pending_flag": {
        "type": "SSRF", "url": "https://t/a", "parameter": "url", "evidence": "injected",
        "oob_pending": True, "verdict": "confirm", "ai_verdict": "real", "confidence": "high",
    },
    "suspected_no_native": {
        "type": "CRLF注入-疑似(基础CRLF)", "url": "https://t/a", "parameter": "q",
        "evidence": "diff_ratio=0.986", "ai_verdict": "real", "verdict": "confirm",
    },
    # 同一个"疑似"语义，但类型串用英文措辞 ⇒ 两道硬约束（已改为语言无关）**都命中**（见下方硬断言）
    "suspected_en_wording": {
        "type": "CRLF-suspected", "url": "https://t/a", "parameter": "q",
        "evidence": "diff_ratio=0.986", "ai_verdict": "real", "verdict": "confirm",
    },
    "exploited": {
        "type": "RCE", "url": "https://t/a", "parameter": "cmd",
        "evidence": "uid=0(root)", "exploited": True,
    },
    "probe_confirmed": {
        "type": "XSS", "url": "https://t/a", "parameter": "q",
        "evidence": "reflected", "probe_confirmed": True,
    },
    "oob_confirmed": {
        "type": "SSRF", "url": "https://t/a", "parameter": "url",
        "evidence": "callback", "oob_confirmed": True,
    },
    "blind_repro_confirmed": {
        "type": "SQLi", "url": "https://t/a", "parameter": "id",
        "evidence": "", "blind_repro": "confirmed",
    },
    "method_oob_callback": {
        "type": "SSRF", "url": "https://t/a", "parameter": "url",
        "evidence": "", "verification_method": "oob_callback",
    },
    "method_browser_execution": {
        "type": "XSS", "url": "https://t/a", "parameter": "q",
        "evidence": "", "verification_method": "browser_execution",
    },
    "cross_tool_confirmed": {
        "type": "SQLi", "url": "https://t/a", "parameter": "id",
        "evidence": "", "cross_tool_confirmed": True,
    },
}

# (G.verified, G.reproduced, schema.status) —— 2026-10-05 实测快照
SNAPSHOT = {
    "rule_hit_method_only": (True, False, "candidate"),
    "rule_hit_bool_only": (True, False, "candidate"),
    "evidence_text_only": (False, False, "suspected"),
    "oob_pending_flag": (False, False, "suspected"),
    "suspected_no_native": (False, False, "suspected"),
    "suspected_en_wording": (False, False, "suspected"),
    "exploited": (True, True, "verified"),
    "probe_confirmed": (True, True, "verified"),
    "oob_confirmed": (True, True, "oob_confirmed"),
    "blind_repro_confirmed": (True, True, "reproduced"),
    "method_oob_callback": (True, True, "oob_confirmed"),
    "method_browser_execution": (False, False, "verified"),
    "cross_tool_confirmed": (True, False, "verified"),
}

#: 已确认的"已验证方向"分歧（G.verified 与 schema.status∈{verified,reproduced,oob_confirmed} 不一致）
DIVERGENT_VERIFIED = frozenset({
    "rule_hit_method_only",       # G 宽松：rule_hit 单独 → verified，schema 只给 candidate
    "rule_hit_bool_only",         # 同上
    "method_browser_execution",   # schema 宽松：method 文本含 browser 即 verified，G 不看 method 文本
})

#: 已确认的"复现方向"分歧（G.reproduced 与 schema.detection[reproduction] 不一致）
DIVERGENT_REPRODUCED = frozenset({
    "exploited",            # G 把验证级信号当复现
    "probe_confirmed",      # 同上
    "oob_confirmed",        # G 由 OOB 推出复现，schema 明确禁止跨级推断
    "method_oob_callback",  # 同上（且仅凭 method 措辞）
})

_SCHEMA_VERIFIED_STATUSES = frozenset({
    fs.STATUS_VERIFIED, fs.STATUS_REPRODUCED, fs.STATUS_OOB_CONFIRMED,
})


def _both(finding):
    """同一份入参各自跑一套口径（互不影响：schema v1 返回新 dict）。"""
    g = apply_evidence_schema(dict(finding))
    s = fs.to_schema_v1(dict(finding))
    return g, s


# ============================================================
# 1. 快照：任一侧改动都会让这里变红（棘轮）
# ============================================================
@pytest.mark.parametrize("name", sorted(CASES))
def test_known_divergence_snapshot(name):
    """当前行为的显式快照。改动任一口径后请**同步**更新本文件与另一侧。"""
    g, s = _both(CASES[name])
    actual = (bool(g.get("verified")), bool(g.get("reproduced")), s["status"])
    assert actual == SNAPSHOT[name], (
        f"[{name}] 口径快照变化: 实测 {actual} != 记录 {SNAPSHOT[name]}。"
        f"若是有意修判据，请确认另一侧同步修改后更新 SNAPSHOT 与 DIVERGENT_* 集合。"
    )


def test_divergence_sets_are_recorded():
    """分歧集合必须与快照一致 ⇒ 任意一侧被单方面修好，这里会红并提醒同步。"""
    divergent_v, divergent_r = set(), set()
    for name in CASES:
        g, s = _both(CASES[name])
        schema_verified = s["status"] in _SCHEMA_VERIFIED_STATUSES
        if bool(g.get("verified")) != schema_verified:
            divergent_v.add(name)
        if bool(g.get("reproduced")) != bool(s["detection"][fs.DET_REPRODUCTION]):
            divergent_r.add(name)
    assert divergent_v == DIVERGENT_VERIFIED, (
        f"已验证方向分歧变化: 实测 {sorted(divergent_v)} != 记录 {sorted(DIVERGENT_VERIFIED)}")
    assert divergent_r == DIVERGENT_REPRODUCED, (
        f"复现方向分歧变化: 实测 {sorted(divergent_r)} != 记录 {sorted(DIVERGENT_REPRODUCED)}")


# ============================================================
# 2. 硬守卫：当前**必须成立**的不变量（这些是真断言，失败就是要修）
# ============================================================
@pytest.mark.parametrize("flag", sorted({"oob_pending", "oob_waiting"}))
def test_oob_pending_flag_never_confirmed(flag):
    """OOB 待确认（布尔标记）= 证据未到位 ⇒ 两套口径都不得判成实锤。

    见 docs/records/incidents/2026-09-20-oob-pending-not-verified.md。
    """
    f = {"type": "SSRF", "url": "https://t/a", "parameter": "url",
         "evidence": "injected", flag: True, "verdict": "confirm",
         "ai_verdict": "confirmed", "confidence": "high"}
    g, s = _both(f)
    assert not g.get("oob_success")
    assert not g.get("verified")
    assert not g.get("reproduced")
    assert not s["detection"][fs.DET_OOB_CONFIRMED]
    assert s["status"] != fs.STATUS_OOB_CONFIRMED


def test_suspected_type_without_native_signal_never_verified():
    """"疑似"型无原生信号 ⇒ 措辞不得把它顶成已验证（两套口径同约束）。

    注意判据**硬编码中文子串** `"疑似" in type`（models.py:168 / finding_schema.py:389）。
    """
    f = {"type": "CRLF注入-疑似(基础CRLF)", "url": "https://t/a", "parameter": "q",
         "evidence": "diff_ratio=0.986", "ai_verdict": "confirmed", "verdict": "confirm"}
    g, s = _both(f)
    assert not g.get("verified")
    assert s["status"] != fs.STATUS_VERIFIED


def test_response_evidence_alone_is_not_verification():
    """仅响应侧证据文本（response_evidence）不得被算成"已验证"的原生信号。

    有文本只说明"有东西可给人看"，不说明"漏洞为真"。
    """
    f = {"type": "SQLi", "url": "https://t/a", "parameter": "id", "evidence": "len diff"}
    g, s = _both(f)
    assert g.get("response_evidence") is True   # 文本确实存在（渲染口径如实记录）
    assert s["detection"][fs.DET_RESPONSE_EVIDENCE] is True
    assert not g.get("verified")                # 但不得因此判已验证
    assert s["detection"][fs.DET_VERIFICATION] is False


# ============================================================
# 3. 原"已知雷"已修复（雷1/雷2），下列为硬断言（含 OOB 正向白名单一致性护栏）
# ============================================================
@pytest.mark.xfail(
    strict=False,
    reason=("2026-10-05 已知雷：两套口径都用 `'oob' in verification_method` 判 OOB 实锤，"
            "于是 'oob_no_callback' / 'oob_pending' / 'oob_timeout' 这类**否定/待定**措辞"
            "也会被判成实锤。当前代码路径尚未写入这类值，故暂未爆雷。"
            "修复点在 core（models.py / finding_schema.py），修好后本用例转 XPASS，"
            "届请把 xfail 去掉改为硬断言。"),
)
@pytest.mark.parametrize("method", sorted({
    "oob_no_callback", "oob_pending", "oob_waiting", "oob_timeout", "oob_none",
}))
def test_negative_oob_method_never_confirmed(method):
    """否定/待定语义的 verification_method 不得被判成 OOB 实锤。"""
    f = {"type": "SSRF", "url": "https://t/a", "parameter": "url",
         "evidence": "", "verification_method": method}
    g, s = _both(f)
    assert not g.get("oob_success")
    assert not s["detection"][fs.DET_OOB_CONFIRMED]


@pytest.mark.parametrize("wording", sorted({
    "CRLF-suspected", "XSS-Suspected", "SQLI-SUSPECTED", "lfi-suspected",
}))
def test_suspected_wording_is_language_agnostic(wording):
    """"疑似"闸门必须语言无关：英文措辞的疑似类型同样不得被措辞顶成已验证（雷2 已修，现为硬断言）。"""
    f = {"type": wording, "url": "https://t/a", "parameter": "q",
         "evidence": "diff_ratio=0.986", "ai_verdict": "confirmed", "verdict": "confirm"}
    g, s = _both(f)
    assert not g.get("verified")
    assert s["detection"][fs.DET_VERIFICATION] is False


def test_negative_oob_method_never_confirmed_hard():
    """硬断言版：否定/待定 OOB method 不得被判成实锤（雷1 修复的回归护栏）。

    与 xfail 版 ``test_negative_oob_method_never_confirmed`` 同义，但此处为硬失败断言，
    确保两套口径的 ``_OOB_CONFIRMED_METHODS`` 精确白名单持续生效。
    """
    for method in ("oob_no_callback", "oob_pending", "oob_waiting",
                  "oob_timeout", "oob_none", "oob_dns", "oob_ssrf", "oob_http"):
        f = {"type": "SSRF", "url": "https://t/a", "parameter": "url",
             "evidence": "", "verification_method": method}
        g, s = _both(f)
        assert not g.get("oob_success"), method
        assert not s["detection"][fs.DET_OOB_CONFIRMED], method


def test_oob_confirmed_method_set_consistent():
    """两套口径的 OOB 实锤 method 白名单必须逐字一致（铁律12：只改一处＝假闭环）。"""
    from vulnclaw.core.models import _OOB_CONFIRMED_METHODS as g_set

    assert set(g_set) == set(fs._OOB_CONFIRMED_METHODS)


def test_suspected_type_language_agnostic_positive_still_verified():
    """回归护栏（正向）：带原生信号的英文 suspected 类型仍应判 verified，不被闸门误杀。"""
    f = {"type": "CRLF-suspected", "url": "https://t/a", "parameter": "q",
         "evidence": "uid=0(root)", "exploited": True, "verdict": "confirm"}
    g, s = _both(f)
    assert g.get("verified")
    assert s["detection"][fs.DET_VERIFICATION]


# ============================================================
# 6. 证据文本键：单一真源守卫（2026-10-05 新增）
# ============================================================
def test_evidence_text_keys_single_source():
    """`core/models.py` 的证据文本键必须**就是** `finding_schema` 那一份（同一对象）。

    背景（铁律12：同一语义 ≥2 套实现 ⇒ 只修第一处＝假闭环）：
      · `core/models.py:88` 曾自带 6 键元组（无 ``response``）；
      · `core/finding_schema.py:164` 是 7 键（多 ``response``）；
      · 两者消费函数 ``_evidence_text`` 语义相同（首个非空文本通配），
        但对「仅带 ``response=`` 的 finding」判定相反。

    该形态**真实存在**且有生产写入者：
      · ``core/interop.py:394`` ``UnifiedFinding.response: str`` 经 :453 ``to_dict``
        导出，并与 ``evidence``/``request`` 并列进入 Nuclei 导出格式；
      · ``modules/vuln_scanner/verify_ai.py:245`` 把 HTTP 响应文本存入 ``response``
        并流入 suspects → finding。

    修复取「单一真源」而非「两边各补一个键」：后者下次任一侧再加键又会分叉，
    且无法从代码看出谁是权威。现``models.py`` 直接 import ``finding_schema`` 的元组
    （依赖方向已核：finding_schema 不 import models，无循环）。
    """
    from vulnclaw.core import models
    from vulnclaw.core.finding_schema import _EVIDENCE_TEXT_KEYS as schema_keys

    # ① 必须是**同一个对象**（而非等值副本）——等值副本意味着有人又本地定义了一份
    assert models._EVIDENCE_TEXT_KEYS is schema_keys, (
        "core/models.py 的 _EVIDENCE_TEXT_KEYS 不再是 finding_schema 那一份；"
        "请删除本地定义改为 import（单一真源），不要维护第二份副本")

    # ② 显式登记键集合，任一侧漏键即红（防"靠 import 蒙混过关"式回归）
    assert set(schema_keys) == {
        "evidence", "response_evidence", "response_preview",
        "proof", "evidence_chain", "detail", "response",
    }, f"证据文本键集合发生变化，请同步更新本守卫: {sorted(schema_keys)}"


def test_evidence_text_response_only_agrees():
    """仅带 ``response=`` 的 finding：两套口径必须**同时**认定有响应证据。

    这是本次分歧的可观测后果（修复前 models 口径为 False、schema 口径为 True）。
    保留本用例的意义：将来若有人把 ``response`` 从键元组里删掉，两侧会**一致地**
    都判 False 而上面那条 set 断言之外不再有信号——本用例负责兜住"一致但错"。
    """
    f = {"type": "XSS", "url": "https://t/a", "parameter": "q",
         "response": "HTTP/1.1 200 OK\n<script>alert(1)</script>"}
    g, s = _both(f)
    assert g.get("response_evidence") is True, (
        "models 口径未把 response= 计入响应证据 —— 与 finding_schema 口径分叉了")
    assert s["detection"][fs.DET_RESPONSE_EVIDENCE], (
        "finding_schema 口径未把 response= 计入响应证据")


def test_evidence_text_blank_response_not_counted():
    """空白 ``response`` 不得被当成证据（两口径同步的负向护栏）。"""
    f = {"type": "XSS", "url": "https://t/a", "parameter": "q",
         "response": "   \n  "}
    g, s = _both(f)
    assert g.get("response_evidence") is False
    assert not s["detection"][fs.DET_RESPONSE_EVIDENCE]
