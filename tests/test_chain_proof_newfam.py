# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""P1-2 新族判据守卫：assess_redis_unauth / assess_identity_binding。

两条族线都遵守 chain_proof 三条铁律：
  · 判据与命题一一对应；缺观测 ⇒ inconclusive，绝不 proven（fail-closed）；
  · 阴性对照必须能判 disproven（Redis: -NOAUTH/WRONGPASS；身份: 他人读被明确拒绝）；
  · 三档强度只升到有执行证据为止（proven ⇒ executed_once）。
本文件只测**纯函数判据层**（零网络、零外部连接）；执行器接线不在本任务范围。
"""
from vulnclaw.core.chain_proof import (
    IDENTITY_BINDING_CLAIMS,
    REDIS_UNAUTH_CLAIMS,
    STRENGTH_EXECUTED_ONCE,
    STRENGTH_STATIC_ONLY,
    VERDICT_DISPROVEN,
    VERDICT_INCONCLUSIVE,
    VERDICT_PROVEN,
    assess_identity_binding,
    assess_redis_unauth,
)

OWNER_MARKERS = {"id_card_no": "330106199001011234"}


# ============================================================
# 族 1：未授权 Redis
# ============================================================
class TestRedisUnauth:
    INFO = "# Server\r\nredis_version:7.0.5\r\n"

    def test_full_chain_impact_proven(self):
        """正例：存在性 + SET/GET 往返 + 写 key 提示 ⇒ 影响层 proven。"""
        r = assess_redis_unauth(
            info_sample=self.INFO,
            set_response="+OK\r\n",
            probe_key="vlprobe:9f31",
            probe_value="v-7712",
            get_back="v-7712",
            write_hint="+OK",
            no_prior_authentication=True,
        )
        assert r["verdict"] == VERDICT_PROVEN
        assert r["claim_id"] == "redis_unauth_write_impact"
        assert r["strength"] == STRENGTH_EXECUTED_ONCE

    def test_noauth_negative_control_disproven(self):
        """阴性对照：-NOAUTH = 要求认证，语义与未授权相反 ⇒ disproven。"""
        r = assess_redis_unauth(
            info_sample="-NOAUTH Authentication required.\r\n",
            no_prior_authentication=True,
        )
        assert r["verdict"] == VERDICT_DISPROVEN
        assert r["claim_id"] == "redis_info_unauth_disclosed"
        assert "要求认证" in r["reason"]

    def test_wrongpass_is_also_negative_control(self):
        r = assess_redis_unauth(
            info_sample="$-1\r\n",
            set_response="-WRONGPASS invalid username-password pair\r\n",
            no_prior_authentication=True,
        )
        assert r["verdict"] == VERDICT_DISPROVEN

    def test_samples_incomplete_static_only(self):
        """样本不全：只有 INFO、缺「无预先认证」观测 ⇒ inconclusive + static_only。"""
        r = assess_redis_unauth(info_sample=self.INFO)
        assert r["verdict"] == VERDICT_INCONCLUSIVE
        assert r["strength"] == STRENGTH_STATIC_ONLY
        assert any("no_prior_authentication" in m for m in r["missing"])

    def test_no_sample_at_all_static_only(self):
        r = assess_redis_unauth()
        assert r["verdict"] == VERDICT_INCONCLUSIVE
        assert r["strength"] == STRENGTH_STATIC_ONLY

    def test_weak_signal_never_proves_existence(self):
        """+OK 这类弱信号不证明对面是 Redis（首字符口径已废弃）。"""
        r = assess_redis_unauth(info_sample="+OK\r\n", no_prior_authentication=True)
        assert r["verdict"] == VERDICT_INCONCLUSIVE
        assert r["claim_id"] == "redis_info_unauth_disclosed"

    def test_probe_mismatch_disproves_behavior(self):
        """GET 读回值 != 探针值 ⇒ 探针键往返不成立（明确否证）。"""
        r = assess_redis_unauth(
            info_sample=self.INFO,
            probe_key="vlprobe:9f31",
            probe_value="v-7712",
            get_back="v-0000",
            no_prior_authentication=True,
        )
        assert r["verdict"] == VERDICT_DISPROVEN
        assert r["claim_id"] == "redis_unauth_probe_setget"


# ============================================================
# 族 2：身份归属绑定
# ============================================================
class TestIdentityBinding:
    def _owner_ok_kwargs(self):
        return dict(
            resource_id="order/1001",
            resource_owner="user-A",
            owner_source="observed_in_body",
            owner_read_status=200,
            owner_read_body='{"order":"1001","owner":"user-A","id_card_no":"330106199001011234"}',
            owner_private_markers=OWNER_MARKERS,
        )

    def test_cross_read_behavior_proven(self):
        """正例：他人读到同一私有数据（标记命中）⇒ 行为层 proven。"""
        r = assess_identity_binding(
            cross_identity_identity="anon",
            cross_identity_status=200,
            cross_identity_body='{"order":"1001","owner":"user-A","id_card_no":"330106199001011234"}',
            cross_private_markers=OWNER_MARKERS,
            **self._owner_ok_kwargs(),
        )
        assert r["verdict"] == VERDICT_PROVEN
        assert r["claim_id"] == "cross_identity_read_observed"
        assert r["strength"] == STRENGTH_EXECUTED_ONCE

    def test_read_denied_disproven(self):
        """阴性对照：他人读被明确拒绝（403）⇒ 归属绑定成立 ⇒ disproven。"""
        r = assess_identity_binding(
            cross_identity_identity="anon",
            cross_identity_status=403,
            cross_identity_body='{"error":"forbidden"}',
            **self._owner_ok_kwargs(),
        )
        assert r["verdict"] == VERDICT_DISPROVEN
        assert r["claim_id"] == "cross_identity_read_observed"

    def test_samples_incomplete_static_only(self):
        r = assess_identity_binding(
            resource_id="order/1001",
            owner_read_status=0,
        )
        assert r["verdict"] == VERDICT_INCONCLUSIVE
        assert r["strength"] == STRENGTH_STATIC_ONLY

    def test_reader_same_as_owner_never_proves_cross_read(self):
        """读取者 == 归属 ⇒ 不构成跨身份，止步基线 inconclusive。"""
        r = assess_identity_binding(
            cross_identity_identity="user-A",
            cross_identity_status=200,
            cross_identity_body='{"id_card_no":"330106199001011234"}',
            cross_private_markers=OWNER_MARKERS,
            **self._owner_ok_kwargs(),
        )
        assert r["verdict"] == VERDICT_INCONCLUSIVE
        assert r["claim_id"] == "owner_data_readable"

    def test_four_legs_dict_verdict_impact_proven(self):
        """影响层：evaluate_four_legs 结论（dict 形态）reportable ⇒ proven。"""
        verdict = {
            "reportable": True,
            "status": "violated",
            "missing_legs": [],
            "evidence_triple": {"资源归属": "user-C", "请求身份": "user-B", "结果变化": "写被拒"},
            "legs": {},
        }
        r = assess_identity_binding(four_legs_verdict=verdict)
        assert r["verdict"] == VERDICT_PROVEN
        assert r["claim_id"] == "identity_binding_ownership_broken"
        assert r["strength"] == STRENGTH_EXECUTED_ONCE

    def test_real_verdict_object_not_reportable_is_inconclusive(self):
        """真实 Verdict 对象（鸭式）：未 reportable ⇒ inconclusive，缺腿透传。"""
        from vulnclaw.core.idor_four_leg import Verdict as FourLegsVerdict

        v = FourLegsVerdict(reportable=False, status="inconclusive",
                            missing_legs=["low_write_high"])
        r = assess_identity_binding(four_legs_verdict=v)
        assert r["verdict"] == VERDICT_INCONCLUSIVE
        assert any("low_write_high" in m for m in r["missing"])

    def test_structural_claims_well_formed(self):
        for c in list(REDIS_UNAUTH_CLAIMS) + list(IDENTITY_BINDING_CLAIMS):
            assert c.get("requires"), "%s 缺 requires" % c.get("claim_id")
            assert c.get("vuln_meaning") is not None

    def test_claim_tables_are_ordered_weak_to_strong(self):
        ids_r = [c["claim_id"] for c in REDIS_UNAUTH_CLAIMS]
        ids_i = [c["claim_id"] for c in IDENTITY_BINDING_CLAIMS]
        assert ids_r == ["redis_info_unauth_disclosed",
                         "redis_unauth_probe_setget",
                         "redis_unauth_write_impact"]
        assert ids_i == ["owner_data_readable",
                         "cross_identity_read_observed",
                         "identity_binding_ownership_broken"]
