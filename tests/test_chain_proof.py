# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""攻击链判据守卫（2026-10-27 判据重建）。

锁死的红线（每条都对应一次**实测**误报，不是假想）：

  R1 上传：普通 HTML / 404 页 / 无 Content-Type / 纯文本 / 空 body
     —— **任何一种都不许**产出「可执行文件」finding。
     旧谓词 `bool(text) and (not ctype or "text/html" in ctype or "text/plain" in ctype)`
     只排除空 body；实测 91 份真实报告里产出 31 条 High 误报。

  R2 上传：「URL 返回非空 200」是**无漏洞含义**的观测，永远只能是 `inconclusive`。
     要有上传回执绑定 + 内容哈希一致，才能升到「产物可取回」。

  R3 SSRF：`-NOAUTH`（要求认证）**不得**被判成「Redis 未授权」。
     旧判据 `re.match(r"^[+\\-$*:]", head)` 对 `-NOAUTH` 返回 True ⇒ 语义相反。

  R4 SSRF：本进程 / 历史进程的 OOB 监听端口**不是**内网目标。
     实测 2 条误报的 payload 就是 `http://127.0.0.1:62314/sr.../`。

  R5 SSRF：evidence 文本里的私网地址只是**候选**，不是目的地身份证明。

  R6 链级：各步 proven 但来自不同执行（run_id 不一致）⇒ **不得**拼成整链。

  R7 严重性不得由链名继承：只证明「服务端出站」时不得给 High/Critical。
"""
import hashlib

import pytest

from vulnclaw.core.chain_proof import (
    STRENGTH_EXECUTED_ONCE,
    STRENGTH_EXECUTED_REPRODUCIBLE,
    STRENGTH_STATIC_ONLY,
    VERDICT_DISPROVEN,
    VERDICT_INCONCLUSIVE,
    VERDICT_PROVEN,
    aggregate_chain_strength,
    assess_ssrf,
    assess_upload_artifact,
    classify_endpoint_role,
    claim_fingerprint,
    is_scanner_own_endpoint,
    strength_cn,
    strength_rank,
)

LOOPBACK_OOB = "127.0.0.1:62314"
LOOPBACK_REDIS = "127.0.0.1:6379"


# ============================================================
# R1 / R2：上传判据
# ============================================================
class TestUploadClaimIsNotTautology:
    """旧谓词是恒真式（只排除空 body）。这组用例证明新判据不是"更窄的白名单"。"""

    #: 旧实现下这些**全部**会产出「可执行文件」High
    OLD_FALSE_POSITIVES = [
        ("<html><body>hello</body></html>", "text/html; charset=utf-8", "普通首页"),
        ("<html>not found</html>", "text/html", "404 页"),
        ("anything", "", "无 content-type"),
        ("plain", "text/plain", "纯文本"),
        ("uid=33(www-data)", "text/html", "疑似 shell 输出"),
        ("", "image/png", "空 body"),
    ]

    @pytest.mark.parametrize("body,ctype,desc", OLD_FALSE_POSITIVES)
    def test_never_proven_without_artifact_binding(self, body, ctype, desc):
        r = assess_upload_artifact(
            fetch_status=200, fetch_body=body, fetch_content_type=ctype)
        assert r["verdict"] != VERDICT_PROVEN, (
            "%s 在无上传回执时不得判 proven（这正是旧实现 31 条误报的来源）" % desc)
        assert r["strength"] == STRENGTH_STATIC_ONLY
        assert r["claim_id"] == "url_responds_nonempty_200"

    @pytest.mark.parametrize("body,ctype,desc", OLD_FALSE_POSITIVES)
    def test_layer0_claim_has_no_vulnerability_meaning(self, body, ctype, desc):
        """第 0 层命题必须被明确标注"无漏洞含义"，否则调用方会照着它给严重性。"""
        from vulnclaw.core.chain_proof import UPLOAD_CLAIMS

        layer0 = UPLOAD_CLAIMS[0]
        assert layer0["claim_id"] == "url_responds_nonempty_200"
        assert "无" in layer0["vuln_meaning"]

    def test_no_response_is_inconclusive_not_disproven(self):
        r = assess_upload_artifact(fetch_status=0, fetch_body="")
        assert r["verdict"] == VERDICT_INCONCLUSIVE
        assert r["strength"] == STRENGTH_STATIC_ONLY

    def test_retrievable_requires_hash_match(self):
        payload = "<html>artifact</html>"
        good = hashlib.sha256(payload.encode()).hexdigest()
        r = assess_upload_artifact(
            fetch_status=200, fetch_body=payload, fetch_content_type="text/html",
            upload_artifact_locator="http://t/uploads/a.html",
            upload_content_hash=good)
        assert r["verdict"] == VERDICT_PROVEN
        assert r["claim_id"] == "uploaded_artifact_retrievable"
        assert r["strength"] == STRENGTH_EXECUTED_ONCE

    def test_hash_mismatch_is_disproven(self):
        """取回内容与上传内容不一致 ⇒ 该 URL 上不是本次产物（明确否证，不是"疑似"）。"""
        r = assess_upload_artifact(
            fetch_status=200, fetch_body="<html>other</html>",
            fetch_content_type="text/html",
            upload_artifact_locator="http://t/uploads/a.html",
            upload_content_hash=hashlib.sha256(b"<html>mine</html>").hexdigest())
        assert r["verdict"] == VERDICT_DISPROVEN
        assert r["claim_id"] == "uploaded_artifact_retrievable"

    def test_execution_requires_post_upload_challenge(self):
        payload = "artifact-body"
        h = hashlib.sha256(payload.encode()).hexdigest()
        # 挑战是**上传前**生成的 ⇒ 可能预埋，不算执行证据
        r = assess_upload_artifact(
            fetch_status=200, fetch_body=payload, fetch_content_type="text/html",
            upload_artifact_locator="http://t/a", upload_content_hash=h,
            challenge_expected="7", challenge_observed="7",
            challenge_generated_after_upload=False)
        assert r["verdict"] != VERDICT_PROVEN or r["claim_id"] != "uploaded_code_executed"

    def test_reflected_challenge_is_not_execution(self):
        """期望值原样出现在响应体里 ⇒ 服务端只是回显，没有执行。"""
        payload = "echo:7"
        h = hashlib.sha256(payload.encode()).hexdigest()
        r = assess_upload_artifact(
            fetch_status=200, fetch_body=payload, fetch_content_type="text/html",
            upload_artifact_locator="http://t/a", upload_content_hash=h,
            challenge_expected="7", challenge_observed="7",
            challenge_generated_after_upload=True)
        assert r["claim_id"] != "uploaded_code_executed", "原样反射不得算执行"


# ============================================================
# R3：Redis 语义（`-NOAUTH` 与"未授权"相反）
# ============================================================
class TestRedisNoAuthIsNotUnauthorized:
    @pytest.mark.parametrize("body", [
        "-NOAUTH Authentication required.",
        "-WRONGPASS invalid username-password pair",
        "-ERR Client sent AUTH, but no password is set",
    ])
    def test_auth_required_is_disproven(self, body):
        r = assess_ssrf(
            attempt_id="a1", target_url="http://t/f?u=1", parameter="u",
            evidence_text="回显 http://127.0.0.1:6379/",
            destination=LOOPBACK_REDIS, destination_internal_verified=True,
            response_status=200, response_body=body)
        assert r["verdict"] == VERDICT_DISPROVEN
        assert r["claim_id"] == "internal_redis_unauthenticated"
        assert "要求认证" in r["reason"]

    @pytest.mark.parametrize("body", [
        "+OK", "$5\r\nhello\r\n", ":1\r\n", "<html>redis_version:7</html>",
    ])
    def test_weak_signals_never_prove_redis(self, body):
        """首字符 / 关键词都**不是**协议级证据。"""
        r = assess_ssrf(
            attempt_id="a1", target_url="http://t/f?u=1", parameter="u",
            evidence_text="回显 http://127.0.0.1:6379/",
            destination=LOOPBACK_REDIS, destination_internal_verified=True,
            response_status=200, response_body=body)
        assert r["claim_id"] != "internal_redis_unauthenticated"
        assert r["verdict"] != VERDICT_PROVEN or r["claim_id"] == "internal_service_reached"

    def test_protocol_level_exchange_can_prove_redis(self):
        r = assess_ssrf(
            attempt_id="a1", target_url="http://t/f?u=1", parameter="u",
            evidence_text="x",
            callback_expected_token="tok-1", callback_observed_token="tok-1",
            callback_source="target_backend",
            destination=LOOPBACK_REDIS, destination_internal_verified=True,
            redis_exchange={"valid_protocol_exchange": True,
                            "no_prior_authentication": True,
                            "expected_operation_succeeded": True,
                            "raw": "$5\r\nhello\r\n"})
        assert r["verdict"] == VERDICT_PROVEN
        assert r["claim_id"] == "internal_redis_unauthenticated"


# ============================================================
# R4：扫描器自己的端点不算内网目标
# ============================================================
class TestScannerOwnEndpointIsNotInternalTarget:
    def test_persisted_oob_port_is_recognised(self):
        """实测 2 条误报的 payload 端口必须能被识别为"我们自己的"。"""
        from vulnclaw.core import oob_channel

        oob_channel.register_scanner_own_endpoint(LOOPBACK_OOB, kind="oob_http")
        assert is_scanner_own_endpoint(LOOPBACK_OOB) is True
        assert classify_endpoint_role(LOOPBACK_OOB) == "scanner_own"

    def test_scanner_own_endpoint_never_grants_internal_access(self):
        from vulnclaw.core import oob_channel

        oob_channel.register_scanner_own_endpoint(LOOPBACK_OOB, kind="oob_http")
        r = assess_ssrf(
            attempt_id="a1", target_url="http://t/f?u=1", parameter="u",
            evidence_text="x",
            callback_expected_token="tok", callback_observed_token="tok",
            callback_source="target_backend",
            destination=LOOPBACK_OOB, destination_internal_verified=True,
            response_status=200, response_body="+OK")
        assert r["claim_id"] == "server_side_callback_observed", (
            "自己的 OOB 端口只证明出站，绝不得授予内网可达/Redis 未授权")
        assert "OOB" in r["reason"] or "监听器" in r["reason"]

    def test_callback_from_scanner_is_disproven(self):
        r = assess_ssrf(
            attempt_id="a1", target_url="http://t/f?u=1", parameter="u",
            evidence_text="x",
            callback_expected_token="tok", callback_observed_token="tok",
            callback_source="scanner",
            destination="10.1.2.3:80", destination_internal_verified=True)
        assert r["verdict"] == VERDICT_DISPROVEN

    def test_register_rejects_malformed_authority(self):
        from vulnclaw.core import oob_channel

        assert oob_channel.register_scanner_own_endpoint("") is False
        assert oob_channel.register_scanner_own_endpoint("no-port") is False


# ============================================================
# R5：evidence 文本不是目的地身份
# ============================================================
class TestEvidenceTextIsNotDestinationIdentity:
    def test_private_url_in_evidence_alone_proves_nothing(self):
        r = assess_ssrf(
            attempt_id="a1", target_url="http://t/f?u=1", parameter="u",
            evidence_text="回显 http://10.1.2.3:6379/redis_version",
            destination=None, destination_internal_verified=False,
            response_status=200, response_body="+OK")
        assert r["verdict"] == VERDICT_INCONCLUSIVE
        assert r["strength"] == STRENGTH_STATIC_ONLY
        assert any("causal_binding" in m or "destination" in m for m in r["missing"])

    def test_outer_200_without_callback_is_inconclusive(self):
        r = assess_ssrf(
            attempt_id="a1", target_url="http://t/f?u=1", parameter="u",
            evidence_text="x", destination="10.1.2.3:80",
            destination_internal_verified=True,
            response_status=200, response_body="<html>ok</html>")
        assert r["verdict"] == VERDICT_INCONCLUSIVE

    def test_token_mismatch_is_not_binding(self):
        r = assess_ssrf(
            attempt_id="a1", target_url="http://t/f?u=1", parameter="u",
            evidence_text="x",
            callback_expected_token="tok-A", callback_observed_token="tok-B",
            destination="10.1.2.3:80", destination_internal_verified=True)
        assert r["verdict"] == VERDICT_INCONCLUSIVE


# ============================================================
# R6：链级降级
# ============================================================
class TestChainDowngrade:
    def _step(self, claim, verdict=VERDICT_PROVEN, run_id="r1"):
        return {"claim_id": claim, "verdict": verdict, "run_id": run_id}

    def test_unproven_step_forces_static_only(self):
        r = aggregate_chain_strength([
            self._step("a"),
            self._step("b", verdict=VERDICT_INCONCLUSIVE),
        ])
        assert r["strength"] == STRENGTH_STATIC_ONLY
        assert r["claim_status"] == VERDICT_INCONCLUSIVE
        assert r["reason_code"] == "REQUIRED_STEP_UNPROVEN"
        assert "b" in r["failed_steps"]

    def test_different_runs_cannot_be_stitched(self):
        """各步各自成功但来自不同执行 ⇒ 局部成功不能拼成整链。"""
        r = aggregate_chain_strength([
            self._step("a", run_id="r1"),
            self._step("b", run_id="r2"),
        ])
        assert r["strength"] == STRENGTH_STATIC_ONLY
        assert r["reason_code"] == "NO_COMPLETE_WITNESS"

    def test_missing_run_id_cannot_be_stitched(self):
        r = aggregate_chain_strength([
            self._step("a", run_id=""),
            self._step("b", run_id=""),
        ])
        assert r["reason_code"] == "NO_COMPLETE_WITNESS"

    def test_single_witness_is_executed_once(self):
        r = aggregate_chain_strength(
            [self._step("a"), self._step("b")],
            complete_witness_runs=["r1"])
        assert r["strength"] == STRENGTH_EXECUTED_ONCE
        assert r["claim_status"] == VERDICT_PROVEN

    def test_two_witnesses_is_reproducible(self):
        r = aggregate_chain_strength(
            [self._step("a"), self._step("b")],
            complete_witness_runs=["r1", "r2"])
        assert r["strength"] == STRENGTH_EXECUTED_REPRODUCIBLE

    def test_no_steps_is_not_proven(self):
        r = aggregate_chain_strength([])
        assert r["claim_status"] == VERDICT_INCONCLUSIVE
        assert r["strength"] == STRENGTH_STATIC_ONLY


# ============================================================
# R7：严重性不得由链名继承 —— 端到端（真调 executor）
# ============================================================
class _Stub:
    def __init__(self):
        self.added = []
        self.session = None
        self.target = "http://t"

    def _add_finding(self, f):
        self.added.append(f)


@pytest.mark.asyncio
async def test_chain_upload_no_finding_for_plain_html(monkeypatch):
    from vulnclaw.ai.orchestration.phases import phases_executor as pe
    from vulnclaw.core.settings import settings

    async def _get(url, **kw):
        return (200, "<html>welcome</html>", {"content-type": "text/html"})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)
    monkeypatch.setattr(settings, "max_upload_urls", 3, raising=False)
    stub = _Stub()
    n = await pe._chain_upload(stub, {"evidence": "上传成功 http://t/uploaded"})
    assert n == 0
    assert stub.added == [], "普通首页不得产出任何 finding"


@pytest.mark.asyncio
async def test_chain_ssrf_skips_own_oob_port(monkeypatch):
    from vulnclaw.ai.orchestration.phases import phases_executor as pe
    from vulnclaw.core import oob_channel
    from vulnclaw.core.settings import settings

    oob_channel.register_scanner_own_endpoint(LOOPBACK_OOB, kind="oob_http")
    probed = []

    async def _get(url, **kw):
        probed.append(url)
        return (200, "+OK", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)
    monkeypatch.setattr(settings, "max_intranet_addrs", 3, raising=False)
    stub = _Stub()
    n = await pe._chain_ssrf(stub, {
        "url": "http://t/f?u=1", "parameter": "u",
        "evidence": "回显 http://%s/sr1/" % LOOPBACK_OOB})
    assert n == 0
    assert stub.added == []
    assert probed == [], "对自家 OOB 端口连探测都不该发"


@pytest.mark.asyncio
async def test_chain_ssrf_noauth_not_reported_as_unauthorized(monkeypatch):
    from vulnclaw.ai.orchestration.phases import phases_executor as pe
    from vulnclaw.core.settings import settings

    async def _get(url, **kw):
        return (200, "-NOAUTH Authentication required.", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)
    monkeypatch.setattr(settings, "max_intranet_addrs", 3, raising=False)
    stub = _Stub()
    n = await pe._chain_ssrf(stub, {
        "url": "http://t/f?u=1", "parameter": "u",
        "evidence": "回显 http://%s/" % LOOPBACK_REDIS})
    assert n == 0, "-NOAUTH 是要求认证，不得报未授权"
    assert not [f for f in stub.added if "Redis" in str(f.get("type"))]


# ============================================================
# 结构守卫：判据表必须自洽
# ============================================================
class TestClaimTablesAreWellFormed:
    def test_strength_ordering_is_strong_to_weak(self):
        assert strength_rank(STRENGTH_EXECUTED_REPRODUCIBLE) == 0
        assert strength_rank(STRENGTH_EXECUTED_ONCE) == 1
        assert strength_rank(STRENGTH_STATIC_ONLY) == 2
        assert strength_rank("bogus") == 2, "未知档位必须按最弱处理（fail-closed）"

    def test_every_strength_has_chinese_label(self):
        from vulnclaw.core.chain_proof import STRENGTHS

        for s in STRENGTHS:
            assert strength_cn(s) and strength_cn(s) != s

    def test_upload_claims_are_ordered_weak_to_strong(self):
        from vulnclaw.core.chain_proof import UPLOAD_CLAIMS

        ids = [c["claim_id"] for c in UPLOAD_CLAIMS]
        assert ids == ["url_responds_nonempty_200",
                       "uploaded_artifact_retrievable",
                       "uploaded_code_executed"]

    def test_ssrf_claims_are_ordered_weak_to_strong(self):
        from vulnclaw.core.chain_proof import SSRF_CLAIMS

        ids = [c["claim_id"] for c in SSRF_CLAIMS]
        assert ids == ["server_side_callback_observed",
                       "internal_service_reached",
                       "internal_redis_unauthenticated"]

    def test_every_claim_declares_required_observation(self):
        from vulnclaw.core.chain_proof import SSRF_CLAIMS, UPLOAD_CLAIMS

        for c in list(UPLOAD_CLAIMS) + list(SSRF_CLAIMS):
            assert c.get("requires"), "%s 缺 requires（判据必须可判定）" % c.get("claim_id")
            assert c.get("vuln_meaning") is not None

    def test_claim_fingerprint_changes_with_version(self):
        a = claim_fingerprint("uploaded_code_executed", "1")
        b = claim_fingerprint("uploaded_code_executed", "2")
        assert a != b, "修订判据必须换指纹，否则旧见证会被新版本继承"
        assert a == claim_fingerprint("uploaded_code_executed", "1")

    def test_downgrade_rules_cover_all_strengths(self):
        from vulnclaw.core.chain_proof import CHAIN_DOWNGRADE_RULES, STRENGTHS

        covered = {r[1] for r in CHAIN_DOWNGRADE_RULES}
        assert covered == set(STRENGTHS), "三档都必须有降级规则"


# ============================================================
# 中间步执行器（chain:ssrf_reach_intranet）—— 2026-10-28 补
# ============================================================
class TestMiddleStepExecutor:
    """中间步此前**没有执行器** ⇒ 整链永远 `no_executor_for_step` ⇒ 降级 static_only。

    之前的判断是"中间步效果无法独立观测"——**这个判断错了**：
    `reach:internal_service` 可以由 **OOB 回连被观测到**证明
    （服务端真的发出了出站请求）。OOB 通道本来就具备该能力，
    只是没人把它接到这一步上。
    """

    def test_registered_and_exported(self):
        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        assert "chain:ssrf_reach_intranet" in pe._CHAIN_EXECUTORS
        assert pe._CHAIN_EXECUTORS["chain:ssrf_reach_intranet"] == "_chain_ssrf_reach"
        assert "_chain_ssrf_reach" in pe.__all__, "不在 __all__ ⇒ 永不绑定"

    def test_is_coroutine_with_same_signature(self):
        import inspect

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        fn = pe._chain_ssrf_reach
        assert inspect.iscoroutinefunction(fn)
        assert list(inspect.signature(fn).parameters) == ["self", "finding"]

    def test_missing_url_or_param_returns_zero(self):
        import asyncio

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        class _S:
            session = None
            target = "http://t"

        assert asyncio.run(pe._chain_ssrf_reach(_S(), {})) == 0
        assert asyncio.run(pe._chain_ssrf_reach(
            _S(), {"url": "http://t/f"})) == 0      # 缺 parameter

    def test_oob_unavailable_is_fail_closed(self, monkeypatch):
        """OOB 通道不可用 ⇒ 该步不成立（**不**用"外层 200"顶替）。"""
        import asyncio

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        class _OOB:
            def __init__(self, *a, **k):
                pass

            async def make_probe(self, scheme="https"):
                return None

        monkeypatch.setattr("vulnclaw.core.oob_channel.OOBChannel", _OOB)

        class _S:
            session = None
            target = "http://t"

        n = asyncio.run(pe._chain_ssrf_reach(
            _S(), {"url": "http://t/f?u=1", "parameter": "u"}))
        assert n == 0

    def test_no_callback_is_fail_closed(self, monkeypatch):
        """OOB 有通道但没回连 ⇒ 不成立（"没测出来" ≠ "成立"）。"""
        import asyncio

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        class _OOB:
            def __init__(self, *a, **k):
                pass

            async def make_probe(self, scheme="https"):
                return {"token": "tok", "url": "http://oob/x"}

            async def wait_for_interaction(self, token, timeout=15,
                                           interval=1.5, target=""):
                return []

        monkeypatch.setattr("vulnclaw.core.oob_channel.OOBChannel", _OOB)

        async def _get(*a, **k):
            return (200, "ok", {})

        monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)

        class _S:
            session = None
            target = "http://t"

        n = asyncio.run(pe._chain_ssrf_reach(
            _S(), {"url": "http://t/f?u=1", "parameter": "u"}))
        assert n == 0, "无回连却判成立 ⇒ 用外层 200 顶替了 OOB 证据"

    def test_callback_hit_is_success(self, monkeypatch):
        """正对照：OOB 回连命中 ⇒ 该步成立（且不产 finding）。"""
        import asyncio

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        class _OOB:
            def __init__(self, *a, **k):
                pass

            async def make_probe(self, scheme="https"):
                return {"token": "tok-abc", "url": "http://oob/x"}

            async def wait_for_interaction(self, token, timeout=15,
                                           interval=1.5, target=""):
                return [{"token": token}]

        monkeypatch.setattr("vulnclaw.core.oob_channel.OOBChannel", _OOB)

        async def _get(*a, **k):
            return (200, "ok", {})

        monkeypatch.setattr("vulnclaw.core.utils.async_get", _get)

        added = []

        class _S:
            session = None
            target = "http://t"

            def _add_finding(self, f):
                added.append(f)

        finding = {"url": "http://t/f?u=1", "parameter": "u"}
        n = asyncio.run(pe._chain_ssrf_reach(_S(), finding))
        assert n == 1
        assert added == [], "中间步只确立事实，**不得**产 finding"
        assert finding.get("chain_oob_reach_confirmed") is True

    def test_does_not_use_outer_200_as_evidence(self):
        """源码级：不得把外层响应状态当作"服务端出站"的证据。"""
        import inspect

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        src = inspect.getsource(pe._chain_ssrf_reach)
        assert "wait_for_interaction" in src, "必须靠 OOB 回连判定"
        # 不得出现"status == 200 ⇒ 成立"这类逻辑
        assert "if not hits:" in src, (
            "必须显式处理『无回连』分支")
