# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# tests/test_param_context.py
"""
ASTRA 第③阶段 [astra③-1] 参数权限上下文数据层 —— 单测。

覆盖：
- ParamStatus 五分档单调性（upgrade 只升不降）；
- 响应自述最多 observed（不能自动证明参数存在/可控）；
- 计分器只按"新增且验证有效"计分（accepted/impacting 才计 1 分/条）；
- 生成 10 候选 0 有效 ⇒ score=0（不能按生成候选数计分）；
- 三类负例（200 错误页 / 公开共享资源 / 缓存公共壳）is_negative_case 均 True；
- 正常成功响应 is_negative_case 为 False；
- ParamContext.to_dict / from_dict 往返一致性。
"""

import pytest

from vulnclaw.ai.orchestration.param_context import (
    ERROR_PAGE_PATTERNS,
    PUBLIC_RESOURCE_PATTERNS,
    SHARED_CACHE_MARKERS,
    ParamContext,
    ParamStatus,
    STATUS_ORDER,
    is_negative_case,
    score_discovery,
    upgrade,
)


def _ctx(**overrides) -> ParamContext:
    base = dict(
        endpoint="/api/orders/{order_id}",
        method="GET",
        location="query",
        type_candidates=["int", "string"],
        identity_context={"role": "user_a"},
        resource_owner="user_b",
        business_state="order_paid",
        measured_status="response_time_differs_by_order_id",
        status="guessed",
        source="js_analysis",
    )
    base.update(overrides)
    return ParamContext(**base)


# ---------------------------------------------------------------------------
# 1) 五分档单调性：upgrade 只升不降
# ---------------------------------------------------------------------------


class TestParamStatusMonotonicity:
    def test_order_ranking_is_total(self):
        """五档排名严格递增，构成全序。"""
        ranks = [STATUS_ORDER[s.value] for s in ParamStatus]
        assert ranks == sorted(ranks)
        assert len(set(ranks)) == len(ranks)

    @pytest.mark.parametrize(
        ("current", "target", "expected"),
        [
            (None, "guessed", "guessed"),
            (None, "impacting", "impacting"),
            ("guessed", "observed", "observed"),
            ("guessed", "sent", "sent"),
            ("observed", "accepted", "accepted"),
            ("accepted", "impacting", "impacting"),
        ],
    )
    def test_upgrade_moves_up(self, current, target, expected):
        assert upgrade(current, target).value == expected

    @pytest.mark.parametrize(
        ("current", "target"),
        [
            ("observed", "guessed"),
            ("sent", "observed"),
            ("accepted", "sent"),
            ("impacting", "accepted"),
            ("impacting", "guessed"),
            ("accepted", "accepted"),
            ("guessed", "guessed"),
        ],
    )
    def test_upgrade_never_downgrades(self, current, target):
        """弱档位尝试覆盖强档位 ⇒ 维持强档位（只升不降）。"""
        assert upgrade(current, target).value == current

    def test_upgrade_accepts_enum_inputs(self):
        assert upgrade(ParamStatus.GUESSED, ParamStatus.IMPACTING) is ParamStatus.IMPACTING
        assert upgrade(ParamStatus.IMPACTING, ParamStatus.GUESSED) is ParamStatus.IMPACTING

    def test_unknown_status_is_valueerror(self):
        """未知状态串必须显式报错，静默夹住会伪造证据强度。"""
        with pytest.raises(ValueError):
            upgrade("guessed", "banana")
        with pytest.raises(ValueError):
            upgrade("banana", "guessed")

    def test_promote_to_single_direction(self):
        """promote_to 就地升级且不可逆：先 accepted 再喂 guessed 仍是 accepted。"""
        ctx = _ctx(status="guessed")
        assert ctx.promote_to("observed") is ParamStatus.OBSERVED
        assert ctx.promote_to("accepted") is ParamStatus.ACCEPTED
        assert ctx.promote_to("guessed") is ParamStatus.ACCEPTED
        assert ctx.promote_to("impacting") is ParamStatus.IMPACTING
        assert ctx.promote_to("sent") is ParamStatus.IMPACTING
        assert ctx.status == "impacting"


# ---------------------------------------------------------------------------
# 2) 响应自述最多 observed
# ---------------------------------------------------------------------------


class TestResponseEchoCappedAtObserved:
    def test_response_echo_is_observed_not_accepted(self):
        """页面/JS/接口描述出现参数名 ⇒ observed；它只是候选来源，
        不能自动证明参数存在或可控（ASTRA ③ 原文口径）。"""
        ctx = _ctx(status="guessed", source="response_echo")
        ctx.promote_to(ParamStatus.OBSERVED)
        assert ctx._norm_status() is ParamStatus.OBSERVED

    def test_echo_capped_even_if_promoted_further_inputs_arrive(self):
        """响应自述升级到 observed 后，若没有 sent/accepted/impacting 级
        证据输入，状态必须停在 observed。"""
        ctx = _ctx(status="guessed", source="response_echo")
        ctx.promote_to("observed")
        # 响应自述永远给不出 sent 以上的证据：不调用任何更高级 promote，
        # 状态保持 observed。
        assert ctx.status == "observed"

    def test_default_status_is_guessed(self):
        """新建 ParamContext 缺省 guessed（模型猜测档）。"""
        assert _ctx()._norm_status() is ParamStatus.GUESSED


# ---------------------------------------------------------------------------
# 3) 计分器：accepted / impacting 计分
# ---------------------------------------------------------------------------


class TestScoreDiscovery:
    def test_accepted_and_impacting_score_one_each(self):
        ctxs = [
            _ctx(endpoint="/a", method="GET", location="query", status="accepted"),
            _ctx(endpoint="/b", method="GET", location="query", status="impacting"),
        ]
        result = score_discovery(ctxs)
        assert result["score"] == 2
        assert len(result["effective"]) == 2
        assert result["candidates"] == 2

    def test_low_tiers_score_zero(self):
        """guessed / observed / sent 一律 0 分。"""
        ctxs = [
            _ctx(endpoint="/a", status="guessed"),
            _ctx(endpoint="/b", status="observed"),
            _ctx(endpoint="/c", status="sent"),
        ]
        assert score_discovery(ctxs)["score"] == 0

    def test_ten_candidates_zero_effective_score_zero(self):
        """ASTRA ③ 原文口径：生成候选数不计分 —— 10 个候选全停在
        guessed/observed/sent ⇒ score=0。"""
        tiers = ["guessed", "observed", "sent"]
        ctxs = [
            _ctx(endpoint=f"/ep{i}", method="GET", location="query", status=tiers[i % 3])
            for i in range(10)
        ]
        result = score_discovery(ctxs)
        assert result["score"] == 0
        assert result["effective"] == []
        assert result["candidates"] == 10

    def test_duplicate_keys_not_double_counted(self):
        """同 key 重复出现只计一次（新增才计分）。"""
        c1 = _ctx(endpoint="/a", status="accepted")
        c2 = _ctx(endpoint="/a", status="accepted")
        result = score_discovery([c1, c2])
        assert result["score"] == 1
        assert result["candidates"] == 2

    def test_known_keys_excluded(self):
        """与既有清单重复 ⇒ 非"新增"，不计分。"""
        ctx = _ctx(endpoint="/known_ep", status="impacting")
        result = score_discovery([ctx], known=[ctx.key()])
        assert result["score"] == 0

    def test_mixed_batch_funnel_shape(self):
        """混合批次：分数只来自有效新增；candidates 是全量漏斗计数。"""
        ctxs = [
            _ctx(endpoint="/a", status="guessed"),
            _ctx(endpoint="/b", status="accepted"),
            _ctx(endpoint="/b", status="accepted"),  # 重复
            _ctx(endpoint="/c", status="impacting"),
            _ctx(endpoint="/d", status="sent"),
        ]
        result = score_discovery(ctxs, known=[_ctx(endpoint="/c").key()])
        assert result["score"] == 1
        assert result["effective"] == ["GET /b#query"]
        assert result["candidates"] == 5

    def test_status_string_backward_compat(self):
        """灰度兼容：直接传 status 字符串也能按同一口径计分。"""
        assert score_discovery(["accepted", "impacting", "guessed"])["score"] == 2
        assert score_discovery(["observed", "sent"])["score"] == 0

    def test_unknown_status_string_ignored(self):
        """未知状态串不伪造分数。"""
        assert score_discovery(["banana", "accepted"])["score"] == 1


# ---------------------------------------------------------------------------
# 4) 三类负例闸
# ---------------------------------------------------------------------------


class TestNegativeCaseGate:
    def test_error_page_200_is_negative(self):
        """负例一：200 状态码 + 错误页文本 ⇒ True。"""
        body = "<html><title>Access Denied</title></html>"
        assert is_negative_case(200, body, "http://target/admin") is True
        assert is_negative_case(200, "请先登录后再操作", "http://target/api/user") is True

    def test_error_page_with_status_0_or_none_is_negative(self):
        """状态未知（0/None）+ 错误页文本 ⇒ 同样不得确认。"""
        assert is_negative_case(None, "Permission denied", "") is True
        assert is_negative_case(0, "unauthorized", "") is True

    def test_public_shared_resource_is_negative(self):
        """负例二：公开共享资源 ⇒ True（与身份/归属无关）。"""
        assert is_negative_case(200, "public shared resource listing", "/public/") is True
        assert is_negative_case(200, "共享文件下载", "http://t/static/logo.png") is True

    def test_shared_cache_shell_is_negative(self):
        """负例三：缓存公共壳 ⇒ True（响应与请求参数无关）。"""
        assert is_negative_case(200, "", "X-Cache: hit") is True
        assert is_negative_case(200, "cached response for all users", "") is True

    def test_normal_success_response_is_not_negative(self):
        """正常成功响应 ⇒ False（可进入确认流程）。"""
        body = '{"order_id": 42, "owner": "user_b", "total": 199.00}'
        assert is_negative_case(200, body, "http://target/api/orders/42") is False
        assert is_negative_case(200, "OK", "http://target/api/ping?debug=1") is False

    def test_clear_4xx_error_page_not_flagged_by_error_page_kind(self):
        """明确 4xx 本身就不该进确认流程；错误页模式不为它刷存在感，
        也不把它误判成"负例"以外的语义（由执行层负责状态码裁决）。"""
        # 403 + 错误页文本：error_page 类不触发（非 2xx/未知），
        # 文本也不含公开资源/缓存标记 ⇒ False
        assert is_negative_case(403, "403 Forbidden", "") is False

    def test_pattern_lists_are_module_level_and_extensible(self):
        """模式列表是模块级常量，可扩展（调用方可 append 新模式后重建匹配）。"""
        assert isinstance(ERROR_PAGE_PATTERNS, list)
        assert isinstance(PUBLIC_RESOURCE_PATTERNS, list)
        assert isinstance(SHARED_CACHE_MARKERS, list)
        for marker in ("denied", "public", "cache"):
            blob = " ".join(ERROR_PAGE_PATTERNS + PUBLIC_RESOURCE_PATTERNS + SHARED_CACHE_MARKERS)
            assert marker.lower() in blob.lower()


# ---------------------------------------------------------------------------
# 5) ParamContext 序列化往返
# ---------------------------------------------------------------------------


class TestParamContextRoundTrip:
    def test_to_dict_from_dict_roundtrip(self):
        ctx = _ctx(status="impacting")
        data = ctx.to_dict()
        assert data["status"] == "impacting"
        assert data["endpoint"] == "/api/orders/{order_id}"
        assert data["type_candidates"] == ["int", "string"]
        assert data["identity_context"] == {"role": "user_a"}

        rebuilt = ParamContext.from_dict(data)
        assert rebuilt == ctx
        assert rebuilt.to_dict() == data

    def test_from_dict_ignores_unknown_keys(self):
        """未知键忽略（向前兼容，接线层加字段不炸旧数据）。"""
        data = _ctx().to_dict()
        data["future_field"] = "whatever"
        rebuilt = ParamContext.from_dict(data)
        assert not hasattr(rebuilt, "future_field")

    def test_from_dict_status_enum_input(self):
        """status 传枚举也收（容错归一为 str）。"""
        ctx = ParamContext.from_dict({"endpoint": "/e", "method": "POST", "location": "body_json",
                                      "status": ParamStatus.SENT})
        assert ctx.status == "sent"

    def test_key_shape(self):
        assert _ctx(endpoint="/a", method="get").key() == "GET /a#query"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
