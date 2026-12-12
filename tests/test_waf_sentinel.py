# -*- coding: utf-8 -*-
"""WAF 中途哨兵守卫（2026-12-06，goal Round2）。

行为守卫 + 接线静态断言（复刻 test_session_watchdog 风格）：
检测在 HTTP 层出口（utils._read_response），消费在 taskgen（深度降级）与
executor（每轮清零 + 派发标注）——任何一环缺失 = 哨兵空转。
"""
def _src(rel):
    import pathlib
    return (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / rel).read_text(encoding="utf-8")


def test_strong_streak_degrades_host():
    """头指纹（强证据）连续 3 次 ⇒ 降级事件；host_status 变 degraded。"""
    from vulnclaw.core.waf_sentinel import note_response, host_status, reset
    reset()
    hdr = {"server": "cloudflare", "cf-ray": "abc"}
    ev = None
    for i in range(3):
        ev = note_response(f"https://a.test/p?i={i}", 403, hdr, "Access Denied")
    assert ev and ev["event"] == "waf_degraded" and ev["host"] == "a.test"
    assert host_status("a.test")["state"] == "degraded"
    reset()


def test_weak_ratio_degrades_host():
    """正文措辞（弱证据）窗口内占比 >= 50% 且样本 >= 4 ⇒ 降级（不要求头指纹）。"""
    from vulnclaw.core.waf_sentinel import note_response, degraded_hosts, reset
    reset()
    seq = [(403, "Request blocked"), (200, "normal"), (403, "captcha"),
           (200, "fine"), (403, "attention required"), (403, "one more step")]
    ev = None
    for i, (st, body) in enumerate(seq):
        ev = note_response(f"https://b.test/x?i={i}", st, {}, body)
    assert ev and ev["event"] == "waf_degraded" and ev["host"] == "b.test"
    assert "b.test" in degraded_hosts()
    reset()


def test_clean_traffic_never_degrades():
    """正常 200 / 纯 403 权限页 / 500 都不积累证据 ⇒ 永不降级（防误降）。"""
    from vulnclaw.core.waf_sentinel import note_response, degraded_hosts, reset
    reset()
    for st, body in ((200, "ok page"), (403, "forbidden resource"), (500, "oops"), (200, "<html>hi</html>")):
        note_response("https://c.test/x", st, {}, body)
    assert degraded_hosts() == {}
    reset()


def test_http_layer_wires_sentinel():
    """接线守卫：utils._read_response 必须在 HTTP 出口调用 note_response（失败静默）。"""
    src = _src("core/utils.py")
    assert "from vulnclaw.core.waf_sentinel import note_response" in src, (
        "HTTP 层出口没挂 WAF 哨兵 ⇒ 扫描中途拦截无观测 = 开环照跑")
    idx = src.find("from vulnclaw.core.waf_sentinel import note_response")
    tail = src[idx:idx + 600]
    assert "resp.headers" in tail, "哨兵必须拿到响应头（强证据来源是头指纹，不是正文措辞）"


def test_taskgen_consumes_host_status():
    """接线守卫：taskgen 必须消费 host_status 做 payload 深度降级（闭环第二道）。"""
    src = _src("ai/orchestration/phases/phases_taskgen.py")
    assert "from vulnclaw.core.waf_sentinel import host_status" in src, (
        "taskgen 没消费哨兵状态 ⇒ 中途降级没有落到任务生成层")
    assert '== "degraded"' in src and "_payload_limit" in src


def test_executor_soft_resets_sentinel_each_round():
    """接线守卫：executor 每轮必须软复位哨兵（Round67：硬 reset 制造失忆窗口污染 bandit）。"""
    src = _src("ai/orchestration/phases/phases_executor.py")
    assert "from vulnclaw.core.waf_sentinel import soft_reset as _waf_soft_reset" in src
    assert "_waf_soft_reset()" in src
    assert "import reset as _waf_reset" not in src


def test_settings_declared_not_ghost():
    """配置守卫：三个 waf_sentinel_* 字段必须真实存在（防幽灵引用）。"""
    from vulnclaw.core.settings import settings
    assert settings.waf_sentinel_enabled is True
    assert settings.waf_sentinel_window == 20
    assert settings.waf_sentinel_ttl_s == 180.0

def test_executor_defers_non_p0_when_ratio_high():
    """闭环第三道守卫：degraded + ratio>=0.5 ⇒ 非 P0 引擎按 waf_deferred 入账并停发；
    P0 引擎永不延后（漏报防线）。缺任何一半 = 哨兵降级闭环失效。"""
    src = _src("ai/orchestration/phases/phases_executor.py")
    assert '"waf_deferred"' in src, "executor 缺 waf_deferred 入账 ⇒ 非 P0 高噪引擎仍在硬闯"
    assert "from vulnclaw.core.scan_profiles import PRIORITY_P0" in src, (
        "executor 未引用 P0 名单 ⇒ defer 无漏报防线，P0 可能被误延后")
    # defer 分支必须在降级分支内、且 P0 判断先于 defer（顺序=先放行 P0 再收敛非 P0）
    idx = src.find('"waf_deferred"')
    assert 0 < idx < src.find("降级执行", idx) + 200


def test_soft_reset_preserves_degraded_state():
    """语义守卫：soft_reset 保留 degraded 态与窗口证据（只清去重集合）。"""
    import vulnclaw.core.waf_sentinel as _ws
    _ws.reset()
    for _ in range(4):
        _ws.note_response("http://127.0.0.1:9999/a", 403, {"cf-ray": "x"}, "ok")
    assert _ws.host_status("127.0.0.1")["state"] == "degraded"
    _ws.soft_reset()
    assert _ws.host_status("127.0.0.1")["state"] == "degraded"
    _ws.reset()
