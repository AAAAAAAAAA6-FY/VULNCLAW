# -*- coding: utf-8 -*-
"""会话过期看门狗测试。

施工⑦（2026-12-09 R151 复盘）语义收紧：公开登录页（200 + 密码表单）不再
构成过期证据——无鉴权目标的登录页是正常形态（local_lab 实证：/login 200
+ 表单把 weak_credential 探测记成过期证据，130 个任务被饿死）。200 路径
必须携带「过期语义」文案；401/403+特征路径不变。
"""
def test_watchdog_public_login_page_never_triggers():
    """公开登录页（200+表单，无过期文案）反复出现也不该触发（施工⑦ 回归）。"""
    from vulnclaw.core.session_watchdog import note_response, expired_hosts, reset
    reset()
    login = '<html><body><form><input type="password" name="password"></form></body></html>'
    for i in range(5):
        note_response(f'https://t.example.com/item?id={i}', 200, login)
    assert expired_hosts() == {}, '公开登录页是正常形态，不得武装看门狗'


def test_watchdog_expiry_copy_200_triggers():
    """200 + 过期语义文案（会话过期/登录已过期）⇒ 达阈值触发。"""
    from vulnclaw.core.session_watchdog import note_response, reset
    reset()
    body = '<html>登录已过期，请重新登录</html>'
    assert note_response('https://t.example.com/a', 200, body) is None
    ev = note_response('https://t.example.com/b', 200, body)
    assert ev and ev['event'] == 'session_expired'


def test_watchdog_flags_repeated_login_pages():
    """401+登录特征连续 2 次 ⇒ 过期事件（原语义保留在 401 路径）。"""
    from vulnclaw.core.session_watchdog import note_response, expired_hosts, reset
    reset()
    login = '<html><body>请登录 <input type="password"></body></html>'
    ev1 = note_response('https://t.example.com/item?id=1', 401, login)
    assert ev1 is None, '单次命中不该触发'
    note_response('https://t.example.com/item?id=2', 401, 'plain page')  # 正常页重置不了（按次数累计）
    ev2 = note_response('https://t.example.com/item?id=3', 401, login)
    assert ev2 and ev2['event'] == 'session_expired'
    assert ev2['host'] == 't.example.com'
    assert 't.example.com' in expired_hosts()


def test_watchdog_401_with_login_marker_triggers():
    """401 + 登录特征 ⇒ 单次即可疑，两次触发。"""
    from vulnclaw.core.session_watchdog import note_response, reset
    reset()
    body = '<html>please login</html>'
    assert note_response('https://a.example.com/x', 401, body) is None
    ev = note_response('https://a.example.com/y', 401, body)
    assert ev and ev['event'] == 'session_expired'


def test_watchdog_normal_pages_never_trigger():
    """正常 200/纯 403 权限页（无登录特征）/500 都不该触发。"""
    from vulnclaw.core.session_watchdog import note_response, expired_hosts, reset
    reset()
    for st, body in ((200, 'normal page'), (403, 'forbidden resource'), (500, 'oops'),
                     (200, '<html>ok</html>')):
        note_response('https://b.example.com/x', st, body)
    assert expired_hosts() == {}

def test_executor_gate_consumes_expired_hosts():
    """编排层守门：executor 里必须消费 expired_hosts（跳过 + 账本 reason=session_expired）。"""
    import pathlib
    src = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw"
           / "ai" / "orchestration" / "phases" / "phases_executor.py").read_text(encoding="utf-8")
    assert "from vulnclaw.core.session_watchdog import expired_hosts" in src, (
        "executor 没消费看门狗事件 ⇒ 会话过期后照样发请求 = 假疑似/假干净")
    assert '_ledger_skipped(task_id, task, "session_expired"' in src, (
        "跳过任务必须进账本（可见性），reason 字面量必须是 session_expired")
    assert "complete_task(task_id, success=True)" in src.split("session_expired")[-1][:1200], (
        "跳过的任务必须出队（success=True，不算引擎失败）")


def test_watchdog_threshold_is_two_not_one():
    """阈值必须是 2：单次 403 权限页误判会把整个 host 任务全跳掉（静默漏报）。"""
    from vulnclaw.core import session_watchdog
    assert session_watchdog._TRIGGER_THRESHOLD >= 2
def test_executor_resets_watchdog_each_round():
    """每轮扫描开始必须清零看门狗（跨轮复用会把上一轮的 host 判定带进来）。"""
    import pathlib
    src = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw"
           / "ai" / "orchestration" / "phases" / "phases_executor.py").read_text(encoding="utf-8")
    assert "from vulnclaw.core.session_watchdog import reset as _wd_reset" in src
    assert "_wd_reset()" in src
def test_report_renders_session_expired_tag():
    """账本 session_expired 事件必须渲染为 not_executed 标签（报告可见性）。"""
    from vulnclaw.core.report_generator import _SCHEDULE_NOT_EXECUTED_TAGS
    assert _SCHEDULE_NOT_EXECUTED_TAGS.get("session_expired") == "session_expired"

def test_idor_findings_carry_manual_review():
    """IDOR 裁决权降权：三个落库路径的 finding 都带 manual_review=True + 待人工验证。

    背景：IDOR 是身份上下文差分，黑盒无法证明"他人数据"——引擎只出证据，
    severity 保留 High（语义不变），降权信号走 engine_confidence/manual_review。
    """
    import inspect
    src = inspect.getsource(__import__(
        'vulnclaw.engines.auth_idor_engines', fromlist=['x']))
    assert src.count("'manual_review': True") >= 3, (
        f"IDOR 落库点未全部降权: manual_review 出现 {src.count(chr(39) + 'manual_review' + chr(39))} 次")
    assert "'待人工验证'" in src and "'疑似真实漏洞'" not in src, (
        "engine_confidence 必须是 待人工验证（旧字面量 疑似真实漏洞 已移除）")
def test_report_aggregates_session_expired_separately():
    """会话过期必须单列一项（不混进 skipped_other）——它意味着这些参数根本没测。"""
    from vulnclaw.core.report_generator import _SCHEDULE_NOT_EXECUTED_TAGS
    assert _SCHEDULE_NOT_EXECUTED_TAGS.get("session_expired") == "session_expired"
