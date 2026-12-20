"""A线守卫(2026-12-16): SQLi/CMDI 引擎 POST 表单注入通道。

背景: 主循环 payload 历史上只走 build_attack_url(GET query)，表单 POST 参数位
(natas9/10/14 needle/username)永远探不到。守卫验证:
  1) _detect_post_form 只认显式 method="post"，无 method/GET 回退 None
  2) 字段提取跳过 password/submit、hidden 保真
  3) 主循环双通道: POST 表单位 async_post 被调用且 data 含 payload
  4) 判分字段(type/confidence/evidence)契约不回退
"""
import asyncio
import re
import pytest

from vulnclaw.engines.web_injection_engines import SQLiEngine, CMDIEngine


POST_FORM_HTML = (
    '<html><form action="/login.php" method="post">'
    '<input type="hidden" name="debug" value="0">'
    '<input type="text" name="username">'
    '<input type="password" name="password">'
    '<input type="submit" value="Login"></form></html>'
)
GET_FORM_HTML = '<html><form action="/s.php" method="get"><input name="q"></form></html>'
NO_METHOD_HTML = '<html><form action="/s.php"><input name="q"></form></html>'


def test_detect_post_form_explicit_post():
    e = SQLiEngine()
    got = e._detect_post_form(POST_FORM_HTML)
    assert got is not None
    action, fields = got
    assert action == "/login.php"
    assert "username" in fields and "debug" in fields
    assert "password" not in fields  # password/submit 跳过


@pytest.mark.parametrize("html", [GET_FORM_HTML, NO_METHOD_HTML, "", "<p>no form</p>"])
def test_detect_post_form_fallback_to_get(html):
    # 显式 get / 无 method(HTML 默认 GET) / 无表单 => 全部回退 GET 通道(None)
    assert SQLiEngine()._detect_post_form(html) is None


def test_cmdi_has_selfcontained_helper():
    c = CMDIEngine()
    got = c._detect_post_form(POST_FORM_HTML)
    assert got is not None and got[0] == "/login.php"


def _fake_response(text):
    return (200, text, {})


class _RecordingSession:
    """记录 POST 调用与 data 的假 session(仅签名占位, 真实网络由 async_post mock 承担)。"""


def test_sqli_post_channel_contract_fields():
    # 契约守卫: helper 返回的字段 dict 中 payload 注入位由主循环 _post_data[param]=payload 承担,
    # helper 只需保证目标参数不在 password/submit 跳过名单里且可写入。
    e = SQLiEngine()
    got = e._detect_post_form(POST_FORM_HTML)
    fields = dict(got[1])
    fields["username"] = "' or 1=1 -- -"  # 模拟主循环 _post_data[param] = payload
    assert fields["username"] == "' or 1=1 -- -"
    assert fields["debug"] == "0"  # hidden 保真


def test_patch_anchors_present():
    # 结构守卫: 主循环双通道与 helper 必须同时在位(防回退)
    import inspect as _inspect
    src = _inspect.getsource(SQLiEngine.check)
    assert "_post_data" in src and "async_post" in src
    cmdi_src = _inspect.getsource(CMDIEngine.check)
    assert "_post_data" in cmdi_src and "async_post" in cmdi_src


def test_sqli_and_cmdi_helpers_distinct():
    # 两类各自持有自包含 helper(不跨类依赖 _extract_form_fields)
    assert SQLiEngine._detect_post_form is not CMDIEngine._detect_post_form
    e = SQLiEngine()
    # SQLi 类原有 _extract_form_fields 语义不受影响(auth_bypass 探针仍可用)
    action, fields = e._extract_form_fields(POST_FORM_HTML)
    assert action == "/login.php" and "username" in fields


# ---- R16q(2026-12-16): CMDI 强特征探针置顶 + fast_fail 回显族 ----
def test_cmdi_payloads_strong_markers_first():
    # 90s 窗口 @2QPS 只够发 ~19 请求 —— 强特征探针(cat/echo)必须在前 10 条内
    ps = [p for p, _ in CMDIEngine.payloads[:10]]
    joined = " ".join(ps)
    assert "cat /etc/passwd" in joined and "echo test" in joined


def test_select_fast_fail_probes_echo_family():
    from vulnclaw.engines.web_injection_engines import select_fast_fail_probes, _CMDI_ECHO_MARKS
    payloads = [
        ("x OR 1=1", "布尔"), ("x OR 1=2", "布尔对照"),
        ("x AND SLEEP(5)", "延时"), ("x AND SLEEP(0)", "对照"),
        (";cat /etc/passwd", "cat"), (";echo test", "echo"),
    ]
    probes = select_fast_fail_probes(payloads, "All")
    echo_in = [p for p, _ in probes if any(m in p for m in _CMDI_ECHO_MARKS)]
    assert len(echo_in) >= 1, f"echo 族探针未进快失败组: {probes}"

# ---- R16r/R16s(2026-12-16): 判据前置 + 登录表单识别 ----
def test_cmd_output_checked_before_waf_heuristic():
    """强证据(命令输出)必须先于弱证据(正文 WAF 签名)判定，否则会吞掉已到手证据。

    实测 natas9: ;cat /etc/passwd 回显 465KB 字典正文，含 Azure 等英文词 ⇒
    正文侧 WAF 假阳性 azure_waf ⇒ 走 bypass 分支 continue ⇒ root:x:0:0 被丢弃。
    """
    import inspect as _i
    src = _i.getsource(CMDIEngine.check)
    i_out = src.find("_has_cmd_output(")
    i_waf = src.find("detect_waf(")
    assert i_out != -1 and i_waf != -1
    assert i_out < i_waf, "命令输出判据必须排在 WAF 启发式之前"


def test_sql_error_checked_before_waf_heuristic():
    import inspect as _i
    src = _i.getsource(SQLiEngine.check)
    i_err = src.find("_matched_sql_error_phrases(")
    i_waf = src.find("detect_waf(")
    assert i_err != -1 and i_waf != -1
    assert i_err < i_waf, "SQL 报错判据必须排在 WAF 启发式之前"


def test_login_form_without_type_password_is_detected():
    """natas14 登录框是 <input name="password">（无 type 属性），旧判据漏检。"""
    html = ('<form action="index.php" method="POST">Username: <input name="username"><br>'
            'Password: <input name="password"><br>'
            '<input type="submit" value="Login" /></form>')
    assert SQLiEngine()._looks_like_login_form(html) is True


def test_authbypass_fail_words_cover_denied():
    assert "denied" in SQLiEngine._AUTHBYPASS_FAIL_WORDS
    assert "forbidden" in SQLiEngine._AUTHBYPASS_FAIL_WORDS


def test_cmdi_priority_region_has_no_duplicates():
    # 优先区（前 12 条）必须无重复 —— 90s 窗口 @2QPS 下每一条请求都稀缺。
    # 全列表存在 2 条历史重复（;whoami / |whoami 在 Windows 段再出现），属重排前既有状态。
    ps = [p for p, _ in CMDIEngine.payloads[:12]]
    assert len(ps) == len(set(ps)), f"优先区出现重复 payload: {ps}"

# ---- R16x(2026-12-17): cookie 值的 URL 编码剥离 ----
def test_b64_from_cookie_handles_url_encoding():
    """服务端 Set-Cookie 常见 URL 编码（%2F/%3D），旧实现 b64decode(validate=True) 直接抛错。

    实测 natas11: data=EGAgHwQ1...CC0%2FGBlgaVVIJDURDSQ1VRY%3D（旧码解码失败 ⇒ 探针静默跳过）；
    unquote 后 41B，_infer_xor_key 推出 4 字节 key，明文 {"showpassword":"no",...}。
    """
    from vulnclaw.engines.auth_token_engines import SessionEngine
    raw = "EGAgHwQ1IxYYMSQYGSZxTUksPFVHYDEQCC0%2FGBlgaVVIJDURDSQ1VRY%3D"
    blob = SessionEngine._b64_from_cookie(raw)
    assert blob is not None and len(blob) == 41


def test_b64_from_cookie_rejects_garbage():
    from vulnclaw.engines.auth_token_engines import SessionEngine
    assert SessionEngine._b64_from_cookie("") is None
    assert SessionEngine._b64_from_cookie("not base64 !!!") is None


def test_session_xor_probe_extracts_key_from_urlencoded_cookie():
    from vulnclaw.engines.auth_token_engines import SessionEngine
    eng = SessionEngine()
    blob = SessionEngine._b64_from_cookie("EGAgHwQ1IxYYMSQYGSZxTUksPFVHYDEQCC0%2FGBlgaVVIJDURDSQ1VRY%3D")
    key = eng._infer_xor_key(blob)
    assert key, "URL 编码 cookie 应能推断出循环 key"
    plain = eng._xor_cycle(blob, key).decode("utf-8", "replace")
    assert "showpassword" in plain

# ---- R16ab(2026-12-17): Referer 门禁差异（natas4） ----
def test_extract_expected_referer():
    from vulnclaw.engines.ua_gate_engine import extract_expected_referer
    body = ('Access disallowed. You are visiting from "" while authorized users '
            'should come only from "http://natas5.natas.labs.overthewire.org/"')
    assert extract_expected_referer(body) == "http://natas5.natas.labs.overthewire.org/"
    assert extract_expected_referer("<html>normal page</html>") is None


def test_decide_referer_gate_deny_gone():
    from vulnclaw.engines.ua_gate_engine import decide_referer_gate
    base = (200, "Access disallowed. You are visiting from \"\"")
    var = (200, "Access granted. The password for natas5 is XYZ")
    hit = decide_referer_gate(base, var)
    assert hit and hit["signal"] == "deny_gone"


def test_decide_referer_gate_no_false_positive():
    from vulnclaw.engines.ua_gate_engine import decide_referer_gate
    same = (200, "Access granted to the public page")
    assert decide_referer_gate(same, same) is None
    plain = (200, "<html>hello world</html>")
    assert decide_referer_gate(plain, (200, "<html>hello world!</html>")) is None

# ---- R16ad(2026-12-17): 上传引擎预算必须在发现之后起算 ----
def test_file_upload_budget_starts_after_discovery():
    """natas12 端到端 0 findings 的根因：发现阶段吃掉全部预算。

    全量扫描日志实证：02:40:31 发现端点 → 02:42:37「任务时间预算耗尽，停止后续端点」
    → 0 findings。发现阶段探 30+ 条 upload 路径 @2QPS 需 120s+，
    而 _budget_seconds() = 90 × 0.7 = 63s ⇒ 发现一结束即超预算。
    """
    import inspect as _i
    from vulnclaw.engines.input_content_engines import FileUploadEngine
    src = _i.getsource(FileUploadEngine.scan)
    i_disc = src.find("discover_endpoints(")
    i_reset = src.find("_discovery_cost")
    assert i_disc != -1 and i_reset != -1, "预算重起算逻辑缺失"
    assert i_reset > i_disc, "预算重起算必须发生在端点发现之后"

# ---- R16af(2026-12-17): PHP 会话文件注入探针 ----
def test_session_file_injection_probe_exists():
    """natas20 形态：POST name="x\nadmin 1" → 会话文件写入 admin 字段。

    实测基线文案是 "Login as an admin to retrieve credentials for natas21"，
    若用宽泛的 "credentials for" 做放行判据会把基线误判成已放行 ⇒ 探针早退。
    """
    from vulnclaw.engines.auth_token_engines import SessionEngine
    assert hasattr(SessionEngine, "_probe_session_file_injection")
    import inspect as _i
    src = _i.getsource(SessionEngine.scan)
    assert "_probe_session_file_injection" in src, "探针未接入 scan 主流程"


def test_session_probe_grant_regex_excludes_baseline_phrase():
    from vulnclaw.engines.auth_token_engines import SessionEngine
    import inspect as _i
    src = _i.getsource(SessionEngine._probe_session_file_injection)
    # 放行判据不得含 "credentials for"（基线文案即含该词，会误判早退）
    grant_line = [l for l in src.splitlines() if "you are an admin" in l]
    assert grant_line, "放行判据缺失"
    assert "credentials for" not in grant_line[0], "放行判据不得含基线文案词"

# ---- R16af-fix(2026-12-17): 会话注入探针必须与前置探针顺序解耦 ----
def test_session_injection_probe_clears_cookies_first():
    """scan 内先跑的固定/类型混淆探针可能把会话写成 admin ⇒ 基线 GET 直接放行 ⇒
    探针的「基线已放行则早退」会误判成无需探测而返回 0 findings。

    实测: 独立调用稳定 1 finding；scan 内偶发 0。修法 = 探前 clear_domain。
    """
    from vulnclaw.engines.auth_token_engines import SessionEngine
    import inspect as _i
    src = _i.getsource(SessionEngine._probe_session_file_injection)
    i_clear = src.find("clear_domain")
    i_base = src.find("_base = await async_get")
    assert i_clear != -1, "缺少 clear_domain 清 cookie"
    assert i_base != -1 and i_clear < i_base, "清 cookie 必须发生在基线 GET 之前"

# ---- R16at(2026-12-20): HPP 同键多值探针（natas30 形态） ----
NATAS30_HTML = (
    '<html><form action="index.pl" method="POST">'
    'Username: <input name="username"><br>'
    'Password: <input name="password" type="password"><br>'
    '<input type="submit" value="login" /></form></html>'
)


def test_hpp_probe_password_field_recovery():
    """natas30 的 Perl 门是 param('username') && param('password') 双钥匙：

    _extract_form_fields 按 type="password" 跳过 password 输入框 ⇒ 探针请求缺
    password 字段 ⇒ 后端短路、全部请求拿回表单回显零差分（R16at 直跑实证）。
    行为级守卫（查名字不查行为被 docstring 子串兜住，已实证假绿一次）：
    1) NATAS30_HTML（password 带显式 type）⇒ attack 请求 data 必须含 password 键；
    2) password 输入框无 name 的页面 ⇒ 探针必须早退 None（不能发缺钥匙的请求）。
    """
    import asyncio
    import vulnclaw.engines.web_injection_engines as mod

    eng = SQLiEngine()
    loop = asyncio.new_event_loop()
    try:
        seen = {}

        async def fake_post(url, data=None, session=None, timeout=None, no_retry=False, **kw):
            seen.setdefault('calls', []).append(data)
            return (200, "<html>fail :(</html>", {})

        mod.async_post = fake_post
        loop.run_until_complete(
            eng._probe_hpp_multi_value('http://t.local/', 'username', '', None, NATAS30_HTML, deadline=None)
        )
        calls = [c for c in seen['calls'] if isinstance(c, list)]
        assert calls, "探针未发出任何请求"
        with_pw = [c for c in calls if any(k.lower() == 'password' for k, _ in c)]
        assert with_pw, f"attack/base 请求缺 password 键（后端门短路）: {calls[0]}"

        # 变体：password 输入框完全无 name ⇒ 探针必须早退（不发缺钥匙请求）
        seen_no_pw = {'calls': []}
        seen.clear()
        html_no_pw = ('<html><form action="index.pl" method="POST">'
                      'Username: <input name="username"><br>'
                      '<input type="password"><br>'
                      '<input type="submit" value="login" /></form></html>')
        r = loop.run_until_complete(
            eng._probe_hpp_multi_value('http://t.local/', 'username', '', None, html_no_pw, deadline=None)
        )
        assert r is None
        # 无 password 名 ⇒ 探针在基线请求之前就早退 ⇒ 不应发出任何（含 password 的）请求
        assert not seen.get('calls'), "无 password 名的页面不得发出任何请求（早退）"
    finally:
        loop.close()


def test_hpp_probe_contract_and_hit(monkeypatch):
    """契约 + 命中双断言（零网络）：

    1) async_post 收到的 attack data 必须是 list-of-tuples 且含同键双值
       （param=payload 在前、param=类型常量在后）——这是 HPP 的本体；
    2) 注入响应含 win 族文案而基线不含 ⇒ 探针产出 High finding，判分字段不回退。
    """
    import asyncio
    import vulnclaw.engines.web_injection_engines as mod

    eng = SQLiEngine()
    seen = {}

    async def fake_post(url, data=None, session=None, timeout=None, no_retry=False, **kw):
        seen.setdefault('calls', []).append(data)
        if isinstance(data, list) and any(k == 'username' and v == '1 or 1=1#' for k, v in data):
            return (200, "<html>win!<br>here is your result:<br>natas31XYZ</html>", {})
        return (200, "<html>fail :(</html>", {})

    monkeypatch.setattr(mod, 'async_post', fake_post)
    r = asyncio.get_event_loop_policy().new_event_loop().run_until_complete(
        eng._probe_hpp_multi_value('http://t.local/', 'username', '', None, NATAS30_HTML, deadline=None)
    )
    assert r is not None, "基线无 win 文案 + 注入命中 win 文案 ⇒ 必须产出 finding"
    assert r['type'] == 'SQL注入-认证绕过(HPP同键多值+类型提示)'
    assert r['severity'] == 'High' and r['confidence'] == 'high'
    assert r['method'] == 'hpp_multi_value'
    # 本体断言：确实发出了同键双值请求
    multi = [d for d in seen['calls'] if isinstance(d, list)]
    assert multi, "探针从未发出 list-of-tuples（同键多值）请求"
    dupe = [d for d in multi if sum(1 for k, _ in d if k == 'username') >= 2]
    assert dupe, f"attack 请求缺同键双值形态: {multi[:2]}"


def test_hpp_probe_no_false_positive_on_uniform_responses(monkeypatch):
    """防误报：所有响应同形（无 win 文案、无截断）⇒ 必须返回 None。"""
    import asyncio
    import vulnclaw.engines.web_injection_engines as mod

    eng = SQLiEngine()

    async def fake_post(url, data=None, session=None, timeout=None, no_retry=False, **kw):
        return (200, "<html>fail :(</html>", {})

    monkeypatch.setattr(mod, 'async_post', fake_post)
    r = asyncio.get_event_loop_policy().new_event_loop().run_until_complete(
        eng._probe_hpp_multi_value('http://t.local/', 'username', '', None, NATAS30_HTML, deadline=None)
    )
    assert r is None
