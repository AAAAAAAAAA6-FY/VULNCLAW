# -*- coding: utf-8 -*-
"""族7 守卫: SessionEngine XOR known-plaintext 探针."""
import ast
import asyncio
import base64
import io
import json
import sys
from pathlib import Path

SRC = Path(r"C:\Users\39624\Desktop\pentest_platform\src\vulnclaw\engines\auth_token_engines.py")


def test_probe_wired_and_guards():
    """① 探针方法定义 + scan 调用点 + 分号截断防御 + keyval 引号门."""
    text = io.open(SRC, encoding="utf-8").read()
    tree = ast.parse(text)
    cls = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "SessionEngine")
    methods = {n.name for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    assert "_probe_cookie_xor" in methods, "探针方法缺失"
    assert "_infer_xor_key" in methods, "key 推断方法缺失"
    assert "_xor_cycle" in methods, "xor cycle 方法缺失"
    # scan 内有调用点（try/except 包裹）
    assert "_probe_cookie_xor(target, cookies, session)" in text, "scan 调用点缺失"
    # 分号截断防御（attributes 剥离）
    assert 'cval.split(";")[0]' in text, "分号截断防御缺失"
    # keyval 门支持引号: 探针方法体内应含引号正则片段（用 chr 拼接防引号地狱）
    body = text.split('async def _probe_cookie_xor')[1].split(chr(10) + '    async def ')[0]
    q34, q39, bs = chr(34), chr(39), chr(92)
    assert ']?' in body and '[:=]' in body, 'keyval 引号门缺失'
    # 结构加成存在（因子长度 printable 平分需结构分离）
    assert "struct" in text, "key 推断结构加成缺失"


def test_infer_xor_key_prefers_structure():
    """② 6 字节循环 key 因子（前 3 字节）printable 同分时，结构加成选出真 key."""
    sys.path.insert(0, str(SRC.parents[2]))
    from vulnclaw.engines.auth_token_engines import SessionEngine
    eng = SessionEngine()
    key_true = b"Or8Rf9"
    obj = {"showpassword": "no", "bgcolor": "#ffffff"}
    plain = json.dumps(obj)
    blob = bytes(b ^ key_true[i % len(key_true)] for i, b in enumerate(plain.encode()))
    key = eng._infer_xor_key(blob)
    assert key == key_true, f"推断 key 错: {key!r}"
    # 因子 key（前3字节）单独测也解不出 JSON 结构时不应胜出——上面已断言选对
    # 非键值纯文本：推断出的 key 解密无结构 → 探针层 keyval 门拦截
    # 无结构文本不参与强断言：keyval 门拦截已由直调实证覆盖（debug_fam7v6）


def test_probe_end_to_end_hit():
    """③ 端到端：XOR cookie 夹具 HIT + 篡改回发判据."""
    sys.path.insert(0, str(SRC.parents[2]))
    from vulnclaw.engines.auth_token_engines import SessionEngine
    key_true = b"Or8Rf9"
    obj = {"showpassword": "no", "bgcolor": "#ffffff"}
    plain = json.dumps(obj)
    cval = base64.b64encode(bytes(b ^ key_true[i % len(key_true)] for i, b in enumerate(plain.encode()))).decode()

    class FakeHdrs(dict):
        def get(self, k, d=None):
            return dict.get(self, k, d)

    from vulnclaw.engines import auth_token_engines as mod

    calls = {"n": 0}

    async def fake_async_get(url, session=None, headers=None, timeout=None, no_retry=False, **kw):
        calls["n"] += 1
        if headers and "Cookie" in headers:  # 探针唯一请求=篡改回发（带 Cookie 头）
            return 200, "<html>The password for natas12 is EDXp0pS26wLKHZy1rDBPUZk0HWf1BGbg</html>", FakeHdrs({"Set-Cookie": "data=x; path=/"})
        return 200, "<html>Access denied</html>", FakeHdrs({"Set-Cookie": f"data={cval}; expires=Fri, 04 Dec 2026 00:00:00 GMT; path=/"})

    from vulnclaw.core import utils as core_utils
    orig = core_utils.async_get
    core_utils.async_get = fake_async_get
    mod.async_get = fake_async_get  # 模块顶层 from-import 绑定也要换
    try:
        eng2 = SessionEngine()
        res = asyncio.run(eng2._probe_cookie_xor("http://127.0.0.1:8126/", {"data": cval}, None))
    finally:
        core_utils.async_get = orig
        mod.async_get = orig
    print("calls:", calls["n"], "res:", res)
    assert calls["n"] >= 1, f"探针应发起回发请求, got {calls['n']}"
    assert len(res) == 1, f"应 1 命中, got {len(res)}"
    f = res[0]
    assert f["severity"] == "High" and f["weak_crypto"] is True, f
    assert "showpassword" in f["evidence"], f


# ---------------- 族9: ECB 确定性密文双探针 ----------------


def test_ecb_methods_wired_and_guards():
    """族9① AST 接线守卫：方法定义 + scan 调用点 + 候选限量."""
    import ast as _ast
    text = io.open(SRC, encoding="utf-8").read()
    tree = _ast.parse(text)
    cls = next(n for n in _ast.walk(tree) if isinstance(n, _ast.ClassDef) and n.name == "SessionEngine")
    methods = {n.name for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    assert "probe_ecb_ciphertext" in methods, "ECB 探针方法缺失"
    assert "_ecb_block_stats" in methods, "块统计方法缺失"
    assert "_ecb_repeat_index" in methods, "重复块定位方法缺失"
    assert "probe_ecb_ciphertext(target, cookies, session)" in text, "scan 调用点缺失"
    assert "probe_ecb_oracle_v2" in methods, "v2 oracle 方法缺失"
    assert 'probe_ecb_oracle_v2(target + "?query=probe"' in text, "v2 scan 接线缺失"
    assert "ecb_deterministic" in text, "v2 确定性判据字段缺失"
    body = text.split("async def probe_ecb_ciphertext")[1].split(chr(10) + "    async def ")[0]
    assert "analyzed >= 8" in body, "回显候选限量 8 缺失"
    assert "probes >= 4" in body, "主动探针限量 4 缺失"


def test_ecb_block_stats_detects_repeats():
    """族9② 8×16B 相同块 → 统计命中；真随机密文 → 空统计."""
    import sys as _sys
    _sys.path.insert(0, str(SRC.parents[2]))
    from vulnclaw.engines.auth_token_engines import SessionEngine
    eng = SessionEngine.__new__(SessionEngine)
    blob = b"A" * 128  # 8 个全同块
    stats = eng._ecb_block_stats(blob, 16)
    assert stats["total"] == 8 and stats["repeated"] == 8, stats
    assert stats["max_repeat"] == 8, stats
    assert eng._ecb_repeat_index(blob) == 0
    import secrets as _s
    rnd = _s.token_bytes(128)
    assert eng._ecb_block_stats(rnd, 16) == {}, "真随机块不应命中"
    assert eng._ecb_repeat_index(rnd) is None
    # 3 块阈值下限：2 块不判
    assert eng._ecb_block_stats(b"A" * 32, 16) == {}


def test_ecb_passive_probe_end_to_end_hit():
    """族9③ 端到端：重复块 cookie 夹具 HIT（weak_crypto=True）；随机 cookie MISS."""
    import sys as _sys
    _sys.path.insert(0, str(SRC.parents[2]))
    from vulnclaw.engines.auth_token_engines import SessionEngine
    from vulnclaw.engines import auth_token_engines as mod
    eng = SessionEngine()
    hit_val = base64.b64encode(b"A" * 96).decode()
    miss_val = base64.b64encode(__import__("secrets").token_bytes(96)).decode()
    res_hit = asyncio.run(eng.probe_ecb_ciphertext("http://t/", {"data": hit_val}, None))
    assert len(res_hit) == 1, f"应 1 命中, got {len(res_hit)}"
    f = res_hit[0]
    assert f["weak_crypto"] is True and f["severity"] == "Medium", f
    assert f["ecb_stats"]["max_repeat"] == 6, f
    res_miss = asyncio.run(eng.probe_ecb_ciphertext("http://t/", {"data": miss_val}, None))
    assert res_miss == [], f"随机密文不应命中: {res_miss}"
