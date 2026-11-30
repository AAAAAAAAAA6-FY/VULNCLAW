# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""JWT 弱密钥爆破能力守卫（2026-10-06 「分支静默失效」事故换来的）。

事故
----
`tests/fixtures/engines/auth.yaml` 的 4 条case
（`jwt_weak_secret_{hmac,admin,123,cracked}`）报「检出但 evidence 未命中」：
期望证据含「弱密钥爆破」，实际产出里**没有这一项**。
但引擎靠「算法混淆候选 / Claim 注入 / 缺少过期时间」另外 3 项
仍返回 finding ⇒ 粗判定 `len(findings)>0` 照样算 TP
⇒ **回归完全静默，现有 10 个 CI workflow 全部看不见它。**

真因（不是 fixture 期望不合理，也不是分支判定坏了）
------------------------------------------------------
**PyJWT 从未被声明为任何依赖**（不在 `dependencies`，也不在 `full`），
而 `_try_weak_secret()` 是 `try: import jwt / except ImportError: return None`
⇒ 未装时**整项弱密钥爆破能力静默关闭**。
CI 只 `pip install -e .`，同样不装 ⇒ **该缺陷在 CI 上一样存在**。

修法：① `pyproject.toml [project.optional-dependencies].full` 增加 `PyJWT>=2.8.0`；
     ② 缺依赖时改为**显式 warning**（不再无声return None）；
     ③ 移除 `[:50]` 字典截断（见 `test_weak_secret_dictionary_not_truncated`）。

本守卫锁三件事
--------------
1. **依赖契约**：PyJWT 必须在 pyproject 的 `full` 段里被声明；
2. **字典不被静默截断**：整个 `WEAK_SECRETS` + 高级字典都必须参与尝试；
3. **能力真在跑**：用一个字典内的密钥签 token，必须能检出（阳性对照）。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.engines.auth_token_engines import JWTEngine  # noqa: E402

#: 曾经被 `[:50]` 截掉、且是真实部署高频弱密钥的若干条。
#: 实测：截断生效时用 `redis` 签的 token 检不出（它排在第 50 条之后）。
MUST_BE_REACHABLE = ("redis", "jenkins", "nexus", "kibana", "grafana", "elastic")


@pytest.fixture(scope="module")
def engine():
    return JWTEngine()


# ============================================================
# 1. 依赖契约（这是本次事故的根因，必须焊死）
# ============================================================
def test_pyjwt_declared_in_optional_dependencies():
    """PyJWT 必须被**声明为依赖项**——否则能力随时静默关闭。

    这条是**本守卫存在的理由**：修复前 PyJWT 不在任何依赖段，
    CI 与本地都不会装 ⇒ Critical 级检出项永久静默缺失。

    ⚠️ 2026-10-06 首版写成 `'PyJWT' in text`（子串搜全文）⇒ **守卫生效不足**：
    变异验证时把依赖项删掉，因注释文字里仍含 "PyJWT" 而**依然全绿**，
    等于没守住。⇒ 改为**解析 TOML 后精确核对依赖条目**。
    """
    tomllib = pytest.importorskip(
        "tomllib", reason="Python<3.11 无 tomllib，无法结构化校验 pyproject"
    )
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data.get("project") or {}
    optional = project.get("optional-dependencies") or {}

    all_deps: list[str] = []
    for key in ("dependencies",):
        all_deps += list(project.get(key) or [])
    for entries in optional.values():
        all_deps += list(entries or [])

    # 精确匹配包名（忽略版本约束与大小写），不做子串匹配
    names = {
        re.split(r"[<>=!~\[\s;]", str(d), 1)[0].strip().lower()
        for d in all_deps
    }
    assert "pyjwt" in names, (
        "PyJWT 未作为依赖项声明在任何依赖段（含 optional-dependencies）。"
        "JWT 弱密钥爆破依赖它，未装即静默失去该能力"
        "（应为 severity=Critical 的检出项）。"
        f"当前声明的包：{sorted(names)}"
    )

    # 顺带确认它落在 full 段（不是 stealth 之类）—— 与文档约定一致
    full = {re.split(r"[<>=!~\[\s;]", str(d), 1)[0].strip().lower()
            for d in (optional.get("full") or [])}
    assert "pyjwt" in full, (
        "PyJWT 声明在错误的段：应在 [project.optional-dependencies].full"
        f"（当前 full 含：{sorted(full)}）"
    )


def test_pyjwt_importable():
    """本机必须真的能 import —— 否则前一条只是「写了声明但没装」。

    ⚠️ 这里**故意用 `pytest.fail` 而不是 `pytest.importorskip`**（2026-10-06 改）。
    原实现是 importorskip ⇒ 缺 PyJWT 时本条"跳过"，
    连带下面 4 条也一起跳过 ⇒ **CI 全绿，而能力是关闭的**。
    这正是本次事故的形态（依赖缺失 ⇒ 静默失能 ⇒ 回归看不见），
    守卫本身绝不能重蹈覆辙。

    依赖：CI 已改`pip install -e ".[full]"`（含 PyJWT），
    本地开发环境应 `pip install -e ".[full]"` 或 `pip install PyJWT`。
    """
    try:
        import jwt as jwt_lib
    except ImportError as e:
        pytest.fail(
            "PyJWT 不可 import —— 弱密钥爆破（check 路径）能力在本环境已关闭。\n"
            "  修复：pip install -e \".[full]\"（CI 已配）或 pip install PyJWT\n"
            f"  原始错误：{e}\n"
            "  注意：本条刻意 fail 而非 skip —— 依赖缺失是能力静默失能，"
            "绝不能以'跳过'形式伪装成通过。"
        )
    assert hasattr(jwt_lib, "decode"), "PyJWT API 不符预期（缺 decode）"


# ============================================================
# 2. 字典不可被静默截断
# ============================================================
def test_weak_secret_dictionary_not_truncated(engine):
    """全量字典都必须参与尝试，不得有静默上限。

    历史：原实现是 `list(dict.fromkeys(...))[:50]`，
    而 `WEAK_SECRETS` 有 108 条（去重后 106 —— `test`/`test123` 各重复一次）
    + 高级字典 10 条
    ⇒ **58 条被静默丢弃**，丢的全是 redis/jenkins/nexus/kibana/grafana 等
    真实部署高频弱密钥。

    ⚠️ 本条**只查显式旋钮**（`WEAK_SECRET_TRIES_CAP`）；
    真正的行为保证在下面 `test_every_weak_secret_is_actually_tried`
    —— 变异验证证明过：把 cap 硬编码成 50 而绕过属性时，
    **本断言会漏，但那条会抓住**（2026-10-06 实测）。
    ⇒ 两条互补，缺一不可。
    """
    cap = getattr(engine, "WEAK_SECRET_TRIES_CAP", None)
    assert cap is None, (
        f"设置了 WEAK_SECRET_TRIES_CAP={cap} ⇒ 弱密钥字典会被截断，"
        f"尾部条目静默失效。离线 HMAC-SHA256 验签实测全量约 6.6ms，"
        f"无需截断；如因性能必须设，请先确认被截掉的密钥不在生产字典里。"
    )


def test_every_weak_secret_is_actually_tried(engine):
    """逐条验证：字典里每个密钥签出的 token 都能被检出。

    这是对"截断"最直接的证伪 —— 不看代码，只看行为。
    """
    pytest.importorskip("jwt")
    import asyncio

    import jwt as jwt_lib

    secrets = list(dict.fromkeys(list(engine.WEAK_SECRETS)))
    assert len(secrets) >= 100, f"弱密钥字典异常缩小：{len(secrets)} 条"

    async def _probe(sec: str):
        token = jwt_lib.encode({"sub": "1"}, sec, algorithm="HS256")
        return await engine._try_weak_secret(token, "HS256", token.split("."))

    # 只抽若干代表（避免测试本身变慢），但**必含曾被截掉的那几条**
    samples = list(MUST_BE_REACHABLE) + secrets[:5]
    for sec in samples:
        hit = asyncio.run(_probe(sec))
        assert hit == sec, (
            f"用密钥 {sec!r} 签的 token 未被检出（返回 {hit!r}）"
            f" ⇒ 字典中存在被跳过/截断的条目"
        )


def test_non_weak_key_still_not_flagged(engine):
    """反例：字典外的密钥不得误报（守住修复的另一半）。"""
    pytest.importorskip("jwt")
    import asyncio

    import jwt as jwt_lib

    secret = "not_in_dictionary_zzz_9f3a"
    token = jwt_lib.encode({"sub": "1"}, secret, algorithm="HS256")
    hit = asyncio.run(engine._try_weak_secret(token, "HS256", token.split(".")))
    assert hit is None, f"字典外密钥 {secret!r} 被误报为弱密钥（{hit!r}）"


# ============================================================
# 3. 端到端：4 条 fixture 的 evidence 归因必须命中
# ============================================================
@pytest.mark.parametrize(
    "case_id",
    [
        "jwt_weak_secret_hmac",
        "jwt_weak_secret_admin",
        "jwt_weak_secret_123",
        "jwt_weak_secret_cracked",
    ],
)
def test_jwt_weak_secret_fixtures_have_no_evidence_miss(case_id):
    """端到端锁：4 条 case 的 evidence 必须真的含「弱密钥爆破」。

    这正是 CI 现在看不见、而 `--strict-evidence` 能看见的那一类缺陷。
    修复前：引擎因缺 PyJWT 静默不产出该项 ⇒ 4 条全部 evidence 未命中。

    ⚠️ 这 4 条**跨两个 fixture 文件**（前3 条在 auth.yaml、`_cracked` 在
    jwt.yaml —— JWT 引擎的 case 被拆在两处），故这里遍历目录自动发现，
    不硬编码文件名（2026-10-06 首版硬编码 auth.yaml 就漏了 _cracked）。
    """
    pytest.importorskip("jwt")
    import asyncio
    import io
    from contextlib import redirect_stdout

    import yaml

    from vulnclaw.core.scanner import get_engine_by_name

    eng = get_engine_by_name("jwt")
    assert eng is not None, "JWT 引擎未注册"

    # 跨文件发现：找出声明了本 case_id 的 fixture
    target = None
    host = None
    for y in sorted((ROOT / "tests" / "fixtures" / "engines").glob("*.yaml")):
        data = yaml.safe_load(y.read_text(encoding="utf-8")) or {}
        for c in data.get("cases") or []:
            if isinstance(c, dict) and c.get("id") == case_id:
                target, host = c, (data, y)
                break
        if target:
            break
    assert target is not None, f"fixtures 目录里找不到 case {case_id}"
    spec, ypath = host
    expect = str(target.get("evidence_contains") or "")
    assert expect, f"{case_id} 未声明 evidence_contains"

    one = dict(spec)
    one.update(target)
    loop = asyncio.new_event_loop()
    try:
        # 复用脚本层同一入口，保证与 fixture_health_check / benchmark 口径一致
        sys.path.insert(0, str(ROOT / "scripts"))
        from benchmark import _run_case

        buf = io.StringIO()
        with redirect_stdout(buf):
            findings = _run_case(one, eng, loop)
    finally:
        loop.close()

    assert findings, f"{case_id}（{ypath.name}）: 未检出任何 finding"
    blob = " ".join(
        str(f.get(k) or "")
        for f in findings
        for k in ("type", "title", "detail", "evidence", "description")
    )
    assert "弱密钥" in blob, (
        f"{case_id}（{ypath.name}）: finding 中不含「弱密钥」—— 分支未产出。"
        f"实际产出={blob[:200]}"
    )


# ============================================================
# 4. `scan` 路径（_jwt_crack）—— 与上面 check 路径是**两条独立实现**
# ============================================================
# 背景：`_try_weak_secret()`（check 路径，产 finding type「弱密钥爆破」）
# 与 `_jwt_crack()`（scan 路径，产「JWT-弱密钥伪造」）是**两份独立代码**：
#   - check 路径：import PyJWT，逐条 decode 验签
#   - scan 路径 ：纯标准库 hmac/hashlib 自行验签，**不依赖 PyJWT**
# 2026-10-06 修复只覆盖了 check 路径 ⇒ 若只锁 check 路径，
# scan 路径将处于**零覆盖**状态（实测 test 文件内`_jwt_crack` 出现 0 次）。
#
# 本组**刻意不 import PyJWT**：即使 PyJWT 缺失，
# scan 路径的弱密钥爆破能力也必须被守卫住 —— 它本来就不依赖 PyJWT。


def _hs256_token_stdlib(secret: str, claims: dict | None = None) -> str:
    """用**标准库**签一个 HS256 token（不依赖 PyJWT，与被测实现同构）。"""
    import base64
    import hashlib
    import hmac
    import json as _json

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    head = b64(_json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64(_json.dumps(claims or {"sub": "1"}, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode()
    sig = b64(hmac.new(secret.encode(), signing_input, hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def test_scan_path_crack_covers_whole_dictionary(engine):
    """scan 路径（`_jwt_crack`）必须能命中字典**尾部**的密钥。

    这是与 check 路径对等的"截断守卫"，但走**另一份实现**。
    `WEAK_SECRETS` 共 106 条，`redis`/`jenkins`/`nexus` 等真实部署高频
    弱密钥排在索引 50 之后 ⇒ 任何形式的 `[:N]` 截断都会让它们静默失效。
    """
    secrets = list(dict.fromkeys(list(engine.WEAK_SECRETS)))
    for sec in MUST_BE_REACHABLE:
        assert sec in secrets, f"字典里根本没有 {sec!r}，守卫样本已过期"
        token = _hs256_token_stdlib(sec)
        hit = engine._jwt_crack(token)
        assert hit == sec, (
            f"scan 路径用密钥 {sec!r}（索引 {secrets.index(sec)}）签的 token "
            f"未被_weak_crack 命中（返回 {hit!r}）⇒ 该实现存在静默截断"
        )


def test_scan_path_crack_dictionary_tail_reachable(engine):
    """字典**最后一条**也必须可达 —— 比抽样更严，直接钉住边界。

    抽样（前若干条 + 指定几条）可能整体落在截断线以内而假绿；
    这条从尾部反向验证，让任何 `[:N]` 都必然踩雷。
    """
    secrets = list(dict.fromkeys(list(engine.WEAK_SECRETS)))
    tail = secrets[-1]
    hit = engine._jwt_crack(_hs256_token_stdlib(tail))
    assert hit == tail, (
        f"字典最后一条 {tail!r}（索引 {len(secrets) - 1}）签出的 token 未命中"
        f"（返回 {hit!r}）⇒ scan 路径的尝试范围被截断了"
    )


def test_scan_path_crack_rejects_unknown_secret(engine):
    """反例：字典外密钥不得误报（守住 scan 路径修复的另一半）。"""
    secret = "not_in_dictionary_zzz_9f3a"
    hit = engine._jwt_crack(_hs256_token_stdlib(secret))
    assert hit is None, f"scan 路径把字典外密钥 {secret!r} 误报为弱密钥（{hit!r}）"


def test_scan_path_ignores_non_hs_algorithms(engine):
    """非 HS*算法不得走弱密钥爆破（守住 alg 分支判定）。"""
    import base64
    import json as _json

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    # 造一个 alg=none 的 token：`_jwt_crack` 必须直接放行而不是"命中"
    head = b64(_json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64(_json.dumps({"sub": "1"}, separators=(",", ":")).encode())
    assert engine._jwt_crack(f"{head}.{body}.") is None, "alg=none 被当成弱密钥命中了"


def test_both_paths_agree_on_same_secret(engine):
    """两条路径对同一密钥必须**结论一致** —— 防"一份修好另一份没修"。

    check 路径需要 PyJWT；缺失时本条跳过（scan 路径仍由上面几条守住）。
    这是本组唯一的跨路径一致性断言。
    """
    import asyncio

    pytest.importorskip("jwt", reason="跨路径一致性需要 PyJWT")
    import jwt as jwt_lib

    for sec in MUST_BE_REACHABLE:
        token = jwt_lib.encode({"sub": "1"}, sec, algorithm="HS256")
        via_check = asyncio.run(
            engine._try_weak_secret(token, "HS256", token.split("."))
        )
        via_scan = engine._jwt_crack(token)
        assert via_check == via_scan == sec, (
            f"密钥 {sec!r}: check 路径={via_check!r} / scan 路径={via_scan!r}"
            f" ⇒ 两条路径结论不一致，其中一条已失效"
        )


# ============================================================
# 5. PyJWT 接线（2026-11-24 Top5 接线一，docs/reports/ADOPTION_WIRING_LIBS.md）：
#    解析 / exp/nbf / alg none / kid 注入判定由 PyJWT 承担；70 弱密钥表暴力路径不变。
# ============================================================
def _run(coro):
    """本文件本节专用：asyncio.run 包装（与 offline_oracle 文件的 _run 同形）。"""
    import asyncio
    return asyncio.run(coro)
def test_analyze_jwt_alg_none_via_pyjwt(engine):
    """alg=none 判定走 PyJWT 解析层：结构确认 + 签名段为空（PyJWT 2.x 验签层硬拒 none）。"""
    import jwt as jwt_lib

    tok = jwt_lib.encode({"sub": "1"}, None, algorithm="none")
    analysis = _run(engine._analyze_jwt(tok, None))
    types = [v["type"] for v in analysis["vulnerabilities"]]
    assert "alg: none 算法混淆" in types, types
    assert analysis["header"].get("alg") == "none", analysis["header"]


def test_analyze_jwt_expired_and_nbf_via_pyjwt(engine):
    """exp 过期 / nbf 未生效判定由 PyJWT claim 校验承担（ImmatureSignatureError 语义）。"""
    import time as _time
    import jwt as jwt_lib

    now = int(_time.time())
    tok_exp = jwt_lib.encode({"sub": "1", "exp": now - 3600}, "secret", algorithm="HS256")
    a1 = _run(engine._analyze_jwt(tok_exp, None))
    assert any("已过期" in v["type"] for v in a1["vulnerabilities"]), a1["vulnerabilities"]

    tok_nbf = jwt_lib.encode({"sub": "1", "nbf": now + 3600}, "secret", algorithm="HS256")
    a2 = _run(engine._analyze_jwt(tok_nbf, None))
    assert any("nbf" in v["type"] for v in a2["vulnerabilities"]), a2["vulnerabilities"]

    assert engine._pyjwt_claim_verdicts(tok_exp) == (True, False)
    assert engine._pyjwt_claim_verdicts(tok_nbf) == (False, True)


def test_analyze_jwt_kid_as_key_confirmed_by_pyjwt(engine):
    """kid 注入 PyJWT 判定：kid 直接作为 HMAC 密钥验签通过 ⇒ Critical 实锤（新增检测面）。"""
    import jwt as jwt_lib

    kid = "topsecretkid"
    tok = jwt_lib.encode({"sub": "1"}, kid, algorithm="HS256", headers={"kid": kid})
    analysis = _run(engine._analyze_jwt(tok, None))
    types = [v["type"] for v in analysis["vulnerabilities"]]
    assert "KID 即密钥（PyJWT 验签确认）" in types, types


def test_analyze_jwt_parse_fallback_without_pyjwt(engine):
    """PyJWT 缺失（_get_jwt_lib 注入 None）⇒ 回落手搓解析，弱密钥判定不丢（检测面不减）。"""
    tok = _hs256_token_stdlib("redis")
    engine._get_jwt_lib = staticmethod(lambda: None)
    try:
        analysis = _run(engine._analyze_jwt(tok, None))
        types = [v["type"] for v in analysis["vulnerabilities"]]
        assert "弱密钥爆破" in types, types
        assert analysis["header"].get("alg") == "HS256", analysis["header"]
    finally:
        del engine._get_jwt_lib  # 恢复类级 staticmethod
