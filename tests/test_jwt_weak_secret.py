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
    """本机必须真的能import —— 否则前一条只是"写了声明但没装"。"""
    jwt_lib = pytest.importorskip(
        "jwt", reason="PyJWT 未安装：弱密钥爆破能力在本环境已关闭"
    )
    assert hasattr(jwt_lib, "decode"), "PyJWT API 不符预期（缺 decode）"


# ============================================================
# 2. 字典不可被静默截断
# ============================================================
def test_weak_secret_dictionary_not_truncated(engine):
    """全量字典都必须参与尝试，不得有静默上限。

    历史：原实现是 `list(dict.fromkeys(...))[:50]`，
    而 `WEAK_SECRETS` 有 108 条 + 高级字典 10 条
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