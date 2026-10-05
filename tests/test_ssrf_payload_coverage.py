# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""SSRF 引擎 payload 可达性守卫（2026-10-06 端口扫描段被截断事故）。

事故
----
`net_ssrf_engines.SSRFEngine.max_payloads` 曾为 80，而 payload 实际已增长到
**89 条**，且**端口扫描段（SSH/MySQL/PostgreSQL/Redis/MongoDB/ES/Kafka/
Zookeeper/Memcached）的起始索引正好是 80**
⇒ `get_payloads()` 里的 `payloads[:max_count]` 只取索引 0..79，
**整段 9 条端口 payload 被整段切掉**。

症状：`tests/fixtures/engines/ssrf.yaml::ssh_banner_reflected`
在 `scripts/fixture_health_check.py` 里长期报 BAD（假正例）。
初判为"fixture 写错"，实测 `get_payloads('url')` 返回 80 条且
**不含任何 `:22`** ⇒ 真因是**引擎够不着那个 payload**，不是 fixture 的问题。

为什么这个守卫值得存在
--------------------
`max_payloads` 是一个**看起来像"性能调优参数"、实际决定"能力有无"的旋钮**：
调小它不产生任何报错，只是安静地砍掉一整段检测能力。
本守卫把这个"安静失败"变成显式失败。

判定
----
1. 端口扫描段的每一条 payload 都必须出现在 `get_payloads(param)` 的返回里；
2. `max_payloads` 不得为会切掉该段的有限整数（即返回条数必须 ==全量条数）；
3. 端口段本身不得为空（防止有人删 payload 而守卫跟着空转）。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core.scanner import get_engine_by_name  # noqa: E402

#: 端口扫描段必须可达的 payload 描述（与 net_ssrf_engines.payloads 对齐）
REQUIRED_PORT_PAYLOADS = (
    "SSH端口",
    "MySQL端口",
    "PostgreSQL端口",
    "Redis端口",
    "MongoDB端口",
    "Elasticsearch端口",
    "Kafka端口",
    "Zookeeper端口",
    "Memcached端口",
)


@pytest.fixture(scope="module")
def ssrf_engine():
    engine = get_engine_by_name("ssrf")
    assert engine is not None, "SSRF 引擎未注册"
    return engine


def test_ssrf_engine_registered(ssrf_engine):
    assert ssrf_engine.name == "ssrf"


def test_port_payloads_still_exist_in_source(ssrf_engine):
    """端口段本身不能被删空——否则下面两条守卫会跟着空转。"""
    descs = {str(item[-1]) for item in ssrf_engine.payloads}
    missing = [d for d in REQUIRED_PORT_PAYLOADS if d not in descs]
    assert not missing, f"端口扫描 payload 被删除：{missing}（守卫依赖它们）"


@pytest.mark.parametrize("param", ["url", "path", "redirect", "file"])
def test_port_payloads_reachable_for_priority_params(ssrf_engine, param):
    """端口段必须对每个 priority_param 都可达。

    `get_payloads()` 走 `base.py:553`：param 命中 priority_params 时取
    `payloads[:max_count]`，否则只取**前一半**（更狠）。
    ⇒ max_count 小于端口段起始索引时，这条重活最容易被悄悄砍掉。
    """
    reachable = {str(item[-1]) for item in ssrf_engine.get_payloads(param)}
    missing = [d for d in REQUIRED_PORT_PAYLOADS if d not in reachable]
    assert not missing, (
        f"param={param!r} 时端口扫描段不可达，缺：{missing}。"
        f"当前 max_payloads={ssrf_engine.max_payloads!r}"
        f"（total={len(ssrf_engine.payloads)}）"
    )


def test_no_payload_is_silently_truncated(ssrf_engine):
    """防"截断回归"：有 priority param 时不应丢弃任何 payload。

    `None` 是刻意的全量取值（`payloads[:None]` == 全量）；
    任何**小于全量的有限整数**都意味着静默砍能力。
    """
    total = len(ssrf_engine.payloads)
    if ssrf_engine.max_payloads is None:
        got = len(ssrf_engine.get_payloads("url"))
        assert got == total, f"max_payloads=None 却只拿到 {got}/{total} 条"
        return
    assert ssrf_engine.max_payloads >= total, (
        f"max_payloads={ssrf_engine.max_payloads} < payload 总数 {total}"
        f" ⇒ 尾部 {total - ssrf_engine.max_payloads} 条被静默截断"
    )


def test_ssrf_fixture_health_has_no_bad_case():
    """端到端锁：ssrf 的fixture 必须零 BAD（回归即红）。

    这条是本守卫的**最终目的**——2026-10-06 修`max_payloads` 后
    `fixture_health_check.py --only ssrf` 从 BAD=1 变为 BAD=0。
    若此用例失败且提示 `ssh_banner_reflected` 假正例，
    几乎必定是端口段又不可达了。
    """
    import asyncio
    import importlib
    import io
    from contextlib import redirect_stdout
    from pathlib import Path as _P

    import yaml

    script = ROOT / "scripts" / "fixture_health_check.py"
    spec = importlib.util.spec_from_file_location("_fhc", script)
    mod = importlib.util.module_from_spec(spec)
    buf = io.StringIO()
    with redirect_stdout(buf):
        spec.loader.exec_module(mod)

    # 复用脚本自身的 case 判定逻辑，只跑 ssrf
    bad = []
    engine = get_engine_by_name("ssrf")
    from benchmark import _run_case  # 脚本已把 scripts/ 放进 sys.path

    loop = asyncio.new_event_loop()
    try:
        y = _P(ROOT / "tests" / "fixtures" / "engines" / "ssrf.yaml")
        data = yaml.safe_load(y.read_text(encoding="utf-8")) or {}
        for case in data.get("cases") or []:
            if not isinstance(case, dict):
                continue
            expect = str(case.get("expect") or "")
            if expect not in ("positive", "negative"):
                continue
            one = dict(data)
            one.update(case)
            try:
                findings = _run_case(one, engine, loop)
            except Exception as exc:  # noqa: BLE001
                bad.append(f"{case.get('id')}  -> EXC {type(exc).__name__}: {exc}")
                continue
            if expect == "positive" and not findings:
                bad.append(f"{case.get('id')}  -> 假正例")
            elif expect == "negative" and findings:
                bad.append(f"{case.get('id')}  -> 假负例")
    finally:
        loop.close()
    assert not bad, "ssrf fixture 不符合expect：\n  " + "\n  ".join(bad)