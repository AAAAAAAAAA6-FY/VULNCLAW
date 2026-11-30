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


def test_non_priority_param_does_not_crash(ssrf_engine):
    """非 priority 参数 / 无参 走的是 **else 分支** —— 必须同样可用。

    ⚠️ 2026-10-09 补（缺陷 I）：上面那条
    `test_port_payloads_reachable_for_priority_params` 的参数化列表
    `["url", "path", "redirect", "file"]` **全是** priority_params
    ⇒ else 分支**结构上看不见**。
    而 `base.py:567` 的 `min(half, max_count)` 遇到 `max_payloads = None`
    直接 `TypeError` ⇒ 该分支一直在崩，被缺陷 E（异常吞成 `[]`）捂成"健康"。

    ⇒ 本条把 else 分支纳入覆盖，消掉这处假绿。
    """
    lowered = {str(p).lower() for p in ssrf_engine.priority_params}
    non_priority = next(
        (c for c in ("name", "q", "id", "zzz_non_priority") if c.lower() not in lowered),
        None)
    assert non_priority, "找不到非 priority 参数（priority_params 覆盖过广）"

    got = ssrf_engine.get_payloads(non_priority)   # 不得抛 TypeError
    assert got, f"get_payloads({non_priority!r}) 返回空 ⇒ else 分支被整段切掉"

    # 无参也走 else 分支
    assert ssrf_engine.get_payloads(), "get_payloads() 无参返回空"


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


#: payload 条数上界（2026-10-06 对面建议加的"未来增长撞红"闸门）。
#:
#: 为什么需要：`max_payloads = None` 语义是**无上界**。2026-10-06 那次修复把
#: "截断"换成了"全量"，方向对，但同时把上界也取消了。风险在**未来**：
#: payloads 已经从 ~70 涨到 89（"≈70 个"那句过期旁注就是这么来的）。
#: 无上界 ⇒ 继续增长会**静默放大 HTTP 请求量**。
#:
#: 为什么这些路径没有自动兜底：主链路有界
#: （`ai/orchestration/phases/phases_executor.py:2265` 运行时用整数覆写
#: `engine.max_payloads = payload_limit`），但**非主链路**没有：
#: `scripts/benchmark.py`、MCP `engine.run`、直接调用 —— 全量 89 条。
#: `HTTP_MAX_REQUESTS_PER_TARGET`（settings.py:1499）与 breaker
#: （core/utils.py / core/oob_channel.py）不保证覆盖这些路径。
#:
#: 阈值依据（实测全库 15 个带 payload 的引擎）：
#:   ssrf=89（唯一 outlier）· cmdi=63 · el_injection=61 · xss=58
#:   crlf=47 · ldap=38 · nosql=36 · open_redirect=31 · xxe=22 ·中位数=31
#: ⇒ 96 保留约 8% 余量：够正常增补，又能在"悄悄涨一波"时撞红。
PAYLOAD_COUNT_CEILING = 96


def test_payload_count_under_ceiling():
    """payload 条数不得超过 PAYLOAD_COUNT_CEILING（防未来静默放大请求量）。

    这条与 `test_no_payload_is_silently_truncated` 是**一对反向约束**：
    - 那条防"截断"（少发 ⇒ 能力丢失）
    - 这条防"膨胀"（多发 ⇒ 成本失控）
    两者夹出一条窄带，payload 增长必须**显式复核预算**才能通过。
    """
    total = len(ssrf_engine_payloads())
    assert total <= PAYLOAD_COUNT_CEILING, (
        f"SSRF payload 数 {total} 超过上界 {PAYLOAD_COUNT_CEILING}。"
        f"请在复核下列事项后再调高该上界：\n"
        f"  1) 非主链路（benchmark.py / MCP engine.run / 直接调用）"
        f"没有 payload_limit 覆写，会按全量发起请求；\n"
        f"  2) HTTP_MAX_REQUESTS_PER_TARGET / breaker 是否覆盖该引擎；\n"
        f"  3) 新增 payload 是否真有必要（能否合并/用参数化替代）。"
    )


def ssrf_engine_payloads() -> list:
    """取 ssrf 引擎的 payload 列表（独立成函数便于多处复用）。"""
    from vulnclaw.core.scanner import get_engine_by_name

    engine = get_engine_by_name("ssrf")
    assert engine is not None, "SSRF 引擎未注册"
    return list(engine.payloads)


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