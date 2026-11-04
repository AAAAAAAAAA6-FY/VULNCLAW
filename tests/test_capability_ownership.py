# -*- coding: utf-8 -*-
"""能力归属守卫 —— 每条能力必须回答「谁负责、怎么分工、接线了吗」。

## 为什么需要（2026-10-27 实测结论）

`tool_directory.yaml` 声明了 16 条能力链，但运行时实测：

    16 条里只有 2 条有 handler（liveness / port_scan，且要 import recon 才注册）
    sqli_deep(sqlmap) / xss_deep(dalfox) 的 handlers 都是 []
    tool_usage.jsonl 3817 行里：sqlmap 0 次、dalfox 0 次、zap 1 次

于是产生了两类真实损失：

1. **能力被高估**：文档/对话里说"支持 SQLi 深挖（sqlmap）"，实际一次没跑过。
2. **优化错对象**：曾有人（读 YAML 推断）认为"sqli 引擎与 sqlmap 并行跑、
   浪费一倍时间"，建议加分工协议 —— 而实测它们从未同时跑过，
   那个优化对象根本不存在。

本守卫把「归属决策」变成**机械可验证**的东西：以后每加一个工具，
不填归属就红，而不是等半年后靠人审计。

## 钉住什么

1. `capability_ownership.yaml` 与 `tool_directory.yaml` 的 **capabilities 键集一致**
   （任何一边多/少都红）；
2. 每条能力必须有 `candidates` / `self_engines` / `division` / `wiring` / `reason`
   五个字段，且 `reason` 不得为空；
3. `division` / `wiring` 取值必须在枚举内；
4. `self_engines` 里声明的引擎**必须真实存在于 ENGINE_REGISTRY**
   （防止写下不存在的引擎名充当"自研已有"）；
5. `division: none` 时，`candidates` 与 `self_engines` **恰好一边为空**
   （两边都有就不叫 none）；
6. `wiring: wired` 的能力**必须真的能拿到 handler**
   （否则"wired"是假的）—— 这条是本守卫最硬的一条；
7. `wiring: disabled` 必须有 `reason` 说明恢复条件。

## RED 对照

- 把某条 `wiring: declared_only` 改成 `wired`（但不注册 handler）⇒ 第 6 条红。
- 把 `self_engines` 写成不存在的引擎名 ⇒ 第 4 条红。
- 删掉某条的 `reason` ⇒ 第 2 条红。
"""
from __future__ import annotations

import os
import sys

import pytest
import yaml

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

_OWNERSHIP = os.path.join(_SRC, "vulnclaw", "core", "data", "capability_ownership.yaml")
_TOOLDIR = os.path.join(_SRC, "vulnclaw", "core", "data", "tool_directory.yaml")

_REQUIRED_FIELDS = ("candidates", "self_engines", "division", "wiring", "reason")
_VALID_DIVISION = {"staged", "fallback", "independent", "none"}
_VALID_WIRING = {"wired", "declared_only", "disabled"}


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _ownership():
    return _load(_OWNERSHIP)


def _caps():
    return _ownership().get("capabilities") or {}


def _engine_registry():
    from vulnclaw.engines import ENGINE_REGISTRY
    return ENGINE_REGISTRY


# ===========================================================================
# 1. 键集一致：归属表与工具治目不得各说各话
# ===========================================================================
def test_capability_keysets_match_tool_directory():
    """两张表的 capabilities 键集必须完全一致。

    RED 控制：在归属表里多加一条工具治目没有的能力（或反之）⇒ 本测试红。
    """
    own = set(_caps())
    td = set((_load(_TOOLDIR).get("capabilities") or {}))
    assert own, "归属表一条能力都没有 —— 本守卫失去作用对象"
    only_own = sorted(own - td)
    only_td = sorted(td - own)
    assert not only_own, f"归属表里有、工具治目里没有的能力: {only_own}"
    assert not only_td, (
        f"工具治目声明了能力但归属表未登记: {only_td}\n"
        f"⇒ 新加能力时必须同时回答「谁负责、怎么分工」，不能只声明不归属")


# ===========================================================================
# 2. 每条能力字段齐备且取值合法
# ===========================================================================
@pytest.mark.parametrize("name", sorted(_caps()))
def test_every_capability_declares_ownership(name):
    """每条能力必须有五字段，且 reason 不得为空。"""
    row = _caps()[name]
    assert isinstance(row, dict), f"{name} 的登记不是映射"
    for f in _REQUIRED_FIELDS:
        assert f in row, f"{name} 缺字段 {f}（归属决策不完整）"
    assert isinstance(row["candidates"], list), f"{name}.candidates 必须是列表"
    assert isinstance(row["self_engines"], list), f"{name}.self_engines 必须是列表"
    assert row["reason"] and str(row["reason"]).strip(), (
        f"{name} 的 reason 为空 ⇒ 归属决策没有理由，等于没做决策")
    assert row["division"] in _VALID_DIVISION, (
        f"{name}.division={row['division']!r} 非法，只能是 {sorted(_VALID_DIVISION)}")
    assert row["wiring"] in _VALID_WIRING, (
        f"{name}.wiring={row['wiring']!r} 非法，只能是 {sorted(_VALID_WIRING)}")


# ===========================================================================
# 3. self_engines 必须真实存在
# ===========================================================================
@pytest.mark.parametrize("name", sorted(_caps()))
def test_declared_self_engines_really_exist(name):
    """`self_engines` 里写的引擎必须真在 ENGINE_REGISTRY 里。

    RED 控制：写一个不存在的引擎名（如 `no_such_engine`）⇒ 本测试红。
    病灶场景：为了让「自研已有」看起来更完整而编一个引擎名。
    """
    declared = _caps()[name].get("self_engines") or []
    if not declared:
        return
    reg = _engine_registry()
    missing = [e for e in declared if e not in reg]
    assert not missing, (
        f"{name} 声明了不存在的自研引擎 {missing} "
        f"⇒ 要么引擎名写错，要么它从未实现（不得据此声称'自研已有'）")


# ===========================================================================
# 4. division=none 时不得两边都有
# ===========================================================================
@pytest.mark.parametrize("name", sorted(_caps()))
def test_division_none_means_only_one_side(name):
    """`division: none` 表示只有一边 —— 两边都有就不叫 none。"""
    row = _caps()[name]
    if row.get("division") != "none":
        return
    has_tool = bool(row.get("candidates"))
    has_engine = bool(row.get("self_engines"))
    assert not (has_tool and has_engine), (
        f"{name} 标了 division=none 却同时有工具 {row['candidates']} "
        f"和自研引擎 {row['self_engines']} ⇒ 分工决策自相矛盾")


# ===========================================================================
# 5. 最硬的一条：wiring=wired 必须真的拿得到 handler
# ===========================================================================
def test_wired_capabilities_actually_have_handlers():
    """标了 `wired` 的能力必须真的注册了 handler。

    这是本守卫的核心：`wired` 是一个**可被运行时证伪**的断言。
    实测背景：16 条能力里只有 liveness / port_scan 有 handler，
    其余标 `wired` 就是假的。

    RED 控制：把 sqli_deep 的 `declared_only` 改成 `wired` ⇒ 本测试红
    （因为它没有 handler）。

    注意：某些能力的工具调用走的是 recon 里的**硬编码直调**（不经 dispatch），
    这类在归属表里必须诚实标 `declared_only`（并在 reason 里说明"硬编码直调"），
    不能标 wired —— 因为 `wired` 的语义是"经能力调度层可调度"。
    """
    # 必须先 import recon，让模块级 register_handler 执行
    import vulnclaw.modules.recon  # noqa: F401
    from vulnclaw.core.capability_dispatch import registered_handlers

    bad = []
    for name, row in _caps().items():
        if row.get("wiring") != "wired":
            continue
        handlers = registered_handlers(name)
        if not handlers:
            bad.append(name)
    assert not bad, (
        f"这些能力标了 wiring=wired 但运行时没有任何 handler: {bad}\n"
        f"⇒ `wired` 是可被证伪的断言，不能凭 YAML 自称。"
        f"要么真的接线（注册 handler），要么改成 declared_only 并说明原因。")


# ===========================================================================
# 6. disabled 必须说明恢复条件
# ===========================================================================
@pytest.mark.parametrize("name", sorted(_caps()))
def test_disabled_capabilities_explain_recovery(name):
    """`wiring: disabled` 必须在 reason 里写清恢复条件。"""
    row = _caps()[name]
    if row.get("wiring") != "disabled":
        return
    reason = str(row.get("reason") or "")
    assert len(reason) >= 20, (
        f"{name} 被标为 disabled，但 reason 过短 ⇒ 后人不知道该在什么条件下恢复它")
    assert any(k in reason for k in ("恢复", "条件", "依赖", "缺口")), (
        f"{name} 的 reason 未说明恢复条件/缺口性质")


# ===========================================================================
# 7. 声明 ≠ 可用：declared_only 的能力不得在文档里被说成"已支持"
# ===========================================================================
def test_declared_only_is_not_described_as_supported():
    """`declared_only` 的能力，不得在 README 能力清单里被当作可用能力列出。

    这条守的是"能力被高估"这一类问题：实测 sqlmap/dalfox 执行 0 次，
    但如果在对外文档里写成"支持 SQLi 深挖"，就是在卖不存在的能力。

    RED 控制：在 README 的能力清单里加上 `sqlmap` 而 wiring 仍是 declared_only ⇒ 红。
    """
    readme = os.path.join(_ROOT, "README.md")
    if not os.path.isfile(readme):
        pytest.skip("没有 README")
    with open(readme, encoding="utf-8", errors="replace") as fh:
        text = fh.read()

    offenders = []
    for name, row in _caps().items():
        if row.get("wiring") != "declared_only":
            continue
        for tool in (row.get("candidates") or []):
            # 只查「能力/引擎清单」这种明确宣称支持的位置：
            # README 里若出现 `tool` 且同一行含"支持/内置/已集成"，即为宣称
            for ln in text.splitlines():
                if tool not in ln:
                    continue
                if any(k in ln for k in ("支持", "内置", "已集成", "已融合")):
                    offenders.append((tool, ln.strip()[:90]))
    assert not offenders, (
        "这些工具在归属表里是 declared_only（运行时不会执行），"
        f"但 README 把它们描述成可用能力:\n"
        + "\n".join(f"  {t}: {ln}" for t, ln in offenders))
