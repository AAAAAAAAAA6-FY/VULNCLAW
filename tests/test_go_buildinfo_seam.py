"""Go buildinfo 供应链通路守卫（2026-10-17）。

钉住三件事，任何一件回退都会让 Go 二进制供应链漏洞静默消失：
  1. _version_nums 必须剥掉 Go 的 v 前缀（v0.7.0 -> (0,7,0)）；
     不剥时首段是 "v0" 非纯数字 -> 立即 break -> 空元组 -> 任何区间判定都失真。
  2. component_hits 必须遍历**全部**匹配（finditer），不能只取第一条；
     Go 模块表是多行 dep<TAB>... 记录，只查第一条等于把其余依赖当不存在。
  3. builtin 里必须存在 kb="Go" 的签名，且 KB 生态 "Go" 可查。
"""
from __future__ import annotations

import sys
from pathlib import Path

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def test_version_nums_strips_go_v_prefix():
    """v 前缀必须剥掉，否则 Go 版本与 OSV 裸版本不可比。"""
    from vulnclaw.core.vulnspec.model import _version_nums

    assert _version_nums("v0.7.0") == (0, 7, 0)
    assert _version_nums("0.7.0") == (0, 7, 0)
    assert _version_nums("v1.2.3") == (1, 2, 3)
    # 非 Go 生态（不带 v）行为不变
    assert _version_nums("2.17.0") == (2, 17, 0)


def test_version_in_range_accepts_go_v_prefixed_version():
    """带 v 的 Go 版本必须能落进 OSV 的裸版本区间。"""
    from vulnclaw.core.vulnspec.model import _version_in_range

    # x/net v0.7.0 落在 [0, 0.13.0)
    assert _version_in_range("v0.7.0", "0", "0.13.0") is True
    # 已修复版本不报
    assert _version_in_range("v0.13.0", "0", "0.13.0") is False


def test_go_kb_signature_declared():
    """builtin 必须声明 kb="Go" 的签名（否则 Go 依赖永远查不到表）。"""
    from vulnclaw.core.vulnspec.builtin import BUILTIN_SPECS

    go_sigs = []
    for spec in BUILTIN_SPECS:
        if getattr(spec, "category", "") != "component":
            continue
        dr = getattr(spec, "detect", None)
        for sig in (getattr(dr, "signatures", ()) if dr else ()):
            if sig.get("kb") == "Go":
                go_sigs.append(sig)
    assert go_sigs, "缺少 kb=Go 的组件签名 ⇒ Go 依赖表无法判定"
    assert go_sigs[0].get("kb_pkg_group") and go_sigs[0].get("kb_ver_group")


def test_component_hits_scans_every_match_not_just_first():
    """多行依赖表必须全部被检查（finditer 语义）。

    构造：第一行是不在 KB 的包，第二行是必然命中的 x/net。
    若实现退回 search（只取第一条），本测试会失败。
    """
    from vulnclaw.core.vulnspec.builtin import BUILTIN_SPECS

    tab = chr(9)
    text = (
        "dep" + tab + "example.invalid/not-in-kb" + tab + "v1.0.0" + tab + "h1:x" + chr(10)
        + "dep" + tab + "golang.org/x/net" + tab + "v0.7.0" + tab + "h1:y"
    )
    hits = []
    for spec in BUILTIN_SPECS:
        if getattr(spec, "category", "") != "component":
            continue
        dr = getattr(spec, "detect", None)
        if dr is not None:
            hits.extend(dr.component_hits(text))
    assert hits, "第二条依赖（x/net v0.7.0）未被检查 ⇒ 仍是一次匹配语义"
    assert any("x/net" in str(h[0]) for h in hits)
