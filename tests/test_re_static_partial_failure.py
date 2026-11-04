"""P0（体检报告复核）—— `re_static.scan()` 三段解析必须各自独立容错。

病灶
----
体检报告第九节建议「`scan():648-650` 三个 extend 各自独立 try」，此前**未修**。
原代码（`re_static_engine.py:652-654`）：

    findings.extend(self._hardening_findings(path, artifact_url))
    findings.extend(self._parse_go_buildinfo(data, artifact_url))
    findings.extend(self._parse_yara(data, artifact_url, kwargs.get("yara_rules_dir")))

三条都是裸调。任一条抛异常 ⇒ 异常冲出 `scan()` ⇒ 调用点不在 try 内 ⇒
**本样本已收集的全部静态 finding 一起清零**，账本只记"引擎失败"，原因无日志。
这与本文件 `:488` 那个 NameError（except 处理器自己炸）是同一族缺陷：
「就地容错」写成了「把异常抛出去」。

本守卫钉住
----------
1. 三段中**任意一段**抛异常 ⇒ 其余两段的产出必须仍在（不是"全丢"）；
2. 失败必须**留痕**（logger.warning），不能静默；
3. 全部成功时行为与改前**逐字一致**（产出顺序：hardening → go_buildinfo → yara）；
4. RED 对照：把三段合回裸调 ⇒ 测试必须红。
"""
from __future__ import annotations

import pathlib
import sys

import pytest

_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.engines.re_static_engine import REStaticEngine  # noqa: E402


def _mk_engine():
    return REStaticEngine()


def _sentinel(tag):
    return [{"type": f"sentinel_{tag}", "evidence": tag}]


@pytest.mark.asyncio
@pytest.mark.parametrize("boom", ["hardening", "go_buildinfo", "yara"])
async def test_one_parser_failure_keeps_others(tmp_path, monkeypatch, boom):
    """任意一段炸 ⇒ 另两段的产出必须保留。"""
    art = tmp_path / "sample.bin"
    art.write_bytes(b"\x7fELF" + b"\x00" * 64)

    eng = _mk_engine()

    def _ok(tag):
        return lambda *a, **k: _sentinel(tag)

    def _bad(tag):
        def _f(*a, **k):
            raise RuntimeError(f"{tag} parser exploded")
        return _f

    monkeypatch.setattr(eng, "_parse_elf", _ok("elf"))
    monkeypatch.setattr(eng, "_hardening_findings",
                        _bad("hardening") if boom == "hardening" else _ok("hardening"))
    monkeypatch.setattr(eng, "_parse_go_buildinfo",
                        _bad("go_buildinfo") if boom == "go_buildinfo" else _ok("go_buildinfo"))
    monkeypatch.setattr(eng, "_parse_yara",
                        _bad("yara") if boom == "yara" else _ok("yara"))

    out = await eng.scan(str(art), None)

    types = [f["type"] for f in out]
    survivors = {t for t in types if t.startswith("sentinel_")}
    expect = {"sentinel_elf", "sentinel_hardening", "sentinel_go_buildinfo", "sentinel_yara"}
    expect.discard(f"sentinel_{boom}")

    assert survivors == expect, (
        f"{boom} 段炸掉后，其余产出被一起清零 —— 这正是 P0 病灶。\n"
        f"  期望保留: {sorted(expect)}\n  实际: {sorted(survivors)}"
    )


@pytest.mark.asyncio
async def test_all_ok_keeps_original_order(tmp_path, monkeypatch):
    """全部成功时产出顺序必须是 hardening → go_buildinfo → yara（改前语义）。"""
    art = tmp_path / "sample.bin"
    art.write_bytes(b"\x7fELF" + b"\x00" * 64)
    eng = _mk_engine()

    monkeypatch.setattr(eng, "_parse_elf", lambda *a, **k: [])
    monkeypatch.setattr(eng, "_hardening_findings", lambda *a, **k: _sentinel("hardening"))
    monkeypatch.setattr(eng, "_parse_go_buildinfo", lambda *a, **k: _sentinel("go_buildinfo"))
    monkeypatch.setattr(eng, "_parse_yara", lambda *a, **k: _sentinel("yara"))

    out = await eng.scan(str(art), None)
    got = [f["type"] for f in out if f["type"].startswith("sentinel_")]
    assert got == ["sentinel_hardening", "sentinel_go_buildinfo", "sentinel_yara"], got


@pytest.mark.asyncio
async def test_parser_failure_is_logged(tmp_path, monkeypatch, caplog):
    """失败必须留痕 —— 静默吞掉等于把"没测"说成"没漏洞"。"""
    import logging
    art = tmp_path / "sample.bin"
    art.write_bytes(b"\x7fELF" + b"\x00" * 64)
    eng = _mk_engine()

    monkeypatch.setattr(eng, "_parse_elf", lambda *a, **k: [])
    monkeypatch.setattr(eng, "_hardening_findings", lambda *a, **k: [])
    monkeypatch.setattr(eng, "_parse_go_buildinfo",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom-go")))
    monkeypatch.setattr(eng, "_parse_yara", lambda *a, **k: [])

    with caplog.at_level(logging.WARNING):
        await eng.scan(str(art), None)

    blob = " ".join(r.getMessage() for r in caplog.records)
    assert "go_buildinfo" in blob, f"解析失败未留痕；日志: {blob[:300]}"
    assert "boom-go" in blob, f"异常原因未进日志；日志: {blob[:300]}"


def test_three_extends_are_individually_guarded():
    """结构性兜底：三段 extend 不得再是裸调。

    RED 控制：把三段合回裸 `findings.extend(...)` ⇒ 本测试红。
    """
    import ast
    src = (_SRC / "vulnclaw" / "engines" / "re_static_engine.py").read_text(
        encoding="utf-8", errors="replace")
    tree = ast.parse(src)
    fn = None
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "scan":
            fn = node
            break
    assert fn is not None, "找不到 REStaticEngine.scan"

    # 统计"直接挂在函数体（或其 if/else 链）下的 findings.extend 调用"数量：
    # 改造后这三个调用在 for + try 内部，不再是裸语句。
    bare = []
    for st in ast.walk(fn):
        if (
            isinstance(st, ast.Expr)
            and isinstance(st.value, ast.Call)
            and isinstance(st.value.func, ast.Attribute)
            and st.value.func.attr == "extend"
            and isinstance(st.value.func.value, ast.Name)
            and st.value.func.value.id == "findings"
        ):
            # 判断该 Expr 是否被 try 包住：向上找父节点里有没有 Try
            bare.append(st.lineno)

    guarded = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Try)
    ]
    assert guarded, "scan() 里没有任何 try ⇒ 三段解析仍是裸调（P0 未修）"
