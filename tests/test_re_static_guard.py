"""`re_static` 引擎守卫。

覆盖三类失败模式，每一类都有反向对照：

1. **格式分支可达性** —— 「声明支持 ELF/DEX」必须真的能走到解析分支。
   初版把魔数写成 `b"\\x7fELF"` / `b"dex\\n"`（各含一个字面反斜杠），
   分支永不可达，而当时的守卫**照样绿**（它只看 url 前缀，走的是兜底路径）。
   这里用真实文件头驱动，断言产出的 `type` 就是该分支的类型。
2. **不可见失败** —— 缺依赖 / 无产物 / 无法识别，都必须留下 warning。
3. **身份与去重** —— 两个不同样本的同类发现不得被合并，同一样本两次必须合并。

外加一条**机制级** AST 守卫：全仓 bytes 字面量不得含真实反斜杠字符。
本文件初版曾在 277 个文件里留下 1 处（就是它自己），修完为 0，按零容忍钉死。
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import logging
import sys
import zipfile
from pathlib import Path

import pytest

from vulnclaw.core.dedupe import deterministic_dedupe, findings_fingerprint
from vulnclaw.engines.re_static_engine import MAGIC_DEX, MAGIC_ELF, MAGIC_PE, REStaticEngine

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "vulnclaw"


# --------------------------------------------------------------------------
# fixtures：全部用真实文件头，不用近似值
# --------------------------------------------------------------------------
def _write_elf(path: Path, marker: bytes = b"RE_STATIC_MARKER") -> None:
    data = bytearray(64)
    data[:4] = bytes.fromhex("7f454c46")  # 真实 ELF 魔数
    data[4:8] = b"\x02\x01\x01\x00"  # class=64bit, little, version=1
    data[16:18] = (2).to_bytes(2, "little")  # e_type = ET_EXEC
    data[18:20] = (62).to_bytes(2, "little")  # e_machine = EM_X86_64
    path.write_bytes(bytes(data) + marker)


def _write_dex(path: Path, version: bytes = b"035") -> None:
    path.write_bytes(b"dex\n" + version + b"\x00" + b"\x00" * 108)


def _write_apk(path: Path) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary-xml-placeholder")
        archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 100)
        archive.writestr("resources.arsc", b"\x02\x00\x0c\x00")


def _types(findings: list[dict]) -> set[str]:
    return {f["type"] for f in findings}


# --------------------------------------------------------------------------
# 1. 格式分支可达性（这一组就是初版守卫缺的东西）
# --------------------------------------------------------------------------
def test_real_elf_reaches_elf_branch(tmp_path):
    """真 ELF 文件必须产出 re_elf_metadata；初版这里产出的是兜底 re_artifact_metadata。"""
    artifact = tmp_path / "a.elf"
    _write_elf(artifact)
    findings = asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert findings, "真 ELF 文件不该零产出"
    assert "re_elf_metadata" in _types(findings), f"ELF 分支不可达，实际类型={_types(findings)}"


def test_real_dex_reaches_dex_branch(tmp_path):
    artifact = tmp_path / "classes.dex"
    _write_dex(artifact)
    findings = asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert findings
    assert "re_dex_metadata" in _types(findings), f"DEX 分支不可达，实际类型={_types(findings)}"


def test_pe_dispatch_is_reached(monkeypatch, tmp_path):
    """只断言分发：`b"MZ"` 开头必须走到 PE 解析器（不要求构造合法 PE）。"""
    artifact = tmp_path / "a.exe"
    artifact.write_bytes(MAGIC_PE + b"\x00" * 0x100)
    seen: list[int] = []

    def fake_parse_pe(self, data, artifact_url):
        seen.append(len(data))
        return []

    monkeypatch.setattr(REStaticEngine, "_parse_pe", fake_parse_pe)
    asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert seen, "PE 分发未到达 _parse_pe"


def test_apk_markers_gate(tmp_path):
    """带 APK 标记的 zip 走 APK 分支，且每个 DEX 各一条。"""
    artifact = tmp_path / "app.apk"
    _write_apk(artifact)
    findings = asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert "re_apk_metadata" in _types(findings), f"实际类型={_types(findings)}"
    dex_findings = [f for f in findings if f["type"] == "re_dex_metadata"]
    assert dex_findings and dex_findings[0]["parameter"] == "classes.dex"


# --------------------------------------------------------------------------
# 2. 反向对照：不能把「长得像」当成「就是」
# --------------------------------------------------------------------------
def test_literal_backslash_magic_is_not_an_elf(tmp_path):
    """反向对照：文件内容是字面反斜杠文本时，绝不能当成 ELF。

    这条是初版 bug 的正面镜像 —— 初版 `b"\\x7fELF"` 恰好等于这个文件的前 6 字节。
    """
    artifact = tmp_path / "fake.elf"
    artifact.write_bytes(b"\\x7fELF" + b"rest")
    findings = asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert findings
    assert "re_elf_metadata" not in _types(findings), "字面反斜杠文本被误判为 ELF"
    assert _types(findings) == {"re_artifact_metadata"}


def test_plain_zip_is_not_labeled_apk(tmp_path):
    """普通 zip/jar 不是 APK，不得冒充 APK 结论。"""
    artifact = tmp_path / "plain.zip"
    with zipfile.ZipFile(artifact, "w") as archive:
        archive.writestr("readme.txt", b"hello")
    findings = asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert findings
    assert "re_apk_metadata" not in _types(findings), "普通 zip 被误标为 APK"
    assert _types(findings) == {"re_artifact_metadata"}


def test_magic_constants_are_real_magics():
    """魔数常量必须等于真实文件头，且不含任何反斜杠字符。"""
    assert MAGIC_ELF == b"\x7fELF"
    assert MAGIC_DEX == b"dex\n"
    assert MAGIC_PE == b"MZ"
    for name, value in (("MAGIC_PE", MAGIC_PE), ("MAGIC_ELF", MAGIC_ELF), ("MAGIC_DEX", MAGIC_DEX)):
        assert b"\\" not in value, f"{name} 含字面反斜杠，必然无法匹配真实文件头"


# --------------------------------------------------------------------------
# 3. 不可见失败：三种"什么都没做"都必须留 warning
# --------------------------------------------------------------------------
def test_no_artifact_is_visible(caplog):
    with caplog.at_level(logging.WARNING):
        result = asyncio.run(REStaticEngine().scan(None, None))
    assert result == []
    assert any("no artifact supplied" in r.message for r in caplog.records)


def test_missing_artifact_path_is_visible(caplog, tmp_path):
    with caplog.at_level(logging.WARNING):
        result = asyncio.run(REStaticEngine().scan(str(tmp_path / "nope.elf"), None))
    assert result == []
    assert any("does not exist" in r.message for r in caplog.records)


def test_unrecognized_format_is_visible(caplog, tmp_path):
    artifact = tmp_path / "blob.bin"
    artifact.write_bytes(b"\x00\x01\x02\x03 not a known format")
    with caplog.at_level(logging.WARNING):
        findings = asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert any("unrecognized artifact format" in r.message for r in caplog.records)
    assert "re_artifact_metadata" in _types(findings), "无法识别时也必须有可见的声明式产出"


def test_missing_optional_dependency_is_visible(monkeypatch, caplog, tmp_path):
    """真实缺依赖路径：让 `from elftools... import` 真的抛 ImportError。

    不用 monkeypatch 替换 `_parse_elf`（那等于绕开被测代码），而是把模块置为
    `sys.modules[...] = None`，触发真实 ImportError 分支。
    """
    artifact = tmp_path / "x.elf"
    _write_elf(artifact)
    monkeypatch.setitem(sys.modules, "elftools.elf.elffile", None)
    with caplog.at_level(logging.WARNING):
        asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert any("pyelftools" in r.message and "ELF" in r.message for r in caplog.records), (
        f"缺依赖未留下可见 warning，实际日志={[r.message for r in caplog.records]}"
    )


def test_elf_parse_failure_is_visible_not_swallowed(caplog, tmp_path):
    """ELF 魔数合法但内容损坏：解析异常必须转成 warning，且仍有声明式产出。

    这条钉的是「吞异常」缺陷族 —— 静默 `except: return []` 会让"解析失败"
    看起来和"这个文件没问题"一模一样。
    """
    artifact = tmp_path / "broken.elf"
    artifact.write_bytes(bytes.fromhex("7f454c46") + b"\x02\x01\x01\x00")  # 只有 8 字节，截断
    with caplog.at_level(logging.WARNING):
        findings = asyncio.run(REStaticEngine().scan(str(artifact), None))
    assert any("ELF parsing failed" in r.message for r in caplog.records), (
        f"截断 ELF 未留下可见 warning，实际日志={[r.message for r in caplog.records]}"
    )
    assert findings, "解析失败后仍必须有声明式产出（不得静默零产出）"


# --------------------------------------------------------------------------
# 4. 身份与去重
# --------------------------------------------------------------------------
def test_digest_qualified_identity_and_real_dedupe(tmp_path):
    a, b = tmp_path / "a.elf", tmp_path / "b.elf"
    _write_elf(a, b"same")
    _write_elf(b, b"other")
    engine = REStaticEngine()
    fa = asyncio.run(engine.scan(str(a), None))
    fb = asyncio.run(engine.scan(str(b), None))
    assert fa and fb
    assert fa[0]["url"].startswith("artifact://sha256/")
    assert hashlib.sha256(a.read_bytes()).hexdigest() in fa[0]["url"]
    assert findings_fingerprint(fa[0]) != findings_fingerprint(fb[0]), "不同样本被去重合并"
    assert len(deterministic_dedupe(fa + fb)[0]) == 2
    assert len(deterministic_dedupe(fa + fa)[0]) == 1, "同一样本两次应合并为一条"


def test_digest_is_per_sample_not_per_name(tmp_path):
    """同名不同内容必须是两个身份（否则样本身份退化成了文件名）。"""
    d1, d2 = tmp_path / "one", tmp_path / "two"
    d1.mkdir()
    d2.mkdir()
    a, b = d1 / "same.elf", d2 / "same.elf"
    _write_elf(a, b"payload-A")
    _write_elf(b, b"payload-B")
    engine = REStaticEngine()
    fa = asyncio.run(engine.scan(str(a), None))
    fb = asyncio.run(engine.scan(str(b), None))
    assert fa[0]["url"] != fb[0]["url"]


def test_negative_control_requires_digest():
    f1 = {"url": "artifact://sample/a", "type": "re_elf", "method": "STATIC", "parameter": "x"}
    f2 = {**f1, "url": "artifact://sample/b"}
    assert findings_fingerprint(f1) != findings_fingerprint(f2)


# --------------------------------------------------------------------------
# 5. 机制级 AST 守卫：bytes 字面量不得含真实反斜杠
# --------------------------------------------------------------------------
def _backslash_bytes_constants(source: str) -> list[tuple[int, str]]:
    """返回 (行号, 源码) —— 值里含真实反斜杠字节的 bytes 常量。"""
    hits: list[tuple[int, str]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            if b"\\" in node.value:
                hits.append((node.lineno, ast.unparse(node)))
    return hits


def test_guard_detector_has_teeth():
    """守卫自身的反向对照：这个检测器必须能抓到已知坏样本。"""
    bad = 'MAGIC = b"\\\\x7fELF"\n'
    assert _backslash_bytes_constants(bad), "检测器对已知坏样本无反应（守卫本身是假绿）"
    good = 'MAGIC = bytes.fromhex("7f454c46")\n'
    assert not _backslash_bytes_constants(good)


def test_no_backslash_bytes_literals_in_source_tree():
    """全仓零容忍：`b"\\x.."` 形式的魔数/字节串一个都不许有。

    基线是 0（2026-10-09 实测 277 文件 0 命中）。任何新增都会红。
    """
    offenders: list[str] = []
    scanned = 0
    for path in sorted(SRC_ROOT.rglob("*.py")):
        scanned += 1
        try:
            source = path.read_bytes()
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as exc:
            pytest.fail(f"源码语法错误导致守卫无法判定（不许静默跳过）: {path}: {exc}")
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
                if b"\\" in node.value:
                    offenders.append(f"{path.relative_to(SRC_ROOT.parent.parent)}:{node.lineno}: {ast.unparse(node)}")
    assert scanned > 200, f"扫描文件数异常偏少（{scanned}），守卫可能失明"
    assert offenders == [], "bytes 字面量含真实反斜杠（永不匹配真实文件头）：\n" + "\n".join(offenders)


# ======================================================================================
# 第六组：接线现状（2026-10-09 追加）
#
# 起因：把 re_static 注册进 ENGINE_REGISTRY 之后才发现，`phases_taskgen` 的覆盖率兜底
# 会**把每个注册引擎都塞进调度池**并用扫描 target（一个 URL）当参数 —— 于是样本型引擎
# 每轮扫描都被拿 URL 调一次：逐条 WARNING + 零产出，且**在覆盖率统计里伪装成
# "RE 能力已覆盖"**。这正是本项目反复出现的「注册 ≠ 接线」。
#
# 修法：`BaseEngine.requires_artifact` 标记 + 兜底池排除。
# 本组守卫**直接调用真函数** `_coverage_fallback_pool`，不做任何文本匹配。
# ======================================================================================


def test_engine_is_marked_requires_artifact():
    """样本型引擎必须自报家门，否则兜底池会拿 URL 去调它。"""
    assert REStaticEngine.requires_artifact is True, (
        "re_static 吃的是本地样本路径，必须声明 requires_artifact = True；"
        "否则覆盖率兜底会每轮拿 URL 调它（告警刷屏 + 覆盖率统计失真）"
    )


def test_base_engine_defaults_to_target_driven():
    """反向对照：默认必须是 False（目标型），不能因为新机制让所有 HTTP 引擎被踢出兜底池。"""
    from vulnclaw.engines.base import BaseEngine

    assert BaseEngine.requires_artifact is False


def test_coverage_fallback_pool_excludes_artifact_engines():
    """行为断言：样本型引擎不得进兜底池；同时证明**其余引擎照旧全在**（没有误伤）。"""
    from vulnclaw.ai.v100.phases.phases_taskgen import _coverage_fallback_pool

    class _UrlEngine:
        name = "url_engine"
        requires_artifact = False

    class _SampleEngine:
        name = "sample_engine"
        requires_artifact = True

    class _LegacyEngine:
        """没有该属性的历史引擎 —— 必须按"目标型"对待（默认不排除）。"""

        name = "legacy_engine"

    registry = {
        "url_engine": _UrlEngine(),
        "sample_engine": _SampleEngine(),
        "legacy_engine": _LegacyEngine(),
    }
    pool = _coverage_fallback_pool({"url_engine": 5}, registry)

    assert "sample_engine" not in pool, "样本型引擎进了兜底池 ⇒ 会被 URL 调用"
    assert "url_engine" in pool, "参数级池里的引擎被误伤排除了"
    assert "legacy_engine" in pool, "没有 requires_artifact 属性的历史引擎被误伤（默认必须按目标型）"


def test_re_static_is_not_in_a_real_coverage_pool():
    """端到端：用**真注册表**算一次池，re_static 必须不在里面。"""
    from vulnclaw.ai.v100.phases.phases_taskgen import _coverage_fallback_pool
    from vulnclaw.engines import ENGINE_REGISTRY

    assert "re_static" in ENGINE_REGISTRY, "前置条件失效：re_static 没注册，本断言就没意义了"
    pool = _coverage_fallback_pool({}, ENGINE_REGISTRY)
    assert pool, "池为空说明推导逻辑坏了（不是本测试要证明的事）"
    assert "re_static" not in pool, (
        f"re_static 出现在真实兜底池里 ⇒ 每轮扫描都会拿 URL 调它。当前池大小={len(pool)}"
    )


def test_coverage_fallback_pool_degrades_safely_on_bad_registry():
    """注册表形态异常时**退化**为"只跑参数级池"，绝不因新机制少跑核心引擎。"""
    from vulnclaw.ai.v100.phases.phases_taskgen import _coverage_fallback_pool

    class _Boom:
        @property
        def name(self):
            raise RuntimeError("模拟取 name 就炸")

    pool = _coverage_fallback_pool({"keep_me": 7}, {"boom": _Boom()})
    assert pool == {"keep_me"}, f"异常路径必须安全退化，实际 {pool}"


def _static_pools():
    """AST 读出 `phases_taskgen` 的三个静态池（与常驻守卫 `TestEngineSchedulingReachability`
    同口径 —— 它们读的是**同一个文件**，此处不重复实现语义，只做本组要用的耦合断言）。"""
    import ast
    import pathlib

    p = (pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
         / "ai" / "v100" / "phases" / "phases_taskgen.py")
    tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
    prio, glob, known = set(), set(), set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        nm = getattr(node.targets[0], "id", None)
        if nm == "engine_priority" and isinstance(node.value, ast.Dict):
            prio = {k.value for k in node.value.keys if isinstance(k, ast.Constant)}
        elif nm == "global_engines" and isinstance(node.value, (ast.List, ast.Tuple)):
            glob = {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
        elif nm == "_known_unscheduled" and isinstance(node.value, (ast.Set, ast.List, ast.Tuple)):
            known = {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
    return prio, glob, known


def test_artifact_engines_are_never_put_in_url_scheduling_pools():
    """`requires_artifact=True` 的引擎**绝不允许**进任何"发 URL"的静态调度池。

    这是 `BaseEngine.requires_artifact` 的**唯一意义所在**：上一个测试只保证了
    **运行时兜底池**排除样本型引擎；而 `global_engines` / `engine_priority` 是
    **静态池**（`global_engines` 在 `phases_taskgen` 里被逐名变成
    `{"type":"global_scan","engine":name,"target": self.target}` —— target 是 URL）。
    手滑把样本型引擎写进静态池，调度器就会拿 URL 调它：逐条告警 + 零产出，
    **却在覆盖率统计里伪装成"该能力已覆盖"** —— 正是本项目反复出现的「注册 ≠ 接线」。

    ⇒ 本断言对**全量注册表**生效（不只 RE），新增样本型引擎自动纳入。
    """
    from vulnclaw.engines import ENGINE_REGISTRY

    prio, glob, known = _static_pools()
    assert glob, "前置条件失效：没能从 phases_taskgen 读出 global_engines（AST 口径变了？）"

    artifact_engines = sorted(
        n for n, e in ENGINE_REGISTRY.items() if getattr(e, "requires_artifact", False)
    )
    assert artifact_engines, (
        "前置条件失效：注册表里一个 requires_artifact 引擎都没有 ⇒ 本断言沦为同义反复。"
        "若样本型引擎被移除或改名，请同步维护本测试"
    )
    assert "re_static" in artifact_engines, (
        f"re_static 丢了 requires_artifact 标记（现有样本型引擎={artifact_engines}）"
    )

    in_url_pool = sorted(set(artifact_engines) & (prio | glob))
    assert not in_url_pool, (
        f"样本型引擎出现在**发 URL 的**调度池里：{in_url_pool} ⇒ 每轮扫描都会拿 URL 调它"
        "（告警刷屏 + 覆盖率统计失真）。它们只能由显式生产者入队"
    )


def test_sample_engines_are_declared_unscheduled_not_silently_dropped():
    """当前**没有生产者**这件事必须被**显式声明**，不能只活在注释里。

    `requires_artifact=True` 同时意味着：兜底池不要它、静态池不能要它
    ⇒ 若不声明，它就既不调度也不留痕（= 造好但跑不到）。
    故必须在 `_known_unscheduled` 里显式写明「有意不独立调度」。

    ⚠️ 这条钉的是**当前接线现状**，不是永恒真理：将来若补上生产者
    （把本地样本路径入队），应把对应引擎移出 `_known_unscheduled` 并改为真实调度，
    **同时更新本测试与 `base.py` 的说明** —— 这正是本测试存在的目的：
    逼接线状态变化时有人**显式改口**，而不是让声明与实现悄悄相反。
    """
    from vulnclaw.engines import ENGINE_REGISTRY

    _prio, _glob, known = _static_pools()
    assert known, "前置条件失效：没能读出 _known_unscheduled"

    artifact_engines = sorted(
        n for n, e in ENGINE_REGISTRY.items() if getattr(e, "requires_artifact", False)
    )
    undeclared = sorted(set(artifact_engines) - known)
    assert not undeclared, (
        f"这些样本型引擎既不在调度池、也没在 _known_unscheduled 里声明 ⇒ "
        f"「造好但跑不到」且无痕迹：{undeclared}。"
        "请显式声明并写明理由（能力由其它引擎承接 / 样本型无生产者）"
    )
