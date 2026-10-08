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
from vulnclaw.core.settings import settings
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
    """样本型引擎「不进 URL 池」这件事必须被**显式声明**，不能只活在注释里。

    `requires_artifact=True` 同时意味着：兜底池不要它、URL 静态池不能要它
    ⇒ 若不声明，它就既不调度也不留痕。故必须在 `_known_unscheduled` 里显式写明。

    ⚠️ 2026-10-09 更正（旧 docstring 的前提已过时）：旧版说"当前**没有生产者**"，
    并说"将来补上生产者应把引擎**移出** `_known_unscheduled` 并改为真实调度"。
    **这两句都是错的**，现在已落地的事实是：
      · 生产者**存在**了：`--artifact` → `settings.artifact_paths` →
        `phases_taskgen._artifact_scan_tasks` 发 `artifact_scan` 任务 →
        `phases_executor._execute_artifact_scan` 消费；
      · 但引擎**仍然必须留在这个集合里** —— 移出的条件是「该引擎改吃 URL」，
        不是「有了生产者」。样本型引擎永远不该进 URL 池，两者不矛盾。
    把这个更正写进测试，是因为"注释引用过时前提"本身就是假保证；
    真正的强制力在下面那条断言 + 本文件第七组（生产者行为）。
    """
    from vulnclaw.engines import ENGINE_REGISTRY

    _prio, _glob, known = _static_pools()
    assert known, "前置条件失效：没能读出 _known_unscheduled"

    artifact_engines = sorted(
        n for n, e in ENGINE_REGISTRY.items() if getattr(e, "requires_artifact", False)
    )
    undeclared = sorted(set(artifact_engines) - known)
    assert not undeclared, (
        f"这些样本型引擎既不在 URL 调度池、也没在 _known_unscheduled 里声明 ⇒ "
        f"无痕迹：{undeclared}。"
        "请显式声明并写明理由（能力由其它引擎承接 / 样本型无 URL 语义）"
    )


# ======================================================================================
# 第七组：样本型引擎的**生产者**（2026-10-09 追加）
#
# 起因：第六组把 re_static / mobile_static 声明为「有意不独立调度」，但两个引擎
# **没有任何调度路径能把本地样本喂进去** ⇒ 「造好但跑不到」。本组守卫那条新链路：
#   `--artifact` → `settings.artifact_paths`
#     → `phases_taskgen._artifact_scan_tasks` 发 `artifact_scan` 任务
#       → `phases_executor._execute_artifact_scan` 消费（委托 `_execute_global_scan` 记账）
#
# 姿势：按仓库既有惯例，把生产者抽成**纯函数**后直接行为驱动（同 `_coverage_fallback_pool`），
# 不做文本匹配；只有"分发点调用了它"这一条是结构断言，并配了反向对照。
# ======================================================================================


def _real_artifact_engines():
    from vulnclaw.ai.v100.phases.phases_taskgen import _artifact_engines_from_registry
    from vulnclaw.engines import ENGINE_REGISTRY

    return _artifact_engines_from_registry(ENGINE_REGISTRY)


def test_artifact_engine_lookup_uses_the_real_registry():
    """端到端：用**真注册表**筛一次，两个样本型引擎必须在，URL 引擎必须不在。"""
    got = _real_artifact_engines()
    assert "re_static" in got, f"真注册表里筛不出 re_static ⇒ 生产者链路断在第一环。实收={got}"
    assert "mobile_static" in got, f"真注册表里筛不出 mobile_static。实收={got}"
    # 反向对照：目标型引擎**绝不能**被当成样本型（否则会给它发文件路径）
    for url_engine in ("cors", "info_leak", "sqli"):
        assert url_engine not in got, f"{url_engine} 是 URL 引擎，不该被判为样本型：{got}"


def test_artifact_engine_lookup_handles_both_registry_shapes():
    """dict 与可迭代两种注册表形态都要吃得下（`_coverage_fallback_pool` 同口径）。"""

    class _Sample:
        name = "sample_x"
        requires_artifact = True

    class _Url:
        name = "url_x"
        requires_artifact = False

    class _Legacy:
        """无该属性的历史引擎 ⇒ 必须按**目标型**对待（默认 False），不能被当样本型。"""

        name = "legacy_x"

    as_dict = {"sample_x": _Sample(), "url_x": _Url(), "legacy_x": _Legacy()}
    as_iter = [_Sample(), _Url(), _Legacy()]
    from vulnclaw.ai.v100.phases.phases_taskgen import _artifact_engines_from_registry

    assert _artifact_engines_from_registry(as_dict) == ["sample_x"]
    assert _artifact_engines_from_registry(as_iter) == ["sample_x"]
    # 去重：同一引擎在注册表里出现两次只算一个
    assert _artifact_engines_from_registry([_Sample(), _Sample()]) == ["sample_x"]


def test_artifact_engine_lookup_degrades_visibly_not_silently():
    """形态异常 / 空注册表 ⇒ 必须返回 []（由调用方打可见告警），绝不抛。"""
    from vulnclaw.ai.v100.phases.phases_taskgen import _artifact_engines_from_registry

    class _Boom:
        @property
        def name(self):
            raise RuntimeError("模拟取 name 就炸")

    assert _artifact_engines_from_registry(None) == []
    assert _artifact_engines_from_registry({}) == []
    assert _artifact_engines_from_registry({"boom": _Boom()}) == []
    assert _artifact_engines_from_registry([_Boom()]) == []


def test_artifact_scan_tasks_are_the_cartesian_product():
    from vulnclaw.ai.v100.phases.phases_taskgen import _artifact_scan_tasks

    tasks = _artifact_scan_tasks(["C:/s/a.apk", "C:/s/b.exe"], ["re_static", "mobile_static"])
    assert len(tasks) == 4, f"2 样本 × 2 引擎应为 4 个任务，实收 {len(tasks)}"
    assert {t["type"] for t in tasks} == {"artifact_scan"}, "任务类型必须是 artifact_scan"
    assert {t["engine"] for t in tasks} == {"re_static", "mobile_static"}
    assert {t["artifact"] for t in tasks} == {"C:/s/a.apk", "C:/s/b.exe"}


def test_artifact_task_target_equals_the_sample_path_never_a_url():
    """**载重断言**：`target` 必须就是样本路径。

    若 target 缺失或等于扫描 URL，`_execute_global_scan` 的
    `task.get("target", self.target)` 会回落到 URL，等于拿离线静态引擎去解析一个
    URL —— 引擎会逐条告警 + 零产出，而覆盖率统计里却记成"已覆盖"。
    """
    from vulnclaw.ai.v100.phases.phases_taskgen import _artifact_scan_tasks

    tasks = _artifact_scan_tasks(["C:/s/a.apk"], ["re_static"])
    assert len(tasks) == 1
    t = tasks[0]
    assert t["target"] == "C:/s/a.apk", f"target 必须等于样本路径，实收 {t['target']!r}"
    assert t["target"] == t["artifact"], "target 与 artifact 必须同值（执行器据此硬保证）"
    assert not str(t["target"]).startswith(("http://", "https://")), "target 不能是 URL"


def test_artifact_scan_tasks_empty_inputs_produce_nothing():
    """反向对照：空路径 / 空引擎集 / 空白串 ⇒ 零任务（默认行为完全不变）。"""
    from vulnclaw.ai.v100.phases.phases_taskgen import _artifact_scan_tasks

    assert _artifact_scan_tasks([], ["re_static"]) == []
    assert _artifact_scan_tasks(None, ["re_static"]) == []
    assert _artifact_scan_tasks(["C:/s/a.apk"], []) == []
    assert _artifact_scan_tasks(["C:/s/a.apk"], None) == []
    # 空白串必须被剥掉而不是发一个空路径任务（空路径会让执行器报警后跳过）
    assert _artifact_scan_tasks(["   ", ""], ["re_static"]) == []
    assert _artifact_scan_tasks(["  C:/s/a.apk  "], ["  re_static  "])[0]["artifact"] == "C:/s/a.apk"


def test_settings_exposes_artifact_paths_defaulting_to_empty():
    """配置源存在且默认空 ⇒ 不开 `--artifact` 时零任务、零回归面。"""
    from vulnclaw.core.settings import settings

    assert hasattr(settings, "artifact_paths"), "settings 缺 artifact_paths ⇒ 生产者没有配置源"
    assert settings.artifact_paths == [], f"默认必须是空列表，实收 {settings.artifact_paths!r}"
    fld = type(settings).model_fields.get("artifact_paths")
    assert fld is not None and fld.alias == "ARTIFACT_PATHS", (
        "alias 必须是 ARTIFACT_PATHS（.env / 环境变量入口）"
    )


def test_executor_dispatches_artifact_scan_to_the_artifact_executor():
    """分发点必须走 `_execute_artifact_scan`（结构断言 + 反向对照）。"""
    from vulnclaw.ai.v100.phases import phases_executor as ex

    src = (SRC_ROOT / "ai" / "v100" / "phases" / "phases_executor.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    disp = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_execute_task":
            disp = node
            break
    assert disp is not None, "前置条件失效：找不到 _execute_task"

    lits = [n for n in ast.walk(disp) if isinstance(n, ast.Constant) and n.value == "artifact_scan"]
    assert lits, "_execute_task 里没有 artifact_scan 分支 ⇒ 任务会被当成 Unknown task type 丢掉"
    calls = [
        n for n in ast.walk(disp)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr == "_execute_artifact_scan"
    ]
    assert len(calls) == 1, f"分发必须恰好调用一次 _execute_artifact_scan，实收 {len(calls)} 次"
    assert "_execute_artifact_scan" in getattr(ex, "__all__", []), (
        "__all__ 缺 _execute_artifact_scan ⇒ 它不会挂到 orchestrator 上（注册 ≠ 接线）"
    )


def test_artifact_executor_delegates_instead_of_copying_the_accounting_tail():
    """`_execute_artifact_scan` 必须**委托** `_execute_global_scan`，不得复制记账逻辑。

    复制会造出"两处必须同步改"的新缺陷面 —— 本仓库已有双调用点不同步、
    被外层 except 吞成"全局扫描 xxx 失败"的事故（2026-09-19）。
    """
    src = (SRC_ROOT / "ai" / "v100" / "phases" / "phases_executor.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_execute_artifact_scan":
            fn = node
            break
    assert fn is not None, "前置条件失效：找不到 _execute_artifact_scan"

    deleg = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "_execute_global_scan"
    ]
    assert len(deleg) == 1, f"必须恰好委托一次 _execute_global_scan，实收 {len(deleg)} 次"

    seg = ast.unparse(fn)
    for forbidden in ("_gc_ledger", "record_run", "mark_task_done", "_record_engine_metric", "_add_finding"):
        assert forbidden not in seg, (
            f"_execute_artifact_scan 里出现了 {forbidden} ⇒ 记账逻辑被复制了一份，"
            "两处以后必然不同步；应改为委托 _execute_global_scan"
        )


def test_artifact_tasks_pass_the_url_scope_gate_via_the_no_host_branch():
    """行为：本地文件路径当 target **本来就能**通过 D2 闸门（走"无 host"分支）。

    ⚠️ 这条测试的来历值得记下：我**先是凭猜测**在 `_run_one_task` 里给 artifact 任务
    加了 D2 豁免，理由是"文件路径取不到 host ⇒ `_authority_allows` 必然拒绝 ⇒ 每轮被剔除"。
    实测是错的 —— `_engine_task_target_allowed` 在 host 为空时于 `:278` 直接放行
    （`return True, "目标无 host（相对路径，交由请求层判定）"`）。
    那个豁免因此是**死代码**，且有害（见下一条测试）。本测试把真实行为钉住，
    这样将来谁把 `:278` 改成 fail-closed，会立刻红，而不是让样本任务悄悄全部消失。
    """
    from vulnclaw.ai.v100.phases.phases_executor import _engine_task_target_allowed

    class _Orch:
        target = "https://scan.example.com/"
        targets = ["https://scan.example.com/"]

    artifact = r"C:\Users\39624\Downloads\sample.apk"
    allowed, reason = _engine_task_target_allowed(_Orch(), {
        "type": "artifact_scan",
        "engine": "re_static",
        "artifact": artifact,
        "target": artifact,
    })
    assert allowed is True, (
        f"本地样本路径没通过 D2（reason={reason!r}）⇒ 样本任务会被每轮剔除，"
        "生产者等于白接。请检查 `_engine_task_target_allowed` 的'无 host'分支"
    )
    assert "无 host" in reason or "相对路径" in reason, (
        f"放行理由变了（实收 {reason!r}）—— 请确认这是有意改动而不是回归"
    )


def test_d2_still_rejects_a_url_target_on_an_artifact_task():
    """**反向对照**：证明上面那条放行**没有削弱 D2**。

    构造一个"样本任务却带着外域 URL"的畸形任务 —— 必须被拒。
    若当初保留了我那个 artifact 豁免，这条会挂：畸形任务会整个绕过 D2。
    """
    from vulnclaw.ai.v100.phases.phases_executor import _engine_task_target_allowed

    class _Orch:
        target = "https://scan.example.com/"
        targets = ["https://scan.example.com/"]

    allowed, reason = _engine_task_target_allowed(_Orch(), {
        "type": "artifact_scan",
        "engine": "re_static",
        "artifact": r"C:\samples\sample.apk",
        "target": "https://evil.example.org/sample.apk",  # 畸形：样本任务不该有 URL
    })
    assert allowed is False, (
        "样本任务带着外域 URL 却被 D2 放行了 ⇒ D2 被削弱了（这正是'加豁免'的风险）。"
        f"reason={reason!r}"
    )


# --------------------------------------------------------------------------------------
# 行为端到端：驱动**真** `_execute_artifact_scan`，看引擎到底收到了什么
# --------------------------------------------------------------------------------------


class _CapturingEngine:
    """记录被调用时收到的 target 与 kwargs（扮演 re_static）。"""

    def __init__(self):
        self.seen: list = []

    async def scan(self, target, session=None, **kwargs):
        self.seen.append((target, kwargs))
        return [{
            "type": "re_pe_metadata",
            "url": target,
            "parameter": "",
            "severity": "info",
            "evidence": "probe",
        }]


class _Orch:
    """`_execute_global_scan` 需要的最小 orchestrator 替身。"""

    def __init__(self, target: str):
        self.target = target
        self.targets = [target]
        self.session = None
        self._incremental_scanned = set()
        self._resume_skip_done = False
        self._checkpoint = None
        self._seen_ut = set()
        self.findings: list = []
        self.metrics: list = []
        self.funnel_bumps: list = []

    def _dedup_key(self, r):
        return (r.get("url"), r.get("type"))

    def _add_finding(self, r, engine_name=None):
        self.findings.append((engine_name, r))

    def _funnel_bump(self, *a, **k):
        self.funnel_bumps.append((a, k))

    def _record_engine_metric(self, engine_name, elapsed, hit=False, error=False):
        self.metrics.append((engine_name, hit, error))


class _Ledger:
    def __init__(self):
        self.runs: list = []
        self.failed: list = []
        self.skipped: list = []

    def record_run(self, target, engine, findings=0, duration=0.0):
        self.runs.append((target, engine, findings))

    def record_failed(self, target, engine, reason):
        self.failed.append((target, engine, reason))

    def record_skipped(self, *a, **k):
        self.skipped.append((a, k))


def _wire_artifact_scan(monkeypatch, engine):
    from vulnclaw.ai.v100.phases import phases_executor as ex
    from vulnclaw.core.settings import settings as _settings

    ledger = _Ledger()
    monkeypatch.setattr(ex, "get_engine_by_name", lambda name: engine, raising=False)
    monkeypatch.setattr(ex, "_global_scan_endpoints", lambda orch: ["https://scan.example.com/"],
                        raising=False)
    monkeypatch.setattr(_settings, "incremental_scan", False, raising=False)
    # ⚠️ 签名是 `get_coverage_ledger(target=str(target))` —— 必须吃得下关键字参数，
    # 否则 lambda 抛 TypeError 会被 `except Exception: _gc_ledger = None` 静默吞掉，
    # 于是"账本没记账"看起来像被测代码的问题，实际是打桩姿势错了（本测试踩过一次）。
    monkeypatch.setattr("vulnclaw.core.coverage.get_coverage_ledger",
                        lambda **kw: ledger, raising=False)
    return ex, ledger


def test_artifact_scan_delivers_the_sample_path_not_the_url(monkeypatch):
    """**载重端到端**：引擎必须收到本地样本路径，而不是扫描 URL。

    这是整条生产者链路唯一能证明"接上了"的断言 —— 前面那些纯函数断言只证明
    "任务清单算得对"，证明不了"引擎真的拿到了样本"。
    """
    engine = _CapturingEngine()
    ex, ledger = _wire_artifact_scan(monkeypatch, engine)

    url = "https://scan.example.com/"
    artifact = r"C:\samples\sample.apk"
    orch = _Orch(url)
    asyncio.run(ex._execute_artifact_scan(orch, {
        "type": "artifact_scan",
        "engine": "re_static",
        "artifact": artifact,
        "target": artifact,
    }))

    assert engine.seen, "引擎根本没被调用 ⇒ 生产者链路断在最后一环"
    got_target, _kwargs = engine.seen[0]
    assert got_target == artifact, f"引擎收到的必须是样本路径，实收 {got_target!r}"
    assert got_target != url, (
        "引擎收到了扫描 URL ⇒ 会逐条告警 + 零产出，却在覆盖率统计里记成'已覆盖'"
    )
    # 产出必须真的进了结果集与账本（复用 _execute_global_scan 的记账语义）
    assert orch.findings and orch.findings[0][0] == "re_static", f"findings 未入库: {orch.findings}"
    assert orch.metrics == [("re_static", True, False)], f"指标异常: {orch.metrics}"
    assert ledger.runs == [(artifact, "re_static", 1)], f"账本未按样本路径记账: {ledger.runs}"
    assert ledger.failed == [], f"不该记失败: {ledger.failed}"


def test_artifact_scan_uses_the_artifact_field_when_task_has_no_target(monkeypatch):
    """钉住 `task["target"] = artifact` 那一句 —— 它只在任务缺 `target` 时才载重。

    上面的端到端测试在任务里同时给了 `artifact` 和 `target`，所以即使删掉执行器里
    `task["target"] = artifact` 那一句，它照样绿 ⇒ 有个洞。本测试只给 `artifact`，
    再让 orch 带着一个扫描 URL：引擎**必须**收到样本路径。
    """
    engine = _CapturingEngine()
    ex, _ledger = _wire_artifact_scan(monkeypatch, engine)

    url = "https://scan.example.com/"
    artifact = r"C:\samples\no_target_field.apk"
    orch = _Orch(url)
    asyncio.run(ex._execute_artifact_scan(orch, {
        "type": "artifact_scan",
        "engine": "re_static",
        "artifact": artifact,
        # 刻意不给 target —— 执行器必须自己补
    }))

    assert engine.seen, "引擎没被调用"
    got_target, _kwargs = engine.seen[0]
    assert got_target == artifact, (
        f"任务没带 target 时引擎收到 {got_target!r} ⇒ 执行器没有把 artifact 写进 target，"
        "`_execute_global_scan` 就会回落到扫描 URL"
    )
    assert got_target != url


def test_artifact_scan_without_a_path_warns_and_never_calls_the_engine(monkeypatch, caplog):
    """**反向对照**：无 `artifact` 且无 `target` 时，绝不许回落到 `self.target`（URL）。

    若没有 `_execute_artifact_scan` 里那道"artifact 为空 ⇒ 告警并返回"的闸门，
    `_execute_global_scan` 的 `task.get("target", self.target)` 会取到扫描 URL，
    于是离线引擎被拿去解析一个 URL —— 本测试正是钉住这道闸门。
    """
    engine = _CapturingEngine()
    ex, _ledger = _wire_artifact_scan(monkeypatch, engine)

    orch = _Orch("https://scan.example.com/")
    with caplog.at_level(logging.WARNING):
        asyncio.run(ex._execute_artifact_scan(orch, {
            "type": "artifact_scan",
            "engine": "re_static",
        }))

    assert engine.seen == [], (
        f"缺路径时引擎仍被调用，且收到 {engine.seen[0][0]!r} ⇒ 回落到了扫描 URL"
    )
    assert any("缺少 artifact 路径" in r.message for r in caplog.records), (
        f"必须留下可见告警（静默跳过正是本项目反复出现的失败模式）。实收: "
        f"{[r.message for r in caplog.records]}"
    )


# ---------------------------------------------------------------------------
# 第八组：生产者**发射块**的行为驱动（`phases_taskgen._emit_artifact_tasks`）
#
# 为什么要有这一组：上面第七组测的是两个**纯函数**与**执行器**，而"读 settings、
# 拿引擎集、发任务"这段发射块原本内联在近千行的 `_generate_tasks` 里，只能靠 AST
# 断言钉着（守卫只钉住一半）。已按仓库自己的先例（`_coverage_fallback_pool` 的
# docstring 明写"提成独立函数就是为了能被行为驱动"）提成可单独驱动的函数。
#
# ⚠️ 这一组同时钉住一个**会静默全崩**的接线：该函数**不进** `__all__`、被**裸调**。
# 若改成 `self._emit_artifact_tasks()`，`bind_phase_methods` 漏登记就是 AttributeError，
# 被 `_generate_tasks` 外层 except 吞掉 ⇒ 整个任务生成静默失败；而且 `tests/` 里有
# 4 个文件用 `_FakeSelf` 桩直接驱动 `_generate_tasks`，走绑定还会当场崩。
# ---------------------------------------------------------------------------


class _ArtQueue:
    """只记下 `add_task` 的调用（含 priority），不真入队。"""

    def __init__(self) -> None:
        self.calls: list = []

    async def add_task(self, task, priority=None):
        self.calls.append((task, priority))
        return True


class _ArtSelf:
    """`_emit_artifact_tasks` 只依赖 `self.task_queue` —— 替身只需要这一个属性。"""

    def __init__(self) -> None:
        self.task_queue = _ArtQueue()


def _artifact_registry():
    """一个混合注册表：2 个样本型 + 1 个目标型。"""

    class _E:
        def __init__(self, name, requires_artifact=False):
            self.name = name
            self.requires_artifact = requires_artifact

    return {
        "re_static": _E("re_static", True),
        "mobile_static": _E("mobile_static", True),
        "sqli": _E("sqli", False),
    }


def _emit(stub):
    from vulnclaw.ai.v100.phases import phases_taskgen

    return asyncio.run(phases_taskgen._emit_artifact_tasks(stub))


def test_emit_artifact_tasks_is_called_as_a_module_function_not_a_bound_method():
    """钉住调用姿势：裸调模块级函数，**不**依赖 `__all__` 绑定。

    走 `self._emit_artifact_tasks()` 有两条实测过的坑：
      ① `bind_phase_methods` 只绑 `__all__` 里的名字，漏登记就是 AttributeError，
         被 `_generate_tasks` 外层 except 吞掉 ⇒ 整个任务生成静默失败；
      ② `tests/` 里 4 个 `_FakeSelf` 桩直接驱动 `_generate_tasks`，桩上没有该方法
         ⇒ 当场 AttributeError（这条是本轮真实踩到的，不是推测）。
    所以这里断言"裸调 + 不在 __all__ 里"，并附带一个最小桩的可调用性证明。
    """
    import ast as _ast
    from pathlib import Path as _Path

    from vulnclaw.ai.v100.phases import phases_taskgen

    assert "_emit_artifact_tasks" not in phases_taskgen.__all__, (
        "它必须**不进** __all__：进了就会被 bind_phase_methods 绑成方法，"
        "于是又回到'漏登记即静默崩'与'_FakeSelf 桩崩'那两条路上"
    )
    src = _Path(phases_taskgen.__file__).read_text(encoding="utf-8")
    tree = _ast.parse(src)
    calls = [
        n for n in _ast.walk(tree)
        if isinstance(n, _ast.Call) and isinstance(n.func, _ast.Name)
        and n.func.id == "_emit_artifact_tasks"
    ]
    assert len(calls) == 1, f"裸调点应恰好 1 处，实收 {len(calls)} 处"
    assert _ast.unparse(calls[0].args[0]) == "self", (
        f"裸调必须把 self 传进去，实收 {_ast.unparse(calls[0].args[0])}"
    )
    # 最小桩（只有 task_queue）必须能直接驱动它 —— 这就是 _FakeSelf 那种桩的形态
    stub = _ArtSelf()
    assert _emit(stub) == 0


def test_emit_artifact_tasks_enqueues_path_times_engine(monkeypatch):
    """载重：2 个样本路径 × 2 个样本型引擎 ⇒ 4 条任务，且 target 是样本路径。"""
    monkeypatch.setattr(settings, "artifact_paths", [r"C:\s\a.apk", r"C:\s\b.elf"], raising=False)
    monkeypatch.setattr("vulnclaw.core.scanner.get_all_engines", _artifact_registry)

    stub = _ArtSelf()
    added = _emit(stub)

    assert added == 4, f"应发 4 条任务，实发 {added}"
    assert len(stub.task_queue.calls) == 4
    for task, priority in stub.task_queue.calls:
        assert task["type"] == "artifact_scan"
        assert task["priority"] == 6 and priority == 6
        assert task["engine"] in {"re_static", "mobile_static"}, (
            f"目标型引擎不该出现在样本任务里: {task['engine']}"
        )
        assert task["target"] == task["artifact"], "target 与 artifact 必须同值（见执行器说明）"
        assert task["target"] in {r"C:\s\a.apk", r"C:\s\b.elf"}, (
            f"target 必须是本地样本路径而不是 URL，实收 {task['target']!r}"
        )


def test_emit_artifact_tasks_is_silent_and_zero_when_no_paths(monkeypatch, caplog):
    """**反向对照**：没给 `--artifact` 时零任务、零日志（默认行为完全不变）。"""
    monkeypatch.setattr(settings, "artifact_paths", [], raising=False)

    stub = _ArtSelf()
    with caplog.at_level(logging.INFO):
        added = _emit(stub)

    assert added == 0
    assert stub.task_queue.calls == [], "没给样本路径却发了任务"
    noisy = [r.message for r in caplog.records if "样本" in str(r.message)]
    assert noisy == [], f"没给样本路径却打了样本相关日志: {noisy}"


def test_emit_artifact_tasks_warns_when_no_artifact_engine(monkeypatch, caplog):
    """给了路径但注册表里没有样本型引擎 ⇒ 必须**可见**（不许静默什么都没发生）。"""

    class _E:
        def __init__(self, name):
            self.name = name
            self.requires_artifact = False

    monkeypatch.setattr(settings, "artifact_paths", [r"C:\s\a.apk"], raising=False)
    monkeypatch.setattr(
        "vulnclaw.core.scanner.get_all_engines",
        lambda: {"sqli": _E("sqli")},
    )

    stub = _ArtSelf()
    with caplog.at_level(logging.WARNING):
        added = _emit(stub)

    assert added == 0
    assert stub.task_queue.calls == []
    assert any("requires_artifact=True" in str(r.message) for r in caplog.records), (
        f"必须留下可见告警（本项目的静默失败族）。实收: {[r.message for r in caplog.records]}"
    )


def test_emit_artifact_tasks_degrades_visibly_when_registry_unavailable(monkeypatch, caplog):
    """引擎集取不到 ⇒ 零任务 + 可见告警，**绝不抛**（不许把整轮扫描带崩）。"""
    monkeypatch.setattr(settings, "artifact_paths", [r"C:\s\a.apk"], raising=False)

    def _boom():
        raise RuntimeError("probe: registry unavailable")

    monkeypatch.setattr("vulnclaw.core.scanner.get_all_engines", _boom)

    stub = _ArtSelf()
    with caplog.at_level(logging.WARNING):
        added = _emit(stub)

    assert added == 0, "引擎集不可用时应退回 0 而不是抛"
    assert any("引擎集不可用" in str(r.message) for r in caplog.records), (
        f"必须留下可见告警。实收: {[r.message for r in caplog.records]}"
    )

