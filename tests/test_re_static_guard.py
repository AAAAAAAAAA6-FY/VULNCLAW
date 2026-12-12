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
import os
import shutil
import struct
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path

import pytest

from vulnclaw.core.dedupe import deterministic_dedupe, findings_fingerprint
from vulnclaw.core.settings import settings
from vulnclaw.engines.re_static_engine import MAGIC_DEX, MAGIC_ELF, MAGIC_PE, REStaticEngine

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[1]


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
    # 不写死"每个样本几条"：那会把实现细节钉进守卫，一加新 finding 就假红。
    # 要钉的性质是"身份不互相吞"与"同一样本可逐条合并"。
    deduped_both = deterministic_dedupe(fa + fb)[0]
    assert len({f["url"] for f in deduped_both}) == 2, "两个样本应保持为两个身份"
    assert len(deduped_both) == len(fa) + len(fb), "不同样本的产出被去重互相吞掉了"
    assert len(deterministic_dedupe(fa + fa)[0]) == len(fa), "同一样本两次应逐条合并回原样"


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
# 5. 机制级 AST 守卫：bytes 字面量不得含「真实反斜杠」——**正则模式除外**
#
# 2026-10-18 收窄。旧判据是「bytes 的值里出现 b'\\' 就判 offender」，它背后的
# 前提是「bytes 字面量里的反斜杠永远匹配不到真实文件字节」——这对**魔数/固定
# 字节模式**成立（作者本意是 `b"\x7fELF"` 这种真字节，却写成 `b"\\x7fELF"`，
# 值里于是多出一个反斜杠，必然匹配不到任何真实文件头），但对「用正则解析文本
# 表格」的场景**不成立**：`rb"...\t..."` 里的反斜杠是 `re` 的转义元字符，
# 正确且必需。旧判据把正确的正则当成写错的魔数，误报（实证见下面 docstring）。
# --------------------------------------------------------------------------

# `re` 模块中「第 1 个位置参数（或 `pattern=`）就是模式」的函数。
_RE_PATTERN_FUNCS = frozenset({
    "compile", "search", "match", "fullmatch", "findall", "finditer",
    "split", "sub", "subn",
})

# 只可能属于正则、不会出现在固定字节串里的标记（次要证据，见 _is_regex_shaped）。
#
# ⚠️ 2026-10-18 二次收紧（本轮）：上一版把 `[ ] | ^ $ * + {` 也算"正则专有"，是个洞。
# 实测 `X = b"\\x7fE[LF"`（值 = `\` + `x7fE[LF`）只因含一个 `[` 就被豁免、判成 clean
# —— 而它恰恰就是本守卫要抓的"误转义固定字节串"。`[` `]` 在手写表头里很常见
# （`b"\\x7fE[LF"` 就是），`^ $ * + { |` 在非正则文本里也不稀奇：
# **它们不能当作"这是正则"的证据**。
# 收紧后只留真正 regex-only 的构造：
#   · 分组构造 `(?:` 家族（`(?`）—— 固定字节串里出现 `(?` 只可能是正则；
#   · 字符类/边界/锚点/组引用转义 `\d \D \w \W \s \S \b \B \A \Z \g`
#     —— 这些在"反斜杠 + 字母"的字面量语义下没有意义，只有 `re` 会给它们语义。
# 代价（如实记，不隐藏）：`X = b"C:\\data\\"` 这种值里恰好出现 `\d` 的固定字节串仍会被
# 误豁免 —— 纯值判据无法区分"正则的 `\d`"与"字面反斜杠 + 字母 d"。这类残留由主证据
# 兜住精确路径：凡走了 `re.*` 调用点的模式一律先由主证据判定，与本次收紧无关。
_RE_ONLY_MARKS: tuple[bytes, ...] = (
    b"(?",
    b"\\d", b"\\D", b"\\w", b"\\W", b"\\s", b"\\S",
    b"\\b", b"\\B", b"\\A", b"\\Z", b"\\g",
)


# 名字绑定 / 容器元素追踪的最大递归深度（防 `A = [A]` 这类自引用绑定打转）。
_TRACK_DEPTH = 4


def _bind_assignment(target: ast.AST, value: ast.AST, bound: dict[str, list[ast.AST]]) -> None:
    """记录 `target = value`；元组目标按位置解包（字面量元组才解，其余不猜）。"""
    if isinstance(target, ast.Name):
        bound.setdefault(target.id, []).append(value)
    elif isinstance(target, (ast.Tuple, ast.List)) and target.elts:
        if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts):
            for sub, part in zip(target.elts, value.elts):
                _bind_assignment(sub, part, bound)


def _literal_elements(
    node: ast.AST, bound: dict[str, list[ast.AST]], depth: int = 0
) -> list[ast.AST]:
    """`for x in <node>` 里 x 可能取到的表达式；解析不出就返回 []（宁可判红，不猜）。

    支持：字面量容器（list/tuple/set，含 `*` 展开）、dict 迭代取键、名字绑定（含别名
    链）、`D.keys()` / `D.values()`。刻意**不做**任何"看起来像正则"的推测 ——
    这条路径是"精确证据"，宁可漏豁免也不许乱豁免。
    """
    if depth > _TRACK_DEPTH:
        return []
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out: list[ast.AST] = []
        for elt in node.elts:
            if isinstance(elt, ast.Starred):
                out.extend(_literal_elements(elt.value, bound, depth + 1))
            else:
                out.append(elt)
        return out
    if isinstance(node, ast.Dict):
        return [k for k in node.keys if k is not None]
    if isinstance(node, ast.Name):
        out = []
        for value in bound.get(node.id, ()):
            out.extend(_literal_elements(value, bound, depth + 1))
        return out
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        views = _mapping_views(node.func.value, bound, depth + 1)
        if views is not None:
            keys, values = views
            if node.func.attr == "values":
                return list(values)
            if node.func.attr == "keys":
                return list(keys)
    return []


def _mapping_views(
    node: ast.AST, bound: dict[str, list[ast.AST]], depth: int = 0
) -> tuple[list[ast.AST], list[ast.AST]] | None:
    """dict 视图：字面量 dict / 绑定到它的名字 / `.keys()` `.values()` `.items()`。

    返回 (keys, values)；不是 dict 形态就返回 None。只认字面量与名字传播，
    不认函数返回值 —— 那属于"猜"。
    """
    if depth > _TRACK_DEPTH:
        return None
    if isinstance(node, ast.Dict):
        keys = [k for k in node.keys if k is not None]
        values = [v for k, v in zip(node.keys, node.values) if k is not None]
        return keys, values
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"keys", "values", "items"}
    ):
        return _mapping_views(node.func.value, bound, depth + 1)
    if isinstance(node, ast.Name):
        keys: list[ast.AST] = []
        values: list[ast.AST] = []
        found = False
        for value in bound.get(node.id, ()):
            views = _mapping_views(value, bound, depth + 1)
            if views is not None:
                found = True
                keys.extend(views[0])
                values.extend(views[1])
        return (keys, values) if found else None
    return None


def _iterated_pairs(
    node: ast.AST, bound: dict[str, list[ast.AST]], depth: int = 0
) -> list[list[ast.AST]] | None:
    """元组目标（`for k, v in ...`）的逐分量展开；解析不出返回 None。

    支持 `.items()`、元组字面量列表（`PAIRS = [(a, b), ...]`）、`enumerate(X)`
    （索引位置用调用节点本身占位，它不是常量，不会污染判定）。
    """
    if depth > _TRACK_DEPTH:
        return None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "items"
    ):
        views = _mapping_views(node.func.value, bound, depth + 1)
        if views is None:
            return None
        keys, values = views
        return [[k, v] for k, v in zip(keys, values)]
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "enumerate"
        and len(node.args) == 1
    ):
        elts = _literal_elements(node.args[0], bound, depth + 1)
        return [[node, elt] for elt in elts] if elts else None
    if isinstance(node, (ast.List, ast.Tuple)):
        out: list[list[ast.AST]] = []
        for elt in node.elts:
            if isinstance(elt, (ast.Tuple, ast.List)):
                out.append(list(elt.elts))
            else:
                return None
        return out
    if isinstance(node, ast.Name):
        for value in bound.get(node.id, ()):
            got = _iterated_pairs(value, bound, depth + 1)
            if got is not None:
                return got
    return None


def _bind_iteration_target(
    target: ast.AST, iterable: ast.AST, bound: dict[str, list[ast.AST]], depth: int = 0
) -> None:
    """把 `for <target> in <iterable>` 的目标名字接到它可能取到的表达式上。"""
    if depth > _TRACK_DEPTH:
        return
    if isinstance(target, ast.Name):
        for elt in _literal_elements(iterable, bound, depth + 1):
            bound.setdefault(target.id, []).append(elt)
        return
    if isinstance(target, (ast.Tuple, ast.List)) and target.elts:
        pairs = _iterated_pairs(iterable, bound, depth + 1)
        if pairs is None:
            return
        for sub, parts in zip(target.elts, pairs):
            if isinstance(sub, ast.Name):
                for part in parts:
                    bound.setdefault(sub.id, []).append(part)
            elif isinstance(sub, (ast.Tuple, ast.List)):
                for sub_sub, part in zip(sub.elts, parts):
                    _bind_assignment(sub_sub, part, bound)


def _regex_pattern_constant_ids(tree: ast.AST) -> set[int]:
    r"""``id()`` 集合：被当作正则模式使用的常量表达式（含名字绑定传播）。

    主证据，三条都可机械判定、不依赖任何命名习惯：
      1. 使用点：``re.<func>(X)``，或 ``from re import <func>`` 之后的
         ``<func>(X)`` —— X 位于第 1 个位置参数或 ``pattern=X`` ⇒ X 是模式；
      2. 传播：``NAME = X`` 且 NAME 出现在上面的模式位 ⇒ X 也是模式（跟随
         别名链 ``NAME1 = NAME2``，用工作表闭包收敛）；
      3. **容器元素**（2026-10-18 二次收紧时补强）：模式攒在 list/tuple/set/dict
         里再经迭代/解包取出编译时，把容器元素接到迭代变量上 —— 支持
         ``for p in PATTERNS:``、``for k, v in D.items():``、``for _i, p in
         enumerate(PATTERNS):``、``for p in D.values():``，以及 ``re.compile(P[0])``
         / ``re.compile(*PATTERNS)`` 这两种"取出即模式"的用法。

    为什么必须有 2：模式写成模块常量再 ``re.compile(_RX)`` 是更常见的重构形态，
    只认内联会把这种写法误判成 offender。

    为什么必须有 3（本轮新增，并**替换**掉原先靠 ``_is_regex_shaped()`` 兜底的
    那部分职责）：旧版让 ``_is_regex_shaped()`` 用"含 ``[`` 就算正则"来兜容器形态，
    这条启发式被证明会豁免 ``b"\\x7fE[LF"``（因为它也含 ``[``）—— 即**用一个洞
    去堵另一个洞**。现在改成精确追踪容器元素；``_is_regex_shaped()`` 只保留给
    "模式交给非 ``re`` 的消费者"这种无调用点可跟的形态。

    已知边界（不隐藏）：容器来自函数返回值（``PATTERNS = load_patterns()``）、
    ``zip``/条件表达式/``*args`` 转发、类属性容器等仍不经过调用点，本函数看不到；
    这类形态由 ``_is_regex_shaped()`` 兜底 —— 兜不住就判红（要求作者显式表态），
    **不再用"含 ``[`` 即豁免"这种会放过真实误转义的宽判据**。
    """
    bound: dict[str, list[ast.AST]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                _bind_assignment(target, node.value, bound)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            _bind_assignment(node.target, node.value, bound)
        elif isinstance(node, ast.NamedExpr):
            _bind_assignment(node.target, node.value, bound)
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            # `withitem` 的两个字段是 context_expr / optional_vars（没有 `.value`）。
            _bind_assignment(node.optional_vars, node.context_expr, bound)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            _bind_iteration_target(node.target, node.iter, bound)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for gen in node.generators:
                _bind_iteration_target(gen.target, gen.iter, bound)

    re_imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "re":
            for alias in node.names:
                re_imported.add(alias.asname or alias.name)

    ids: set[int] = set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            is_pattern_call = func.value.id == "re" and func.attr in _RE_PATTERN_FUNCS
        elif isinstance(func, ast.Name):
            is_pattern_call = func.id in re_imported and func.id in _RE_PATTERN_FUNCS
        else:
            is_pattern_call = False
        if not is_pattern_call:
            continue
        arg: ast.AST | None = node.args[0] if node.args else None
        if arg is None:
            arg = next((kw.value for kw in node.keywords if kw.arg == "pattern"), None)
        if arg is None:
            continue
        if isinstance(arg, ast.Name):
            ids.add(id(arg))
            names.add(arg.id)
        elif isinstance(arg, ast.Starred) and isinstance(arg.value, ast.Name):
            # `re.compile(*PATTERNS)` ⇒ 容器的元素是模式
            ids.add(id(arg.value))
            for value in bound.get(arg.value.id, ()):
                for elt in _literal_elements(value, bound):
                    ids.add(id(elt))
        elif isinstance(arg, ast.Subscript) and isinstance(arg.value, ast.Name):
            # `re.compile(PATTERNS[0])` ⇒ 容器的元素是模式
            ids.add(id(arg.value))
            for value in bound.get(arg.value.id, ()):
                for elt in _literal_elements(value, bound):
                    ids.add(id(elt))
        else:
            ids.add(id(arg))

    pending = list(names)
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for value in bound.get(name, ()):
            ids.add(id(value))
            if isinstance(value, ast.Name):
                pending.append(value.id)
    return ids


def _is_regex_shaped(value: bytes) -> bool:
    r"""次要证据：值里含**只可能属于正则**的标记 ⇒ 视为模式（不是 offender）。

    用途：模式交给**非 ``re`` 的消费者**（第三方库自己 compile、或攒在容器里
    从未经过 ``re.*`` 调用点）时，主证据跟不到，这里兜一层。

    ⚠️ 2026-10-18 二次收紧：上一版把 ``[ ] | ^ $ * + {`` 也算正则标记，于是
    ``b"\\x7fE[LF"`` 只因含 ``[`` 就被判 clean —— **它正是本守卫要抓的误转义
    魔数**。现在只认 ``(?`` 与 ``\d \D \w \W \s \S \b \B \A \Z \g``；这些标记
    在"字面反斜杠 + 字母"的语义下没有意义，只有 ``re`` 会给它们语义。
    """
    return any(mark in value for mark in _RE_ONLY_MARKS)


def _backslash_bytes_constants_in(tree: ast.AST) -> list[tuple[int, str]]:
    r"""返回 (行号, 源码) —— 值里含真实反斜杠字节、且**不是正则模式**的 bytes 常量。

    判据（2026-10-18）::

        offender = 值里含 b"\\"
                   且 id(node) 不在 _regex_pattern_constant_ids(tree)
                   且 不满足 _is_regex_shaped(node.value)

    ---- 为什么必须给正则留口子：实测，不是推断 ----
    `src/vulnclaw/engines/re_static_engine.py:439`（`_parse_go_buildinfo`）有::

        _rx = re.compile(rb"(?:^|\n)(dep|mod)\t([^\t\n\r]+)\t(v[0-9][^\t\n\r]*)")

    它解析 Go 二进制里内嵌的 buildinfo 文本表（`dep<TAB>module<TAB>version<TAB>h1:hash`）。
    把该字面量的值**原样从 AST 取出**（不改一个字节），在真实样本
    `b"dep\tgithub.com/gin-gonic/gin\tv1.9.1\th1:abcd=\nmod\tgolang.org/x/text\tv0.14.0\th1:xyz=\n"`
    上实测（2026-10-18，pytest 9.1.1，本仓 venv）：
      * 当前写法（`\t` = 反斜杠 + t 两个字节）⇒ **匹配 2 行**，两组
        `(dep|mod, module, version)` 全部正确取出；
      * 把每个反斜杠翻倍（即旧守卫要求的 `rb"...\\t..."` 语义：匹配「反斜杠 +
        字面 t」两个字符）⇒ **匹配 0 行**。
    两个模式里**都不含真实 TAB 字节**（hex 分别以 `5c74` / `5c5c74` 表示 tab 位）
    ——`\t` 就是 `re` 的制表符转义，这是**唯一正确**的写法。旧判据把它判红，
    等于要求作者把它改成**功能失效**的写法。

    已知边界（不隐藏）：若某处**故意**要匹配一个真实反斜杠字节（例如
    `SEP = b"\\"`、或 `b"\\\\"`）且没走正则路径，本守卫仍会报出来 —— 它无法从
    字节值本身区分「误转义」与「故意字面反斜杠」。当前 src/ 下没有这种形态
    （302 文件命中 0）；真出现时应当带着理由显式放行，而不是把守卫放宽回
    一刀切（那会连真实误转义一起放过）。

    已知边界二（2026-10-18 二次收紧的代价，如实记）：次要证据收窄到只认 `(?` 与
    `\d \D \w \W \s \S \b \B \A \Z \g` 之后，攒在容器里、**又从未经过任何 `re.*`
    调用点**（或经过主证据追踪不到的形态）的正则，若它只含 `[ ] ^ $ * + { |`
    而没有任何 regex-only 转义，会被判红。这是**有意**的取舍：判红时作者只需把它
    接到调用点（主证据即精确覆盖）或显式表态；而放宽回「含 `[` 即豁免」会重新
    放过 `b"\\x7fE[LF"` —— 那正是本轮补的洞。宁可要求显式表态。
    """
    regex_ids = _regex_pattern_constant_ids(tree)
    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, bytes):
            continue
        if b"\\" not in node.value:
            continue
        if id(node) in regex_ids or _is_regex_shaped(node.value):
            continue
        hits.append((node.lineno, ast.unparse(node)))
    return hits


def _backslash_bytes_constants(source: str) -> list[tuple[int, str]]:
    """单段源码入口（保留原签名；反向对照与牙齿实验都走这里，保证同一条判据）。"""
    return _backslash_bytes_constants_in(ast.parse(source))


def test_guard_detector_has_teeth():
    """守卫自身的反向对照：这个检测器必须能抓到已知坏样本。"""
    bad = 'MAGIC = b"\\\\x7fELF"\n'
    assert _backslash_bytes_constants(bad), "检测器对已知坏样本无反应（守卫本身是假绿）"
    good = 'MAGIC = bytes.fromhex("7f454c46")\n'
    assert not _backslash_bytes_constants(good)


def test_no_backslash_bytes_literals_in_source_tree():
    r"""全仓：`b"\\x.."` 形式的**固定字节串误转义**一个都不许有（正则模式不算）。

    收窄依据与实证见 `_backslash_bytes_constants_in()` 的 docstring：2026-10-18
    发现旧判据把 `re_static_engine.py:439` 那个**功能正确**的 Go buildinfo
    正则判红，而旧判据要求的写法在同一真实样本上匹配 0 行。

    基线是 0：2026-10-09 实测 277 文件 0 命中；2026-10-18 收窄后 302 文件仍 0 命中。
    `scanned > 200` 是**防假绿锚点**：守卫被削弱成空转（SRC_ROOT 写错、rglob 变形、
    收窄条件写成恒真…）时扫描数会塌下来，这里必须红。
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
        for lineno, snippet in _backslash_bytes_constants_in(tree):
            offenders.append(
                f"{path.relative_to(SRC_ROOT.parent.parent)}:{lineno}: {snippet}"
            )
    assert scanned > 200, f"扫描文件数异常偏少（{scanned}），守卫可能失明"
    assert offenders == [], (
        "bytes 字面量含真实反斜杠、且不是正则模式"
        "（固定字节串里这必然是误转义，永远匹配不到真实文件头）：\n"
        + "\n".join(offenders)
    )


class TestBackslashBytesGuardHasTeeth:
    """反向对照 —— 证明收窄后的判据**两个方向都会响**，不是恒绿也不是恒红。

    全部样本都走真守卫用的同一个函数 `_backslash_bytes_constants()`，
    所以这不是「另一段没人用的代码在自证」。
    """

    def test_reports_a_wrongly_escaped_magic(self):
        """正对照（必须红）：魔数里把真字节写成了字面反斜杠。"""
        bad = r'''
MAGIC_ELF = b"\\x7fELF"
MAGIC_PNG = b"\\x89PNG\\r\\n\\x1a\\n"
'''
        hits = _backslash_bytes_constants(bad)
        assert len(hits) == 2, f"真实的误转义被漏掉 ⇒ 守卫没有牙齿: {hits}"

    def test_reports_a_backslash_bytes_literal_that_is_not_a_regex(self):
        """正对照：同一个值，不做正则用时必须报出来（隔离出「使用点」这一判据）。"""
        bad = r'''
GO_TAB = rb"a\tb"
'''
        assert _backslash_bytes_constants(bad), (
            "非正则用途的 bytes 字面量含真实反斜杠却没被报 ⇒ 收窄过头了"
        )

    def test_a_plain_real_magic_is_not_reported(self):
        """负对照（必须绿）：正确写法里根本没有反斜杠字节，不该报。"""
        good = r'''
MAGIC_ELF = b"\x7fELF"
SEP = b"\t"
'''
        assert _backslash_bytes_constants(good) == []

    def test_an_inline_regex_pattern_is_not_reported(self):
        """负对照（必须绿）：恰恰是 2026-10-18 误报的那个真实形态。"""
        good = r'''
import re
_rx = re.compile(rb"(?:^|\n)(dep|mod)\t([^\t\n\r]+)\t(v[0-9][^\t\n\r]*)")
'''
        assert _backslash_bytes_constants(good) == [], (
            "Go buildinfo 正则又被误报 ⇒ 收窄没生效"
        )

    def test_a_named_regex_pattern_is_not_reported(self):
        """负对照（必须绿）：模式先绑名字再 compile（一跳传播）。"""
        good = r'''
import re
_GO_RX = rb"(?:^|\n)(dep|mod)\t([^\t\n\r]+)"
_rx = re.compile(_GO_RX, re.MULTILINE)
_rx2 = re.compile(pattern=rb"a\tb")
'''
        assert _backslash_bytes_constants(good) == []

    def test_a_regex_shaped_literal_in_a_container_is_not_reported(self):
        """负对照（必须绿）：模式攒在容器里**再迭代编译**（主证据跟到容器元素）。

        ⚠️ 2026-10-18 二次收紧：本条原先只有 `PATTERNS = [rb"^dep\t", ...]` 一行、
        没有任何消费点 —— 那时它绿的**唯一**原因是次要证据里"含 `[` 即豁免"。
        而那条宽判据同时豁免了 `b"\\x7fE[LF"`（本轮补的洞）。既然洞必须堵，
        这条就改成它 docstring 一直在说的真实形态：**迭代后 compile**。此时靠
        主证据（容器元素追踪）判绿，不再依赖任何宽启发式 —— 换句话，这条测试
        从"钉住豁免"变成"钉住精确追踪"。
        """
        good = r'''
import re
PATTERNS = [rb"^dep\t", rb"mod\t[^\t]+"]
for _p in PATTERNS:
    re.compile(_p)
'''
        assert _backslash_bytes_constants(good) == []

    def test_the_regex_exemption_does_not_swallow_a_magic(self):
        """交叉对照：正则放行不能顺手放过真实误转义（两条判据互不越界）。"""
        mixed = r'''
import re
_rx = re.compile(rb"(?:^|\n)dep\t")
MAGIC = b"\\x7fELF"
'''
        hits = _backslash_bytes_constants(mixed)
        assert len(hits) == 1, f"正则放行连魔数一起放过了 ⇒ 收窄过头: {hits}"
        assert "x7f" in hits[0][1]


# --------------------------------------------------------------------------
# 5b. 2026-10-18 二次收紧的验收 —— 补次要证据 `_is_regex_shaped` 的洞
#
# 上一轮把守卫收窄成「主证据（精确）+ 次要证据（启发式兜底）」两级，方向对，但次要
# 证据的标记集定宽了：`[ ] | ^ $ * + {` 也被当成"正则专有"。于是
#
#     X = b"\\x7fE[LF"        # 值 = 0x5c 78 37 66 45 5b 4c 46
#
# 只因值里含一个 `[` 就被判 clean —— 而它恰恰就是本守卫存在的理由：**误转义的固定
# 字节串**（作者本意是 `\x7f` 开头，写成非 raw 字面量后多出一个反斜杠字节，永远匹配
# 不到真实文件头）。本组四条断言 = 那个洞 + 它的三面边界；另外把"容器元素"改由
# **主证据精确追踪**（原先靠宽启发式兜），并显式钉住收窄本身。
#
# 命名刻意**不含** teeth/Teeth：好让 `-k "teeth or Teeth"` 仍然精确选到既有的 12 条，
# 新增断言不改变那条命令的口径（既有 12 条的口径要能独立复现）。
# --------------------------------------------------------------------------


class TestRegexExemptionIsNotOverBroad:
    """次要证据收窄的四个方向 —— 每个方向都要会响，不许恒绿也不许恒红。"""

    def test_a_mis_escaped_magic_hiding_behind_a_bracket_is_reported(self):
        r"""**洞的正面**：`X = b"\\x7fE[LF"` 必须判 OFFENDER。

        值 = `0x5c 78 37 66 45 5b 4c 46`（反斜杠 + `x7fE[LF`）。旧判据判 clean 的
        **唯一**原因是值里含 `[`；这就是本轮要补的洞。
        """
        src = 'X = b"\\\\x7fE[LF"\n'  # Python 源码：X = b"\\x7fE[LF"
        value = ast.parse(src).body[0].value.value  # type: ignore[attr-defined]
        assert value == b"\\x7fE[LF", f"用例自身的字节值写错了: {value!r}"
        assert b"[" in value, "用例前提失效：这个洞里 `[` 是关键（旧判据正是靠它豁免）"
        assert _backslash_bytes_constants(src), (
            "含 `[` 的误转义魔数又被判 clean ⇒ 次要证据仍然过宽（洞没堵上）。"
            "值里的 `[` 不是'这是正则'的证据 —— 手写表头里 `[` 很常见"
        )

    def test_a_literal_backslash_path_is_still_reported(self):
        r"""边界二：非 raw 字面量里真想要字面反斜杠（`X = b"C:\\temp\\"`）必须**仍**判红。

        它同时含真实反斜杠字节与 `\\`，是旧判据的正当命中面；收窄次要证据不能顺手
        把它放过（否则守卫从"误报"直接翻成"失明"）。
        """
        src = 'X = b"C:\\\\temp\\\\"\n'  # Python 源码：X = b"C:\\temp\\"
        value = ast.parse(src).body[0].value.value  # type: ignore[attr-defined]
        assert value == b"C:\\temp\\", f"用例自身的字节值写错了: {value!r}"
        assert value.count(b"\\") == 2, "用例前提失效：应含 2 个真实反斜杠字节"
        assert _backslash_bytes_constants(src), (
            "值为 `C:\\temp\\` 的字面量被判 clean ⇒ 收紧过头，守卫失明了"
        )

    def test_the_plain_mis_escaped_magic_is_still_reported(self):
        r"""边界三：收窄后 `X = b"\\x7fELF"` **不得**被放过（这是初版 bug 的形态）。"""
        src = 'X = b"\\\\x7fELF"\n'  # Python 源码：X = b"\\x7fELF"
        value = ast.parse(src).body[0].value.value  # type: ignore[attr-defined]
        assert value == b"\\x7fELF", f"用例自身的字节值写错了: {value!r}"
        assert _backslash_bytes_constants(src), (
            "最经典的误转义魔数被判 clean ⇒ 收窄把真正的命中面一起削掉了"
        )

    def test_a_compiled_named_pattern_is_still_clean(self):
        r"""边界四：主证据覆盖的真实正则形态（先绑名字再 compile）必须**仍**判 clean。"""
        src = 'import re\nP = rb"\\d+"\nX = re.compile(P)\n'  # 源码：P = rb"\d+"
        tree = ast.parse(src)
        const = next(
            n for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, bytes)
        )
        assert const.value == b"\\d+", f"用例自身的字节值写错了: {const.value!r}"
        assert id(const) in _regex_pattern_constant_ids(tree), (
            "主证据没跟到 `P = rb\"...\"` + `re.compile(P)` ⇒ 精确路径退化了"
        )
        assert _backslash_bytes_constants(src) == [], (
            "收窄后把主证据覆盖的真实正则形态重新判红 ⇒ 误报回来了"
        )

    def test_the_second_evidence_only_marks_regex_only_constructs(self):
        r"""直接钉住收紧本身：非 regex-only 的字符不再是"这是正则"的证据。

        这条是上一条洞的**机制级**镜像 —— 它不测某个具体用例，测标记集语义：
        `[ ] | ^ $ * + {` 必须已经**不在**标记集里，而 `(?` 与 `\d \w \b \A \Z`
        这些必须**还**在（否则次要证据被砍成空转，等于换个方向失明）。
        """
        # 必须不再构成豁免理由（旧口径的四个典型）
        assert not _is_regex_shaped(b"\\x7fE[LF"), "`[` 又成了豁免理由 ⇒ 洞没堵上"
        assert not _is_regex_shaped(b"^dep\\t"), "`^` 又成了豁免理由 ⇒ 洞没堵上"
        assert not _is_regex_shaped(b"mod\\t[^\\t]+"), "`[ ] ^ +` 又成了豁免理由 ⇒ 洞没堵上"
        assert not _is_regex_shaped(b"a|b*{2}$"), "`| * { $` 又成了豁免理由 ⇒ 洞没堵上"
        # 反向对照：真正的 regex-only 构造仍必须被认出来（不能砍成空转）
        assert _is_regex_shaped(rb"(?:^|\n)dep\t"), r"`(?` 不再算正则证据 ⇒ 次要证据空转"
        assert _is_regex_shaped(rb"\d+"), r"`\d` 不再算正则证据 ⇒ 次要证据空转"
        assert _is_regex_shaped(rb"\bword\b"), r"`\b` 不再算正则证据 ⇒ 次要证据空转"
        assert _is_regex_shaped(rb"\Aabc\Z"), r"`\A \Z` 不再算正则证据 ⇒ 次要证据空转"

    def test_container_elements_are_tracked_by_the_primary_evidence(self):
        r"""收紧后，容器内正则改由**主证据**精确覆盖（不再靠宽启发式）。

        下面这些字面量只含 `[ ] ^ +` 这类**非** regex-only 字符，所以它们能判绿
        **只可能**是因为主证据跟到了容器元素。覆盖四条真实取出路径：
        `for p in LIST` / `for v in D.values()` / `for k, v in D.items()` /
        `for i, v in enumerate(LIST)` / `re.compile(*LIST)` / `re.compile(LIST[0])`。
        """
        good = r'''
import re
VALUES = [rb"^dep\t", rb"mod\t[^\t]+"]
BY_NAME = {"a": rb"^dep\t", "b": rb"mod\t[^\t]+"}
for _v in VALUES:
    re.compile(_v)
for _v in BY_NAME.values():
    re.compile(_v)
for _k, _v in BY_NAME.items():
    re.compile(_v)
for _i, _v in enumerate(VALUES):
    re.compile(_v)
re.compile(*VALUES)
re.compile(VALUES[0])
'''
        assert _backslash_bytes_constants(good) == [], (
            "容器内正则被重新判红 ⇒ 主证据没跟到容器元素（不许改用放宽启发式来兜）"
        )

    def test_an_unconsumed_container_of_bracket_only_patterns_is_reported_on_purpose(self):
        r"""有意留下的代价，写下来 —— 免得下一个人当回归"修"掉它。

        只含 `[ ] ^ $ * + { |`、且**没有任何消费点**的容器字面量现在会判红。这不是
        回归：判红的出路是把它接到 `re.*` 调用点（主证据随即精确覆盖，见上一个测试），
        而放宽回「含 `[` 即豁免」会重新放过 `b"\\x7fE[LF"`。两害相权，要求显式表态。
        """
        unconsumed = r'''
PATTERNS = [rb"^dep\t", rb"mod\t[^\t]+"]
'''
        assert _backslash_bytes_constants(unconsumed) != [], (
            "无消费点的容器又被豁免了 ⇒ 次要证据被放宽回宽口径，`b\"\\\\x7fE[LF\"` 那个洞会重启"
        )
        # 出路：接上调用点 ⇒ 立刻精确判绿
        consumed = unconsumed + 'import re\nfor _p in PATTERNS:\n    re.compile(_p)\n'
        assert _backslash_bytes_constants(consumed) == [], (
            "接上调用点后仍判红 ⇒ 主证据的容器追踪没生效（这条出路必须是通的）"
        )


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
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _coverage_fallback_pool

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
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _coverage_fallback_pool
    from vulnclaw.engines import ENGINE_REGISTRY

    assert "re_static" in ENGINE_REGISTRY, "前置条件失效：re_static 没注册，本断言就没意义了"
    pool = _coverage_fallback_pool({}, ENGINE_REGISTRY)
    assert pool, "池为空说明推导逻辑坏了（不是本测试要证明的事）"
    assert "re_static" not in pool, (
        f"re_static 出现在真实兜底池里 ⇒ 每轮扫描都会拿 URL 调它。当前池大小={len(pool)}"
    )


def test_coverage_fallback_pool_degrades_safely_on_bad_registry():
    """注册表形态异常时**退化**为"只跑参数级池"，绝不因新机制少跑核心引擎。"""
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _coverage_fallback_pool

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
         / "ai" / "orchestration" / "phases" / "phases_taskgen.py")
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
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _artifact_engines_from_registry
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
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _artifact_engines_from_registry

    assert _artifact_engines_from_registry(as_dict) == ["sample_x"]
    assert _artifact_engines_from_registry(as_iter) == ["sample_x"]
    # 去重：同一引擎在注册表里出现两次只算一个
    assert _artifact_engines_from_registry([_Sample(), _Sample()]) == ["sample_x"]


def test_artifact_engine_lookup_degrades_visibly_not_silently():
    """形态异常 / 空注册表 ⇒ 必须返回 []（由调用方打可见告警），绝不抛。"""
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _artifact_engines_from_registry

    class _Boom:
        @property
        def name(self):
            raise RuntimeError("模拟取 name 就炸")

    assert _artifact_engines_from_registry(None) == []
    assert _artifact_engines_from_registry({}) == []
    assert _artifact_engines_from_registry({"boom": _Boom()}) == []
    assert _artifact_engines_from_registry([_Boom()]) == []


def test_artifact_scan_tasks_are_the_cartesian_product():
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _artifact_scan_tasks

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
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _artifact_scan_tasks

    tasks = _artifact_scan_tasks(["C:/s/a.apk"], ["re_static"])
    assert len(tasks) == 1
    t = tasks[0]
    assert t["target"] == "C:/s/a.apk", f"target 必须等于样本路径，实收 {t['target']!r}"
    assert t["target"] == t["artifact"], "target 与 artifact 必须同值（执行器据此硬保证）"
    assert not str(t["target"]).startswith(("http://", "https://")), "target 不能是 URL"


def test_artifact_scan_tasks_empty_inputs_produce_nothing():
    """反向对照：空路径 / 空引擎集 / 空白串 ⇒ 零任务（默认行为完全不变）。"""
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _artifact_scan_tasks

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
    from vulnclaw.ai.orchestration.phases import phases_executor as ex

    src = (SRC_ROOT / "ai" / "orchestration" / "phases" / "phases_executor.py").read_text(encoding="utf-8")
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
    src = (SRC_ROOT / "ai" / "orchestration" / "phases" / "phases_executor.py").read_text(encoding="utf-8")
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
    from vulnclaw.ai.orchestration.phases.phases_executor import _engine_task_target_allowed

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
    from vulnclaw.ai.orchestration.phases.phases_executor import _engine_task_target_allowed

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
    from vulnclaw.ai.orchestration.phases import phases_executor as ex
    from vulnclaw.core.settings import settings as _settings

    ledger = _Ledger()
    monkeypatch.setattr(ex, "get_engine_by_name", lambda name: engine, raising=False)
    # 2026-10-21：同 _global_scan_endpoints 的 keep_query 关键字参数，桩必须吃得下 **_kw。
    monkeypatch.setattr(ex, "_global_scan_endpoints", lambda orch, **_kw: ["https://scan.example.com/"],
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
    from vulnclaw.ai.orchestration.phases import phases_taskgen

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

    from vulnclaw.ai.orchestration.phases import phases_taskgen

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


# --------------------------------------------------------------------------
# 6. Mach-O（LIEF 通路）—— 接入前所有 Apple 二进制都静静落进兜底，无人发现
# --------------------------------------------------------------------------
def _require(module: str, capability: str) -> None:
    """本机必须真的能 import；缺失时 **fail 而不是 skip**。

    照抄 `tests/test_jwt_weak_secret.py:105` 的教训（2026-10-06）：那里原实现用
    `pytest.importorskip` ⇒ 缺 PyJWT 时整组"跳过" ⇒ **CI 全绿而能力是关的**，
    正是"依赖缺失 ⇒ 静默失能 ⇒ 回归看不见"的事故形态。守卫绝不能重蹈覆辙。

    依赖已声明在 `pyproject.toml` 的 `[project.optional-dependencies].re`，
    CI 的测试作业装 `.[full,re]`（`lief` / `yara-x` 在 cp311/cp312 上都有
    manylinux 轮子，实测查过 PyPI）。

    修复：`pip install -e ".[re]"`
    """
    try:
        __import__(module)
    except ImportError as exc:
        pytest.fail(
            f"{module} 不可 import —— {capability} 能力在本环境已关闭。\n"
            f'  修复：pip install -e ".[re]"\n'
            f"  原始错误：{exc}\n"
            "  注意：本条刻意 fail 而非 skip —— 依赖缺失是能力静默失能，"
            "绝不能以'跳过'形式伪装成通过。"
        )


_MH_MAGIC_64 = 0xFEEDFACF
_MH_MAGIC_32 = 0xFEEDFACE
_CPU_TYPE_ARM64 = 0x0100000C
_MH_EXECUTE = 2
_MH_PIE = 0x00200000


def _macho_bytes(flags: int = 0, magic: int = _MH_MAGIC_64, cpu: int = _CPU_TYPE_ARM64) -> bytes:
    """手造一个 32 字节的 Mach-O 头。

    这不是"近似值"：实测 LIEF 能把它当成真 Mach-O 解析（format=FORMATS.MACHO、
    header.cpu_type=CPU_TYPE.ARM64），所以不需要真 iOS 样本来证明接线是活的。
    """
    return struct.pack("<IiiIIIII", magic, cpu, 0, _MH_EXECUTE, 0, 0, flags, 0)


def _write_macho(path: Path, flags: int = 0, magic: int = _MH_MAGIC_64) -> None:
    path.write_bytes(_macho_bytes(flags=flags, magic=magic))


def test_real_macho_reaches_macho_branch(tmp_path):
    """真 Mach-O 必须走到 `re_macho_metadata`（接入前它只会得到兜底 finding）。"""
    _require("lief", "Mach-O 元数据与跨格式加固检查")
    artifact = tmp_path / "sample.macho"
    _write_macho(artifact)

    findings = asyncio.run(REStaticEngine().scan(str(artifact), None))

    types = _types(findings)
    assert "re_macho_metadata" in types, f"Mach-O 分支不可达，实收 types={types}"
    macho = next(f for f in findings if f["type"] == "re_macho_metadata")
    evidence = macho["evidence"]
    # 字段名是实测的：Mach-O 用 cpu_type / file_type，**没有** machine_type。
    assert "cpu_type=CPU_TYPE.ARM64" in evidence, evidence
    assert "file_type=FILE_TYPE.EXECUTE" in evidence, evidence
    assert "bits=64" in evidence, evidence
    assert macho["method"] == "STATIC"


def test_macho_is_not_served_by_the_generic_fallback(tmp_path):
    """**反向对照**：接入 LIEF 之前，真 Mach-O 只会得到 `re_artifact_metadata`。"""
    _require("lief", "Mach-O 元数据与跨格式加固检查")
    artifact = tmp_path / "sample.macho"
    _write_macho(artifact)

    types = _types(asyncio.run(REStaticEngine().scan(str(artifact), None)))

    assert "re_artifact_metadata" not in types, (
        "Mach-O 又掉回兜底路径了 —— 说明 LIEF 通路断了（这正是接入前的旧行为）"
    )


def test_java_class_magic_does_not_claim_macho(tmp_path, caplog):
    """**反向对照**：`cafebabe` 同时是 Java class 文件魔数。

    实测 LIEF 对 Java class 形状的输入返回 None，所以绝不许冒充 Mach-O 结论。
    """
    _require("lief", "Mach-O 元数据与跨格式加固检查")
    artifact = tmp_path / "Something.class"
    artifact.write_bytes(bytes.fromhex("cafebabe") + bytes(60))

    with caplog.at_level(logging.WARNING):
        findings = asyncio.run(REStaticEngine().scan(str(artifact), None))

    types = _types(findings)
    assert "re_macho_metadata" not in types, "Java class 文件被冒充成了 Mach-O"
    assert "re_artifact_metadata" in types, "既没认出格式，就必须给兜底身份 finding"


def test_macho_magic_lief_cannot_parse_is_visible(tmp_path, caplog):
    """魔数像 Mach-O 但 LIEF 拿不到 binary 时，必须留下**可见**告警。

    这条覆盖的是"魔数认出来了、解析却失败"的静默路径：LIEF 实测对无法识别的输入
    **返回 None 而不抛异常**，所以这个分支只能靠返回值判断 —— 一旦有人把这条 warning
    删掉（变异验证里的 M13），能力照样"看起来在工作"，实际什么都没解析。
    """
    _require("lief", "Mach-O 元数据与跨格式加固检查")
    artifact = tmp_path / "truncated.macho"
    # 实测：FAT_MAGIC + 垃圾，LIEF 一律返回 None（三种形状都验过）
    artifact.write_bytes(bytes.fromhex("cafebabe") + bytes(60))

    with caplog.at_level(logging.WARNING):
        findings = asyncio.run(REStaticEngine().scan(str(artifact), None))

    assert any("could not parse" in str(r.message) for r in caplog.records), (
        f"Mach-O 魔数解析失败必须可见。实收: {[r.message for r in caplog.records]}"
    )
    assert findings, "解析失败也必须仍有声明式产出，不许零产出"


def test_macho_format_second_check_rejects_non_macho(monkeypatch, tmp_path, caplog):
    """机制级：魔数像 Mach-O 但 LIEF 报的格式不是 MACHO ⇒ 不许下 Mach-O 结论。

    这条分支防的是"魔数相同就冒充" —— 本仓库的头号缺陷族。用一个假的 binary
    对象直接驱动它（真 cafebabe 输入在 LIEF 侧就返回 None 了，走不到这里）。
    """

    class _FakeBinary:
        format = "FORMATS.ELF"  # str() 短名是 ELF，不是 MACHO

    monkeypatch.setattr(
        REStaticEngine, "_lief_binary", lambda self, path: (object(), _FakeBinary())
    )
    artifact = tmp_path / "fake.macho"
    _write_macho(artifact)

    with caplog.at_level(logging.WARNING):
        findings = asyncio.run(REStaticEngine().scan(str(artifact), None))

    assert "re_macho_metadata" not in _types(findings), "LIEF 说不是 Mach-O 却仍报了 Mach-O"
    assert any("LIEF reports" in str(r.message) for r in caplog.records), (
        f"二次确认失败必须可见。实收: {[r.message for r in caplog.records]}"
    )


def test_macho_magics_are_real_on_disk_bytes():
    """四个魔数必须是磁盘上真实出现的字节，且不含反斜杠转义。"""
    from vulnclaw.engines.re_static_engine import MAGIC_MACHO, MAGIC_MACHO_FAT

    assert [m.hex() for m in MAGIC_MACHO] == [
        "cffaedfe",  # MH_MAGIC_64   小端 64 位（现代 macOS/iOS 实际开头）
        "cefaedfe",  # MH_MAGIC      小端 32 位
        "feedfacf",  # MH_CIGAM_64   大端 64 位
        "feedface",  # MH_CIGAM      大端 32 位
    ], "魔数列表变了，先确认是不是笔误（这些字节是文件里真实出现的顺序）"
    assert MAGIC_MACHO_FAT.hex() == "cafebabe"
    for magic in (*MAGIC_MACHO, MAGIC_MACHO_FAT):
        assert b"\\" not in magic, "魔数里出现真实反斜杠 —— 正是本文件开头记的那个死代码 bug"


# --------------------------------------------------------------------------
# 7. 加固检查（LIEF 跨格式统一 is_pie / has_nx）—— 正反两向都用真样本
# --------------------------------------------------------------------------
def test_non_pie_macho_reports_missing_aslr(tmp_path):
    """**正例**：flags 里没有 MH_PIE ⇒ 必须报缺 ASLR。"""
    _require("lief", "Mach-O 元数据与跨格式加固检查")
    artifact = tmp_path / "no_pie.macho"
    _write_macho(artifact, flags=0)

    hardening = [
        f for f in asyncio.run(REStaticEngine().scan(str(artifact), None))
        if f["type"] == "re_binary_hardening"
    ]

    assert len(hardening) == 1, "缺 ASLR 是真安全信号，不许静默"
    assert "ASLR/PIE" in hardening[0]["evidence"], hardening[0]["evidence"]
    assert hardening[0]["parameter"] == "MACHO", hardening[0]
    assert hardening[0]["severity"] == "Low", "加固缺失不是 Info（元数据才是 Info）"


def test_hardened_macho_reports_no_hardening_gap(tmp_path):
    """**反例**：flags 带 MH_PIE ⇒ 不许报。没有这条，上一条可能只是恒真。"""
    _require("lief", "Mach-O 元数据与跨格式加固检查")
    artifact = tmp_path / "pie.macho"
    _write_macho(artifact, flags=_MH_PIE)

    findings = asyncio.run(REStaticEngine().scan(str(artifact), None))

    assert "re_macho_metadata" in _types(findings), "正例样本本身必须被解析（否则反例是假绿）"
    assert "re_binary_hardening" not in _types(findings), (
        f"已开 PIE 的样本仍被报缺加固: {[f['evidence'] for f in findings]}"
    )


def test_minimal_elf_reports_both_missing(tmp_path):
    """ELF 也走同一份加固检查（跨格式复用，不是只给 Mach-O 做的特例）。"""
    _require("lief", "Mach-O 元数据与跨格式加固检查")
    artifact = tmp_path / "plain.elf"
    _write_elf(artifact)

    hardening = [
        f for f in asyncio.run(REStaticEngine().scan(str(artifact), None))
        if f["type"] == "re_binary_hardening"
    ]

    assert len(hardening) == 1, "裸 ELF 头既无 PIE 也无 NX，应报一条"
    assert "ASLR/PIE" in hardening[0]["evidence"] and "DEP/NX" in hardening[0]["evidence"], (
        hardening[0]["evidence"]
    )
    assert hardening[0]["parameter"] == "ELF", hardening[0]


# --------------------------------------------------------------------------
# 8. YARA-X 签名匹配
# --------------------------------------------------------------------------
_GOOD_RULE = 'rule re_static_guard_hit { strings: $m = "RESIGMA" condition: $m }'
_GOOD_RULE_2 = 'rule re_static_guard_hit_two { strings: $m = "RESIGMA" condition: $m }'
_BAD_RULE = "rule re_static_guard_broken { condition: $never_declared }"


def _rules_dir(tmp_path: Path, *files: tuple[str, str]) -> Path:
    directory = tmp_path / "yararules"
    directory.mkdir(exist_ok=True)
    for name, text in files:
        (directory / name).write_text(text, encoding="utf-8")
    return directory


def _empty_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "no_rules_here"
    directory.mkdir(exist_ok=True)
    return directory


def test_yara_rule_match_is_reported_with_offsets(tmp_path):
    _require("yara_x", "YARA 签名匹配")
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"\x00" * 7 + b"RESIGMA" + b"\x00" * 5)
    rules = _rules_dir(tmp_path, ("hit.yar", _GOOD_RULE))

    findings = asyncio.run(
        REStaticEngine().scan(str(artifact), None, yara_rules_dir=str(rules))
    )

    hits = [f for f in findings if f["type"] == "re_yara_match"]
    assert len(hits) == 1, f"规则命中未上报，实收 {[f['type'] for f in findings]}"
    assert hits[0]["parameter"] == "re_static_guard_hit", hits[0]
    assert "$m@7+7" in hits[0]["evidence"], f"命中偏移应是 7、长度 7: {hits[0]['evidence']}"
    assert hits[0]["severity"] == "Medium", "签名命中不是 Info"


def test_yara_no_match_produces_no_yara_finding(tmp_path):
    """**反向对照**：文件里没有签名 ⇒ 不许产出 `re_yara_match`。"""
    _require("yara_x", "YARA 签名匹配")
    artifact = tmp_path / "clean.bin"
    artifact.write_bytes(b"nothing interesting at all")
    rules = _rules_dir(tmp_path, ("hit.yar", _GOOD_RULE))

    findings = asyncio.run(
        REStaticEngine().scan(str(artifact), None, yara_rules_dir=str(rules))
    )

    assert "re_yara_match" not in _types(findings), "没命中却报了命中"


def test_yara_broken_rule_is_visible_and_good_rules_survive(tmp_path, caplog):
    """**静默失败防线**：一个坏规则文件不许把整包规则连坐，也不许悄悄吞掉。

    实测依据：`Compiler.add_source(坏规则)` 会立刻抛 `CompileError`，但已加入的好规则
    仍然保留、`build()` 照常成功 —— 所以逐文件 try/except 既能丢坏保好，又能逐条告警。
    """
    _require("yara_x", "YARA 签名匹配")
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"xxRESIGMAxx")
    rules = _rules_dir(tmp_path, ("good.yar", _GOOD_RULE), ("broken.yar", _BAD_RULE))

    with caplog.at_level(logging.WARNING):
        findings = asyncio.run(
            REStaticEngine().scan(str(artifact), None, yara_rules_dir=str(rules))
        )

    assert "re_yara_match" in _types(findings), (
        "一条坏规则把整包规则连坐掉了 —— 用户下载的社区规则包几乎必然含坏规则，"
        "整包丢弃等于这项能力静默归零"
    )
    messages = [str(r.message) for r in caplog.records]
    # ⚠️ 这里必须断言**逐条**那一行，不能只断言"某条日志里出现了 broken.yar"：
    # 汇总行 `%d/%d ... rejected and skipped: broken.yar` 也含文件名，
    # 于是"逐条点名"被删掉后断言依然通过 —— 变异验证里的 M15 就是这样存活的。
    # `rule file rejected` 只出现在逐条那一行。
    per_file = [m for m in messages if "rule file rejected" in m]
    assert per_file, f"坏规则文件未被逐条点名告警（只剩汇总行也算失败）: {messages}"
    assert any("broken.yar" in m for m in per_file), f"逐条告警没点名具体文件: {per_file}"
    assert any("1/2" in m for m in messages), f"缺少汇总行（被拒/总数）: {messages}"


def test_yara_absent_rules_dir_is_not_a_defect(tmp_path, caplog):
    """规则目录不存在 ⇒ **不是缺陷**（与 nuclei-templates 同待遇：用户自备）。

    所以：不打 warning（否则每次扫描都刷屏），但仍必须留下 info 说明能力当前关闭，
    且扫描本身照常产出 finding。
    """
    _require("yara_x", "YARA 签名匹配")
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"xxRESIGMAxx")

    with caplog.at_level(logging.INFO):
        findings = asyncio.run(
            REStaticEngine().scan(str(artifact), None, yara_rules_dir=str(_empty_dir(tmp_path)))
        )

    assert findings, "规则缺失不该让扫描零产出"
    assert "re_yara_match" not in _types(findings)
    warnings = [str(r.message) for r in caplog.records if r.levelno >= logging.WARNING]
    assert not any("YARA" in m for m in warnings), f"规则缺失被当成了缺陷: {warnings}"
    assert any("signature matching skipped" in str(r.message) for r in caplog.records), (
        "能力被关闭必须留下可见说明（info 级），不能完全无声"
    )


def test_yara_rules_dir_override_is_actually_used(tmp_path):
    """证明 `yara_rules_dir` 真的被读：同一份样本，换个目录就从"不命中"变"命中"。"""
    _require("yara_x", "YARA 签名匹配")
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"xxRESIGMAxx")
    silent = _rules_dir(tmp_path, ("other.yar", 'rule unrelated { strings: $x = "ZZZNOPE" condition: $x }'))
    loud = tmp_path / "loud_rules"
    loud.mkdir()
    (loud / "hit.yar").write_text(_GOOD_RULE, encoding="utf-8")

    engine = REStaticEngine()
    quiet = asyncio.run(engine.scan(str(artifact), None, yara_rules_dir=str(silent)))
    noisy = asyncio.run(engine.scan(str(artifact), None, yara_rules_dir=str(loud)))

    assert "re_yara_match" not in _types(quiet)
    assert "re_yara_match" in _types(noisy), "换了规则目录却没有任何变化 —— 参数根本没被用上"


def test_yara_matches_are_per_rule_identity(tmp_path):
    """两条规则命中同一样本 ⇒ 两条 finding，不许塌成一条。"""
    _require("yara_x", "YARA 签名匹配")
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"xxRESIGMAxx")
    rules = _rules_dir(tmp_path, ("a.yar", _GOOD_RULE), ("b.yar", _GOOD_RULE_2))

    hits = [
        f for f in asyncio.run(
            REStaticEngine().scan(str(artifact), None, yara_rules_dir=str(rules))
        )
        if f["type"] == "re_yara_match"
    ]

    assert {h["parameter"] for h in hits} == {"re_static_guard_hit", "re_static_guard_hit_two"}, (
        f"多规则命中被合并了: {hits}"
    )


# --------------------------------------------------------------------------
# 9. 新依赖缺失时的可见降级（沿用既有的"缺依赖必须留 warning"模式）
# --------------------------------------------------------------------------
def test_missing_lief_is_visible_not_silent(monkeypatch, tmp_path, caplog):
    _require("lief", "Mach-O 元数据与跨格式加固检查")
    monkeypatch.setitem(sys.modules, "lief", None)  # 让 import lief 真的抛 ImportError
    artifact = tmp_path / "sample.macho"
    _write_macho(artifact)

    with caplog.at_level(logging.WARNING):
        findings = asyncio.run(REStaticEngine().scan(str(artifact), None))

    assert findings, "缺 LIEF 也必须仍有声明式产出，不许零产出"
    assert any("lief" in str(r.message) for r in caplog.records), (
        f"缺 LIEF 必须可见。实收: {[r.message for r in caplog.records]}"
    )


def test_missing_yara_x_is_visible_not_silent(monkeypatch, tmp_path, caplog):
    _require("yara_x", "YARA 签名匹配")
    monkeypatch.setitem(sys.modules, "yara_x", None)
    artifact = tmp_path / "sample.bin"
    artifact.write_bytes(b"xxRESIGMAxx")

    with caplog.at_level(logging.WARNING):
        findings = asyncio.run(REStaticEngine().scan(str(artifact), None))

    assert findings, "缺 YARA-X 也必须仍有声明式产出"
    assert any("yara-x" in str(r.message) for r in caplog.records), (
        f"缺 YARA-X 必须可见。实收: {[r.message for r in caplog.records]}"
    )


# --------------------------------------------------------------------------
# 9b. `_require` 探针的判定：绑**契约层**事实，不绑 pytest 的输出文案（2026-10-18）
#
# 为什么不能绑输出文案：本仓 `pyproject.toml` 有 `addopts = "-q"`，旧守卫又在
# 命令行多传一个 `-q` ⇒ 实际冗余度 `-qq`。pytest **9.1.1** 在 `-qq` 下**不印**
# `N failed in ...` 计数行。实测（同一条纯失败测试，同一命令只差冗余度）：
#     `-o addopts= -q`  → 末行 `1 failed in 2.21s`   （有计数行）
#     `-o addopts= -qq` → 末行只有 `FAILED ...::test_x - AssertionErr...`（无计数行）
# 于是旧的 `assert "1 failed" in out` 恒为假 —— 一个绑在**表现层**的断言把守卫
# 变成了永久红。计数行的存在性与措辞会随 pytest 版本、`-q` 层数、插件漂移，
# 而退出码与 short-summary 属于**契约层**，才是可以长期绑的事实。所以改判：
#   ① returncode == pytest.ExitCode.TESTS_FAILED（真的失败；不是 collect error、
#      不是 interrupted、更不是 0）
#   ② short-summary 里有 `FAILED` 行（失败面真的被报出来，不是静默吞掉）
#   ③ 失败详情点名缺失模块，并给出可执行修复命令
#   ④ 输出里不得出现 skipped 计数 / `SKIPPED` 行（依赖缺失必须 fail，绝不许退化
#      成 skip —— `tests/test_jwt_weak_secret.py:105` 的 PyJWT 事故形态）
#   ⑤ probe 确实跑起来了（有 test_probe 的结局行，不是 0 收集）
# 这五条判定被真守卫与下面的牙齿对照**共用同一份代码**，所以对照实验证明的是
# 真在跑的判定会红，而不是另一段没人用的代码。
# --------------------------------------------------------------------------
_PROBE_MODULE = "definitely_not_installed_module_xyz"
_PROBE_FIX = 'pip install -e ".[re]"'
_REQUIRE_PROBE_SOURCE = (
    "import sys\n"
    f"sys.path.insert(0, {str(TESTS_DIR)!r})\n"
    "from test_re_static_guard import _require\n"
    "\n"
    "\n"
    "def test_probe():\n"
    f"    _require({_PROBE_MODULE!r}, '探针能力')\n"
)


_PROBE_TIMEOUT_S = 300
_SCRATCH_ROOT = REPO_ROOT / "_runtime_cache" / "probe_scratch"


def _run_require_probe(probe: Path) -> tuple[str, int]:
    """跑一次探针子进程，返回 (stdout + stderr, returncode)。

    `-o addopts=` 显式清掉 `pyproject.toml` 的 `addopts`：本探针的冗余度只由本
    函数的参数决定，不再随项目配置漂移（2026-10-18 那次永久红正是项目的 `-q`
    与本处的 `-q` 叠成 `-qq` 造成的）。
    `--tb=short` 保证失败详情里带出 `_require` 的修复指引；
    `-rfEs` 显式要求 short-summary 印出 FAILED / ERROR / SKIPPED 行。

    探针先**复制**到 `_runtime_cache/probe_scratch/<uuid>/` 再交子进程
    （2026-11-04 修，v29 唯一红的真机制）：
        pytest 收集时会把参数路径链上每一层都 `os.scandir` 成 Dir 节点。
        原实现直接把 `tmp_path` 下的探针路径交给子进程，而那棵树在
        `_runtime_cache/tmp/pytest-of-*/pytest-N/...` ⇒ 子 pytest 必然扫
        `_runtime_cache/tmp`；xdist 下别的 worker 正在那儿建/删
        `idor_mutant_*`、`pentest_scan_*`，于是
        `_pytest/main.py:994 samefile_nofollow` → `os.path.samestat(p1.lstat(), ...)`
        撞上刚被删的条目 ⇒ `FileNotFoundError` ⇒ `Interrupted: 1 error during
        collection` ⇒ returncode=2 ⇒ 本用例概率性假红（实测单跑 3 次全绿、
        全量 6 worker 下偶发）。audithook 实测：旧位置扫共享 tmp 1 次，
        `probe_scratch` 位置 0 次。
        复制安全：`_REQUIRE_PROBE_SOURCE` 用 `TESTS_DIR` 常量做 `sys.path.insert`，
        不依赖探针所在目录。
    `timeout=_PROBE_TIMEOUT_S` 是第二道防线（原实现无上限）：探针一旦挂住，
    本用例会永久等下去；超时时返回 returncode=-1，交给
    `_require_probe_violations` 按「没有以 TESTS_FAILED 收场」报违规。
    """
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    _SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    scratch = _SCRATCH_ROOT / f"run_{uuid.uuid4().hex[:12]}"
    scratch.mkdir(parents=True, exist_ok=True)
    staged = scratch / probe.name
    try:
        staged.write_bytes(probe.read_bytes())
        proc = subprocess.run(
            [
                sys.executable, "-m", "pytest", str(staged),
                "-o", "addopts=",
                "-q", "--no-header",
                "-p", "no:randomly",
                "--tb=short",
                "-rfEs",
                "--basetemp", str(scratch / "pytest-tmp"),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=_PROBE_TIMEOUT_S,
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
        )
        return (proc.stdout or "") + (proc.stderr or ""), proc.returncode
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        err = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        return (
            f"{out}{err}\n"
            f"[探针超时] {_PROBE_TIMEOUT_S}s 内没有结束 ⇒ 探针挂住了，"
            f"不是「依赖缺失可见」。已强杀子进程。\n"
        ), -1
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _require_probe_violations(out: str, returncode: int, module: str = _PROBE_MODULE) -> list[str]:
    """对一次探针的 pytest 结局做结构性判定；返回违规清单（空 = 合格）。

    判定依据与"为什么不绑输出文案"见本节顶部注释（2026-10-18 实证）。
    """
    violations: list[str] = []
    if returncode != pytest.ExitCode.TESTS_FAILED:
        violations.append(
            f"探针没有以 TESTS_FAILED({int(pytest.ExitCode.TESTS_FAILED)}) 收场，"
            f"实际 returncode={returncode}（0=通过了、2=收集/中断，都不能算"
            "『依赖缺失可见』）"
        )
    if "SKIPPED" in out or " skipped in " in out:
        violations.append(
            "探针退化成 skip —— 依赖缺失被伪装成通过，这正是 PyJWT 事故的形态"
        )
    if "FAILED" not in out:
        violations.append("short-summary 里没有 FAILED 行（失败面没有被报出来）")
    if module not in out:
        violations.append(f"失败信息没有点名缺失的模块 {module}")
    if _PROBE_FIX not in out:
        violations.append(f"失败信息没有给出可执行修复命令 {_PROBE_FIX}")
    if "test_probe" not in out:
        violations.append("输出里没有 test_probe 的结局行（探针可能根本没被收集/执行）")
    return violations


def test_require_helper_fails_and_never_skips(tmp_path):
    """机制级守卫：`_require()` 必须 **fail**，永远不许退化成 **skip**。

    这是本组唯一一条不测引擎、只测守卫自身的断言，但它是必须的：
    `pytest.importorskip` 与 `pytest.skip` 都会让"依赖没装"表现为**通过**，
    于是 CI 全绿而能力是关的 —— 正是 `tests/test_jwt_weak_secret.py:105`
    记录的那次事故。把 `pytest.fail` 改成 `pytest.skip` 只需一个字符，
    没有任何别的测试会发现，所以这里跑一个真子进程看 pytest 的**实际结局**。

    判据是结构性事实（pytest 自己报的结局），不是对源码做关键字匹配。

    2026-10-18 修：旧实现额外断言 `"1 failed" in out`。因为本仓
    `pyproject.toml` 的 `addopts = "-q"` 与本处限定的 `-q` 叠成了 `-qq`，
    而 pytest 9.1.1 在 `-qq` 下不印计数行 ⇒ 该断言恒为假、守卫**永久红**。
    现在改判「退出码 == TESTS_FAILED + short-summary 有 FAILED 行 + 失败详情
    点名模块并给出修复命令 + 无 skipped」，依据与实测见本节顶部注释 9b。
    探针源码抽成 `_REQUIRE_PROBE_SOURCE`，正向对照与牙齿对照因此跑的是**同一段**
    探针，不是两份长得像的样本。
    """
    probe = tmp_path / "test_require_probe.py"
    probe.write_text(_REQUIRE_PROBE_SOURCE, encoding="utf-8")
    out, returncode = _run_require_probe(probe)
    violations = _require_probe_violations(out, returncode)
    assert violations == [], (
        "`_require` 探针的结局不合格：\n  - "
        + "\n  - ".join(violations)
        + f"\n实收输出尾部：\n{out[-1500:]}"
    )


class TestRequireProbeGuardHasTeeth:
    """反向对照 —— 证明上面的判定**两个方向都会响**，既不是恒绿也不是恒红。

    合成探针覆盖 `_require_probe_violations` 的每条判据；判定函数与真守卫
    **共用同一份代码**，所以这不是"另一段没人用的代码在自证"。
    """

    @staticmethod
    def _run(tmp_path: Path, body: str) -> tuple[str, int]:
        probe = tmp_path / "test_synth_probe.py"
        probe.write_text(body, encoding="utf-8")
        return _run_require_probe(probe)

    def test_a_skipping_probe_is_flagged(self, tmp_path):
        """坏结局 A：`_require` 被改成 `pytest.skip` ⇒ 必须判红。"""
        out, code = self._run(
            tmp_path,
            "import pytest\n"
            "\n"
            "\n"
            "def test_probe():\n"
            "    pytest.skip('synthetic: dependency missing')\n",
        )
        violations = _require_probe_violations(out, code)
        assert violations, f"会 skip 的探针被判绿 ⇒ 守卫没有牙齿\n{out[-800:]}"
        assert any("skip" in item for item in violations), violations

    def test_a_passing_probe_is_flagged(self, tmp_path):
        """坏结局 B：探针直接通过 ⇒ 必须判红（这是"静默失能"的最终形态）。"""
        out, code = self._run(tmp_path, "def test_probe():\n    assert True\n")
        violations = _require_probe_violations(out, code)
        assert violations, f"会通过的探针被判绿 ⇒ 守卫没有牙齿\n{out[-800:]}"
        assert any("TESTS_FAILED" in item for item in violations), violations

    def test_a_failure_without_the_module_name_is_flagged(self, tmp_path):
        """坏结局 C：失败了但没点名模块、也没给修复命令 ⇒ 必须判红（可诊断性也是判据）。"""
        out, code = self._run(
            tmp_path,
            "import pytest\n"
            "\n"
            "\n"
            "def test_probe():\n"
            "    pytest.fail('generic boom')\n",
        )
        violations = _require_probe_violations(out, code)
        assert any(_PROBE_MODULE in item for item in violations), violations
        assert any(_PROBE_FIX in item for item in violations), violations

    def test_the_real_probe_shape_is_green(self, tmp_path):
        """正对照：真 `_require` 探针（与真守卫同一段源码）必须判绿。"""
        probe = tmp_path / "test_require_probe.py"
        probe.write_text(_REQUIRE_PROBE_SOURCE, encoding="utf-8")
        out, code = _run_require_probe(probe)
        assert _require_probe_violations(out, code) == [], out[-1500:]


class TestProbeRunsOutsideSharedTmp:
    """把 v29 那条概率红的**机制**钉死：探针不得留在共享 tmp 下，且预算必须有上限。

    机制（2026-11-04 实测，`_runtime_cache/tmp/probe_child_walk_scope.py`）：
        子 pytest 会把参数路径链上每一层都 `os.scandir` 成 Dir 节点。
        探针留在 `tmp_path`（其根是 `_runtime_cache/tmp`）下 ⇒ 子 pytest 必扫共享
        tmp；xdist 下别的 worker 正在那儿建/删 `idor_mutant_*`、`pentest_scan_*`，
        于是 `_pytest/main.py:994 samefile_nofollow` →
        `_pytest/pathlib.py:1054 os.path.samestat(p1.lstat(), p2.lstat())`
        撞上刚被删的条目 ⇒ `FileNotFoundError` ⇒
        `Interrupted: 1 error during collection` ⇒ returncode=2 ⇒ 概率性假红。
        audithook 实测：旧位置扫共享 tmp 1 次 / `probe_scratch` 位置 0 次。

    为什么不判「源码里含不含 `--basetemp` 这个字符串」：
        字符串只证明提到过，不证明传下去了 —— 本文件上一版就栽过两次
        （`.main()` / `importlib` 的自查被提示文案和注释判红）。
        这里捕获**真正交给 `subprocess.run` 的 argv**，并断言暂存文件在调用时刻存在。
    """

    def test_probe_is_staged_outside_the_shared_tmp_root(self, tmp_path, monkeypatch):
        captured: dict[str, object] = {}

        class _Proc:
            stdout = ""
            stderr = ""
            returncode = 1

        def _fake_run(cmd, **kwargs):
            staged = next(Path(item) for item in cmd if str(item).endswith("test_require_probe.py"))
            captured["staged"] = staged
            captured["existed_at_call"] = staged.exists()
            captured["bytes"] = staged.read_bytes() if staged.exists() else b""
            captured["cmd"] = list(cmd)
            captured["kwargs"] = dict(kwargs)
            return _Proc()

        monkeypatch.setattr(subprocess, "run", _fake_run)
        probe = tmp_path / "test_require_probe.py"
        probe.write_text(_REQUIRE_PROBE_SOURCE, encoding="utf-8")
        _run_require_probe(probe)

        staged = captured["staged"]
        assert isinstance(staged, Path)
        assert captured["existed_at_call"] is True, "交给子 pytest 的暂存文件当时不存在"
        assert captured["bytes"] == probe.read_bytes(), (
            "暂存的探针内容与源文件不一致 ⇒ 跑的不是同一段探针"
            "（对照物必须是 probe 落盘后的真实字节：Windows 上 write_text 会把 \\n 翻成 \\r\\n，"
            "拿源字符串 encode 来比会对不上，那是判据写错不是实现写错）"
        )
        shared_tmp = REPO_ROOT / "_runtime_cache" / "tmp"
        assert _SCRATCH_ROOT in staged.parents, (
            f"探针没有被搬出共享 tmp：实际交给子 pytest 的是 {staged}（期望在 {_SCRATCH_ROOT} 下）"
        )
        assert shared_tmp not in staged.parents, (
            f"探针仍在共享 tmp（{shared_tmp}）下 ⇒ 子 pytest 会扫它，"
            f"xdist 下撞上别处正在删除的 idor_mutant_* / pentest_scan_* 就会假红：{staged}"
        )

        cmd = captured["cmd"]
        assert isinstance(cmd, list)
        assert "--basetemp" in cmd, (
            "没有把子 pytest 的 basetemp 指到私有目录 ⇒ 它仍会在共享 tmp 下建 pytest-of-*"
        )
        basetemp = Path(cmd[cmd.index("--basetemp") + 1])
        assert _SCRATCH_ROOT in basetemp.parents, (
            f"basetemp 不在私有 scratch 下：{basetemp}"
        )
        kwargs = captured["kwargs"]
        assert isinstance(kwargs, dict)
        assert kwargs.get("timeout") == _PROBE_TIMEOUT_S, (
            f"子进程没有有界预算（实际 timeout={kwargs.get('timeout')!r}）⇒ 探针挂住会让本用例永久等"
        )

    def test_timeout_is_reported_as_a_violation_not_a_pass(self, tmp_path, monkeypatch):
        """超时必须变成「违规」，不能变成「合格」——挂住的探针不是「依赖缺失可见」。"""

        def _hang(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout") or 1)

        monkeypatch.setattr(subprocess, "run", _hang)
        probe = tmp_path / "test_require_probe.py"
        probe.write_text(_REQUIRE_PROBE_SOURCE, encoding="utf-8")
        out, code = _run_require_probe(probe)

        assert code == -1, f"超时没有映射成哨兵退出码：code={code}"
        assert "探针超时" in out, out[-500:]
        violations = _require_probe_violations(out, code)
        assert violations, f"超时被当成合格 ⇒ 挂住的探针会静默通过\n{out[-800:]}"
        assert any("TESTS_FAILED" in item for item in violations), violations

