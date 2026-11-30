#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""I.3 测试覆盖盘点（只盘点，不盲目堆测例）。

任务清单 v2 组 I：评审指出"测试覆盖未知"。本脚本回答三件事：
  1. tests/ 里现在有多少测试、分布在哪些文件；
  2. 静态引擎定义中，有哪些**从未在任何测试里被提到**（覆盖 gap）；
  3. 关键治理/验证模块（danger_guard、verification_gateway、oob_channel 等）
     是否有对应测试。
输出 gap 报告，补齐项与 G.1（fixture/benchmark）联动——不重复造轮子。

用法：
    python scripts/test_coverage_audit.py
输出：
    docs/reports/TEST_GAP.md
"""
from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
SRC = ROOT / "src" / "vulnclaw"
OUT = ROOT / "docs" / "reports" / "TEST_GAP.md"
FIXTURES = ROOT / "tests" / "fixtures" / "engines"

# 关键模块（安全/正确性敏感，必须有测试覆盖）
KEY_MODULES = [
    "danger_guard", "verification_gateway", "oob_channel", "smart_queue",
    "rate_limiter", "tool_governance", "report_generator", "dedupe",
    "finding_lifecycle", "exploit_verify", "cost_router", "provider_failover",
    "target_capacity_probe", "adaptive_concurrency", "audit_receipt",
]

# P0-4（audit-test ①-1）：deep 缺口披露的优先补测候选（与 BACKLOG_LEDGER P0-4 对齐）。
# 仅用于报告标注优先级，不改变 DEPTH 判据本身。
DEEP_GAP_TOP_CANDIDATES = [
    "xss", "idor", "dotnet_deserialization", "request_smuggling",
    "business_logic", "dom_clobbering", "dns_rebinding",
    "subdomain_takeover", "web_cache_deception", "cache_poison",
]


def _read_source(path: Path) -> str:
    """读取源码文本，**去掉 UTF-8 BOM**。

    踩过的坑（2026-09-15 定位）：带 BOM 的文件用 ``encoding="utf-8"`` 读出来首字符是
    U+FEFF，``ast.parse`` 会直接抛 ``SyntaxError: invalid non-printable character
    U+FEFF``——旧实现把这个异常静默吞成「0 个测试」，于是
    ``tests/test_httpbin_live.py``（实有 3 个用例）、``tests/test_js_triage.py``
    （实有 6 个用例）在全量盘点里长期显示为 0，报告数字被系统性低估。
    """
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _test_funcs(path: Path) -> list[str]:
    try:
        tree = ast.parse(_read_source(path))
    except Exception as exc:  # noqa: BLE001
        # 不再静默：解析失败必须可见，否则「盘点为 0」会被误读成「没有测试」
        print(f"[warn] 解析失败（按 0 个测试计）: {path.name}: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return []
    return [
        n.name
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
    ]


def _resolve_imported_str_const(module_name: str, attr: str) -> str | None:
    """从本包（vulnclaw.*）模块读取模块级字符串常量。

    用途：引擎可能写 `name = ENGINE_NAME`（常量来自本包其它模块），静态口径若只认
    本文件字面量就会**少算该引擎**（2026-09-16：symbolic_logic 因此漏计，
    导致 audit 报 ENGINES=85 而运行时为 86）。仅解析 vulnclaw 包内模块，避免
    导入外部依赖产生副作用。
    """
    if not str(module_name or "").startswith("vulnclaw."):
        return None
    rel = module_name[len("vulnclaw."):].replace(".", "/")
    candidate = SRC / (rel + ".py")
    if not candidate.is_file():
        return None
    try:
        tree = ast.parse(candidate.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:  # noqa: BLE001
        # ⚠️ 2026-10-09 修（审计 `docs/records/SWALLOW_AUDIT_20261009.md`）：
        #   原为 `except Exception: return None`（注释「解析失败按无常量处理」）
        #   ⇒ **「解析不了」与「该模块确实没有这个常量」不可区分**
        #   ⇒ 调用方 `:176 if resolved:` 会把这个常量**静默跳过不计**
        #   ⇒ **盘点报告系统性低估测试覆盖**（本脚本 :46 docstring 自陈的正是这个问题）。
        #   ⚠️ 与本文件 `:54 _test_funcs` 是**同一类缺陷的第二处** ——
        #   那一处已改成「stderr 可见 + 返回空」，**这一处当时漏了**。
        #   ⇒ 教训：「修好一处」不等于「这类都修好了」，同型要在同文件内全查。
        #
        #   修法与 :54 保持一致：**stderr 可见**（`--quiet` 的 redirect_stdout 吞不到），
        #   并把「解析失败」显式记成"解析失败"而不是"无常量"。
        print(f"[warn] 解析失败（该常量无法解析，不计入）: "
              f"{candidate.name}: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return None
    for st in tree.body:
        if (
            isinstance(st, ast.Assign)
            and len(st.targets) == 1
            and isinstance(st.targets[0], ast.Name)
            and st.targets[0].id == attr
            and isinstance(st.value, ast.Constant)
            and isinstance(st.value.value, str)
        ):
            return st.value.value
    return None


def _engine_names() -> list[tuple[str, str, str]]:
    """(引擎 name, 文件, 类名)"""
    out: list[tuple[str, str, str]] = []
    if not (SRC / "engines").is_dir():
        return out
    for f in sorted((SRC / "engines").glob("*.py")):
        if f.name.startswith("_"):
            continue
        try:
            tree = ast.parse(_read_source(f))
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] 引擎文件解析失败（跳过）: {f.name}: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            continue
        class_bases = {
            node.name: {
                base.id for base in node.bases if isinstance(base, ast.Name)
            }
            for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef)
        }
        constants = {
            node.targets[0].id: node.value.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        }

        def is_engine_class(class_name: str, seen: set[str] | None = None) -> bool:
            seen = seen or set()
            if class_name in seen:
                return False
            seen.add(class_name)
            bases = class_bases.get(class_name, set())
            return "BaseEngine" in bases or any(is_engine_class(base, seen) for base in bases)

        # `name = CONST` 的常量可能来自本包其它模块（如 symbolic_engine 的
        # `name = ENGINE_NAME`）→ 建"常量名 → 来源模块"表，供回退解析。
        # 注意相对 import：`from .symbolic.detectors import X` 的 node.module 是
        # "symbolic.detectors"（不含包前缀），需按 level 拼回绝对模块名。
        _pkg = "vulnclaw." + f.relative_to(SRC).with_suffix("").as_posix().replace("/", ".")
        imported_from: dict[str, str] = {}
        for _node in ast.walk(tree):
            if isinstance(_node, ast.ImportFrom) and (_node.module or _node.level):
                if _node.level:
                    _base = ".".join(_pkg.split(".")[: -_node.level])
                    _full = f"{_base}.{_node.module}" if _node.module else _base
                else:
                    _full = _node.module
                for _alias in _node.names:
                    imported_from[_alias.asname or _alias.name] = _full

        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            if not is_engine_class(node.name):
                continue
            for st in node.body:
                if isinstance(st, (ast.Assign, ast.AnnAssign)):
                    targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                    value = st.value
                    for tg in targets:
                        if (
                            isinstance(tg, ast.Name)
                            and tg.id == "name"
                            and (
                                (isinstance(value, ast.Constant) and isinstance(value.value, str))
                                or (isinstance(value, ast.Name)
                                    and (value.id in constants or value.id in imported_from))
                            )
                        ):
                            if isinstance(value, ast.Constant):
                                resolved = value.value
                            elif value.id in constants:
                                resolved = constants[value.id]
                            else:
                                resolved = _resolve_imported_str_const(
                                    imported_from[value.id], value.id
                                )
                            if resolved:
                                out.append((resolved, f.name, node.name))
    return out


def _parse_tests(files: list[Path]) -> dict[Path, ast.AST]:
    """把每个测试文件解析成 AST；**解析失败必须可见**（同 `:54` 的范式）。"""
    out: dict[Path, ast.AST] = {}
    for f in files:
        try:
            out[f] = ast.parse(_read_source(f))
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] 解析失败（该文件的覆盖证据不计入）: "
                  f"{f.name}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return out


def _test_nodes(tree: ast.AST) -> list[ast.AST]:
    """文件里所有 `test_` 开头的函数（含 async）。"""
    return [
        n for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name.startswith("test")
    ]


def _docstring_value_ids(tree: ast.AST) -> set[int]:
    """所有 docstring 节点的 `id()`（模块/类/函数体的首个字符串表达式）。

    用途：把「文档里提到过」与「代码里真的用了」分开 —— 这正是 G-02 的假绿成因
    （`tests/test_core_imports.py:587` 的 docstring 里写了 `exploit_verify`，
    旧判据据此把「本仓唯一真发攻击载荷的模块」判成「有测试覆盖」）。
    """
    ids: set[int] = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(n, "body", []) or []
            if body and isinstance(body[0], ast.Expr) \
                    and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                ids.add(id(body[0].value))
    return ids


def _has_assert(node: ast.AST) -> bool:
    """该函数体内是否存在断言。

    `ast.Assert` 覆盖 `assert x`；`pytest.raises`/`pytest.warns` 上下文管理器
    也是一种断言形态，故一并认（它们是 `ast.With` 的 item，不是 `ast.Assert`）。
    """
    for n in ast.walk(node):
        if isinstance(n, ast.Assert):
            return True
        if isinstance(n, ast.With):
            for item in n.items:
                ctx = item.context_expr
                if isinstance(ctx, ast.Call) and isinstance(ctx.func, ast.Attribute) \
                        and ctx.func.attr in ("raises", "warns", "deprecated_call"):
                    return True
    return False


def _code_text(tree: ast.AST, doc_ids: set[int]) -> str:
    """把 AST 里**代码位置**的记号拼成一段文本，**注释与 docstring 一律不进**。

    为什么是"拼记号"而不是"删注释后的源码"：
      · 源码删注释要自己写词法扫描（`#` 会出现在字符串里，极易写错）；
      · `ast.unparse` 能自动丢注释，但它**保留 docstring 字符串**，而 G-02 的假绿
        恰恰来自 docstring ⇒ 还得再剔一遍，等于绕一圈。
    所以直接按节点类型收集：凡"程序员真的敲了这个名字"的位置都收，
    文档位置（docstring）与注释（AST 里根本不存在）都不收。

    收哪些（覆盖旧文本口径数到的全部记号，因此**指标口径不变、只是去掉文档**）：
      · 非 docstring 的字符串字面量（引擎注册名常写成 `"ssrf"` / `"x.yaml"`）
      · 标识符 `ast.Name`、属性名 `ast.Attribute`、import 别名
      · **函数名/类名**（`test_tls_security_no_finding_on_plain_http` 里的
        `tls_security` 就是靠这个进来；旧实现数到了，我第一版漏了 ⇒ 误报 39 个 gap）
      · **import 的模块路径**（`from vulnclaw.engines.net_engines import X` 里
        `net_engines` 只在 `node.module` 这个**字符串属性**上，不是 `ast.Constant`
        ⇒ 同样被我第一版漏掉）
      · 形参名、关键字实参名、global/nonlocal 名
    """
    parts: list[str] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            # docstring 按**节点 id** 剔除（同值不同位置的字符串不受影响）
            if id(n) not in doc_ids:
                parts.append(n.value)
        elif isinstance(n, ast.Name):
            parts.append(n.id)
        elif isinstance(n, ast.Attribute):
            parts.append(n.attr)
        elif isinstance(n, ast.alias):
            parts.append(n.name)
            if n.asname:
                parts.append(n.asname)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            parts.append(n.name)
        elif isinstance(n, ast.ImportFrom):
            if n.module:
                parts.append(n.module)
        elif isinstance(n, ast.Import):
            for a in n.names:
                parts.append(a.name)
        elif isinstance(n, ast.arg):
            parts.append(n.arg)
        elif isinstance(n, ast.keyword) and n.arg:
            parts.append(n.arg)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            parts.extend(n.names)
    return "\n".join(parts)


def _import_targets(tree: ast.AST, pkg: str) -> list[str]:
    """本文件 import 了的**绝对模块名/限定名**列表（用于 G-02）。

    只认 `ast.Import` / `ast.ImportFrom` 节点 —— 注释与字符串一律不计。
    相对 import（`from .x import y`）按 `pkg` 的层级拼回绝对名。
    """
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = pkg.split(".") if pkg else []
                keep = max(0, len(parts) - node.level)
                base = ".".join(parts[:keep] + ([base] if base else []))
            if base:
                out.append(base)
                out += [f"{base}.{a.name}" for a in node.names]
    return out


def _is_vulnclaw_module(mod: str, short: str) -> bool:
    """`mod` 是否就是 vulnclaw 包内的 `<short>` 模块（结尾匹配，防子串误命中）。"""
    if not mod.startswith("vulnclaw."):
        return False
    return mod == f"vulnclaw.{short}" or mod.endswith(f".{short}")


def _asserts_evidence_and_payload(node: ast.AST) -> bool:
    """函数体内是否**真的断言了** evidence 与 payload。

    只认「实参为字符串字面量 'evidence'/'payload' 的 `.get(...)`」出现在
    `ast.Assert` 的测试表达式里，或对同名变量/属性做断言。
    """
    found: set[str] = set()
    for n in ast.walk(node):
        if not isinstance(n, ast.Assert):
            continue
        for c in ast.walk(n.test):
            if isinstance(c, ast.Constant) and c.value in ("evidence", "payload"):
                found.add(str(c.value))
            elif isinstance(c, ast.Name) and c.id in ("evidence", "payload"):
                found.add(c.id)
            elif isinstance(c, ast.Attribute) and c.attr in ("evidence", "payload"):
                found.add(c.attr)
    return {"evidence", "payload"} <= found


def _calls_deep_positive(node: ast.AST) -> bool:
    """是否调用 `_deep_positive(...)` 助手（它内部固定断言 evidence+payload）。"""
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name) and f.id == "_deep_positive":
                return True
            if isinstance(f, ast.Attribute) and f.attr == "_deep_positive":
                return True
    return False


def _deep_test_engines(files: list[Path], trees: dict[Path, ast.AST]) -> set[str]:
    """收集"深度测试"命中的**引擎类名**（DEPTH 口径，2026-10-12 AST 化）。

    命中条件（全部是 AST 结构判定，注释不参与）：
      1) 函数名含 `_deep_`（命名即承诺，但命名**不够**——须同时满足 2)3)）；
      2) 函数体内**真的引用/实例化了某个类**（`ast.Call` 调用点，非文本出现）；
      3) 函数体内存在 `_deep_positive(...)` 调用（助手内部已断言
         evidence+payload），或存在**真的断言 evidence 与 payload**的 assert。

    ⚠️ 与旧版的差别（旧版为何是假绿）：旧版把 (2)(3) 退化成
    「`cname in ast.unparse(node)`」+「`"evidence" in seg`」—— 而 `seg` 会把
    **函数名本身**反解进去，于是 `test_deep_TlsSecurityEngine_smoke(): assert True`
    就能过。本版要求调用点真实存在、且断言真的落在 evidence/payload 上。
    真测样板：`tests/test_engines_core.py:1586 test_jwt_auth_bypass_deep_positive`
    （函数内 import `JWTEngine` → `JWTEngine()` → 断言 evidence/payload）。
    """
    hits: set[str] = set()
    for f, tree in trees.items():
        for node in _test_nodes(tree):
            if "_deep_" not in node.name:
                continue
            if not (_calls_deep_positive(node) or _asserts_evidence_and_payload(node)):
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call):
                    f2 = n.func
                    if isinstance(f2, ast.Name):
                        hits.add(f2.id)
                    elif isinstance(f2, ast.Attribute):
                        hits.add(f2.attr)
    return hits


def _fixture_deep_engines() -> set[str]:
    """fixture 侧深度口径：正例 case 同时带 evidence_contains + reproduction。"""
    out: set[str] = set()
    if not FIXTURES.is_dir():
        return out
    import yaml  # 局部导入：保持脚本可独立运行

    for y in sorted(FIXTURES.glob("*.yaml")):
        try:
            data = yaml.safe_load(y.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            continue
        engine_name = str(data.get("engine") or data.get("class") or "")
        if not engine_name:
            continue
        for case in data.get("cases") or []:
            if not isinstance(case, dict):
                continue
            if (
                str(case.get("expect") or "") == "positive"
                and str(case.get("evidence_contains") or "").strip()
                and str(case.get("reproduction") or "").strip()
            ):
                out.add(engine_name)
                break
    return out


def _selfcheck() -> list[str]:
    """阳性对照自检（always-on）：先自证判据有区分力，才有资格盘点仓库测试。

    方法论出处：`scripts/capability_liveness_sweep.py:119-127`（阳性对照自检 +
    失败退出码 2）。理由：判据若被改坏（例如有人把结构判定又退化回文本子串），
    本报告会在「全绿」假象下照常生成 —— 元守卫本身变假绿，比没有守卫更坏。
    所以每次运行先在**内存合成 AST** 上跑好/坏两侧（Lead 自己的探针就曾把
    已知坏侧判成 FIXED_OK 假绿 —— 探针必须先证明它能区分两侧，才算证据）。

    场景（全部纯内存合成，不读仓库文件）：
      S1  好侧：真 import + 真实例化 ⇒ 类名必须进 `_code_text`（`_mentioned` 命中路径）；
      S2  坏侧：类名**只出现在注释里** ⇒ 必须不命中（G-01 形态：注释制造假绿）；
      S2b 好侧：注册名以**字符串字面量**出现 ⇒ 必须命中（存在性口径；收紧成
          精确相等会误报 39 个真测引擎 —— 本场景把「子串而非精确」钉成契约）；
      S3  坏侧：`exploit_verify` 只出现在模块 docstring ⇒ import 口径必须不命中
          （G-02 原案：旧 blob 判据被一句 docstring 骗绿），且 docstring 必须被剔除；
      S4  DEPTH 双侧：`test_deep_X_smoke(): assert True` 不得进 DEPTH（G-03 形态），
          而真调用 + 对 evidence/payload 的真断言必须进。
    """
    failures: list[str] = []

    s1 = ast.parse(
        "from vulnclaw.engines.net_engines import TlsSecurityEngine\n"
        "async def test_tls_ok(lab, session):\n"
        "    eng = TlsSecurityEngine()\n"
        "    out = await eng.check(lab.url, 'q', lab.normal, lab.parsed, session)\n"
        "    assert out\n"
    )
    if "TlsSecurityEngine" not in _code_text(s1, _docstring_value_ids(s1)):
        failures.append("S1 好侧未命中：真 import+实例化的类名没进代码文本")

    s2 = ast.parse(
        "# 注释：TlsSecurityEngine 曾在此测试，现已移除\n"
        "def test_other():\n"
        "    assert 1 + 1 == 2\n"
    )
    if "TlsSecurityEngine" in _code_text(s2, _docstring_value_ids(s2)):
        failures.append("S2 坏侧误命中：注释里的类名进了代码文本（G-01 复发）")

    s2b = ast.parse(
        "def test_by_name():\n"
        "    assert run_engine('tls_security')\n"
    )
    if "tls_security" not in _code_text(s2b, _docstring_value_ids(s2b)):
        failures.append(
            "S2b 好侧未命中：字符串字面量里的注册名应计入（存在性口径；"
            "收紧成精确相等会误报 39 个真测引擎）"
        )

    s3 = ast.parse(
        '"""回归说明：exploit_verify 的覆盖由别处保证。"""\n'
        "def test_doc_only():\n"
        "    assert True\n"
    )
    s3_imports = _import_targets(s3, "tests.synthetic")
    if any(_is_vulnclaw_module(x, "exploit_verify") for x in s3_imports):
        failures.append("S3 坏侧误命中：docstring 文本被当成了 import 证据（G-02 复发）")
    if "exploit_verify" in _code_text(s3, _docstring_value_ids(s3)):
        failures.append("S3 附加：模块 docstring 未被 _docstring_value_ids 剔除")

    s4_bad = ast.parse("def test_deep_TlsSecurityEngine_smoke():\n    assert True\n")
    if "TlsSecurityEngine" in _deep_test_engines([], {"synthetic_bad.py": s4_bad}):
        failures.append("S4 坏侧误命中：assert True 的假深测进了 DEPTH（G-03 复发）")

    s4_good = ast.parse(
        "from vulnclaw.engines.net_engines import TlsSecurityEngine\n"
        "async def test_deep_tls_positive():\n"
        "    eng = TlsSecurityEngine()\n"
        "    result = await eng.check('http://x', 'q', None, {}, None)\n"
        "    evidence = result.get('evidence')\n"
        "    payload = result.get('payload')\n"
        "    assert evidence\n"
        "    assert payload\n"
    )
    if "TlsSecurityEngine" not in _deep_test_engines([], {"synthetic_good.py": s4_good}):
        failures.append("S4 好侧未命中：真调用+真断言 evidence/payload 的深测没进 DEPTH")

    return failures


def main() -> int:
    # 0) 判据自检（always-on）：自检不过 = 判据本身不可信，拒绝生成报告（exit 2，
    #    照 capability_liveness_sweep.py 的阳性对照范式）。
    sc_failures = _selfcheck()
    if sc_failures:
        print("SELF_CHECK=FAILED —— 盘点判据自检未过，拒绝在坏判据上生成报告：",
              file=sys.stderr)
        for msg in sc_failures:
            print(f"  - {msg}", file=sys.stderr)
        return 2

    files = sorted(TESTS.glob("test_*.py"))
    per_file: dict[str, list[str]] = {}
    total = 0
    for f in files:
        names = _test_funcs(f)
        per_file[f.name] = names
        total += len(names)

    engines = _engine_names()
    trees = _parse_tests(files)

    # ---- 每文件的「真实提及」集合（AST 结构口径，注释/docstring 一律不计）----
    # 2026-10-12（G-01/G-02/G-03 修）：旧实现在这里建了一个全文 blob
    #   `blob = "\n".join(_read_source(f) for f in files)`
    # 然后所有判定都退化成 `x in blob` —— **一行注释就能制造假绿**：
    #   · 在 `tests/test_zzz_note.py` 写 `# 引擎清单：ad_enum dom_clobbering ...`
    #     ⇒ TEST_GAP.md 的「未被提及：0」由一行注释制造（G-01）；
    #   · `exploit_verify`（本仓唯一真发攻击载荷的模块）的"覆盖"来自
    #     `tests/test_core_imports.py:587` 的一句 **docstring**（G-02，实测坐实）。
    # 现在改为：先把每个文件的 AST 拆成「docstring 位置集 / 字符串常量 / 标识符 /
    # import 目标」四类结构证据，再按证据类型判定。
    doc_ids: dict[Path, set[int]] = {f: _docstring_value_ids(t) for f, t in trees.items()}
    code_text: dict[Path, str] = {f: _code_text(t, doc_ids[f]) for f, t in trees.items()}
    imports: dict[Path, list[str]] = {
        f: _import_targets(t, "tests." + f.stem) for f, t in trees.items()
    }

    def _mentioned(needle: str, cls: str = "") -> bool:
        """名字是否出现在测试的**代码位置**（注释与 docstring 一律不算）。

        判据 = **引擎注册名** 或 **引擎类名** 出现在代码文本里。

        为什么是子串而不是精确标识符相等：
          本仓的引擎测试普遍长这样 ——
            `async def test_tls_security_no_finding_on_plain_http(lab_base, session)`
            `from vulnclaw.engines.net_engines import TlsSecurityEngine`
         证据在**函数名**与 **import 模块路径**里，而不是某个恰好叫 `tls_security`
          的标识符。若要求精确相等，实测会把 39 个**真有测试**的引擎误报成 gap。

        为什么还要认类名（`cls`）：
          实测 `css_exfiltration` 的注册名**只**出现在测试**文件名**里，代码里
          只有类名 `CssExfiltrationEngine`（`tests/test_css_exfiltration.py:15`
          真 import、`:61` 真实例化）。只看注册名会把它误报成 gap。
          ⚠️ 注意别被"旧口径数对了"骗到：旧口径是全文 blob，它数到的是
          `tests/test_css_exfiltration.py:6` 那句**注释**里写的文件名
          —— **对的结果、错的理由**，正是 G-01 那一族。
        """
        for f in files:
            t = code_text[f]
            if needle and needle in t:
                return True
            if cls and cls in t:
                return True
        return False

    covered, gap = [], []
    for name, fname, cname in engines:
        if _mentioned(name, cname):
            covered.append((name, fname))
        else:
            gap.append((name, fname, cname))

    # ---- G-02：关键模块覆盖 = **真 import 了 vulnclaw 包内该模块**，且同文件有断言 ----
    mod_cov: dict[str, bool] = {}
    mod_detail: dict[str, str] = {}
    for m in KEY_MODULES:
        hit_files = [
            f for f in files
            if any(_is_vulnclaw_module(x, m) for x in imports[f])
        ]
        assert_files = [
            f for f in hit_files
            if any(_has_assert(n) for n in _test_nodes(trees[f]))
        ]
        mod_cov[m] = bool(assert_files)
        if assert_files:
            mod_detail[m] = assert_files[0].name
        elif hit_files:
            mod_detail[m] = f"{hit_files[0].name}（**只 import，无断言**）"
        else:
            mod_detail[m] = "（**无任何测试 import 该模块**）"

    # ---- DEPTH：深度断言的引擎数（AST 结构口径，见 _deep_test_engines docstring）----
    deep_classes = _deep_test_engines(files, trees)
    depth_engines = {
        name for name, _fname, cname in engines
        if cname and cname in deep_classes
    }
    depth_engines |= {e for e in _fixture_deep_engines() if e}
    depth = len(depth_engines)

    # ---- P0-4（audit-test ①-1）：深度缺口名单披露 ----
    # 严格口径：引擎类名未被 `_deep_` 测试真实命中、注册名也不在 fixture 深度
    # 正例集 ⇒ 缺 deep 行为级测试。此前该维度只输出 DEPTH 总数，「缺哪些」
    # 不可见 ⇒ TEST_GAP 里没有任何可执行清单。
    deep_gap = [
        (name, fname, cname)
        for name, fname, cname in engines
        if cname not in deep_classes and name not in depth_engines
    ]

    lines = [
        "# 测试覆盖盘点与 gap 报告（I.3）",
        "",
        "> 由 `scripts/test_coverage_audit.py` 生成，**只盘点不自动补测**。",
        "> 统计口径：测试函数 = `tests/test_*.py` 中以 `test_` 开头的函数；",
        "> 引擎覆盖 = **引擎注册名或引擎类名出现在测试的代码位置**（标识符 / 字符串",
        "> 字面量 / 函数名 / import 模块路径 / 形参名 …）。⚠️ 2026-10-12 修正：此前",
        "> 口径是「名字出现在测试文件的**原始文本**里」⇒ **一行注释就能制造",
        "> 「未被提及：0」**（审计 G-01）。现在**注释与 docstring 一律不计入**。",
        "> 注意：这里统计静态引擎定义；继承名称、模块常量名称或动态注册可能不在 "
        "静态表中。运行时实例化/启用数量以扫描报告的 `engine_inventory` 为准。",
        "> ⚠️ 本指标仍是**存在性**口径（「提到过」≠「断言有效」），它只负责回答",
        "> 「有没有测试碰过这个引擎」。真正「断言是否有效」看 DEPTH 列与",
        "> `_selfcheck()` 的阳性对照。",
        "",
        "- 判据自检（阳性对照，always-on）：**SELF_CHECK=OK**（6 场景：S1 真实例化"
        "命中 / S2 注释不命中 / S2b 字面量命中 / S3 docstring 不充当 import 证据 / "
        "S4 assert-True 假深测不进 DEPTH + 真断言进 DEPTH）。自检失败时本报告"
        "**拒绝生成**（exit 2），绝不带着坏判据输出全绿。",
        f"- 测试文件：**{len(files)}** 个",
        f"- 测试函数：**{total}** 个",
        f"- 引擎总数：**{len(engines)}** ｜ 有测试提及（AST 口径）：**{len(covered)}** "
        f"｜ **未被提及：{len(gap)}**",
        f"- 深度覆盖（DEPTH）：**{depth}** 个引擎在名含 `_deep_` 的**测试函数**里被"
        f"**真的引用**（`ast.Call`/`ast.Attribute`，不是文本出现），且同一函数体内"
        f"存在 `_deep_positive(...)` 调用**或**对 `evidence`+`payload` 的**真实断言**。"
        f"⚠️ 2026-10-12 修正：此前口径是「类名出现在 `ast.unparse` 反解文本里」——"
        f"而 `unparse` 会把**函数名本身**一起反解进去 ⇒ 把测试改名成"
        f"`test_deep_XXXEngine_smoke` 再写一句 `assert True` 就能骗过（审计 G-03）。"
        f"2026-10-05 修正仍生效：只认 `test*` 函数（helper 不算深度测试）。"
        f"（fixture 侧口径不变：正例带非空 `evidence_contains`+`reproduction`）",
        f"- 深度缺口（严格口径）：**{len(deep_gap)}** 个引擎缺 deep 行为级测试"
        f"（名单见「深度缺口引擎名单」表；Top 候选见 BACKLOG_LEDGER P0-4）",
        "",
        "## 关键模块覆盖",
        "",
        "| 模块 | 是否有测试提及 | 证据 |",
        "|---|---|---|",
    ]
    for m, ok in mod_cov.items():
        lines.append(f"| `{m}` | {'是' if ok else '**否**'} | {mod_detail[m]} |")

    lines += [
        "",
        "> ⚠️ 上表的判据（2026-10-12 起）=",
        "> ① 该模块名出现在某个 `tests/test_*.py` 的 **`ast.Import`/`ast.ImportFrom`**",
        ">    节点里（必须指向 vulnclaw 包内的真模块）；**且**",
        "> ② 同一文件里至少有一个 `test_` 函数含断言（`ast.Assert` 或 `pytest.raises`）。",
        "> 旧判据是 `m in blob`（模块名出现在测试全文）⇒ **docstring 里提一句就变绿**：",
        "> `exploit_verify`（本仓唯一真发攻击载荷的模块）此前正是被",
        "> `tests/test_core_imports.py:587` 的 docstring 判成「有覆盖」（审计 G-02，实测坐实）。",
        "> ⚠️ 本表**仍不能**证明「断言真的校验了该模块」—— 它只证明「真的 import 过且有断言」。",
    ]

    lines += [
        "",
        "## 测试分布（按文件）",
        "",
        "| 文件 | 测试函数数 |",
        "|---|---|",
    ]
    for fname, names in sorted(per_file.items(), key=lambda x: -len(x[1])):
        lines.append(f"| {fname} | {len(names)} |")

    lines += [
        "",
        f"## 深度缺口引擎名单（严格口径：{len(deep_gap)} 个引擎缺 deep 行为级测试）",
        "",
        "> DEPTH 总数只回答「有多少」，本表回答「缺哪些」（audit-test ①-1：此前该维度",
        "> 只报数字不出名单 ⇒ 缺口不可执行）。判据与 DEPTH 同源：引擎类名未被名含",
        "> `_deep_` 的测试**真实调用+真实断言**命中，且注册名不在 fixture 深度正例集",
        "> ⇒ 入表。优先补测候选 = `DEEP_GAP_TOP_CANDIDATES`（BACKLOG_LEDGER P0-4）。",
        "",
        "| 引擎名 | 文件 | 类 | Top候选 |",
        "|---|---|---|---|",
    ]
    for name, fname, cname in deep_gap:
        _top = "⭐" if name in DEEP_GAP_TOP_CANDIDATES else ""
        lines.append(f"| `{name}` | {fname} | {cname} | {_top} |")

    lines += [
        "",
        f"## 引擎测试 gap（{len(gap)} 个从未被测试提及）",
        "",
        "| 引擎名 | 文件 | 类 |",
        "|---|---|---|",
    ]
    for name, fname, cname in gap[:60]:
        lines.append(f"| `{name}` | {fname} | {cname} |")
    if len(gap) > 60:
        lines.append(f"| ... | 其余 {len(gap) - 60} 个 | |")

    lines += [
        "",
        "## 补齐计划（与 G.1 联动，不重复造轮子）",
        "",
        "1. **引擎类 gap 优先用 G.1 的 fixture + benchmark 补**：`scripts/benchmark.py` "
        "已支持注入式 mock，给一个引擎加正反例只需在 `tests/fixtures/engines/` 加一个 YAML，"
        "无需真实靶场，也无需写 pytest 样板。",
        "2. **关键模块 gap 补单元测试**：上表标「否」的模块优先补（尤其 `danger_guard`、"
        "`verification_gateway`、`audit_receipt` 属安全与合规敏感路径）。",
        "3. **不盲目堆测例**：先补「能证明正确性」的最小集合，再随 bug 回归逐步增厚。",
        "",
    ]
    args = _parse_args()
    if not args.stdout_only:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text("\n".join(lines), encoding="utf-8")
        print(f"REPORT={OUT}")
    print(
        f"TEST_FILES={len(files)} TEST_FUNCS={total} ENGINES={len(engines)} "
        f"GAP={len(gap)} DEPTH={depth} DEEP_GAP={len(deep_gap)}"
    )
    return 0


def _parse_args():
    ap = argparse.ArgumentParser(description="测试覆盖盘点（I.3）")
    ap.add_argument(
        "--stdout-only", action="store_true",
        help="只打印统计，不写 docs/reports/TEST_GAP.md（文档清理期间避免重建已删除的报告）",
    )
    return ap.parse_args()


if __name__ == "__main__":
    sys.exit(main())
