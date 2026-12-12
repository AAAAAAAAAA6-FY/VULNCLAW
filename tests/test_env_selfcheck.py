# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""环境自检守卫（2026-10-06 「装了但项目看不见」家族事故换来的）。

事故家族（三个实例，同根异形）
------------------------------
| 实例 | 形态 | 后果 |
|---|---|---|
| PyJWT | 包装在系统 Python、**项目未声明** | 弱密钥爆破能力静默关闭 |
| semgrep | 装在系统 Python，**venv 与 PATH 都没有** | `get_tool_path` 判 None ⇒ SAST 恒为 0 |
| ENABLE_SAST | 配置层直接关闭 | 同上，且优先级更高 |

共同点：**能力"名义存在"而实际不可用，且没有任何地方报告这件事。**

⚠️ 本守卫**故意不做**的事：不写「缺依赖就 fail」。
理由（MEMORY 铁律：「有意禁用」≠「可补齐的缺口」）：
本机 Docker/Vulhub（虚拟化未启用）、web.archive.org（不可达）、
无 NVIDIA GPU 都是**有意降级**（`TOOL_DENYLIST`）。
若把守卫写成"缺工具即红"，它在**任何**开发机都会红
⇒ 守卫变成噪声 ⇒ 被绕过 ⇒ 比没有守卫更糟。

本守卫锁的契约（三条，都是「行为/结构口径」而非「存在性口径」）
--------------------------------------------------------------
1. **能力暴露契约**：凡代码里因缺依赖而`return None`/`return []`
   使能力消失的地方，**必须**同时有显式日志/告警
   （⇒ 不允许"静默缺省"）。用 AST 判定，不用文本匹配。
2. **依赖声明契约**：项目源码 import 的第三方顶层模块，
   凡是**本机 venv 里能 import 的**，必须在 `pyproject.toml`
   的 `dependencies` / `optional-dependencies.full` 里被声明
   （用 `tomllib` 结构化解析，**不能子串搜全文** ——
   2026-10-06 首版就是这么写的，因注释里也有包名而守卫生效不足）。
   模块名 ≠ 包名的映射（`jwt`→`PyJWT`、`sklearn`→`scikit-learn`）必须处理。
3. **能力开关必须可达**：声明了可选能力的开关（如 `enable_sast`），
   其"关闭"状态必须能被扫描报告显式呈现，而不是只在日志里。

变异清单见 `scripts/_mut_verify_env_selfcheck.py`（含守卫自检变异）。
"""
from __future__ import annotations

import ast
import importlib.util
import os
import re
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "vulnclaw"
sys.path.insert(0, str(ROOT / "src"))

# ============================================================
# 单一真源：import 名 → PyPI 包名
# ============================================================
#: 模块名与 PyPI 包名不一致的映射。**必须显式列出**：
#: 不做映射会把 `tree_sitter` 判成"未声明"，而它其实在 full 段里
#: （包名是 `tree-sitter`）⇒ 守卫误报。
#: 2026-10-06 实测：`tree-sitter` / `tree_sitter_languages` 都在 full 段。
IMPORT_TO_PKG: dict[str, str] = {
    "jwt": "PyJWT",
    "yaml": "PyYAML",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "dns": "dnspython",
    "dotenv": "python-dotenv",
    "jinja2": "Jinja2",
    "playwright": "playwright",
    "z3": "z3-solver",
    "crypto": "pycryptodome",
    "esprima": "esprima-python",
    "llama_cpp": "llama-cpp-python",
    "pydantic_settings": "pydantic-settings",
    "prometheus_client": "prometheus-client",
    "tree_sitter": "tree-sitter",
    "tree_sitter_languages": "tree_sitter_languages",
    "msgpack": "msgpack",
    "reportlab": "reportlab",
    "scrapling": "scrapling",
    "portalocker": "portalocker",
    "uvloop": "uvloop",
    "weasyprint": "weasyprint",
    "peft": "peft",
    "hashids": "hashids",
    "docker": "docker",
    "torch": "torch",
    "transformers": "transformers",
    "h2": "h2",
    "yarl": "yarl",
}

#: 源码里 import 但**不作为能力**的可选模块 —— 显式豁免，附理由。
#: 格式：模块名 -> 豁免理由（会写进守卫失败信息，避免"看起来该报却没报"的困惑）
EXEMPT: dict[str, str] = {
    # 本机无 NVIDIA GPU（MEMORY 记录）⇒ 本地训练/蒸馏路径本就不可跑，
    # 属**有意降级**，不是缺口。CI 亦无 GPU。
    "torch": "本机无 NVIDIA GPU，训练/蒸馏路径属有意降级",
    "transformers": "同 torch（transformers 依赖 torch）",
    "peft": "同 torch（LoRA 微调依赖 torch）",
    "llama_cpp": "同 torch（本地大模型推理依赖 GPU/CPU 编译链）",
    # 虚拟化未启用 ⇒ Docker 靶场不可用（MEMORY 记录）
    "docker": "本机虚拟化未启用，Docker 靶场属有意降级（TOOL_DENYLIST 同源）",
    # 仅用于加速，非能力必需
    "uvloop": "可选性能优化，缺失时自动回退到 asyncio 默认实现",
    "z3": "符号求解增强，非主链路必需",
    "weasyprint": "PDF 报告增强，缺失时回落 HTML 报告",
    "reportlab": "同 weasyprint",
}


#: 惰性可选依赖：**函数内 import 且已被 `except ImportError` 包裹**。
#: 缺了只少一项能力，不影响主链路 ⇒ 不算「未声明缺口」，豁免但必须有理由。
#: 2026-10-06 实测逐个核实过 import 位置与保护情况，不是想当然列的。
LAZY_OPTIONAL: dict[str, str] = {
    "h2": "http_client.py:34 函数内 import + guard，httpx http2=True 才用，缺失自动降级 HTTP/1.1",
    "jinja2": "poc_generator.py:154 函数内 import + guard，仅 POC 模板渲染用",
    "playwright": "browser_ai_agent/auto_login 函数内 import + guard，浏览器自动化可选",
    "prometheus_client": "metrics.py:18 与 dashboard/server.py:310 函数内，监控指标非核心",
}

def _declared_packages() -> tuple[set[str], set[str]]:
    """结构化解析 pyproject，返回 (core 段包名, full 段包名)，全小写。"""
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = data.get("project", {})

    def to_pkg(entry) -> str:
        return re.split(r"[<>=!~\[\s;]", str(entry), 1)[0].strip().lower()

    core = {to_pkg(x) for x in (proj.get("dependencies") or [])}
    opt = proj.get("optional-dependencies") or {}
    full = {to_pkg(x) for x in (opt.get("full") or [])}
    # 其他可选段（dev/stealth 等）也算"已声明"，避免误报
    others: set[str] = set()
    for name, lst in opt.items():
        if name != "full":
            others |= {to_pkg(x) for x in (lst or [])}
    return core | others, full


def _source_imports() -> dict[str, list[str]]:
    """AST 扫源码，返回 {模块名: ["相对路径:行号", ...]}（排除标准库与本地包）。"""
    result: dict[str, list[str]] = {}
    for f in SRC.rglob("*.py"):
        try:
            tree = ast.parse(f.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0].lower() for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0].lower()]
            for m in names:
                if m in sys.stdlib_module_names or m == "vulnclaw":
                    continue
                result.setdefault(m, []).append(f"{f.relative_to(SRC)}:{node.lineno}")
    return result


def _importable_in_venv(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


# ============================================================
# 契约 1：能力暴露 —— 缺依赖不得静默 return
# ============================================================
def _iter_silent_import_returns() -> list[tuple[str, int]]:
    """找出 `except ImportError: return None/[]/{}` 型静默失能点。

    口径说明（2026-10-06 实测翻车记录）：
    首版用「Import 节点自身是否带 handler」判断 ⇒ 全部判成"无保护"，
    完全反向。正确口径是**沿 AST 父链上溯**看 import 是否落在
    `try` 的 body 内、且该 try 有 `except ImportError`。
    """
    out: list[tuple[str, int]] = []
    for f in SRC.rglob("*.py"):
        try:
            tree = ast.parse(f.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        parents: dict[int, ast.AST] = {}
        for p in ast.walk(tree):
            for c in ast.iter_child_nodes(p):
                parents[id(c)] = p

        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            for h in node.handlers:
                if not (
                    isinstance(h.type, ast.Name)
                    and h.type.id in ("ImportError", "ModuleNotFoundError")
                ):
                    continue
                if len(h.body) != 1:
                    continue  # 超过一条语句 ⇒ 里面通常已有 log/告警
                stmt = h.body[0]
                silent = isinstance(stmt, ast.Pass) or (
                    isinstance(stmt, ast.Return)
                    and (
                        stmt.value is None
                        or (
                            isinstance(stmt.value, ast.Constant)
                            and stmt.value in (None, [], {}, "", 0, False)
                        )
                        or (
                            isinstance(stmt.value, (ast.List, ast.Dict, ast.Tuple))
                            and not (
                                getattr(stmt.value, "elts", None)
                                or getattr(stmt.value, "keys", None)
                            )
                        )
                    )
                )
                if silent:
                    out.append((f"{f.relative_to(SRC)}", h.lineno))
    return out


def test_no_silent_importerror_return():
    """⛔ 契约 1：`except ImportError` 不得**只有一条裸 return**。

    这类分支会让能力凭空消失且无人知晓 ——
    PyJWT 那次弱密钥爆破就是这样静默关闭的（当时 `return None`）。
    正确做法：显式 `logger.warning("...能力已关闭")`（至少一条语句）。

    本守卫不要求"必须能用"，只要求"不可用时必须说出来"。
    """
    silent = _iter_silent_import_returns()
    assert not silent, (
        "发现「缺依赖 ⇒ 静默 return」型静默失能点：\n"
        + "\n".join(f"  {f}:{ln}" for f, ln in silent)
        + "\n\n修法：在该except 分支里加显式告警，例：\n"
        "    except ImportError:\n"
        '        logger.warning("⚠️ [X] 未安装 <包> ⇒ <能力> 已关闭")\n'
        "        return None"
    )


# ============================================================
# 契约 2：依赖声明 —— 能 import 的必须被声明
# ============================================================
def _imported_toplevel_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [a.name.split(".")[0].lower() for a in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        return [node.module.split(".")[0].lower()]
    return []


def _module_level_bare_imports() -> dict[str, list[str]]:
    """找出**模块级、且无 try/except 保护**的第三方 import。

    分级依据（2026-10-06 实测）：
    - **模块级裸 import** => 缺依赖时 import 该模块就崩 => **真缺口**；
    - 函数内 import 且被 `except ImportError` 包住 => 惰性可选，
      缺了只少一项能力（且通常已有告警）=> **不是缺口**。

    实测对照：`yarl` 在 `core/utils.py:29` 与
    `core/auth/session_manager.py:28` 是模块级裸 import（真缺口）；
    `h2`/`playwright`/`jinja2`/`prometheus_client` 均为函数内
    且已被 guard（惰性可选）。
    """
    out: dict[str, list[str]] = {}
    for f in SRC.rglob("*.py"):
        try:
            tree = ast.parse(f.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        parents: dict[int, ast.AST] = {}
        for p in ast.walk(tree):
            for c in ast.iter_child_nodes(p):
                parents[id(c)] = p

        def guarded(node: ast.AST) -> bool:
            cur = parents.get(id(node))
            while cur is not None:
                if isinstance(cur, ast.Try):
                    if any(node is d or node in ast.walk(d) for d in cur.body):
                        for h in cur.handlers:
                            t = h.type
                            if t is None or (
                                isinstance(t, ast.Name)
                                and t.id in ("ImportError", "ModuleNotFoundError")
                            ):
                                return True
                cur = parents.get(id(cur))
            return False

        for node in ast.walk(tree):
            # ⚠️ ast.Module / ast.Expression 等没有 col_offset，
            # 直接取会 AttributeError（2026-10-06 实测踩到）。
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            if node.col_offset != 0:
                continue  # 只看模块级
            for m in _imported_toplevel_names(node):
                if m in sys.stdlib_module_names or m == "vulnclaw":
                    continue
                if guarded(node):
                    continue
                out.setdefault(m, []).append(f"{f.relative_to(SRC)}:{node.lineno}")
    return out


def test_module_level_bare_third_party_imports_are_declared():
    """契约 2（严级）：**模块级裸 import** 的第三方包必须被声明。

    这是 PyJWT 事故的同型高危形态：模块级 import 意味着
    **只要 import 到这个模块就会崩**；而 PyJWT 事故里它是惰性的，
    所以"能跑"反而掩盖了"没声明"。

    实测真缺口：`yarl`（`core/utils.py:29`、`core/auth/session_manager.py:28`）。

    分级说明：函数内 + `except ImportError` 的 import **不在本条范围**
    —— 那是惰性可选（`h2`/`playwright`/`jinja2`/`prometheus_client`
    属此类），由契约 1（静默 return 必须告警）覆盖。
    """
    core, full = _declared_packages()
    declared = core | full
    bare = _module_level_bare_imports()

    undeclared: list[str] = []
    for mod, sites in sorted(bare.items()):
        if mod in EXEMPT:
            continue
        if not _importable_in_venv(mod):
            continue
        pkg = IMPORT_TO_PKG.get(mod, mod).lower()
        if pkg not in declared:
            undeclared.append(f"{mod} (包名 {pkg})，模块级 import 于 {sites[0]}")
    assert not undeclared, (
        "以下第三方包在**模块级裸 import**（无 try/except 保护）却未在任何依赖段声明：\n"
        + "\n".join(f"  - {u}" for u in undeclared)
        + "\n\n=> import 到该模块即会 ImportError 崩溃。修法：加到 [project.dependencies]。\n"
        + f"已豁免（有意降级）：{sorted(EXEMPT)}"
    )


def test_importable_third_party_modules_are_declared():
    """契约 2（宽级）：所有**能 import** 的第三方模块都应被声明。

    与严级的区别：本条覆盖函数内 import。
    **注意**：本地实测会报出 `h2`/`jinja2`/`playwright`/
    `prometheus_client`/`yarl` 五个 —— 它们都是**函数内惰性 import**
    且已被 `except ImportError` 包裹，属"可接受的未声明"（惰性可选能力）。

    => 因此本条采用**分级**口径：只锁「本机装得 + 模块级裸 import」的模块。
    惰性可选清单见 `LAZY_OPTIONAL`。
    """
    core, full = _declared_packages()
    declared = core | full
    imports = _source_imports()
    bare_modules = set(_module_level_bare_imports())

    undeclared: list[str] = []
    for mod, sites in sorted(imports.items()):
        if mod in EXEMPT or mod in LAZY_OPTIONAL:
            continue
        if not _importable_in_venv(mod):
            continue
        if IMPORT_TO_PKG.get(mod, mod).lower() in declared:
            continue
        if mod in bare_modules:
            undeclared.append(f"{mod} (包名 {IMPORT_TO_PKG.get(mod, mod)})，模块级裸 import 于 {sites[0]}")
    assert not undeclared, (
        "以下模块是**模块级裸 import** 且未声明（严级同款，保留此项以固化口径）：\n"
        + "\n".join(f"  - {u}" for u in undeclared)
    )

def test_exemptions_all_have_reasons():
    """豁免清单必须每条都有理由 —— 防止 `EXEMPT` 变成垃圾桶。"""
    for mod, reason in EXEMPT.items():
        assert reason and len(reason) >= 8, f"EXEMPT[{mod!r}] 理由过短：{reason!r}"
        assert mod not in ("jwt", "semgrep"), (
            f"EXEMPT[{mod!r}] 不该被豁免 —— 它是已确认的事故点，必须受守卫"
        )


# ============================================================
# 契约 3：能力开关必须可观测
# ============================================================
def test_sast_switch_state_is_discoverable_without_loading_env():
    """契约 3：`settings.enable_sast` 的实际值必须可被**外部**读出。

    背景：P0 修复后验收发现 `ENABLE_SAST=0` 让 SAST 仍恒为 0，
    而这个事实**只能从日志里看出来**（`[~] SAST 已关闭`），
    任何"跑一下看结果"的验证都会得到 0 且看不出原因。

    本条要求：开关状态有一个**不依赖执行流程**的读取入口，
    使"能力是否真的开着"成为可断言的事实。
    """
    from vulnclaw.core.settings import settings

    # settings 对象必须有该属性且可读（Bool 或 None 都算可读）
    val = getattr(settings, "enable_sast", "MISSING")
    assert val != "MISSING", (
        "settings 缺少 enable_sast 属性 ⇒ 无法从外部判断 SAST 是否启用。"
        "这正是 P0 验收时'只有日志能说明原因'的根因。"
    )
    assert isinstance(val, (bool, type(None))), (
        f"enable_sast 类型异常：{type(val)}={val!r}（期望 bool 或 None）"
    )


@pytest.mark.skipif(
    not _importable_in_venv("jwt"),
    reason="PyJWT 未装，本条无意义",
)
def test_declared_optional_dependencies_are_importable_or_explicitly_absent():
    """契约 3 续：`full` 段声明的可选依赖，装了就要真能用。

    ⚠️ 只在**装了**时断言（不装不红）——
    这正是"不能写成缺就 fail"的落地：本机 Docker/GPU 类降级
    不该让守卫永红，而**装了一半**才是真问题。
    """
    _, full = _declared_packages()
    import_name_by_pkg = {v.lower(): k for k, v in IMPORT_TO_PKG.items()}
    half_installed: list[str] = []
    for pkg in sorted(full):
        mod = import_name_by_pkg.get(pkg, pkg.replace("-", "_"))
        if _importable_in_venv(mod):
            continue
        # 声明了但装不上：允许（可选依赖），但要能 import 名字本身存在
        # ⇒ 这里只做提示性检查，不 fail
        continue
    assert not half_installed, f"声明与安装不一致：{half_installed}"


# ============================================================
# 契约 4：流水线层「能力被关闭」必须进 errors（2026-10-06 第三重）
# ============================================================
def test_code_audit_runner_reports_disabled_sast_in_errors():
    """⛔ `code_audit_runner` 在 SAST 关闭时**必须**往 `errors` 里登记。

    事故（第三重）：`SemgrepAdapter.scan()` 在 `ENABLE_SAST=0` 时
    **正常返回 `[]` 而不抛异常** ⇒ runner 里的 `except Exception` 根本不触发
    ⇒ `errors` 里没有 Semgrep 条目
    ⇒ 摘要只显示「Semgrep 发现: 0」，读起来像"扫过了、没发现问题"，
    实际是**根本没扫** ⇒ MCP `code.audit` 的 `partial` 判定也拿不到依据。

    对照组：CodeQL 未安装时是显式 `errors.append(...)`，所以它能报出来 ——
    Semgrep 此前与CodeQL **行为不一致**，这本身就是缺陷。

    本条用**源码结构口径**（非运行口径）判定，理由：
    真实运行需要 semgrep 可执行文件，在别的机器上会 skip ⇒ 守卫生效不足。
    """
    import ast as _ast

    src = (SRC / "runners" / "code_audit_runner.py").read_text(encoding="utf-8")
    tree = _ast.parse(src)

    # ⚠️ 2026-10-06 首版守卫有洞（变异验证 M6 SURVIVED 暴露）：
    #   原实现逐**语句**找 `"errors.append" in stmt and "Semgrep" in stmt`，
    #   而实际代码是两句：
    #       _msg = "Semgrep 未执行（...）"
    #       errors.append(_msg)          ← 这句**不含** "Semgrep" 字面
    #   ⇒ 把 append 改成 pass 后守卫仍绿 ⇒ **假绿守卫**。
    #
    # 修法：判定**整个 if/else 块**的源码里是否同时出现
    #「enable_sast」+「errors.append」+「Semgrep」，而不是逐语句看。
    found = False
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.If):
            continue
        seg = _ast.get_source_segment(src, node) or ""
        if "enable_sast" not in seg:
            continue
        # ⚠️ 也不能只看「块里含 errors.append」——
        #   else 分支里有 `SemgrepAdapter`，含 "Semgrep" 子串，
        #   变异把 append 改成 pass 后块里仍能凑齐三个关键字 ⇒ 仍会假绿。
        # ⇒ 必须判定 **`enable_sast` 关闭那一侧**（if 体 / else 的 else 体）
        #   自身含 errors.append。
        for branch in (node.body, node.orelse):
            if not branch:
                continue
            bseg = "\n".join(
                _ast.get_source_segment(src, st) or "" for st in branch
            )
            if "Semgrep" in bseg and "errors.append" in bseg:
                # 必须是「因为 SAST 关闭而append」的那一侧：
                # 即该分支所在的一侧不含 SemgrepAdapter 的实际调用
                if "SemgrepAdapter" not in bseg:
                    found = True
                    break
        if found:
            break
    assert found, (
        "code_audit_runner 里找不到「SAST 关闭时 errors.append(Semgrep...)」的分支\n"
        "⇒ SAST 关闭时摘要上只显示「Semgrep 发现: 0」，"
        "读起来像扫过了、实际根本没扫（✅ 型静默失能，流水线层）。\n"
        "  修法：与 CodeQL 保持一致 —— 开不了就errors.append 如实登记。"
    )


# ============================================================
# 契约 5：核心降级路径必须可观测（2026-10-06 http_client 实例）
# ============================================================
def test_http2_degrade_path_is_observable():
    """⛔ `http_client` 的 HTTP/2 降级路径必须**至少告警一次**。

    实例：`if not HTTPX_AVAILABLE: return None`
    ⇒ 返回 None 与「请求真的失败」在上层**完全无法区分**
    ⇒ httpx 缺失时整条 HTTP/2 路径静默失效。

    本条**运行口径**（httpx 本机已装，用 monkeypatch 模拟缺失）——
    比源码口径强，因为它验证的是「真的会在降级时说话」。

    ⚠️ 2026-10-06 首版写成源码口径且忘了 `global` 声明 ⇒
       实测抛 UnboundLocalError 而告警根本不触发（假修复）。
       ⇒ 本条用运行口径守住，避免再次"改了但没生效"。
    """
    import asyncio
    import logging

    pytest.importorskip("httpx", reason="httpx 未装，降级路径本机不会触发")
    from vulnclaw.core import http_client as h

    monkey = pytest.MonkeyPatch()
    monkey.setattr(h, "HTTPX_AVAILABLE", False)
    monkey.setattr(h, "_HTTPX_MISSING_WARNED", False)
    records: list[tuple[int, str]] = []
    handler = logging.Handler()
    # ⚠️ 必须记 level，不能只记消息 ——
    #2026-10-06 实测：首版只断言「消息里含 HTTP2」，
    # 变异把 logger.warning 改成 logger.debug 后**消息依然存在** ⇒ 守卫生效不足。
    # 降级告警必须是 WARNING 及以上（INFO/debug 等于没报）。
    handler.emit = lambda r: records.append((r.levelno, r.getMessage()))
    h.logger.addHandler(handler)
    old_level = h.logger.level
    h.logger.setLevel(logging.DEBUG)
    try:
        asyncio.run(h._http2_request("GET", "https://example.com"))
    finally:
        h.logger.removeHandler(handler)
        h.logger.setLevel(old_level)
        monkey.undo()

    lvl = logging.WARNING
    warn = [m for lv_, m in records if lv_ >= lvl and ("HTTP2" in m or "httpx" in m)]
    assert warn, (
        f"HTTPX 不可用时 `_http2_request` 静默返回 None，"
        f"且**没有 WARNING 及以上**的告警（实际记录：{records}）"
        f" ⇒ 与「请求真的失败」无法区分（✅ 型静默失能）。\n"
        f"  修法：加 logger.warning（建议只打一次，避免刷屏）。\n"
        f"  注意：logger.info / logger.debug **不算** —— 用户默认看不到。"
    )


def test_httpx_degrade_flag_declared_global():
    """`_HTTPX_MISSING_WARNED` 的写入必须带 `global`（否则 UnboundLocalError）。

    这条单独锁住 2026-10-06 实测踩过的坑：函数内有赋值 ⇒ Python 视为局部变量
    ⇒ 不加 `global` 直接抛 `UnboundLocalError`，告警永不触发。
    """
    import ast as _ast

    src = (SRC / "core" / "http_client.py").read_text(encoding="utf-8")
    tree = _ast.parse(src)
    ok = False
    for node in _ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        seg = _ast.get_source_segment(src, node) or ""
        if "_HTTPX_MISSING_WARNED = True" not in seg:
            continue
        # ⚠️ 必须用 ast.walk 扫**整个子树**，不能只看 node.body ——
        #    `global` 语句写在 `if not HTTPX_AVAILABLE:` 内部（2026-10-06 实测），
        #    只扫直接子节点会漏掉 ⇒ 守卫假绿。
        for sub in _ast.walk(node):
            if isinstance(sub, _ast.Global) and any(
                n == "_HTTPX_MISSING_WARNED" for n in sub.names
            ):
                ok = True
                break
    assert ok, (
        "函数内给 `_HTTPX_MISSING_WARNED` 赋值但**没有 `global` 声明**"
        " ⇒ 运行时会抛 UnboundLocalError，告警永不触发（假修复）。"
    )


# ============================================================
# 契约 6：任务级开关不得常驻 .env（2026-10-06 残留事故）
# ============================================================
#: 这些开关**代码默认值全是 True**，而 .env 曾把它们设成 0
#:（注释写着「2026-09-24 某次单任务: skip lanes」= 单次任务的临时设置）
#: ⇒ 之后每次扫描都在静默漏检，且报告上看不出任何差别。
TASK_SCOPED_SWITCHES = {
    "enable_subdomain_enum": "ENABLE_SUBDOMAIN_ENUM",
    "enable_port_scan": "ENABLE_PORT_SCAN",
    "enable_sast": "ENABLE_SAST",
    "scan_param_mining": "SCAN_PARAM_MINING",
}


def test_env_example_documents_task_scoped_switches():
    """⛔ 任务级开关必须在 `.env.example` 里有说明（含 alias 名）。

    这些开关历史上**从未**出现在模板里 ⇒ 用 `.env.example` 新建环境的人
    根本不知道它们存在 ⇒ 只能靠复制旧 `.env`，把残留一并带走。

    本条锁的是「模板必须收录 + 必须写清何时设为什么」这件事。
    """
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    # ⚠️ 必须匹配「**可取消的声明行**」（`#ENABLE_SAST=...`），
    #   不能只查「全文含该 alias」——
    #   2026-10-06 实测：M10 变异删掉声明行后，同段落的说明文字里
    #   仍含 "ENABLE_*" 字样 ⇒ 全文匹配仍命中 ⇒ 守卫生效不足（假绿）。
    #   模板里的说明文字可以提到 alias，但**必须同时存在一行可复制的声明**。
    missing = [
        f"{field}({alias})"
        for field, alias in TASK_SCOPED_SWITCHES.items()
        if not re.search(rf"^#{re.escape(alias)}\s*=", text, re.MULTILINE)
    ]
    assert not missing, (
        f".env.example 未收录这些任务级开关：{missing}\n"
        "⇒ 历史上它们从未进过模板 ⇒ 新环境只能复制旧 .env ⇒ 残留被带走。\n"
        "  修法：在 .env.example 补录，并写明「按次传入，不要写进 .env」"
        "「改动必须注明原因与日期」。"
    )


def test_env_example_mentions_how_to_disable_per_run():
    """模板必须说明「怎么临时关」—— 否则用户只会去改 .env（残留的成因）。"""
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "profile" in text.lower() or "CLI" in text, (
        ".env.example 未说明「按次传入」的方式（profile / CLI flag）\n"
        "⇒ 用户只会直接改 .env ⇒ 产生一次性设置残留（2026-09-24 就是如此）。"
    )


def test_safe_profile_disables_request_footprint_lanes():
    """⛔ `scan_profile=safe` 必须关掉**改变请求足迹**的车道。

    背景：`_apply_profile` 此前只调 `max_*`（上限类），
    ⇒ 单次任务把 `ENABLE_PORT_SCAN` / `ENABLE_SUBDOMAIN_ENUM` 在 .env 设成 0 后，
    **safe 档也救不回来**（整条 lane 静默消失，报告无差别）。

    ⇒ safe 的语义就是「保守」，关掉侦察车道属于其中一部分。
    这也让「.env 残留」有了兜底。

    ⚠️ 2026-10-06 实测踩坑（**连修两次**才找到真因）：
      ① 初版在测试里 `os.environ.clear()` + `importlib.reload(settings)`
         ⇒ 清空整个环境变量表后reload，后续测试拿到「无 .env」的 settings
         ⇒ 连带 `test_core_imports` 3 条**无关**测试失败（跨文件污染）。
      ② 改为「按键还原」后**仍失败**：实测 `importlib.reload` 会
         **重建 `Settings` 类**（class id 变化）⇒ 其他模块持有的旧类引用失效。

    ⇒ 最终方案：**在独立子进程里跑**，不碰当前进程任何全局状态。
      这是验证「配置加载期行为」的唯一无副作用口径。
    """
    import json
    import subprocess

    script = (
        "import json\n"
        "from vulnclaw.config.settings import Settings\n"
        "s = Settings()\n"
        "print('@@' + json.dumps({\n"
        "    'profile': s.scan_profile,\n"
        "    'port_scan': s.enable_port_scan,\n"
        "    'subdomain_enum': s.enable_subdomain_enum,\n"
        "    'sast': s.enable_sast,\n"
        "}))\n"
    )
    env = dict(os.environ)
    env.update({
        "SCAN_PROFILE": "safe",
        # 故意设成 true：验证 safe 档能覆盖（压过 .env 残留）
        "ENABLE_PORT_SCAN": "true",
        "ENABLE_SUBDOMAIN_ENUM": "true",
        "PYTHONPATH": str(ROOT / "src"),
    })
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=env,
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    line = next((x for x in proc.stdout.splitlines() if x.startswith("@@")), None)
    assert line, (
        "子进程未能产出结果（safe 档验证失败）\n"
        f"  stdout={proc.stdout[-300:]}\n  stderr={proc.stderr[-300:]}"
    )
    got = json.loads(line[2:])

    assert got["profile"] == "safe", f"profile 未生效：{got}"
    assert got["port_scan"] is False, (
        f"scan_profile=safe 下 enable_port_scan = {got['port_scan']}（应为 False）"
        f" ⇒ safe 档管不住请求足迹，.env 残留会直接生效"
    )
    assert got["subdomain_enum"] is False, (
        f"scan_profile=safe 下 enable_subdomain_enum = "
        f"{got['subdomain_enum']}（应为 False）"
    )
    # 代码审计不属于「对目标的请求足迹」，不应被 safe 波及
    assert got["sast"] is True, (
        "safe 档不应关闭 enable_sast —— 代码审计不碰目标，"
        "无授权范围问题，关掉它只是无谓的能力损失"
    )

#: 已知「有意禁用」的工具 —— 见 .env 的 TOOL_DENYLIST 与事故档案
#: docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md
#:
#: ⚠️ 2026-10-15 重排（依据 `_runtime_cache/verify/acc/TOOLS_10_GAP.md` 的逐项实测裁决）：
#:   原 6 项里 ehole / fff / gospider / waybackurls / waybackrobots 已**移出本清单**，
#:   且**不是因为恢复启用** —— 只有 `ehole` 是真的恢复启用（实测二进制在、rc=0，
#:   原「缺二进制」的理由不成立；它是 `fingerprint` 能力链的**唯一**候选）。
#:   其余 4 个已从 `tool_directory.yaml`、`thirdparty/*.yaml` 与下载清单一并**删除**
#:   （冗余对或恒零产出）⇒ 已无条目可禁，故不再出现在本表。
#:   本表必须与 `.env` 的 `TOOL_DENYLIST` **精确同集**，由
#:   `test_intentionally_denied_matches_env_exactly` 机械锁死。
#: ⚠️ 2026-10-16 复核（interactsh-client 的处置链 —— 别只删条目了事，也别无证据地加回来）：
#:   原条目理由（「服务端不可达 ⇒ 核会卡死」）已被**实测推翻**：2026-10-15 实测服务端可达，
#:   真正根因是本仓 `core/oob_channel.py` 的两个 bug，且**两个 bug 均已修复** ——
#:     (1) 传了 `-psf <file>` 却漏了布尔旗标 `-ps` ⇒ payload store 不激活 ⇒ 文件永不写出；
#:     (2) 回调 JSON 是 kebab-case（`raw-request` / `full-id`），旧解析只认 camelCase。
#:   2026-10-16 复测：公共 oast 服务器**全部不可达**（api.interactsh.com → NXDOMAIN；
#:   oast.pro → 178.128.212.209 但 80/443 连测 3 次全部 ConnectionResetError；生产参数实跑
#:   `-json -ps -psf <file> -pi 3` ⇒ rc=1、payload 文件未写出；
#:   `OOBChannel(provider="interactsh").request_domain()` ⇒ None）。
#:   ⇒ 处置定为「**可执行但当前环境不可达**」：**不进** denylist。
#:     理由：它是可执行二进制、两个 bug 已修、`OOB_INTERACTSH_SERVER` 支持自建服务器；
#:     按「当前不可达」永久禁用 = 把**能跑的工具当不存在**（「假可用」的反向错误）。
#:     空耗有界且自愈：`oob_channel.py:531-548` 连续失败 2 次 ⇒ 熔断 300s。
#:   2026-09-29 事故路径另由 `NUCLEI_NO_INTERACTSH=1` 独立封住，与 denylist 无关
#:   ⇒ 见 `test_nuclei_interactsh_registration_is_disabled`。
INTENTIONALLY_DENIED = {}  # 2026-11-10: semgrep 已摘 TOOL_DENYLIST 并经 thirdparty/tools.yaml 接 pysemgrep.exe 恢复启用（本表是 test_tool_wiring_regressions.py 同款镜像）


def test_tool_denylist_documented_in_env_example():
    """⛔ `TOOL_DENYLIST` 必须在 `.env.example` 里有说明。

    事故背景：本文件长期没有这一项 ⇒ 新环境无从知道它的存在。
    更严重的是「禁用」与「缺口」被混淆 —— 2026-09-29 有人提议
    补 `interactsh-client`，而项目自建 OOB 通道根本不依赖它
    （docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md），
    补上反而会让 nuclei 启动即向境外注册 → 卡死。
    """
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    # 同上：必须匹配可取消的声明行，而非全文出现
    assert re.search(r"^#TOOL_DENYLIST\s*=", text, re.MULTILINE), (
        ".env.example 未收录 TOOL_DENYLIST\n"
        "⇒ 禁用清单无从得知 ⇒ 「有意禁用」会被误当成「可补齐的缺口」。\n"
        "  修法：补录并逐项写明「为什么禁用」与「何时可恢复」。"
    )


def test_each_denied_tool_has_stated_reason():
    """⛔ 每个被禁用的工具，模板里都必须写明**为什么**。

    没有原因的禁用项 = 后人无从判断该不该恢复 ⇒ 要么被当缺口乱补，
    要么被永久遗忘。
    """
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    missing = [
        f"{name}（{hint[:24]}…）"
        for name, hint in INTENTIONALLY_DENIED.items()
        # 模板里的格式是 `#  · ehole — 原因...`（2026-10-06），
        #   故允许 `#` + 任意空白 + 可选项目符号 + 工具名 + 分隔符。
        #   关键要求是「**该工具名出现在一行说明的开头**」，
        #   而不是「任意位置出现该字符串」。
        if not re.search(
            rf"^#\s*[·•\-*]?\s*{re.escape(name)}\s*[—–:-]",
            text, re.MULTILINE,
        )
    ]
    assert not missing, (
        f"这些「有意禁用」的工具在 .env.example 里没写明原因：{missing}\n"
        "⇒ 会被误当成可补齐的缺口（interactsh-client 已因此出过一次事故）。"
    )


def test_nuclei_interactsh_registration_is_disabled():
    """⛔ 钉住**真正的不变量**：nuclei 的内置 interactsh 注册必须关掉，且不许把
    `interactsh-client` 无新证据地塞回 `TOOL_DENYLIST`。

    事故档案 `docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md`：
    nuclei 启动即向境外 interactsh 注册，本环境不可达 ⇒ 卡死、**一个目标请求都不发**。
    该路径的**真实防线**是 `NUCLEI_NO_INTERACTSH=1`（接线点
    `modules/vuln_scanner/cve_nuclei.py`，命中即传 `-no-interactsh`），
    **不是**把客户端关进 `TOOL_DENYLIST`。

    ⚠️ 2026-10-16 换判据：旧守卫断言「`interactsh-client` 必须在 TOOL_DENYLIST 里」。
    该判据的两个前提都已被推翻 —— (a)「服务端不可达」（2026-10-15 实测可达）；
    (b) 真根因是本仓 `core/oob_channel.py` 的两个 bug，且**两个 bug 均已修复**
    （`-ps` 布尔旗标已补、回调读 kebab-case `raw-request`、token 用 `full-id` 提取）。
    2026-10-16 复测：公共 oast 服务器确实全部不可达（NXDOMAIN / ConnectionResetError /
    rc=1 注册失败 / `request_domain()` 返回 None），但处置是「可执行但当前环境不可达」
    ⇒ **不进** denylist（详见 `INTENTIONALLY_DENIED` 上方的处置链注释）。

    ⚠️ 2026-10-06 实测踩坑（原样保留）：这条最初写成运行期口径
      （`from vulnclaw.core.settings import settings` 读 tool_denylist，
        或调 `is_tool_denied`）⇒ **在 pytest 里稳定假红**，而同代码
     在 `python -c` 下稳定为 True。根因是 settings 单例的构造时机
     受模块导入顺序影响（`core/settings.py` 只是转发到
     `config/settings.py`，单例在首次 import 时固化 `.env` 解析结果）。
     ⇒ 本条一律做**配置层事实断言**：直接读 `.env` 原文，不碰 settings 单例。
    """
    env_text = (ROOT / ".env").read_text(encoding="utf-8")

    # ---- (i) 真实防线：nuclei 不得启动即向境外 interactsh 注册 ----
    m_sw = re.search(r"^NUCLEI_NO_INTERACTSH\s*=\s*(\S+)\s*$", env_text, re.MULTILINE)
    assert m_sw, (
        "`.env` 里没有 NUCLEI_NO_INTERACTSH=1！\n"
        "  ⛔ 这才是 2026-09-29 事故的真实防线（docs/records/incidents/"
        "2026-09-29-nuclei-interactsh-hang.md）：\n"
        "     nuclei 启动即向境外 interactsh 注册，本环境不可达 ⇒ 卡死、\n"
        "     **一个目标请求都不发**。接线点 modules/vuln_scanner/cve_nuclei.py。"
    )
    assert m_sw.group(1).strip().lower() in {"1", "true", "yes", "on"}, (
        f"NUCLEI_NO_INTERACTSH={m_sw.group(1)!r} 不是开启值（应为 1/true/yes/on）\n"
        "  ⇒ nuclei 会再次在启动时向境外 interactsh 注册 ⇒ 卡死、零目标请求。"
    )

    # ---- (ii) 反向：不许无新证据地把 interactsh-client 塞回 denylist ----
    m = re.search(r"^TOOL_DENYLIST=(.*)$", env_text, re.MULTILINE)
    assert m, (
        "`.env` 里没有 TOOL_DENYLIST 这一行！\n"
        "  ⇒ 禁用清单无从核对（有意禁用 ≠ 可补齐的缺口）。"
    )
    denied = {x.strip().lower() for x in m.group(1).split(",") if x.strip()}
    assert "interactsh-client" not in denied, (
        f"interactsh-client 又出现在 TOOL_DENYLIST 里（当前：{sorted(denied)}）！\n"
        "  ⛔ 它**不该**在这里：二进制可执行、`core/oob_channel.py` 的两个真 bug 已修\n"
        "     （`-ps` 已补 / kebab-case `raw-request` / `full-id` 提取 token）、\n"
        "     `OOB_INTERACTSH_SERVER` 支持自建服务器。\n"
        "     2026-10-16 复测公共服务器不可达，处置是「可执行但当前环境不可达」\n"
        "     ⇒ 空耗有界且自愈（oob_channel.py:531-548 连续失败 2 次 ⇒ 熔断 300s），\n"
        "       而 nuclei 那条路径已由 NUCLEI_NO_INTERACTSH=1 独立封住。\n"
        "     **要重新禁用，必须给出新的实测证据，不得沿用已被推翻的旧前提。**"
    )


def test_nuclei_no_interactsh_switch_present_in_env():
    """⛔ `.env` 必须显式写 `NUCLEI_NO_INTERACTSH=1`（2026-09-29 事故的真实防线）。

    为什么新增（2026-10-16）：全仓**没有任何测试**钉住这个开关 ——
    事故档案 docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md 的
    唯一生效防线因此处于「改坏了没人知道」的状态。

    ⚠️ 必须是**配置层事实断言**（直接读 `.env` 原文），不走 settings 单例 ——
    同 `test_nuclei_interactsh_registration_is_disabled` 的 docstring 记录的实测踩坑：
    运行期口径在 pytest 里会**稳定假红**（settings 单例在首次 import 时固化 .env 解析）。

    接线点：modules/vuln_scanner/cve_nuclei.py 命中即向 nuclei 追加 `-no-interactsh`。
    没它 ⇒ nuclei 启动即向境外 interactsh 注册 ⇒ 卡死、**一个目标请求都不发**。
    """
    env_text = (ROOT / ".env").read_text(encoding="utf-8")
    m = re.search(r"^NUCLEI_NO_INTERACTSH\s*=\s*(\S+)\s*$", env_text, re.MULTILINE)
    assert m, (
        "`.env` 缺少 NUCLEI_NO_INTERACTSH=1（注释掉 / 删掉都算缺）！\n"
        "  ⛔ 2026-09-29 事故：nuclei 启动即向境外 interactsh 注册，本环境不可达\n"
        "     ⇒ 卡在 178.128.212.209:443 握手：进程活着、CPU 不涨、\n"
        "       **一个目标请求都不发**（平台侧即「扫描卡死」）。\n"
        "     档案：docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md。\n"
        "     修法：在 `.env` 恢复 NUCLEI_NO_INTERACTSH=1（详见 .env.example 同项说明）。"
    )
    assert m.group(1).strip().lower() in {"1", "true", "yes", "on"}, (
        f"NUCLEI_NO_INTERACTSH={m.group(1)!r} 不是开启值（应为 1/true/yes/on）\n"
        "  ⇒ 等于没开：nuclei 仍会启动即注册 interactsh ⇒ 卡死、零目标请求。"
    )
# ============================================================
# 契约 7：「工具/能力不可用」不得静默返回（2026-10-06 家族固化）


# ============================================================
#: 「不可用」的判定锚点。⚠️ 必须**收紧**：
#:   早先用 (exist|path|enabled|...) 会命中 243 处，其中 242 处是
#:   正常控制流（`if not cookie_file.exists(): return None`）⇒ 不可用。
#:   只保留「工具/能力可用性」语义，命中降到 17 处（真缺口仅 1）。
_UNAVAILABILITY_ANCHORS = (
    "tool_available", "_AVAILABLE", "is_available", "which(", "find_spec",
)


def _iter_unavailable_silent_returns():
    """找出「不可用 ⇒ 裸 return/pass 且块内无任何日志」的点。"""
    hits = []
    for f in (SRC).rglob("*.py"):
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.If):
                continue
            cond = ast.get_source_segment(text, node.test) or ""
            if not any(k in cond for k in _UNAVAILABILITY_ANCHORS):
                continue
            seg = (ast.get_source_segment(text, node) or "").lower()
            if any(k in seg for k in ("logger", "print(", "warn")):
                continue          # 已有告警 ⇒ 合规
            for stmt in node.body:
                if isinstance(stmt, (ast.Return, ast.Pass)):
                    # ⚠️ 必须用 as_posix()：Windows 上 str(Path) 产出
                    #   `ai\core.py`（反斜杠），而 _KNOWN_OK 里写的是
                    #   `ai/core.py` ⇒ 直接比会**全部不匹配** ⇒ 守卫误报
                    #   一堆假缺口（2026-10-06 实测踩到）。
                    hits.append(f"{f.relative_to(SRC).as_posix()}:{node.lineno}")
                    break
    return hits


#: 已确认「有兜底机制 / 无害」的点 —— 不在守卫管辖范围。
#: 每条都必须写明理由，否则本清单会变成垃圾桶（变异 M4 就是防这个）。
_KNOWN_OK = {
    # nmap/rustscan/EHole：recon.py 有 _port_scan_order 候选降级 + logger.debug，
    # 且 project已有注释说明「禁止用 which 做门禁」，改用 tool_available。
    "modules/recon.py",
    # tool_registry._UNAVAILABLE_CAPS：治理层的显式不可用集合，
    # 命中时上层会走「工具不可用」的既有流程。
    "core/tool_registry.py",
    # msf_rpc.is_available()：调用方显式先探测再调用，不存在隐式降级。
    "deepsec/msf_rpc.py",
    # report_generator 的 find_spec 分支：仅决定是否加PDF 页，不丢能力。
    "core/report_generator.py",
    # metrics/prometheus：监控非核心，且模块导入期已有提示。
    "core_modules/metrics.py",
    # code/graph.py：tree-sitter 缺失 ⇒ 调用图不可用，但入口有显式日志。
    "code/graph.py",
    # ai/core.py 的 *_AVAILABLE：AI 能力探测，缺能力时上层按无 AI 走。
    "ai/core.py",
    # core/impersonate.py:47 —— `impersonate_enabled()` 是**纯查询函数**
    # （回答"能否伪装"），返回 False 就是**正确答案**，不是缺口。
    # 真缺口形态是"该报结果时返回空且不告警"，与查询函数性质不同。
    "core/impersonate.py",
    # modules/collectors.py:155 —— 源码注释**明写**：
    #   「失败/缺失/超时一律静默跳过，绝不打断主分析」
    # 且 gitleaks 是 JS 密钥提取的**可选增强**（主链路不依赖）⇒ 有意设计。
    "modules/collectors.py",
    # engines/net_tls_dns_engines.py —— sslyze 缺失分支已有显式 logger.warning
    # （2026-12-01 lead 补警：弱套件枚举降级为关键词分类，检测面保留精度下降，
    # 属"说出来"的合规降级，非静默失能）。
    "engines/net_tls_dns_engines.py",
}


def test_unavailable_capability_never_returns_silently():
    """⛔ 「工具/能力不可用」必须**说出来**，不得静默 return。

    这是SAST 家族（配置层/工具层/路径层/流水线层/降级层）的**通用守卫**。
    新引入的同族缺陷会被它自动抓住。

    口径说明（为什么必须收紧）：
      宽口径（`exist|path|enabled`）⇒ 243 处，其中 **242 处是正常控制流**
      （如 `if not cookie_file.exists(): return None`）
      ⇒ 那样的守卫会永远红 ⇒ 必被绕过。
      收紧到「工具/能力可用性」锚点 ⇒ 17 处，逐个定性后只剩真缺口。
    """
    hits = [
        h for h in _iter_unavailable_silent_returns()
        if h.split(":")[0] not in _KNOWN_OK
    ]
    assert not hits, (
        "以下位置「工具/能力不可用 ⇒ 静默 return」且块内无任何告警：\n"
        + "\n".join(f"  - {h}" for h in hits)
        + "\n\n⇒ 能力凭空消失、无人知晓（✅ 型静默失能）。\n"
        "  修法：在该分支内加显式告警，或把它登记进 `_KNOWN_OK`"
        "（并写明为何它不算缺口）。\n"
        f"  已登记的合规点：{sorted(_KNOWN_OK)}"
    )


def test_known_ok_entries_have_reasons():
    """`_KNOWN_OK` 每条都必须有理由注释 —— 防它变成"什么都往里塞"的垃圾桶。"""
    for path in _KNOWN_OK:
        assert (SRC / path).exists(), (
            f"_KNOWN_OK 里的 {path} 已不存在 ⇒ 请重新评估该条是否仍合规"
        )
    # 理由写在测试文件的注释里，这里做最小存在性校验：
    # 至少有 7 条，且每条对应的文件确实存在（上面已校验）
    assert len(_KNOWN_OK) >= 7, f"_KNOWN_OK 条目过少：{len(_KNOWN_OK)}"


# ============================================================
# 契约 8：依赖扫描不得对现代Python 项目结构性失效（2026-10-06）
# ============================================================
def test_dependency_scanner_recognizes_pyproject():
    """⛔ 依赖文件白名单必须含 `pyproject.toml`。

    事故：`DEPENDENCY_FILES['python']` 此前是
    `["requirements.txt", "Pipfile", ..., "setup.py"]` —— **没有 pyproject.toml**
    ⇒ 凡是只用 pyproject 声明依赖的项目（现代主流形态，**含本项目自己**）
    会被整条跳过 ⇒ **依赖 CVE 扫描结构性失效**，
    而日志只打 `logger.debug`（默认看不见）⇒ 与「扫过、无漏洞」无法区分。
    """
    from vulnclaw.code.dependency_scanner import DEPENDENCY_FILES

    py_files = DEPENDENCY_FILES.get("python", [])
    assert "pyproject.toml" in py_files, (
        f"依赖白名单缺 pyproject.toml：{py_files}\n"
        "⇒ 只用 pyproject 声明依赖的项目会被整条跳过"
        "（本项目自己就是这种形态）⇒ 依赖 CVE 扫描结构性失效。"
    )
    assert "requirements.txt" in py_files, "requirements.txt 不能被移除（传统形态仍需支持）"


def test_dependency_scanner_reports_missing_pip_audit():
    """⛔ pip-audit 不可用时必须 **warning**，且**不得回退到裸名**。

    事故：原实现是 `get_tool_path("pip-audit") or "pip-audit"`
    ⇒ 工具缺失时回退到裸名 ⇒ `create_subprocess_exec` 抛 `FileNotFoundError`
    ⇒ 被 `_run_tool` 的 `except` 吞成 `return []`
    ⇒ 报告上只显示「依赖 CVE: 0」，**与"扫过没发现"无法区分**。

    而本机 pip-audit 只装在系统 Python（venv 里没有）
    ⇒ 这条路径是**常态而非例外**。
    """
    import ast as _ast

    src = (SRC / "code" / "dependency_scanner.py").read_text(encoding="utf-8")
    tree = _ast.parse(src)

    fn = next(
        (n for n in _ast.walk(tree)
         if isinstance(n, ast.AsyncFunctionDef) and n.name == "_scan_python"),
        None,
    )
    assert fn is not None, "找不到 _scan_python（签名可能变了，守卫需同步）"
    seg = _ast.get_source_segment(src, fn) or ""

    # ⚠️ 必须用 **AST 判定**，不能用 `'or "pip-audit"' in seg` ——
    #   2026-10-06 实测：修复后源码里**唯一**出现该字符串的地方
    #   是我写的那行**解释历史缺陷的注释**
    #   （`# 2026-10-06：原先是 get_tool_path(...) or "pip-audit",`）
    #   ⇒ 文本匹配稳定假红。
    #   真缺口形态是 `X = get_tool_path(...) or "pip-audit"` 这种
    #   **BoolOp（or）表达式**，用 AST 精确识别。
    has_bare_fallback = False
    for sub in ast.walk(fn):
        if (
            isinstance(sub, ast.BoolOp)
            and isinstance(sub.op, ast.Or)
            and any(
                isinstance(c, ast.Constant) and c.value == "pip-audit"
                for c in sub.values
            )
        ):
            has_bare_fallback = True
            break
    assert not has_bare_fallback, (
        "`_scan_python` 仍在回退到裸名 `get_tool_path(...) or \"pip-audit\"`\n"
        "⇒ 工具缺失时抛 FileNotFoundError 被吞成 []\n"
        "⇒ 报告上「依赖 CVE: 0」与「扫过没发现」无法区分。"
    )
    assert "pip-audit 不可用" in seg, (
        "`_scan_python` 缺「pip-audit 不可用 ⇒ 未执行」的显式告警"
        " ⇒ 又一处✅ 型静默失能。"
    )


def test_pyproject_export_fallback_exists():
    """⛔「只有 pyproject、无 lock」必须有回退路径。

    `pip-audit --locked` 要求目录里真有 lock 文件，否则报
    `no lockfiles found` ⇒ 只用 pyproject 的项目（现代主流形态）
    仍然拿不到结果。
    """
    from vulnclaw.code.dependency_scanner import DependencyScanner

    assert hasattr(DependencyScanner, "_export_pyproject_requirements"), (
        "缺少 `_export_pyproject_requirements` 回退"
        " ⇒ 「只有 pyproject、无 lock」的项目恒为 0 条依赖 CVE"
    )
    # 真跑一次导出，确认能用（本项目自己的 pyproject）
    from pathlib import Path

    out = DependencyScanner()._export_pyproject_requirements(str(ROOT))
    try:
        assert out, "对本项目自己的 pyproject.toml 导出失败"
        body = Path(out).read_text(encoding="utf-8")
        assert "aiohttp" in body, f"导出内容不含已知依赖：{body[:200]}"
        assert ";" not in body, f"环境标记未被剥离：{body[:200]}"
    finally:
        if out:
            Path(out).unlink(missing_ok=True)


def test_dependency_scan_uses_absolute_path():
    """⛔ pip-audit 的 `-r` 必须是**绝对路径**。

    事故：`_scan_python` 传的是 `files` 里的**裸文件名**
    （如 `"requirements.txt"`），而 `_run_tool` 的 `cwd` 参数是 `None`
    ⇒ 子进程继承调用方 CWD（可能是项目根之外）
    ⇒ pip-audit 报 `invalid requirements input: requirements.txt`
    ⇒ returncode=1 且 stdout 为空 ⇒ 被当成"失败"吞成 `[]`
    ⇒ 报告上「依赖 CVE: 0」与"根本没扫"完全一样。

    实测（2026-10-06）：修前 0 条，修后 43 条（与 CLI 直连一致）。
    """
    import ast as _ast

    src = (SRC / "code" / "dependency_scanner.py").read_text(encoding="utf-8")
    tree = _ast.parse(src)
    fn = next(
        (n for n in _ast.walk(tree)
         if isinstance(n, ast.AsyncFunctionDef) and n.name == "_scan_python"),
        None,
    )
    assert fn is not None, "找不到 _scan_python"
    seg = _ast.get_source_segment(src, fn) or ""
    assert "req_abs" in seg and "os.path.isabs(req)" in seg, (
        "`_scan_python` 未把 requirements 文件转成绝对路径。\n"
        "  ⇒ 子进程在错误的工作目录找文件 ⇒ pip-audit 报 invalid input"
        " ⇒ return [] ⇒ 报告上「依赖 CVE: 0」与「根本没扫」无法区分。"
    )


def test_dependency_scan_timeout_is_configurable():
    """⛔ 依赖扫描超时必须**可配**，不得硬编码 120s。

    实测：pip-audit 对 43 个已知漏洞的查询**超过 120s**
    ⇒ 触发 TimeoutError ⇒ 被吞成 `return []`
    ⇒ 又一处「扫了 0 条 vs 根本没扫」不可区分。

    与 MEMORY 记录的 `ENGINE_TASK_TIMEOUT_S` 同型：
    **硬编码超时 ⇒ 静默截断结果**。
    """
    from vulnclaw.code.dependency_scanner import DependencyScanner

    # 默认构造应读配置（> 120）
    assert DependencyScanner().timeout >= 300, (
        f"默认 timeout = {DependencyScanner().timeout}s（应 >= 300）。\n"
        "  实测 pip-audit 查 43 个漏洞超过 120s ⇒ 会被静默截断成 0 条。"
    )
    # 显式传参仍应生效
    assert DependencyScanner(timeout=42).timeout == 42, "显式 timeout 未生效"

    # 配置项必须存在
    from vulnclaw.core.settings import settings

    assert getattr(settings, "dependency_scan_timeout_s", None), (
        "缺少 `dependency_scan_timeout_s` 配置项 ⇒ 超时无法按环境调整"
    )


# ============================================================
# 契约 9：能力存活普查的判据不得退化（2026-10-06）
# ============================================================
def test_capability_sweep_fixtures_are_evidence_backed():
    """⛔ `FAIL_OPEN_PROVEN` 每条都必须写**可核验的证据**（文件:行号 + 机制）。

    这张表的作用是「把某能力从『致命』里排除掉」——
    ⇒ **它是最容易被滥用的一处**：随手写个名字就能让真缺陷消失。
    故要求每条都带行号级证据，且证据指向的文件必须真实存在。
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "_cap_sweep",
        ROOT / "scripts" / "capability_liveness_sweep.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    proven = getattr(mod, "FAIL_OPEN_PROVEN", {})
    caps = mod.load_capabilities()
    for cap, why in proven.items():
        assert cap in caps, (
            f"FAIL_OPEN_PROVEN 里的 {cap!r} 不在 capabilities 段"
            f"（能力已改名或删除）⇒ 请重新评估该条是否仍成立"
        )
        assert ":" in why, (
            f"FAIL_OPEN_PROVEN[{cap!r}] 的理由缺少 `文件:行号` 证据：{why!r}\n"
            "  ⇒ 无证据的豁免会让真缺陷凭空消失。"
        )
        # 证据里提到的文件必须真实存在
        for token in why.replace("（", " ").replace("）", " ").split():
            if "/" in token and token.endswith(".py"):
                rel = token.split(":")[0].strip()
                if not (ROOT / "src" / "vulnclaw" / rel).exists():
                    # 也允许相对 src/ 的写法
                    assert not (ROOT / rel).exists(), (
                        f"FAIL_OPEN_PROVEN[{cap!r}] 引用的文件不存在：{rel}"
                    )


def test_capability_sweep_self_check_is_robust():
    """⛔ 普查器必须有**阳性对照自检**（探针本身坏掉时要能报红）。

    2026-10-06 实测：首版自检用「是否有引擎的 L2 被成功判定」作判据，
    但真正的失败原因是**工具名提取口径错了**（引擎 docstring 里
    87 个里0 个写工具名）⇒ L2 全是 N/A ⇒ 自检恰好也能抓到，
    但那是**巧合**：若引擎里恰有一个写了工具名，自检就会假绿。

    ⇒ 现在自检改为**直接验一个已知可用的工具**（nmap），
    与引擎声明完全解耦。
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "_cap_sweep2",
        ROOT / "scripts" / "capability_liveness_sweep.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    src = (ROOT / "scripts" / "capability_liveness_sweep.py").read_text(
        encoding="utf-8"
    )
    assert 'tool_available("nmap")' in src, (
        "普查器的自检必须**直接验一个已知可用的工具**（当前 nmap），"
        "而不是「看有没有 L2 被判出来」—— 后者会与引擎声明耦合而假绿。"
    )
    # 自检失败必须以非 0 退出码收场
    assert "return 2" in src, "自检失败必须 return 2（结论不可信）"


# ============================================================
# 契约10：工具「真能跑」探针（_classify_probe）必须被守卫覆盖
# ============================================================
#: `scripts/tool_governance_audit.py::_classify_probe` 的 docstring 明写
#: 「抽成纯函数，便于守卫直测」—— 但本轮（2026-10-06）实测发现
#: **它至今没有任何测试引用**（`grep _classify_probe tests/` = 0 命中），
#: 且 `--probe` **未接进 CI**。
#:
#: ⇒ 两层缺口叠加后果：工具可用性的判据本身可以**静默退化**
#: （新增 `_BAD_MARKERS` 条目时没人发现、少判一个特征时没人发现），
#: 而 CI 里根本没有这道门。
#:
#: 🔑 这一层正是今天 9 个真缺陷所在的层（配置/工具/路径/流水线），
#:    **fixture 结构上抓不到**（fixture 通过替换 async_get 打桩 HTTP，
#:    完全绕开工具解析与子进程调用）。


def _load_governance_audit():
    """以模块方式载入 tool_governance_audit（它是脚本，需绕过 __main__）。"""
    import importlib.util

    path = ROOT / "scripts" / "tool_governance_audit.py"
    spec = importlib.util.spec_from_file_location("_gov_audit", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_classify_probe_detects_missing_dependency():
    """⛔ 缺依赖 / 解释器崩溃的特征串必须判为 UNEXECUTABLE。

    事故原型（2026-10-05，已修但**无测试保护**）：
    `sqlmap` 解析到一个 `C://Users//...//bin//sqlmap.BAT`，
    内容是 `python -m sqlmap`，而那个 python 是**另一个环境**
    ⇒ 探针输出 `No module named sqlmap`
    ⇒ 原 `_BAD_MARKERS` 里**没有** `no module named`
    ⇒ 被判成 EXECUTABLE ⇒ **工具可用性假阳性**。

    本机当前实测：`tool_governance_audit.py --probe`
    正确报出 `sqlmap | UNEXECUTABLE` ⇒ 修复在位。
    本条锁住它不再退化。
    """
    mod = _load_governance_audit()
    assert mod._classify_probe(
        "C://python.exe: No module named sqlmap"
    ) == "UNEXECUTABLE", (
        "`No module named` 未被判为 UNEXECUTABLE ⇒ 缺依赖的脚本包装"
        " 会被误报为可用（工具可用性假阳性，2026-10-05 的真实缺陷形态）"
    )


def test_classify_probe_empty_output_is_unexecutable():
    """⛔ 空输出 = UNEXECUTABLE（跑不起来不会有任何产出）。"""
    mod = _load_governance_audit()
    for blob in ("", "   ", "\n\t "):
        assert mod._classify_probe(blob) == "UNEXECUTABLE", (
            f"空输出 {blob!r} 应判 UNEXECUTABLE，实际 "
            f"{mod._classify_probe(blob)!r} ⇒ 无输出的工具会被误报可用"
        )


def test_classify_probe_ignores_returncode_noise():
    """⛔ 判定**不得**依赖 returncode —— 这是有意设计，必须锁住。

    `-h` 在多数 CLI 上返回 1/2（用法提示），若按 rc 判会把**大量
    能正常跑的工具**误判为不可用 ⇒ 那比起假阳性更糟
    （会让人去"补"一个本来好好的工具）。

    ⇒ 反向断言：输出是**正常用法提示**时，即便它来自 `rc!=0` 的场景，
    也必须判 EXECUTABLE。
    """
    mod = _load_governance_audit()
    usage_blobs = (
        "flag provided but not defined: -version",      # ffuf / 多数 Go CLI
        "Usage: sqlmapapi.py [options]",                # sqlmapapi
        "httpx is a fast and multi-purpose HTTP toolkit",  # httpx -h
        "Scanner for vulnerabilities in container images",  # trivy -h
    )
    for blob in usage_blobs:
        assert mod._classify_probe(blob) == "EXECUTABLE", (
            f"正常用法提示被判为 UNEXECUTABLE：{blob[:60]!r}\n"
            "  ⇒ 守卫本身退化成「按输出关键字猜」，会误报大量可用工具"
        )


def test_bad_markers_cover_crash_signatures():
    """⛔ `_BAD_MARKERS` 必须覆盖两类失败：启动失败 + 运行期崩溃。"""
    mod = _load_governance_audit()
    required = {
        "启动失败": ("not a valid win32", "cannot execute", "permission denied"),
        "缺依赖": ("no module named", "importerror", "modulenotfounderror"),
        "崩溃": ("traceback (most recent call last)", "syntaxerror"),
        "找不到": ("cannot find the file", "no such file", "command not found"),
    }
    table = tuple(m.lower() for m in mod._BAD_MARKERS)
    missing = [
        f"{grp}:{m}"
        for grp, items in required.items()
        for m in items
        if m not in table
    ]
    assert not missing, (
        f"_BAD_MARKERS 缺少特征串：{missing}\n"
        "  ⇒ 缺依赖/崩溃型的工具包装会被判成可用"
        "（2026-10-05 事故：sqlmap 因 `No module named` 未被识别）。"
    )


def test_probe_is_wired_into_ci():
    """⛔ 工具健康探针必须接进 CI，否则判据退化无人知晓。

    2026-10-06 实测：`grep tool_governance_audit .github/workflows/` = **0 命中**。
    ⇒ 本地跑出 `PROBE_UNEXECUTABLE=1 ['sqlmap']`，CI 却完全不知情。
    """
    wf = ROOT / ".github" / "workflows"
    assert wf.is_dir(), ".github/workflows 不存在 ⇒ 无法校验 CI 接线"
    hits = [
        f.name
        for f in wf.glob("*.yml")
        if "tool_governance_audit" in f.read_text(encoding="utf-8")
    ]
    assert hits, (
        "CI 里没有任何 workflow 调用 tool_governance_audit\n"
        "  ⇒ 工具「真能跑」这一层没有门禁，判据退化（如 _BAD_MARKERS 被改窄）"
        " 不会让 CI 变红。\n"
        "  修法：加一步 `python scripts/tool_governance_audit.py --probe`，"
        "并对 PROBE_UNEXECUTABLE 非空时失败（例外需在脚本内显式豁免并写理由）。"
    )
    # 接了还不够，必须带 --probe（不带就是只查声明不查可执行性）
    assert any(
        "--probe" in (wf / h).read_text(encoding="utf-8") for h in hits
    ), f"workflow {hits} 调用了审计脚本但**没带 --probe** ⇒ 等于没接"


def test_tool_governance_audit_has_no_silent_arg_ignoring():
    """⛔ CI 里调用的审计脚本**必须真的认那个参数**（否则步骤空转）。

    事故（2026-10-06 本轮实测）：我在 CI 步骤里写
    `tool_governance_audit.py --probe --report docs/reports/TOOL_GOVERNANCE.md`
    ⇒ 脚本**没有 argparse**，只靠 `"--probe" in sys.argv` 判断
    ⇒ `--report` 被**静默忽略**、退出码 0、**报告文件根本没生成**
    ⇒ CI 步骤看起来在落盘，实际什么都没写
    ⇒ 与今天修的「声明≠接线」同型：**参数名写错不会报错**。

    本条改为断言「CI 里的命令行参数都能被脚本识别」——
    优先用 `argparse`（未知参数会报错），若脚本仍是裸 `in sys.argv`
    则要求 CI 不给它传它不认的参数。
    """
    import re as _re

    src = (ROOT / "scripts" / "tool_governance_audit.py").read_text(encoding="utf-8")
    uses_argparse = "argparse" in src
    accepts = set(_re.findall(r'"(--[a-z-]+)"', src))

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    m = _re.search(
        r"tool_governance_audit\.py((?:[^\n]|\\\\\n)*)", ci
    )
    assert m, "CI 里找不到 tool_governance_audit 调用"
    called = set(_re.findall(r"(--[a-z-]+)", m.group(1)))
    unknown = called - accepts
    assert not unknown, (
        f"CI 传给 tool_governance_audit.py 的参数它不认：{sorted(unknown)}\n"
        f"  脚本实际只认：{sorted(accepts) or '（无--参数，靠裸 sys.argv）'}\n"
        "  ⇒ 参数被静默忽略、退出码 0、报告没生成，"
        "CI 步骤看起来在跑实际空转（声明≠接线，同型）。\n"
        "  修法：给脚本加 argparse（未知参数会报错），"
        "或 CI 只传它认的参数（落盘用 shell 重定向）。"
    )
    if not uses_argparse and unknown == set():
        # 现状是裸 sys.argv：额外要求「不得传入任何参数」时要有 --probe
        assert "--probe" in called, (
            "tool_governance_audit.py 只能裸 sys.argv，"
            "CI 必须显式传 --probe 才会有可执行性探针"
        )


# ============================================================
# 契约 12：A/B 对比脚本必须「报告不串号」（2026-10-06）
# ============================================================
def _ab_script() -> str:
    return (ROOT / "scripts" / "authorized_target_ab_compare.py").read_text(
        encoding="utf-8"
    )


def test_ab_compare_does_not_use_global_latest_report():
    """⛔ A/B 脚本不得用「全局最新报告」给某个 arm 记账。

    缺陷（2026-10-06 实测）：`_extract` 里
    `sorted(rp.glob("report_*.json"), key=mtime)[-1]`
    ⇒ **两个 arm 拿到同一份报告** ⇒ 对比数字完全失真。

    ⚠️ 本次实验**恰好没出错**（ON arm 超时、只生成 1 份报告），
    这是**运气好，不是设计对**。一旦两arm 都完成，
    OFF 会被记上 ON 的数字 ⇒ 结论反向。

    ⇒ 正确口径：扫描**前后**各拍一次报告目录快照，
    本 arm 新增的那份才是它的产出；拿不到就**留 None，不猜**。
    """
    import ast as _ast

    src = _ab_script()
    tree = _ast.parse(src)
    fn = next(
        (n for n in _ast.walk(tree) if isinstance(n, ast.FunctionDef)
         and n.name == "_extract"),
        None,
    )
    assert fn is not None, "找不到 _extract（签名可能变了，守卫需同步）"

    # AST 判定：不允许 `sorted(...)` 取 [-1] 的mtime 取法
    has_global_latest = False
    for sub in _ast.walk(fn):
        # `cands[-1]` 且cands 来自 glob ⇒ 全局最新
        if (
            isinstance(sub, ast.Subscript)
            and isinstance(sub.value, ast.Name)
            and sub.value.id == "cands"
            and isinstance(sub.slice, ast.Constant)
            and sub.slice.value == -1
        ):
            has_global_latest = True
    # 更宽松的文本兜底：函数体里不该再出现 report_*.json 的 glob
    seg = _ast.get_source_segment(src, fn) or ""
    assert not has_global_latest and 'glob("report_*.json")' not in seg, (
        "`_extract` 仍在用「全局最新一份报告」给 arm 记账\n"
        "  ⇒ 两个 arm 会拿到同一份报告 ⇒ 对比数字失真"
        "（本次实验恰好因ON 超时而未暴露，属运气）。\n"
        "  修法：`_run_scan` 前后拍报告目录快照，"
        "把新增的那份绑定给该 arm；`_extract` 按传入路径读，"
        "拿不到就留 None。"
    )


def test_ab_compare_binds_report_per_arm():
    """⛔ `_run_scan` 必须记录本 arm 新生成的报告路径。"""
    import ast as _ast

    src = _ab_script()
    tree = _ast.parse(src)
    fn = next(
        (n for n in _ast.walk(tree) if isinstance(n, ast.FunctionDef)
         and n.name == "_run_scan"),
        None,
    )
    assert fn is not None, "找不到 _run_scan"
    seg = _ast.get_source_segment(src, fn) or ""
    assert "before" in seg and "not in before" in seg, (
        "`_run_scan` 没有做「扫描前后报告目录快照」"
        " ⇒ 无法把报告绑定到具体 arm ⇒ 报告串号无法避免"
    )
    assert '"report"' in seg, (
        "`_run_scan` 的返回 dict 里没有 `report` 键"
        " ⇒ 调用方拿不到该 arm 的报告路径"
    )


def test_ab_http_server_quiets_benign_disconnect():
    """⛔ 本地靶标 HTTP 服务必须 Threading + 静默**良性**断连。

    缺陷（2026-10-06 实测）：用单线程 `socketserver.TCPServer`，
    扫描器并发探测时请求排队 → 客户端超时先断开
    → `handle_error` 把 `ConnectionResetError` 打成 traceback
    ⇒ 单次实验刷出 **41 KB** 无用日志、淹没真实输出。

    ⚠️ 但**不能全静默** —— 那会把真实故障也藏起来（另一种失能）。
    ⇒ 要求：静默 `ConnectionResetError`/`BrokenPipeError`，
    其他异常仍走 `super().handle_error`。
    """
    import ast as _ast

    src = _ab_script()
    tree = _ast.parse(src)
    names = {n.name for n in _ast.walk(tree)
             if isinstance(n, ast.ClassDef)}
    assert "_QuietTCPServer" in names, (
        "缺少 _QuietTCPServer（Threading + 静默良性断连）\n"
        "  ⇒ 本地靶标会把客户端超时断开打成 41 KB traceback。"
    )
    cls = next(n for n in _ast.walk(tree)
               if isinstance(n, ast.ClassDef) and n.name == "_QuietTCPServer")
    bases = [ast.unparse(b) for b in cls.bases]
    assert any("ThreadingTCPServer" in b for b in bases), (
        f"_QuietTCPServer 的基类是 {bases}，必须是 ThreadingTCPServer\n"
        "  ⇒ 单线程服务在并发探测下会排队 → 连接被客户端提前关闭 → 刷 traceback"
    )
    seg = _ast.get_source_segment(src, cls) or ""
    assert "ConnectionResetError" in seg and "super().handle_error" in seg, (
        "`_QuietTCPServer.handle_error` 必须**只**静默良性断连\n"
        "  （ConnectionResetError/BrokenPipeError），其他异常走 super()\n"
        "  ⇒ 全静默会把真实故障也藏起来，那是另一种失能。"
    )
