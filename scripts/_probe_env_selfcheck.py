#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""环境自检探针：把「装了但项目看不见」的整个家族定性分类（2026-10-06）。

背景
----
今天暴露了三个同族缺陷（形态不同、根因相同）：
  ① PyJWT：包装在系统 Python、项目**没声明** ⇒ 能力静默关闭
  ② semgrep：装在系统 Python、**venv 与 PATH 都没有** ⇒ get_tool_path=None
  ③ ENABLE_SAST=0：配置层直接关闭

派工单要求做「环境自检守卫」，但**不能写成"缺工具就fail"** ——
本机 Docker / web.archive.org / 无 GPU 都是**有意降级**（TOOL_DENYLIST），
永红的守卫会被绕过。所以第一步必须**先把 28 个候选逐个定性**，
区分「真缺口」/「有意降级」/「模块名≠包名的假阳性」。

用法
----
    ./venv/Scripts/python.exe scripts/_probe_env_selfcheck.py
输出分类表，供人决定守卫口径。**本脚本只读，不改任何文件。**
"""
from __future__ import annotations

import ast
import importlib.util
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

#: import 名 → PyPI 包名（不一致的必须查，否则守卫会误报）
IMPORT_TO_PKG = {
    "jwt": "PyJWT",
    "yaml": "PyYAML",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "crypto": "pycryptodome",   # 或 pycryptodomex，需人工确认
    "dns": "dnspython",
    "dotenv": "python-dotenv",
    "h2": "h2",
    "yarl": "yarl",
    "z3": "z3-solver",
    "h2": "h2",
    "peft": "peft",
    "msgpack": "msgpack",
    "jinja2": "Jinja2",
    "playwright": "playwright",
    "esprima": "esprima-python",
    "reportlab": "reportlab",
    "weasyprint": "weasyprint",
    "tree_sitter": "tree-sitter",
    "llama_cpp": "llama-cpp-python",
    "docker": "docker",
    "uvloop": "uvloop",
    "torch": "torch",
    "transformers": "transformers",
    "prometheus_client": "prometheus-client",
    "pydantic_settings": "pydantic-settings",
    "hashids": "hashids",
    "scrapling": "scrapling",
    "tree_sitter_languages": "tree_sitter_languages",
}


def declared_packages() -> tuple[set[str], set[str]]:
    """从 pyproject 结构化解析出核心段与 full 段的**包名**（小写）。"""
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = data.get("project", {})

    def to_pkg(entry: str) -> str:
        return re.split(r"[<>=!~\[\s;]", str(entry), 1)[0].strip().lower()

    core = {to_pkg(x) for x in (proj.get("dependencies") or [])}
    full = {
        to_pkg(x)
        for x in ((proj.get("optional-dependencies") or {}).get("full") or [])
    }
    return core, full


def source_imports() -> set[str]:
    """用 AST 扫出项目源码里所有非标准库、非本地的顶层 import。"""
    mods: set[str] = set()
    for f in (SRC / "vulnclaw").rglob("*.py"):
        try:
            tree = ast.parse(f.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    mods.add(a.name.split(".")[0].lower())
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    mods.add(node.module.split(".")[0].lower())
    std = set(sys.stdlib_module_names)
    return mods - std - {"vulnclaw"}


def importable_in_venv(mod: str) -> bool:
    """在**项目 venv** 里能否 import —— 这是项目运行时的真实口径。"""
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


def importable_in_system_python(mod: str) -> bool:
    """系统 Python（pythoncore-3.14-64）里能否 import —— 定位「镜像型缺陷」。"""
    for exe in (
        r"C:\Users\39624\AppData\Local\Python\pythoncore-3.14-64\python.exe",
        sys.executable,
    ):
        try:
            r = subprocess.run(
                [exe, "-c", f"import importlib.util,sys;"
                            f"sys.exit(0 if importlib.util.find_spec({mod!r}) else 1)"],
                capture_output=True, timeout=30,
            )
            if r.returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            continue
    return False


def main() -> int:
    core, full = declared_packages()
    imps = source_imports()
    print("=" * 78)
    print(f"依赖段：core={len(core)} 个包, full={len(full)} 个包")
    print(f"源码 import 非标准库模块：{len(imps)} 个")
    print("=" * 78)

    rows = []
    for mod in sorted(imps):
        pkg = IMPORT_TO_PKG.get(mod, mod)
        declared = pkg.lower() in core or pkg.lower() in full
        where = pkg.lower() in core and "core" or (pkg.lower() in full and "full" or None)
        in_venv = importable_in_venv(mod)
        in_sys = False if in_venv else importable_in_system_python(mod)

        if declared and in_venv:
            cat = "OK"
        elif declared and not in_venv:
            cat = "DECLARED_NOT_INSTALLED"
        elif in_venv:
            cat = "IMPLICIT_INSTALLED"  # 能在venv 里跑，但没声明
        elif in_sys:
            cat = "MIRRORED"  # 只在系统 Python —— 镜像型缺陷
        else:
            cat = "MISSING"
        rows.append((mod, pkg, where, in_venv, in_sys, cat))

    headers = ("import", "包名", "声明段", "venv", "系统Py", "分类")
    print(f"\n{headers[0]:<18}{headers[1]:<22}{headers[2]:<8}"
          f"{headers[3]:<7}{headers[4]:<8}{headers[5]}")
    print("-" * 78)
    for mod, pkg, where, v, s, cat in rows:
        print(f"{mod:<18}{pkg:<22}{(where or '-'):<8}"
              f"{'Y' if v else '.':<7}{'Y' if s else '.':<8}{cat}")

    print("\n" + "=" * 78)
    print("分类统计与建议口径")
    print("=" * 78)
    buckets: dict[str, list[str]] = {}
    for mod, pkg, where, v, s, cat in rows:
        buckets.setdefault(cat, []).append(f"{mod}({pkg})")

    advice = {
        "OK": "健康，无需动作",
        "DECLARED_NOT_INSTALLED": "已声明未装 —— 若被主链路引用，缺依赖时会静默失能（PyJWT曾如此）",
        "IMPLICIT_INSTALLED": "⚠️ 隐式依赖：能跑但没声明 ⇒ 换环境/CI 必炸（PyJWT 曾如此）",
        "MIRRORED": "🔴 镜像型：只装在系统 Python ⇒ get_tool_path 判 None（semgrep 曾如此）",
        "MISSING": "缺依赖 —— 需确认是否被 try/except ImportError 静默吞掉",
    }
    for cat in ("OK", "DECLARED_NOT_INSTALLED", "IMPLICIT_INSTALLED", "MIRRORED", "MISSING"):
        items = buckets.get(cat, [])
        if not items:
            continue
        print(f"\n[{cat}] {len(items)} 个")
        print(f"  建议：{advice[cat]}")
        print("  " + ", ".join(items[:14]) + (" …" if len(items) > 14 else ""))

    risky = [c for c in ("IMPLICIT_INSTALLED", "MIRRORED") if buckets.get(c)]
    print("\n" + "=" * 78)
    if risky:
        print(f"⛔ 高风险族（静默失能来源）：{', '.join(risky)}")
        print("   ⇒ 守卫应对这些要求「可用 **或** 明确报告不可用」，禁止静默缺省。")
        return 1
    print("✅ 无高风险族")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())