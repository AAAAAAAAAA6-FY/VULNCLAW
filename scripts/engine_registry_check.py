#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""G.3 引擎注册一致性矩阵（只核对出报告，不改注册）。

任务清单 v2 组 G：核对三方是否一致——
    A. engines/*.py 里实际定义的引擎类（AST 提取 name）
    B. engines/__init__.py 的导出（__all__ / import 名单）
    C. phases_taskgen.py 的引擎池（global_engines / engine_priority）
外加 settings 中相关开关。任一环缺失，引擎都可能"定义了却跑不到"。

用法：
    python scripts/engine_registry_check.py
输出：
    docs/reports/engine_registry_matrix.md
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "vulnclaw"
ENG = SRC / "engines"
INIT_PY = ENG / "__init__.py"
TASKGEN = SRC / "ai" / "orchestration" / "phases" / "phases_taskgen.py"
OUT = ROOT / "docs" / "reports" / "engine_registry_matrix.md"


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8-sig", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def _defined_engines() -> list[tuple[str, str, str]]:
    out = []
    for f in sorted(ENG.glob("*.py")):
        if f.name.startswith("_"):
            continue
        try:
            tree = ast.parse(_read(f))
        except Exception:  # noqa: BLE001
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
        # 模块级 ImportFrom 绑定：引擎名可以「子包常量转一手」再赋给类属性
        # （symbolic_engine.py:31 `from .symbolic.detectors import ENGINE_NAME`、
        # :113 `name = ENGINE_NAME`）。旧判据只认同文件常量 ⇒ 该引擎被漏定义，
        # 任务池里的 symbolic_logic 成了假孤儿（矩阵 UNMATCHED_IN_POOL=1 的根因）。
        imports = {
            (alias.asname or alias.name): (node.module, alias.name, node.level)
            for node in tree.body
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }

        def resolve_import_name(bind: str) -> str | None:
            """解析「子包常量转一手」的最终字符串（跟随本文件 ImportFrom 一层）。

            只处理本仓相对导入（``level>0`` ⇒ 相对 ``engines/`` 解析；
            ``from .symbolic.detectors import ENGINE_NAME`` ⇒
            ``engines/symbolic/detectors.py``）。绝不 import 任何模块 ——
            检查器必须保持纯静态；解析不到返回 None（fail-closed 宁漏勿错）。
            """
            target = imports.get(bind)
            if target is None:
                return None
            module, attr, level = target
            if level <= 0 or not module:
                return None  # 非本仓相对导入：静态解析不可靠，不猜
            mod_path = f.parent / Path(*module.split("."))
            if mod_path.is_dir():
                mod_path = mod_path / "__init__.py"
            else:
                mod_path = mod_path.with_suffix(".py")
            try:
                mod_tree = ast.parse(_read(mod_path))
            except Exception:  # noqa: BLE001
                return None
            for mnode in mod_tree.body:
                if (isinstance(mnode, ast.Assign) and len(mnode.targets) == 1
                        and isinstance(mnode.targets[0], ast.Name)
                        and mnode.targets[0].id == attr
                        and isinstance(mnode.value, ast.Constant)
                        and isinstance(mnode.value.value, str)):
                    return str(mnode.value.value)
            return None

        def is_engine_class(class_name: str, seen: set[str] | None = None) -> bool:
            seen = seen or set()
            if class_name in seen:
                return False
            seen.add(class_name)
            bases = class_bases.get(class_name, set())
            return "BaseEngine" in bases or any(is_engine_class(base, seen) for base in bases)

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
                        if isinstance(tg, ast.Name) and tg.id == "name":
                            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                                out.append((value.value, f.name, node.name))
                            elif isinstance(value, ast.Name) and value.id in constants:
                                out.append((constants[value.id], f.name, node.name))
                            elif isinstance(value, ast.Name):
                                resolved = resolve_import_name(value.id)
                                if resolved is not None:
                                    out.append((resolved, f.name, node.name))
    return out


def _read_source(path: Path) -> str:
    """读取源码文本并去掉 UTF-8 BOM（BOM 会让 ast.parse 直接抛 SyntaxError）。"""
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _pool_names(task_text: str) -> tuple[set[str], set[str]]:
    """提取 taskgen 里**位于"引擎位"**的名字。

    返回 ``(scheduled, declared_unscheduled)``：
      - ``scheduled``：真正进入**调度池**的名字；
      - ``declared_unscheduled``：出现在 ``_known_unscheduled`` 字面量里的名字 ——
        这些是**故意不独立调度**的引擎（ⓐ 能力由别的引擎内部承接 / ⓑ 样本型引擎
        吃本地样本不吃 URL），属于「已声明」而不是「漏调度」。

    旧实现用 ``re.findall(r"['\\"]([a-z][a-z0-9_]{3,})['\\"]", task_text)`` 抓全文字符串
    字面量，结果把字典键/配置字段（``api_key``、``created_at``、``engine``、``engines``、
    ``invariant_diff_enabled`` …）也当成"任务池里的引擎名"，一次性产出 94 条
    ``UNMATCHED_IN_POOL`` 噪音——该指标因此完全不可信。

    现在只取以下**真正的引擎位**（注释 / docstring / 任意字符串字面量一律不算）：
      1) ``engine_priority = {...}`` 字典的键（含 ``.update({...})`` 形式）；
      2) 任务字典里 ``{"engine": "x"}`` / ``{"engines": ["x", ...]}`` 的值；
      3) ``_bump("x", n)`` 这类显式引擎参数；
      4) ``engine_priority.get("x", n)`` / ``engine_priority.pop("x", None)``；
      5) ``global_engines`` / ``_known_unscheduled`` 的**字面量**元素（含
         ``.add()`` / ``.update()`` / ``.append()`` / ``.extend()`` 形式）。
         ⚠️ 这两处在真实文件里都是**函数内局部字面量**而非模块级（见
         ``phases_taskgen.py:1696`` 与 ``:1782``），且会被重新赋值
         （``:1801`` / ``:1813``）——故按"任何位置的 ast.Assign + 名字匹配"取，
         只接受字面量元素，重赋值形成的动态值自然被忽略。
    """
    names: set[str] = set()
    unscheduled: set[str] = set()

    def _add(value: object) -> None:
        if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_]+", value):
            names.add(value)

    try:
        tree = ast.parse(task_text)
    except Exception as exc:  # noqa: BLE001 - 解析失败时退回"无候选"，不产假命名
        print(f"[warn] taskgen 解析失败，任务池名字提取跳过: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return names, unscheduled

    _UNSCHEDULED_POOL = "_known_unscheduled"
    _SCHEDULED_POOLS = ("global_engines",)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "engine_priority" for t in node.targets
        ) and isinstance(node.value, ast.Dict):
            for k in node.value.keys:
                if isinstance(k, ast.Constant):
                    _add(k.value)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "update" and isinstance(node.func.value, ast.Name) \
                and node.func.value.id == "engine_priority" and node.args:
            for arg in node.args:
                if isinstance(arg, ast.Dict):
                    for k in arg.keys:
                        if isinstance(k, ast.Constant):
                            _add(k.value)
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value in ("engine", "engines"):
                    if isinstance(v, ast.Constant):
                        _add(v.value)
                    elif isinstance(v, (ast.List, ast.Tuple)):
                        for el in v.elts:
                            if isinstance(el, ast.Constant):
                                _add(el.value)
        if isinstance(node, ast.Call):
            fn = node.func
            # _bump("sqli", 3)：显式引擎参数
            if isinstance(fn, ast.Name) and fn.id == "_bump" and node.args:
                first = node.args[0]
                if isinstance(first, ast.Constant):
                    _add(first.value)
            # **只认 engine_priority.get("x", n) / .pop("x", None)**：
            # 任意 `.get("x")` 会把业务字典键（evidence/params/type…）一并吞进来，
            # 这正是上一版 UNMATCHED_IN_POOL 仍是噪音的原因。
            elif (
                isinstance(fn, ast.Attribute)
                and fn.attr in ("get", "pop")
                and isinstance(fn.value, ast.Name)
                and fn.value.id == "engine_priority"
                and node.args
            ):
                first = node.args[0]
                if isinstance(first, ast.Constant):
                    _add(first.value)
        # 5) global_engines / _known_unscheduled 的字面量赋值与增补调用
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if not isinstance(t, ast.Name):
                    continue
                if t.id == _UNSCHEDULED_POOL:
                    bucket, target = unscheduled, True
                elif t.id in _SCHEDULED_POOLS:
                    bucket, target = names, False
                else:
                    continue
                if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                    for el in node.value.elts:
                        if isinstance(el, ast.Constant) and isinstance(el.value, str):
                            (unscheduled if target else names).add(el.value)
                elif isinstance(node.value, ast.Dict):
                    for k in node.value.keys:
                        if isinstance(k, ast.Constant) and isinstance(k.value, str):
                            (unscheduled if target else names).add(k.value)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and isinstance(node.func.value, ast.Name) \
                and node.func.value.id in (_UNSCHEDULED_POOL, *_SCHEDULED_POOLS) \
                and node.func.attr in ("add", "update", "append", "extend", "discard"):
            bucket = unscheduled if node.func.value.id == _UNSCHEDULED_POOL else names
            for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                items = arg.elts if isinstance(arg, (ast.List, ast.Tuple, ast.Set)) else [arg]
                for el in items:
                    if isinstance(el, ast.Constant) and isinstance(el.value, str) \
                            and re.fullmatch(r"[a-z][a-z0-9_]+", el.value):
                        bucket.add(el.value)
    # 「已声明未调度」不该同时被算成"已调度"，否则该列会两头都亮。
    return names - unscheduled, unscheduled


def _init_names(init_text: str) -> tuple[set[str], set[str]]:
    """从 ``engines/__init__.py`` 提取 **AST 结构位** 上的名字。

    返回 ``(imported, all_names)``：
      - ``imported``：``ast.Import`` / ``ast.ImportFrom`` 的 names（取末段与 asname）；
      - ``all_names``：``__all__`` 字面量列表/元组/集合里的字符串元素。

    ⚠️ 2026-10-13 修 G-04：旧实现是
        ``re.search(r"__all__\\s*=\\s*\\[(.*?)\\]", init_text, re.S)``
    再加一句「兜底」
        ``names |= set(re.findall(r"['\\"]([a-z][a-z0-9_]{2,})['\\"]", init_text))``
    —— 第二个正则把**整个文件里所有小写字符串字面量**都当成"已导出"，
    注释与 docstring 同样算数。这不是理论风险：全仓唯一的假绿正是这样来的
    —— 引擎 ``sqli`` 被判成「在 ``__all__`` = 是」，而它唯一命中的位置是
    ``engines/__init__.py:236`` 的一句**注释**
    （``# key 统一用引擎的 name 属性（如 "sqli"）…``）。
    ``rfi`` 更荒唐：它命中的是 ``:198`` 注释里 "Cloud**Form**ation" 的子串。

    根因与本文件 `_pool_names` 记录的上一轮教训同型：**注释 / docstring /
    任意字符串字面量都不是引擎位**（"『修好一处』不等于『这类都修好了』"）。
    解析失败时返回两个空集（fail-closed：宁可不判，不产假命名）。
    """
    imported: set[str] = set()
    all_names: set[str] = set()
    try:
        tree = ast.parse(init_text)
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] engines/__init__.py 解析失败，导出名单跳过："
              f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return imported, all_names
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                imported.add(alias.asname or alias.name)
                imported.add(alias.name.split(".")[-1])
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if (isinstance(tgt, ast.Name) and tgt.id == "__all__"
                        and isinstance(node.value, (ast.List, ast.Tuple, ast.Set))):
                    all_names |= {
                        el.value for el in node.value.elts
                        if isinstance(el, ast.Constant) and isinstance(el.value, str)
                    }
    return imported, all_names


def _init_link(imported: set[str], all_names: set[str],
               class_name: str, engine_name: str) -> tuple[bool, bool]:
    """单个引擎与 ``engines/__init__.py`` 的**结构**关系 → ``(in_init, in_all)``。

    - ``in_init``：引擎类真的被 import ⇒ 会进 ``ENGINE_REGISTRY``（该表由
      ``globals()`` 汇总，见 ``engines/__init__.py`` 尾部 P0-3 段），是真正的注册位；
    - ``in_all``：该类名出现在 ``__all__`` 字面量里（面向 `from … import *` 的再导出位）。

    ⚠️ **按类名匹配**，不是按引擎 name 属性：本文件装的是 ``SQLiEngine`` 这种类名，
    而 ``_defined_engines`` 给出的 name 是 ``sqli``。用 name 做裸子串匹配正是旧实现的
    假绿来源（注释里写一句 "sqli" 就能通过）。引擎 name 也一并接受，是为了容忍
    将来 ``__all__`` 直接列 name 的写法。
    """
    keys = (class_name, engine_name)
    return (any(k in imported for k in keys), any(k in all_names for k in keys))


def main() -> int:
    init_text = _read(INIT_PY)
    task_text = _read(TASKGEN)
    imported, all_names = _init_names(init_text)
    engines = _defined_engines()
    scheduled, declared_unscheduled = _pool_names(task_text)

    rows = []
    for name, fname, cname in engines:
        # ⚠️ 2026-10-13 修 G-04：三列全部改为 AST 结构判据。旧实现是裸子串
        # `name in init_text` / `name in task_text` —— 在这两个文件里写一句
        # 提到引擎名的注释就能通过，会把"没接线"固化成报告里的 ✅。
        in_init, in_all = _init_link(imported, all_names, cname, name)
        in_task = name in scheduled
        in_known = name in declared_unscheduled
        # 【重要】本项目引擎为 **glob 自动发现 + ENGINE_REGISTRY 按 name 注册**，
        # 因此"未在 __init__.py 显式导出"是**正常现象**，不能据此判定缺失。
        # 只要出现在任一注册/调度链路（__init__ 或 taskgen 调度池）即视为已接入。
        #
        # `_known_unscheduled` 是**故意例外**（见 phases_taskgen.py:1782）：
        # 里面是「ⓐ 能力由别的引擎内部承接」与「ⓑ 样本型引擎（requires_artifact=True，
        # 吃本地样本不吃 URL，本来就不该进 URL 池）」。它们属于**已声明、刻意不调度**，
        # 必须算「已接入」，绝不能判成红 —— 会误报的守卫必然被加白名单绕过
        # （tests/test_sp20_worker.py:298-313 的原话）。
        if in_init or in_task or in_known:
            status = "OK（已接入注册/调度链路）"
        else:
            status = "两处均缺（需确认是否跑得到）"
        rows.append({
            "name": name, "file": fname, "class": cname,
            "init": in_init, "all": in_all, "task": in_task,
            "known_unscheduled": in_known, "status": status,
        })

    # 任务池里引用了但未定义的名字（疑似遗留/打字错误）
    defined = {r["name"] for r in rows}
    pool_names = scheduled | declared_unscheduled
    orphan = sorted(n for n in pool_names
                    if n not in defined
                    and n not in {"global_engines", "engine_priority", "max_engines_per_param"})

    counts: dict[str, int] = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1

    lines = [
        "# 引擎注册一致性矩阵（G.3）",
        "",
        "> 由 `scripts/engine_registry_check.py` 生成，**只核对不改注册**。",
        "> 三方：A 引擎类定义（`engines/*.py`）｜ B 导出（`engines/__init__.py`）｜ "
        "C 任务池（`phases_taskgen.py`）。",
        "> 注意：这里是静态注册矩阵；继承得到的名称、模块常量名称或动态注册可能不在 "
        "静态表中。运行时实际发现/实例化数量以扫描报告的 `engine_inventory` 为准。",
        "",
        f"引擎总数：**{len(rows)}**",
        "",
        "| 状态 | 数量 | 含义 |",
        "|---|---|---|",
    ]
    for st in ("OK（已接入注册/调度链路）", "两处均缺（需确认是否跑得到）"):
        lines.append(
            f"| {st} | {counts.get(st, 0)} | "
            + ("已出现在 __init__ 导入/导出、taskgen 调度池，或已声明为"
               "「故意不调度」（`_known_unscheduled`）；引擎实际为 glob 自动发现，"
               "未显式导出属正常"
               if st.startswith("OK") else
               "既未导出也未入任何池（连 `_known_unscheduled` 都没声明）→"
               "**扫描时根本跑不到**")
            + " |"
        )

    lines += [
        "",
        "## 明细",
        "",
        "| 引擎名 | 文件 | 类 | 在 __init__ | 在 __all__ | 在任务池 | 已声明未调度 | 状态 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in sorted(rows, key=lambda x: (x["status"] != "两处均缺（需确认是否跑得到）", x["name"])):
        lines.append(
            f"| `{r['name']}` | {r['file']} | {r['class']} | "
            f"{'是' if r['init'] else '否'} | {'是' if r['all'] else '否'} | "
            f"{'是' if r['task'] else '否'} | "
            f"{'是（故意不调度）' if r['known_unscheduled'] else '否'} | {r['status']} |"
        )

    if orphan:
        lines += [
            "",
            "## 任务池中未匹配到引擎定义的名字（需人工确认）",
            "",
        ]
        lines += [f"- `{n}`" for n in orphan[:40]]

    lines += [
        "",
        "## 处置原则",
        "",
        "1. 「两处均缺」= 引擎定义了但既没导入 `__init__.py`、没入调度池、连 "
        "`_known_unscheduled` 都没声明 → **扫描时根本跑不到**，需确认是遗漏注册"
        "还是已废弃（废弃则由人决定下线，脚本不自动删）。",
        "2. 「在任务池 = 否 / 已声明未调度 = 是」= **故意不独立调度**，不是缺陷。",
        "   `_known_unscheduled` 装的是两类：ⓐ 能力由别的引擎内部承接；"
        "ⓑ 样本型引擎（`requires_artifact=True`，吃本地样本不吃 URL，"
        "永远不该进 URL 池）。判红是误报——会误报的守卫必然被加白名单绕过。",
        "3. 「在 `__all__` = 否」≠ 未注册（`ENGINE_REGISTRY` 由 `globals()` 汇总，"
        "只看**是否被 import**）；`__all__` 只影响 `import *` 的再导出面。",
        "4. 本表三列均为 **AST 结构判据**：只看 import 名单、`__all__` 字面量、"
        "引擎位字面量。**注释 / docstring / 任意字符串字面量都不算**——"
        "旧实现用裸子串，写一句提到引擎名的注释就能通过（`sqli` 曾因此假绿）。",
        "5. 任何补齐动作后需重跑 `pytest tests/test_engines_core.py` 与 "
        "`python scripts/benchmark.py`，确认不回归；改判据后必须重跑 "
        "`python scripts/engine_registry_check.py` 重生成本文件。",
        "",
    ]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"ENGINES={len(rows)} " + " ".join(f"{k}={v}" for k, v in counts.items()))
    if orphan:
        print(f"UNMATCHED_IN_POOL={len(orphan)}")
    print(f"REPORT={OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
