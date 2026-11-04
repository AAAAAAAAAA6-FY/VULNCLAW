#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""判据原子（predicate atom）覆盖报告：AST 提取 + fixture 驱动逐原子 T/F 计数。

为什么需要：现有 benchmark 只证「结果对」——TP/FN/FP/TN 只知道 finding 有没有
出来，证不了「判据的每个布尔原子都被正反两向测过」。判据原子 = 判定函数里的
布尔条件（如 `status == 200`、`"public" in cc`、`origin == "application"`、
`len(text) > 100`、`success >= 2`）。一个 finding 出来了，可能是判据里 5 个原子
只有 2 个被真正双向测过——另外 3 个是 BLIND（恒真/恒假/从未执行），判定结论
建立在未经验证的原子上。本脚本把这一层暴露出来。

原子定义（AST 提取）：
  - ast.Compare（整条比较算一个原子；若是 BoolOp 的直接操作数，带 parent_op
    记录 and/or 语义）；
  - ast.BoolOp 的每个**非 Compare / 非 BoolOp / 非常量**操作数（裸名真值、
    调用结果真值、`not x` 等）算一个原子；
  - if/while/ifexp 测试位上的裸表达式（非 Compare/BoolOp/Constant）算
    kind=truth 原子（如 `if waf_type:`、`if not cacheable1:`）。

计数实现（Python 3.14 venv 无 coverage 包，不引新依赖）——sys.settrace 三种模式：
  - direction：原子行是 if/while 测试行 → 用分支走向计数。body 首行命中=T，
    else/落空=F。单行复合条件（`if A and B:` 同一行）短路侧不可分：and 操作数
    T 精确/F 上界，or 操作数 F 精确/T 上界（正文脚注）。单行 if 体
    （`if c: return True`）用「函数返回事件」检测 True 走向，同函数前向=F。
  - differential：多行 BoolOp 的非末位操作数 → 相邻操作数行命中差分
    （and：后继行被执行次数=T、差值=F；or 反之）。
  - eval：测试位之外、差分也算不了的原子（如 `return a in b`、单行
    `return x and y`）→ 行事件推不出真值，记 EVAL_ONLY（只记执行次数，
    不计入 BLIND——「不可观测」不等于「没测过」）。

数据源口径：只 trace `--engines` 指定引擎模块**源文件**里的执行行；驱动数据 =
该引擎目标类在 tests/fixtures/engines/ 下 fixture 的全部 case（class 声明匹配），
经 scripts/benchmark.py 的 mock/seam 离线驱动（_run_case）。**非全量
benchmark**（全量约 250s；本口径只跑目标引擎 fixture，分钟级）。危险闸门
（requires_danger_level）在 benchmark main 里会 SKIP，本脚本按 fixture 原样
离线跑（mock 世界无真实动作）。

用法：
    python scripts/predicate_coverage.py                          # 默认两个模块
    python scripts/predicate_coverage.py --engines http_engines   # 单模块
    python scripts/predicate_coverage.py --list                   # 只列提取结果不跑

输出：docs/reports/PREDICATE_COVERAGE.md（脚本领地，勿手改）。
"""
from __future__ import annotations

import argparse
import asyncio
import ast
import importlib
import importlib.util
import io
import os
import sys
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

# 与 benchmark.py 同口径的离线环境（必须在任何 vulnclaw 导入之前 setdefault）
os.environ.setdefault("AI_PROBE_ENABLED", "0")
os.environ.setdefault("XSS_BROWSER_VERIFY", "0")

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "engines"
REPORT_PATH = ROOT / "docs" / "reports" / "PREDICATE_COVERAGE.md"


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001 - 无法还原就用占位
        return "<expr>"


# ============================================================================
# 1. AST 静态提取
# ============================================================================

class PredicateExtractor(ast.NodeVisitor):
    """从模块 AST 里提取目标类方法（和指定模块级函数）中的布尔原子。

    target_funcs=None → 不提取任何模块级函数；显式集合 → 只提列出的函数名。
    （模块级 import 期辅助函数如 _build_cloud_metadata 不算判据，默认排除。）
    """

    def __init__(self, filename: str, target_classes: Optional[Set[str]] = None,
                 target_funcs: Optional[Set[str]] = None):
        self.filename = filename
        self.target_classes = target_classes or set()
        self.target_funcs = target_funcs  # None 或显式集合
        self.atoms: List[Dict] = []
        self._boolops: List[Tuple[ast.BoolOp, Optional[str], str]] = []

    # ---- 顶层分发 ----
    def visit_Module(self, node: ast.Module) -> None:
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if self.target_funcs and item.name in self.target_funcs:
                    self._extract_from_function(item, None)
            elif isinstance(item, ast.ClassDef):
                self.visit_ClassDef(item)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if self.target_classes and node.name in self.target_classes:
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._extract_from_function(item, node.name)
        # 非目标类不提取（避免把常量表里的比较算进来）

    # ---- 函数体遍历 ----
    def _extract_from_function(self, fn: ast.AST, class_name: Optional[str]) -> None:
        fn_name = getattr(fn, "name", "?")
        stack: List[ast.AST] = list(getattr(fn, "body", []))
        seen: Set[int] = set()
        while stack:
            node = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            for child in ast.iter_child_nodes(node):
                stack.append(child)
            if isinstance(node, ast.BoolOp):
                self._register_boolop(node, class_name, fn_name)
            elif isinstance(node, ast.Compare):
                self._register_compare(node, class_name, fn_name)
            elif isinstance(node, (ast.If, ast.While, ast.IfExp)):
                self._register_test_expr(node, class_name, fn_name)
            # assert / 装饰器里的表达式不是判据，跳过

    def _register_boolop(self, node: ast.BoolOp, class_name: Optional[str],
                         fn_name: str) -> None:
        opname = "and" if isinstance(node.op, ast.And) else "or"
        self._boolops.append((node, class_name, fn_name))
        for operand in node.values:
            # Compare 操作数由自身注册（带 parent_op）；嵌套 BoolOp 由自身注册；
            # 纯常量操作数（`x or ''` 的 ''）无判据语义，跳过
            if isinstance(operand, (ast.Compare, ast.BoolOp, ast.Constant)):
                continue
            self.atoms.append({
                "key": f"{self.filename}:{operand.lineno}:{operand.col_offset}",
                "file": self.filename,
                "line": operand.lineno,
                "col": operand.col_offset,
                "desc": _unparse(operand),
                "kind": "boolop",
                "op": opname,
                "parent_op": "",
                "boolop_desc": _unparse(node),
                "boolop_line": node.lineno,
                "method": fn_name,
                "class": class_name or "",
            })

    def _register_compare(self, node: ast.Compare, class_name: Optional[str],
                          fn_name: str) -> None:
        self.atoms.append({
            "key": f"{self.filename}:{node.lineno}:{node.col_offset}",
            "file": self.filename,
            "line": node.lineno,
            "col": node.col_offset,
            "desc": _unparse(node),
            "kind": "cmp",
            "op": "",
            "parent_op": "",
            "boolop_desc": "",
            "boolop_line": None,
            "method": fn_name,
            "class": class_name or "",
        })

    def _register_test_expr(self, node: ast.AST, class_name: Optional[str],
                            fn_name: str) -> None:
        test = getattr(node, "test", None)
        if test is None or isinstance(test, (ast.Compare, ast.BoolOp, ast.Constant)):
            return  # Compare/BoolOp 已有自身原子；常量测试无判据语义
        self.atoms.append({
            "key": f"{self.filename}:{test.lineno}:{test.col_offset}",
            "file": self.filename,
            "line": test.lineno,
            "col": test.col_offset,
            "desc": _unparse(test),
            "kind": "truth",
            "op": "",
            "parent_op": "",
            "boolop_desc": "",
            "boolop_line": None,
            "method": fn_name,
            "class": class_name or "",
        })

    def finalize(self) -> None:
        """给 BoolOp 直接操作数里的 Compare 原子补 parent_op（and/or 语义脚注用）。"""
        for bnode, cls, fn in self._boolops:
            opname = "and" if isinstance(bnode.op, ast.And) else "or"
            for operand in bnode.values:
                if not isinstance(operand, ast.Compare):
                    continue
                for a in self.atoms:
                    if (a["kind"] == "cmp" and a["file"] == self.filename
                            and a["line"] == operand.lineno
                            and a["col"] == operand.col_offset
                            and a["method"] == fn and a["class"] == (cls or "")):
                        a["parent_op"] = opname


# ============================================================================
# 2. 行级 trace 计数器（direction / differential / eval 三模式）
# ============================================================================

class LineTraceCounter:
    """sys.settrace line 事件 + 分支走向推断，输出每个原子的 T/F 计数。"""

    def __init__(self, target_files: Set[str], atoms: List[Dict]):
        self.target_files = {_norm(f) for f in target_files}
        self.atoms = atoms
        self.counts: Dict[str, Dict[str, int]] = {
            a["key"]: {"T": 0, "F": 0} for a in atoms}
        self.hits: Dict[str, int] = {a["key"]: 0 for a in atoms}  # 原子行命中次数
        self.mode: Dict[str, str] = {a["key"]: "eval" for a in atoms}
        self._atoms_by_line: Dict[str, Dict[int, List[Dict]]] = {}
        for a in atoms:
            f = _norm(a["file"])
            self._atoms_by_line.setdefault(f, {}).setdefault(a["line"], []).append(a)
        self._line_hits: Dict[str, Dict[int, int]] = {}
        self._branch: Dict[str, Dict[int, Dict]] = {}
        self._last: Optional[Tuple[str, int, str]] = None
        self._last_frame = None
        self._just_returned = False

    # ---- AST 分支信息预计算 ----
    def precompute_branches(self, tree: ast.AST, filename: str) -> None:
        fnorm = _norm(filename)
        branch = self._branch.setdefault(fnorm, {})

        def add_test(test: ast.AST, body_first: Set[int], else_first: Set[int],
                     one_line: bool, loop_header: Optional[int]) -> None:
            lines = {test.lineno}
            for n in ast.walk(test):
                ln = getattr(n, "lineno", None)
                if ln:
                    lines.add(ln)
            for ln in lines:
                slot = branch.setdefault(ln, {"body": set(), "else": set(),
                                              "one_line": False,
                                              "loop_header": None})
                slot["body"] |= body_first
                slot["else"] |= else_first
                if one_line:
                    slot["one_line"] = True
                if loop_header is not None and slot["loop_header"] is None:
                    slot["loop_header"] = loop_header

        def visit(node: ast.AST, loop_header: Optional[int]) -> None:
            if isinstance(node, (ast.If, ast.While)):
                body_first = {st.lineno for st in node.body
                              if getattr(st, "lineno", None)}
                else_first = {st.lineno for st in node.orelse
                              if getattr(st, "lineno", None)}
                one_line = any(
                    getattr(st, "lineno", None) == node.lineno
                    and isinstance(st, (ast.Return, ast.Continue, ast.Break))
                    for st in node.body)
                add_test(node.test, body_first, else_first, one_line, loop_header)
                nh = node.lineno if isinstance(node, ast.While) else loop_header
                for st in node.body:
                    visit(st, nh)
                for st in node.orelse:
                    visit(st, nh)
            elif isinstance(node, ast.IfExp):
                b_ln = getattr(node.body, "lineno", None)
                e_ln = getattr(node.orelse, "lineno", None)
                if b_ln and e_ln and b_ln != node.lineno and e_ln != node.lineno:
                    add_test(node.test, {b_ln}, {e_ln}, False, loop_header)
                for child in ast.iter_child_nodes(node):
                    visit(child, loop_header)
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                nh = node.lineno
                for st in node.body:
                    visit(st, nh)
                for st in node.orelse:
                    visit(st, nh)
            else:
                for child in ast.iter_child_nodes(node):
                    visit(child, loop_header)

        visit(tree, None)
        self._assign_modes(fnorm)

    def _assign_modes(self, fnorm: str) -> None:
        branch_lines = self._branch.get(fnorm, {})
        for a in self.atoms:
            if _norm(a["file"]) != fnorm:
                continue
            if a["kind"] == "boolop":
                # 同一 BoolOp 的操作数兄弟（按 desc+boolop_line+method+class 匹配）
                sibs = sorted(
                    (x for x in self.atoms
                     if x["kind"] == "boolop" and x["file"] == a["file"]
                     and x["boolop_desc"] == a["boolop_desc"]
                     and x["boolop_line"] == a["boolop_line"]
                     and x["method"] == a["method"] and x["class"] == a["class"]),
                    key=lambda x: (x["line"], x["col"]))
                idx = next((i for i, s in enumerate(sibs)
                            if s["key"] == a["key"]), None)
                if idx is not None and idx + 1 < len(sibs):
                    nxt = sibs[idx + 1]
                    if nxt["line"] != a["line"]:
                        self.mode[a["key"]] = "differential"
                        continue
            if a["line"] in branch_lines:
                self.mode[a["key"]] = "direction"
            else:
                self.mode[a["key"]] = "eval"

    # ---- trace 回调 ----
    def make_tracer(self):
        counter = self
        local = counter._local_tracer

        def global_tracer(frame, event, arg):
            if event == "call":
                if _norm(frame.f_code.co_filename) in counter.target_files:
                    return local
                return None
            return None

        return global_tracer

    def _local_tracer(self, frame, event, arg):
        if event == "line":
            fn = _norm(frame.f_code.co_filename)
            self._record(fn, frame.f_lineno, frame.f_code.co_name, frame)
            return self._local_tracer
        if event == "return":
            # 目标函数返回：给「单行 if 体 return True」的 True 走向做标记。
            # 只在返回的正是最近执行测试行的那个 frame 时置位（排除测试行里
            # 调用的子函数返回造成的假信号）。
            if frame is self._last_frame:
                self._just_returned = True
            return self._local_tracer
        return self._local_tracer

    def _record(self, fnorm: str, line: int, co_name: str, frame) -> None:
        hits = self._line_hits.setdefault(fnorm, {})
        hits[line] = hits.get(line, 0) + 1
        for a in self._atoms_by_line.get(fnorm, {}).get(line, []):
            self.hits[a["key"]] += 1
        last = self._last
        just_ret = self._just_returned
        self._just_returned = False
        if last is not None and last[0] == fnorm and last[1] != line:
            self._account_branch(fnorm, last[1], line, just_ret,
                                 last[2] == co_name)
        self._last = (fnorm, line, co_name)
        self._last_frame = frame

    def _account_branch(self, fnorm: str, from_line: int, to_line: int,
                        just_returned: bool, same_fn: bool) -> None:
        binfo = self._branch.get(fnorm, {}).get(from_line)
        atoms = self._atoms_by_line.get(fnorm, {}).get(from_line, [])
        if not atoms:
            return
        direction_atoms = [a for a in atoms if self.mode[a["key"]] == "direction"]
        if not direction_atoms:
            return
        if binfo is None:
            return
        if binfo.get("one_line"):
            # 单行 if 体（return/continue/break）：True 走向 = 函数退出（目标
            # frame return 后落到别处）或回跳循环头；同函数前向 = 落空（False）。
            went_true = (just_returned and not same_fn) or (
                same_fn and binfo.get("loop_header") is not None
                and to_line == binfo["loop_header"]) or (
                same_fn and to_line < from_line)
            for a in direction_atoms:
                if went_true:
                    self.counts[a["key"]]["T"] += 1
                elif same_fn and to_line != from_line:
                    self.counts[a["key"]]["F"] += 1
            return
        went_body = to_line in binfo["body"]
        for a in direction_atoms:
            if went_body:
                self.counts[a["key"]]["T"] += 1
            else:
                # else 分支或 else-less 落空
                self.counts[a["key"]]["F"] += 1

    def _finalize_differential(self) -> None:
        for a in self.atoms:
            if self.mode.get(a["key"]) != "differential":
                continue
            fnorm = _norm(a["file"])
            line_hits = self._line_hits.get(fnorm, {})
            sibs = sorted(
                (x for x in self.atoms
                 if x["kind"] == "boolop" and x["file"] == a["file"]
                 and x["boolop_desc"] == a["boolop_desc"]
                 and x["boolop_line"] == a["boolop_line"]
                 and x["method"] == a["method"] and x["class"] == a["class"]),
                key=lambda x: (x["line"], x["col"]))
            idx = next((i for i, s in enumerate(sibs) if s["key"] == a["key"]), None)
            if idx is None:
                continue
            my_hits = line_hits.get(a["line"], 0)
            nxt = sibs[idx + 1]
            nxt_hits = line_hits.get(nxt["line"], 0)
            # and：后继被执行 = 前驱为 True；or：后继被执行 = 前驱为 False
            if a["op"] == "and":
                t, f = nxt_hits, max(0, my_hits - nxt_hits)
            else:
                f, t = nxt_hits, max(0, my_hits - nxt_hits)
            self.counts[a["key"]]["T"] += t
            self.counts[a["key"]]["F"] += f

    def finish(self) -> None:
        self._finalize_differential()

    def report_rows(self) -> List[Dict]:
        rows = []
        for a in self.atoms:
            c = self.counts[a["key"]]
            t, f = c["T"], c["F"]
            if self.mode[a["key"]] == "eval":
                status = "EVAL_ONLY"
            elif t == 0 and f == 0:
                status = "NEVER_RUN"
            elif f == 0:
                status = "BLIND(T-only)"
            elif t == 0:
                status = "BLIND(F-only)"
            else:
                status = "OK"
            rows.append({
                **a,
                "T": t, "F": f,
                "hits": self.hits.get(a["key"], 0),
                "mode": self.mode[a["key"]],
                "status": status,
                "blind": status.startswith("BLIND") or status == "NEVER_RUN",
            })
        return rows


# ============================================================================
# 3. fixture 驱动（复用 benchmark.py 的 mock/seam）
# ============================================================================

def _load_yaml(path: Path) -> Dict:
    import yaml  # 局部导入：脚本可独立运行
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _fixtures_for_targets(targets: List[Dict]) -> Tuple[List[Tuple[Path, Dict]], List[str]]:
    """找出 module+class 声明匹配目标引擎的 fixture 文件。

    返回 ([(fixture路径, data)], 被跳过的 fixture 说明)。
    """
    out: List[Tuple[Path, Dict]] = []
    skipped: List[str] = []
    for f in sorted(FIXTURE_DIR.glob("*.yaml")):
        try:
            data = _load_yaml(f)
        except Exception as exc:  # noqa: BLE001 - 坏 fixture 不拖垮报告
            skipped.append(f"{f.name}: 解析失败 {exc}")
            continue
        module = str(data.get("module") or "")
        cls = str(data.get("class") or data.get("engine") or "")
        matched = False
        for t in targets:
            if module != t["module"]:
                continue
            if not t["classes"] or cls in t["classes"]:
                matched = True
                break
        if matched:
            out.append((f, data))
        elif any(module == t["module"] for t in targets):
            skipped.append(f"{f.name}: class={cls or '（未声明）'} 不在目标类清单")
    return out, skipped


def _instantiate(data: Dict) -> Tuple[object, str]:
    module_name = str(data.get("module") or "")
    class_name = str(data.get("class") or data.get("engine") or "")
    mod = importlib.import_module(module_name) if module_name else None
    cls = getattr(mod, class_name) if (mod and class_name) else None
    if cls is None:
        raise RuntimeError(f"class not found: {module_name}.{class_name}")
    return cls(), class_name


# ============================================================================
# 4. 目标选择与主流程
# ============================================================================

# 本任务三个方法级示例；其余引擎留 --engines 扩展点（未登记模块自动发现全部
# *Engine 类）。
DEFAULT_ENGINES = ["http_engines", "input_business_engines"]
DEFAULT_TARGETS: Dict[str, Dict] = {
    "http_engines": {
        "module": "vulnclaw.engines.http_engines",
        "classes": ["HostHeaderEngine", "CachePoisonEngine"],
        "module_funcs": ["is_shared_cacheable"],  # 两引擎共用的模块级缓存判据
    },
    "input_business_engines": {
        "module": "vulnclaw.engines.input_business_engines",
        "classes": ["BusinessLogicEngine"],
        "module_funcs": [],
    },
}


def _module_source_path(module: str) -> Path:
    spec = importlib.util.find_spec(module)
    if spec is None or not spec.origin:
        raise FileNotFoundError(f"module not found: {module}")
    return Path(spec.origin)


def run_coverage(engine_names: List[str], list_only: bool = False) -> Tuple[int, Dict]:
    """主流程：提取 → 驱动 → trace → 统计。返回 (退出码, 汇总)。"""
    targets: List[Dict] = []
    for name in engine_names:
        cfg = DEFAULT_TARGETS.get(name)
        if cfg is None:
            # 未登记的引擎：提取该模块全部 Engine 类（扩展点）
            targets.append({"name": name, "module": f"vulnclaw.engines.{name}",
                            "classes": None, "module_funcs": []})
        else:
            targets.append({"name": name, **cfg})

    all_atoms: List[Dict] = []
    trees: List[Tuple[str, ast.AST]] = []
    module_files: Dict[str, str] = {}
    for t in targets:
        src_path = _module_source_path(t["module"])
        module_files[t["module"]] = str(src_path)
        tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
        trees.append((str(src_path), tree))
        if t["classes"] is None:  # 自动发现：类名以 Engine 结尾
            t["classes"] = sorted(
                n.name for n in tree.body
                if isinstance(n, ast.ClassDef) and n.name.endswith("Engine"))
        ex = PredicateExtractor(str(src_path), target_classes=set(t["classes"]),
                                target_funcs=set(t["module_funcs"]) or None)
        ex.visit(tree)
        ex.finalize()
        for a in ex.atoms:
            a["module"] = t["name"]
        all_atoms.extend(ex.atoms)

    if list_only:
        for a in all_atoms:
            cls = f"{a['class']}." if a.get("class") else ""
            print(f"{a['module']}:{cls}{a['method']}:{a['line']}:{a['col']}"
                  f" [{a['kind']}{'/' + a['parent_op'] if a['parent_op'] else ''}]"
                  f" {a['desc']}")
        return 0, {"atoms": len(all_atoms)}

    # trace 准备
    counter = LineTraceCounter(set(module_files.values()), all_atoms)
    for src, tree in trees:
        counter.precompute_branches(tree, src)

    # 先导入 benchmark（mock 设施）与引擎模块，import 期行不计入数据流
    import benchmark as bench  # noqa: F401

    fixtures, skipped_fixtures = _fixtures_for_targets(targets)
    loop = asyncio.new_event_loop()
    total = ran = 0
    case_errors: List[str] = []
    tracer = counter.make_tracer()
    try:
        for fpath, data in fixtures:
            try:
                engine, cls_name = _instantiate(data)
            except Exception as exc:  # noqa: BLE001
                case_errors.append(f"{fpath.name}: 引擎实例化失败 {exc}")
                continue
            for case in data.get("cases") or []:
                if not isinstance(case, dict):
                    continue
                case = dict(case)
                case.setdefault("module", data.get("module") or "")
                total += 1
                sys.settrace(tracer)
                try:
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        bench._run_case(case, engine, loop)
                    ran += 1
                except Exception as exc:  # noqa: BLE001 - case 异常是真实数据流
                    ran += 1
                    case_errors.append(f"{fpath.name}::{case.get('id', '?')}: {exc}")
                finally:
                    sys.settrace(None)
    finally:
        sys.settrace(None)
        loop.close()

    counter.finish()
    rows = counter.report_rows()

    total_atoms = len(rows)
    dual = sum(1 for r in rows if r["T"] > 0 and r["F"] > 0)
    blind = sum(1 for r in rows if r["blind"])
    never_run = sum(1 for r in rows if r["status"] == "NEVER_RUN")
    eval_only = sum(1 for r in rows if r["status"] == "EVAL_ONLY")
    one_t = sum(1 for r in rows if r["status"] == "BLIND(T-only)")
    one_f = sum(1 for r in rows if r["status"] == "BLIND(F-only)")
    summary = {
        "atoms": total_atoms, "dual": dual, "blind": blind,
        "never_run": never_run, "eval_only": eval_only,
        "one_sided_T": one_t, "one_sided_F": one_f,
        "cases_total": total, "cases_ran": ran,
        "case_errors": case_errors, "skipped_fixtures": skipped_fixtures,
    }
    write_report(rows, summary, targets, fixtures)
    print(f"PREDICATE_ATOMS={total_atoms} DUAL={dual} BLIND={blind} "
          f"(NEVER_RUN={never_run}, T-only={one_t}, F-only={one_f}, "
          f"EVAL_ONLY={eval_only}) CASES={ran}/{total}")
    for r in rows:
        if r["blind"]:
            cls = f"{r['class']}." if r.get("class") else ""
            print(f"BLIND  {cls}{r['method']}: {r['desc']} [T={r['T']}, F={r['F']}]")
    for msg in case_errors:
        print(f"CASE_ERROR: {msg}")
    return 0, summary


def _focus_interpretation(rows: List[Dict]) -> List[str]:
    """关键原子的动态解读（基于真实计数，不预设立场）。"""
    lines: List[str] = []
    for r in rows:
        if r["method"] == "_scan_race_conditions" and r["desc"] == "success >= 2":
            if r["blind"]:
                lines.append(
                    f"- 竞态订单判据 `success >= 2`（:{r['line']}）：**BLIND**"
                    f"（T={r['T']}, F={r['F']}，{r['status']}）——现有 fixture 语料"
                    "从未把该原子驱动到观测的某一侧。这正是 2026-11-02 H 级审计判"
                    "「Critical 假阳性」的佐证之一：benchmark 只证了 finding 出没出，"
                    "证不了判据两侧都被正反数据检验过。")
            else:
                lines.append(
                    f"- 竞态订单判据 `success >= 2`（:{r['line']}）：T={r['T']}, "
                    f"F={r['F']}——语料**能**驱动到 True/False 两侧，但这只证"
                    "「语料覆盖」，不证「判据语义正确」：原判据单独以 success>=2 "
                    "判 Critical 的假阳性根源在语义（允许并发≠超卖），2026-11-02 "
                    "审计修正版（边缘页排除 + 库存语义 + 超卖判定三层门）才是修复；"
                    "原子覆盖报告与此互补，不互替。")
    return lines


def write_report(rows: List[Dict], summary: Dict, targets: List[Dict],
                 fixtures: List[Tuple[Path, Dict]]) -> None:
    """生成 docs/reports/PREDICATE_COVERAGE.md（脚本领地，勿手改）。"""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    L: List[str] = []
    L.append("# PREDICATE_COVERAGE — 判据原子覆盖报告")
    L.append("")
    L.append("> ⚠️ **本文件由 `scripts/predicate_coverage.py` 生成，勿手改。**")
    L.append("> 重新生成：`python scripts/predicate_coverage.py "
             "--engines http_engines,input_business_engines`")
    L.append("")
    L.append(f"- 生成时间：{now}")
    L.append("- 数据源口径：只 trace `--engines` 指定引擎模块**源文件**里的执行行；"
             "驱动 = 目标类在 `tests/fixtures/engines/` 下 fixture 的全部 case"
             "（class 声明匹配），经 `scripts/benchmark.py` 的 mock/seam 离线驱动。"
             "**非全量 benchmark**（全量约 250s；本口径只跑目标引擎 fixture）。"
             "危险闸门 case 按原样离线跑（mock 世界无真实动作）。")
    L.append("- 判据原子定义：判定函数中的 ast.Compare（整条比较一原子，含 "
             "parent_op and/or 语义）；ast.BoolOp 的非常量、非 Compare、非嵌套 "
             "BoolOp 操作数（裸名/调用真值）；if/while 测试位裸表达式（truth）。")
    L.append("- 计数模式：direction（测试行分支走向；单行复合条件短路侧不可分——"
             "and 操作数 T 精确/F 上界，or 操作数 F 精确/T 上界）、differential"
             "（多行 BoolOp 相邻操作数行命中差分）、EVAL_ONLY（测试位之外、"
             "行事件推不出真值，只记执行次数，**不计入 BLIND**）。")
    L.append("- BLIND：T 或 F 为 0（恒真 / 恒假 / 从未执行）。报告是**观测工具**，"
             "不接 CI，不做门禁判定。")
    L.append("")
    L.append("## 覆盖的引擎 / 方法")
    L.append("")
    L.append("| 模块 | 引擎类 | 模块级判据函数 |")
    L.append("| --- | --- | --- |")
    for t in targets:
        L.append(f"| {t['module']} | {', '.join(t['classes'] or [])} | "
                 f"{', '.join(t.get('module_funcs') or []) or '—'} |")
    L.append("")
    fx = ", ".join(sorted({p.name for p, _ in fixtures}))
    L.append(f"- 参与驱动的 fixture：{fx or '（无匹配）'}")
    L.append(f"- case 数：跑过 {summary['cases_ran']}/{summary['cases_total']}")
    if summary["skipped_fixtures"]:
        L.append("- 未纳入 fixture：" + "；".join(summary["skipped_fixtures"]))
    L.append("")
    L.append("## 原子统计")
    L.append("")
    L.append("| 指标 | 值 |")
    L.append("| --- | --- |")
    L.append(f"| 原子总数 | {summary['atoms']} |")
    L.append(f"| 双向覆盖（T>0 且 F>0） | {summary['dual']} |")
    L.append(f"| BLIND（T=0 或 F=0） | {summary['blind']} |")
    L.append(f"| — 其中从未执行（NEVER_RUN） | {summary['never_run']} |")
    L.append(f"| — 其中仅 True（F=0） | {summary['one_sided_T']} |")
    L.append(f"| — 其中仅 False（T=0） | {summary['one_sided_F']} |")
    L.append(f"| EVAL_ONLY（行事件不可观测，不计入 BLIND） | {summary['eval_only']} |")
    L.append("")
    L.append("## 逐原子计数")
    L.append("")
    L.append("| 模块 | 方法 | 原子 | 行 | T | F | 模式 | 状态 |")
    L.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for r in rows:
        cls = f"{r['class']}." if r.get("class") else ""
        status = r["status"]
        if status == "EVAL_ONLY":
            status = f"EVAL_ONLY(执行≥{r['hits']}次)"
        desc = r["desc"].replace("|", "\\|")
        L.append(f"| {r['module']} | {cls}{r['method']} | `{desc}` | {r['line']} "
                 f"| {r['T']} | {r['F']} | {r['mode']} | {status} |")
    L.append("")
    L.append("### BLIND 原子清单（任务口径格式 `<方法>: <原子> [T=×, F=×]`）")
    L.append("")
    blind_rows = [r for r in rows if r["blind"]]
    if blind_rows:
        for r in blind_rows:
            cls = f"{r['class']}." if r.get("class") else ""
            L.append(f"- {cls}{r['method']}: {r['desc']} [T={r['T']}, F={r['F']}]"
                     f"（{r['status']}）")
    else:
        L.append("- （无 BLIND 原子）")
    L.append("")
    L.append("## 关键原子解读（基于本次真实计数）")
    L.append("")
    focus = _focus_interpretation(rows)
    L.extend(focus if focus else "- （目标方法未提取到竞态判据原子）")
    L.append("")
    L.append("## 已知含义（审计语境）")
    L.append("")
    L.append("1. 2026-11-02 H 级审计：`input_business_engines.py` 竞态判定原判据"
             " `if success >= 2:` 单独判 Critical「库存超卖」属**假阳性**——"
             "「并发 10 次成功 ≥2」只证明端点允许并发，不证明超卖。修正版加三层门："
             "①边缘页排除（classify_origin = edge/generic_error → 跳过）；"
             "②库存语义（响应需含 stock/库存/quantity 等可解析数值）；"
             "③超卖判定（`_has_stock_semantics and _oversold`，_oversold = 库存<0 "
             "或 success>max(库存)）才报 Critical，否则 log_debug 降级。")
    L.append("2. 本报告证的是「语料是否把每个判据原子驱动过 True/False 两侧」，"
             "**不证判据语义正确**——两层正交：原子全双向覆盖的判据仍可能语义错；"
             "BLIND 原子多说明 benchmark 的「结果对」建立在未检验的布尔条件上。")
    L.append("3. HostHeaderEngine / CachePoisonEngine 因 fixture 已有正反例，多数"
             "原子应双向有值；BLIND 者如实列出 = fixture 语料未覆盖该判据某一侧。")
    L.append("")
    if summary["case_errors"]:
        L.append("## case 级异常（计入 ran，属于真实数据流的一部分）")
        L.append("")
        for msg in summary["case_errors"]:
            L.append(f"- {msg}")
        L.append("")
    L.append("---")
    L.append(f"*由 scripts/predicate_coverage.py 生成于 {now}；观测工具，不接 CI。*")

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text("\n".join(L), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="判据原子覆盖报告（观测工具，不接 CI）")
    ap.add_argument("--engines", type=str, default=",".join(DEFAULT_ENGINES),
                    help="逗号分隔的引擎模块短名（默认 http_engines,"
                         "input_business_engines）")
    ap.add_argument("--list", action="store_true", help="只列提取到的原子，不跑 fixture")
    args = ap.parse_args()
    engine_names = [s.strip() for s in args.engines.split(",") if s.strip()]
    code, _summary = run_coverage(engine_names, list_only=args.list)
    if not args.list:
        print(f"REPORT_WRITTEN {REPORT_PATH}")
    return code


if __name__ == "__main__":
    sys.exit(main())
