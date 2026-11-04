#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""判据级变异分析：对真实源码原子做定点变异，而不是随机改字符。

默认只列变异候选；``--run`` 在临时副本中逐个替换并运行调用方指定的测试命令。
kill 必须来自目标测试命令的非零退出；收集/导入失败、0 条测试与超时均单列，
不计 killed。等价变异不是失败，需要人审并给语义证明。

用法（仓库根目录，建议使用 venv 解释器）：
    venv\\Scripts\\python.exe scripts/predicate_mutation.py --list
    venv\\Scripts\\python.exe scripts/predicate_mutation.py --run --test-file tests/test_engine_adversarial.py

报告由脚本生成到 docs/reports/PREDICATE_MUTATION.md；不手改报告。
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
os.environ.setdefault("AI_PROBE_ENABLED", "0")
os.environ.setdefault("XSS_BROWSER_VERIFY", "0")

from predicate_coverage import PredicateExtractor  # noqa: E402

REPORT = ROOT / "docs" / "reports" / "PREDICATE_MUTATION.md"
# 变异前原始字节的落地备份。SIGKILL 时 finally 不会执行，只有磁盘备份能救回源树。
BACKUP_DIR = ROOT / "_runtime_cache" / "mutation_backups"
DEFAULT_TARGETS = (
    "src/vulnclaw/engines/http_engines.py",
    "src/vulnclaw/engines/input_business_engines.py",
    "src/vulnclaw/engines/web_xss_engines.py",
    "src/vulnclaw/engines/auxiliary_engines.py",
)
DEFAULT_TEST_FILES = (
    "tests/test_engine_adversarial.py",
    "tests/test_execution_witness.py",
    "tests/test_engines_core.py",
)


@dataclass(frozen=True)
class Mutation:
    mutation_id: str
    file: str
    line: int
    col: int
    end_line: int
    end_col: int
    method: str
    class_name: str
    rule_family: str
    severity: str
    operator: str
    original: str
    replacement: str
    reason: str
    # 语义上不改变判据的变异（例如对不含 &<>"' 的纯字面量做 html.escape）。
    # 这类变异跑起来只会得到一个假的 SURVIVED，必须单列而不是混进存活率。
    equivalent: bool = False

    @property
    def key(self) -> str:
        return f"{self.file}:{self.line}:{self.col}"


# html.escape 只会改动这五个字符；left 是纯字面量且不含它们时，escape 是恒等函数，
# 该变异在语义上什么都没改 —— 跑它只会得到一个假的 SURVIVED。
ESCAPE_SENSITIVE = frozenset('&<>"\'')


def _literal_string_container(node: ast.AST) -> Optional[Tuple[str, ...]]:
    """节点若是「纯字符串常量的 list/tuple/set」，返回其值，否则 None。"""
    if not isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return None
    if not node.elts:
        return None
    values = []
    for elt in node.elts:
        if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
            return None
        values.append(elt.value)
    return tuple(values)


def _literal_bindings(tree: ast.AST) -> Dict[str, Tuple[str, ...]]:
    """收集「名字 / self.名字 → 字符串常量集合」。

    2026-11-03 修正：首版只认 `ast.Constant` 左值，于是
    `for deny in ('no-store', 'private', ...): if deny in cc:` 里的 `deny`
    被当成未知符号 ⇒ 漏判等价 ⇒ 一批本该标 EQUIVALENT 的候选被送去跑测试，
    拿回一堆假的 SURVIVED。**测量口径错会直接污染结论**，所以这里补上
    循环变量与（类）属性两种绑定。解析不出就当未知（保守，宁可多跑一次测试，
    也不要把真变异误判成等价）。

    同名多处赋值取并集：只要**任一处**的取值含敏感字符，就不能判等价。
    """
    out: Dict[str, set] = {}

    def _key(target: ast.AST) -> Optional[str]:
        if isinstance(target, ast.Name):
            return target.id
        if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                and target.value.id == "self"):
            return "self." + target.attr
        return None

    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            values = _literal_string_container(n.value) if n.value is not None else None
            if values is None:
                continue
            for tg in targets:
                k = _key(tg)
                if k:
                    out.setdefault(k, set()).update(values)
    def _resolve_iter(iterable: ast.AST) -> Optional[Tuple[str, ...]]:
        if isinstance(iterable, ast.Subscript):
            iterable = iterable.value
        if isinstance(iterable, (ast.Tuple, ast.List, ast.Set)):
            return _literal_string_container(iterable)
        k = _key(iterable)
        if k and k in out:
            return tuple(out[k])
        return None

    def _bind_loops() -> bool:
        """把 `for x in ...` 与**推导式** `for x in ...`（`ast.comprehension`）的绑定收进来。

        2026-11-03 第二次修正：首版只扫 `ast.For` / `ast.AsyncFor` **语句**，
        但本仓高频写法是生成器表达式 —— `any(kw in target.lower() for kw in RACE_KEYWORDS)`
        里的目标绑定在 `ast.comprehension` 上，不是 `ast.For` ⇒ `kw` 依旧解析不出，
        又是一批假的 SURVIVED。两种循环目标必须都收。

        返回是否新增了绑定（供外层跑到不动点，因为推导式的 iterable
        可能引用另一层已解析的名字）。
        """
        changed = False
        for n in ast.walk(tree):
            pairs = []
            if isinstance(n, (ast.For, ast.AsyncFor)):
                pairs.append((n.target, n.iter))
            elif isinstance(n, ast.comprehension):
                pairs.append((n.target, n.iter))
            for target, iterable in pairs:
                if not isinstance(target, ast.Name):
                    continue
                values = _resolve_iter(iterable)
                if not values:
                    continue
                bucket = out.setdefault(target.id, set())
                if not bucket.issuperset(values):
                    bucket.update(values)
                    changed = True
        return changed

    for _ in range(5):  # 不动点，最多 5 轮（实际 2 轮足够）
        if not _bind_loops():
            break
    return {k: tuple(sorted(v)) for k, v in out.items()}


def _escape_is_noop(node: ast.Compare, bindings: Dict[str, Tuple[str, ...]]) -> bool:
    """`html.escape(left) in right` 是否等价于原文 `left in right`。"""
    left = node.left
    if isinstance(left, ast.Constant):
        return isinstance(left.value, str) and not (set(left.value) & ESCAPE_SENSITIVE)
    key = None
    if isinstance(left, ast.Name):
        key = left.id
    elif (isinstance(left, ast.Attribute) and isinstance(left.value, ast.Name)
          and left.value.id == "self"):
        key = "self." + left.attr
    if not key:
        return False
    values = bindings.get(key)
    if not values:
        return False  # 解析不出绑定 ⇒ 当未知，不判等价
    return not any(set(v) & ESCAPE_SENSITIVE for v in values)


class PredicateMutator(ast.NodeTransformer):
    """对单个锚点做精确变异；保留行列坐标，避免 import 时序偏移。"""

    def __init__(self, mutation: Mutation):
        self.mutation = mutation
        self.applied = False
        # 变异后的锚点节点。apply_mutation 只把**这一个节点**的原文片段替换掉，
        # 绝不整文件 unparse（2026-11-03 事故：整文件重写会丢注释与 docstring 位置）。
        self.result_node: Optional[ast.AST] = None

    def _selected(self, node: ast.AST) -> bool:
        return (getattr(node, "lineno", -1) == self.mutation.line
                and getattr(node, "col_offset", -1) == self.mutation.col)

    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        if not self._selected(node):
            return self.generic_visit(node)
        # 已选中锚点时停止下钻：外层 BoolOp 的变异不能被子比较误接住。
        m = self.mutation
        if m.operator == "existence_to_all":
            # any(...) 作为比较左值时，变异的是 Call 节点而非 Compare 本身。
            return self.generic_visit(node)
        if m.operator == "boundary_strict":
            node.ops[0] = ast.Gt()
        elif m.operator == "remove_baseline":
            # 把基线侧换成恒不相等的哨兵：response == "" 永远为假（响应文本
            # 即使为空，也由调用方先排除）；等价于删除“与基线同文”证据。
            if "baseline" not in ast.unparse(node).lower():
                raise ValueError("baseline mutation requires baseline operand")
            if any(isinstance(n, ast.Name) and n.id == "baseline"
                   for n in ast.walk(node.left)):
                node.left = ast.Constant(value="__non_baseline_sentinel__")
            else:
                node.comparators[0] = ast.Constant(value="__non_baseline_sentinel__")
        elif m.operator == "escape_literal_membership":
            # left in right -> escape(left) in right。html.escape 是确定性的。
            # 用 __import__("html") 内联取模块，不往文件头插 import：插入
            # import 会把模块 docstring 挤成普通字符串（2026-11-03 事故）。
            node.left = ast.Call(
                func=ast.Attribute(
                    value=ast.Call(func=ast.Name(id="__import__", ctx=ast.Load()),
                                   args=[ast.Constant(value="html")], keywords=[]),
                    attr="escape", ctx=ast.Load()),
                args=[node.left], keywords=[])
        elif m.operator == "existence_to_all":
            raise ValueError("any(...) is mutated by visit_Call, not visit_Compare")
        else:
            raise ValueError(f"unsupported compare operator: {m.operator}")
        self.applied = True
        self.result_node = node
        return node

    def visit_Call(self, node: ast.Call) -> ast.AST:
        if not self._selected(node):
            return self.generic_visit(node)
        if (self.mutation.operator == "existence_to_all"
                and isinstance(node.func, ast.Name) and node.func.id == "any"):
            node.func.id = "all"
            self.applied = True
            self.result_node = node
            return node
        raise ValueError("selected call is not any(...)")

    def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
        if not self._selected(node):
            return self.generic_visit(node)
        if self.mutation.operator != "drop_origin_classification":
            # 同一行列可能同时是 BoolOp 与首操作数（`any(x) and ...` 两者
            # col 相同）⇒ 非本算子时必须继续下钻，否则 Call 锚点永远找不到。
            return self.generic_visit(node)
        node.values = [v for v in node.values
                       if "origin" not in ast.unparse(v).lower()
                       and "classify_origin" not in ast.unparse(v)]
        if len(node.values) < 2:
            raise ValueError("origin mutation must leave a multi-operand BoolOp")
        self.applied = True
        self.result_node = node
        return node


def _class_and_method(tree: ast.AST, line: int) -> Tuple[str, str]:
    best: Optional[ast.AST] = None
    cls = ""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if getattr(node, "lineno", 0) <= line <= getattr(node, "end_lineno", 0):
                if best is None or node.lineno >= getattr(best, "lineno", 0):
                    best = node
    if best is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                if any(best is child for child in node.body):
                    cls = node.name
                    break
    return cls, getattr(best, "name", "<module>")


def _family(path: Path, cls: str, method: str) -> Tuple[str, str]:
    text = f"{path.stem}.{cls}.{method}".lower()
    if "cache" in text:
        return "cache", "High"
    if "host" in text or "smuggl" in text:
        return "host_and_request_boundary", "High"
    if "xss" in text or "reflect" in text:
        return "injection", "High"
    if "business" in text or "race" in text or "coupon" in text:
        return "business_logic", "Critical"
    return "general", "Medium"


def _origin_boolop(atoms: Iterable[Dict]) -> Iterable[Tuple[Dict, str]]:
    for a in atoms:
        if a.get("kind") == "boolop" and "origin" in a.get("desc", "").lower():
            yield a, "drop_origin_classification"


def candidates(path: Path) -> List[Mutation]:
    """提取受支持的原子。未支持的复杂表达式留给审计，不伪造可执行变异。"""
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(path))
    # 不传 target_classes/target_funcs 时，提取器覆盖该模块全部类与函数；
    # 这是候选枚举口径，--run 的 kill 仍由调用方测试选择决定。
    ex = PredicateExtractor(str(path), target_classes=None, target_funcs=None)
    # 提取器按类/函数白名单组织；变异分析要覆盖所有函数，因此构造显式名单。
    ex.target_classes = {n.name for n in tree.body if isinstance(n, ast.ClassDef)}
    ex.target_funcs = {n.name for n in tree.body
                       if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    ex.visit(tree)
    ex.finalize()
    atoms = ex.atoms
    bindings = _literal_bindings(tree)
    out: List[Mutation] = []
    for a in atoms:
        node = a.get("node")
        # PredicateExtractor 的公开记录以坐标为稳定接口；重新定位 AST 节点，
        # 兼容不同版本是否携带 node 对象。
        found = [n for n in ast.walk(tree)
                 if getattr(n, "lineno", None) == a["line"]
                 and getattr(n, "col_offset", None) == a["col"]]
        if not found:
            continue
        n = found[0]
        cls, method = _class_and_method(tree, a["line"])
        family, severity = _family(path, cls, method)
        common = dict(file=path.relative_to(ROOT).as_posix(), line=a["line"],
                      col=a["col"], end_line=getattr(n, "end_lineno", a["line"]),
                      end_col=getattr(n, "end_col_offset", a["col"]),
                      method=method, class_name=cls, rule_family=family,
                      severity=severity, original=a["desc"])
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            op = n.ops[0]
            if isinstance(op, ast.GtE):
                out.append(Mutation(mutation_id="", operator="boundary_strict",
                                    replacement=ast.unparse(n.left) + " > "
                                    + ast.unparse(n.comparators[0]),
                                    reason="边界等于值是否被误判为通过", **common))
            if isinstance(op, ast.In):
                # 纯字面量左值 + 无需转义字符 ⇒ html.escape 是恒等函数，
                # 该候选在语义上什么都没改，标成 equivalent 而不是送去跑测试。
                noop = _escape_is_noop(n, bindings)
                out.append(Mutation(mutation_id="", operator="escape_literal_membership",
                                    replacement=f"html.escape({ast.unparse(n.left)}) in "
                                                f"{ast.unparse(n.comparators[0])}",
                                    reason=("等价变异：字面量不含 &<>\"' ，html.escape 为恒等"
                                            if noop else
                                            "转义后的同一文本是否仍被当作原始反射"),
                                    equivalent=noop, **common))
            # any(...) 不在此处登记：比较节点与 Call 节点坐标不同，混登记会产生
            # 锚点找不到的假候选（实测 M0005 anchor not found）。由下方 Call 遍历统一登记。
            if "baseline" in ast.unparse(n).lower():
                out.append(Mutation(mutation_id="", operator="remove_baseline",
                                    replacement="baseline comparison removed",
                                    reason="取消基线差分后的替代解释是否会被测试捕获", **common))
    # 存在→全部不限于比较节点：return any(...) / if any(...) 同样是判据。
    for n in ast.walk(tree):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                and n.func.id == "any"):
            cls, method = _class_and_method(tree, n.lineno)
            family, severity = _family(path, cls, method)
            out.append(Mutation(
                mutation_id="", file=path.relative_to(ROOT).as_posix(),
                line=n.lineno, col=n.col_offset, end_line=n.end_lineno,
                end_col=n.end_col_offset, method=method, class_name=cls,
                rule_family=family, severity=severity, operator="existence_to_all",
                original=ast.unparse(n), replacement=ast.unparse(n).replace("any(", "all(", 1),
                reason="存在性证据被错误提升为全部满足"))
    # 来源分类既可能出现在 Compare，也可能是 and/or 的一个操作数。
    for n in ast.walk(tree):
        if not isinstance(n, ast.BoolOp):
            continue
        values = [ast.unparse(v) for v in n.values]
        if any("origin" in v.lower() and ("!=" in v or "==" in v or " in " in v)
               for v in values):
            cls, method = _class_and_method(tree, n.lineno)
            family, severity = _family(path, cls, method)
            kept = [v for v in values if "origin" not in v.lower()]
            if len(kept) >= 2:
                out.append(Mutation(
                    mutation_id="", file=path.relative_to(ROOT).as_posix(),
                    line=n.lineno, col=n.col_offset, end_line=n.end_lineno,
                    end_col=n.end_col_offset, method=method, class_name=cls,
                    rule_family=family, severity=severity,
                    operator="drop_origin_classification", original=ast.unparse(n),
                    replacement=" and ".join(kept),
                    reason="删除响应来源门后，边缘/错误页反例是否杀死变异"))
    # 同一锚点同一算子去重，稳定 ID 不依赖字典遍历顺序。
    unique = {(m.file, m.line, m.col, m.operator): m for m in out}
    result = [unique[k] for k in sorted(unique)]
    return [Mutation(**{**asdict(m), "mutation_id": f"M{i:04d}"})
            for i, m in enumerate(result, 1)]


def _line_starts(data: bytes) -> List[int]:
    starts = [0]
    for i, byte in enumerate(data):
        if byte == 0x0A:
            starts.append(i + 1)
    return starts


def _abs_offset(starts: Sequence[int], lineno: int, col: int) -> int:
    """AST 的 col_offset 是行内 **UTF-8 字节**偏移，不是字符偏移。"""
    if lineno < 1 or lineno > len(starts):
        raise ValueError(f"line out of range: {lineno}")
    return starts[lineno - 1] + col


# 每个算子只认一种锚点节点类型：类型对不上说明候选与变异器已经脱钩，
# 这时必须响亮报错而不是随便替换一段文本。
OPERATOR_ANCHOR = {
    "boundary_strict": frozenset({"Compare"}),
    "escape_literal_membership": frozenset({"Compare"}),
    "remove_baseline": frozenset({"Compare"}),
    "existence_to_all": frozenset({"Call"}),
    "drop_origin_classification": frozenset({"BoolOp"}),
}


def _find_anchor(tree: ast.AST, mutation: Mutation) -> ast.AST:
    expected = OPERATOR_ANCHOR.get(mutation.operator)
    if expected is None:
        raise ValueError(f"unsupported operator: {mutation.operator}")
    same_site = [n for n in ast.walk(tree)
                 if getattr(n, "lineno", -1) == mutation.line
                 and getattr(n, "col_offset", -1) == mutation.col]
    for node in same_site:
        if type(node).__name__ in expected:
            return node
    raise ValueError(f"anchor not found: {mutation.mutation_id}")


def _splice(data: bytes, anchor: ast.AST, replacement: str) -> bytes:
    starts = _line_starts(data)
    begin = _abs_offset(starts, anchor.lineno, anchor.col_offset)
    end = _abs_offset(starts, anchor.end_lineno, anchor.end_col_offset)
    if not 0 <= begin < end <= len(data):
        raise ValueError(f"invalid splice range {begin}..{end} of {len(data)} bytes")
    return data[:begin] + replacement.encode("utf-8") + data[end:]


def apply_mutation(src: str, mutation: Mutation) -> str:
    """只替换锚点节点那一段源码，其余字节（注释、docstring 位置）原样保留。

    2026-11-03 事故：旧实现 `ast.unparse` 重写整文件，丢掉全部注释与模块
    docstring 位置，还把 `import html` 插到首行；进程被 SIGKILL 时 finally
    不执行，污染就留在源树里。字节级切片从机制上排除了这两类破坏。
    """
    data = src.encode("utf-8")
    anchor = _find_anchor(ast.parse(src), mutation)
    mutator = PredicateMutator(mutation)
    mutator.visit(ast.parse(src))
    if not mutator.applied or mutator.result_node is None:
        raise ValueError(f"anchor not found: {mutation.mutation_id}")
    mutated = _splice(data, anchor, ast.unparse(mutator.result_node))
    try:
        new_src = mutated.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"splice broke utf-8 boundaries: {exc}") from exc
    if new_src == src:
        raise ValueError(f"mutation produced no textual change: {mutation.mutation_id}")
    compile(new_src, f"<mutant:{mutation.mutation_id}>", "exec")
    return new_src


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _backup_path(rel: str) -> Path:
    return BACKUP_DIR / (rel.replace("/", "__") + ".orig")


def _write_backup(rel: str, data: bytes) -> None:
    """变异前把原始字节落到磁盘备份：SIGKILL 也能靠 `--restore` 救回来。"""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    path = _backup_path(rel)
    if not path.exists() or path.read_bytes() != data:
        path.write_bytes(data)


def restore_from_backups(root: Path) -> List[str]:
    """把 .orig 备份写回源文件，返回实际发生恢复的相对路径。"""
    if not BACKUP_DIR.is_dir():
        return []
    restored: List[str] = []
    for path in sorted(BACKUP_DIR.glob("*.orig")):
        rel = path.name[: -len(".orig")].replace("__", "/")
        target = root / rel
        data = path.read_bytes()
        if not target.is_file() or target.read_bytes() != data:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            restored.append(rel)
        path.unlink()
    return restored


def _restore_bytes(src_path: Path, original: bytes, original_sha: str) -> None:
    src_path.write_bytes(original)
    now = _sha256(src_path.read_bytes())
    if now != original_sha:
        raise RuntimeError(f"restore failed: {src_path} sha256={now} != {original_sha}")


# `--tb=line` 每个失败一行：`<abs path>:<lineno>: <Exception>: <msg>`
# （Windows 盘符里带冒号，所以只能从右往左找 `:数字: `）
_FAILURE_SITE_RE = re.compile(r"^(?P<path>[A-Za-z]:[\\/].*?|[^:]+):(?P<line>\d+): (?P<rest>.+)$")


def parse_failure_sites(output: str, root: Path) -> List[Dict[str, object]]:
    """从 `--tb=line` 输出里抽失败位置，标出它落在 tests/ 还是 src/。

    这条区分是 T4 条款③「杀死必须命中目标断言」的落地判据：
    变异如果只是让某个 `src/` 模块在导入/调用时炸掉，失败位置会指向 `src/...`，
    那不是「目标断言守住判据」，是「无关原因失败」，不能计入 KILLED。
    """
    sights: List[Dict[str, object]] = []
    root_s = str(root)
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _FAILURE_SITE_RE.match(line)
        if not m:
            continue
        path = m.group("path").strip()
        try:
            rel = Path(path).resolve().relative_to(root).as_posix()
        except (ValueError, OSError):
            rel = path.replace("\\", "/")
        # 第三方站点包里的告警/回溯**不是**关于被测判据的证据。
        # 实测（2026-11-03）：`--tb=line` 输出里会混进
        # `venv/Lib/site-packages/_pytest/config/__init__.py:1464: PytestUnraisableExceptionWarning: ...`
        # 它既能通过下面的异常关键字过滤、也会被写进「失败点」列，
        # 让「失败点必落在 tests/」这张表自相矛盾。只丢这一类，src/ 的失败点必须保留
        # —— 那正是 KILLED_UNRELATED 的判据来源。
        if "/site-packages/" in rel or rel.startswith("venv/") or rel.startswith(".venv/"):
            continue
        body = m.group("rest")
        # 只把「异常/断言」行当失败点，过滤掉 pytest 的杂项输出
        if not re.search(r"(Error|Exception|assert|Failed|Warning:)", body):
            continue
        sights.append({
            "path": rel,
            "line": int(m.group("line")),
            "in_tests": rel.startswith("tests/"),
            "message": body[:200],
        })
    _ = root_s
    return sights


def _baseline_ok(root: Path, test_files: Sequence[str], timeout: int,
                 python: str) -> Tuple[bool, str]:
    """在**未变异**的源码上先跑一遍 kill 测试。

    基线本来就红的测试命令，任何「变异后变红」都证明不了判据被守住 ——
    这正是条款③要求的负向对照：因无关原因失败的测试必须先在这里被拦下。
    """
    try:
        cp = subprocess.run([python, "-m", "pytest", *test_files, "-q", "-x",
                             "-p", "no:cacheprovider", "--tb=line"],
                            cwd=root, text=True, encoding="utf-8", errors="replace",
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=timeout, env={**os.environ, "AI_PROBE_ENABLED": "0",
                                                  "XSS_BROWSER_VERIFY": "0"})
    except subprocess.TimeoutExpired:
        return False, "baseline timeout"
    if cp.returncode == 0:
        return True, "green"
    out = cp.stdout or ""
    if "no tests ran" in out.lower() or "collected 0 items" in out.lower():
        return False, "baseline collected 0 items"
    return False, f"baseline rc={cp.returncode}: {out[-800:]}"


def _run_one(root: Path, m: Mutation, test_files: Sequence[str], timeout: int,
             python: str, baseline: Optional[Tuple[bool, str]] = None) -> Dict:
    src_path = root / m.file
    original = src_path.read_bytes()
    original_sha = _sha256(original)
    if baseline is not None and not baseline[0]:
        # 基线红 ⇒ 这条测试命令不能作为任何 KILLED 的证据来源。
        return {**asdict(m), "status": "BASELINE_RED", "rc": None,
                "attribution": "none", "failure_sites": [],
                "detail": f"kill 测试在未变异源码上已失败，不计 KILLED：{baseline[1]}"}
    _write_backup(m.file, original)
    try:
        src_path.write_bytes(apply_mutation(original.decode("utf-8"), m).encode("utf-8"))
        compile(src_path.read_text(encoding="utf-8"), str(src_path), "exec")
    except (SyntaxError, ValueError) as exc:
        _restore_bytes(src_path, original, original_sha)
        return {**asdict(m), "status": "INVALID", "detail": str(exc), "rc": None,
                "attribution": "none", "failure_sites": []}
    try:
        # -x：一旦有测试失败就停，KILLED 判定只需要「有失败」，不必跑完整套；
        # -p no:cacheprovider：不给每次变异留 .pytest_cache 写盘噪音。
        cp = subprocess.run([python, "-m", "pytest", *test_files, "-q", "-x",
                             "-p", "no:cacheprovider", "--tb=line"],
                            cwd=root, text=True, encoding="utf-8", errors="replace",
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=timeout, env={**os.environ, "AI_PROBE_ENABLED": "0",
                                                 "XSS_BROWSER_VERIFY": "0"})
        output = cp.stdout[-12000:]
        sites = parse_failure_sites(output, root)
        if "no tests ran" in output.lower() or "collected 0 items" in output.lower():
            status = "NO_TEST"
        elif cp.returncode == 0:
            status = "SURVIVED"
        elif cp.returncode == 1:
            # 条款③：失败点必须落在 tests/ 里（目标断言），落在 src/ 说明只是
            # 把被测代码炸了，不是「判据被测试守住」。
            if sites and any(s["in_tests"] for s in sites):
                status = "KILLED"
            elif sites:
                status = "KILLED_UNRELATED"
            else:
                # 解析不出失败点时保守处理：不认 KILLED。
                status = "KILLED_UNATTRIBUTED"
        else:
            status = "HARNESS_ERROR"
        return {**asdict(m), "status": status, "rc": cp.returncode,
                "attribution": "differential" if baseline and baseline[0] else "baseline_assumed",
                "failure_sites": sites[:5], "detail": output[-2500:]}
    except subprocess.TimeoutExpired as exc:
        return {**asdict(m), "status": "TIMEOUT", "rc": None,
                "attribution": "none", "failure_sites": [], "detail": str(exc)}
    finally:
        _restore_bytes(src_path, original, original_sha)


def render_report(rows: Sequence[Dict], command: str) -> str:
    counts = Counter(r["status"] for r in rows)
    lines = ["# PREDICATE_MUTATION — 判据级变异分析", "",
             "> 本文件由 `scripts/predicate_mutation.py` 生成，勿手改。", "",
             f"- 生成时间：{datetime.now(timezone.utc).isoformat()}",
             f"- 执行命令：`{command}`",
             "- KILLED 的判据（T4 条款③）：退出码 1 **且** `--tb=line` 抽出的失败点落在 "
             "`tests/` 里（目标断言被打红）。失败点落在 `src/` 记 `KILLED_UNRELATED`"
             "（只是把被测代码炸了），解析不出失败点记 `KILLED_UNATTRIBUTED`（保守不认）。",
             "- 每次 `--run` 先在**未变异**源码上跑一遍 kill 测试：基线红则整批记 "
             "`BASELINE_RED`，因为一条本来就红的测试命令证明不了任何判据被守住。",
             "- 收集/导入失败、0 测试、超时均单列，不计 killed。",
             "- 等价变异（EQUIVALENT）在候选阶段就判定并单列，不执行测试；"
             "它们从来不是有效测量，不能计入存活率分母。",
             "- 其余 SURVIVED 仍需结合分组与差分反例人工审计 —— "
             "「这个测试文件杀不死」不等于「整个测试套件不覆盖」。", "",
             "## 总览", "", "| 状态 | 数量 |", "| --- | ---: |"]
    for key in sorted(counts):
        lines.append(f"| {key} | {counts[key]} |")
    lines += ["", "## 分组（规则族 / 算子 / severity）", "",
              "| 规则族 | 算子 | severity | 状态 | 数量 |", "| --- | --- | --- | --- | ---: |"]
    groups = Counter((r["rule_family"], r["operator"], r["severity"], r["status"])
                     for r in rows)
    for key, count in sorted(groups.items()):
        lines.append("| " + " | ".join(key) + f" | {count} |")
    lines += ["", "## 变异明细", "",
              "| ID | 位置 | 方法 | 算子 | 原始判据 | 状态 | 退出码 | 失败点 |",
              "| --- | --- | --- | --- | --- | --- | ---: | --- |"]
    for r in rows:
        loc = f"{r['file']}:{r['line']}:{r['col']}"
        original = r["original"].replace("|", "\\|").replace("\n", " ")
        sites = r.get("failure_sites") or []
        site_txt = "；".join(f"{s['path']}:{s['line']}" for s in sites[:2]) or "—"
        lines.append(f"| {r['mutation_id']} | `{loc}` | {r['method']} | "
                     f"{r['operator']} | `{original}` | {r['status']} | {r['rc']} | "
                     f"`{site_txt}` |")
    lines += ["", "## 审计边界", "",
              "- 未运行：`--list` 只证明候选可提取，不证明变异被测试杀死。",
              "- KILLED 归因：失败点必须落在 `tests/`；落在 `src/` 的 `KILLED_UNRELATED` "
              "只说明被测代码被炸了，不能算判据被守住；解析不出失败点的 "
              "`KILLED_UNATTRIBUTED` 同样不计入 KILLED 分母。",
              "- 基线：`--run` 默认先在未变异源码上跑一遍 kill 测试；基线红时整批结果是 "
              "`BASELINE_RED`，不是「变异杀死了测试」。",
              "- 等价变异：例如同义比较改写、不可达边界，不能为提高总分而强行判 KILLED。",
              "- 测试选择必须覆盖目标引擎；运行报告记录命令，不接受全量绿灯替代目标 kill。",
              "- 所有源文件在每个变异后恢复原字节；报告不修改 fixture 或测试预期。", ""]
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", action="append", help="仓库相对源文件；可重复")
    ap.add_argument("--test-file", action="append", help="kill 判定测试；可重复")
    ap.add_argument("--run", action="store_true", help="实际逐个运行变异")
    ap.add_argument("--list", action="store_true", help="只列候选")
    ap.add_argument("--limit", type=int, default=0,
                    help="最多运行前 N 个候选（0=全部）；分批跑是默认风险控制")
    ap.add_argument("--restore", action="store_true",
                    help="只把 _runtime_cache/mutation_backups 里的备份写回源树")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--no-baseline", action="store_true", dest="no_baseline",
                    help="跳过「未变异源码上先跑一遍 kill 测试」的差分基线"
                         "（默认必跑：基线红的测试命令不能作为任何 KILLED 的证据）")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--json", type=Path, help="可选原始 JSON 输出路径")
    ap.add_argument("--no-report", action="store_true", dest="no_report",
                    help="只写 --json，不改写 docs/reports/PREDICATE_MUTATION.md"
                         "（分批驱动脚本必须用：否则每批都会把正式报告覆盖成本批子集，"
                         "2026-11-03 事故）")
    args = ap.parse_args(argv)
    paths = [ROOT / p for p in (args.target or DEFAULT_TARGETS)]
    for path in paths:
        if not path.is_file():
            print(f"TARGET_MISSING={path}", file=sys.stderr)
            return 2
    # 任何一次运行前先把上次崩溃遗留的备份写回，再取 sha256 快照。
    leftover = restore_from_backups(ROOT)
    for rel in leftover:
        print(f"RESTORED_FROM_BACKUP={rel}", flush=True)
    if args.restore:
        print(f"RESTORED={len(leftover)}")
        return 0
    snapshot = {p.relative_to(ROOT).as_posix(): _sha256(p.read_bytes()) for p in paths}
    rows: List[Dict] = []
    for path in paths:
        for m in candidates(path):
            rows.append(asdict(m) | {
                "status": "EQUIVALENT" if m.equivalent else "CANDIDATE",
                "rc": None,
                "detail": "not executed" if not m.equivalent else "等价变异，不执行",
            })
    tests = args.test_file or list(DEFAULT_TEST_FILES)
    command = f"{args.python} -m pytest {' '.join(tests)} -q --tb=short"
    baseline: Optional[Tuple[bool, str]] = None
    drift: List[str] = []
    try:
        if args.run:
            baseline = (True, "skipped") if args.no_baseline else \
                _baseline_ok(ROOT, tests, args.timeout, args.python)
            print(f"BASELINE={'OK' if baseline[0] else 'RED'} {baseline[1]}", flush=True)
            selected = rows[: args.limit] if args.limit > 0 else rows
            results: Dict[str, Dict] = {}
            for row in selected:
                if row["status"] == "EQUIVALENT":
                    # 等价变异不写盘、不跑测试：它证明不了任何判据被守住，
                    # 但必须留在报告里，否则存活率会被悄悄美化。
                    results[row["mutation_id"]] = row
                    continue
                m = Mutation(**{k: row[k] for k in Mutation.__dataclass_fields__})
                result = _run_one(ROOT, m, tests, args.timeout, args.python, baseline)
                results[m.mutation_id] = result
                print(f"{m.mutation_id} {result['status']} {m.file}:{m.line} {m.operator}",
                      flush=True)
            # 未选中的候选保留 CANDIDATE 状态：分批跑的样本量必须显式可见。
            rows = [results.get(r["mutation_id"], r) for r in rows]
    finally:
        # 退出前校验每个目标都回到了快照字节；不一致就是源码树被写坏了。
        drift = [rel for rel, sha in snapshot.items()
                 if not (ROOT / rel).is_file() or _sha256((ROOT / rel).read_bytes()) != sha]
        for rel in drift:
            print(f"SOURCE_DRIFT={rel}", file=sys.stderr)
    report_written = False
    if not args.no_report:
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(render_report(rows, command if args.run else "NOT RUN"),
                          encoding="utf-8")
        report_written = True
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(rows, ensure_ascii=False, indent=2),
                             encoding="utf-8")
    counts = Counter(r["status"] for r in rows)
    print("MUTATION_COUNTS=" + json.dumps(dict(sorted(counts.items())), sort_keys=True))
    print(f"SOURCE_DRIFT_COUNT={len(drift)}")
    if report_written:
        print(f"REPORT={REPORT.relative_to(ROOT).as_posix()}")
    else:
        print("REPORT=SKIPPED(--no-report)")
    return 1 if drift else 0


if __name__ == "__main__":
    raise SystemExit(main())
