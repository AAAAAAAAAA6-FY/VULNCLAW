"""P0-2 守卫：ai_verdict 是 AI 独占字段，引擎侧不得写入引擎置信度词。

背景缺陷：引擎把 高/中/低/严重/信息/疑似/极高 写进 ai_verdict，
使 phases_verify._apply_final_review_gate 的 _ai_spoke 判成"AI 已表态"，
导致 severity 被白降到 Info + verification_state=downgraded_unbacked。
本测试静态扫描 src/**/*.py 中所有对键 "ai_verdict" 的字符串写入，
凡值命中引擎置信度黑名单即 fail（AI 侧白名单词见 _ALLOWED_PREFIXES）。
"""
import ast
from pathlib import Path

import pytest

SRC_ROOT = Path(__file__).resolve().parents[1] / "src"

# 引擎置信度黑名单：这些词只允许出现在 engine_confidence
_ENGINE_WORDS = ("高", "中", "低", "严重", "信息", "极高", "疑似", "待验证")

# AI 侧合法裁决词（前缀匹配，允许括号补充说明）
_ALLOWED_PREFIXES = (
    "真实漏洞", "非漏洞", "待人工复核", "待OOB确认", "低优先级",
    "Bundle解析失败", "待复核", "疑似漏洞", "可疑", "疑似误报", "待确认",
)


def _iter_py_files():
    return sorted(SRC_ROOT.rglob("*.py"))


def _bad_value(value):
    """返回 (命中词, 说明)；合法返回 None。"""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    if any(v.startswith(p) for p in _ALLOWED_PREFIXES):
        return None
    for w in _ENGINE_WORDS:
        if v == w or v.startswith(w) or v.endswith(w) or w in v:
            return (w, v)
    return None


def _collect_writes(path: Path):
    """AST 收集所有对 'ai_verdict' 键的写入（Dict 字面量 / 下标赋值 / .update）。"""
    out = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except SyntaxError as e:  # pragma: no cover - 源码不应有语法错误
        return [("syntax_error", 0, str(e))]
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                key = k.value if isinstance(k, ast.Constant) else None
                if key != "ai_verdict":
                    continue
                if isinstance(v, ast.Constant):
                    out.append(("dict_const", node.lineno, v.value))
                else:
                    out.append(("dict_expr", node.lineno, ast.dump(v)[:60]))
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if (isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant)
                        and t.slice.value == "ai_verdict"):
                    if isinstance(node.value, ast.Constant):
                        out.append(("subscript_const", node.lineno, node.value.value))
                    else:
                        out.append(("subscript_expr", node.lineno, ast.dump(node.value)[:60]))
        elif isinstance(node, ast.Call):
            func = node.func
            if (isinstance(func, ast.Attribute) and func.attr == "update"
                    and isinstance(func.value, ast.Name)):
                arg = node.args[0] if node.args else None
                if isinstance(arg, ast.Dict):
                    for k, v in zip(arg.keys, arg.values):
                        key = k.value if isinstance(k, ast.Constant) else None
                        if key == "ai_verdict" and isinstance(v, ast.Constant):
                            out.append(("update_const", node.lineno, v.value))
    return out


@pytest.mark.parametrize("path", _iter_py_files(), ids=lambda p: str(p.relative_to(SRC_ROOT)))
def test_engine_never_writes_confidence_into_ai_verdict(path):
    offenders = []
    for kind, lineno, value in _collect_writes(path):
        if kind.endswith("_expr"):
            # 动态表达式（三元/映射/取值）：单独用例盯住，静态无法判值；
            # 若引擎改用动态值，应已迁移到 engine_confidence，此处只报文字常量。
            continue
        if kind == "syntax_error":
            offenders.append(f"L{lineno} 语法错误: {value}")
            continue
        bad = _bad_value(value)
        if bad:
            offenders.append(f"L{lineno} ai_verdict={value!r} 命中引擎置信度词 {bad[0]!r}")
    assert not offenders, (
        f"{path.name} 仍有引擎侧写入 ai_verdict（应写 engine_confidence）：\n"
        + "\n".join(offenders)
    )


def test_no_engine_confidence_key_left_in_engine_files():
    """反向守卫：engines/ 下不得再出现对 ai_verdict 的写入（含动态表达式）。"""
    offenders = []
    for path in sorted((SRC_ROOT / "vulnclaw" / "engines").rglob("*.py")):
        for kind, lineno, value in _collect_writes(path):
            offenders.append(f"{path.name}:{lineno} [{kind}] {value!r}")
    assert not offenders, (
        "engines/ 下仍写 ai_verdict（AI 独占字段）：\n" + "\n".join(offenders)
    )
