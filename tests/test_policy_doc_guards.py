# -*- coding: utf-8 -*-
"""tests/test_policy_doc_guards.py —— 规范文档点名的守卫必须真实存在（防文档腐烂）。

为什么：`docs/ENGINE_TOOL_JUDGE_POLICY.md` 第 5 节承诺「改这块看这些守卫」。
一旦有人删/改名了守卫而没改文档，读者会按图索骥找不到，比没文档更坏。
本守卫把文档里的 `test_xxx` 标识符全部抽出来，逐个断言在 tests/ 里真实存在。
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "ENGINE_TOOL_JUDGE_POLICY.md"
TESTS = ROOT / "tests"


def _doc_test_names():
    text = DOC.read_text(encoding="utf-8")
    # 只抽函数名形态（test_ 开头、允许 * 通配），忽略普通单词
    return sorted(set(re.findall(r"`(test_[A-Za-z0-9_*]+)`", text)))


def _test_sources():
    out = []
    for p in TESTS.glob("test_*.py"):
        try:
            out.append((p, p.read_text(encoding="utf-8")))
        except OSError:
            continue
    return out


def test_policy_doc_exists():
    assert DOC.exists(), "口径规范文档不见了：docs/ENGINE_TOOL_JUDGE_POLICY.md"


def test_every_named_guard_exists():
    names = _doc_test_names()
    assert names, "文档里应当点名守卫（否则第 5 节没有可执行约束）"
    srcs = _test_sources()
    missing = []
    for name in names:
        pattern = name.replace("*", r"[A-Za-z0-9_]*")
        rx = re.compile(r"\b" + pattern + r"\b")
        if not any(rx.search(src) for _p, src in srcs):
            missing.append(name)
    assert not missing, "规范文档点名的守卫不存在（文档腐烂）: %s" % missing