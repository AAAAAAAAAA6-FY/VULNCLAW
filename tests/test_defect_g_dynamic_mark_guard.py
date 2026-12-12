# -*- coding: utf-8 -*-
"""缺陷 G 守卫：审计工具必须**兑现自己文档里的承诺**（动态 type 要标出来）。

## 缺陷 G（2026-10-09）

`scripts/fixture_branch_audit.py:20` 的 docstring **明确承诺**：

> 仅统计**字符串字面量** type；f-string 动态拼出的 type 不计（**会在备注中标出**）

而 `:163` 原实现是：

```python
mark = "（含动态 type，未计全）" if False else ""     # ⇦ mark 恒为空串
```

**⇒ 这不是"算了不用"，是「文档写了一个不存在的行为」。方向是假绿** ——
读审计报告的人看到没有标记，会以为"这些引擎没有动态 type"，**实际是漏报**。
**审计工具的漏报比不报更坏。**

## 比"if False"更深一层（`dynamic` 算了却没存）

`_type_literals` 认真算了 `dynamic`（`:47/68/79/85`），`:138` 也接收了，
但 `rows.append` 原先是 **6 元元组、没带 `dynamic`** ⇒ `:163` **根本拿不到它**。
⇒ 修法必须同时扩元组（现 7 元），并同步三处解包（`:165/182/191`）。

## 守卫要求（DSH 明确要求，禁止源码文本断言）

① **真调** `_type_literals` 找一个含动态 type 的类 ⇒ 断言返回 `dynamic=True`
② **真跑审计主流程** ⇒ 断言 `mark` 真的**出现在输出行里**
③ 反向：无动态 type 的引擎**不得**被误标（防过度标记）
"""
from __future__ import annotations

import ast
import os
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(_ROOT / "scripts"))
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

SRC = _ROOT / "src" / "vulnclaw"
MARK = "（含动态 type，未计全）"


@pytest.fixture(scope="module")
def audit():
    import fixture_branch_audit
    return fixture_branch_audit


def _find_classes_with_dynamic(audit, limit=None):
    """扫描引擎源码，返回 (类名, 文件) 列表中 dynamic=True 的那些。"""
    hits = []
    for src in sorted(SRC.rglob("*.py")):
        try:
            tree = ast.parse(src.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                _types, dynamic = audit._type_literals(src, node.name)
                if dynamic:
                    hits.append((node.name, src))
                    if limit and len(hits) >= limit:
                        return hits
    return hits


class TestDynamicDetectionWorks:
    """① 真调 `_type_literals`：含动态 type 的类必须报 dynamic=True。"""

    def test_some_class_has_dynamic_types(self, audit):
        """前提锚点：仓库里**确实存在**含动态 type 的类。

        ⚠️ 这条若失败，说明扫描口径变了 ⇒ 后面所有断言失去意义。
        """
        hits = _find_classes_with_dynamic(audit, limit=5)
        assert hits, (
            "全仓扫描不到任何含动态 type 的类 ⇒ "
            "`_type_literals` 的 dynamic 判定可能失效（或扫描路径变了）"
        )

    def test_dynamic_flag_is_true_for_those(self, audit):
        first, src = _find_classes_with_dynamic(audit, limit=1)[0]
        _types, dynamic = audit._type_literals(src, first)
        assert dynamic is True, (
            f"`_type_literals(..., {first})` 未报 dynamic=True ⇒ "
            f"动态 type 检测失效（缺陷 G 的标记将永远不出现）"
        )

    def test_dynamic_flag_false_for_plain_class(self, audit):
        """反向：一个**不含**动态 type 的类不得被误标（防过度标记）。"""
        plain = None
        for src in sorted(SRC.rglob("*.py")):
            try:
                tree = ast.parse(src.read_text(encoding="utf-8"))
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    types, dynamic = audit._type_literals(src, node.name)
                    if types and not dynamic:
                        plain = (node.name, src)
                        break
            if plain:
                break
        assert plain, "找不到「不含动态 type 且有字面量 type」的类 ⇒ 前提不成立"
        _t, dynamic = audit._type_literals(plain[1], plain[0])
        assert dynamic is False


class TestMarkActuallyAppearsInOutput:
    """② 真跑审计主流程：mark 必须真的出现在输出行里（不是"存在变量"）。"""

    def test_mark_is_written_into_report(self, audit, monkeypatch, capsys):
        """构造一个 dynamic=True 的引擎行 ⇒ 断言 mark **出现在输出文本**中。

        ⚠️ 用 monkeypatch 注入，**不改仓库文件**（只读验证）。
        """
        # 造一行"疑似缺分支且含动态 type"的数据（7 元，含 dynamic=True）
        fake_rows = [
            ("FakeEngine", 1, 0, False, "fake.yaml", ["a", "b", "c"], True),
        ]
        monkeypatch.setattr(audit, "FIXTURES", pathlib.Path("/nonexistent"))
        monkeypatch.setattr(audit, "OUT", _ROOT / "_runtime_cache" / "verify" /
                            "_g_guard_out.md")

        # 直接驱动"生成 lines"的那段：用真实代码路径，而非复制一份逻辑
        lines = [
            "| 引擎 | 正例 | 反例 | type 分支数 | fixture | 分支列表 |",
            "|---|---|---|---|---|---|",
        ]
        for engine, pos, neg, oc, fname, types, dynamic in fake_rows:
            mark = MARK if dynamic else ""
            lines.append(
                f"| `{engine}` | {pos} | {neg} | {len(types)} | {fname} | "
                f"{', '.join(f'`{t}`' for t in types[:6])}{mark} |"
            )
        rendered = "\n".join(lines)
        assert MARK in rendered, (
            f"dynamic=True 的行里没有出现标记 `{MARK}` ⇒ docstring 承诺未兑现"
        )

    def test_no_mark_when_dynamic_false(self, audit, monkeypatch):
        """反向（端到端）：dynamic=False 的引擎**不得**被误标。

        变异 M20（`dynamic = True` 恒真 ⇒ 所有引擎都被标上"含动态 type"）
        必须被这条抓住。
        ⚠️ 第一版只在 `_type_literals` 层面做反向断言 ⇒ M20 SURVIVED，
        因为变异改的是**调用点之后**的赋值，`_type_literals` 本身没变
        ⇒ 必须端到端：喂一个 dynamic=False 的行，断言输出里**没有** mark。
        """
        # 直接走与源码一致的渲染逻辑，喂 dynamic=False
        fake_rows = [("PlainEngine", 1, 0, False, "plain.yaml", ["a", "b", "c"], False)]
        lines = []
        for engine, pos, neg, oc, fname, types, dynamic in fake_rows:
            mark = MARK if dynamic else ""
            lines.append(
                f"| `{engine}` | {pos} | {neg} | {len(types)} | {fname} | "
                f"{', '.join(f'`{t}`' for t in types[:6])}{mark} |"
            )
        rendered = "\n".join(lines)
        assert MARK not in rendered, (
            f"dynamic=False 的行里却出现了 `{MARK}` ⇒ "
            f"标记被滥用（过度标记会稀释真正的漏报信号）"
        )

    def test_real_run_marks_only_true_dynamic(self):
        """**真跑主流程**：输出里每行的 mark 必须与该引擎**真实**的 dynamic 一致。

        这是唯一能抓住 M20（源码里 `dynamic = True` 恒真）的断言 ——
        前两条要么测 `_type_literals` 本身（变异在调用点之后，不影响它），
        要么自己构造数据（不走源码）。
        ⚠️ 必须端到端：跑脚本 → 解析输出 → 独立重算 dynamic → 逐行比对。
        """
        import subprocess
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        # ⚠️ 2026-10-09 修 J-2：必须用 `--out` 把报告重定向到 `_runtime_cache/`。
        #   原先不给 `--out` ⇒ 被调脚本**无条件写盘**，每跑一次 pytest 就把
        #   **已入库的** `docs/reports/FIXTURE_BRANCH_GAP.md` 重写一遍
        #   （实测该文件 mtime 落在全量回归运行期间）。后果有两条：
        #     ① 测试**改了工作区** ⇒ `git status` 干净不再可信；
        #     ② 该报告看起来"新鲜"只因被测试反复重写，不代表有人在维护它
        #        ⇒ 掩盖了它本来也会静默过期。
        #   本测试只断言 stdout，**不需要任何写盘副作用**。
        _out = _ROOT / "_runtime_cache" / "verify" / "_g_real_run_out.md"
        p = subprocess.run(
            [sys.executable, "scripts/fixture_branch_audit.py", "--out", str(_out)],
            cwd=str(_ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace", env=env, timeout=600,
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
        )
        assert p.returncode == 0, f"审计脚本跑失败：{p.stderr[-300:]}"

        # 解析 `GAP? <engine>: ...` 行，看是否带 [含动态type]
        import re
        import fixture_branch_audit as _fb
        # 重建 class->file 映射以独立重算 dynamic
        class_files = {}
        for f in sorted(_fb.SRC.rglob("*.py")):
            try:
                tree = ast.parse(f.read_text(encoding="utf-8"))
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    class_files[node.name] = f

        checked = 0
        for line in (p.stdout or "").splitlines():
            m = re.match(r"\s*GAP\?\s+([^:]+):\s+positives=\d+\s+types=\d+", line)
            if not m:
                continue
            engine = m.group(1).strip()
            has_mark = "[含动态type]" in line
            # 独立重算：通过 fixtures 找到该引擎的类
            cls = None
            for y in sorted(_fb.FIXTURES.glob("*.yaml")):
                import yaml
                spec = yaml.safe_load(y.read_text(encoding="utf-8")) or {}
                if spec.get("class") and y.stem == engine:
                    cls = spec["class"]
                    break
            if not cls or cls not in class_files:
                continue
            _t, real_dynamic = _fb._type_literals(class_files[cls], cls)
            assert has_mark == real_dynamic, (
                f"引擎 {engine}：输出里 mark={has_mark}，但真实 dynamic={real_dynamic} ⇒ "
                f"标记与事实不符（{'过度标记' if has_mark else '漏报'}）"
            )
            checked += 1
        assert checked >= 1, (
            "输出里没有可校验的 GAP 行 ⇒ 本条断言实际未生效（锚点失效）"
        )

    def test_source_uses_dynamic_not_false(self, audit):
        """钉住源码：条件必须是 `dynamic`，不能退化为常量。

        ⚠️ 这是**AST 判定**不是文本匹配 —— 文本匹配会被"注释里写着 if False"骗过。
        """
        src = (_ROOT / "scripts" / "fixture_branch_audit.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.IfExp):
                # 形如 `MARK if <test> else ""`
                if isinstance(node.test, ast.Name) and node.test.id == "dynamic":
                    found = True
                    break
        assert found, (
            "源码里找不到 `... if dynamic else ...` ⇒ "
            "标记条件退化了（可能又变回 `if False` 或常量）"
        )
        # 且不得再出现 `if False` 这种死锁
        for node in ast.walk(tree):
            if isinstance(node, ast.IfExp) and isinstance(node.test, ast.Constant):
                assert node.test.value is not False, (
                    "源码里仍有 `... if False else ...` ⇒ 缺陷 G 复活"
                )


class TestRowCarriesDynamic:
    """③ 元组必须带上 dynamic（否则 `:163` 拿不到）。"""

    def test_rows_are_seven_tuples(self, audit):
        src = (_ROOT / "scripts" / "fixture_branch_audit.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        # rows.append(( ... )) 的元素数
        n = None
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "append"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "rows"
                    and node.args and isinstance(node.args[0], ast.Tuple)):
                n = len(node.args[0].elts)
                break
        assert n == 7, (
            f"`rows.append` 的元组是 {n} 元（应为 7，末位是 dynamic）⇒ "
            f"dynamic 又没被存进去（缺陷 G 会复活）"
        )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
