# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""守卫：共享层的接线必须**真的生效**，不允许"看着绿实际空转"。

## 为什么必须有这个文件（2026-11-02 实测事故）

把 `HostHeaderEngine._looks_like_upstream_error_page` 从私有字符串表重构为
委托 `core.response_origin.classify_origin()` 之后：

- 代码 `py_compile` 通过
- **全部测试绿**（因为 `except Exception` 的 fallback 用旧字符串表兜住了）
- 我一度以为"架构改造已落地"

**实际上共享层一次都没被调用。** 根因是首版 import 写错了：

```python
from vulnclaw.core.response_origin import SOURCE_EDGE, SOURCE_GENERIC_ERROR
#                                          ^^^^^^^^^^^ 这些常量**不导出**
```

该模块导出的是 `SOURCES` **元组**，所以那是 `ImportError`；而
`except Exception:` 把它**静默吞掉** ⇒ 永久走 fallback。

**为什么这种失败比崩溃危险得多：**

| | 崩溃 | 静默降级（本例） |
|---|---|---|
| 何时暴露 | 立刻 | **永不**（测试也绿） |
| 测试表现 | 红 | **绿** |
| 后果 | 修 import | "新架构已落地"是**假象**，实际与改造前一模一样 |

实测症状：Apache 默认错误页仍漏判、应用 500 栈回溯仍误判 —— 与改造前完全一致。

## 本守卫锁住三件事

1. **接线错误必须响亮**：`ImportError` / `AttributeError` 不得被 `except Exception` 吞掉
2. **共享层必须真的被调用**：用行为差异证明（而非检查 import 存在）
3. **fallback 只能兜运行时异常**：不能兜"代码写错了"
"""
import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

ENGINE_FILE = ROOT / "src" / "vulnclaw" / "engines" / "http_engines.py"
BIZ_FILE = ROOT / "src" / "vulnclaw" / "engines" / "input_business_engines.py"
ORIGIN_FILE = ROOT / "src" / "vulnclaw" / "core" / "response_origin.py"


# ============================================================
# ① 常量名必须与模块真实导出对齐（AST 静态检查）
# ============================================================
def test_no_import_of_undefined_origin_constants():
    """⭐ 不得从 `response_origin` import 它**没有导出**的常量。

    这是那次事故的直接根因（`SOURCE_EDGE` 未导出却去 import）。
    用 AST 而不是正则：要精确判断"从哪个模块 import 哪个名字"。
    """
    exported = _origin_exported_names()
    offenders = []

    for path in (ENGINE_FILE, BIZ_FILE):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            if not (node.module or "").endswith("response_origin"):
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                if alias.name not in exported:
                    offenders.append(
                        f"{path.name}:{node.lineno} import {alias.name} "
                        f"（response_origin 未导出；可用: {sorted(exported)}）"
                    )

    assert not offenders, (
        "从 response_origin import 了未导出的名字 —— 这会 ImportError，"
        "而若外层有 `except Exception` 会**静默降级**（2026-11-02 实测事故）：\n"
        + "\n".join(f"  - {o}" for o in offenders)
    )


def _origin_exported_names() -> set:
    """从 `response_origin` 里收集可 import 的名字（模块级 def/class/赋值）。"""
    tree = ast.parse(ORIGIN_FILE.read_text(encoding="utf-8"))
    names = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    names.add(tgt.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


# ============================================================
# ② fallback 的 except 不得吞接线错误
# ============================================================
def test_fallback_does_not_swallow_import_or_attribute_error():
    """⭐ `except Exception:` 不得静默吞掉 **response_origin 的接线错误**。

    ## 判据为什么只盯 response_origin（而不是全文件所有 try+import）

    项目里有 7 处**合法的可选依赖懒加载**（如 `from vulnclaw.core.utils import x`
    放在 try 里，导入失败就降级 —— 那是**正确设计**，因为该模块可能真的不可用）。
    把守卫写成"凡 try 块含 import 就必须处理 ImportError"会把这 7 处全部误判，
    逼人为了过守卫而改正确代码 —— 那是守卫制造假阳性（本项目 2026-10-07 事故
    `guards-text-matching-two-failure-modes.md` 记录过同型问题）。

    ## 真正要防的失败模式

    `response_origin` 是**本仓自己的模块**，它存在与否不取决于运行时环境，
    只取决于"import 名字写对了没有"。所以它**不可能**因为环境而导入失败 ——
    它一旦 ImportError，**100% 是接线写错了**（常量名不对/模块改名）。
    这种错误必须响亮，否则就是 2026-11-02 那次"看着绿实际空转"的事故重演。

    ⇒ 判据收窄为：**`try` 块里 import 了 `response_origin`（或 `response_clustering`）
    的实现代码，其 `except` 必须显式处理 `ImportError` / `AttributeError`**。
    """
    WIRED_MODULES = ("response_origin", "response_clustering")
    offenders = []
    for path in (ENGINE_FILE, BIZ_FILE):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(fn):
                if not isinstance(node, ast.Try):
                    continue
                # 只关心 import 的是**本仓接线模块**
                wired = [
                    n for n in ast.walk(node)
                    if isinstance(n, ast.ImportFrom)
                    and any(m in (n.module or "") for m in WIRED_MODULES)
                ]
                if not wired:
                    continue        # 可选依赖懒加载 —— 合法降级，不算接线错误
                handles_wire = False
                for handler in node.handlers:
                    if handler.type is None:
                        handles_wire = False       # 裸 except 会吞掉一切
                        break
                    if isinstance(handler.type, ast.Tuple):
                        names = [getattr(e, "id", "") for e in handler.type.elts]
                    else:
                        names = [getattr(handler.type, "id", "")]
                    if "ImportError" in names or "AttributeError" in names:
                        handles_wire = True
                if not handles_wire:
                    offenders.append(
                        f"{path.name}:{node.lineno} （在 {fn.name} 内）"
                        f"import 了 {[n.module for n in wired]}，"
                        f"但 except 未显式处理 ImportError/AttributeError"
                    )

    assert not offenders, (
        "`try` 块里 import 了本仓接线模块（response_origin / response_clustering），"
        "但 except 没显式处理 ImportError/AttributeError —— 接线错误会被静默吞掉，"
        "导致『看着绿实际空转』（2026-11-02 实测事故）：\n"
        + "\n".join(f"  - {o}" for o in offenders)
    )


# ============================================================
# ③ 行为差异证明：共享层真的在起作用（不是 fallback）
# ============================================================
def test_shared_layer_actually_used_behavioral_proof():
    """⭐⭐ 用**只有共享层能判对**的样本证明它真的被调用了。

    为什么不能只检查 `classify_origin` 能 import：import 成功 ≠ 被调用。
    必须有行为差异样本 —— 旧字符串表必错、共享层必对：

    | 样本 | 旧字符串表 | 共享层 |
    |---|---|---|
    | 应用自产 500 + 框架栈回溯 | `True`（误判 edge） | `False`（认作 application） |
    | Apache 403 默认错误页 | `False`（漏判） | `True`（认作 edge） |

    这两条**必然至少有一条与 fallback 结论相反** ⇒ 若共享层空转，本测试必红。
    """
    from vulnclaw.engines.http_engines import HostHeaderEngine

    h = HostHeaderEngine._looks_like_upstream_error_page

    # 样本 1：应用自产 500 + 栈回溯 ⇒ 共享层判 application ⇒ False
    app_stack = (
        "<html><body><h1>Internal Server Error</h1>"
        '<pre>Traceback (most recent call last):\n  File "x.py", line 42\n'
        "  ValueError: bad input</pre></body></html>"
    )
    # 旧 fallback：`code >= 500 ⇒ True`。共享层：application ⇒ False。
    assert h(500, app_stack) is False, (
        "❌ 共享层未生效：500+栈回溯被判成 upstream 错误页（fallback 的 `>=500 ⇒ True`）。"
        "检查 http_engines.py 里 response_origin 的 import 是否写错（必须是 SOURCES 元组）。"
    )

    # 样本 2：Apache 403 默认页 ⇒ 共享层判 edge ⇒ True
    apache = (
        "<html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1>"
        "<p>You don't have permission to access this resource.</p>"
        "<hr><p>Apache Server at example.com Port 80</p></body></html>"
    )
    # 旧 fallback：无 cloudflare 措辞 ⇒ False。共享层：edge ⇒ True。
    assert h(403, apache) is True, (
        "❌ 共享层未生效：Apache 默认错误页未被识别（旧字符串表只认 Cloudflare 措辞）。"
    )


def test_unknown_source_is_not_treated_as_edge():
    """契约要求 `unknown → 照常判定（不排除、不升级）`。

    2026-11-02 审计发现：首版实现用 `source != APPLICATION` ⇒ `unknown` 也被排除。
    对弱证据（HostHeader 子串回显）保守丢弃是安全的，但对 **SSRF/OOB 这类强因果
    证据**会丢掉真漏洞（OOB 回连是目标自己发起的连接，与 CDN 无关）。
    ⇒ 本方法只回答"是不是 edge/generic_error"，`unknown` 必须返回 False。
    """
    from vulnclaw.engines.http_engines import HostHeaderEngine

    h = HostHeaderEngine._looks_like_upstream_error_page
    # 空 body + 200 ⇒ 共享层判 unknown（不是 edge）
    assert h(200, "") is False, (
        "unknown 被当成 edge 排除了 —— 违反契约，会丢掉强证据类真漏洞"
    )
    # 正常应用页 ⇒ application/unknown ⇒ 不排除
    assert h(200, "<html><body><h1>Products</h1><p>业务内容</p></body></html>") is False


# ============================================================
# ④ 判定语义边界（防止以后又把 unknown 混进来）
# ============================================================
@pytest.mark.parametrize(
    "status,text,expected",
    [
        # 明确 edge ⇒ True
        (409, "<html><title>Error | x | Cloudflare</title><body>"
              "<h1>Bad request syntax</h1><p>Cloudflare Ray ID: 8a1b2c3d4e5f</p></body></html>", True),
        (530, "<html><title>Origin DNS error | x | Cloudflare</title></html>", True),
        # 明确 application ⇒ False
        (200, "<html><body>Requested host: evil.com</html>", False),
        (200, '<html><body><form action="/login" method="post">'
              '<input name="csrf_token"><h1>Welcome</h1></form></body></html>', False),
    ],
)
def test_edge_vs_application_boundary(status, text, expected):
    """edge 与 application 的边界必须稳定（这是本层唯一的核心语义）。"""
    from vulnclaw.engines.http_engines import HostHeaderEngine

    assert HostHeaderEngine._looks_like_upstream_error_page(status, text) is expected
