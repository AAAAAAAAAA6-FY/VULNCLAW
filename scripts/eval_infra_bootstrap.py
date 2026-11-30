# -*- coding: utf-8 -*-
"""P2-10 评测基建：引擎适用条件登记表生成器（2026-12-01，lead）。

从 ENGINE_REGISTRY 自动导出每个引擎的适用条件（docstring 的 can_detect/cannot_detect 段）
到 docs/reports/ENGINE_APPLICABILITY.md。幂等：两次运行输出逐字节一致。
"""
import io
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

OUT = ROOT / "docs" / "reports" / "ENGINE_APPLICABILITY.md"


def _docstring_sections(doc):
    # 兼容多种 docstring 形态：can_detect: / 能力边界声明 / 列表项 / 中文冒号
    can = re.search(r"(?:can_detect[:：]|能力边界声明[（(]?)\s*(.+?)(?:\n\s*-\s*cannot|\n\s*-\s*无法|\n\s*前置|$)", doc or "", re.S)
    cannot = re.search(r"(?:cannot_detect[:：])\s*(.+?)(?:\n\s*-|\n\s*\w+[:：]|$)", doc or "", re.S)
    can_txt = can.group(1).strip().replace("\n", " ")[:200] if can else ""
    cannot_txt = cannot.group(1).strip().replace("\n", " ")[:150] if cannot else ""
    if not can_txt:
        for ln in (doc or "").splitlines():
            ln = ln.strip()
            if len(ln) > 30 and not ln.startswith(("#", "-", "===")):
                can_txt = ln[:200]
                break
    return (can_txt if can_txt else "UNVERIFIED", cannot_txt)


def main():
    from vulnclaw.engines import ENGINE_REGISTRY
    rows = []
    unverified = 0
    for name in sorted(ENGINE_REGISTRY):
        cls = ENGINE_REGISTRY[name]
        doc = (getattr(cls, "__doc__", "") or "") + "\n" + (getattr(cls, "description", "") or "")
        can, cannot = _docstring_sections(doc)
        if can == "UNVERIFIED":
            unverified += 1
        rows.append((name, cls.__name__, getattr(cls, "__module__", "?"), can, cannot))
    lines = [
        "# 引擎适用条件登记表（ENGINE_APPLICABILITY）",
        "",
        "> 由 scripts/eval_infra_bootstrap.py 生成（P2-10，幂等产物）；勿手改。",
        "> can_detect 段缺失的引擎标 UNVERIFIED（登记 %d 个）" % unverified,
        "",
        "| 引擎 | 类 | 模块 | can_detect | cannot_detect |",
        "|---|---|---|---|---|",
    ]
    for name, cls, mod, can, cannot in rows:
        lines.append("| %s | %s | %s | %s | %s |" % (name, cls, mod, can[:100], cannot[:80]))
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("ENGINE_APPLICABILITY rows=%d unverified=%d" % (len(rows), unverified))
    return 0


if __name__ == "__main__":
    sys.exit(main())
