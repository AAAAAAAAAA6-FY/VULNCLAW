# -*- coding: utf-8 -*-
"""出站清单的二阶守卫（与 test_generated_reports_guard 的"入库"判定解耦）。

为什么要单独一条：
  test_generated_reports_guard 的口径是 `git ls-files docs/reports/`（**入库**的才要分类）。
  本任务的清单是**新产物、未 commit**（任务明确要求不 commit），因此它落在那个守卫的
  视野之外 —— 那份守卫绿了，并不证明本清单新鲜。
  这里直接对**磁盘上的文件**做新鲜度比对：重跑生成器 -> 与入库文件逐行比。
  谁改动了生成逻辑却没重生成，这条立刻红。
"""
import importlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs" / "reports" / "MCP_TOOL_EXPORT.md"
TMP = ROOT / "_runtime_cache" / "verify" / "_mcp_manifest_freshness.md"

if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))


def test_manifest_report_is_fresh_and_deterministic():
    assert REPORT.is_file(), (
        f"{REPORT.relative_to(ROOT).as_posix()} 不存在：先跑 "
        "python scripts/export_mcp_manifest.py")
    mod = importlib.import_module("export_mcp_manifest")

    first = mod.render_markdown(mod.build_manifest())
    second = mod.render_markdown(mod.build_manifest())
    assert first == second, "生成器自己两次运行就不一致 => 不可入库（会 flaky）"

    committed = REPORT.read_text(encoding="utf-8", errors="replace")
    if committed != first:
        TMP.parent.mkdir(parents=True, exist_ok=True)
        TMP.write_text(first, encoding="utf-8", newline="\n")
        a, b = committed.splitlines(), first.splitlines()
        shown = []
        for i in range(max(len(a), len(b))):
            xa = a[i] if i < len(a) else "<无此行>"
            xb = b[i] if i < len(b) else "<无此行>"
            if xa != xb:
                shown.append(f"  L{i + 1} 入库: {xa[:110]}\n  L{i + 1} 现生: {xb[:110]}")
                if len(shown) >= 5:
                    break
        raise AssertionError(
            "docs/reports/MCP_TOOL_EXPORT.md 已过期（生成器改过但没重跑）。\n"
            f"  入库 {len(a)} 行 vs 现生 {len(b)} 行\n" + "\n".join(shown))


def test_manifest_json_matches_the_markdown_source():
    """JSON 版必须是同一份 manifest 的序列化（不许两份产物各说各话）。"""
    import json
    jp = ROOT / "docs" / "reports" / "MCP_TOOL_EXPORT.json"
    assert jp.is_file(), "缺 JSON 版清单（外部 agent 直接 load 的那份）"
    data = json.loads(jp.read_text(encoding="utf-8"))
    mod = importlib.import_module("export_mcp_manifest")
    live = mod.build_manifest()
    assert data["summary"] == live["summary"], (
        "JSON 清单的 summary 与当前源码不一致 => JSON 已过期")
    assert [t["name"] for t in data["tools"]] == [t["name"] for t in live["tools"]]
    for declared, live_tool in zip(data["tools"], live["tools"]):
        assert declared["classification"] == live_tool["classification"], (
            f"{declared['name']} 的分类已变但 JSON 没重生成")
