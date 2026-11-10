# -*- coding: utf-8 -*-
"""探针解码与判定契约守卫（2026-11-09 工具异常战场收口）。

钉住 scripts/tool_governance_audit.py 探针的三层修复，防回归：
1. bytes 模式（禁 text=True 回归 —— cp936 readerthread 丢输出事故）；
2. 多视图解码判定（utf-8 严格 ∪ GBK 严格 ∪ 双 replace，bat 混合流任一视图命中即 UNEXECUTABLE）；
3. 顶格行判定（帮助文本缩进行不命中 BAD_MARKERS）；
4. DENIED 状态（显式禁用 ≠ MISSING）。
"""
import re
import sys
import types
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import tool_governance_audit as tga  # noqa: E402


def test_probe_tools_uses_bytes_mode_not_text_true():
    """守卫①：_probe_tools 的 subprocess.run 必须是 bytes 模式（无 text=True）。
    事故：text=True 用 locale(cp936) 起 readerthread，Go 工具混合字节 ⇒
    UnicodeDecodeError ⇒ 缓冲整丢 ⇒ 正常工具误判 UNEXECUTABLE。
    """
    src = (SCRIPTS / "tool_governance_audit.py").read_text(encoding="utf-8")
    probe_body = src[src.index("def _probe_tools") : src.index("def main()")]
    # 只检查可执行行（剔除 # 注释行）——注释里描述 text=True 事故历史是合法的
    code_lines = [ln for ln in probe_body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    code_only = "\n".join(code_lines)
    assert "text=True" not in code_only, "探针禁回 text=True（readerthread 丢输出事故）"
    assert "capture_output=True" in code_only


def test_decode_probe_blob_returns_all_views_for_mixed_bytes():
    """守卫②：bat 混合流（GBK 报错 + UTF-8 注释）必须产出 GBK replace 视图，
    否则中文错误特征（不是内部或外部命令）永远匹配不上。
    """
    raw = "rem 中文注释".encode("utf-8") + "'java'".encode("gbk") + " 不是内部或外部命令".encode("gbk")
    views = tga._decode_probe_blob(raw)
    assert len(views) >= 2, "混合流必须至少两个视图（utf-8 replace + gbk replace）"
    assert any("不是内部或外部命令" in v for v in views), "GBK 视图必须解出中文错误特征"


def test_classify_probe_gbk_cmd_error_is_unexecutable():
    """守卫③：cmd/bat 的 GBK 错误输出判 UNEXECUTABLE（ysoserial/zap 事故）。
    旧口径 utf-8 replace 把 GBK 中文解成 \ufffd ⇒ BAD_MARKERS 匹配不上 ⇒
    真不可用的工具被误判 EXECUTABLE（假阳性，比假阴性更糟）。
    """
    raw = ("'java' 不是内部或外部命令，也不是可运行的程序\r\n或批处理文件。").encode("gbk")
    assert tga._classify_probe(raw) == "UNEXECUTABLE"


def test_classify_probe_top_level_lines_only_for_bad_markers():
    """守卫②：帮助文本缩进行不命中 BAD_MARKERS（mitmdump -h 事故）。
    argparse 帮助行 "If no such file exists, it will be created on startup"
    含 "no such file" ⇒ 可正常运行的工具被误判 UNEXECUTABLE。
    """
    blob = "usage: mitmdump [options]\n    If no such file exists, it will be created on startup"
    assert tga._classify_probe(blob) == "EXECUTABLE"
    # 顶格行命中仍判 UNEXECUTABLE（Traceback 首行顶格天然成立）
    assert tga._classify_probe("Traceback (most recent call last):\n  ...") == "UNEXECUTABLE"


def test_classify_probe_empty_output_is_unexecutable():
    """空输出（blob 全空）仍判 UNEXECUTABLE（原契约保留）。"""
    assert tga._classify_probe("") == "UNEXECUTABLE"
    assert tga._classify_probe("   \n  ") == "UNEXECUTABLE"
    assert tga._classify_probe(b"") == "UNEXECUTABLE"


def test_probe_tools_denied_state_distinct_from_missing(monkeypatch):
    """守卫④：显式禁用（TOOL_DENYLIST）报 DENIED 而非 MISSING。
    实测：.env TOOL_DENYLIST=semgrep ⇒ resolve_tool_path 对 denied 一律 None
    ⇒ 探针误报 MISSING，误导排查（显式禁用不是缺失）。
    """
    # 直接构造最小桩验证 _probe_tools 的 DENIED 分支
    fake_registry = types.ModuleType("vulnclaw.core.tool_registry")
    fake_registry.is_tool_denied = lambda name: name == "semgrep"
    fake_registry.resolve_tool_path = lambda name: (
        None if name == "semgrep" else str(SCRIPTS / "tool_governance_audit.py")
    )
    monkeypatch.setitem(sys.modules, "vulnclaw.core.tool_registry", fake_registry)
    rows = dict((n, s) for n, s, _ in tga._probe_tools(["semgrep"]))
    assert rows["semgrep"] == "DENIED", "显式禁用必须报 DENIED 而非 MISSING"


def test_bad_markers_chinese_cmd_errors_present():
    """中文 Windows cmd 报错特征串必须在 _BAD_MARKERS（2026-10-26 补丁不回退）。"""
    for marker in ("不是内部或外部命令", "也不是可运行的程序", "系统找不到指定的路径"):
        assert marker in tga._BAD_MARKERS

def test_bad_markers_real_subcommand_crash_signatures_present():
    """2026-11-11：真实子命令级崩溃特征必须全小写且进 _BAD_MARKERS。

    ⚠️ _classify_probe 里 m 原样比较、被搜文本已 .lower()
    ⇒ 大小写混合的 marker 永远命中不到（变异验证 friendly）。
    """
    for marker in (
        "ca_certs_iter_on_anchors",
        "semgrep-core exited with",
        "failed to acquire home directory lock",
        "permissionerror",
    ):
        assert marker in tga._BAD_MARKERS
        assert marker == marker.lower(), "marker 必须全小写，否则永不命中"


def test_classify_probe_real_crash_signature_is_unexecutable():
    """值级：顶格崩溃特征 ⇒ UNEXECUTABLE；干净 usage ⇒ EXECUTABLE（阳性对照）。"""
    crash = (
        "Failure: ca_certs_iter_on_anchors: CertOpenSystemStore returned NULL\n"
        "semgrep-core exited with 1!\n"
    )
    assert tga._classify_probe(crash) == "UNEXECUTABLE"
    lock = "Failed to acquire home directory lock.\n"
    assert tga._classify_probe(lock) == "UNEXECUTABLE"
    ok = "usage: zap-cli [options]\n    -cmd   run command\n"
    assert tga._classify_probe(ok) == "EXECUTABLE"
