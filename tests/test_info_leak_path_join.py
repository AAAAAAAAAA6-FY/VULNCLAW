# -*- coding: utf-8 -*-
"""R16ao (2026-12-18): InfoLeakEngine 目录列表路径必须挂 origin，且 target 自身路径匹配去尾斜杠。

背景：natas-2（http://natas2.natas.labs.overthewire.org/files/）的目录列表真实存在（正文含
<title>Index of /files</title> 与 Parent Directory），但基准里永远 MISS；实测 InfoLeakEngine
直跑只报 Server 头版本泄露，不报「目录列表」。

两个真缺陷：
  1. 目录类路径用 base_url + path 拼接 ⇒ target 自带路径时拼出
     http://host/files/files/ 这类错误 URL ⇒ 一个目录列表都探不到。
  2. 「target 自身即待检敏感文件」的匹配集合交为空（SENSITIVE_PATHS 里是
     /files/ 带尾斜杠，target 解析出 /files 不带）⇒ 直检分支永远不触发。

注：非目录类路径仍保持 legacy base+path（现有监护测试测试为此语义）。
"""
from __future__ import annotations

import ast
from pathlib import Path

from vulnclaw.engines.input_content_engines import InfoLeakEngine

_ROOT = Path(__file__).resolve().parents[1]
_ENG = _ROOT / "src" / "vulnclaw" / "engines" / "input_content_engines.py"


def _scan_src() -> str:
    """InfoLeakEngine.scan 的源码（ast 定位）。"""
    text = _ENG.read_text(encoding="utf-8")
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "InfoLeakEngine":
            for item in node.body:
                if isinstance(item, ast.AsyncFunctionDef) and item.name == "scan":
                    return ast.get_source_segment(text, item) or ""
    raise AssertionError("InfoLeakEngine.scan 未找到")


def test_self_path_match_ignores_trailing_slash():
    """① target 自身路径匹配必须去尾斜杠。"""
    src = _scan_src()
    assert 'rstrip("/")' in src, "target 自身路径匹配未去尾斜杠"
    assert '_known = {x.rstrip("/") for x in (' in src, (
        "自身路径匹配未对清单做去尾斜杠归一 ⇒ /files 与 /files/ 不交集")


def test_dir_like_paths_join_origin():
    """② 目录类路径必须挂 origin。"""
    src = _scan_src()
    assert "_origin + path" in src, "目录类路径仍不挂 origin"
    assert "_dir_like_path" in src, "必须用目录类路径判定函数区分拼接基准"


def test_dir_listing_detected_for_files_path(monkeypatch):
    """③ 端到端：target=/files/ 且响应含 Index of ⇒ 必须产出「目录列表」 finding。"""
    import asyncio

    async def fake_get(url, session=None, timeout=None, **kw):
        if url.rstrip("/").endswith("/files"):
            return (200, "<html><title>Index of /files</title><h1>Index of /files</h1>", {})
        return (404, "", {})

    monkeypatch.setattr("vulnclaw.engines.input_content_engines.async_get", fake_get)
    out = asyncio.run(InfoLeakEngine().scan("http://h:8090/files/", session=None, max_paths=3))
    types = [str(x.get("type") or "") for x in out]
    assert any("目录列表" in t for t in types), f"未报目录列表：{types}"
