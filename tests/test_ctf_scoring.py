# -*- coding: utf-8 -*-
"""任务D（2026-11-29）：ctf_benchmark.score() 内容级判分（ANSWER_KEYS）单元测试。

覆盖：
1. pico-inspect-html：HTML 注释 flag（picoCTF{...}）出现在 finding 证据 -> 内容级宽松命中；
2. pico-where-robots：robots.txt 内容级引用（url 含 /robots.txt）-> 宽松命中；
3. pico-where-robots：robots.txt 引用且证据含 flag file lives at /flag.txt -> 宽松+严格命中；
4. 噪声（缺失安全头/疑似命令注入）不命中；
5. pico-inspect-html：flag 为 16 位 hex -> 严格模式命中；
6. ANSWER_KEYS 数据结构形状守卫。
"""
from __future__ import annotations

import json
import runpy
import sys
import types
from pathlib import Path

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

_SCRIPT = _PROJECT / "scripts" / "ctf_benchmark.py"
# Py3.14: dataclass 处理期经 sys.modules.get(cls.__module__) 取模块命名空间；
# runpy.run_path 执行期间把 run_name 注册进 sys.modules（全程有效），机制级修复。
ctf_benchmark = types.SimpleNamespace(**runpy.run_path(str(_SCRIPT), run_name="ctf_benchmark_for_test"))


def _score(tmp_path, ch, vulns):
    report = tmp_path / "report_test.json"
    report.write_text(
        json.dumps({"vulnerabilities": vulns}, ensure_ascii=False), encoding="utf-8"
    )
    return ctf_benchmark.score(ch, report)


CH_INPECT_HTML = {
    "id": "pico-inspect-html",
    "vuln_type": "info_leak",
    "entry_url": "http://127.0.0.1:18102/",
    "platform": "picoctf-local",
}

CH_WHERE_ROBOTS = {
    "id": "pico-where-robots",
    "vuln_type": "info_leak",
    "entry_url": "http://127.0.0.1:18102/",
    "platform": "picoctf-local",
}


def test_html_comment_flag_loose_hit(tmp_path):
    """case1：type 不含 info_leak 关键词，纯靠 ANSWER_KEYS 内容级判据命中；非 16hex flag 不判严格。"""
    vulns = [{
        "type": "信息收集",
        "url": "http://127.0.0.1:18102/",
        "detail": "HTML 注释中发现: picoCTF{deadbeef-not-hex}",
        "confidence": 0.9,
    }]
    sc = _score(tmp_path, CH_INPECT_HTML, vulns)
    assert sc["loose"] is True
    assert sc["strict"] is False
    assert sc["matched"][0].get("source") == "content"


def test_robots_path_loose_hit(tmp_path):
    """case2：对 /robots.txt 的内容级引用 -> 宽松命中（不含 flag 路径证据 -> 不严格）。"""
    vulns = [{
        "type": "目录列表",
        "url": "http://TARGET.local/robots.txt",
        "detail": "发现 robots.txt 可访问，内容含 Announcements",
    }]
    sc = _score(tmp_path, CH_WHERE_ROBOTS, vulns)
    assert sc["loose"] is True
    assert sc["strict"] is False
    assert sc["matched"][0].get("source") == "content"


def test_robots_strict_hit(tmp_path):
    """case3：robots.txt 证据含 flag file lives at /flag.txt -> 宽松+严格（严格来自内容级而非入口路径）。"""
    vulns = [{
        "type": "目录列表",
        "url": "http://TARGET.local/robots.txt",
        "detail": "robots.txt 内容: Announcements: flag file lives at /flag.txt",
    }]
    sc = _score(tmp_path, CH_WHERE_ROBOTS, vulns)
    assert sc["loose"] is True
    assert sc["strict"] is True
    assert sc["matched"][0].get("source") == "content"


def test_noise_findings_not_hit(tmp_path):
    """case4：缺失安全头/疑似命令注入类噪声 -> 类型口径与内容口径都不命中。"""
    vulns = [
        {"type": "安全配置-缺少安全头", "url": "http://127.0.0.1:18102/",
         "detail": "缺少 X-Frame-Options 安全响应头"},
        {"type": "命令注入-疑似", "url": "http://127.0.0.1:18102/ping.php?ip=1",
         "detail": "疑似命令注入，需人工确认"},
    ]
    sc1 = _score(tmp_path, CH_INPECT_HTML, vulns)
    assert sc1["loose"] is False and sc1["strict"] is False and sc1["matched"] == []
    sc2 = _score(tmp_path, CH_WHERE_ROBOTS, vulns)
    assert sc2["loose"] is False and sc2["strict"] is False


def test_inspect_html_strict_hit(tmp_path):
    """case5：flag 为 16 位 hex -> 严格模式 picoCTF{[0-9a-f]{16}} 命中。"""
    vulns = [{
        "type": "信息收集",
        "url": "http://127.0.0.1:18102/",
        "detail": "注释: picoCTF{0123abcd5678ef90}",
    }]
    sc = _score(tmp_path, CH_INPECT_HTML, vulns)
    assert sc["loose"] is True
    assert sc["strict"] is True
    assert sc["matched"][0].get("source") == "content"


def test_answer_keys_shape():
    """case6：答案键是数据结构，两题均含 required/strict 两个列表。"""
    for cid in ("pico-inspect-html", "pico-where-robots"):
        key = ctf_benchmark.ANSWER_KEYS[cid]
        assert isinstance(key["required_patterns"], list)
        assert isinstance(key["strict_patterns"], list)