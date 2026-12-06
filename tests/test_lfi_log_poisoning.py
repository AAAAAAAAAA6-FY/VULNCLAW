# -*- coding: utf-8 -*-
"""族6 守卫: LFI log poisoning 探针 - {SID} 前缀 / 双写变体 / RCE 判据."""
import ast, sys
from pathlib import Path

SRC = Path("src/vulnclaw/engines/web_file_engines.py")


def test_sid_prefix_replacement():
    """{SID} 替换必须生成 natas25_<sid>（真实日志文件名带应用前缀）."""
    src = SRC.read_text(encoding="utf-8")
    assert 'f"natas25_{_sid}"' in src, "探针未把 {SID} 替换为 natas25_<sid>"


def test_lp_applog_paths_templates():
    """LP_APPLOG_PATHS 覆盖 natas25 绝对路径模板."""
    from src.vulnclaw.engines.web_file_engines import LFIEngine
    tpl = dict(LFIEngine.LP_APPLOG_PATHS)
    assert "/var/www/natas/natas25/logs/{SID}.log" in tpl
    assert "logs/{SID}.log" in tpl


def test_doublewrite_variant():
    """../ 数量 >=3 的 payload 必须生成 ....// 双写变体."""
    from src.vulnclaw.engines.web_file_engines import LFIEngine
    eng = LFIEngine()
    p = "/var/www/natas/natas25/logs/../x/../../y.log"
    variants = eng._lp_payload_variants(p, "test")
    assert any(v[0].startswith("....//") for v in variants), "双写变体缺失"
    assert "....//" * 8 in variants[0][0] or any("....//" * 8 in v[0] for v in variants)


def test_rce_judgement_shape():
    """RCE 判据: sentinel+marker 命中且不含 <?php => Critical cmd_exec finding."""
    from src.vulnclaw.engines.web_file_engines import LFIEngine
    eng = LFIEngine()
    assert eng._LP_EXEC_SENTINEL == "vclawlp-exec-ok"
    src = SRC.read_text(encoding="utf-8")
    assert "文件包含-日志污染RCE" in src
    assert "'cmd_exec': True" in src


def test_no_closure_leak_in_probe():
    """AST 级: 探针方法不得引用 check() 闭包变量(_budget_left 等)."""
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    forbidden = {"_budget_left", "_BUDGET_RESERVE_S", "_confirmed"}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_probe_log_poisoning":
            names = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name):
                    names.add(sub.id)
            assert not (forbidden & names), f"闭包泄漏: {forbidden & names}"
