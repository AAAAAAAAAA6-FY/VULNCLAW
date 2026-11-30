# -*- coding: utf-8 -*-
"""tests/test_template_file_granularity.py —— 显式模板路径接受单个文件。

假覆盖第三形态守卫：定向行要接 technologies/ 这类目录外模板时，原来的
os.path.isdir 会把文件路径静默丢弃 ⇒ 加载 0 条、无异常 ⇒ 切片满足但模板
永不加载（与 spring_actuator 同型）。2026-11-20 改为 isdir 或 isfile 都放行。
本测试不真跑 nuclei：验证 cve_nuclei 的显式路径放行口径 + 守卫同款正则。
"""
import ast
import pathlib

SRC = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw"
       / "modules" / "vuln_scanner" / "cve_nuclei.py").read_text(encoding="utf-8")


def test_explicit_template_path_accepts_files():
    """显式路径判定必须 isdir 或 isfile 都放行（不许退回只认目录）。"""
    assert "os.path.isdir(_abs_d) or os.path.isfile(_abs_d)" in SRC, (
        "显式模板路径只认目录 ⇒ 文件路径被静默丢弃 ⇒ 假覆盖（加载 0 条无异常）")


def test_no_silent_drop_for_template_files():
    """静态守卫：文件路径不存在时的 warning 文案必须保留（可见性）。"""
    assert "指定的模板目录不存在" in SRC or "模板路径不存在" in SRC