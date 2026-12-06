# -*- coding: utf-8 -*-
"""族9 守卫: webpage_password 模式 + 根页首扫分支."""
import inspect
import re
import pytest

from src.vulnclaw.engines.input_content_engines import InfoLeakEngine


def test_webpage_password_pattern_exists():
    eng = InfoLeakEngine()
    tx = "<!--The password for natas1 is scfWG6qNEIdzqVyfRwEGXyNUfFZkZeQ7 -->"
    r = eng._extract_sensitive_data(tx)
    assert r.get("webpage_password") == ["scfWG6qNEIdzqVyfRwEGXyNUfFZkZeQ7"]


def test_webpage_password_negative():
    eng = InfoLeakEngine()
    r = eng._extract_sensitive_data("ordinary page, no secrets here at all")
    assert "webpage_password" not in r


def test_scan_rootpage_first_sweep_wired():
    eng = InfoLeakEngine()
    src = inspect.getsource(InfoLeakEngine.scan)
    assert "根页首扫" in src
    assert "_extract_sensitive_data" in src
    assert "webpage_password" in src
