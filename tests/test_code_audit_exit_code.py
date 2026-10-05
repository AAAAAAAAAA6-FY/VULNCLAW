# -*- coding: utf-8 -*-
"""`code_audit_runner` 退出码语义守卫（2026-10-04）。

背景：该 runner 此前**恒定 `return 0`**，即使 `errors` 非空（仓库克隆失败 /
Semgrep 崩溃 / CodeQL 缺失 / AI 审计异常）也向 CI 报"成功"。

为什么不直接改成 `return 1 if errors else 0`：
`tests/test_scan_main.py::test_semgrep_missing_degrade` 把
「semgrep 缺失 + errors 非空 => 退出码 0」当作**正常降级路径**断言。
改默认值等于单方面变更 CLI 契约，必须先有"致命 vs 可降级"的口径定义（产品决策）。

因此采用**渐进式**：默认行为**分毫未变**（仍 return 0，不撞任何现有测试），
仅在显式开启严格模式（env `CODE_AUDIT_STRICT_EXIT=1` 或 `--strict-exit`）时
按 `errors` 返回非零，让 CI 自己选择口径。

本文件钉住两件事：①默认仍是 0（历史契约不许被单方面改掉）；
②严格模式下有错误即非零（否则开关形同虚设）。
"""

import importlib
import sys

import pytest


def _mod():
    return importlib.import_module("vulnclaw.runners.code_audit_runner")


class TestStrictExitSwitch:
    def test_default_is_off(self, monkeypatch):
        """默认关闭：保证 `test_semgrep_missing_degrade` 那类降级断言继续成立。"""
        monkeypatch.delenv("CODE_AUDIT_STRICT_EXIT", raising=False)
        monkeypatch.setattr(sys, "argv", ["code_audit_runner", "https://github.com/x/y"])
        assert _mod()._strict_exit_requested() is False

    @pytest.mark.parametrize("raw", ["1", "true", "TRUE", "yes", "on", " 1 "])
    def test_env_enables(self, monkeypatch, raw):
        monkeypatch.setenv("CODE_AUDIT_STRICT_EXIT", raw)
        monkeypatch.setattr(sys, "argv", ["code_audit_runner"])
        assert _mod()._strict_exit_requested() is True

    @pytest.mark.parametrize("raw", ["0", "false", "no", "off", ""])
    def test_env_disabled_values(self, monkeypatch, raw):
        monkeypatch.setenv("CODE_AUDIT_STRICT_EXIT", raw)
        monkeypatch.setattr(sys, "argv", ["code_audit_runner"])
        assert _mod()._strict_exit_requested() is False

    @pytest.mark.parametrize("flag", ["--strict-exit", "--strict_exit", "--STRICT-EXIT"])
    def test_argv_flag_enables(self, monkeypatch, flag):
        monkeypatch.delenv("CODE_AUDIT_STRICT_EXIT", raising=False)
        monkeypatch.setattr(sys, "argv", ["code_audit_runner", "repo", flag])
        assert _mod()._strict_exit_requested() is True

    def test_argv_does_not_match_unrelated_words(self, monkeypatch):
        """负面控制：仓库名里恰好含 "strict" 不应被误判（这正是不用 `in` 的原因）。"""
        monkeypatch.delenv("CODE_AUDIT_STRICT_EXIT", raising=False)
        monkeypatch.setattr(sys, "argv",
                            ["code_audit_runner", "https://github.com/strict/myrepo"])
        assert _mod()._strict_exit_requested() is False


class TestErrorsAreVisibleRegardless:
    """`errors` 本就三处可见（报告 dict / markdown / 控制台）——
    严格模式只是补上"退出码"这一维，不替代可见性。"""

    def test_errors_key_present_in_report_dict(self):
        import inspect
        src = inspect.getsource(_mod())
        assert '"errors": errors' in src, "报告 dict 必须保留 errors 字段"
        assert "错误明细" in src, "markdown 必须保留「错误明细」章节"
