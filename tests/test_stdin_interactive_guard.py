"""stdin 交互守卫（2026-10-23 r27-stdin）。

根因（R27 实测）：
  用 `pwsh run_in_background` 起 scan.py 时，ConPTY 会让 `sys.stdin.isatty()` 返回 **True**，
  但没有任何进程在写 stdin ⇒ `input("Cookie: ")` 死锁 **3 小时 45 分**
  （`_runtime_cache/tmp/r27_scan.log` 从 02:32:08 直接跳到 06:15:44，中间零行），
  recon 阶段 1500s 预算被凭空耗光，ffuf / nuclei 被取消，整轮 recon 不完整、无法对账。

  ⇒ `isatty()` 在 ConPTY / 伪终端下**不可信**，必须另设判据 + 读取超时。

被测：src/vulnclaw/runners/scan_runner.py 的 `_stdin_is_usable` / `_prompt_line`。
"""

import io
import os
import sys

import pytest

from vulnclaw.runners import scan_runner as sr


def test_noninteractive_env_var_disables_prompt(monkeypatch):
    """显式非交互环境变量优先于 isatty 判定。"""
    monkeypatch.setenv("VULNCLAW_NONINTERACTIVE", "1")
    assert sr._stdin_is_usable() is False


def test_ci_env_var_disables_prompt(monkeypatch):
    monkeypatch.setenv("CI", "true")
    assert sr._stdin_is_usable() is False


def test_redirected_stdin_disables_prompt(monkeypatch):
    """stdin 被重定向成普通文件时不可交互。"""
    monkeypatch.delenv("VULNCLAW_NONINTERACTIVE", raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "stdin", io.StringIO("x"))
    assert sr._stdin_is_usable() is False


def test_closed_stdin_disables_prompt(monkeypatch):
    monkeypatch.delenv("VULNCLAW_NONINTERACTIVE", raising=False)
    monkeypatch.delenv("CI", raising=False)
    class _Closed:
        closed = True
        def isatty(self):
            return True
        def readline(self):
            return ""
    monkeypatch.setattr(sys, "stdin", _Closed())
    assert sr._stdin_is_usable() is False


def test_prompt_line_raises_when_stdin_not_usable(monkeypatch):
    monkeypatch.setenv("VULNCLAW_NONINTERACTIVE", "1")
    with pytest.raises(EOFError):
        sr._prompt_line("Cookie: ", timeout_s=1.0)


def test_prompt_line_times_out_instead_of_hanging(monkeypatch):
    """核心守卫：没人写 stdin 时必须在 timeout 内抛 EOFError，而不是永久阻塞。"""
    monkeypatch.delenv("VULNCLAW_NONINTERACTIVE", raising=False)
    monkeypatch.delenv("CI", raising=False)

    class _SilentTty:
        closed = False
        def isatty(self):
            return True
        def readline(self):
            import time as _t
            _t.sleep(30)
            return "late\n"

    monkeypatch.setattr(sys, "stdin", _SilentTty())
    import time as _time
    t0 = _time.monotonic()
    with pytest.raises(EOFError):
        sr._prompt_line("Cookie: ", timeout_s=0.3)
    elapsed = _time.monotonic() - t0
    assert elapsed < 5.0, f"超时保护失效，实际阻塞 {elapsed:.1f}s"


def test_prompt_line_returns_typed_text(monkeypatch):
    monkeypatch.delenv("VULNCLAW_NONINTERACTIVE", raising=False)
    monkeypatch.delenv("CI", raising=False)

    class _Tty:
        closed = False
        def isatty(self):
            return True
        def readline(self):
            return "a=1; b=2\n"

    monkeypatch.setattr(sys, "stdin", _Tty())
    assert sr._prompt_line("Cookie: ", timeout_s=2.0) == "a=1; b=2"
