"""P2-8 git failure explicit propagation -- guard (2026-10-25).

Root cause: _git_run returned None on non-zero exit, and every caller
wrote `or ""` => a git FAILURE was byte-identical to "git succeeded but there
are no changes". Silent, untraceable -- CT-4 "failure degraded to empty" family.

Guard pins:
  1. non-zero exit must RAISE (not return None)
  2. failure must be RECORDED (git_failures()) with returncode + stderr
  3. success with empty output must NOT be recorded as failure
  4. the two must be distinguishable (the whole point)

NOTE on fixtures: `git diff --name-only` inside a non-repo directory can still
succeed (rc=0) because git walks UP to an outer repository. So the reliable
"always fails" command is `git cat-file -p <nonexistent-object>` => rc=128.
"""

import os
import subprocess
import tempfile

import pytest

from vulnclaw.core import static_audit as sa


#: 必然失败的 git 命令（任何目录都失败：对象不存在 => rc=128）
ALWAYS_FAILS = ("cat-file", "-p", "deadbeefdeadbeefdeadbeef")


def _isolated_dir():
    """建一个隔离目录（context manager）。"""
    return tempfile.TemporaryDirectory()


def test_git_failure_raises_not_none():
    """git 失败必须抛异常，不许返回 None（None 会被当成空输出）。"""
    with _isolated_dir() as d:
        try:
            sa._git_run(d, *ALWAYS_FAILS)
        except sa.GitCommandError as exc:
            assert exc.cmd, "异常必须带命令"
            assert exc.returncode is not None
        else:
            pytest.fail("git 失败没有抛异常 —— 又被降级成 None/空了")


def test_failure_is_recorded():
    """失败必须留痕（returncode + stderr + phase）。"""
    with _isolated_dir() as d:
        before = len(sa.git_failures())
        try:
            sa._git_run(d, *ALWAYS_FAILS)
        except sa.GitCommandError:
            pass
        recs = sa.git_failures()
        assert len(recs) > before, "git 失败没有留痕"
        r = recs[-1]
        assert "returncode" in r
        assert "stderr" in r
        assert r["returncode"] is not None


def test_success_empty_is_not_failure():
    """git 成功但输出为空 ⇒ 不许被记成失败。"""
    with _isolated_dir() as d:
        subprocess.run(["git", "init", "-q"], cwd=d, check=False, capture_output=True)
        before = len(sa.git_failures())
        out = sa._git_run(d, "diff", "--name-only")
        assert isinstance(out, str)
        assert len(sa.git_failures()) == before, "成功的空输出被误记成失败"


def test_failure_and_empty_are_distinguishable():
    """核心：失败 与 空输出 必须可区分（这是整个修复的意义）。"""
    with _isolated_dir() as d:
        subprocess.run(["git", "init", "-q"], cwd=d, check=False, capture_output=True)
        empty_out = sa._git_run(d, "diff", "--name-only")
        failed = False
        try:
            sa._git_run(d, *ALWAYS_FAILS)
        except sa.GitCommandError:
            failed = True
        assert failed is True
        assert empty_out == ""


def test_red_git_run_returned_none_on_failure():
    """RED comparison: the old contract (None on failure) must be gone."""
    import inspect
    src = inspect.getsource(sa._git_run)
    assert "raise GitCommandError" in src
    assert "return p.stdout if p.returncode == 0 else None" not in src
