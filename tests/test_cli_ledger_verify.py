# -*- coding: utf-8 -*-
"""tests/test_cli_ledger_verify.py —— `vulnclaw ledger` 子命令契约测试（2026-10-20 新增）。

背景：`core/policy_ledger.py` 有 4 个生产写口（danger_guard / http_client ×3 /
mcp_server），但**零个生产读/验口** —— verify_ledger / read_decisions / ledger_stats
只被测试调用。台账只写不验，一个没人核验的 hash 链审计价值≈0。本文件把「验」接到
CLI 后的对外契约钉死，重点是退出码：

  rc=0  一致（含「从未出账」的真空一致）
  rc=1  台账存在但校验失败（被改 / 断链）—— fail-closed 门禁语义
  rc=2  参数错误

测试全部用临时目录里的真实台账（走 record_decision 真实写入 + verify_ledger
真实校验），不 mock 台账库，因此同时是 policy_ledger 链逻辑的回归网。
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
# Windows 下 scan.py 是 .py 文本，不能直接 CreateProcess（WinError 193），
# 必须由解释器启动；sys.executable 就是跑本测试的那个 venv 解释器。
LAUNCHER = [sys.executable, str(REPO_ROOT / "scan.py")]


def _write_ledger(path: Path, n: int = 3) -> int:
    """用真实写口灌 n 条判定，返回条数。record_decision 从不抛异常。"""
    from vulnclaw.core.policy_ledger import record_decision

    kinds = ("scope", "egress", "ssrf", "danger")
    written = 0
    for i in range(n):
        rec = record_decision(
            kind=kinds[i % len(kinds)],
            subject="ledger-cli-fixture-{}".format(i),
            verdict="deny" if i % 2 else "allow",
            reason="cli_ledger_verify_test",
            mode="test",
            path=path,
        )
        if rec:
            written += 1
    return written


def _run_cli(argv: list[str]) -> tuple[int, dict, str]:
    """真跑子进程 CLI。返回 (rc, stdout JSON, stderr)。"""
    env = {
        "PATH": __import__("os").environ.get("PATH", ""),
        "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", ""),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
    }
    proc = subprocess.run(
        [*LAUNCHER, *argv],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=300,
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    payload: dict = {}
    out = proc.stdout or ""
    try:
        payload = json.loads(out)
    except (ValueError, TypeError):
        payload = {}
    return proc.returncode, payload, (proc.stderr or "")


def _call_direct(argv: list[str]) -> tuple[int, str, str]:
    """进程内调用 _run_ledger（避免每次起子进程），返回 (rc, stdout, stderr)。"""
    sys.path.insert(0, str(REPO_ROOT / "src"))
    from vulnclaw.cli import _run_ledger

    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = _run_ledger(_FakeArgs(argv))
    return rc, out.getvalue(), err.getvalue()


class _FakeArgs:
    """最小 argparse 替身：按 `--k v` / `--flag` 解析，模拟 ledger 子命令命名空间。"""

    def __init__(self, argv: list[str]) -> None:
        self.ledger_command = ""
        self.path = ""
        self.limit = 50
        self.require_existing = False
        rest = list(argv)
        if rest and not rest[0].startswith("-"):
            self.ledger_command = rest.pop(0)
        while rest:
            tok = rest.pop(0)
            if tok in ("--require-existing", "--strict"):
                self.require_existing = True
            elif tok in ("--path", "--limit"):
                setattr(self, tok[2:], rest.pop(0))


# -----------------------------------------------------------------------------
# 1) 一致台账 ⇒ rc=0
# -----------------------------------------------------------------------------
def test_verify_consistent_ledger_returns_zero(tmp_path):
    p = tmp_path / "policy_ledger.jsonl"
    assert _write_ledger(p, 3) == 3

    rc, payload, _err = _run_cli(["ledger", "verify", "--path", str(p)])

    assert rc == 0, "一致台账必须 rc=0"
    assert payload.get("ok") is True
    assert payload.get("exists") is True
    assert payload.get("never_written") is False
    assert payload.get("rows") == 3


# -----------------------------------------------------------------------------
# 2) 被篡改台账 ⇒ rc=1（fail-closed 门禁的核心理由）
# -----------------------------------------------------------------------------
def test_verify_tampered_ledger_returns_one(tmp_path):
    p = tmp_path / "policy_ledger.jsonl"
    assert _write_ledger(p, 3) == 3

    # 就地改 verdict 字段而不动 hash ⇒ 逐行哈希失配
    text = p.read_text(encoding="utf-8")
    tampered = text.replace('"verdict": "allow"', '"verdict": "DENY"', 1)
    assert tampered != text, "fixture 前提失败：没找到可篡改的 allow 记录"
    p.write_text(tampered, encoding="utf-8")

    rc, payload, err = _run_cli(["ledger", "verify", "--path", str(p)])

    assert rc == 1, "被篡改的台账必须 rc=1（可被 CI 分支）"
    assert payload.get("ok") is False
    assert payload.get("reason")
    assert "策略台账校验失败" in err


# -----------------------------------------------------------------------------
# 3) 台账不存在：真空一致 rc=0；--require-existing 时 rc=1
# -----------------------------------------------------------------------------
def test_verify_missing_ledger_is_vacuous_truth(tmp_path):
    p = tmp_path / "never_written.jsonl"

    rc, payload, err = _run_cli(["ledger", "verify", "--path", str(p)])

    assert rc == 0, "从不出账不是篡改，按真空一致通过"
    assert payload.get("ok") is False, "库层如实返回 ok=False（台账不存在）"
    assert payload.get("exists") is False
    assert payload.get("never_written") is True
    assert "未出账" in err


def test_verify_missing_ledger_with_require_existing_fails(tmp_path):
    p = tmp_path / "never_written.jsonl"

    rc, payload, _err = _run_cli(
        ["ledger", "verify", "--require-existing", "--path", str(p)])

    assert rc == 1, "--require-existing 下缺失即失败"
    assert payload.get("never_written") is True


# -----------------------------------------------------------------------------
# 4) show：--limit 与 --path 透传
# -----------------------------------------------------------------------------
def test_show_honors_limit_and_path(tmp_path):
    p = tmp_path / "policy_ledger.jsonl"
    assert _write_ledger(p, 5) == 5

    rc, payload, _err = _run_cli(["ledger", "show", "--limit", "2", "--path", str(p)])
    assert rc == 0
    assert payload.get("limit") == 2
    assert payload.get("count") == 2, "--limit 未被透传到 read_decisions"
    assert len(payload.get("decisions") or []) == 2

    rc2, payload2, _e2 = _run_cli(["ledger", "show", "--path", str(p)])
    assert rc2 == 0
    assert payload2.get("count") == 5, "缺省 limit 应为 50（全部 5 条）"


def test_show_rejects_non_positive_limit(tmp_path):
    p = tmp_path / "policy_ledger.jsonl"
    _write_ledger(p, 1)

    rc, _payload, err = _call_direct(["show", "--path", str(p), "--limit", "0"])
    assert rc == 2, "非法 --limit 属参数错误"
    assert "--limit" in err


# -----------------------------------------------------------------------------
# 5) stats：--path 透传 + 概况字段
# -----------------------------------------------------------------------------
def test_stats_passes_path_through(tmp_path):
    p = tmp_path / "policy_ledger.jsonl"
    assert _write_ledger(p, 4) == 4

    rc, payload, _err = _run_cli(["ledger", "stats", "--path", str(p)])
    assert rc == 0
    assert payload.get("rows") == 4
    assert Path(payload.get("path", "")).name == "policy_ledger.jsonl"
    assert str(p) in str(payload.get("path", ""))
    assert payload.get("exists") is True


# -----------------------------------------------------------------------------
# 6) 默认动作：裸 `ledger` / `ledger verify` 等价
# -----------------------------------------------------------------------------
def test_bare_ledger_defaults_to_verify(tmp_path):
    """裸 `ledger` 必须落到 verify，而不是死在 argparse（rc=2）。

    注意：--path 挂在各动作子解析器上（与 tools/disclosure 同构），所以
    `ledger --path X` 缺动作时 argparse 仍会报 unrecognized arguments；
    这里验证的是**裸 `ledger`（无任何参数）默认动作 = verify**：判据是
    stdout 是 verify 的 JSON（含 ok/never_written 字段）且 stderr 不含 argparse 用法错。
    """
    p = tmp_path / "policy_ledger.jsonl"
    assert _write_ledger(p, 2) == 2

    rc_explicit, p_explicit, _e = _run_cli(["ledger", "verify", "--path", str(p)])
    assert rc_explicit == 0 and p_explicit.get("rows") == 2

    rc_bare, p_bare, err_bare = _run_cli(["ledger"])
    assert "unrecognized arguments" not in err_bare, (
        "裸 ledger 掉进了 argparse 而非默认 verify:\n" + err_bare)
    assert "ok" in p_bare and "never_written" in p_bare, (
        "裸 ledger 未执行 verify，stdout={}".format(p_bare))
    assert rc_bare in (0, 1), "verify 的 rc 只能是 0/1，实际={}".format(rc_bare)


def test_in_process_default_action_is_verify(tmp_path):
    """进程内直调：ledger_command 缺省时 _run_ledger 走 verify 分支。"""
    p = tmp_path / "policy_ledger.jsonl"
    assert _write_ledger(p, 2) == 2

    rc, out, _err = _call_direct(["--path", str(p)])
    assert rc == 0
    payload = json.loads(out)
    assert payload.get("ok") is True and payload.get("rows") == 2


def test_unknown_ledger_action_returns_two():
    rc, _payload, err = _call_direct(["nosuchaction"])
    assert rc == 2
    assert "未知的 ledger 动作" in err


# -----------------------------------------------------------------------------
# 7) 门禁可组合：坏台账 + --require-existing 仍是 rc=1（不掩盖篡改）
# -----------------------------------------------------------------------------
def test_tampered_with_require_existing_still_one(tmp_path):
    p = tmp_path / "policy_ledger.jsonl"
    _write_ledger(p, 2)
    text = p.read_text(encoding="utf-8")
    p.write_text(text.replace('"verdict": "allow"', '"verdict": "DENY"', 1),
                 encoding="utf-8")

    rc, payload, _err = _run_cli(
        ["ledger", "verify", "--require-existing", "--path", str(p)])
    assert rc == 1
    assert payload.get("ok") is False

