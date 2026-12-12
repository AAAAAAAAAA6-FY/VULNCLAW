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

import json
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
        subprocess.run(["git", "init", "-q"], cwd=d, check=False, capture_output=True, stdin=subprocess.DEVNULL)  # WinError 6
        before = len(sa.git_failures())
        out = sa._git_run(d, "diff", "--name-only")
        assert isinstance(out, str)
        assert len(sa.git_failures()) == before, "成功的空输出被误记成失败"


def test_failure_and_empty_are_distinguishable():
    """核心：失败 与 空输出 必须可区分（这是整个修复的意义）。"""
    with _isolated_dir() as d:
        subprocess.run(["git", "init", "-q"], cwd=d, check=False, capture_output=True, stdin=subprocess.DEVNULL)  # WinError 6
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


# ============================================================
# 结果层显式化（2026-10-25 P2-8 追加）
# ------------------------------------------------------------
# 为什么要追加这一组：前 5 条守的是「_git_run 抛异常 + 留痕」这一层。
# 但**调用方拿到的东西**才是最终判据 —— 如果 git 失败只躺在进程级列表里，
# 而 `run_static_audit()` 返回的结果里依然是 `findings_count=0`、无任何失败标记，
# 那么「git 失败」与「审计没发现问题」在**报告里仍然逐字相同** ——
# 病灶（CT-4 家族）只是被挪了位置，没被闭合。
#
# 这一组钉住：git 失败必须出现在
#   ① result["git_failed"]   —— 布尔判定；
#   ② result["git_failures"] —— 结构化明细（returncode + stderr + phase）；
#   ③ result["git_status"]   —— 三态（ok / failed / not_attempted）；
#   ④ 账本里一行 status="failed" 的 git 事件。
# ============================================================


def _mkrepo(tmp_path):
    """造一个含一个源码文件的目录（不是 git 仓库）。"""
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    return root


def _isolate_metrics(tmp_path, monkeypatch):
    """把静态审计的缓存/台账目录隔离到 tmp_path（避免污染真实 _runtime_cache）。

    刻意做成**普通函数**而不是 pytest fixture：
    本组的用例需要在**同一进程内连续跑两轮**（跨轮串味那条），
    fixture 的隔离语义与「进程级 _GIT_FAILURES」正好冲突 ——
    改成普通函数后，隔离动作显式可见，调用顺序由用例自己掌控。
    """
    monkeypatch.setattr(sa, "_METRICS_DIR", str(tmp_path / "metrics"))


def test_git_failure_surfaces_in_result_as_failed(tmp_path, monkeypatch):
    """git 失败 ⇒ 结果里必须有**显式失败**标记，不能是「空成功」。

    ⚠️ RED 对照：改动前 result 里**没有** git_failed / git_failures / git_status
    任何字段 ⇒ git 失败与「审计没发现问题」在结果里逐字相同（findings_count=0）。
    """
    _isolate_metrics(tmp_path, monkeypatch)
    root = _mkrepo(tmp_path)

    def _fail_git(repo_path, *args):
        raise sa.GitCommandError(
            "git boom", cmd=["git"] + list(args), returncode=128,
            stderr="fatal: not a git repository", repo_path=repo_path)

    monkeypatch.setattr(sa, "_git_run", _fail_git)
    monkeypatch.setattr(sa, "_GIT_FAILURES", [])

    cfg = sa.StaticAuditConfig(diff_only=True, symbol_trim=False,
                               fingerprint_cache=False)
    res = sa.run_static_audit(str(root), cfg, out_json=str(tmp_path / "r.json"))

    assert res["git_failed"] is True, (
        "git 全部失败，结果却没标记 git_failed=True —— "
        "「git 失败」与「审计没发现问题」在结果里无法区分")
    assert res["git_status"] == "failed", (
        f"git_status 应为 failed，实际 {res['git_status']!r}")
    assert res["git_failures"], "git 失败明细为空 —— 失败必须可诊断"
    rec = res["git_failures"][0]
    assert rec["returncode"] == 128, f"失败记录缺 returncode: {rec}"
    assert "fatal" in rec["stderr"], f"失败记录缺 stderr: {rec}"
    assert rec["phase"], f"失败记录缺 phase（不知哪一步失败）: {rec}"


def test_git_success_empty_is_not_marked_failed(tmp_path, monkeypatch):
    """git 成功但无变更 ⇒ **不得**被标成失败（反向口径）。

    这条与上一条成对：**失败与「成功但空」必须分得开**。
    只钉「失败要显式」而不钉「成功别误报」，会逼出另一个缺陷：
    把所有 git 空结果都当成失败 ⇒ 满屏假告警 ⇒ 告警被忽略 ⇒ 回到原病灶。
    """
    _isolate_metrics(tmp_path, monkeypatch)
    root = _mkrepo(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=str(root), check=False,
                       stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
                   capture_output=True)

    monkeypatch.setattr(sa, "_GIT_FAILURES", [])

    cfg = sa.StaticAuditConfig(diff_only=True, symbol_trim=False,
                               fingerprint_cache=False)
    res = sa.run_static_audit(str(root), cfg, out_json=str(tmp_path / "r.json"))

    assert res["git_failed"] is False, (
        "git 成功却被标成失败 —— 假告警会把真告警淹掉")
    assert res["git_status"] == "ok", (
        f"git 成功时 git_status 应为 ok，实际 {res['git_status']!r}")
    assert res["git_failures"] == [], "git 成功却留下了失败明细"


def test_git_not_attempted_is_distinguishable(tmp_path, monkeypatch):
    """压根没调用 git ⇒ git_status="not_attempted"（不是 ok，也不是 failed）。

    「没问 git」与「问了 git 且失败」必须分开：前者是配置选择（diff_only=False），
    后者是执行失败。混同 ⇒ 调用方无法区分「我主动没跑」与「跑了但炸了」。
    """
    _isolate_metrics(tmp_path, monkeypatch)
    root = _mkrepo(tmp_path)

    monkeypatch.setattr(sa, "_GIT_FAILURES", [])

    cfg = sa.StaticAuditConfig(diff_only=False, symbol_trim=False,
                               fingerprint_cache=False)
    res = sa.run_static_audit(str(root), cfg, out_json=str(tmp_path / "r.json"))

    assert res["git_status"] == "not_attempted", (
        f"未调用 git 时 git_status 应为 not_attempted，实际 {res['git_status']!r}")
    assert res["git_failed"] is False


def test_git_failure_recorded_in_ledger(tmp_path, monkeypatch):
    """git 失败必须在**账本**里留一行 status="failed"（不只是进程级列表）。

    账本是给下游/报告消费的机器事实；只在进程级列表里 ⇒ 审计产物落盘后
    这条失败**就消失了** ⇒ 报告读者看到的是「没发现问题」。
    """
    _isolate_metrics(tmp_path, monkeypatch)
    root = _mkrepo(tmp_path)

    def _fail_git(repo_path, *args):
        raise sa.GitCommandError(
            "git boom", cmd=["git"] + list(args), returncode=128,
            stderr="fatal: not a git repository", repo_path=repo_path)

    monkeypatch.setattr(sa, "_git_run", _fail_git)
    monkeypatch.setattr(sa, "_GIT_FAILURES", [])

    cfg = sa.StaticAuditConfig(diff_only=True, symbol_trim=False,
                               fingerprint_cache=False)
    res = sa.run_static_audit(str(root), cfg, out_json=str(tmp_path / "r.json"))

    ledger = json.load(open(res["ledger_path"], encoding="utf-8"))
    git_rows = [r for r in ledger["rows"] if r["engine"] == "git"]
    assert git_rows, "账本里没有 git 失败行 —— 落盘产物里这条失败消失了"
    assert all(r["status"] == "failed" for r in git_rows), git_rows
    assert any("128" in (r["reason"] or "") for r in git_rows), (
        f"账本里的 git 失败原因没带 returncode: {git_rows}")


def test_git_failures_do_not_leak_across_rounds(tmp_path, monkeypatch):
    """进程级列表**跨轮不串味**（上一轮的失败不算到这一轮头上）。

    为什么要这条：_GIT_FAILURES 是进程级列表，长驻进程里会跨轮累积。
    若直接取全量，第二轮的报告里会带着**第一轮**的失败 ——
    那不是「更保守」，而是**另一条错误数据**（报告与本轮无关）。
    """
    _isolate_metrics(tmp_path, monkeypatch)

    def _fail_git(repo_path, *args):
        raise sa.GitCommandError(
            "git boom", cmd=["git"] + list(args), returncode=128,
            stderr="fatal: not a git repository", repo_path=repo_path)

    monkeypatch.setattr(sa, "_GIT_FAILURES", [])

    cfg = sa.StaticAuditConfig(diff_only=True, symbol_trim=False,
                               fingerprint_cache=False)

    root1 = _mkrepo(tmp_path / "r1")
    monkeypatch.setattr(sa, "_git_run", _fail_git)
    res1 = sa.run_static_audit(str(root1), cfg, out_json=str(tmp_path / "r1.json"))
    n1 = len(res1["git_failures"])
    assert n1 > 0, "第一轮没有记录到 git 失败"

    # 第二轮：**git 正常**（不失败）—— 上一轮的失败不得污染它
    root2 = _mkrepo(tmp_path / "r2")
    subprocess.run(["git", "init", "-q"], cwd=str(root2), check=False,
                       stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
                   capture_output=True)
    monkeypatch.undo()  # 恢复真实的 _git_run
    monkeypatch.setattr(sa, "_GIT_FAILURES", sa._GIT_FAILURES)
    res2 = sa.run_static_audit(str(root2), cfg, out_json=str(tmp_path / "r2.json"))
    assert res2["git_failed"] is False, (
        f"第二轮 git 正常，却带上了上一轮的失败（{res2['git_failures']}）"
        " ⇒ 跨轮串味")
    assert res2["git_failures"] == [], (
        f"第二轮失败明细非空（{res2['git_failures']}）⇒ 跨轮串味")
