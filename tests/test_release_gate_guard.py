#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""release_gate.py 守卫测试：解析契约 + 门禁语义（GO/NO-GO/退出码）。

样本全部内嵌（取自真实工件形状），不读真实 _runtime_cache 文件；
run_gate 的临时工件用 tmp_path 造。subprocess 一律带 timeout
（tests/test_hang_risk_guard.py 纪律）。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import release_gate as rg  # noqa: E402

GATE = SCRIPTS / "release_gate.py"
SUBPROC_TIMEOUT = 60  # 秒；守卫纪律：凡 subprocess 必带超时


# ---------------------------------------------------------- 内嵌真实样本
# j_full_v33.log 真实形状：UTF-16-LE（此处已解码为 str），无 EXIT 行、
# 无 "N passed" 汇总行，尾部 warnings summary。
JFULL_SAMPLE = (
    "============================= test session starts ==============================\n"
    "platform win32 -- Python 3.14.0, pytest-8.4.2, pluggy-1.6.0\n"
    "rootdir: C:\\Users\\39624\\Desktop\\pentest_platform\n"
    "collected 1837 items\n"
    "\n"
    "tests/test_core_imports.py ..............................                   [ 1%]\n"
    "\n"
    "======== warnings summary ========\n"
    "src/vulnclaw/core/config.py:120\n"
    "  PydanticDeprecatedSince20: Supporting extra attributes is deprecated.\n"
    "\n"
    "======== 1836 passed is NOT printed in this format (v33 has no summary line) ========\n"
)

JFULL_WITH_EXIT_OK = JFULL_SAMPLE + "EXIT=0\n"
JFULL_WITH_EXIT_BAD = JFULL_SAMPLE + "EXIT=1\n"
JFULL_WITH_FAILED = JFULL_SAMPLE.replace(
    "======== warnings summary",
    "FAILED tests/test_x.py::test_y - assert 1 == 2\n\n======== warnings summary",
)
JFULL_WITH_ERROR = JFULL_SAMPLE.replace(
    "======== warnings summary",
    "ERROR tests/test_x.py - ImportError: no module\n\n======== warnings summary",
)

# 与 scripts/release_gate.py 同步的达标线：**直接引用生产常量**，
# 不在本文件里另抄一份数字——另抄就会漂移（2026-11-05 就是本文件写着
# 368/25/189/1 而生产已是 391/0/186/6，守卫整片变红）。
# 单一事实源：release_gate.BENCH_TP / BENCH_FP / BENCH_FN_MAX / BENCH_TN /
# release_gate.DEFAULT_MIN_CASES。
DECLARED_TP = rg.BENCH_TP
DECLARED_FP = rg.BENCH_FP
DECLARED_FN_MAX = rg.BENCH_FN_MAX
DECLARED_TN = rg.BENCH_TN
DECLARED_MIN_CASES = rg.DEFAULT_MIN_CASES
# SKIP 不是门禁达标项（parse_bench 不校验它），仅用于造样本时求和自洽。
DECLARED_SKIP = 6

# bench 真实形状（解码后）：引擎行 + 合计行；列序以 bench_v32.log:7211 表头
# 「引擎 TP FN FP TN SKIP 检出率 误报率」为准。此处给 2+1 的最小等价样本，
# 求和等于真实 declared 值（由生产常量生成，见上方 DECLARED_*）。
# 真实日志里「合计」是 GBK 字节混排，解码后首字符可能带 \ufeff 或非 ASCII ——
# 解析器按「名字含非 ASCII ⇒ declared」判定。
# 2026-11-05（oracle 适配层收官）：declared 由 [368,25,0,189,1] 改为
# [391,0,0,186,6]——11 组 oracle_covered 引擎接入 fixture 链路后 FN 25→0、
# FP 9→0、TN 189→186、SKIP 1→6。样本改为**按生产常量生成**，避免再次漂移。
def _bench_sample_text() -> str:
    """按生产 declared 常量生成 2 引擎 + 1 合计行的真实形状样本。"""
    tp, fp, tn = DECLARED_TP, DECLARED_FP, DECLARED_TN
    skip = DECLARED_SKIP
    half_tp, half_tn = tp // 2, tn // 2
    e1 = (half_tp, 0, fp, half_tn, skip)
    e2 = (tp - half_tp, 0, fp - fp, tn - half_tn, skip - skip)
    row = "{name:<12}{tp:>8}{fn:>8}{fp:>8}{tn:>8}{xo:>8}   99.50%   0.00%"
    lines = [
        row.format(name="nmap", tp=e1[0], fn=e1[1], fp=e1[2], tn=e1[3], xo=e1[4]),
        row.format(name="rustscan", tp=e2[0], fn=e2[1], fp=e2[2], tn=e2[3], xo=e2[4]),
    ]
    total = row.format(name="\u5408\u8ba1", tp=tp, fn=0, fp=fp, tn=tn, xo=skip)
    return "\n".join(lines) + "\n" + total + "\n"


BENCH_SAMPLE = _bench_sample_text()


def bench_text(tp: int, fn: int, fp: int, tn: int, other: int) -> tuple[str, str]:
    """返回 (全文, 合计行)，保证求和==declared。

    参数语义与列序一致（bench 表头）：TP, FN, FP, TN, SKIP。
    """
    e1 = (tp // 2, fn // 2, fp // 2, tn // 2, other)
    e2 = (tp - e1[0], fn - e1[1], fp - e1[2], tn - e1[3], other - e1[4])
    row = "{name:<12}{tp:>8}{fn:>8}{fp:>8}{tn:>8}{xo:>8}   93.30%   98.00%"
    lines = [
        row.format(name="nmap", tp=e1[0], fn=e1[1], fp=e1[2], tn=e1[3], xo=e1[4]),
        row.format(name="rustscan", tp=e2[0], fn=e2[1], fp=e2[2], tn=e2[3], xo=e2[4]),
    ]
    total = row.format(
        name="\u5408\u8ba1", tp=tp, fn=fn, fp=fp, tn=tn, xo=other)
    return "\n".join(lines) + "\n" + total + "\n", total


NEG_SRC_OK = "MIN_CASES = 48\n"
NEG_SRC_41 = "MIN_CASES = 41\n"
NEG_SRC_WITH_COMMENT = "MIN_CASES = 42  # \u8d1f\u5411\u5bf9\u7167\u6848\u4f8b\u95e8\u69db\n"


# ---------------------------------------------------------- ① j_full 解析
class TestParseJfull:
    def test_no_exit_zero_failed_passes(self):
        d = rg.parse_jfull(JFULL_SAMPLE)
        assert d["ok"] is True
        assert "zero FAILED/ERROR" in d["basis"]
        assert d["failed_count"] == 0 and d["error_count"] == 0

    def test_exit_zero_passes(self):
        assert rg.parse_jfull(JFULL_WITH_EXIT_OK)["ok"] is True

    def test_exit_one_fails(self):
        assert rg.parse_jfull(JFULL_WITH_EXIT_BAD)["ok"] is False

    def test_failed_line_fails(self):
        d = rg.parse_jfull(JFULL_WITH_FAILED)
        assert d["ok"] is False
        assert d["failed_count"] == 1

    def test_error_line_fails(self):
        d = rg.parse_jfull(JFULL_WITH_ERROR)
        assert d["ok"] is False
        assert d["error_count"] == 1


# ---------------------------------------------------------- ② bench 解析
class TestParseBench:
    def test_bench_sample_shape(self):
        """内嵌 BENCH_SAMPLE 求和==declared，列为 TP,FN,FP,TN,SKIP。"""
        d = rg.parse_bench(BENCH_SAMPLE)
        assert "MATCHES_DECLARED=True" in d["detail"]
        assert "TP=391 FP=0 FN=0 TN=186" in d["detail"]

    def test_real_shape_tp_fn_fp_tn(self):
        # 真实列序: TP FN FP TN SKIP —— declared [391,0,0,186,6]
        d = rg.parse_bench(BENCH_SAMPLE)
        assert d["ok"] is True

    def test_sample_matches_declared(self):
        text, _ = bench_text(DECLARED_TP, 0, 0, DECLARED_TN, DECLARED_SKIP)
        d = rg.parse_bench(text)
        assert "MATCHES_DECLARED=True" in d["detail"]
        # TP=391 ✓ FN=0<=0 ✓ FP=0 ✓ TN=186 ✓ ⇒ PASS
        assert d["ok"] is True

    def test_tp_wrong_fails(self):
        text, _ = bench_text(300, 0, 0, DECLARED_TN, DECLARED_SKIP)
        assert rg.parse_bench(text)["ok"] is False

    def test_fp_nonzero_fails(self):
        text, _ = bench_text(DECLARED_TP, 0, 3, DECLARED_TN, DECLARED_SKIP)
        assert rg.parse_bench(text)["ok"] is False

    def test_fn_over_limit_fails(self):
        text, _ = bench_text(DECLARED_TP, 2, 0, DECLARED_TN, DECLARED_SKIP)
        assert rg.parse_bench(text)["ok"] is False

    def test_tn_wrong_fails(self):
        text, _ = bench_text(DECLARED_TP, 0, 0, 100, DECLARED_SKIP)
        assert rg.parse_bench(text)["ok"] is False

    def test_sum_mismatch_declared_fails(self):
        # 求和 != declared ⇒ MATCHES_DECLARED=False ⇒ FAIL
        bad = (
            "nmap            195       0       0      93        6   99.50%   0.00%\n"
            "rustscan        196       0       0      93        0   99.50%   0.00%\n"
            "\u5408\u8ba1            999       0       0     186        6   99.50%   0.00%\n"
        )
        d = rg.parse_bench(bad)
        assert "MATCHES_DECLARED=False" in d["detail"]
        assert d["ok"] is False

    def test_empty_fails(self):
        assert rg.parse_bench("")["ok"] is False


# ---------------------------------------------------------- ③ MIN_CASES
class TestMinCases:
    def test_extract(self):
        assert rg.parse_min_cases(NEG_SRC_OK) == 48
        assert rg.parse_min_cases(NEG_SRC_WITH_COMMENT) == 42

    def test_missing_constant(self):
        assert rg.parse_min_cases("X = 1\n") is None


# ---------------------------------------------------------- ④ coverage
class TestCoverageParse:
    def test_complete_true(self, tmp_path: pathlib.Path):
        p = tmp_path / "coverage.json"
        p.write_text(json.dumps({"schema_version": 1, "complete": True,
                                 "gaps": [{"id": "g1"}]}, ensure_ascii=False),
                     encoding="utf-8")
        d = rg.parse_coverage(p)
        assert d["ok"] is True and d["gaps"] == 1

    def test_complete_false_fails(self, tmp_path: pathlib.Path):
        p = tmp_path / "coverage.json"
        p.write_text(json.dumps({"complete": False, "gaps": []}), encoding="utf-8")
        assert rg.parse_coverage(p)["ok"] is False


# ---------------------------------------------------------- ⑤ 工作树
class TestWorktree:
    def test_thirdparty_exempt(self):
        ok, dirty = rg.gate_worktree([
            " M thirdparty/nikto",
            " M thirdparty/tools.yaml",
        ])
        assert ok is True and dirty == []

    def test_src_change_fails(self):
        ok, dirty = rg.gate_worktree([
            " M src/vulnclaw/ai/orchestration/phases/phases_recon.py",
            " M thirdparty/nikto",
        ])
        assert ok is False
        assert len(dirty) == 1 and "phases_recon" in dirty[0]


# ---------------------------------------------------------- 集成：门禁语义
def _setup_all_go(tmp_path: pathlib.Path, min_cases: int = DECLARED_MIN_CASES) -> dict:
    """在 tmp_path 造一套全 PASS 工件，返回路径字典。

    run_gate 内部会调 git_porcelain(ROOT)（真实仓库工作树当前有 src 变更），
    集成测试必须 monkeypatch 掉，否则 ⑤ 污染所有“全 GO”场景。
    """
    import unittest.mock as mock

    log_dir = tmp_path / "tmp"
    log_dir.mkdir()
    (log_dir / "j_full_v33.log").write_text(JFULL_SAMPLE, encoding="utf-8")
    text, _ = bench_text(DECLARED_TP, 0, 0, DECLARED_TN, DECLARED_SKIP)
    (log_dir / "bench_v32.log").write_text(text, encoding="utf-8")
    cov = tmp_path / "coverage.json"
    cov.write_text(json.dumps({"complete": True, "gaps": []}), encoding="utf-8")
    neg = tmp_path / "test_negative_controls.py"
    neg.write_text(f"MIN_CASES = {min_cases}\n", encoding="utf-8")
    mp = mock.patch.object(rg, "git_porcelain", return_value=[])
    mp.start()
    return {"log_dir": log_dir, "coverage": cov, "neg": neg, "_mp": mp}


def _teardown_all_go(setup: dict) -> None:
    setup["_mp"].stop()


class TestGateIntegration:
    @pytest.fixture
    def all_go_env(self, tmp_path: pathlib.Path):
        s = _setup_all_go(tmp_path)
        yield s
        _teardown_all_go(s)

    def test_all_pass_go(self, all_go_env):
        results, overall = rg.run_gate(all_go_env["log_dir"], all_go_env["coverage"],
                                       all_go_env["neg"], DECLARED_MIN_CASES, False)
        assert overall is True
        assert all(r.passed for r in results)
        assert len(results) == 5

    def test_missing_files_no_go_no_exception(self, tmp_path: pathlib.Path):
        # 全部工件缺失 ⇒ NO-GO 且不抛异常
        # 2026-11-10: ⑤ 工作树检查走真实 git_porcelain(ROOT)；三笔 A/B/C commit 后
        # 工作树仅剩 thirdparty/ 排除项 ⇒ ⑤ 会 PASS，令 all(not r.passed) 假。
        # 用确定性夹具造一条非 thirdparty 脏行让 ⑤ 确定 FAIL，保住「每项全 FAIL」
        # 原始强度，不与真实工作树状态耦合（_setup_all_go 同款 mock 手法）。
        from unittest import mock
        with mock.patch.object(rg, "git_porcelain", return_value=[" M src/x.py"]):
            results, overall = rg.run_gate(
                tmp_path / "nope", tmp_path / "nope.json",
                tmp_path / "nope_src.py", 46, False)
        assert overall is False
        assert all(not r.passed for r in results)

    def test_min_cases_41_fails_check3(self, all_go_env):
        (all_go_env["neg"]).write_text("MIN_CASES = 41\n", encoding="utf-8")
        results, overall = rg.run_gate(all_go_env["log_dir"], all_go_env["coverage"],
                                       all_go_env["neg"], DECLARED_MIN_CASES, False)
        assert overall is False
        by_name = {r.name: r for r in results}
        assert by_name["3. 负向对照 MIN_CASES"].passed is False
        # 其他项仍 PASS
        assert by_name["1. 全量测试日志"].passed is True
        assert by_name["2. benchmark"].passed is True

    def test_strict_gaps_fail(self, all_go_env):
        (all_go_env["coverage"]).write_text(
            json.dumps({"complete": True, "gaps": [{"id": 1}]}), encoding="utf-8")
        # 非 strict：gaps>0 仅展示 ⇒ PASS
        _, o1 = rg.run_gate(all_go_env["log_dir"], all_go_env["coverage"],
                            all_go_env["neg"], DECLARED_MIN_CASES, False)
        assert o1 is True
        # strict：gaps>0 ⇒ FAIL
        results, o2 = rg.run_gate(all_go_env["log_dir"], all_go_env["coverage"],
                                  all_go_env["neg"], DECLARED_MIN_CASES, True)
        assert o2 is False
        cov = [r for r in results if r.name.startswith("4.")][0]
        assert cov.passed is False

    def test_dirty_worktree_fails(self, all_go_env, monkeypatch):
        fake = [" M src/vulnclaw/ai/orchestration/phases/phases_recon.py"]
        monkeypatch.setattr(rg, "git_porcelain", lambda root: fake)
        results, overall = rg.run_gate(all_go_env["log_dir"], all_go_env["coverage"],
                                       all_go_env["neg"], DECLARED_MIN_CASES, False)
        assert overall is False


# ---------------------------------------------------------- 退出码语义
class TestExitCodes:
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(GATE), *args],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=SUBPROC_TIMEOUT,
            cwd=str(SCRIPTS.parent),
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
        )

    def test_real_artifacts_self_consistent(self):
        """真实工件实跑：只锁**自洽性**，不锁易变的工作树状态。

        为什么不锁「③ 必 FAIL」：这条断言原本写死 `MIN_CASES=42`，把「门槛没
        达到」当成永恒事实。补到 46 之后它立刻变红，红的不是门禁坏了，而是
        断言在陈述一个过期的现状。同理「⑤ 工作树必脏」也只在未提交时成立。

        锁什么：GO/NO-GO 与 FAIL 行互为一枚硬币的两面、退出码与之一致；
        以及「负向对照条数已达门槛」这个**当前为真且应持续为真**的事实。
        """
        r = self._run()
        fails = [ln for ln in r.stdout.splitlines() if ln.startswith("[FAIL]")]
        no_go = "RELEASE_GATE: NO-GO" in r.stdout
        go = "RELEASE_GATE: GO" in r.stdout

        assert go != no_go, "输出必须明确给出 GO 或 NO-GO，二者只能有一个"
        assert (r.returncode == 0) == go, (
            f"退出码 {r.returncode} 与结论不一致（GO={go}）")
        assert (len(fails) > 0) == no_go, (
            f"NO-GO={no_go} 但 FAIL 行 {len(fails)} 条 —— 门禁判定与逐项结果不自洽")
        assert "[PASS] 3." in r.stdout, (
            "负向对照条数必须已达标（MIN_CASES>=48）；这条不达标说明"
            "有人把注册表退回去了，或门槛被抬高却没补用例")

    def test_go_exit_zero(self, tmp_path: pathlib.Path):
        # 退出码语义单测直接调 main() 断言返回值；
        # git_porcelain 用 mock 置空，避免真实工作树污染。
        p = _setup_all_go(tmp_path)
        _teardown_all_go(p)  # main() 内部重新调 git_porcelain，用 mock包住调用
        import unittest.mock as mock
        with mock.patch.object(rg, "git_porcelain", return_value=[]):
            rc = rg.main([
                "--log-dir", str(p["log_dir"]),
                "--coverage", str(p["coverage"]),
                "--neg-src", str(p["neg"]),
                "--min-cases", str(DECLARED_MIN_CASES),
            ])
        assert rc == 0

    def test_nogo_exit_one_main(self, tmp_path: pathlib.Path):
        p = _setup_all_go(tmp_path)
        _teardown_all_go(p)
        (p["neg"]).write_text("MIN_CASES = 41\n", encoding="utf-8")
        import unittest.mock as mock
        with mock.patch.object(rg, "git_porcelain", return_value=[]):
            rc = rg.main([
                "--log-dir", str(p["log_dir"]),
                "--coverage", str(p["coverage"]),
                "--neg-src", str(p["neg"]),
                "--min-cases", str(DECLARED_MIN_CASES),
            ])
        assert rc == 1
