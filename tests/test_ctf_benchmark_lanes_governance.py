# -*- coding: utf-8 -*-
"""R15 并行度治理守卫：ctf_benchmark --lanes 车道派发 + per-ch 显式环境（2026-12-13）.

背景：R14 CTF 39 题复扫中 13 车道并行下 12 个回归嫌疑归因=熔断/429 压缩探测面
+ 全局 os.environ 车道间竞态。治理：run_scanner env 显式传参（run_tool 直通
分支已实证透传 proc_kwargs['env']）+ main --lanes 线程池（默认 1=串行零变化）。
"""
import ast
import io
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "scripts" / "ctf_benchmark.py"


def test_lanes_argument_and_thread_pool_wired():
    """① AST 守卫：--lanes 参数 + ThreadPoolExecutor(max_workers=lanes) + 串行分支保留."""
    text = io.open(SRC, encoding="utf-8").read()
    tree = ast.parse(text)
    assert '"--lanes"' in text, "--lanes 参数缺失"
    assert "ThreadPoolExecutor(max_workers=lanes)" in text, "线程池派发缺失"
    assert "for c in chs:" in text, "串行分支（默认 lanes=1 口径）被移除"
    assert "min(int(args.lanes), len(chs) or 1)" in text, "车道数上限钳制缺失"


def test_run_scanner_env_explicit_no_global_pollution():
    """② run_scanner 不再写本进程 os.environ（并行车道竞态根因）；env 显式传 run_tool."""
    text = io.open(SRC, encoding="utf-8").read()
    run_scanner_body = text.split("def run_scanner")[1].split("\ndef ")[0]
    assert 'os.environ["AI_MODE"]' not in run_scanner_body, "全局 os.environ 污染仍在"
    assert "child_env = {" in run_scanner_body, "per-ch 显式环境缺失"
    assert "env=child_env" in run_scanner_body, "run_tool env 形参未传"
    assert '"ALLOWED_SCOPE": _target_host(ch)' in run_scanner_body, "ALLOWED_SCOPE per-ch 隔离缺失"


def test_registry_passthrough_env_documented():
    """③ 依赖锚点：tool_registry 直通分支 env 透传（proc_kwargs['env']）存在——防 src 漂移打穿假设."""
    reg = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core" / "tool_registry.py"
    rtext = io.open(reg, encoding="utf-8").read()
    assert 'proc_kwargs["env"] = env' in rtext, "tool_registry 直通 env 透传假设失效——本守卫前置条件被 src 变更打穿"