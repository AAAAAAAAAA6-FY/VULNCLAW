"""P0-6 评测口径可配置化守卫（2026-10-25）。

为什么需要：CAP 文档里所有「关闭 A 类后检出率」的数字都是**离线集合差的上界**，
不是真重扫结果 —— 所以 95.83% vs 7/72 那个争论无法收敛。
有了 --engine-denylist + --config-hash，评测才可复现、可对比。

本守卫钉住：denylist 只减不增、config-hash 稳定且区分 denylist、
空 denylist 等价于不加、参数确实存在。
"""

import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "detect_regression.py")


def _run(args, cwd=ROOT):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run([sys.executable, "-P", SCRIPT] + args,
                       cwd=cwd, env=env, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=180)
    return p.stdout + p.stderr


def test_new_params_exist():
    """参数确实存在（RED 对照：改动前 argparse 会报 unrecognized）。"""
    out = _run(["--help"])
    assert "--engine-denylist" in out
    assert "--config-hash" in out


def test_empty_denylist_equivalent_to_none():
    """空 denylist 与不加参数等价。"""
    a = _run(["--no-scan", "--config-hash"])
    b = _run(["--no-scan", "--config-hash", "--engine-denylist", ""])
    def _hash(t):
        for line in t.splitlines():
            if "config_hash" in line.lower() or "配置指纹" in line:
                return line.strip()
        return ""
    assert _hash(a) == _hash(b), (_hash(a), _hash(b))


def test_config_hash_differs_by_denylist():
    """不同 denylist 必须给不同指纹（否则「哪次评测」无法区分）。"""
    a = _run(["--no-scan", "--config-hash"])
    b = _run(["--no-scan", "--config-hash", "--engine-denylist", "nuclei"])
    def _hash(t):
        for line in t.splitlines():
            if "config_hash" in line.lower() or "配置指纹" in line:
                return line.strip()
        return ""
    ha, hb = _hash(a), _hash(b)
    assert ha and hb, (ha, hb)
    assert ha != hb, "不同 denylist 给出了相同指纹"


def test_denylist_only_reduces_detection():
    """denylist 只能让检出率不增（过滤 finding 不会凭空多出 TP）。"""
    import re
    base = _run(["--no-scan"])
    den = _run(["--no-scan", "--engine-denylist", "xss,sqli"])
    def _rate(t):
        m = re.search(r"检出率\(可达分母\):\s*([0-9.]+)%", t)
        return float(m.group(1)) if m else None
    rb, rd = _rate(base), _rate(den)
    if rb is None or rd is None:
        pytest.skip("本机无可用报告，无法比对检出率")
    assert rd <= rb + 1e-9, ("denylist 后检出率反而升高: %s -> %s" % (rb, rd))
