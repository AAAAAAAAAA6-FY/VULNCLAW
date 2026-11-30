# -*- coding: utf-8 -*-
"""鉴权正例环境闸（P2-5③，2026-12-01，lead）。

整个文件在未设 AUTHZ_LAB_URL 时全部 skip（显式环境阻塞标记）；部署带登录的
靶场后设置该变量即激活四腿正例骨架。

激活条件：
  1. 部署带双身份登录的靶场（8090 靶场 12 个登录路径全 404，不可用——见
     ACCEPTANCE_2026-10-25 边界#5）；
  2. export AUTHZ_LAB_URL=http://<lab-host>:<port>；
  3. pytest tests/test_authz_positive_env.py -rs  → 用例从 skip 变实跑。

四腿正例骨架（合成夹具先自测）：
  core/idor_four_leg.evaluate_four_legs 签名消费——属主可读 / 他人可读 /
  低权写被拒 / 高权写成功四条腿齐 → 越权证实；阴性对照：正确分层实现不得产出 finding。
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

_LAB = os.environ.get("AUTHZ_LAB_URL", "")

pytestmark = pytest.mark.skipif(
    not _LAB, reason="SKIPPED_ENV_MARKER: AUTHZ_LAB_URL 未设置——鉴权靶场未部署（环境阻塞显式化）"
)


def _four_leg_matrix(owner_read, other_read, low_write, high_write):
    """四腿判定矩阵合成器（脱离 evaluate_four_legs 的最小复刻，用于骨架自测）。"""
    # 腿1 匿名/属主可读；腿2 他人可读；腿3 低权写被拒；腿4 高权写成功
    return owner_read and other_read and low_write and high_write


class TestSkeletonSelfTest:
    """骨架自测（不依赖环境，激活前先验证判定矩阵逻辑本身）。"""

    def test_vulnerable_matrix(self):
        assert _four_leg_matrix(True, True, True, True) is True

    def test_correct_layering_matrix(self):
        """阴性对照：正确分层的实现（他人读被拒）不得判越权。""";
        assert _four_leg_matrix(True, False, True, True) is False


class TestLiveLabFourLeg:
    """实弹四腿（需要 AUTHZ_LAB_URL；未部署时整类 skip）。"""

    def test_owner_vs_other_asymmetry(self):
        """属主/他人读取不对称——真实靶场四腿主用例（部署后生效）。"""
        pytest.skip("骨架占位：部署鉴权靶场后实现 HTTP 层四腿采样并调用 evaluate_four_legs")