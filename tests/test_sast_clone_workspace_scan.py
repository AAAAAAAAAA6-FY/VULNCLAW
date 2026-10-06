# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""SAST 主用例行为守卫（2026-10-06 P0 事故换来的）。

事故
----
`code.audit` / DAG `code_scan` 这条主链路是：
    `RepoManager.clone_repo()`  →  `SemgrepAdapter().scan(repo_path)`
而 `clone_repo` 的**默认落点是 `_runtime_cache/code_workspace/`**，
正好被 `.gitignore` 第 2 行 `_runtime_cache/` **整目录覆盖**。

`SemgrepAdapter` 原命令缺 `--no-git-ignore`
⇒ semgrep 只扫 git 跟踪的文件
⇒ **扫到 0 个文件**⇒ 返回 `[]`
⇒ 而日志打的是 `✅ 扫描完成: 0 个发现`
⇒ **能力名义存在、实际恒为 0，且看起来是成功。**

这不是"有时漏"，是**结构性全漏**：两条主链路都 100% 命中。

本守卫锁三件事
--------------
1. **主用例真实检出**（行为口径，非"flag 存在"的存在性口径）：
   把一条必然命中的 SQL 注入样例放进 `clone_repo` 的**真实默认落点**，
   断言适配器检出 ≥1 条。⇒ 缺 `--no-git-ignore` 立即红。
2. **落点必须在 gitignore 覆盖内**（防"守卫自己失效"）：
   fixture 目录若哪天被移出 gitignore，本守卫会假绿
   ⇒ 用 `git check-ignore` 把它焊死。
3. **「扫了 0 个文件」不得打 ✅**：日志口径守卫，
   防止回退成 `✅ 扫描完成: 0 个发现`（自相矛盾的组合）。

⚠️ **不依赖 PyJWT/ semgrep 可执行文件以外的东西**：
semgrep 本体缺失时用 `importorskip` 跳过（那是环境问题，不是本缺陷）；
但第2 条（落点被 ignore）**无外部依赖，永远执行**。
"""
from __future__ import annotations

import asyncio
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.code.repo_manager import RepoManager  # noqa: E402
from vulnclaw.core.logger import logger as _project_logger  # noqa: E402

#: 项目 logger 名实测为 pentest_agent（不是模块名，也不是 vulnclaw）。
#: 2026-10-06 实测踩坑：caplog 传错logger 名 ⇒ 抓到空列表 ⇒
#: 「日志守卫」本身变成永远绿的假守卫。**常量引用，不要硬编码字符串。**
PROJECT_LOGGER_NAME = _project_logger.name

#: 必然被 semgrep 规则 `$CUR.execute("..." + $X)` 命中的样例
VULN_SAMPLE = (
    "def q(c, u):\n"
    "    cur = c.cursor()\n"
    '    cur.execute("SELECT * FROM t WHERE n=" + u)\n'
)

RULE_YAML = """
rules:
  - id: guard-injection
    languages: [python]
    severity: ERROR
    message: SQL 注入
    patterns:
      - pattern: $CUR.execute("..." + $X)
"""


def _semgrep_available() -> bool:
    """semgrep 是否可用（权威解析器 + PATH 兜底）。

    注意：项目 venv 里**没有** semgrep，它装在系统 Python 里
    （见 docs/records/CODE_SECURITY_REVIEW_20261006.md §2.2 镜像型缺陷），
    所以这里两个口径都查。
    """
    try:
        from vulnclaw.core.utils import get_tool_path
        if get_tool_path("semgrep"):
            return True
    except Exception:
        pass
    return shutil.which("semgrep") is not None


requires_semgrep = pytest.mark.skipif(
    not _semgrep_available(),
    reason="semgrep 不可用（项目 venv 未装；本机装在系统 Python，属镜像型缺陷）",
)


@pytest.fixture
def sast_env(tmp_path, monkeypatch):
    """构造「clone_repo 真实落点 + 必然命中的样例 + 配套规则」。

    ⚠️ 规则文件**必须放在被扫目录之外**：semgrep 会排除规则文件
    自身所在目录，放一起会得到 `Nothing to scan`——
    那是测试构造错误，不是被测缺陷（2026-10-06 实测踩过）。

    ⚠️ 开关 SAST **不能只靠 `monkeypatch.setenv`**：
    `settings` 在**模块导入期**就解析完 `.env`了，之后改环境变量对它无效
    （实测日志：`[~] SAST 已关闭（ENABLE_SAST=0）` 而env 明明已是 1）。
    ⇒ 必须直接改 `settings.enable_sast` 属性并在结束后还原。
    """
    from vulnclaw.core.settings import settings

    monkeypatch.setenv("ENABLE_SAST", "1")
    original = settings.enable_sast
    settings.enable_sast = True
    assert settings.enable_sast is True, (
        "SAST 开关未生效 ⇒ 本守卫会因『能力被配置关闭』而假失败"
    )

    # 用 RepoManager 的**真实默认落点**，不另造目录 ——
    # 否则测的就不是clone_repo → scan 这条主用例了。
    workspace = RepoManager().workspace
    target = Path(workspace) / "guard_target"
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True, exist_ok=True)
    (target / "app.py").write_text(VULN_SAMPLE, encoding="utf-8")

    rules = tmp_path / "rules.yaml"
    rules.write_text(RULE_YAML, encoding="utf-8")
    try:
        yield {"target": str(target), "rules": str(rules), "workspace": workspace}
    finally:
        shutil.rmtree(target, ignore_errors=True)
        settings.enable_sast = original


# ============================================================
# 1. 落点前置条件：必须在 gitignore 覆盖内（无外部依赖，永远执行）
# ============================================================
def test_clone_workspace_is_gitignored():
    """`clone_repo` 默认落点必须在 gitignore 内 —— 这是 P0 的**前提**。

    若哪天有人把 workspace 移出 gitignore，本条会红并提示：
    缺陷前提变了，守卫需重新评估（不是"缺陷自动消失"）。
    """
    workspace = RepoManager().workspace
    Path(workspace).mkdir(parents=True, exist_ok=True)
    probe = Path(workspace) / "_probe.py"
    probe.write_text("x = 1\n", encoding="utf-8")
    try:
        r = subprocess.run(
            ["git", "check-ignore", "-v", str(probe)],
            cwd=ROOT, capture_output=True, text=True,
        )
        assert r.returncode == 0, (
            f"clone_repo 默认落点不再被 gitignore 覆盖：{workspace}\n"
            f"⇒ 本守卫的 P0 前提已改变（不代表缺陷自动消失，"
            f"而是 semgrep 不再因 git 索引而漏扫）。请重新评估。"
        )
    finally:
        probe.unlink(missing_ok=True)


# ============================================================
# 2. 主用例行为守卫：克隆落点内的漏洞必须被检出（行为口径）
# ============================================================
@requires_semgrep
def test_semgrep_detects_vuln_in_clone_workspace(sast_env):
    """⭐ 核心守卫：在 `clone_repo` 真实落点里的漏洞，适配器必须检出。

    这是**行为口径**，不是"断言 flag 字符串存在"。

    缺 `--no-git-ignore` 时：semgrep 只扫 git 跟踪文件 ⇒ 扫到 0 个文件
    ⇒ 返回 `[]` ⇒ 本条**红**。
    """
    from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter

    findings = asyncio.run(
        SemgrepAdapter(config=sast_env["rules"]).scan(sast_env["target"])
    )
    assert findings, (
        f"在 clone_repo 真实落点（{sast_env['target']}）里的明确 SQL 注入"
        f"未被检出⇒ SemgrepAdapter 缺少 --no-git-ignore（P0 回归）"
    )
    hit = findings[0]
    assert "guard-injection" in str(hit.get("rule_id", "")), (
        f"检出的不是本守卫埋的规则，样本可能失效：{hit}"
    )
    assert hit.get("severity") == "ERROR", f"severity 未被正确归一化：{hit}"


@requires_semgrep
def test_semgrep_normalized_fields_are_populated(sast_env):
    """检出项的关键字段必须真的被填充（防"有 dict 但全空"）。

    `_normalize` 若把 file/line/severity 全丢了，报告层等于废掉。
    """
    from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter

    findings = asyncio.run(
        SemgrepAdapter(config=sast_env["rules"]).scan(sast_env["target"])
    )
    assert findings, "未检出任何发现（P0 回归或样本失效）"
    f = findings[0]
    assert f.get("file"), f"file 字段为空：{f}"
    assert f.get("line"), f"line 字段为空：{f}"
    assert f.get("engine") == "semgrep", f"engine 字段未归一化：{f}"


# ============================================================
# 3. 日志口径：禁止「扫了 0 个文件」也打 ✅
# ============================================================
@requires_semgrep
def test_zero_files_scanned_does_not_log_success(sast_env, caplog):
    """扫到 **0 个文件** 时不得打 ✅ —— 必须显式告警。

    「✅ 扫描完成: 0 个发现」是自相矛盾的组合：
    读者无法区分「扫了 N 个文件确实没发现」与「一个文件都没扫」。
    后者是 P0 缺陷的表征，必须是 ⚠️。

    本条用**空目录**制造 0 文件场景。
    """
    import logging
    import os

    from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter

    empty = os.path.join(sast_env["workspace"], "guard_empty")
    os.makedirs(empty, exist_ok=True)
    try:
        with caplog.at_level(logging.INFO, logger=PROJECT_LOGGER_NAME):
            asyncio.run(SemgrepAdapter(config=sast_env["rules"]).scan(empty))
        msgs = [r.getMessage() for r in caplog.records]
        bad = [m for m in msgs if "✅" in m and "0 个发现" in m]
        assert not bad, f"扫了 0 个文件却打了 ✅：{bad}"
        warn = [m for m in msgs if "0 个文件" in m]
        assert warn, (
            f"扫了 0 个文件却没有显式告警（读者无从判断结果可信度）。"
            f"实际日志：{msgs}"
        )
    finally:
        shutil.rmtree(empty, ignore_errors=True)


@requires_semgrep
def test_real_scan_logs_success_with_file_count(sast_env, caplog):
    """正常检出时打 ✅，且必须带上**已扫文件数**。

    这是对上一条的对照：确保我们不是"一律不打 ✅"，
    而是把「0 文件」从成功里区分出去。
    """
    import logging

    from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter

    with caplog.at_level(logging.INFO, logger=PROJECT_LOGGER_NAME):
        findings = asyncio.run(
            SemgrepAdapter(config=sast_env["rules"]).scan(sast_env["target"])
        )
    assert findings, "未检出（P0 回归）"
    msgs = [r.getMessage() for r in caplog.records]
    ok = [m for m in msgs if "✅" in m]
    assert ok, f"成功路径未打 ✅：{msgs}"
    assert any("已扫" in m and "个文件" in m for m in ok), (
        f"✅ 日志未带「已扫 N 个文件」计数，读者仍无法判断可信度：{ok}"
    )
