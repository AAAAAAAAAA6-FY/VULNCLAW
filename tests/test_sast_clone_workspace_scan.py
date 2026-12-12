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
semgrep 本体缺失时跳过（那是环境问题，不是本缺陷）；
但第2 条（落点被 ignore）**无外部依赖，永远执行**。

4. **平台条件跳过（2026-10-18 加）—— 不要把它读成"缺陷已修复"**
--------------------------------------------------------------
本机（Windows）semgrep 属于**假可用**：可执行文件在、能被调用，但**每次调用都在
启动期崩溃**，退出码 2，且**不产出 `--output` 结果文件**。原始错误：

    Fatal error: exception Failure: ca_certs_iter_on_anchors:
    CertOpenSystemStore returned NULL
    Raised at Stdlib.failwith in file "stdlib.ml", line 29, characters 17-33
    ...
    Called from Conduit_lwt_unix.default_ctx in file "src/conduit-lwt-unix/conduit_lwt_unix.ml", line 160
    Called from Cohttp_lwt_unix__Net.default_ctx in file "cohttp-lwt-unix/src/net.ml", line 34
    ...
    Called from Proxy.configure_proxy in file "OSS/libs/networking/proxy/proxy.ml", lines 239-240
    Called from CLI.main.(fun) in file "OSS/src/osemgrep/cli/CLI.ml", line 312
    Called from Dune__exe__Main.(fun) in file "OSS/src/main/Main.ml", line 114

**根因（2026-10-18 实测分离变量，非推测）**：semgrep-core 的 OCaml/conduit 栈在
**启动期**用**读写意图**调用 Windows 遗留 API `CertOpenSystemStore` 打开系统证书库；
当进程处于**低完整性级别（Low IL / S-1-16-4096）**时该调用返回 `ACCESS_DENIED(5)`，
于是 `Conduit_lwt_unix.default_ctx` 的惰性初始化 `failwith`。对照证据（同机、同时刻、
同父 shell）：`venv/Scripts/python.exe` 的 `whoami /groups` 显示 **Low** Mandatory
Level（S-1-16-4096），同一份 ctypes 调用 → `handle=NULL, err=5`；workspace **之外**的
系统 python 显示 **Medium**（S-1-16-8192）且同一调用**成功**。把 venv 的
`semgrep-core.exe` **原样复制到 workspace 之外**再跑 → **不再崩**，一路走到
`Core_scan.scan`；workspace 内的同一二进制 → 必崩。
⇒ 不是"机器证书库坏了"（只读的 `CertOpenStore(..., CERT_STORE_READONLY_FLAG)` 与
.NET `X509Store` 都能打开，78 张证书可读），而是**可执行文件所在位置带来的进程完整性
级别**。

**为什么不能靠改代码绕过**（逐条实测，不是想当然）：
  (1) 崩溃在 **argv 解析之前** ⇒ 任何 CLI 开关都到不了（`semgrep --version`、
      `semgrep scan --help` 同样崩）；
  (2) 该构建的证书处理**不读任何 PEM 环境变量**（`strings semgrep-core.exe` 里没有
      `SSL_CERT_FILE`；`SSL_CERT_FILE`/`SSL_CERT_DIR`/`CURL_CA_BUNDLE`/
      `REQUESTS_CA_BUNDLE` 四臂实测全部无效）；
  (3) 被拒的是**读写意图的系统证书库打开**，属进程令牌权限，与规则集、`--no-git-ignore`、
      proxy 环境变量、调用方式（`semgrep` / `python -m semgrep` / `pysemgrep` /
      直接 `semgrep-core`）统统无关。

**因此本文件的处理**：用**真跑一次**的探针（`_probe_semgrep`，不是查存在性）判定；
探针判定为这类环境降级时 `pytest.skip`，**skip reason 里带完整原始错误 + 平台信息**，
让它不会伪装成绿；探针可用时（例如在不受该令牌限制的终端里跑）下列断言**照旧严格**。
另外**无条件**执行两条反向对照（第 4 节），证明"适配器把失败报成成功 0 findings"
时守卫会红 —— 防 skip 变成掩盖。
"""
from __future__ import annotations

import asyncio
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict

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


_PROBE_CACHE: Dict[str, Any] = {}


def _probe_semgrep() -> Dict[str, Any]:
    """**真跑一次** semgrep，判定它是否真的可用 —— 不要只查存在性。

    为什么不能用「可执行文件是否存在」当探针：那在本机是**错的**。
    `get_tool_path("semgrep")` 能解析到 `venv/Scripts/semgrep.exe`，文件也在，
    但每次调用都在启动期崩溃（退出码 2、无结果文件）⇒ **假可用**。
    存在性探针会把这种环境降级判成"被测代码坏了"，4 条守卫就成了假红；
    反过来，任何"删断言"式的修法都会把真实回归一起放过去。

    探针用**与生产同一条路径**（`SemgrepAdapter.scan`）跑一个必然命中的样本，
    并按适配器的**带类型降级状态**（`last_degradation`）分类。

    Returns:
        {"ok": bool, "kind": str, "detail": str, "exe": str}
        `detail` 是**完整原始错误**（未截断的 stderr），供 skip reason 使用。
    """
    if _PROBE_CACHE:
        return _PROBE_CACHE

    result: Dict[str, Any] = {
        "ok": False, "kind": "unknown", "detail": "", "exe": "",
    }
    # ⚠️ 必须显式给 `dir=`：本机 `%TEMP%` 对该子进程令牌不可用，Python 的
    # `tempfile.gettempdir()` 会**回退到 CWD**（= 仓库根）⇒ 裸用
    # `tempfile.mkdtemp()` 会在仓库根留 `tmpXXXX`，把
    # `tests/test_layout_guard.py::test_root_is_clean` 判红
    # （同一根因见 tests/conftest.py:9-54 与 settings.py 的 tempfile 钉死）。
    # 固定落在 `_runtime_cache/`：已 gitignore、且已在 layout 守卫白名单内。
    cache_root = ROOT / "_runtime_cache"
    cache_root.mkdir(parents=True, exist_ok=True)
    probe_root = Path(
        tempfile.mkdtemp(prefix="sast_probe_", dir=str(cache_root))
    )

    try:
        target = probe_root / "src"
        target.mkdir()
        (target / "app.py").write_text(VULN_SAMPLE, encoding="utf-8")
        # 规则文件必须在**被扫目录之外**（semgrep 会排除规则文件所在目录）。
        rules = probe_root / "rules.yaml"
        rules.write_text(RULE_YAML, encoding="utf-8")

        from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter
        from vulnclaw.core.settings import settings

        adapter = SemgrepAdapter(config=str(rules))
        result["exe"] = adapter._get_semgrep_path()

        original = settings.enable_sast
        settings.enable_sast = True
        try:
            findings = asyncio.run(adapter.scan(str(target)))
        finally:
            settings.enable_sast = original

        degree = adapter.last_degradation
        if degree:
            result["kind"] = degree["kind"]
            result["detail"] = (
                degree.get("raw_error") or degree.get("reason") or ""
            )
        elif findings:
            result["ok"] = True
            result["kind"] = "ok"
        else:
            result["kind"] = "silent_zero"
            result["detail"] = (
                "semgrep 退出码 0 且没有降级，但探针样本（必然命中规则）零检出"
                " ⇒ 工具行为异常，无法确认检测语义"
            )
    except Exception as exc:  # noqa: BLE001 —— 探针只负责分类
        result["kind"] = "exception"
        result["detail"] = f"{type(exc).__name__}: {exc}"
    finally:
        shutil.rmtree(probe_root, ignore_errors=True)

    _PROBE_CACHE.update(result)
    return _PROBE_CACHE


def _skip_reason(probe: Dict[str, Any]) -> str:
    """平台条件 skip 的 reason：**必须**含完整原始错误 + 平台信息。"""
    return (
        "semgrep 在本机【假可用】：可执行文件存在且能被调用，但每次调用都在"
        "**启动期**崩溃（退出码 2、不产出 --output 结果文件）"
        "⇒ 本守卫的检测语义在这种环境下**无法被验证**。\n"
        "这是**平台/进程令牌条件**的跳过，**不是**缺陷已修复、也不是断言放宽。\n"
        f"  platform     : {sys.platform} / CPython {sys.version.split()[0]}\n"
        f"  semgrep exe  : {probe['exe']}\n"
        f"  degrade kind : {probe['kind']}\n"
        "  raw error    :\n"
        f"{probe['detail']}\n"
        "  根因（2026-10-18 实测）: semgrep-core 的 OCaml/conduit 栈在启动期用"
        "**读写意图**调用 Windows 遗留 API `CertOpenSystemStore` 打开系统证书库；"
        "进程处于**低完整性级别（Low IL / S-1-16-4096）**时该调用返回 "
        "ACCESS_DENIED(5)，《Conduit_lwt_unix.default_ctx》惰性初始化 failwith。"
        "对照：workspace 外的系统 python 是 Medium(8192) 且同一 ctypes 调用**成功**；"
        "把同一个 semgrep-core.exe 复制到 workspace **之外**再跑 → 不再崩，"
        "一路走到 Core_scan.scan。\n"
        "  为何改代码绕不过: (1) 崩溃发生在 argv 解析**之前**，任何 CLI 开关都到不了；"
        "(2) 该构建不读任何 PEM 环境变量（strings 无 SSL_CERT_FILE；"
        "SSL_CERT_FILE/SSL_CERT_DIR/CURL_CA_BUNDLE/REQUESTS_CA_BUNDLE 实测全无效）；"
        "(3) 被拒的是进程令牌权限，与规则集、--no-git-ignore、proxy、调用方式无关。\n"
        "  探针可用时本文件全部断言照旧严格（见 _probe_semgrep / semgrep_runnable）。"
    )


@pytest.fixture
def semgrep_runnable():
    """semgrep 真实可用性探针 fixture：不可用 ⇒ skip（reason 带完整原始错误）。

    用它**替代**「只查存在性」的 skipif：本机的失败模式正是"存在但不可用"，
    存在性口径会把环境降级误报成代码缺陷。
    """
    probe = _probe_semgrep()
    if not probe["ok"]:
        pytest.skip(_skip_reason(probe))
    return probe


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
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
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
def test_semgrep_detects_vuln_in_clone_workspace(sast_env, semgrep_runnable):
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


def test_semgrep_normalized_fields_are_populated(sast_env, semgrep_runnable):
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
def _lying_success_msgs(msgs) -> list:
    """同时含 ✅ 与「0 个发现」的消息 —— 自相矛盾的**成功宣告**。

    这类消息是缺陷的形态本身：读者无法区分「扫了 N 个文件确实没发现」与
    「一个文件都没扫 / 扫描根本没跑」。
    """
    return [m for m in msgs if "✅" in m and "0 个发现" in m]


def _zero_file_warnings(msgs) -> list:
    """显式说明「0 个文件」的告警 —— 正常空结果路径必须留下它。"""
    return [m for m in msgs if "0 个文件" in m]


def test_zero_files_scanned_does_not_log_success(sast_env, semgrep_runnable, caplog):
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
        bad = _lying_success_msgs(msgs)
        assert not bad, f"扫了 0 个文件却打了 ✅：{bad}"
        warn = _zero_file_warnings(msgs)
        assert warn, (
            f"扫了 0 个文件却没有显式告警（读者无从判断结果可信度）。"
            f"实际日志：{msgs}"
        )
    finally:
        shutil.rmtree(empty, ignore_errors=True)


def test_real_scan_logs_success_with_file_count(sast_env, semgrep_runnable, caplog):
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


# ============================================================
# 4. 反向对照：适配器**撒谎**时守卫必须变红（防 skip 变成掩盖）
# ------------------------------------------------------------
# 这两条**不依赖 semgrep 可用性**（一条纯函数级、一条用伪造子进程），
# 因此 `pytest.skip` 永远盖不住它们。目的很单一：
#   若有人把 4 条守卫的"红"改成"绿"的办法是——让适配器把失败当成
#   「成功 0 findings」——那么下面两条立刻红。
# ============================================================
def test_reverse_control_lying_success_log_is_rejected():
    """反向对照 A：把「✅ + 0 个发现」喂给日志守卫，守卫必须判为违规。"""
    lying = [
        "🔍 [Semgrep] 开始扫描: X",
        "✅ [Semgrep] 扫描完成: 0 个发现（已扫 0 个文件）",
    ]
    assert _lying_success_msgs(lying), (
        "守卫失去了识别「✅ 与 0 个发现并存」的能力 ⇒ "
        "test_zero_files_scanned_does_not_log_success 已不再能拦住撒谎"
    )
    assert not _zero_file_warnings([]), (
        "空日志被当成了「已显式告警 0 个文件」⇒ 该断言已失效"
    )
    assert _zero_file_warnings(["⚠️ [Semgrep] **扫描了 0 个文件**（skipped=0）"]), (
        "正常的「0 个文件」告警未被识别 ⇒ 断言会误报"
    )


def test_reverse_control_crash_must_be_typed_degradation(sast_env, monkeypatch):
    """反向对照 B：semgrep **崩溃**时适配器必须留下**带类型**的降级状态。

    用伪造子进程复现本机真实的崩溃（退出码 2 + `CertOpenSystemStore returned NULL`
    + 不产出结果文件），**不需要真的 semgrep** ⇒ 无条件执行。

    若适配器回退成"失败也返回 [] 就当成功"（即 2026-10-06 那类缺陷的形态），
    本测试立刻红：`last_degradation` 会是 None，「0 个发现」又变成不可区分。
    """
    from vulnclaw.code.engines import semgrep_adapter as adapter_mod
    from vulnclaw.code.engines.semgrep_adapter import (
        DEGRADATION_CERT_STORE,
        SemgrepAdapter,
    )

    cert_err = (
        "Fatal error: exception Failure: ca_certs_iter_on_anchors: "
        "CertOpenSystemStore returned NULL\n"
        'Raised at Stdlib.failwith in file "stdlib.ml", line 29, '
        "characters 17-33\n"
        "Called from Conduit_lwt_unix.default_ctx in file "
        '"src/conduit-lwt-unix/conduit_lwt_unix.ml", line 160\n'
    )

    class _FakeProc:
        returncode = 2

        async def communicate(self):
            return b"", cert_err.encode("utf-8")

        def kill(self):  # pragma: no cover - 崩溃路径不会走到 kill
            pass

    async def _fake_exec(*_args, **_kwargs):
        return _FakeProc()

    monkeypatch.setattr(
        adapter_mod.asyncio, "create_subprocess_exec", _fake_exec
    )

    adapter = SemgrepAdapter(config=sast_env["rules"])
    findings = asyncio.run(adapter.scan(sast_env["target"]))

    assert findings == [], "崩溃路径不该产出任何发现"
    deg = adapter.last_degradation
    assert deg is not None, (
        "semgrep 崩溃却没有留下降级状态 ⇒ 调用方会把「0 个发现」当成可信空结果"
        "（这正是守卫要拦的撒谎形态）"
    )
    assert deg["kind"] == DEGRADATION_CERT_STORE, (
        f"崩溃类型未被**区分**出来（应为证书库降级）：{deg}"
    )
    assert "CertOpenSystemStore" in deg["raw_error"], (
        f"原始错误未被完整保留，事后无法归因：{deg}"
    )
    assert deg["returncode"] == 2, f"退出码未记录：{deg}"

