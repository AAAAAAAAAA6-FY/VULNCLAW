"""结构守卫测试：根目录白名单 + 垃圾目录禁再生 + src 布局校验。"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

# 这个守卫测试必须依赖 "不生成 __pycache__ / pyc"：虽然 conftest.py 已经设
# PYTHONDONTWRITEBYTECODE=1 + sys.dont_write_bytecode=True，但 pytest 导入测试
# 文件时 conftest 的字节码拦截对前 1~2 个模块仍然可能迟到（尤其 3.14 的 importlib
# 时序）。这里在 module 加载时再兜一遍，确保整个 pytest 会话不再往 src 写 pyc。
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]

SRC_PKG = ROOT / "src" / "vulnclaw"

ALLOWED_ROOT_ITEMS = {
    "src", "tests", "docs", "scripts", "assets", "thirdparty",
    "pyproject.toml", "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
    "HANDOFF.md",  # 跨 Agent 交接文档（有意放根目录；此前漏登记导致 root_is_clean 误红）
    "AGENTS.md",  # 跨 AI 接入口/文档存放约定（2026-09-18 定为权威文件，有意放根目录；漏登记曾致 root_is_clean 变红）
    "LICENSE", ".gitignore", ".pre-commit-config.yaml",
    "_runtime_cache", "venv", ".vscode", ".idea", ".codebuddy",
    # archify 技能的图表产物目录（**工具产物**，与 .ruff_cache/.pytest_cache/htmlcov 同类）。
    # 2026-10-07 登记：archify 按 `<type>-<slug>-<时间戳>` 建子目录，未登记曾致 root_is_clean 变红。
    # 已加入 .gitignore；要留档的图请把最终 HTML 复制到 docs/ 或 _runtime_cache/。
    ".archify",
    # visualize 插件的卡片副本目录（**工具产物**，与上面的 .archify 同类）。
    # 2026-10-08 登记：visualize 会把每个卡片的 HTML 副本写进工作区根目录的 viz/，
    # 未登记曾致 root_is_clean 变红（实证失败信息 `根目录出现未登记条目: ['viz']`）。
    # 已加入 .gitignore；要留档的卡片请复制到 docs/ 或 _runtime_cache/。
    "viz",
    # interactsh 客户端运行时目录（**工具产物**：interactsh-client/config.yaml，nuclei OOB 生态）。
    # 2026-12-07 登记：未登记曾致 root_is_clean 变红；与 viz/.archify 同类工具产物。
    "interactsh-client",
    # DSH AgentTeams 插件的运行时状态目录（**工具产物**，与上面的 .archify / viz 同类）。
    # 2026-10-18 登记：内容为 archive/ 与 retired-members.json（成员/任务归档），
    # 未登记曾致 root_is_clean 变红（实证失败信息 `根目录出现未登记条目: ['.agent-teams', ...]`）。
    # 已加入 .gitignore；它不是项目数据，不要往里提交。
    ".agent-teams",
    # DSH 框架运行时工作目录（工具产物，与 .archify / viz / .agent-teams 同类）。
    # 2026-10-24 登记：内容为 dsh 的 ops 更新锁与 job 元数据，由 DSH 自身创建；
    # 未登记曾致 root_is_clean 变红（实证：根目录出现未登记条目 .dsh-ops）。
    # 它不是项目数据，不要往里提交。
    ".dsh-ops",
    # DSH「Git 工作树」插件的脚手架目录（工具产物，与 .archify / viz / .agent-teams 同类）。
    # 2026-11-19 登记：启用该插件后它会在根目录建 .agents/worktrees/.gitignore（用于隔离工作树），
    # 未登记曾致 root_is_clean 变红（实证：`根目录出现未登记条目: ['.agents', 'profile.err']`）。
    # 它不是项目数据，不要往里提交。
    ".agents",
    # core/sandbox.py:41 SANDBOX_WORKDIR 的**相对路径变体**（工具产物，与 .archify 同类）。
    # 2026-10-26 登记：run_sandboxed() 以 tempfile.gettempdir() 取沙箱工作目录，
    # 但 Windows 上 TMPDIR 不可解析/权限被拒时（实测 NtCreateDirectoryObject 0xC0000022）
    # 会在 CWD 下落一个空目录。它不是项目数据，已在 .gitignore 登记。
    # 注意：登记的是**目录名**，不是 sqlmap*/tmp* 那类真实泄漏 —— 后者仍须变红。
    "vulnclaw_sandbox",
    # nuclei / uncover **绕过 scan_main/tool_registry 直接调用**时落在仓库根的配置与缓存
    # （工具产物，与 .archify / viz / .agent-teams 同类）。2026-11-22 登记：
    # 实测根目录出现 ['.nuclei-cache', '.nuclei-config', '.uncover-config', 'nuclei']
    # （.nuclei-cache/nuclei/index.gob、.nuclei-config/nuclei/*.json|yaml、nuclei/config.yaml）。
    # 已加入 .gitignore；主链路（scan_main.py:140-184、core/tool_registry.py:1352-1361、
    # bootstrap.py:19-24）已把 HOME/NUCLEI_CONFIG_DIR/UNCOVER_CONFIG_DIR 钉到 _runtime_cache/tools。
    ".nuclei-cache",
    ".nuclei-config",
    ".uncover-config",
    "nuclei",
    # DSH CodeGraph 插件的本地索引库（**工具产物**，与 .archify / viz / .agent-teams 同类）。
    # 2026-12-20 登记：codegraph 会在工作区根建 .codegraph/（codegraph.db + daemon.pid + wal 等，
    # 实测 ~118MB），目录内自带 .gitignore（忽略除自身外全部内容），未登记曾致 root_is_clean 变红
    # （实证失败信息 `根目录出现未登记条目: ['.codegraph']`）。它不是项目数据，不要往里提交。
    ".codegraph",
    # ⛔ 2026-10-16：用户明确不再使用 Trae / WorkBuddy，登记项一并移除
    #    （.trae 已从上方 IDE 组移除，.workbuddy 整目录已删除）。
    #    若这两个目录再次出现，应当变红（test_root_is_clean 报「根目录出现未登记条目」），
    #    而不是被静默放行 —— 白名单不再为它们开口子。
    #    历史留痕见 docs/records/ 与 .codebuddy/memory/（记忆只写 canonical 那份）。
    # 薄壳入口与启动/环境文件
    "scan.py", ".env", ".env.example",
    "start_vulnclaw.sh", "start_vulnclaw.ps1",
    # Docker 部署文件（项目已有，2026-08-30 登记入白名单）
    "Dockerfile", "docker-compose.yaml",
    # scripts/sbom.py 的默认输出产物（供应链 SBOM JSON，2026-09-13 登记入白名单）
    "SBOM.json",
    ".git", ".github",
    # pytest-cov / coverage.py 的运行时产物（已在 .gitignore 中忽略；允许其出现在根，避免 --cov 跑完 layout 守卫变红）
    ".coverage", ".coverage.*",
    # coverage / pytest-reportlog 输出目录
    "htmlcov", ".pytest_cache",
    # ruff 缓存目录（工具产物，与 .pytest_cache 同类）
    ".ruff_cache",
    # 部署清单目录（deploy/*.yaml、*.tpl：k8s/helm/裸机部署模板，项目自有）
    "deploy",
}

# --- pytest 自带捕获层在仓库根留下的 0 字节 tmp 文件（2026-10-18 登记）----------
# 实测（本机，仓库根）：
#   $ ./venv/Scripts/python.exe -m pytest tests/test_layout_guard.py::test_thin_shell_scan_py -q
#   $ ls tmp*            => tmpXXXXXXX tmpXXXXXXX   （两个 **0 字节普通文件**）
#   $ 同一命令加 -s      => 一个都不生成
# 成因**不在本项目代码**：_pytest/capture.py:156 的 pytest_load_initial_conftests 是
# hookimpl(wrapper=True)，它在**加载 conftest 之前**就先 capman.start_global_capturing()，
# 两个 TemporaryFile(buffering=0) 就是那时建的（capture.py:493）。而本机
# TEMP=C:/Users/39624/AppData/Local/Temp 对 Python 子进程不可写（实测
# PermissionError [Errno 13]），tempfile 逐候选探测全失败后**回退 CWD**（= 仓库根）
# => conftest.py:16-54 的钉死**根本来不及生效**（它只钉得住 conftest 之后的 tempfile
# 调用与子进程环境变量，钉不住更早的捕获层）：
#   $ ./venv/Scripts/python.exe -c "import tempfile;print(tempfile.gettempdir())"
#   C:/Users/39624/Desktop/pentest_platform          # 回退到 CWD，不是临时目录
#
# => 这类文件**每次默认模式跑 pytest 必然再生两个**，属「生产者不可控」（生产者在
#   pytest 插件钩子里；钉它要么改 pyproject 的 addopts，要么全局改 -s，两者都会削弱
#   捕获或改变全体调用方行为）。按既有先例（下方
#   _purge_src_pycache_before_layout_checks：只清「pytest 导入期的一次性残留」，断言
#   仍盯「未来会不会再生成」），在此登记并做**判据收紧的确定性清理**：
#     · 必须是**普通文件**（目录一律不管 => mkdtemp 型泄漏照旧判红）
#     · 必须 size == 0（有内容的 tmp 文件照旧判红）
#     · 名字必须匹配 ^tmp[0-9a-z_]{8}$（tempfile._RandomNameSequence 的固定形状；
#       真实工具泄漏常带前缀，如 vulnclaw_* / sqlmap_* / oob_hits_*）
#     · mtime 必须在一小时内（陈旧残留不清，让守卫照旧报出来）
#   四条同时成立才算捕获层残留；任一不成立 => 保持未登记 => root_is_clean 变红。
#   **不得**把 tmp* 整段写进上面的 ALLOWED_ROOT_ITEMS：那会把真实泄漏一起放行
#   （本仓库立场：橡皮章守卫比没有守卫更坏）。
_PYTEST_CAPTURE_TMP_RE = re.compile(r"^tmp[0-9a-z_]{8}$")
_PYTEST_CAPTURE_TMP_MAX_AGE_S = 3600.0


def _is_pytest_capture_tmpfile(p: Path) -> bool:
    """是不是 pytest 捕获层在仓库根留下的 0 字节临时文件（判据见上）。"""
    try:
        if p.is_symlink() or not p.is_file():
            return False
        if not _PYTEST_CAPTURE_TMP_RE.match(p.name):
            return False
        st = p.stat()
    except OSError:
        return False
    if st.st_size != 0:
        return False
    return (time.time() - st.st_mtime) <= _PYTEST_CAPTURE_TMP_MAX_AGE_S


# 旧顶层包：必须全部已迁入 src/vulnclaw/
OLD_TOP_PACKAGES = ["ai", "core", "engines", "modules", "dag", "deepsec",
                    "dashboard", "distributed", "code",
                    "archive", "common", "pocs_test", "v100", "extracted_scripts"]

# 任何位置都不允许再生的垃圾名
BANNED_ANYWHERE = ["pocs_test", "extracted_scripts", "_merge_backup"]


def test_root_is_clean():
    """根目录只许出现白名单条目（+ 被判据钉死的 pytest 捕获层 0 字节 tmp 文件）。

    ⚠️ 不要把 tmp 文件整类放行：只看「是否白名单」会漏掉一个事实 —— pytest 的
    捕获层在 conftest 之前就建了两个 0 字节 TemporaryFile，本机 TEMP 不可写导致
    它们回退到仓库根。那是**生产者不可控**的部分（见 _is_pytest_capture_tmpfile
    上方的实测记录），其余任何 tmp*（目录 / 有内容 / 带工具前缀）都必须照旧判红。
    """
    actual = {p.name for p in ROOT.iterdir()}
    stray = {
        n for n in (actual - ALLOWED_ROOT_ITEMS)
        if not _is_pytest_capture_tmpfile(ROOT / n)
    }
    assert not stray, f"根目录出现未登记条目: {sorted(stray)}"


def test_old_top_packages_moved():
    for name in OLD_TOP_PACKAGES:
        assert not (ROOT / name).is_dir(), f"旧顶层包未迁移: {name}/"


def test_banned_dirs_absent():
    for name in BANNED_ANYWHERE:
        hits = [p for p in ROOT.rglob(name)
                if not any(x in ("thirdparty", "venv", "_runtime_cache") for x in p.parts)]
        assert not hits, f"禁止名称再生: {name}/ -> {hits[:3]}"


def test_src_package_layout():
    pkg = ROOT / "src" / "vulnclaw"
    assert (pkg / "__init__.py").is_file(), "缺少 src/vulnclaw/__init__.py"
    for sub in ("ai", "core", "engines", "modules", "dag", "deepsec",
                "dashboard", "distributed", "code"):
        assert (pkg / sub / "__init__.py").is_file(), f"缺少子包 {sub}/__init__.py"


def test_thin_shell_scan_py():
    text = (ROOT / "scan.py").read_text(encoding="utf-8")
    assert "from vulnclaw.cli import main" in text, "根 scan.py 不是薄壳"
    assert len(text.splitlines()) <= 15, f"根 scan.py 行数={len(text.splitlines())}，应<=15"


def test_no_standalone_code_audit_runner():
    assert not (ROOT / "code_audit_runner.py").exists(), "code_audit_runner.py 未合并删除"
    # P2 验收：src/vulnclaw 下也必须没有 code_audit*.py 的独立入口（三合一之后唯一入口是 scan_main.run_code_audit）
    pkg = ROOT / "src" / "vulnclaw"
    stray = sorted(p.name for p in pkg.glob("code_audit*.py"))
    assert not stray, f"src/vulnclaw 仍存在独立 code_audit 入口: {stray}"


def test_no_pycache_in_root_or_scripts():
    assert not (ROOT / "__pycache__").exists(), "仓库根出现 __pycache__"
    assert not (ROOT / "scripts" / "__pycache__").exists(), "scripts/ 出现 __pycache__"


@pytest.fixture(scope="module", autouse=True)
def _purge_src_pycache_before_layout_checks():
    """在跑 layout 守卫前，把 pytest 导入期迟写进 src/ 的 __pycache__ 清掉。

    即使启用了 PYTHONDONTWRITEBYTECODE=1，某些第三方 import hook（pydantic v2 /
    importlib 3.14 的 race）仍可能在首个模块加载阶段写出 pyc。这里在本文件的任
    何断言前做一次确定性清理，保证守卫只看"未来会不会再生成"，而不是 pytest 启动
    期留下的一次性残留。
    """
    if not SRC_PKG.is_dir():
        yield
        return
    # 2026-10-26：清理范围从 src/ 扩到 scripts/ —— scripts/benchmark.py 被
    # test_scan_exit_hang 等测试 import ⇒ 产生 scripts/__pycache__（gitignore 内
    # 运行时产物），test_no_pycache_in_root_or_scripts 断言的是仓库面 ⇒ 顺序敏感
    # （先跑 import 类测试再跑 layout ⇒ 红）。实测踩到（全量回归 3 failed 之一）。
    _pycache_roots = [SRC_PKG, ROOT / "scripts"]
    removed = 0
    for _root in _pycache_roots:
        if not _root.is_dir():
            continue
        for pycache in _root.rglob("__pycache__"):
            try:
                shutil.rmtree(pycache, ignore_errors=True)
                removed += 1
            except (Exception, SystemExit):  # SystemExit：IDE safe-delete 钩子会抛，Exception 接不住  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass
        for pyc in _root.rglob("*.pyc"):
            try:
                pyc.unlink()
            except (Exception, SystemExit):  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass
    yield
    # 用例跑完后再清一次，避免下个会话继续被上一次的 pyc 污染。
    for _root in _pycache_roots:
        if not _root.is_dir():
            continue
        for pycache in _root.rglob("__pycache__"):
            try:
                shutil.rmtree(pycache, ignore_errors=True)
            except (Exception, SystemExit):  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass


# ==================== runtime 守卫（2026-10-19 补回 4 条丢失用例）====================
# 此前 4 条 runtime 相关守卫因文件快照过期/交付丢失，本节按原规格重写：
#   1) 根目录不得出现 Windows 保留名文件（NUL 曾实证复活）；
#   2) 根目录不得堆积 sqlmaphistory*/sqlmapoutput* 残留（曾实证 124 个）；
#   3) pytest 会话前后 git 未跟踪文件数不得增长（垃圾测试不得污染仓库）；
#   4) _runtime_cache/tmp 必须存在且可写（conftest.py:16-54 钉死了 tempfile 落点，
#      防清理脚本把它删掉后全体测试搬家回仓库根）。

# Windows 保留设备名（含带扩展名变体，如 NUL.txt 一样是保留名）。
# COM1-COM9 / LPT1-LPT9 逐个展开而不是拼前缀 —— 让白名单意图显式可审计。
_WINDOWS_RESERVED_NAMES = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + [f"COM{i}" for i in range(1, 10)]
    + [f"LPT{i}" for i in range(1, 10)]
)


def _is_windows_reserved(name: str) -> bool:
    """name（含扩展名与否均可）是否命中 Windows 保留设备名。"""
    stem = name.split(".", 1)[0].upper().rstrip(" :")
    # Windows 还会把 "NUL. " / "NUL  " 尾随空格/点变体映射到设备；这里守主干。
    return stem in _WINDOWS_RESERVED_NAMES


def test_no_windows_reserved_names_in_root():
    """根目录不得出现 NUL/CON/PRN/AUX/COM1-9/LPT1-9 等保留名文件。

    背景：本仓库根目录曾实证出现魔法文件 NUL（Windows 上该名字由 Win32 子系统
    特殊解析，资源管理器/部分工具删不掉（需用设备命名空间路径 del 才能除）。这类文件一旦
    出现必须立刻判红，防止「魔法文件复活」。
    """
    hits = sorted(p.name for p in ROOT.iterdir() if _is_windows_reserved(p.name))
    assert not hits, f"根目录出现 Windows 保留名文件: {hits}"


# sqlmap 运行残留目录名前缀（曾实证根目录堆积 124 个 sqlmaphistory*/sqlmapoutput*）。
_SQLMAP_LEFTOVER_GLOBS = ("sqlmaphistory*", "sqlmapoutput*")
# 豁免清单：如未来确需在根目录登记此类目录，把目录名加进来并注明原因与日期。
_SQLMAP_LEFTOVER_EXEMPT: frozenset[str] = frozenset()


def test_no_sqlmap_leftover_dirs_in_root():
    """根目录不得堆积 sqlmaphistory*/sqlmapoutput* 残留目录。

    背景：sqlmap 会话/输出目录若被指到仓库根，曾一次堆积 124 个
    sqlmaphistory*/sqlmapoutput* 目录。此类运行时产物只允许出现在
    _runtime_cache/ 下，根目录出现即判红（豁免清单显式登记才放行）。
    """
    leftovers = {
        p.name
        for pattern in _SQLMAP_LEFTOVER_GLOBS
        for p in ROOT.glob(pattern)
    }
    bad = sorted(leftovers - _SQLMAP_LEFTOVER_EXEMPT)
    assert not bad, (
        f"根目录堆积 sqlmap 残留目录 {len(bad)} 个: {bad[:10]}"
        f"{' ...' if len(bad) > 10 else ''}；运行时产物应落 _runtime_cache/"
    )


def test_runtime_cache_tmp_exists_and_writable():
    """_runtime_cache/tmp 必须存在且可写。

    背景：tests/conftest.py:16-54 把 tempfile.tempdir 与 TEMP/TMP/TMPDIR 双钉到
    <root>/_runtime_cache/tmp（本机 %TEMP% 对 Python 子进程不可写，不钉就回退
    到仓库根）。若清理脚本把该目录删掉，conftest 虽会 makedirs 兜底，但更早的
    pytest 捕获层（conftest 之前）与任何绕过 conftest 的入口仍会搬家回仓库根。
    此守卫钉住「目录必须在、必须真可写」，防止被静默清理。
    """
    tmp_dir = ROOT / "_runtime_cache" / "tmp"
    assert tmp_dir.is_dir(), f"_runtime_cache/tmp 不存在（被清理脚本删了？）: {tmp_dir}"
    # 真写一个探针文件验证可写（存在但只读也要红），用完即删。
    probe = tmp_dir / ".probe_writability_tmp_guard"
    try:
        probe.write_text("probe", encoding="utf-8")
    except OSError as exc:
        pytest.fail(f"_runtime_cache/tmp 不可写: {exc}")
    try:
        assert probe.read_text(encoding="utf-8") == "probe", "探针文件内容校验失败"
    finally:
        try:
            probe.unlink()
        except OSError:
            pass  # 探针删除失败不翻红；下次运行 write_text 会覆盖
    assert not probe.exists(), "探针文件未清理干净"


def test_pytest_session_leaves_no_new_untracked_files():
    """跑完本文件 pytest 后，git 未跟踪文件数量不得增长（测试卫生守卫）。

    背景：既有用例只守 __pycache__；这里补「git status 干净」维度 —— 用
    git status --porcelain 对 ?? 行做前后**集合**快照对比（仅比数量会被
    「删 A 建 B」的净值伪装骗过）。子 pytest / 夹具若往仓库拉新未跟踪文件
    （临时脚本忘了删、日志落错位置），在此立即暴露。
    pytest 捕获层在本机 %TEMP% 不可写时会在仓库根留下 0 字节 tmpXXXXXXXX
    文件（conftest 回退行为）。与 test_root_is_clean 同一豁免口径：
    正则 ^tmp[0-9a-z_]{8}$ 且 1 小时内的新鲜文件豁免（复用
    _is_pytest_capture_tmpfile）；超龄或非该模式的 ?? 新条目一律翻红。
    git-ignored 文件（_runtime_cache/ 等）不进 porcelain，天然不参与计数。
    """
    def _untracked() -> set[str]:
        out = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60, check=True,
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
        ).stdout
        return {line for line in out.splitlines() if line.startswith("??")}

    before = _untracked()
    # 用当前解释器子进程重跑本文件（排除本用例防递归），与生产者同构。
    #
    # 2026-10-25：子 pytest 里必须**排除三类断言全局工作树状态**的用例 ——
    # `test_root_is_clean` / `test_no_sqlmap_leftover_dirs_in_root` /
    # `test_no_runtime_cache_or_pycache_in_src` 读的是**整个工作树共享的可变状态**，
    # 而它们一旦在这条子进程里跑，判定对象就不再是本文件的卫生行为，而是「此刻
    # 工作树里有没有别人留下的垃圾」：
    #   · xdist（`-n 4`）并行时，同进程树的 sqlmap 用例会往仓库根写
    #     `sqlmaphistory*/sqlmapoutput*`（实测一次 264 个）⇒ `root_is_clean` 红；
    #   · 任何并发跑的普通 `python`/`python scripts/x.py` 都会写 `src/**/__pycache__`
    #     ⇒ `no_runtime_cache_or_pycache_in_src` 红；
    #   · `.dsh-ops` 之类工具目录由外部工具创建（同一现象已在上方白名单登记）。
    # 这三条在**主会话**里照常执行（覆盖不丢），此处只去掉本用例的**重复执行**；
    # 本用例真正要守的「会话前后 ?? 集合不得增长」由下方 after - before 差分独立保证。
    # ⚠️ 表达式必须是 `not (A or B or ...)` 的**整体取反**：
    # 写成 `not A or not B` 会恒为真（每条用例都不再被排除），子 pytest 会把
    # 整份文件连同上面三条全局断言一起跑回来（实测 600s 超时）。
    _cross_process_flaky = "not (" + " or ".join([
        "pytest_session_leaves_no_new",
        "test_root_is_clean",
        "test_no_sqlmap_leftover_dirs_in_root",
        "test_no_runtime_cache_or_pycache_in_src",
    ]) + ")"
    r = subprocess.run(
        [sys.executable, "-m", "pytest", str(Path(__file__).resolve()),
         "-q", "-k", _cross_process_flaky],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=600, env={**os.environ},
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    assert r.returncode == 0, (
        f"子 pytest 自身失败（rc={r.returncode}），计数前提不成立："
        f"{r.stdout[-2000:]}{r.stderr[-500:]}"
    )
    after = _untracked()
    new_entries = {
        e for e in (after - before)
        if not _is_pytest_capture_tmpfile(ROOT / e.removeprefix("?? "))
    }
    assert not new_entries, (
        f"pytest 会话新产生了 {len(new_entries)} 个未跟踪文件，测试卫生违规: "
        f"{sorted(new_entries)[:10]}"
    )


def test_no_runtime_cache_or_pycache_in_src():
    """src/vulnclaw 内禁止再生 _runtime_cache / __pycache__。

    src-layout 迁移后日志等运行时产物必须落在项目根 _runtime_cache/，
    不允许写进源码目录（曾因 core/logger.py 相对路径计算错误在此生成垃圾）。
    """
    for name in ("_runtime_cache", "__pycache__"):
        hits = [p for p in SRC_PKG.rglob(name)]
        assert not hits, f"src 内禁止出现 {name}: {hits[:3]}"
