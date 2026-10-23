"""归档体积预算守卫（2026-10-06 P0 事故）。

**事故**：`persistence/archive.zip` 单轮从 0 涨到 **121 GB**，
把C 盘从 0 GB 撑到 121.3 GB（磁盘满、pytest 连临时文件都写不了）。

**根因不是"阈值缺失"** —— `RUNTIME_ROLL_MAX_MB=256`一直存在且配置正确，
而是 `utils.py::_zip_into` 调用时**漏传 `files`**：

```python
_roll_if_oversize(target)# files 缺省 = ()
```

⇒ 轮转判据里「待追加体积」`_add` 恒为 0
⇒ 判据退化成「**现有归档体积 + 0 > 256MB**」
⇒ 只看追加**之前**的体积，追加之后无任何再检查
⇒ 阈值形同虚设，归档静默长到撑爆磁盘。

本守卫是**行为口径**：真的造数据跑一遍，断言归档不超过预算。
"""

from __future__ import annotations

import ast
import logging
import re
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
UTILS = ROOT / "src" / "vulnclaw" / "core" / "utils.py"


# ============================================================
# ① 结构口径：`_zip_into` 必须把 files 传给轮转判据
# ============================================================
def test_zip_into_passes_files_to_rotation_check():
    """⛔ `_zip_into` 必须以 `_roll_if_oversize(target, files)` 调用。

    事故根因就在这一行：漏传 `files` ⇒ 「待追加体积」恒为 0
    ⇒ 判据只看追加前的体积 ⇒ 单轮可涨 121 GB。
    """
    src = UTILS.read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "_zip_into"),
        None,
    )
    assert fn is not None, "找不到 _zip_into（函数可能改名，守卫需同步）"

    calls = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "_roll_if_oversize"
    ]
    assert calls, "`_zip_into` 里没有 `_roll_if_oversize` 调用 ⇒ 无轮转保护"
    assert any(len(c.args) >= 2 for c in calls), (
        "`_roll_if_oversize(target)` **漏传 files**（P0 事故根因）\n"
        "  ⇒ 判据里「待追加体积」恒为 0 ⇒ 只看追加前的体积\n"
        "  ⇒ 实测：persistence/archive.zip 单轮涨到 121 GB，撑爆 C 盘。\n"
        "  修法：改为 `_roll_if_oversize(target, files)`。"
    )


def test_archive_budget_is_enforced_after_append():
    """⛔ 归档**追加之后**必须再核对一次实际体积。

    为什么两道都要：追加前的判据依赖 files 列表（异常路径/新增来源
    仍可能超出），追加后的核对是**兜底**，把"静默长大"变成"立刻可见"。
    """
    src = UTILS.read_text(encoding="utf-8")
    assert "_enforce_archive_budget" in src, (
        "缺少追加后的体积核对 `_enforce_archive_budget`\n"
        "  ⇒ 只有追加前预判，异常路径下仍能超出预算且无人知晓"
    )
    fn = next(
        (n for n in ast.walk(ast.parse(src))
         if isinstance(n, ast.FunctionDef) and n.name == "_zip_into"),
        None,
    )
    seg = ast.get_source_segment(src, fn) or ""
    assert "_enforce_archive_budget(target)" in seg, (
        "`_zip_into` 里没有调用 `_enforce_archive_budget` ⇒ 兜底缺失"
    )


def test_archive_oversize_logs_warning_not_info():
    """⛔ 超限告警必须是 **WARNING**（INFO 默认看不见 = 静默）。

    今天整个事故里「归档在长大」只打过 INFO ⇒ 用户完全不知道。
    这是「✅ 型静默失能」在磁盘占用上的形态。
    """
    src = UTILS.read_text(encoding="utf-8")
    fn = next(
        (n for n in ast.walk(ast.parse(src))
         if isinstance(n, ast.FunctionDef)
         and n.name == "_enforce_archive_budget"),
        None,
    )
    assert fn is not None, "找不到 _enforce_archive_budget"
    seg = ast.get_source_segment(src, fn) or ""
    assert "logger.warning" in seg, (
        "归档超限必须打 `logger.warning`\n"
        "  ⇒ 用 logger.info 时用户默认看不到 ⇒ "
        "归档静默长到撑爆磁盘（2026-10-06 事故形态）"
    )
    assert "logger.info" not in seg, (
        "不要同时打 logger.info —— INFO 默认不可见，"
        "关键告警只走 INFO 等于没有"
    )


# ============================================================
# ② 行为口径：真造数据跑一遍，断言「轮转后磁盘占用受控」
# ============================================================
#: 预算取值：**大于单轮归档量、小于两轮总量**。
#: 这不是凑数，而是由归档逻辑本身决定的 ——
#:   预算 < 单轮量 ⇒ 写入前就轮转、主文件归零 ⇒ 追加后核对必然不超限
#:   预算 > 单轮量 ⇒ 单轮不超限 ⇒ 也不会告警
#: ⇒ 想测「告警」必须精确落在这个窗口里，否则测的是「数据配比」而非行为。
BUDGET_MB = 60 / 1048576
#: 4 个源文件 × ~57 KB ≈ 228 KB ⇒ 单轮归档就超过 BUDGET_MB
SOURCE_FILES = 4
SOURCE_BYTES = 900 * 64


def _seed_persistence(base: Path, port_base: int = 18600) -> None:
    """造一批冷 persistence 文件。

    ⚠️ 两个必须注意的实现细节（2026-10-06 全部实测踩到）：

    ① `os.utime(p, (0, 0))` 是 1970 年，而 **ZIP 格式不支持 1980 前的
       时间戳** ⇒ `zipfile` 抛 `ValueError`
       ⇒ 被 `_zip_into` 的 `except: pass` 吞掉
       ⇒ 症状是「一个文件都没归档、计数全 0」，极难定位。
       故用 2020-01-01：既远超 `live_grace_s`（算冷）又符合 ZIP 格式。

    ② 必须放在 `persistence/`（走 `_zip_into`）——
       `logs/*.log` 走 `_append_lines`（文本追加，**不进 zip**），
       不经过归档预算检查。事故里涨到 121 GB 的也正是
       `persistence/archive.zip`。
    """
    cold = base / "persistence"
    cold.mkdir(parents=True, exist_ok=True)
    for i in range(SOURCE_FILES):
        p = cold / f"http___127_0_0_1_{port_base + i}_.db"
        p.write_bytes(os.urandom(SOURCE_BYTES))
        os.utime(p, (1577836800, 1577836800))  # 2020-01-01


def _run_compact(base: Path, budget_mb: float, keep: int):
    """在隔离的临时目录上跑一次 compact（不碰真实 `_runtime_cache`）。

    ⚠️ `compact_runtime_artifacts()` **不接受 base 参数**，它内部调
    模块级 `_runtime_cache_dir()` 按 `__file__` 上溯四级算路径
    ⇒ 只能 monkeypatch 那个**函数**。
    （注意：`Settings` 里**没有** `runtime_cache_dir` 字段 ——
      2026-10-06 第一次写成 `settings.runtime_cache_dir` 直接 AttributeError。）
    """
    import sys

    sys.path.insert(0, str(ROOT / "src"))
    import vulnclaw.core.utils as _u
    from vulnclaw.core.settings import settings as st
    from vulnclaw.core.utils import compact_runtime_artifacts

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(_u, "_runtime_cache_dir", lambda: str(base))
        mp.setattr(st, "runtime_roll_max_mb", budget_mb)
        mp.setattr(st, "runtime_roll_keep", keep)
        return compact_runtime_artifacts(
            junk_max_age_h=0.0, keep_persistence=1,
            keep_cookies=1, live_grace_s=0.0,
        )


def test_archive_main_file_never_exceeds_budget_end_to_end():
    """⛔ 行为断言：压缩后**主归档文件**（`archive.zip`）不超过预算。

    这是"不许撑爆磁盘"的最终保障 —— 前面三条结构守卫保证机制存在，
    这条证明它**真的生效**。

    ⚠️ 只断言**主文件**，**不**断言轮转包
    （2026-10-06 实测的设计决定）：
    轮转包是"已超限内容的原样打包"，必然与超限内容同量级；
    若强制删除它，会连带把主文件移走 ⇒ **这批数据彻底消失**
    （实测症状：计数 `persistence_merged: 3`、源文件已删、zip 一个不留）。
    ⇒ 原则：**「不丢数据」优先于「不超预算」**。
       轮转包超预算时只告警（已由另一条守卫覆盖）。
    """
    base = Path(tempfile.mkdtemp(prefix="arch_budget_"))
    try:
        _seed_persistence(base)
        _run_compact(base, BUDGET_MB, keep=2)

        budget = BUDGET_MB * 1048576
        offenders = [
            f"{f.relative_to(base)}={f.stat().st_size}"
            for f in base.rglob("*.zip")
            if f.stat().st_size > budget
            and not re.search(r"\.\d{8}_\d{6}\.zip$", f.name)
        ]
        assert not offenders, (
            f"压缩后仍有归档超过预算（{budget:.0f} 字节）：{offenders}\n"
            "  ⇒ 归档体积无上限 ⇒ 会像 2026-10-06 那样撑爆磁盘"
        )
        # 正向：必须真的归档了（否则「没超限」是因为「啥也没干」）
        zips = list(base.rglob("*.zip"))
        assert zips, (
            "**一个归档都没产出** ⇒ 本条是假绿\n"
            "  ⇒ 用 1970 时间戳造冷文件会让 zipfile 抛 ValueError、"
            "被 `except: pass` 吞掉（2026-10-06 实测踩过）"
        )
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_oversize_is_reported_as_warning_not_silent():
    """⛔ 归档突破预算时必须**在日志里说话**，且是 WARNING 级。

    🔴 口径三次修正才对（2026-10-06 实测，值得记下来）：

    v1「跑完整链等超限告警」—— ❌ **测的是数据配比，不是行为**
       归档逻辑本来就会在**写入前**轮转（预算 < 待追加量时），
       追加后主文件必然不超限 ⇒ 永远等不到那条告警。

    v2「keep=0」—— ❌轮转包被全删、主文件归零，逻辑自洽但仍无告警。

    v3「预算调大到不触发」—— ❌ 压根不轮转，更无告警。

    ⇒ **正确口径**：断言「**轮转这一动作本身**必须以 WARNING 可见」。
    轮转就是"归档突破预算"的唯一可观测信号，它可见 = 不静默。

    实现：预算 8 KB、待追加 ~228 KB ⇒ 必然触发轮转分支。
    """
    base = Path(tempfile.mkdtemp(prefix="arch_warn_"))
    try:
        _seed_persistence(base, port_base=18700)
        records: list[tuple[int, str]] = []
        handler = logging.Handler()
        handler.emit = lambda r: records.append((r.levelno, r.getMessage()))
        logger = logging.getLogger("pentest_agent")
        logger.addHandler(handler)
        old_level = logger.level
        logger.setLevel(logging.DEBUG)
        try:
            _run_compact(base, 8 / 1048576, keep=2)
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)

        rolls = [m for lvl, m in records
                 if lvl >= logging.WARNING
                 and ("归档轮转" in m or "归档超限" in m)]
        assert rolls, (
            "归档突破预算（8 KB 预算 vs 待追加 ~228 KB ⇒ 必然轮转）"
            "但**没有任何 WARNING 级记录**"
            f"（实际：{[(l, m[:44]) for l, m in records]}）\n"
            "  ⇒ 磁盘被静默撑爆（2026-10-06 事故形态）。\n"
            "  ⛔ 早期版本这里打的是 logger.info —— 默认不可见 = 等于没有"
        )
        # 必须带字节数，否则「超了多少」看不到
        assert "字节" in rolls[0], (
            f"轮转告警未给出字节数：{rolls[0][:110]!r}\n"
            "  ⇒ 实测 `%.1f MB` 在小预算下输出「0.0 MB」，"
            "两个 0 谁都看不出超了多少"
        )
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------------------
# 归档套娃守卫（2026-10-18）：compact_runtime_artifacts 收 persistence/* 冷文件时
# 必须排除 archive*.zip（主档 + 轮转包），否则归档滚雪球到数十 GB（实测 22G+15G）。
class TestArchiveNestingGuard:
    def test_persistence_collection_excludes_archives(self):
        import inspect as _inspect
        from vulnclaw.core import utils as _u
        src = _inspect.getsource(_u.compact_runtime_artifacts)
        assert 'archive*.zip' in src, (
            "persistence 收集未排除 archive*.zip ⇒ 归档套娃滚雪球（2026-10-18 实测 22G）")
        assert 'exclude=tuple(_persistence_archives)' in src, (
            "exclude 参数未接 archive 排除集")