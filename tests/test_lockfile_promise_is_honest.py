"""P3（体检报告复核）—— 两处「配置写了但从未生效」的诚实性守卫。

体检报告 P3 的两条，实测均成立：

1. **`mypy` 是死配置**
   - `pyproject:60` 在 dev 依赖里声明 `mypy>=1.10.0`；
   - `pyproject:183` 有 `[tool.mypy]` 块；
   - 但 `.github/workflows/ci.yml` 的 lint 步骤**只跑 ruff**，全仓 grep 不到任何
     mypy 调用；`find src -name py.typed` 为空；`strict=false`。
   - 实测 `venv/Scripts/python.exe -m mypy ...` → `No module named mypy`
     ⇒ 连本地都没装，「项目有类型检查」是纯粹的外观。

2. **`requirements-lock.txt` 承诺落空**
   - 原注释称「配合 `_runtime_cache/requirements-lock.txt` 保证 CI/本地环境可复现」；
   - 但 `_runtime_cache/` 在 `.gitignore:2` ⇒ 干净 clone 里该文件**永远不存在**；
   - 且原本**没有任何生成器**（grep `pip freeze` 零命中）。

## 处置原则

不假装已接线。两处都改成**如实标注**，并在这里钉住「不得再被写回成漂亮话」：

- mypy：配置块保留（作为将来接线的目标），但必须带 `STATUS: NOT_ENFORCED` 标注；
- lockfile：必须存在可重跑生成器 `scripts/gen_lockfile.py`，且 pyproject 注释必须
  同时出现「跨机器可复现」与「本地快照」两层区分，不得合回一句。
"""
from __future__ import annotations

import pathlib

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_PYPROJECT = _ROOT / "pyproject.toml"
_CI = _ROOT / ".github" / "workflows" / "ci.yml"
_GEN = _ROOT / "scripts" / "gen_lockfile.py"


def _read(p: pathlib.Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


# ---------------------------------------------------------------------------
# 1. mypy：配置存在但必须自述「未接线」
# ---------------------------------------------------------------------------
def test_mypy_block_declares_not_enforced():
    """`[tool.mypy]` 必须显式标注 STATUS: NOT_ENFORCED。

    RED 控制：删掉那行标注（配置块看起来"已就绪"）⇒ 本测试红。
    """
    text = _read(_PYPROJECT)
    assert "[tool.mypy]" in text, "mypy 配置块被删了 —— 若已接线请同步改本守卫"
    block = text.split("[tool.mypy]", 1)[1]
    assert "STATUS: NOT_ENFORCED" in block, (
        "`[tool.mypy]` 块缺少 `STATUS: NOT_ENFORCED` 标注 ⇒ 读者会以为类型检查已在跑。"
        "它实际从未执行过一次（CI 只跑 ruff，venv 里没装 mypy）。"
    )


def test_mypy_is_not_silently_enforced_in_ci():
    """CI 里**不得**悄悄出现 mypy 调用（要么补齐依赖+标注，要么不接）。

    RED 控制：在 ci.yml 里加一行 `mypy src`（而 venv/CI 未装）⇒ 本测试红。
    """
    if not _CI.exists():
        pytest.skip("没有 CI 配置")
    ci = _read(_CI)
    # 允许出现在注释里（说明"未接线"），但不允许作为执行命令
    active = [
        ln for ln in ci.splitlines()
        if "mypy" in ln and not ln.strip().startswith("#")
    ]
    if active:
        # 已接线：必须同时把 pyproject 的标注改成已启用，否则就是"跑了但没承认"
        assert "STATUS: ENFORCED" in _read(_PYPROJECT), (
            f"CI 里出现了 mypy 调用 {active}，但 pyproject 仍标注 NOT_ENFORCED ⇒ "
            "两边口径不一致。接线时请同时：① 补 venv/CI 依赖 ② 改标注 ③ 更新本守卫"
        )


# ---------------------------------------------------------------------------
# 1b. 注释里点名的守卫文件必须真实存在（体检反馈 #7）
# ---------------------------------------------------------------------------
def test_referenced_guard_files_actually_exist():
    """pyproject 注释里点名的 `tests/test_*.py` 必须真实存在。

    2026-10-27 修（体检反馈 #7）：`[tool.mypy]` 注释原本点名
    `tests/test_mypy_config_is_honest.py`，而该文件**从未存在**
    （glob 实测无此文件）—— 幽灵引用：读者按注释去找守卫会扑空，
    进而以为"没有守卫"。真正钉住 mypy 两条的是本文件。

    RED 控制：在 pyproject 注释里写一个不存在的 `tests/test_xxx.py` ⇒ 本测试红。

    刻意**跳过「历史叙述」行**：像「此处原写 `tests/test_xxx.py`，该文件从未存在」
    这种句子是在**记录**幽灵引用的修复过程，不是在承诺守卫存在。若一并拦截，
    以后每次写修复历史都会被自己的守卫挡住 —— 那是把守卫变成了噪音源。
    """
    import re
    # 这些词出现 ⇒ 该行是在叙述"某个引用已失效/被移除"，不是活引用。
    _HISTORICAL = ("原写", "原为", "从未存在", "幽灵", "已删", "已移除",
                   "不再引用", "历史", "曾引用")
    text = _read(_PYPROJECT)
    referenced = set()
    for ln in text.splitlines():
        s = ln.strip()
        if not s.startswith("#"):
            continue
        if any(h in s for h in _HISTORICAL):
            continue
        referenced.update(re.findall(r"tests/test_[A-Za-z0-9_]+\.py", s))
    assert referenced, (
        "pyproject 注释里一个守卫引用都没找到 —— 本守卫已失去作用对象，请复核")
    missing = sorted(r for r in referenced if not (_ROOT / r).is_file())
    assert not missing, (
        f"pyproject 注释引用了不存在的守卫文件 {missing} ⇒ 幽灵引用。"
        "要么删掉该引用，要么把守卫真的建出来。")


# ---------------------------------------------------------------------------
# 2. lockfile：必须有可重跑生成器 + 承诺拆成两层
# ---------------------------------------------------------------------------
def test_lockfile_generator_exists_and_is_runnable():
    """`scripts/gen_lockfile.py` 必须存在，且带 `--check` 自查入口。"""
    assert _GEN.exists(), (
        "缺少 `scripts/gen_lockfile.py` ⇒ `_runtime_cache/requirements-lock.txt` "
        "在干净 clone 里无法重建（体检 P3 原病灶：承诺落空且无生成器）"
    )
    src = _read(_GEN)
    assert "--check" in src, "生成器缺少 `--check` 自查入口 ⇒ 无法做漂移检测"
    assert "_runtime_cache" in src, "生成器没指向 `_runtime_cache/requirements-lock.txt`"


def test_lockfile_promise_is_split_into_two_layers():
    """pyproject 注释必须区分「跨机器可复现」与「本地快照」，不得合回一句。"""
    text = _read(_PYPROJECT)
    head = text.split("[project.optional-dependencies]", 1)[1].split("dev = [", 1)[0]
    assert "跨机器可复现" in head, (
        "pyproject 的 dev 依赖注释没有说明「跨机器可复现由什么保证」⇒ "
        "读者会以为 lock 文件负责它，而 lock 文件在 gitignore 里"
    )
    assert "本地环境快照" in head or "本地排障" in head, (
        "pyproject 的 dev 依赖注释没有说明 lock 文件的真实定位（本地快照/排障）"
    )
    assert "gen_lockfile" in head, (
        "pyproject 的 dev 依赖注释没有指向生成器 `scripts/gen_lockfile.py` ⇒ "
        "读者不知道该怎么重建这个文件"
    )


def test_lockfile_header_states_it_is_not_committed():
    """生成出的 lock 文件必须自述「不入库、不构成跨机器保证」。"""
    out = _ROOT / "_runtime_cache" / "requirements-lock.txt"
    if not out.exists():
        pytest.skip("尚未生成（跑 scripts/gen_lockfile.py 后本断言生效）")
    head = "\n".join(out.read_text(encoding="utf-8", errors="replace").splitlines()[:10])
    assert "不入库" in head, f"lock 文件头未声明不入库；实际头: {head[:200]}"
    assert "不构成" in head, f"lock 文件头未否认跨机器保证；实际头: {head[:200]}"
