# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：`-id` 指定的 CVE 模板必须真的在已加载的模板集合里。

## 事故（2026-11-05 03:19:51，testasp 实扫）

```
[03:19:50] 🧬 [Nuclei] 模板按子目录细化加载 16 个（含 cves=False；http/cves 独占 4320 模板，默认走 -id 定向复扫）
[03:19:50] 🧬 [Nuclei] 启动: target=… ids=CVE-2025-13315,CVE-2023-6989,… timeout=120s
[03:19:51] 🧬 [Nuclei] 覆盖度 9223372036854775808%（0/0 请求，errors=0，matched=0）
[03:19:51] [FTL] Could not run nuclei: no templates provided for scan
[03:19:51] 🎯 [CVE任务] 未命中（12 个 CVE 模板均无匹配）
```

**「12 个 CVE 模板均无匹配」是谎报。** 真相是**一条 CVE 模板都没加载**：

- `2026-11-01` 的性能事故定下「按子目录细化加载、默认剔除 `http/cves`」这个取舍
  （含它 398.7s、不含它 17.7s）；
- 同一批注释又写着「CVE 由 `-id` 定向复扫承担」——**这两句话互相矛盾**：
  `-id CVE-xxxx` 指向的模板**恰好全在**被剔除的 `http/cves` 里。
- 于是 `-t …（16 个，无 cves）` + `-id CVE-…` = 找不到能匹配的模板 ⇒ 立刻 FTL 退出。

## 判据为什么必须「调真函数」而不是 grep 源码

本文件第一版守卫是在源码里 `assert 'args.extend(["-t", _cves_dir])' in seg` ——
**变异验证当场证明它没有牙齿**：把 `if not _has_cves:` 改成 `if False:`（功能完全失效），
守卫**照样 4 passed**。字符串还在源码里嘛。

所以现在的做法是：把目录选择逻辑抽成模块级纯函数
`_select_nuclei_template_dirs()`，生产调用它、测试也调用它。
于是变异（删掉 `needs_cve_dir` 分支）会让**函数返回值**变化 ⇒ 断言必然红。

教训（本会话第 N 次）：**判据要落在返回值/行为上，不落在"源码里有没有这串字符"上。**
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
NUCLEI_PY = REPO_ROOT / "src" / "vulnclaw" / "modules" / "vuln_scanner" / "cve_nuclei.py"


@pytest.fixture()
def fake_tpl_dir(tmp_path):
    """造一棵假模板树：http 下 3 个二级目录（含 cves），另有 ssl 目录。"""
    http = tmp_path / "http"
    for sub in ("exposures", "cves", "vulnerabilities"):
        (http / sub).mkdir(parents=True)
    (tmp_path / "ssl").mkdir()
    return str(tmp_path)


# ---------------------------------------------------------------------------
# 1) 核心：有 id ⇒ cves 必须在集合里；无 id ⇒ 必须不在
# ---------------------------------------------------------------------------
def test_cve_dir_included_when_ids_given(fake_tpl_dir):
    """`-id CVE-…` 指定时，`http/cves` 必须出现在 `-t` 集合里。

    这是本次修复的**唯一**功能点：没有它，nuclei 会 FTL 退出、requests=0。
    """
    from vulnclaw.modules.vuln_scanner.cve_nuclei import _select_nuclei_template_dirs

    dirs = _select_nuclei_template_dirs(
        fake_tpl_dir, ["http"], include_cve=False, needs_cve_dir=True,
    )
    cves = os.path.join(fake_tpl_dir, "http", "cves")
    assert any(os.path.normcase(d) == os.path.normcase(cves) for d in dirs), (
        f"有 id 但 cves 目录没进集合 ⇒ `-id` 会是空指令、nuclei FTL 退出。实得: {dirs}"
    )


def test_cve_dir_excluded_without_ids(fake_tpl_dir):
    """反向对照：**没**指定 id 时不得加载 cves（否则重现 398.7s 的性能事故）。"""
    from vulnclaw.modules.vuln_scanner.cve_nuclei import _select_nuclei_template_dirs

    dirs = _select_nuclei_template_dirs(
        fake_tpl_dir, ["http"], include_cve=False, needs_cve_dir=False,
    )
    cves = os.path.join(fake_tpl_dir, "http", "cves")
    assert not any(os.path.normcase(d) == os.path.normcase(cves) for d in dirs), (
        f"没给 id 却加载了 cves ⇒ 会把 4320 条模板扫回来（性能事故回归）。实得: {dirs}"
    )
    # 其余二级目录必须仍在（不能为了剔除 cves 把兄弟目录一起丢了）
    assert any("exposures" in d for d in dirs), dirs
    assert any("vulnerabilities" in d for d in dirs), dirs


def test_include_cve_switch_still_wins(fake_tpl_dir):
    """`NUCLEI_INCLUDE_CVE_TEMPLATES=1` 时无论有没有 id 都要加载 cves（保留原开关语义）。"""
    from vulnclaw.modules.vuln_scanner.cve_nuclei import _select_nuclei_template_dirs

    dirs = _select_nuclei_template_dirs(
        fake_tpl_dir, ["http"], include_cve=True, needs_cve_dir=False,
    )
    assert any("cves" in d.lower() for d in dirs), dirs


def test_no_duplicate_entries_when_include_cve_and_ids(fake_tpl_dir):
    """开关已开 + 又给了 id ⇒ cves 不得被加两次（重复 `-t` 会让命令串翻倍）。"""
    from vulnclaw.modules.vuln_scanner.cve_nuclei import _select_nuclei_template_dirs

    dirs = _select_nuclei_template_dirs(
        fake_tpl_dir, ["http"], include_cve=True, needs_cve_dir=True,
    )
    norm = [os.path.normcase(d) for d in dirs]
    assert len(norm) == len(set(norm)), f"出现重复目录: {dirs}"


def test_ssl_subdir_expanded_without_kids(fake_tpl_dir):
    """`ssl` 没有二级目录 ⇒ 直接加它自己（不能被 http 的分支逻辑吃掉）。"""
    from vulnclaw.modules.vuln_scanner.cve_nuclei import _select_nuclei_template_dirs

    dirs = _select_nuclei_template_dirs(
        fake_tpl_dir, ["http", "ssl"], include_cve=False, needs_cve_dir=False,
    )
    assert any(os.path.normcase(d) == os.path.normcase(os.path.join(fake_tpl_dir, "ssl"))
               for d in dirs), dirs


# ---------------------------------------------------------------------------
# 2) 静态层：生产必须真的用这个函数（否则纯函数测绿了、生产没接线）
# ---------------------------------------------------------------------------
def test_production_uses_the_pure_function():
    """接线检查：`run_nuclei_async` 必须调用 `_select_nuclei_template_dirs`。

    纯函数测绿 ≠ 生产在用。这条防「函数写好了但没人调用」——
    本仓历史上多个"测试全绿但功能从未生效"的缺陷就是这个形态。
    """
    src = NUCLEI_PY.read_text(encoding="utf-8")
    assert "_select_nuclei_template_dirs(" in src, "纯函数不见了"
    # 至少两处：定义 + 调用
    assert src.count("_select_nuclei_template_dirs(") >= 2, (
        "只在定义处出现 ⇒ 生产没有接线"
    )
    # 旧的 inline 展开逻辑不应残留（否则两套口径）
    assert "if not _include_cve:\n                _kids = [d for d in _kids if d != \"cves\"]" \
        not in src, "旧的 inline 剔除逻辑还在 ⇒ 两套口径会打架"


def test_wf_is_not_referenced_before_definition():
    """`_wf` 定义在约 :1019，模板选择在它之前 —— 提前引用会 UnboundLocalError。

    这是本轮真实踩到的自伤：第一版修复在 :985 写了 `and not _wf`，
    而 `_wf` 在 :1019 才赋值 ⇒ 每次 CVE 定向复扫都会崩。
    代价低但极易复发（函数很长、变量定义散落）。用行号顺序做静态判据。
    """
    src = NUCLEI_PY.read_text(encoding="utf-8")
    lines = src.splitlines()
    call_line = next(i for i, l in enumerate(lines, 1) if "needs_cve_dir=" in l)
    wf_def = next(i for i, l in enumerate(lines, 1)
                  if l.strip().startswith("_wf = str(workflow") or l.strip().startswith("_wf = "))
    call_seg = lines[call_line - 1]
    assert "_wf" not in call_seg, (
        f"第 {call_line} 行的 needs_cve_dir 引用了 `_wf`，但它在第 {wf_def} 行才定义 ⇒ "
        "UnboundLocalError。判据只能用 template_ids。"
    )
