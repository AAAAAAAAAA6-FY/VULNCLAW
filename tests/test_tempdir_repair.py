# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""临时目录修补守卫（2026-11-19 实测）。

本机 `C:/Users/<u>/AppData/Local/Temp` **存在但当前进程不可写**，Python 的
`tempfile.gettempdir()` 遂静默回退到 **当前工作目录**（仓库根）。已观测到的后果：

- pytest 捕获层 tmp 文件落仓库根（layout 守卫白名单里专门为它开过口子）；
- sqlmap 的 `sqlmapdlp*` 临时目录落仓库根（守卫变红，2026-11-18 修过 `--tmpdir`）；
- Playwright `launch_persistent_context` 直接 `EPERM` ⇒ **被动爬虫整段失效**。

修法：入口处探测一次，不可写就钉到 `_runtime_cache/tmp` 并同步 `tempfile.tempdir`。
"""
from __future__ import annotations

import os
import tempfile


def test_writable_tempdir_is_left_alone(monkeypatch, tmp_path):
    from vulnclaw.scan_main import _ensure_writable_tempdir

    good = tmp_path / "ok"
    good.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(good))
    assert _ensure_writable_tempdir() == str(good)


def test_unwritable_tempdir_is_redirected_into_runtime_cache(monkeypatch, tmp_path):
    from vulnclaw.scan_main import _ensure_writable_tempdir

    monkeypatch.setattr(tempfile, "gettempdir", lambda: "\0:not-a-path")
    monkeypatch.setattr(os, "getcwd", lambda: str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", None)

    got = _ensure_writable_tempdir()
    expected = os.path.join(str(tmp_path), "_runtime_cache", "tmp")
    assert got == expected, got
    assert tempfile.tempdir == expected
    assert os.environ.get("TEMP") == expected
