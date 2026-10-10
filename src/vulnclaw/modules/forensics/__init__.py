# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""主机侧取证模块（P0-2）：**只读**采集，不做分析。

对外只暴露 `host_collector` 的公开 API；三条红线（只读 / 不走直连 subprocess /
无权限即 SKIPPED 不伪造数据）与已知边界见该模块 docstring。
"""
from vulnclaw.modules.forensics.host_collector import (
    DEFAULT_LINUX_LOG_PATHS,
    MAX_EVENTS,
    TIMELINE_VERSION,
    WEVTUTIL_MUTATING_SUBCOMMANDS,
    WEVTUTIL_READONLY_SUBCOMMANDS,
    WIN_SECURITY_EVENT_IDS,
    build_wevtutil_args,
    collect_host_timeline,
    guard_readonly_args,
    ir_from_timeline,
    parse_linux_auth_text,
    parse_windows_events_xml,
    parse_wtmp,
    timeline_to_playbooks,
)

__all__ = [
    "DEFAULT_LINUX_LOG_PATHS",
    "MAX_EVENTS",
    "TIMELINE_VERSION",
    "WEVTUTIL_MUTATING_SUBCOMMANDS",
    "WEVTUTIL_READONLY_SUBCOMMANDS",
    "WIN_SECURITY_EVENT_IDS",
    "build_wevtutil_args",
    "collect_host_timeline",
    "guard_readonly_args",
    "ir_from_timeline",
    "parse_linux_auth_text",
    "parse_windows_events_xml",
    "parse_wtmp",
    "timeline_to_playbooks",
]
