# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/orchestration/__init__.py
"""
扫描编排主链（默认五阶段：recon → taskgen → scan → verify → report）。

历史代号 v100 仍保留在公共 API V100Orchestrator / run_v100_scan 与历史归档文档里；
本目录是它们的现行实现位置。与 --dag 的纯 DAG 调度栈相对，这里负责
「智能体 + 能力组合 + 验证收口」的端到端编排。
"""

from .orchestrator import V100Orchestrator, run_v100_scan

__all__ = ['V100Orchestrator', 'run_v100_scan']
