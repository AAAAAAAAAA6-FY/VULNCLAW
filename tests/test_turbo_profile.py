# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.

"""R13-① turbo profile 快扫档守卫。

背景
----
`SCAN_PROFILE`（settings 轴，strong/safe/...）此前只有 `safe` 档的显式变换分支；
本轮新增 `turbo` 档，四个收紧点全部走**显式档位开关字段**（默认值 = 关闭），
保证 strong/fast/safe 逐位不变：

  ① Nuclei 模板集减半/高命中子集  -> `profile_nuclei_tag_whitelist`
     （消费点 cve_nuclei.run_nuclei_async：显式 tags 交集过滤 + CLI 层 -tags 注入）
  ② 重试收紧 15s×4 -> 8s×2       -> `scan_max_retries` 3->1 + `timeout` 30->8
  ③ payload 全集 -> 高命中子集    -> `profile_payload_limit`
     （消费点 phases_taskgen payload_limit 上限 6 -> engine.max_payloads）
  ④ 复扫门仅限 probe_confirmed    -> `profile_rescan_probe_confirmed_only`
     （消费点 orchestrator._stream_flush_pending）

判据分层（照抄 test_verify_cross_config_guard / test_profile_and_recon_budget 惯例）：

  ① 配置值：真读 Settings 单例实例（档位变换生效 + 非 turbo 档回归锚点）；
  ② 接线：AST 结构化判定消费点真读开关字段（防"声明≠接线"假绿）；
  ③ 行为：复扫门最小桩行为测试（probe_confirmed 放行/拦截逐条断言）。
"""
from __future__ import annotations

import ast
import asyncio
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SETTINGS_PY = REPO_ROOT / "src" / "vulnclaw" / "config" / "settings.py"
ORCH_PY = (
    REPO_ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
)
TASKGEN_PY = (
    REPO_ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases"
    / "phases_taskgen.py"
)
CVE_PY = REPO_ROOT / "src" / "vulnclaw" / "modules" / "vuln_scanner" / "cve_nuclei.py"

#: turbo 档可能被测试环境泄漏污染的 alias（helper 里统一 delenv）。
_TURBO_ENV_ALIASES = (
    "SCAN_PROFILE",
    "SCAN_MAX_RETRIES",
    "TIMEOUT",
    "PROFILE_NUCLEI_TAG_WHITELIST",
    "PROFILE_PAYLOAD_LIMIT",
    "PROFILE_RESCAN_PROBE_CONFIRMED_ONLY",
    "ENABLE_PORT_SCAN",
    "ENABLE_SUBDOMAIN_ENUM",
)


# ============================================================
# 工具
# ============================================================
def _settings_for(monkeypatch: pytest.MonkeyPatch, scan_profile: str):
    """构造指定档位的 Settings 实例（免疫 .env 与环境变量泄漏）。"""
    for alias in _TURBO_ENV_ALIASES:
        monkeypatch.delenv(alias, raising=False)
    from vulnclaw.config.settings import Settings

    return Settings(scan_profile=scan_profile, _env_file=None)


def _parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _func_attrs(fn: ast.AST) -> set[str]:
    """函数体内出现的属性名集合（`settings.profile_x` -> "profile_x"）。"""
    return {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}


def _func_field_refs(fn: ast.AST) -> set[str]:
    """函数体内引用的配置字段名（属性名 并 getattr 字符串常量）。

    本仓库消费点惯用 getattr(settings, "field", default) —— 字段名是
    **字符串常量**而非 Attribute，只查属性名会把「已接线」误判成「未接线」。
    """
    return _func_attrs(fn) | {
        n.value for n in ast.walk(fn)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }


def _func_called(fn: ast.AST) -> set[str]:
    out: set[str] = set()
    for c in (n for n in ast.walk(fn) if isinstance(n, ast.Call)):
        f = c.func
        if isinstance(f, ast.Name):
            out.add(f.id)
        elif isinstance(f, ast.Attribute):
            out.add(f.attr)
    return out


def _find_method(tree: ast.Module, name: str, in_class: str) -> ast.FunctionDef:
    cls = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.ClassDef) and n.name == in_class), None,
    )
    assert cls is not None, f"找不到类 {in_class}（守卫前提失效）"
    fn = next(
        (n for n in ast.walk(cls)
         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
         and n.name == name), None,
    )
    assert fn is not None, f"找不到方法 {name}（守卫前提失效）"
    return fn


# ============================================================
# ① 配置层：turbo 档变换生效 + 非 turbo 档回归锚点
# ============================================================
class TestTurboProfileSettings:
    def test_turbo_transforms_applied(self, monkeypatch):
        s = _settings_for(monkeypatch, "turbo")
        # ① Nuclei 高命中 tag 白名单（非空、含核心高命中 tag）
        wl = {t.strip() for t in s.profile_nuclei_tag_whitelist.split(",")
              if t.strip()}
        assert wl, "turbo 必须给出 Nuclei 高命中 tag 白名单"
        assert {"cve", "sqli", "xss"} <= wl, (
            "白名单缺核心高命中 tag ⇒ 「减半」退化为任意过滤"
        )
        # ② 重试收紧 8s×2（×N = 总尝试次数：initial+1 retry）
        assert s.scan_max_retries == 1, "turbo 必须 2 次尝试（scan_max_retries=1）"
        assert s.timeout == 8, "turbo 引擎兜底请求必须 8s"
        # ③ payload 高命中子集
        assert s.profile_payload_limit == 6
        # ④ 复扫门仅限 probe_confirmed
        assert s.profile_rescan_probe_confirmed_only is True
        # 附带收紧：暴露面车道（turbo 专属）
        assert s.enable_port_scan is False
        assert s.enable_subdomain_enum is False

    @pytest.mark.parametrize("profile", ["strong", "fast"])
    def test_strong_fast_untouched(self, monkeypatch, profile):
        """strong/fast 不读 turbo 开关字段，运行默认值逐位不变（回归锚点）。"""
        s = _settings_for(monkeypatch, profile)
        assert s.profile_nuclei_tag_whitelist == ""
        assert s.profile_payload_limit == 0
        assert s.profile_rescan_probe_confirmed_only is False
        assert s.scan_max_retries == 3 and s.timeout == 30
        assert s.enable_port_scan is True
        assert s.enable_subdomain_enum is True

    def test_safe_keeps_legacy_transform(self, monkeypatch):
        """safe 档既有变换保持不变（回归锚点）。"""
        s = _settings_for(monkeypatch, "safe")
        assert s.max_url_params == 30 and s.max_idor_params == 10
        assert s.enable_port_scan is False and s.enable_subdomain_enum is False
        # safe 不触碰 turbo 开关字段
        assert s.profile_nuclei_tag_whitelist == ""
        assert s.profile_payload_limit == 0
        assert s.profile_rescan_probe_confirmed_only is False
        assert s.scan_max_retries == 3 and s.timeout == 30


# ============================================================
# ② 接线层：消费点真读开关字段（AST 判定，防注释假绿）
# ============================================================
class TestTurboWiring:
    def test_settings_declares_fields_with_aliases(self):
        src = SETTINGS_PY.read_text(encoding="utf-8")
        for field, alias in (
            ("profile_nuclei_tag_whitelist", "PROFILE_NUCLEI_TAG_WHITELIST"),
            ("profile_payload_limit", "PROFILE_PAYLOAD_LIMIT"),
            ("profile_rescan_probe_confirmed_only",
             "PROFILE_RESCAN_PROBE_CONFIRMED_ONLY"),
        ):
            assert field in src and alias in src, (
                f"{field}/{alias} 字段声明丢失 ⇒ 消费点 getattr 静默失败"
            )

    def test_rescan_gate_wired_in_orchestrator(self):
        """复扫门必须在 _stream_flush_pending 内消费开关字段。"""
        tree = _parse(ORCH_PY)
        fn = _find_method(tree, "_stream_flush_pending", "V100Orchestrator")
        assert "profile_rescan_probe_confirmed_only" in _func_field_refs(fn), (
            "_stream_flush_pending 未消费复扫门开关 ⇒ turbo 档复扫门声明≠接线"
        )

    def test_payload_cap_wired_in_taskgen(self):
        """payload 收紧必须被 taskgen 消费 profile_payload_limit。"""
        src = TASKGEN_PY.read_text(encoding="utf-8")
        assert "profile_payload_limit" in src
        tree = _parse(TASKGEN_PY)
        consumers = [
            n for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and "profile_payload_limit" in _func_field_refs(n)
        ]
        assert consumers, "taskgen 无任何函数消费 profile_payload_limit ⇒ 声明≠接线"

    def test_tags_whitelist_wired_in_cve_nuclei(self):
        """白名单 helper 必须存在且被 run_nuclei_async 消费（两层：交集过滤+CLI 注入）。"""
        tree = _parse(CVE_PY)
        funcs = {
            n.name: n for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        assert "turbo_tag_whitelist" in funcs, "turbo_tag_whitelist helper 缺失"
        run_nuclei = funcs.get("run_nuclei_async")
        assert run_nuclei is not None, "run_nuclei_async 缺失（守卫前提失效）"
        assert "turbo_tag_whitelist" in _func_called(run_nuclei), (
            "run_nuclei_async 未消费 turbo_tag_whitelist ⇒ 模板减半声明≠接线"
        )
        assert "profile_nuclei_tag_whitelist" in _func_field_refs(run_nuclei), (
            "run_nuclei_async 未读白名单字段 ⇒ 模板减半声明≠接线"
        )

    def test_scan_profiles_registry_untouched(self):
        """SCAN_PROFILE 轴与 --profile 轴分离：turbo 不进 PROFILES（与 safe 同例）。"""
        from vulnclaw.core.scan_profiles import PROFILES

        assert "turbo" not in PROFILES, (
            "SCAN_PROFILE 是运行档位轴，不是 --profile 预算轴；turbo 混入 "
            "PROFILES 会破坏 cli._profile_help_text 的派生口径"
        )


# ============================================================
# ③ 行为层：白名单纯函数 + 复扫门最小桩
# ============================================================
class TestTurboTagWhitelistHelper:
    def test_empty_returns_no_filter(self):
        from vulnclaw.modules.vuln_scanner.cve_nuclei import turbo_tag_whitelist

        assert turbo_tag_whitelist("") == []
        assert turbo_tag_whitelist(" , , ") == []

    def test_parses_comma_list(self):
        from vulnclaw.modules.vuln_scanner.cve_nuclei import turbo_tag_whitelist

        assert turbo_tag_whitelist("cve, sqli ,,xss") == ["cve", "sqli", "xss"]

    def test_reads_settings_field_when_raw_omitted(self, monkeypatch):
        from vulnclaw.core import settings as settings_mod
        from vulnclaw.modules.vuln_scanner.cve_nuclei import turbo_tag_whitelist

        monkeypatch.setattr(
            settings_mod.settings, "profile_nuclei_tag_whitelist", "cve,rce"
        )
        assert turbo_tag_whitelist() == ["cve", "rce"]


class TestRescanProbeConfirmedGate:
    """复扫门行为：turbo 档复扫批次只放行 probe_confirmed finding。"""

    def _minimal_orch(self):
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

        orch = object.__new__(V100Orchestrator)  # 绕过 __init__ 重依赖
        orch._pending_verify = []
        orch._stream_touched_keys = set()
        orch._stream_budget_n = 5
        orch.rate_limiter = None
        orch._pending_verify_lock = asyncio.Lock()
        orch._stream_batches = 0
        orch._stream_processed_count = 0
        return orch

    def _two_findings(self):
        return [
            {"url": "http://t/1", "parameter": "p", "type": "xss"},
            {"url": "http://t/2", "parameter": "p", "type": "sqli",
             "probe_confirmed": True},
        ]

    @pytest.mark.asyncio
    async def test_gate_on_blocks_non_probe(self, monkeypatch):
        from vulnclaw.core import settings as settings_mod

        monkeypatch.setattr(
            settings_mod.settings, "profile_rescan_probe_confirmed_only", True
        )
        orch = self._minimal_orch()
        seen: list = []

        async def fake_batch(batch):
            seen.append(list(batch))

        orch._stream_verify_batch = fake_batch
        orch._pending_verify = self._two_findings()
        await orch._stream_flush_pending(force_all=True, final_flush=False)
        assert len(seen) == 1, "复扫门开启时必须恰好产出一个批次"
        urls = [str(f.get("url")) for f in seen[0]]
        assert "http://t/2" in urls, "probe_confirmed finding 必须放行复扫"
        assert "http://t/1" not in urls, "无 probe_confirmed 的 finding 必须被门拦截"

    @pytest.mark.asyncio
    async def test_gate_off_passes_all(self, monkeypatch):
        """默认关（非 turbo 档）：两条都进批次，行为与改动前一致。"""
        from vulnclaw.core import settings as settings_mod

        monkeypatch.setattr(
            settings_mod.settings, "profile_rescan_probe_confirmed_only", False
        )
        orch = self._minimal_orch()
        seen: list = []

        async def fake_batch(batch):
            seen.append(list(batch))

        orch._stream_verify_batch = fake_batch
        orch._pending_verify = self._two_findings()
        await orch._stream_flush_pending(force_all=True, final_flush=False)
        assert len(seen) == 1
        urls = sorted(str(f.get("url")) for f in seen[0])
        assert urls == ["http://t/1", "http://t/2"], (
            "复扫门关闭时不得改变既有复扫行为"
        )
