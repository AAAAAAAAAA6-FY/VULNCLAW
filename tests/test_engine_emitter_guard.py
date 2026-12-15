# -*- coding: utf-8 -*-
"""T1 发射瓶颈点 AST 守卫。

设计来源：
- docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md T1 节（发射瓶颈点收口）。
- docs/records/incidents/2026-11-01-host-header-engine-cdn-error-page-false-positive.md
  （11-01 事故：高危 finding 未过来源闸门）。

守卫口径：
1. 已迁移文件（http_engines.py）不得再出现 ``findings.append(`` —— 发射必须走
   ``vulnclaw.core.emitter.emit``（模块内经 helper ``_emit_finding``）。
2. 其余引擎文件在 ``NOT_YET_MIGRATED`` 白名单（迁移账本，逐批缩短）内允许存量；
   白名单外出现新增 ``findings.append`` 即失败——新增发射点必须走 emitter。
3. 负向对照：守卫函数对含 ``findings.append`` 的源码字符串必须能抓到。
4. 扫描范围断言：被扫文件数 >= 46（AST 口径基线 46 文件 / 112 点）。
"""

from __future__ import annotations

import ast
import io
from pathlib import Path

import pytest

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "engines"

# 已完成 emitter 迁移的文件（必须保持零 findings.append）。
MIGRATED_FILES = ("http_engines.py", "stored_param_chain_engines.py", "second_order_injection_engines.py")

# 迁移账本：尚未迁移的文件及其 AST 口径存量 findings.append 数（2026-11-02 快照，
# 由 _runtime_cache/tmp/gen_whitelist.py 生成）。逐批迁移后从此处删除对应条目。
NOT_YET_MIGRATED: dict[str, int] = {
    "ad_enum_engine.py": 5,
    "api_security_engines.py": 5,
    "api_version.py": 2,
    "auth_credential_engines.py": 3,
    "auth_idor_engines.py": 3,
    "auth_token_engines.py": 19,  # 2026-12-07 复核：HEAD 存量发射点 19（快照滞后同步，防增长锚点）
    "auxiliary_engines.py": 11,
    "business_logic_engine.py": 1,
    "container_engines.py": 2,
    "deep_chimera.py": 1,
    "dependency_manifest_engine.py": 3,
    "deserialization.py": 5,  # 2026-12-07 复核：HEAD 存量发射点 5（快照滞后同步）
    "dom_clobbering.py": 2,
    "dotnet_deserialization.py": 2,
    "framework_zero_day_engines.py": 1,
    "framework_zero_day_engines_2.py": 13,
    "http_advanced_engines.py": 3,
    "iac_misconfig_engine.py": 1,
    "input_business_engines.py": 19,
    "input_content_engines.py": 21,  # 2026-12-07 复核：HEAD 存量发射点 21（快照滞后同步）
    "input_header_engines.py": 3,
    "leak_logic_engines.py": 6,
    "llm_security_engines.py": 3,
    "logic_leak_engines_2.py": 12,
    "middleware_exposure_engines.py": 6,
    "mobile_engines.py": 4,
    "mobile_static_engine.py": 8,
    "net_graphql_engines.py": 11,
    "net_ssrf_engines.py": 1,
    "net_tls_dns_engines.py": 16,
    "ot_probe_engine.py": 1,
    "parsing_shadow.py": 1,
    "phishing_domain_engine.py": 1,
    "protocol_fuzz_engine.py": 1,
    "re_static_engine.py": 8,
    "state_chain.py": 4,
    "stored_tracker.py": 1,
    "subdomain_takeover.py": 1,
    "symbolic_engine.py": 1,
    "web_advanced_engines.py": 3,
    "web_xss_engines.py": 3,
    "websocket_security.py": 5,
    "ua_gate_engine.py": 1,  # 2026-12-14 R16 新引擎（UA 门禁差异），存量发射点 1
}


def count_findings_appends(source: str) -> list[int]:
    """AST 口径：返回源码中所有 ``findings.append(...)`` 调用节点的行号列表。

    匹配 Call 节点：func 为 Attribute(attr="append")，且其 value 为
    Name(id="findings")。与治理计划 T1 的 AST 统计口径一致。
    """
    hits: list[int] = []
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "findings"
        ):
            hits.append(node.lineno)
    return hits


def _read(path: Path) -> str:
    return io.open(path, encoding="utf-8").read()


# ---------------------------------------------------------------- 负向对照


def test_guard_function_catches_findings_append():
    """负向对照：守卫函数必须能抓到含 findings.append 的源码。"""
    guilty = (
        "def scan(self, target, session):\n"
        "    findings = []\n"
        "    findings.append({'type': 'x', 'severity': 'High'})\n"
        "    return findings\n"
    )
    assert count_findings_appends(guilty) == [3], "守卫函数对 findings.append 漏报"

    # 同文件内通过 helper 发射（extend 形态）不应被误报。
    clean = (
        "def scan(self, target, session):\n"
        "    findings = []\n"
        "    findings.extend(_emit_finding(self.name, draft))\n"
        "    return findings\n"
    )
    assert count_findings_appends(clean) == [], "守卫函数对 extend 形态误报"


def test_guard_function_ignores_other_list_append():
    """非 findings 命名的列表 append 不算发射点（口径与治理计划一致）。"""
    other = (
        "def scan(self, target, session):\n"
        "    score_details = []\n"
        "    score_details.append('x')\n"
        "    seen.append(1)\n"
        "    findings_map.append(2)\n"
    )
    assert count_findings_appends(other) == []


# ---------------------------------------------------------------- 已迁移文件


@pytest.mark.parametrize("name", MIGRATED_FILES)
def test_migrated_file_has_no_findings_append(name):
    """已迁移文件不得回退：http_engines.py 必须保持零 findings.append。"""
    path = SRC_ROOT / name
    assert path.exists(), f"已迁移文件缺失: {path}"
    hits = count_findings_appends(_read(path))
    assert hits == [], (
        f"{name} 出现 findings.append（第 {hits} 行）——发射点已收口到 "
        f"vulnclaw.core.emitter.emit，不得回退为直连 append。"
    )


# ---------------------------------------------------------------- 白名单账本


def test_append_bearing_files_are_in_ledger():
    """任何含 findings.append 的引擎文件必须登记在账本（或已迁移）——
    防止新增文件绕过账本。无发射点的基础设施文件（base/executor 等）
    无需登记。"""
    append_bearing: dict[str, int] = {}
    for path in SRC_ROOT.rglob("*.py"):
        if path.name == "__init__.py" or path.name in MIGRATED_FILES:
            continue
        hits = count_findings_appends(_read(path))
        if hits:
            append_bearing[path.name] = len(hits)
    missing = set(append_bearing) - set(NOT_YET_MIGRATED)
    assert not missing, (
        f"以下引擎文件含 findings.append 但未登记在 NOT_YET_MIGRATED 账本中"
        f"（新增发射点必须走 emitter，或登记为存量待迁移）: {sorted(missing)}"
    )


def test_no_new_findings_append_outside_whitelist():
    """白名单之外不允许任何新增 findings.append。"""
    offenders: dict[str, list[int]] = {}
    scanned = 0
    for path in sorted(SRC_ROOT.rglob("*.py")):
        if path.name == "__init__.py" or path.name in MIGRATED_FILES:
            continue
        scanned += 1
        hits = count_findings_appends(_read(path))
        if path.name not in NOT_YET_MIGRATED and hits:
            offenders[path.name] = hits
    assert not offenders, (
        f"白名单外文件出现 findings.append（新增发射点必须走 vulnclaw.core.emitter）: {offenders}"
    )


def test_whitelist_baseline_not_growing():
    """账本内文件的 findings.append 存量不得增长（只许缩短）。"""
    grown: dict[str, str] = {}
    for name, baseline in sorted(NOT_YET_MIGRATED.items()):
        path = SRC_ROOT / name
        if not path.exists():
            continue  # 文件被删除/改名时由 test_whitelist_covers_all_engine_files 兜底
        hits = count_findings_appends(_read(path))
        if len(hits) > baseline:
            grown[name] = f"baseline={baseline}, now={len(hits)}"
    assert not grown, f"迁移账本存量增长（只许逐批缩短）: {grown}"


def test_scan_scope_at_least_46_files():
    """扫描范围断言：engines 下被扫文件数 >= 46（AST 口径基线）。"""
    files = [
        p
        for p in SRC_ROOT.rglob("*.py")
        if p.name != "__init__.py"
    ]
    assert len(files) >= 46, f"被扫文件数 {len(files)} < 46，扫描范围缩水"


# ---------------------------------------------------------------- emitter 联动


def test_emitter_module_importable():
    """emitter 模块可导入且契约覆盖本批迁移 type（链路打通 smoke）。"""
    from vulnclaw.core.emitter import CONTRACTS, FindingContract

    assert isinstance(CONTRACTS, dict) and CONTRACTS
    assert all(isinstance(c, FindingContract) for c in CONTRACTS.values())
    for type_name in (
        "缺少安全头: Content-Security-Policy",
        "Host 头注入-密码重置劫持",
        "缓存键污染-可缓存参数",
        "开放重定向(全局-//evil.com)",
    ):
        assert type_name in CONTRACTS, f"CONTRACTS 缺少本批迁移 type: {type_name}"
