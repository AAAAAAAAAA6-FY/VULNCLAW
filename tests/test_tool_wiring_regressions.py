# -*- coding: utf-8 -*-
"""工具接线回归测试：锁住"已声明能力实际全程空转"这一类缺陷。

背景（全部为实测踩到的真 bug，非假设）：
  · param_discovery 能力在治理目录声明了 candidates: [arjun]，但 arjun **从未执行过**，
    由以下 5 处缺陷串联造成：
      1. run_arjun 门禁用 shutil.which("arjun")：arjun 在 thirdparty/arjun/ 下、不在
         系统 PATH，判定恒为 False，函数第一行就返回空列表；
      2. 调用参数传 --timeout：arjun 的 HTTP 超时是 -T，不存在该长选项，argparse 直接拒绝；
      3. tools.yaml 的 default_args 写了 --silent：同样不存在（静默是 -q），且
         default_args 会被前置拼接到每次调用；
      4. run_tool 用 config["executable"]（"arjun.exe"）解析路径：裸文件名查不到
         thirdparty/arjun/arjun.exe，报 "未找到工具"；
      5. 结果 JSON 的真实键是 params，旧解析只认 "parameters"，即使扫出结果也被丢弃。
  · discover_auto_tools 递归 rglob 会把第三方自带内部二进制（Burp 的 JRE：
    java/javac/jdb/keytool/klist/ktab/rmiregistry…、OneForAll 的 massdns）登记成
    受管工具，污染 Agent 的工具清单。
"""
import json
import os

import pytest

from vulnclaw.core import tool_registry
from vulnclaw.modules.vuln_scanner import cve_nuclei


# ============================================================
# 1) arjun 结果解析：真实键名是 params
# ============================================================
def test_extract_arjun_params_real_key():
    """真实 arjun JSON 用 "params" 键（实测 thirdparty/arjun/arjun.exe）。"""
    data = {"http://t/": {"params": ["debug", "user"], "method": "GET"}}
    assert cve_nuclei._extract_arjun_params(data) == ["debug", "user"]


def test_extract_arjun_params_legacy_key():
    """兼容 "parameters" 键（部分版本/包装层）。"""
    data = {"http://t/": {"parameters": ["a"]}}
    assert cve_nuclei._extract_arjun_params(data) == ["a"]


def test_extract_arjun_params_multi_target_and_dedup():
    """多目标结果合并并去重。"""
    data = {
        "http://a/": {"params": ["x", "y"]},
        "http://b/": {"params": ["y", "z"]},
    }
    assert cve_nuclei._extract_arjun_params(data) == ["x", "y", "z"]


def test_extract_arjun_params_tolerates_other_shapes():
    """裸列表 / 无关结构都不应抛异常。"""
    assert cve_nuclei._extract_arjun_params(["p1", "p2"]) == ["p1", "p2"]
    assert cve_nuclei._extract_arjun_params(None) == []
    assert cve_nuclei._extract_arjun_params("not-a-dict") == []
    assert cve_nuclei._extract_arjun_params({"headers": {}}) == []


def test_extract_arjun_params_from_text():
    """stdout 兜底解析 "Parameters found: a, b"。"""
    assert cve_nuclei._extract_arjun_params_from_text(
        "[+] Parameters found: debug, user"
    ) == ["debug", "user"]
    assert cve_nuclei._extract_arjun_params_from_text("no match here") == []


# ============================================================
# 2) run_arjun 必须用 arjun 真实支持的 CLI 旗标
# ============================================================
@pytest.mark.asyncio
async def test_run_arjun_uses_real_cli_flags(monkeypatch):
    """-T / -q / -o 必须出现；--timeout / --silent 绝不允许出现。"""
    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kwargs):
        captured["name"] = name
        captured["args"] = list(args or [])
        captured["timeout"] = timeout
        # 模拟 arjun 把结果写入 -o 指定的文件
        out_path = captured["args"][captured["args"].index("-o") + 1]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"http://t/": {"params": ["debug"]}}, f)
        return {"success": True, "returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(cve_nuclei, "run_tool", _fake_run_tool)
    monkeypatch.setattr(cve_nuclei, "tool_available", lambda _name: True)

    params = await cve_nuclei.run_arjun("http://t/", timeout=7)

    assert params == ["debug"]
    assert captured["name"] == "arjun"
    assert "-T" in captured["args"]
    assert "7" in captured["args"]
    assert "-q" in captured["args"]
    assert "-o" in captured["args"]
    assert not any(a.startswith("--timeout") for a in captured["args"]), \
        "arjun 不支持 --timeout（应为 -T）"
    assert not any(a.startswith("--silent") for a in captured["args"]), \
        "arjun 不支持 --silent（应为 -q）"


@pytest.mark.asyncio
async def test_run_arjun_skips_when_tool_unavailable(monkeypatch):
    """工具不可用时直接返回空，且不应调用 run_tool。"""
    called = {"n": 0}

    async def _fake_run_tool(*args, **kwargs):  # pragma: no cover - 不应被调用
        called["n"] += 1
        return {"success": True}

    monkeypatch.setattr(cve_nuclei, "run_tool", _fake_run_tool)
    monkeypatch.setattr(cve_nuclei, "tool_available", lambda _name: False)

    assert await cve_nuclei.run_arjun("http://t/") == []
    assert called["n"] == 0


@pytest.mark.asyncio
async def test_run_arjun_cleans_temp_output(monkeypatch):
    """无论成功与否，-o 临时文件都应被清理，不在项目目录留垃圾。"""
    seen = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kwargs):
        seen["out"] = args[list(args).index("-o") + 1]
        return {"success": False, "returncode": 1, "stdout": "", "stderr": "boom"}

    monkeypatch.setattr(cve_nuclei, "run_tool", _fake_run_tool)
    monkeypatch.setattr(cve_nuclei, "tool_available", lambda _name: True)

    assert await cve_nuclei.run_arjun("http://t/") == []
    assert not os.path.exists(seen["out"])


# ============================================================
# 3) 工具路径解析："配置 executable → 注册名" 两段回退
# ============================================================
def test_resolve_configured_tool_falls_back_to_registry_name(monkeypatch):
    """裸可执行名解析失败时，必须回退用注册名再解析一次。"""
    calls = []

    def _fake_resolve(name):
        calls.append(name)
        return "/resolved/" + name if name == "arjun" else None

    monkeypatch.setattr(tool_registry, "resolve_tool_path", _fake_resolve)

    got = tool_registry.resolve_configured_tool("arjun", {"executable": "arjun.exe"})
    assert got == "/resolved/arjun"
    assert calls == ["arjun.exe", "arjun"], "应先试 executable，再回退注册名"


def test_resolve_configured_tool_prefers_executable(monkeypatch):
    """executable 能解析时不应触发回退。"""
    calls = []

    def _fake_resolve(name):
        calls.append(name)
        return "/resolved/" + name

    monkeypatch.setattr(tool_registry, "resolve_tool_path", _fake_resolve)

    assert tool_registry.resolve_configured_tool(
        "arjun", {"executable": "arjun.exe"}) == "/resolved/arjun.exe"
    assert calls == ["arjun.exe"]


def test_resolve_configured_tool_handles_missing_config(monkeypatch):
    """无配置时按注册名解析。"""
    monkeypatch.setattr(tool_registry, "resolve_tool_path", lambda n: "/r/" + n)
    assert tool_registry.resolve_configured_tool("foo", None) == "/r/foo"


def test_tool_available_never_raises(monkeypatch):
    """可用性判定必须吞异常（绝不因探测失败打断扫描）。"""
    def _boom(_name):
        raise RuntimeError("probe failed")

    monkeypatch.setattr(tool_registry, "resolve_tool_path", _boom)
    assert tool_registry.tool_available("anything") is False


# ============================================================
# 4) 自动发现：排除第三方内部二进制与人工套件
# ============================================================
@pytest.fixture
def _allow_all_executables(monkeypatch):
    """跳过磁盘存在性检查，专测路径深度/前缀规则。"""
    monkeypatch.setattr(tool_registry, "_executable_candidates", lambda _p: True)


def test_auto_discovery_includes_flat_and_one_dir(_allow_all_executables):
    root = tool_registry.THIRDPARTY_PATH
    assert tool_registry._auto_discovery_included(root / "nuclei.exe")
    assert tool_registry._auto_discovery_included(root / "arjun" / "arjun.exe")


def test_auto_discovery_excludes_deep_internal_binaries(_allow_all_executables):
    """Burp 的 JRE 与 OneForAll 的 massdns 都不该被登记为受管工具。"""
    root = tool_registry.THIRDPARTY_PATH
    assert not tool_registry._auto_discovery_included(
        root / "BurpSuite V2026.7.3" / "jre" / "bin" / "java.exe")
    assert not tool_registry._auto_discovery_included(
        root / "OneForAll" / "thirdparty" / "massdns" / "bin" / "massdns.exe")


def test_auto_discovery_excludes_burp_launchers(_allow_all_executables):
    """Burp 的启动批处理是人工交互套件，不是可编排扫描工具。"""
    root = tool_registry.THIRDPARTY_PATH
    assert not tool_registry._auto_discovery_included(
        root / "BurpSuite V2026.7.3" / "Burp Suite_CN.bat")


# ============================================================
# 5) thirdparty-only 工具的门禁必须用 tool_available（gospider 实测事故）
# ============================================================
def test_gospider_resolvable_via_registry_not_which():
    """gospider 在 thirdparty/gospider/ 下、不在系统 PATH。旧门禁用 shutil.which
    会判 False，使端点发现静默跳过（与 arjun 同类的 dead-tool bug）。tool_available
    必须能解析它。"""
    import shutil

    assert shutil.which("gospider") is None  # 确认它确实不在 PATH（否则此断言失真）
    assert tool_registry.tool_available("gospider") is True


# ============================================================
# 6) gitleaks 作为 secret_scan 能力的第二意见（secret_scan 曾 only 声明未接线）
# ============================================================
@pytest.mark.asyncio
async def test_analyze_js_deep_gitleaks_second_opinion(monkeypatch):
    """gitleaks 作为 secret_scan 能力的第二意见：JS 深度分析应把其发现的密钥并入
    findings['secrets']（secret_scan 曾 only 声明未接线）。

    用 fake run_tool 喂一份 gitleaks 风格 JSON 报告，验证「解析 + 合并 + 去占位」
    这段我写的接线逻辑（不依赖外部进程——gitleaks 二进制在真实环境的人工验证已通过，
    pytest + Windows 下子进程句柄继承会报 WinError 6，属环境问题非接线 bug）。
    """
    import json as _json

    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        args = list(args or [])
        captured["args"] = args
        if "-r" in args:
            out = args[args.index("-r") + 1]
            report = [{
                "RuleID": "stripe-access-token",
                "Secret": "sk_live_abc123DEF456ghi789JKL012mno345",
                "File": "x",
            }]
            with open(out, "w", encoding="utf-8") as f:
                _json.dump(report, f)
        return {"success": True, "returncode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(tool_registry, "tool_available", lambda _n: True)
    monkeypatch.setattr(tool_registry, "run_tool", _fake_run_tool)

    import vulnclaw.modules.collectors as collectors
    findings = await collectors.analyze_js_deep(
        "var k='sk_live_abc123DEF456ghi789JKL012mno345';",
        base_url="https://x.com", source_url="https://x.com/a.js")

    # 确认门禁 + 调用旗标确实走的是 gitleaks 真实形态
    assert any(a == "detect" for a in captured["args"]), captured["args"]
    assert any(a == "--no-git" for a in captured["args"])
    types = {s["type"] for s in findings["secrets"] if isinstance(s, dict)}
    assert any(t.startswith("Gitleaks:") for t in types), \
        f"gitleaks 第二意见未生效: {findings['secrets']}"


@pytest.mark.asyncio
async def test_analyze_js_deep_gitleaks_missing_is_silent(monkeypatch):
    """gitleaks 缺失时，JS 分析不得抛异常、不得中断（降级为仅内置正则）。"""
    # collectors 在方法内 `from vulnclaw.core.tool_registry import tool_available`，
    # 每次调用都会重新解析该名字，故 patch 源模块即可生效。
    monkeypatch.setattr(tool_registry, "tool_available", lambda _n: False)
    import vulnclaw.modules.collectors as collectors

    findings = await collectors.analyze_js_deep(
        "var a=1;", base_url="https://x.com", source_url="https://x.com/a.js")
    assert isinstance(findings, dict)
    assert "secrets" in findings


# ============================================================
# 7) 脚本型工具不能直接 exec：命令构建须前插解释器（nikto=.py 包装，曾 returncode=-1）
# ============================================================
def test_build_command_prepends_interpreter():
    """Windows 不能直接 exec .py/.pl。.py 前插 sys.executable、.pl 前插 perl、
    .exe 原样。否则 nikto(thirdparty/nikto/nikto.py 是 perl 脚本的 python 薄包装)
    在 run_tool 处必 returncode=-1 静默失败。"""
    from vulnclaw.core import tool_registry as tr
    import sys
    import shutil

    assert tr._build_command("thirdparty/nikto/nikto.py", ["-H"]) == \
        [sys.executable, "thirdparty/nikto/nikto.py", "-H"]
    assert tr._build_command("x.pl", ["a"]) == \
        [(shutil.which("perl") or "perl"), "x.pl", "a"]
    assert tr._build_command("thirdparty/arjun/arjun.exe", ["-u", "x"]) == \
        ["thirdparty/arjun/arjun.exe", "-u", "x"]


@pytest.mark.asyncio
async def test_run_nikto_parses_vulnerabilities_and_filters_fail(monkeypatch):
    """run_nikto 解析 nikto JSON 的 `vulnerabilities`（非 `items`），保留真实漏洞、
    过滤 id=='FAIL' 的连接失败项，并给 perl 注入 LC_ALL=C 等 locale 变量防崩。

    用 fake run_tool 喂样本，hermetic（不依赖 perl/网络）。真实执行已在手动验证中跑通。
    """
    import json as _json

    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, env=None, **kw):
        captured["env"] = env
        args = list(args or [])
        if "-o" in args:
            out = args[args.index("-o") + 1]
            report = [{
                "host": "http://x.com", "port": "80",
                "vulnerabilities": [
                    {"id": "999990", "method": "GET", "url": "/admin",
                     "msg": "Interesting backup file found"},
                    {"id": "FAIL", "method": "GET", "url": "/",
                     "msg": "Unable to connect to 1.2.3.4:80."},
                ],
            }]
            with open(out, "w", encoding="utf-8") as f:
                _json.dump(report, f)
        return {"success": True, "returncode": 0, "stdout": "", "stderr": ""}

    # 门禁：nikto.py 存在 → tool_available 必须为真（否则此前 nikto 能力形同虚设）
    assert tool_registry.tool_available("nikto") is True

    import vulnclaw.modules.vuln_scanner.cve_nuclei as cn
    # cve_nuclei 在模块顶部 `from ... import run_tool`，需 patch 该模块引用本身
    monkeypatch.setattr(cn, "run_tool", _fake_run_tool)
    findings = await cn.run_nikto("http://x.com", timeout=30)

    # 断言：注入了 locale 环境变量（perl 防崩，且不覆盖 PATH —— 合并而非替换）
    assert captured["env"]["LC_ALL"] == "C"
    # 断言：真实漏洞保留、FAIL 连接失败项被过滤
    assert len(findings) == 1, findings
    assert findings[0]["template"] == "nikto:999990"
    assert findings[0]["url"] == "http://x.com"
    assert findings[0]["info"] == "Interesting backup file found"


@pytest.mark.asyncio
async def test_run_nikto_missing_is_silent(monkeypatch):
    """nikto 缺失时，run_nikto 返回 [] 且不抛异常（fail-closed，不影响社区线）。"""
    import vulnclaw.modules.vuln_scanner.cve_nuclei as cn
    # cve_nuclei 在模块顶部 `from ... import tool_available`，需 patch 该模块引用本身
    monkeypatch.setattr(cn, "tool_available", lambda _n: False)
    assert await cn.run_nikto("http://x.com", timeout=30) == []


# ============================================================
# 5) 清单一致性 +「声明 ↔ 接线」守卫（2026-09-18）
# ============================================================
# 背景：本项目曾同时存在 5 套互不同步的工具清单 ——
#   ① core/data/tool_directory.yaml（治理权威）
#   ② thirdparty/tools.yaml（运行参数，手写）
#   ③ thirdparty/tools_auto.yaml（discover_auto_tools 自动生成）
#   ④ ai/tools.py 的 specs（AI 可调用 CLI，硬编码）
#   ⑤ core/tool_registry._TOOL_FALLBACKS（失败兜底文案）
#
# 差异本身不可怕，可怕的是**无声的差异**：
#   · arjun  —— 门禁/参数/解析 5 处错，代码在跑但永远返回空；
#   · commix —— cross_verify.py 在 `run_tool("commix")`，却不在任何清单里
#                → tool_available 恒 False → CMDi 开源二次对照从未执行过。
# 本组断言把差异收敛为**显式白名单**（每条必须写理由）：新增差异会让测试失败，
# 逼作者三选一：真接线 / 如实声明 / 写进白名单并说明为什么可以不同步。
import re  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from pathlib import Path  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"

# 治理目录已声明，但三套"运行清单"里都没有 —— 每条给出**为什么可以不在**。
_GOVERNED_NOT_IN_RUNTIME_MANIFESTS = {
    "semgrep": "SAST：由 code/engines/semgrep_adapter.py 直调，不经 run_tool/tools.yaml",
    "codeql": "SAST：由 code/engines/codeql_adapter.py 直调，不经 run_tool/tools.yaml",
    "slither": "Solidity SAST：runners/code_audit_runner.py:507-576（Step 2.7）与 "
               "dag/executor.py:744-752（code_scan gather）经 "
               "code/engines/slither_adapter.py 使用 venv Python -m slither 直调；"
               "pip 型入口不经 run_tool/tools.yaml",
    # 2026-10-10 修正：原理由「code audit 路径直调」**当时是假的** —— 全仓并没有
    # trivy 调用点，属"已声明未接线"（与 amass 条目同型的空头理由）。现已真正接线：
    # ① runners/code_audit_runner.py Step 2.6（二进制缺失时 errors.append，不静默）
    # ② dag/executor.py code_scan 的 asyncio.gather 并行分支
    # 两者都经 code/engines/trivy_adapter.py 直调，不经 run_tool/tools.yaml。
    "trivy": "配置/IaC 扫描：由 code/engines/trivy_adapter.py 直调（2026-10-10 接线，"
             "不经 run_tool/tools.yaml）；二进制实测可用（thirdparty/trivy.exe，"
             "trivy config 实测 rc=0）",
    "nikto": "由 cve_nuclei.run_nikto 经 run_tool('nikto') 直调，参数硬编码故无需 tools.yaml 配置",
    "amass": "已声明且二进制可执行（--probe 实测 EXECUTABLE），但尚无调用点（待接线）",
    "commix": "交叉验证层（cross_verify.py::_run_commix）经 run_tool('commix') 直调；"
              "二进制未安装（Python 脚本型），fail-open 跳过",
    "wevtutil": "P0-2 主机取证：Windows 系统自带（System32，不在 thirdparty/），"
                "由 modules/forensics/host_collector.py 经 run_tool('wevtutil') 直调；"
                "参数（qe/.../f:xml）在 build_wevtutil_args 内完整构造，故无需 tools.yaml 配置",
}

# AI 可调用（ai/tools.py specs）但参数不在 tools.yaml/tools_auto 的 —— 参数自足构造。
_AI_SPEC_SELF_CONTAINED = {
    "curl": "系统 PATH 工具；参数（-sS -i）在 ai/tools.py 的 lambda 内完整构造",
    "sqlmap": "经 venv 解释器包装执行（deepsec/sqlmap_wrapper），参数由 wrapper 提供",
}


def _load_yaml_tool_names(rel: str) -> set:
    """读 thirdparty/*.yaml 的 tools 段键名（结构异常时返回空集，不抛）。"""
    import yaml
    p = _ROOT / rel
    if not p.exists():
        return set()
    try:
        d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return set()
    t = d.get("tools") if isinstance(d, dict) else None
    return set(t.keys()) if isinstance(t, dict) else set()


def _load_directory():
    """返回 (tools 名集合, 完整目录 dict)。"""
    import yaml
    d = yaml.safe_load(
        (_SRC / "vulnclaw" / "core" / "data" / "tool_directory.yaml")
        .read_text(encoding="utf-8")) or {}
    return set((d.get("tools") or {}).keys()), d


def _load_ai_specs() -> set:
    """AST 提取 ai/tools.py::_register_cli_tools 的 specs 工具名（模块级常量元组）。"""
    import ast
    t = ast.parse((_SRC / "vulnclaw" / "ai" / "tools.py").read_text(encoding="utf-8"))
    out = set()
    for n in ast.walk(t):
        if (isinstance(n, ast.Assign)
                and any(isinstance(x, ast.Name) and x.id == "specs" for x in n.targets)
                and isinstance(n.value, ast.List)):
            for el in n.value.elts:
                if isinstance(el, ast.Tuple) and el.elts and isinstance(el.elts[0], ast.Constant):
                    out.add(el.elts[0].value)
    return out


def _run_tool_literals() -> set:
    """扫 src/**/*.py 里 `run_tool("name", ...)` 的字面量工具名。"""
    pat = re.compile(r"run_tool\(\s*[\"']([\w.\-]+)[\"']")
    out = set()
    for p in _SRC.rglob("*.py"):
        out |= set(pat.findall(p.read_text(encoding="utf-8", errors="replace")))
    return out


def test_governed_tools_exist_in_some_runtime_manifest():
    """治理目录声明的工具，必须出现在某套运行清单里，或列入白名单并写明理由。"""
    dir_tools, _ = _load_directory()
    runtime = (_load_yaml_tool_names("thirdparty/tools.yaml")
               | _load_yaml_tool_names("thirdparty/tools_auto.yaml")
               | _load_ai_specs())
    # 防退化：扫描逻辑写坏会得到空集而"静默通过"
    assert len(dir_tools) >= 25, f"治理目录异常偏小，解析可能失效: {len(dir_tools)}"
    assert len(runtime) >= 10, f"运行清单异常偏小，解析可能失效: {len(runtime)}"
    gap = dir_tools - runtime - set(_GOVERNED_NOT_IN_RUNTIME_MANIFESTS)
    assert not gap, (
        "治理目录声明但不在任何运行清单、且未列入白名单（该工具可能永远跑不到）: "
        + str(sorted(gap)))


def test_run_tool_literal_calls_are_governed():
    """代码里 run_tool 字面量调用的每个工具，治理目录必须已声明。

    这是 commix 那类缺陷的机械拦截：未声明 → resolve 不到路径/参数
    → tool_available 恒 False → 调用永久空转**且不报错**。
    """
    dir_tools, _ = _load_directory()
    lits = _run_tool_literals()
    assert len(lits) >= 8, f"run_tool 字面量调用点异常偏少，扫描可能失效: {sorted(lits)}"
    ungoverned = lits - dir_tools
    assert not ungoverned, (
        "代码 run_tool 调用了但治理目录未声明（会永久空转且不报错）: "
        + str(sorted(ungoverned)))


def test_ai_cli_tools_have_runtime_config_or_whitelist():
    """AI 可调用工具要么有运行参数配置，要么在自足白名单里。"""
    specs = _load_ai_specs()
    runtime = (_load_yaml_tool_names("thirdparty/tools.yaml")
               | _load_yaml_tool_names("thirdparty/tools_auto.yaml"))
    assert len(specs) >= 8, f"ai/tools.py specs 解析异常: {len(specs)}"
    gap = specs - runtime - set(_AI_SPEC_SELF_CONTAINED)
    assert not gap, (
        "AI 可调用但无参数配置且未列入白名单（可能每次调用都失败）: " + str(sorted(gap)))


def test_directory_is_single_source_of_truth():
    """**治目是唯一权威**：其余手写清单的工具名必须都是它的子集。

    清单收敛的正确形态（2026-09-18 定论）：
      · `core/data/tool_directory.yaml` —— **权威源**（能力/危险级/版本/SHA 承诺都在此）；
      · `thirdparty/tools.yaml` —— 手写运行参数，工具名必须是治目子集；
      · `ai/tools.py` 的 specs —— AI 层硬编码，工具名必须是治目子集；
      · `core/tool_registry._TOOL_FALLBACKS` —— 失败兜底文案，键必须是治目子集；
      · `thirdparty/tools_auto.yaml` —— **自动派生**（`discover_auto_tools()` 扫盘生成），
        不是并行清单，故不参与本断言。

    这样"加工具"只有一条正确路径：先在治目声明 → 再在对应清单补参数。
    """
    dir_tools, _ = _load_directory()
    assert len(dir_tools) >= 25, f"治目解析异常: {len(dir_tools)}"

    others = {
        "thirdparty/tools.yaml": _load_yaml_tool_names("thirdparty/tools.yaml"),
        "ai/tools.py::specs": _load_ai_specs(),
        "_TOOL_FALLBACKS": set(getattr(tool_registry, "_TOOL_FALLBACKS", {}) or {}),
    }
    for name, names in others.items():
        assert names, f"{name} 解析为空，扫描可能失效"

    extra = {k: sorted(v - dir_tools) for k, v in others.items() if v - dir_tools}
    assert not extra, (
        "以下清单含治理目录未声明的工具（`tool_available` 会解析不到 → 调用静默空转；"
        f"请先在 tool_directory.yaml 补声明）: {extra}")


# ============================================================
# 7) 工具调用收口守卫：直连 subprocess 不得增长（2026-09-18）
# ============================================================
# 背景：治理网（SHA256 完整性抽检 / quarantine / 危险参数门禁 / 能力降级链 / 调用审计）
# 全部只挂在 `core.tool_registry.run_tool` 上；**任何直连 subprocess 都绕过它们**。
# 存量实测合计 69 处（src/ 40 + scripts/ 29），其中多数合法（调解释器、git、本地脚本），
# 逐一收口是大工程，故本守卫取「**阻止增量**」口径：总数不得超过基线；
# 确需新增直连时，必须在下方显式抬升数字**并在提交信息里说明为什么不能走 run_tool**。
#
# ⚠️ 2026-10-08：原 `_SUBPROCESS_BASELINE = 69` 已**删除**（DSH 核出"三套口径"）。
#    它自 2026-10-04 拆成 src/scripts 两档后**就再无任何 assert 引用**——
#    是个**死常量**，但名字还叫"总上限"，会让后来者以为它仍在生效，
#    并误以为"分类上限之和要 ≤ 69"，成为第三个真相源。
#    ⇒ 单一真源：只有 `_SRC_SUBPROCESS_BASELINE`(40) /
#      `_SCRIPTS_SUBPROCESS_BASELINE`(36) / `_DEVTOOLS_SUBPROCESS_BASELINE`(25) 三档，
#      各自独立、互不联动，总数不设档（否则又是第四个口径）。
#    历史值 69 保留在本注释里仅供溯源，**不可作为判据**。

# 2026-10-04：基线按目录拆开，而不是笼统抬到 70。
# 理由：这条守卫要防的是**产品代码**绕过 `core.tool_registry.run_tool`
# （绕过完整性校验 / 危险参数门禁 / 降级链 / 调用审计）—— 那条路径在运行时。
# 而 `scripts/` 下的是**开发工具**，不在任何运行路径上：
#   scripts/live_proofs.py 调 `git show :<file>` 取修复前版本做活体验证（+1）。
# 把它算进产品额度，等于让开发工具挤占产品代码的安全预算；直接抬到 70 又会
# 悄悄放松对 `src/` 的约束。拆开两边各自设上限，**src/ 的约束分毫未松**
# （src 仍是 40，本次改动前后完全一致）。
_SRC_SUBPROCESS_BASELINE = 40
# 2026-10-07：30 → 48。**理由（按守卫要求显式说明）**：
#   当天新增 6 个变异验证脚本（`scripts/_mut_verify_env_selfcheck.py` /
#   `_mut_verify_scope_enforcement.py` / `_mut_verify_sast_gitignore.py` /
#   `_mut_verify_jwt_scan.py` 等），**每个都必须以子进程跑 pytest** —— 这是变异
#   验证机制的本体，不是"绕过治理的直连"。它们**不在运行路径**（守卫注释已说明
#   "scripts 不在运行路径"），因此不挤占 `src/` 的安全额度（src 仍卡 40，分毫未松）。
#   ⚠️ 同时本次把本守卫由**文本正则**改为 **AST 判定**：原先 `pat.findall(text)`
#   会把注释里的 `create_subprocess_exec` 数成一处调用（实测假阳性：
#   `dependency_scanner.py` 的注释使 src 40 → 41 报红，代码并无真实新增）。
#   改 AST 后 src 的真实计数 ≤ 40，本守卫对 src/ 的约束**更准且未放松**。
#
# 2026-10-07 第二次修正：48 → 52。**上一次抬基线少算了 2 个，本守卫从 cdb028b2
# 起就一直红着**（实测 dc5581a6 = 50 已超 48）。用 `git show <rev>:scripts/**`
# 重算历史计数确认，不是工作区口径：
#     dc5581a6（本次 T4-1 动手前）= 50  ⇒ 既有失败，非本次引入
#     73be41ba（本次 T4-1 之后）   = 51  ⇒ 本次仅 +1（`_mut_verify_t4.py`）
# 之所以上轮少算：抬基线时按"当天新增脚本"口头点数，没用脚本重算全量。
# 本次仅新增 1 个（`scripts/_mut_verify_t4.py`），与既有 11 个 `_mut_verify_*.py`
# 同性质：**必须以子进程跑 pytest 才能验证变异**，属变异验证机制本体，
# 不是"绕过治理的直连"；且 scripts/ 不在运行路径，不挤占 src/ 的安全额度
# （src 仍卡 40，分毫未松）。
#
# ⚠️ 抬基线的正确做法：先用 `git show <rev>:scripts/**` 重算历史计数再定值，
#    不要口头点数——这正是上一次少算 2 个的原因。
#
# 🔧 2026-10-08 改为**分类计数**（治本，不再陷入"每加一个脚本就红一次"的循环）：
#   把 scripts/ 分成两类，分别设上限：
#     · `_DEVTOOL_PREFIXES`（变异验证/探针/取证类）——它们的存在意义就是
#       "以子进程跑 pytest 才能验证"，直连是**机制本体**，不是绕过治理。
#     · 其余 scripts/ —— 真正的工具脚本，直连受严格约束。
#   为什么必须分类：本项目平均每天新增 1~2 个 `_mut_verify_*.py`（2026-10-07 一天
#   就新增 4个）。单一基线 ⇒ 每加一个必红 ⇒ 守卫被"抬基线"训练成橡皮章，
#   反而失去防护力（这正是 MEMORY 里"橡皮章守卫"假绿的一种）。
#   ⚠️ 分类**只放宽 scripts/**，src/ 的 40 **分毫未松**。
_DEVTOOL_PREFIXES = (
    "_mut_verify_",     # 变异验证：必须 subprocess 跑 pytest
    "_probe_",          # 探针/取证脚本
    "_nondeterminism_", # 非确定性量化探针（同样要跑 pytest）
    "regression_credential",  # 验收凭证生成器（要跑 pytest 拿 junitxml）
)

#分类后的实测值（2026-10-08，`git show` + AST 重算，不是总数、不是口头点数）：
#   开发工具类 = 25   真实工具脚本 = 36（含 DSH 未提交的 agent_legs.py 3 条）
# ⚠️ 我第一版把两个值都设成"总数 60"—— **那是错的**，等于给真实工具脚本放行
#    24 条余量、约束形同虚设；变异验证 M1/M2 两条 SURVIVED 正是这么来的。
#    教训：**分类计数必须按类分别实测**，不能用总数冒充任一类的上限。
# ---------------------------------------------------------------------------
# 🔧 2026-10-08 最终方案：**显式豁免清单**（v1/v2 两种判据都被否，见下）
#
# ⛔ v1「文件名前缀」`_DEVTOOL_PREFIXES`：把脚本命名成 `_mut_verify_*.py`
#    就能自动进宽松额度 ⇒ **改个名就绕过治理**（DSH 核出）。否。
# ⛔ v2「行为性判据」（不被 src/tests 引用 + 只起一次性任务）：
#    判据③要看 subprocess 第一参，判据①②又要扫全文，而"名字出现在某处"≠"被引用"
#    （实测用 stem 子串匹配把 `benchmark`/`__init__` 这类通用词命中进无关文本，
#    referenced 虚增到 43）。数字连改三次仍不稳。否。
#
# ✅ v3「显式豁免清单」：文件名**逐个写死**，每条带理由。
#      · **改名字无效** —— 新名字不在清单里 ⇒ 走严格额度
#      · **加工具必须改本文件** ⇒ 改动落在 diff 里，天然可审计、可 review
#      · 数字稳定（判据是"集合成员"，不是启发式）
#
# 📐 上限 = 实测值，**余量一律为 0**（DSH 要求）。
#    实测（2026-10-08，AST 重算）：豁免清单内 = 25，其余 = 36 ⇒ 基线取 **36**。
#    src/ 仍 40，**分毫未松**。
# ---------------------------------------------------------------------------
_DEVTOOL_ALLOWLIST = {
    # ---- 变异验证脚本：必须以子进程跑 pytest，直连是机制本体 ----
    "_mut_verify_batch1.py": "批次1 变异验证",
    "_mut_verify_batch2.py": "批次2 变异验证",
    "_mut_verify_defect_a.py": "缺陷 A（mark_task_done 时机）变异验证",
    "_mut_verify_defect_b.py": "缺陷 B（去重键口径）变异验证",
    "_mut_verify_defect_ce.py": "缺陷 C+E（截断标记 / 异常不静默）变异验证",
    # 2026-10-09 补登记（第 3 批收口）：与上面 a/b/ce **同类**的变异验证脚本，
    # 上次交付漏登记 ⇒ 全量唯一失败（36→39）。
    # ⚠️ 选「登记」而不是「抬基线到 39」：清单里已有 `_mut_verify_defect_a/b/ce.py`，
    #    把 d/g/i 也登记才**一致**；若抬基线，同类脚本会一半在清单内、一半在清单外。
    "_mut_verify_defect_d.py": "缺陷 D（子域任务日志口径）变异验证",
    "_mut_verify_defect_g.py": "缺陷 G（审计动态 type 标记）变异验证",
    "_mut_verify_defect_i.py": "缺陷 I（max_payloads=None 哨兵）变异验证",
    # ⚠️ 连**变异验证脚本自己**也要登记（它也要 subprocess 跑 pytest）。
    #    写下这条时它刚把自己顶爆：基线 36→37 ⇒ 守卫立刻红。
    #    ⇒ 教训：`scripts/` 下新建任何 `_mut_verify_*.py`，**同一个动作里**必须登记。
    "_mut_verify_subproc_baseline.py": "subprocess 豁免登记守卫的变异验证",
    # ⚠️⚠️ 这是**同一个人在同一天第二次**犯同一个错：项 2 收口时新建了
    #    `_mut_verify_defect_d2.py`（也要 subprocess 跑 pytest）却忘了登记，
    #    **带着一条红的测试提交了**（`test_direct_subprocess_calls_do_not_grow`）。
    #    ⇒ 纪律补充：新脚本 ⇒ **先登记，再跑测试，最后提交**（三步顺序不能颠倒）。
    "_mut_verify_defect_d2.py": "缺陷 D 运行时守卫（M-D1/D2/D3）变异验证",
    # 项 3 收口时新建。⇒ 按「1.新脚本 2.登记 3.跑测试→绿→提交」的顺序，
    #    **这一次先登记再跑测试**（前两次都是反过来，结果都带着红测试提交了）。
    "_mut_verify_defect_i2.py": "缺陷 I 第二处假绿守卫（M-I1/I2/I3）变异验证",
    # 同上三步顺序：新建 → **先登记** → 跑测试 → 提交（前两次都栽在"忘了登记"）
    "_mut_verify_swallow_signal.py": "异常可见性守卫（M-SW1..M-SW5）变异验证",
    "_mut_verify_env_selfcheck.py": "环境自检变异验证",
    "_mut_verify_evidence.py": "凭证守卫变异验证",
    "_mut_verify_jwt_scan.py": "JWT 扫描变异验证",
    "_mut_verify_p03_timings.py": "P0-3 计时变异验证",
    "_mut_verify_phase_breakdown.py": "阶段耗时变异验证",
    "_mut_verify_profile_recon.py": "档位/recon 变异验证",
    # 逆向静态引擎（`engines/re_static_engine.py`，M1..M9）变异验证。**第三次**踩同一个坑：
    # 新脚本落地后先跑了本守卫、看到它红（36→37），才回来登记。
    # ⇒ 顺序仍然是「1.新脚本 → 2.登记 → 3.跑测试 → 4.提交」；本次是**先跑了一次**才发现，
    #    结果一样（没带着红测试提交），但浪费一轮。守卫本身工作正常，没有放宽。
    "_mut_verify_re_static.py": "逆向静态引擎（PE/ELF/APK/DEX）变异验证",
    # 移动端 / 内网 AD 两个引擎的变异验证（同日交付）。**第四次**遇到同一个坑，
    # 但这次**按顺序先登记再跑**：前三次都是先跑守卫、看到 36→3N 红了才回来补登记。
    # ⇒ 顺序「1.新脚本 → 2.登记 → 3.跑测试 → 4.提交」，本次没有浪费任何一轮。
    "_mut_verify_mobile_static.py": "移动端静态引擎（APK/manifest/权限/导出组件）变异验证",
    "_mut_verify_ad_enum.py": "内网 AD 枚举引擎（授权两层/quota/SMB）变异验证",
    "_mut_verify_sast_gitignore.py": "SAST gitignore 变异验证",
    "_mut_verify_scope_enforcement.py": "scope 强制变异验证",
    "_mut_verify_subproc_class.py": "subprocess 分类守卫变异验证",
    "_mut_verify_t4.py": "T4-1 变异验证",
    "_mut_verify_tool_path.py": "工具路径变异验证",
    # ---- 探针 / 取证 ----
    "_probe_env_selfcheck.py": "环境自检探针",
    "_probe_sast_silent_loss.py": "SAST 静默丢失探针",
    "_nondeterminism_probe.py": "非确定性量化探针",
    "recon_lane_ab.py": "P1-4 侦察车道单车道 A/B 探针（子进程隔离 settings 单例）",
    # ---- 验收凭证生成器（要跑 pytest 拿 junitxml）----
    "regression_credential.py": "回归验收凭证生成器",
}
_SCRIPTS_SUBPROCESS_BASELINE = 36   # 真实工具脚本（实测 36，余量 0）


def test_direct_subprocess_calls_do_not_grow():
    """直连 subprocess 调用点数量不得增长（治理绕过面控制）。

    产品代码（src/）与开发脚本（scripts/）**分别设基线**：
    前者在运行时、必须严守；后者不在运行路径（见 `_SCRIPTS_SUBPROCESS_BASELINE` 注释）。

    ⚠️ 2026-10-07 改 **AST 判定**（原先按文本正则 `pat.findall(text)`）。
    实测假阳性：`dependency_scanner.py` 新增的**注释**里描述了失败模式、
    写了 `create_subprocess_exec` 这个词 ⇒ 被正则数成"一处直连调用"
    （src 40 → 41 报红），而代码里**没有任何真实新增**。
    这正是 MEMORY 铁律 A5「**纯文本正则守卫把注释当代码**」的同型问题
    —— 与本文件同批修的 `TestSettingsNoGhost._collect_refs`（docstring 里的方法名被当成配置项）
    是同一类缺陷。AST 只看真实调用节点，注释与字符串天然不计入。
    """
    import ast as _ast

    def _count_calls(text: str) -> int:
        """数**真实**的直连调用节点（注释/字符串不计入）。"""
        try:
            tree = _ast.parse(text)
        except SyntaxError as _se:
            # 与 TestSettingsNoGhost 同口径：语法坏掉必须响亮，不许静默跳过
            # （跳过的文件里的直连调用会全部逃过守卫）。
            raise AssertionError(f"守卫无法解析文件（SyntaxError: {_se.msg}）") from _se
        n = 0
        for node in _ast.walk(tree):
            if not isinstance(node, _ast.Call) or not isinstance(node.func, _ast.Attribute):
                continue
            attr = node.func.attr
            if attr in ("create_subprocess_exec", "create_subprocess_shell"):
                n += 1
            elif (attr in ("run", "Popen", "check_output", "check_call", "call")
                  and isinstance(node.func.value, _ast.Name)
                  and node.func.value.id == "subprocess"):
                n += 1
        return n

    # ---- 行为性判据 ①②：先建「被 src/ 或 tests/ 引用」的脚本名集合 ----
    # 用 AST 找 import/字符串字面量都不够准（字符串里提到 ≠ 真正引用），
    # 这里取**可证伪的下界**：只要 src/ 或 tests/ 下任一 .py 的**文本内容**里
    # 出现过该脚本的 stem，就认为"可能被引用" ⇒ **从严**归类为真实工具脚本。
    # （宁可从严 —— 从严只会让约束更紧，不会放行。）
    total, per_file, src_total, scripts_total = 0, {}, 0, 0
    exempt_total, exempt_files = 0, {}
    for base, is_scripts in ((_SRC, False), (_ROOT / "scripts", True)):
        for p in base.rglob("*.py"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            n = _count_calls(text)
            if n:
                total += n
                rel = str(p.relative_to(_ROOT)).replace("\\", "/")
                per_file[rel] = n
                if is_scripts and p.name in _DEVTOOL_ALLOWLIST:
                    exempt_total += n
                    exempt_files[rel] = n
                elif is_scripts:
                    scripts_total += n
                else:
                    src_total += n

    assert total > 0, "扫描异常：一处直连都没找到，说明匹配规则失效"
    # 产品代码：额度分毫未松（40）。
    assert src_total <= _SRC_SUBPROCESS_BASELINE, (
        f"产品代码直连 subprocess 由基线 {_SRC_SUBPROCESS_BASELINE} 增长到 {src_total} —— "
        "直连即绕过 run_tool 的完整性校验/危险参数门禁/降级链/调用审计。\n"
        "请优先改走 core.tool_registry.run_tool；确需直连则在测试里显式抬升基线并说明理由。\n"
        f"当前分布 Top10: {sorted(per_file.items(), key=lambda x: -x[1])[:10]}")
    # scripts/：上限 = 实测值，余量 0（**阻止增量**是本守卫的本体口径）。
    assert scripts_total <= _SCRIPTS_SUBPROCESS_BASELINE, (
        f"scripts/ 下（豁免清单外）直连 subprocess 由 {_SCRIPTS_SUBPROCESS_BASELINE} "
        f"增长到 {scripts_total}（上限=实测值，余量 0）：\n"
        f"{sorted((k, v) for k, v in per_file.items() if k.startswith('scripts/') and k not in exempt_files)}\n"
        "⚠️ 豁免是**显式清单**（`_DEVTOOL_ALLOWLIST`，逐个文件名 + 理由），"
        "**改个文件名混不进来** —— 新脚本要么登记进清单并写理由，要么走本严格额度。"
    )
    # 豁免清单内的脚本：必须**确实存在**（防止清单里留着已删文件的幽灵条目，
    # 那会让"豁免"变成无法核对的暗账）。
    missing = [name for name in _DEVTOOL_ALLOWLIST
               if not (_ROOT / "scripts" / name).exists()]
    assert not missing, (
        f"_DEVTOOL_ALLOWLIST 里有不存在的文件（幽灵条目，豁免成了暗账）：{missing}\n"
        "文件删了请把条目一并移除。"
    )
    # 清单必须带理由（空理由 = 说不清为什么豁免 ⇒ 不许豁免）
    no_reason = [n for n, why in _DEVTOOL_ALLOWLIST.items() if not (why or "").strip()]
    assert not no_reason, f"_DEVTOOL_ALLOWLIST 里这些条目没写理由：{no_reason}"


def test_sandbox_status_reports_effective_backend():
    """沙箱状态必须**可查询且字段齐全**，如实反映"危险模式下是否真的隔离"。

    背景：`sandbox_enabled` 默认 True，但后端默认 `local`（= 无进程隔离，仅集中审计）；
    危险模式下 write/destructive 会默认改走 docker，而 docker 不可用时是**静默降级 local**
    —— 使用者极易误以为"危险模式有隔离"。故把真实状态做成可查询快照。
    """
    from vulnclaw.core.tool_governance import get_governance

    s = get_governance().sandbox_status()
    for key in ("enabled", "configured_backend", "dangerous_mode", "docker_sdk_available",
                "docker_daemon_reachable", "effective_for_write_destructive", "note"):
        assert key in s, f"sandbox_status 缺字段: {key}"
    assert s["effective_for_write_destructive"], "必须给出实际生效后端的结论"
    if (s["dangerous_mode"] == "allow" and s["configured_backend"] == "local"
            and s["docker_daemon_reachable"] is False):
        assert "降级" in s["effective_for_write_destructive"], (
            "危险模式 + docker 不可达时必须明确标注降级（不能让人误以为有隔离）")


def test_capability_chains_reference_declared_tools():
    """capabilities 候选链引用的工具，必须都在 tools 段声明过。"""
    dir_tools, d = _load_directory()
    caps = d.get("capabilities") or {}
    assert len(caps) >= 10, f"能力段解析异常: {len(caps)}"
    bad = {}
    for cap, spec in caps.items():
        for cand in (spec or {}).get("candidates") or []:
            if cand not in dir_tools:
                bad.setdefault(cap, []).append(cand)
    assert not bad, f"能力候选链引用了 tools 段未声明的工具: {bad}"


# ============================================================
# 6) 工具输出契约（2026-09-18）
# ============================================================
# 样本**全部来自实测真实输出**（第 62-65 轮逐工具核对 `工具名 -h` 与真实运行时采集），
# 不是凭想象写的。目的：工具升级导致输出格式变化时本组测试立刻红，
# 而不是等到线上出现"跑过了但零结果"—— 那正是 61-65 轮 15 个 bug 的共同症状。
_SAMPLES = {
    # nmap -oG - 的 grepable 行：closed / filtered 都会出现，**只有 open 算开放**
    "nmap": ("Host: 127.0.0.1 (localhost)\tStatus: Up\n"
             "Host: 127.0.0.1 (localhost)\tPorts: 80/closed/tcp//http///, "
             "135/open/tcp//msrpc///, 445/filtered/tcp//microsoft-ds///\n"),
    # rustscan -g：只列 open，格式 `host -> [p1,p2]`
    "rustscan": "127.0.0.1 -> [135,445]\n",
    # cdncheck -resp -nc：无 ANSI 色码，首行形如 `<host> [waf] [cloudflare]`
    "cdncheck": "www.cloudflare.com [waf] [cloudflare]\n",
}


def _fake_run_tool(tool: str):
    async def _run(name, args=None, timeout=None, extra_args=None, **kw):
        assert name == tool, f"契约样本只提供 {tool}，实际调用了 {name}"
        return {"success": True, "stdout": _SAMPLES[tool], "stderr": "", "returncode": 0}
    return _run


@pytest.mark.asyncio
async def test_nmap_grepable_contract_counts_only_open(monkeypatch):
    """nmap 契约：closed / filtered **不得**计入开放端口。

    历史 bug：原实现只取 `p.split("/")[0]` 完全不看 state
    → 把 closed 端口当开放，污染资产测绘并触发对不存在端口的服务探测。
    """
    from vulnclaw.modules import recon as R

    monkeypatch.setattr(R, "tool_available", lambda _n: True)
    monkeypatch.setattr(R, "run_tool", _fake_run_tool("nmap"))

    scanner = R.PortScanner()
    ports = await scanner._scan_with_nmap(["127.0.0.1"])
    assert ports == {135}, f"应只收 open 端口，实际: {ports}"


@pytest.mark.asyncio
async def test_rustscan_grepable_contract(monkeypatch):
    """rustscan 契约：`host -> [p1,p2]` 解析（-g 走 grepable 避开 ANSI 色码）。"""
    from vulnclaw.modules import recon as R

    monkeypatch.setattr(R, "tool_available", lambda _n: True)
    monkeypatch.setattr(R, "run_tool", _fake_run_tool("rustscan"))

    scanner = R.PortScanner()
    ports = await scanner._scan_with_rustscan(["127.0.0.1"])
    assert ports == {135, 445}, f"rustscan 解析结果异常: {ports}"


@pytest.mark.asyncio
async def test_cdncheck_contract_returns_tech_line(monkeypatch):
    """cdncheck 契约：`-resp -nc` 输出首行即 `<host> [waf] [技术名]`。

    历史 bug：`default_args` 曾写非法旗标 `-json`（实际只有 -j/-jsonl）
    → rc=2、每次失败 → CDN 检测从未生效；且不加 -resp 时只回显域名，
    会被上层当成"CDN 名称"。本契约同时锁住"有技术名"与"无 ANSI 码"。
    """
    from vulnclaw.modules import recon as R

    monkeypatch.setattr(R, "tool_available", lambda _n: True)
    monkeypatch.setattr(R, "run_tool", _fake_run_tool("cdncheck"))

    collector = R.EndpointCollector()
    info = await collector._detect_cdn("www.cloudflare.com")
    assert info == "www.cloudflare.com [waf] [cloudflare]", info
    assert "\x1b[" not in info, "输出不得带 ANSI 颜色码（会污染结构化字段与日志）"


def test_log_tool_state_distinguishes_empty_from_error():
    """三态语义契约：`empty`（成功但零输出）必须与 `error` 分开记录。

    背景：waybackurls/gau 依赖的公网归档服务不可达时是 **rc=0 + 空 stdout**，
    与"目标没有历史 URL"在调用方看来完全一样 → 曾把"没拿到"误当"目标干净"。
    """
    from vulnclaw.modules import recon as R

    c = R.EndpointCollector()
    c._log_tool_state("waybackurls", "empty")
    c._log_tool_state("gau", "error", "rc=1")
    c._log_tool_state("fff", "ok")
    c._log_tool_state("nope", "missing")

    st = c._tool_stats
    assert st["waybackurls"]["state"] == "empty"
    assert st["gau"]["state"] == "error" and st["gau"]["detail"] == "rc=1"
    assert st["fff"]["state"] == "ok"
    assert st["nope"]["state"] == "missing"
    # empty 与 error 必须是两个不同状态（合并会掩盖"数据源不可达"）
    assert st["waybackurls"]["state"] != st["gau"]["state"]


# ---------------- 工具禁用清单（2026-09-19） ----------------
def test_tool_denylist_makes_tool_unavailable(monkeypatch):
    """`TOOL_DENYLIST` 命中的工具必须按"不可用/未配置"处理（大小写不敏感）。

    为什么：需要一个统一入口关掉"本环境不可达/零收益"的外置工具（interactsh-client
    每次白等 8s、ehole/fff 缺二进制、gospider/waybackurls 恒零结果）。收口点在
    `resolve_tool_path`，因此 `tool_available` 与 `run_tool` 口径必须一致。
    """
    from vulnclaw.core import tool_registry as _tr

    monkeypatch.setattr(_tr.settings, "tool_denylist", "fff, EHole ,gospider", raising=False)
    assert _tr.is_tool_denied("fff") is True
    assert _tr.is_tool_denied("EHOLE") is True       # 大小写不敏感
    assert _tr.is_tool_denied("gospider") is True
    assert _tr.is_tool_denied("nuclei") is False
    # 收口点生效：解析不到路径 → tool_available 为 False、load_tool_config 为 None
    assert _tr.resolve_tool_path("fff") is None
    assert _tr.tool_available("fff") is False
    assert _tr.load_tool_config("fff") is None


def test_tool_denylist_empty_keeps_old_behavior(monkeypatch):
    """清单为空时不得影响任何工具（零行为变更）。"""
    from vulnclaw.core import tool_registry as _tr

    monkeypatch.setattr(_tr.settings, "tool_denylist", "", raising=False)
    assert _tr.is_tool_denied("anything") is False


# ---------------- 基线响应契约（2026-09-19 生产实测修复） ----------------
def test_normal_responses_cache_never_written_as_dict():
    """`orchestrator._normal_responses` 的写入值必须是 `(status, text, headers)` 三元组。

    为什么：生产实测（coverage.json）——recon（`phases_recon.py:105/119`）与 dag
    （`executor.py:465`）曾写入 `{"status","text","headers"}` **dict**，而引擎按
    「tuple 或 aiohttp 响应对象」二态兼容，dict 属无人兜的第三态 ⇒ 9 个引擎整轮
    TypeError（该轮 48 次引擎运行中 12 次失败）、十余个引擎经 get_normal_text/status
    拿到**空基线**（守卫恒真/盲注分支静默关闭）。本守卫钉死写入形态防漂移。
    """
    import re as _re
    from pathlib import Path as _P

    root = _P(__file__).resolve().parents[1] / "src" / "vulnclaw"
    offenders = []
    for _f in root.rglob("*.py"):
        _txt = _f.read_text(encoding="utf-8", errors="ignore")
        for _m in _re.finditer(r"_normal_responses\[[^\]]*\]\s*=\s*\{", _txt):
            _ln = _txt[: _m.start()].count("\n") + 1
            offenders.append(f"{_f.name}:{_ln}")
    assert not offenders, f"_normal_responses 不得写入 dict（应为三元组）：{offenders}"


def test_engine_baseline_helpers_accept_dict_form():
    """引擎侧基线取值必须兼容 dict 形态（防"空基线"静默退化）。"""
    from types import SimpleNamespace

    from vulnclaw.engines import base as _base

    _stub = SimpleNamespace()
    _d = {"status": 200, "text": "<html>Hello</html>", "headers": {"X-Test": "1"}}
    assert _base.BaseEngine.get_normal_text(_stub, _d) == "<html>Hello</html>"
    assert _base.BaseEngine.get_normal_status(_stub, _d) == 200
    assert _base.BaseEngine.get_headers(_stub, _d).get("x-test") == "1"
    # tuple 形态行为保持不变
    assert _base.BaseEngine.get_normal_text(_stub, (200, "abc", {})) == "abc"
    assert _base.BaseEngine.get_normal_status(_stub, (404, "x", {})) == 404


# ============================================================
# 7) 危险闸门接线（G-03 / G-04 / G-05，2026-10-03）
# ============================================================
# 三条被这次修复钉死的 fail-open：
#   G-05 `DANGEROUS_OPS` 的键是**动作名**，闸门收到的是**工具名**，无映射 ⇒ 别名工具
#        （msf/metasploit/msfconsole/burp_intruder/shell）实测 allowed=True；
#   G-04 `run_tool` 的唯一执行前拦截点对 `compliance` 零命中 ⇒ 合规模式管不到工具层；
#   G-03 sqlmap 的数据提取入口直连子进程，`require_approval`/`url_in_scope`/`run_tool`
#        零命中 ⇒ `--dump` 拖库不过任何闸门。
def test_danger_levels_derived_from_danger_guard():
    """工具分级表必须与 danger_guard 的画像表**同源**（禁止再各写一份）。"""
    from vulnclaw.core.danger_guard import TOOL_DANGER_PROFILES, tool_danger_level

    for name in TOOL_DANGER_PROFILES:
        assert tool_registry.grade_danger_op(name) == tool_danger_level(name), (
            f"{name} 的分级与 danger_guard 画像不一致（两处数据源又分叉了）")
    assert tool_registry.grade_danger_op("msf") == "destructive"
    assert tool_registry.grade_danger_op("curl") == "write"
    assert tool_registry.grade_danger_op("sqlmap") == "write"
    # 负控：只读工具仍是 read（合并数据源不得把它们误升级成"默认被拒"）
    for read_tool in ("nuclei", "EHole", "katana", "httpx", "nikto", "ffuf",
                      "unknown_tool_xyz", ""):
        assert tool_registry.grade_danger_op(read_tool) == "read", read_tool


def _force_tool_config(monkeypatch):
    """把 run_tool 的执行路径钉成"假执行"：不解析真实二进制、不起子进程，只记 level。

    注意 config 里必须带 `capabilities`：`_run_tool_impl` 对"自动发现且无能力指纹"的条目
    会先跑 `_probe_capabilities`（真 subprocess），失败后退到 `_raw_command`（**又是一次真
    子进程**）—— 在禁用了子进程的环境里会直接抛 WinError，用例就变成"测环境"而不是测闸门。
    """
    import sys as _sys

    cfg = {"executable": _sys.executable, "default_args": "", "timeout": 5,
           "output_format": "text", "output_file": False,
           "capabilities": {"json": False, "silent": False, "timeout": False,
                            "output_file": False, "probe": "-h"}}
    monkeypatch.setattr(tool_registry, "load_tool_config", lambda n: dict(cfg))
    monkeypatch.setattr(tool_registry, "_load_config_file", lambda p: {})
    monkeypatch.setattr(tool_registry, "resolve_configured_tool", lambda n, c: _sys.executable)
    levels: list = []

    async def _fake_sandbox(cmd, timeout, stdin_text=None, level="read", backend=None, env=None):
        levels.append(level)
        return (0, "MOCK-STDOUT", "")

    monkeypatch.setattr(tool_registry, "sandbox_run", _fake_sandbox)
    return levels


def test_run_tool_respects_compliance_mode(monkeypatch):
    """G-04：`run_tool` 的执行前拦截点必须感知 COMPLIANCE_MODE。

    关键在于"用户显式把 G5 分级门打开"（DANGER_LEVEL_WRITE_ALLOW=1 + DANGEROUS_MODE=allow）
    **也不能**绕过合规硬上限 —— 修复前这里对 `compliance` 零命中，形同虚设。
    """
    import asyncio as _aio

    from vulnclaw.config import settings as app_settings
    from vulnclaw.core.danger_guard import guard as _singleton

    levels = _force_tool_config(monkeypatch)
    monkeypatch.setattr(app_settings, "danger_level_write_allow", True)
    monkeypatch.setattr(app_settings, "dangerous_mode", "allow")

    _singleton.set_compliance(True)
    blocked = _aio.run(tool_registry.run_tool("curl", args=["-sS", "-i", "http://127.0.0.1:1/"]))
    assert blocked.get("guard_denied") is True, "合规模式下 write 级工具必须在执行前被拦"
    assert "COMPLIANCE_MODE" in str(blocked.get("error"))
    assert levels == [], "被拦时不得真起子进程"

    _singleton.set_compliance(False)
    allowed = _aio.run(tool_registry.run_tool("curl", args=["-sS", "-i", "http://127.0.0.1:1/"]))
    assert not allowed.get("guard_denied"), "合规模式关闭后不得继续拦截"
    assert levels == ["write"], f"放行后才允许进沙箱执行；result={allowed}"


def test_run_tool_read_level_tools_unaffected_by_compliance(monkeypatch):
    """负控：read 级工具（默认档正常扫描能力）在合规模式下**照旧执行**。

    这是"安全收紧不得打死正常扫描"的机械化保证 —— recon 的端口扫描/指纹/模板扫描
    全部走 read 级，若被合规模式拦掉，等于默认档产品不可用。
    """
    import asyncio as _aio

    from vulnclaw.config import settings as app_settings
    from vulnclaw.core.danger_guard import guard as _singleton

    levels = _force_tool_config(monkeypatch)
    monkeypatch.setattr(app_settings, "dangerous_mode", "deny")
    _singleton.set_compliance(True)
    for name in ("nuclei", "nmap", "EHole", "katana"):
        res = _aio.run(tool_registry.run_tool(name, args=["-u", "http://127.0.0.1:1/"]))
        assert not res.get("guard_denied"), f"{name} 是 read 级工具，不该被合规模式拦"
    assert levels == ["read"] * 4


def test_sqlmap_extraction_entries_all_gated():
    """G-03 机械化守卫：四个数据提取入口都必须过闸门，且**只有**它们过。

    - 入口清单与源码逐个比对 ⇒ 新增提取入口漏闸门立刻红；
    - `confirm` / `check_waf` / `generate_poc` 不得过闸门（否则 SQLi 检测链被自伤）。
    """
    import inspect

    from vulnclaw.deepsec import sqlmap_wrapper as _m

    assert set(_m.SQLMAP_DATA_EXTRACTION_ACTIONS) == {
        "extract_data", "extract", "enumerate_columns", "_extract_via_cli"}
    for name in _m.SQLMAP_DATA_EXTRACTION_ACTIONS:
        body = inspect.getsource(getattr(_m.SQLMapWrapper, name))
        assert "_gate_data_extraction" in body, f"{name} 未过 G-03 闸门（拖库入口漏门禁）"
    for name in ("confirm", "check_waf", "generate_poc"):
        body = inspect.getsource(getattr(_m.SQLMapWrapper, name))
        assert "_gate_data_extraction" not in body, (
            f"{name} 是验证/信息类动作，不应被数据提取闸门拦（会打死 SQLi 实锤能力）")


def test_sqlmap_data_extraction_blocked_in_compliance():
    """G-03：合规模式下 `extract` / `enumerate_columns` / 全量提取必须抛错。"""
    import asyncio as _aio

    from vulnclaw.deepsec.sqlmap_wrapper import (
        SQLMapWrapper,
        SqlmapDataExtractionBlocked,
        _gate_data_extraction,
    )
    from vulnclaw.core.danger_guard import guard as _singleton

    _singleton.set_compliance(True)
    wrapper = SQLMapWrapper(target="http://127.0.0.1:8080/x")

    async def _scenario():
        for name in ("extract", "enumerate_columns", "extract_data", "_extract_via_cli"):
            with pytest.raises(SqlmapDataExtractionBlocked):
                await getattr(wrapper, name)("http://127.0.0.1:8080/x?id=1", "id")

    _aio.run(_scenario())

    # 负控：验证类 `confirm` 不受此闸门（否则默认档 SQLi 实锤能力直接没了）
    wrapper2 = SQLMapWrapper(target="http://127.0.0.1:8080/x")
    wrapper2._get_sqlmap_path = lambda: ""      # 不起真实 sqlmap 子进程
    res = _aio.run(wrapper2.confirm("http://127.0.0.1:8080/x", "id"))
    assert isinstance(res, dict) and "confirmed" in res, "confirm 不得被数据提取闸门拦"

    # 未登记的动作名一律拒绝进闸门（防止新增入口"忘了登记"反而绕开）
    with pytest.raises(ValueError):
        _gate_data_extraction("check_waf", "http://127.0.0.1:8080/x")
