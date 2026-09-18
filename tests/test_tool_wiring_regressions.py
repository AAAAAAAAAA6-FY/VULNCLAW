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
    "trivy": "依赖扫描：code audit 路径直调；二进制未安装（下载源 404，见 tools 下载清单）",
    "nikto": "由 cve_nuclei.run_nikto 经 run_tool('nikto') 直调，参数硬编码故无需 tools.yaml 配置",
    "amass": "已声明且二进制可执行（--probe 实测 EXECUTABLE），但尚无调用点（待接线）",
    "commix": "交叉验证层（cross_verify.py::_run_commix）经 run_tool('commix') 直调；"
              "二进制未安装（Python 脚本型），fail-open 跳过",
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
# 存量实测 69 处，其中多数合法（调解释器、git、本地脚本），逐一收口是大工程，
# 故本守卫取「**阻止增量**」口径：总数不得超过基线；
# 确需新增直连时，必须在下方显式抬升数字**并在提交信息里说明为什么不能走 run_tool**。
_SUBPROCESS_BASELINE = 69


def test_direct_subprocess_calls_do_not_grow():
    """直连 subprocess 调用点数量不得增长（治理绕过面控制）。"""
    pat = re.compile(r"subprocess\.(?:run|Popen|check_output|check_call|call)\("
                     r"|create_subprocess_exec|create_subprocess_shell")
    total, per_file = 0, {}
    for base in (_SRC, _ROOT / "scripts"):
        for p in base.rglob("*.py"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            n = len(pat.findall(text))
            if n:
                total += n
                per_file[str(p.relative_to(_ROOT)).replace("\\", "/")] = n

    assert total > 0, "扫描异常：一处直连都没找到，说明匹配规则失效"
    assert total <= _SUBPROCESS_BASELINE, (
        f"直连 subprocess 调用点由基线 {_SUBPROCESS_BASELINE} 增长到 {total} —— "
        "直连即绕过 run_tool 的完整性校验/危险参数门禁/降级链/调用审计。\n"
        "请优先改走 core.tool_registry.run_tool；确需直连则在测试里显式抬升基线并说明理由。\n"
        f"当前分布 Top10: {sorted(per_file.items(), key=lambda x: -x[1])[:10]}")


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
