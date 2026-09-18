"""核心导入测试"""


def test_import_vulnclaw():
    import vulnclaw
    assert hasattr(vulnclaw, "__version__")


def test_import_config():
    from vulnclaw.config import settings
    assert settings is not None


def test_import_exceptions():
    from vulnclaw.exceptions import VULNCLAWError
    assert VULNCLAWError is not None


def test_import_engine_error():
    from vulnclaw.exceptions import EngineError
    assert EngineError is not None


def test_import_configuration_error():
    from vulnclaw.exceptions import ConfigurationError
    assert ConfigurationError is not None


def test_import_tool_error():
    from vulnclaw.exceptions import ToolError
    assert ToolError is not None


def test_import_scan_timeout_error():
    from vulnclaw.exceptions import ScanTimeoutError
    assert ScanTimeoutError is not None


def test_import_target_unreachable_error():
    from vulnclaw.exceptions import TargetUnreachableError
    assert TargetUnreachableError is not None


def test_exception_hierarchy():
    """验证异常继承关系"""
    from vulnclaw.exceptions import (
        VULNCLAWError, EngineError, ConfigurationError,
        ToolError, ScanTimeoutError, TargetUnreachableError
    )
    assert issubclass(EngineError, VULNCLAWError)
    assert issubclass(ConfigurationError, VULNCLAWError)
    assert issubclass(ToolError, VULNCLAWError)
    assert issubclass(ScanTimeoutError, VULNCLAWError)
    assert issubclass(TargetUnreachableError, VULNCLAWError)


# ==================================================================
# A4.5: LLM 语义缓存验收（OPTIMIZATION_ROADMAP P1-2）
# ==================================================================
import pytest  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


@pytest.fixture(autouse=True)
def _isolate_llm_shared_state():
    """LLM 语义缓存 / Provider 熔断是**进程级共享状态**，会制造"顺序依赖"假失败。

    实测：同 worker 内其它用例把 zhipu provider 打成 OPEN 后，本模块的缓存用例
    会在 `ask()` 里被熔断直接跳过 → `RuntimeError: 所有模型均被熔断跳过`，
    表现为"单独跑绿、全量跑红"。跑前统一复位，保证用例自洽（不依赖执行顺序）。
    """
    try:
        from vulnclaw.ai.core import LLMClient
        LLMClient._semantic_cache.clear()
        LLMClient._blocked_models = set()
        from vulnclaw.ai.provider_failover import get_provider_failover
        for cb in get_provider_failover()._breakers.values():
            cb._state = "CLOSED"
            cb._failures = 0
            cb._last_fail_time = None
    except Exception:  # noqa: BLE001 - 隔离失败不阻断用例本身
        pass
    yield


@pytest.mark.asyncio
async def test_llm_semantic_cache_hit():
    """同 prompt + use_cache=True：第二次命中缓存，网络层只调 1 次。"""
    from vulnclaw.ai.core import LLMClient

    client = LLMClient(api_key="test-key", models=["glm-4-flash"])
    calls = {"n": 0}

    async def fake_call_model_once(model, prompt, system, temperature, max_tokens, usage_site=None):
        calls["n"] += 1
        return "cached response"

    client._call_model_once = fake_call_model_once
    LLMClient._semantic_cache.clear()

    r1 = await client.ask("identical prompt for cache test", use_cache=True)
    r2 = await client.ask("identical prompt for cache test", use_cache=True)
    assert r1 == "cached response" and r2 == "cached response"
    assert calls["n"] == 1
    assert LLMClient.get_cache_stats()["size"] >= 1


@pytest.mark.asyncio
async def test_llm_semantic_cache_miss_on_diff_prompt():
    """不同 prompt 不命中缓存：网络调用 2 次。"""
    from vulnclaw.ai.core import LLMClient

    client = LLMClient(api_key="test-key", models=["glm-4-flash"])
    calls = {"n": 0}

    async def fake_call_model_once(model, prompt, system, temperature, max_tokens, usage_site=None):
        calls["n"] += 1
        return f"response-{calls['n']}"

    client._call_model_once = fake_call_model_once
    LLMClient._semantic_cache.clear()

    await client.ask("prompt A for cache test", use_cache=True)
    await client.ask("prompt B for cache test", use_cache=True)
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_llm_semantic_cache_disabled_by_default():
    """use_cache=False 不缓存：同 prompt 两次都走网络。"""
    from vulnclaw.ai.core import LLMClient

    client = LLMClient(api_key="test-key", models=["glm-4-flash"])
    calls = {"n": 0}

    async def fake_call_model_once(model, prompt, system, temperature, max_tokens, usage_site=None):
        calls["n"] += 1
        return "response"

    client._call_model_once = fake_call_model_once

    await client.ask("same prompt no cache", use_cache=False)
    await client.ask("same prompt no cache", use_cache=False)
    assert calls["n"] == 2


# ==================================================================
# 主链路冒烟（2026-09-16）：E2E 门禁不覆盖 orchestrator
# ==================================================================
# 事故背景：orchestrator.py 末尾曾混入 6 行 Markdown 表格残留导致 SyntaxError，
# 而 `eval_prf` 声明线 E2E **不经过 orchestrator**（直接驱引擎 + 声明匹配），
# F1=100% 完全无法发现 → 损坏潜伏多轮无人察觉。
# 本组断言把"主链路可导入 / 可实例化 / 无残留"变成显式门禁。
class TestMainChainSmoke:
    """主链路冒烟：任何文件级损坏都必须在测试里立刻暴露。"""

    def test_orchestrator_and_mixins_importable(self):
        """orchestrator 及其 3 个 mixin 必须可导入（防文件级损坏）。"""
        import importlib
        for mod in (
            "vulnclaw.ai.v100.orchestrator",
            "vulnclaw.ai.v100.orchestrator_models",
            "vulnclaw.ai.v100.orchestrator_stream",
            "vulnclaw.ai.v100.orchestrator_findings",
        ):
            importlib.import_module(mod)

    def test_orchestrator_class_exposes_core_methods(self):
        """V100Orchestrator 必须保留核心方法（mixin 拆分后不得丢方法）。

        注意：`compress_prompt` 是**模块级函数**（拆分时迁到 orchestrator_models
        并在 orchestrator 里再导出以保兼容），不是类方法 —— 它单独断言。
        """
        from vulnclaw.ai.v100.orchestrator import V100Orchestrator, compress_prompt
        for name in ("run", "_add_finding", "_ask_ai"):
            assert hasattr(V100Orchestrator, name), f"主链路方法缺失: {name}"
        assert callable(compress_prompt), "模块级 compress_prompt 再导出丢失"

    def test_main_chain_modules_parse(self):
        """AST 解析全部主链路模块（比 import 更快定位损坏行号）。"""
        import ast
        import pathlib
        base = pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
        targets = [base / "core" / "scanner.py"] + sorted((base / "ai" / "v100").glob("orchestrator*.py"))
        assert targets, "主链路模块定位失败"
        for p in targets:
            try:
                ast.parse(p.read_text(encoding="utf-8-sig"))
            except SyntaxError as exc:
                raise AssertionError(f"{p.name} 语法错误 @line {exc.lineno}: {exc.msg}") from exc

    def test_no_markdown_table_residue_in_src(self):
        """全 src 扫描：不得有 Markdown 表格残留（历史上真发生过，致 SyntaxError）。

        判据：以"数字 + tab"开头、且后续列形如 `xxx/yyy.py` 的行 ——
        正常 Python 代码不会长这样（连续 tab 分隔 + .py 路径列）。
        """
        import pathlib
        import re
        pat = re.compile(r"^\d+\t[^\t]+\t[^\t]+\.py\t")
        bad = []
        src = pathlib.Path(__file__).resolve().parents[1] / "src"
        for p in src.rglob("*.py"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if pat.match(line):
                    bad.append(f"{p.name}:{i}")
        assert not bad, f"发现表格残留（会导致 SyntaxError）: {bad[:5]}"


def test_subdomain_takeover_engine_registered():
    """子域接管引擎注册冒烟（2026-09-16 新增引擎）。

    注意：audit 的"测试提及"口径**只认 tests/test_*.py**，不认 yaml fixture ——
    新引擎只加 fixture 会让 GAP 从 0 变 1（dom_clobbering 当年同样踩过）。
    """
    from vulnclaw.engines import SubdomainTakeoverEngine
    e = SubdomainTakeoverEngine()
    assert e.name == "subdomain_takeover"
    assert e.TAKEOVER_FINGERPRINTS
    assert any(s == "GitHub Pages" for s, _p, _a in e.TAKEOVER_FINGERPRINTS)


class TestSettingsNoGhost:
    """配置项「幽灵引用」守卫。

    背景（2026-09-17 全量审计）：多处代码以 `getattr(settings, "xxx", 默认值)` 或
    `settings.xxx` 读取配置，但 `config/settings.py` **从未声明该字段** ——
    pydantic extra="ignore" 下读取端永远拿到兜底值，**用户配了也不生效**；
    若写成 `settings.xxx = v` 赋值，更会直接抛
    `ValueError: "Settings" object has no field`（历史真实案例：--no-passive）。

    本守卫把「代码引用的配置名 ⊆ Settings 字段」固化为断言，防止复发。
    """

    # 噪声白名单：这些命中来自路径/字符串（如 "/settings.inc.php"、
    # "\"settings.py\""）或字典方法调用，不是配置字段
    _NOISE = {"inc", "php", "py", "get", "lower", "split", "format", "items", "copy"}

    @staticmethod
    def _collect_refs():
        import pathlib
        import re
        root = pathlib.Path(__file__).resolve().parents[1]
        # 排除紧邻 '/'、'.'、引号 的 settings.（那是文件路径/字符串，不是配置对象）
        attr = re.compile(r"(?<![/\w.'\"])\bsettings\.([a-z_][a-z0-9_]*)")
        getattr_ = re.compile(
            r"""getattr\(\s*[\w.]*settings[\w.]*\s*,\s*['"]([a-z_][a-z0-9_]*)['"]""")
        refs = {}
        for base in (root / "src", root / "scripts"):
            for p in base.rglob("*.py"):
                try:
                    text = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                rel = str(p.relative_to(root)).replace("\\", "/")
                for i, line in enumerate(text.splitlines(), 1):
                    if line.strip().startswith("#"):
                        continue
                    for m in attr.finditer(line):
                        name = m.group(1)
                        if name in TestSettingsNoGhost._NOISE:
                            continue
                        if line[m.end():m.end() + 1] == "(":  # 方法调用
                            continue
                        refs.setdefault(name, []).append(f"{rel}:{i}")
                    for m in getattr_.finditer(line):
                        refs.setdefault(m.group(1), []).append(f"{rel}:{i}")
        return refs

    def test_no_ghost_settings_reference(self):
        """代码引用的每个 settings 字段都必须在 Settings 里声明。"""
        from vulnclaw.config.settings import Settings

        fields = set(getattr(Settings, "model_fields", {}) or {})
        refs = self._collect_refs()
        # 防退化：扫描逻辑写坏会得到空集而"静默通过"，这里卡住下限
        assert len(fields) >= 300, f"字段数异常偏小，扫描可能失效: {len(fields)}"
        assert len(refs) >= 40, f"引用点异常偏小，扫描可能失效: {len(refs)}"

        ghost = {k: v for k, v in refs.items() if k not in fields}
        assert not ghost, "引用了未声明的配置项（配了也不生效）: " + "; ".join(
            f"{k} @{v[:2]}" for k, v in sorted(ghost.items())[:10])

    def test_no_passive_assignable(self):
        """--no-passive 回归门禁：曾因字段未声明导致赋值抛 ValueError。

        scan_main.py 走的是 `settings.no_passive = True`（赋值而非读取），
        在 pydantic extra="ignore" 下对未声明字段赋值会直接抛异常并中断启动。
        """
        from vulnclaw.config.settings import settings

        assert "no_passive" in type(settings).model_fields
        original = settings.no_passive
        try:
            settings.no_passive = True
            assert settings.no_passive is True
        finally:
            settings.no_passive = original

    # 2026-09-18 审计确认的**存量死配置**（在 settings 里声明了，但全项目无消费点）。
    # 处置建议（待排期，本轮只做"阻止增量"）：
    #   · 建议**接线**：`xss_browser_timeout`（浏览器验证超时）、`crawl_js_sourcemap`、
    #     `crawl_render_spa`（爬取能力开关，对应 D3.2/SPA 渲染）、`cache_ttl`；
    #   · 建议确认无外部依赖后**删除**：`debug`、`output_dir`、`max_paths`、
    #     `max_burp_history`、`distributed_scan`、`provider_priority`、
    #     `component_cve_check`、`backend_component_cve`、`cloud_container_exposure`、
    #     `password_reset`（后四个疑为早期引擎开关残留，现由 scan_profiles 控制）。
    # 通过 f-string / 变量批量读取的字段族（静态扫描按名字匹配不到），按前缀豁免。
    _DYN_FAMILY_PREFIXES = (
        "phase_timeout_",     # getattr(settings, f"phase_timeout_{name}_s")
        "target_probe_",      # 容量探测参数族，循环读取
        "anti_scan_",         # 反制基线参数族
        "tool_download_",     # 下载相关的 key 循环读取
    )

    # 2026-09-18 审计确认的**存量死配置**（在 settings 里声明了，但全项目无消费点）。
    _KNOWN_DEAD = frozenset({
        # --- A 类：既无 `settings.X` 访问、也无字符串提及（静态全无痕迹）---
        "DEFAULT_AI_MODEL_CODES", "PLUGIN_DIR",          # 与模块级常量同名冗余
        "api_bola_test", "asset_surface_repos",          # 早期引擎开关/配置残留
        "burp_api_key", "burp_api_url",                  # Burp 侧疑似直接读环境变量，绕过 settings
        "extra_headers", "report_include_poc", "report_sarif",
        # --- B 类：有字符串提及，但无可达消费点（声明后未接线）---
        "xss_browser_timeout", "crawl_js_sourcemap", "crawl_render_spa", "cache_ttl",
        "debug", "output_dir", "max_paths", "max_burp_history", "distributed_scan",
        "provider_priority", "component_cve_check", "backend_component_cve",
        "cloud_container_exposure", "password_reset",
    })
    # 后续处置建议（按性价比）：
    #   · 优先**接线**：`extra_headers`（通用请求头）、`report_include_poc` / `report_sarif`
    #     （报告开关）、`burp_api_key`/`burp_api_url`（让 Burp 凭证走统一配置）、
    #     `xss_browser_timeout`（浏览器验证超时）；
    #   · 建议**删除**：A 类里与模块常量重复的两个 + 早期引擎开关残留 4 个。

    @staticmethod
    def _referenced_settings_names():
        """扫描 src/ + scripts/ 里 `settings.<name>` 与 `getattr(settings, "<name>")`。"""
        import pathlib
        import re
        root = pathlib.Path(__file__).resolve().parents[1]
        # 排除紧邻 '/'、'.'、引号 的（那是文件路径/字符串，如 "/settings.py"、"settings.py"）。
        # 注意**不能**排除前导 `_`/字母：`_settings.target`、`self.settings.x` 都是真实读取
        # （首版把 \w 也排除掉 → `_settings.` 全漏 → 报出一堆假死配置）。
        attr = re.compile(r"(?<![/.\"'])settings\.([a-z_][a-z0-9_]*)")
        getattr_ = re.compile(
            r"""getattr\(\s*[\w.]*settings[\w.]*\s*,\s*['"]([a-z_][a-z0-9_]*)['"]""")
        names = set()
        blobs = []
        for base in (root / "src", root / "scripts"):
            for p in base.rglob("*.py"):
                # 定义处自身不计入（否则每个字段都"被引用"，守卫失效）
                if p.parent.name == "config" and p.name == "settings.py":
                    continue
                try:
                    text = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                blobs.append(text)
                for line in text.splitlines():
                    if line.strip().startswith("#"):
                        continue
                    for m in attr.finditer(line):
                        if line[m.end():m.end() + 1] == "(":  # 方法调用
                            continue
                        names.add(m.group(1))
                    for m in getattr_.finditer(line):
                        names.add(m.group(1))
        # 第二层：字段名以**字符串字面量**出现 —— 覆盖 `_flag("enable_growth_feedback")`、
        # 注册表 key、dict 取值等非 `settings.X` 形式的消费。
        for m in re.finditer(r"""['"]([a-z_][a-z0-9_]*)['"]""", "\n".join(blobs)):
            names.add(m.group(1))
        return names

    def test_no_new_dead_settings_field(self):
        """**阻止增量**：新增 settings 字段必须有真实消费点。

        背景：项目长期有"声明了没人读"的配置（幽灵配置 39 个已于同日修复；
        本用例守的是剩下的**存量死配置**）。存量进白名单，不要求立刻处理，
        但**新增**一个没有任何读取点的字段会直接失败 —— 逼作者接线或说明理由。
        """
        from vulnclaw.config.settings import Settings

        fields = set(getattr(Settings, "model_fields", {}) or {})
        refs = self._referenced_settings_names()
        assert len(fields) >= 300, f"字段数异常偏小，扫描可能失效: {len(fields)}"
        assert len(refs) >= 100, f"引用扫描异常偏小，可能失效: {len(refs)}"

        dead = {f for f in fields if f not in refs} - self._KNOWN_DEAD
        # 动态访问族：通过 f-string / 变量名批量读取（如
        # getattr(settings, f"phase_timeout_{name}_s")、循环取 tool_download_*），
        # 静态扫描无法逐名匹配 → 按前缀豁免（同族字段一视同仁）。
        dead = {f for f in dead if not f.startswith(self._DYN_FAMILY_PREFIXES)}
        assert not dead, (
            "新增配置项没有任何消费点（settings.<name> / getattr 均未用到）→ 属死配置；"
            "请接线，或加入 _KNOWN_DEAD 并写明理由: " + str(sorted(dead)))


class TestPhaseBinding:
    """phases 绑定完整性守卫（2026-09-18 事故驱动）。

    事故：`_ai_tactical_assessment` 被写成 `_generate_tasks` **函数体内部的嵌套函数**
    （缩进 4，而非模块级），而 `bind_phase_methods` 只绑定各 phases 模块 `__all__` 里的
    **模块级**函数 → 它从未挂到 orchestrator 上 → taskgen 首个动作
    `self._ai_tactical_assessment(...)` 抛 AttributeError
    → **整条 v100 主链路 0 任务 / 0 结果**（实测报告 total_tasks=0）。

    为什么测试全绿也没抓到（两条盲区叠加，务必引以为戒）：
      1. 5 个测试文件都给 `_FakeSelf` 写了同名桩 → 桩永远命中，真实绑定缺失被完全遮蔽；
      2. `eval_prf` 声明线 E2E **不经 orchestrator** → F1=100% 与"主链路能否跑通"无关。
    """

    @staticmethod
    def _phases():
        import vulnclaw.ai.v100.phases as P
        return P._PHASES

    def test_every_all_name_binds_to_orchestrator(self):
        """各 phases 模块 __all__ 里的每个名字，bind 后必须可访问。"""
        from vulnclaw.ai.v100.phases import bind_phase_methods

        class _Dummy:
            pass

        d = _Dummy()
        bind_phase_methods(d)
        missing = []
        for phase in self._phases():
            for name in phase.__all__:
                if not hasattr(d, name):
                    missing.append(f"{phase.__name__}.{name}")
        assert not missing, f"__all__ 中的名字未能绑定到 orchestrator: {missing}"

    def test_no_nested_phase_function_called_via_self(self):
        """**事故 root cause 专项**：嵌套在函数体内的定义，绝不能被 self. 调用。

        嵌套函数不是模块级 → 永不进 __all__ → 永不被 bind → 必然 AttributeError。
        """
        import ast
        from pathlib import Path

        bad = []
        for phase in self._phases():
            tree = ast.parse(Path(phase.__file__).read_text(encoding="utf-8"))
            tops = [n for n in tree.body
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            for top in tops:
                for sub in ast.walk(top):
                    if not isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    if sub is top:
                        continue
                    for n in ast.walk(sub):
                        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                                and isinstance(n.func.value, ast.Name)
                                and n.func.value.id == "self"
                                and n.func.attr == sub.name):
                            bad.append(f"{phase.__name__}: self.{sub.name}() 指向嵌套函数")
        assert not bad, (
            "self. 调用了嵌套函数定义（永不绑定 → 运行期 AttributeError）: "
            + str(sorted(set(bad))))

    def test_self_calls_are_bound_or_class_methods(self):
        """phases 里的 self.<name>() 私有名，必须在 __all__ 或 V100Orchestrator 成员里。"""
        import ast
        from pathlib import Path
        from vulnclaw.ai.v100.orchestrator import V100Orchestrator

        bound = set()
        for phase in self._phases():
            bound |= set(phase.__all__)
        allowed = bound | {n for n in dir(V100Orchestrator) if not n.startswith("__")}

        problems = []
        for phase in self._phases():
            tree = ast.parse(Path(phase.__file__).read_text(encoding="utf-8"))
            for n in ast.walk(tree):
                if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                        and isinstance(n.func.value, ast.Name)
                        and n.func.value.id == "self"):
                    name = n.func.attr
                    if name.startswith("_") and name not in allowed:
                        problems.append(f"{phase.__name__}: self.{name}()")
        assert not problems, (
            "self. 调用了既不在 __all__、也不是 V100Orchestrator 成员的名字"
            f"（运行期 AttributeError 且测试桩会掩盖）: {sorted(set(problems))}")


class TestMainChainLiveSmoke:
    """主链路**动态**冒烟：真调 taskgen，断言真的产出任务。

    与其余守卫的分工：静态守卫查"方法在不在、绑定齐不齐"；
    本组是**动态**的 —— 真的跑一遍生成逻辑并检查产出，补的正是 2026-09-18 那个洞：
    「所有测试全绿、绑定都在、但扫描 0 任务 / 0 结果」。

    做法与取舍：
      · `object.__new__` 绕过 __init__（真实构造会做环境检查、连 Burp、建会话，不适合单测）；
      · 只填 `_generate_tasks` 真正需要的状态（清单取自既有 `_FakeSelf`，
        见 tests/test_param_mining_taskgen.py）；
      · **刻意不桩 `_ai_tactical_assessment`** —— 那正是当年把真实缺陷掩盖掉的桩。
        改为让 LLM 客户端获取失败，走它自己的 fail-open 分支：既是真实代码路径，又不联网。
    """

    @pytest.mark.asyncio
    async def test_taskgen_produces_tasks(self, monkeypatch):
        from vulnclaw.ai.v100.orchestrator import V100Orchestrator
        from vulnclaw.ai.v100.smart_queue import SmartTaskQueue
        from vulnclaw.ai.v100.phases import bind_phase_methods
        from vulnclaw.ai.v100.phases import phases_taskgen as tg

        class _StubFilter:
            def should_skip(self, *a, **k):
                return (False, "")

        orch = object.__new__(V100Orchestrator)
        orch.target = "http://127.0.0.1:9/"
        orch._recon_brief = {
            "status": 200,
            "tech_stack": ["PHP"],
            "url_params": ["id", "page"],
            "forms": [],
            "apis": [],
            "js_endpoints": [],
            "crawled_endpoints": [],
            "intel": {},
        }
        orch.task_queue = SmartTaskQueue()
        orch.local_filter = _StubFilter()
        orch.batch_processor = None
        orch._a32_skipped = 0
        orch._rotation_offset = 0
        orch.session = None
        orch._ai_skipped_engines = []
        bind_phase_methods(orch)

        def _no_llm(*_a, **_k):
            raise RuntimeError("offline smoke: no LLM in unit test")

        for modpath in ("vulnclaw.ai.core.get_llm_client",):
            try:
                monkeypatch.setattr(modpath, _no_llm, raising=False)
            except Exception:  # noqa: BLE001
                pass

        await tg._generate_tasks(orch)

        tasks = list(orch.task_queue._pending_tasks.values())
        assert tasks, (
            "taskgen 未产出任何任务 —— 主链路不可用（这正是 2026-09-18 的故障形态："
            "测试全绿但扫描 0 任务 0 结果）")
        assert len(tasks) >= 3, f"任务数异常偏少（{len(tasks)}），检查生成逻辑是否被截断"


# ==================================================================
# 注解可用性守卫（2026-09-18 事故驱动）
# ==================================================================
def _has_future_annotations(tree) -> bool:
    import ast

    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            if any(a.name == "annotations" for a in node.names):
                return True
    return False


def _is_type_checking_test(node) -> bool:
    import ast

    if isinstance(node, ast.Name):
        return node.id == "TYPE_CHECKING"
    if isinstance(node, ast.Attribute):
        return node.attr == "TYPE_CHECKING"
    return False


def _type_checking_imports(tree) -> dict:
    """`if TYPE_CHECKING:` 块内导入的名字 -> 导入行号。"""
    import ast

    names = {}
    for node in tree.body:
        if not isinstance(node, ast.If) or not _is_type_checking_test(node.test):
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Import):
                for a in sub.names:
                    names[(a.asname or a.name).split(".")[0]] = sub.lineno
            elif isinstance(sub, ast.ImportFrom):
                for a in sub.names:
                    names[a.asname or a.name] = sub.lineno
    return names


def _ann_names(annotation) -> set:
    import ast

    out = set()
    if annotation is None:
        return out
    for node in ast.walk(annotation):
        if isinstance(node, ast.Name):
            out.add(node.id)
    return out


def _signature_annotation_names(tree) -> dict:
    """函数签名（含嵌套函数）注解里用到的名字 -> 函数定义行号。

    只取**签名**注解：它们在 py<3.14 于 import 时求值。函数体内部的局部变量注解
    按 PEP 526 **不求值**，故不纳入（避免误报）。
    """
    import ast

    used = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        anns = [a.annotation for a in list(node.args.args)
                + list(node.args.posonlyargs) + list(node.args.kwonlyargs)]
        for extra in (node.args.vararg, node.args.kwarg):
            anns.append(extra.annotation if extra is not None else None)
        anns.append(node.returns)
        for ann in anns:
            for nm in _ann_names(ann):
                used.setdefault(nm, node.lineno)
    return used


class TestAnnotationNamesResolvable:
    """揪出「注解里引用了运行时不可解析的名字」。

    事故（2026-09-18，同一天连撞两次）：`phases_taskgen` 缺 `List`、
    `tutorial_generator` 缺 `Dict` —— 函数签名注解在 py3.11/3.12 于 **import 时求值**
    ⇒ NameError 崩掉整条链路；而本机 py3.14 因 PEP 649 延迟注解**完全静默**
    ⇒ 典型"本机全绿、CI 必红"。`ruff --select F821` 能查"名字根本不存在"，
    但查不到 **`if TYPE_CHECKING:` 保护导入**：静态看名字在作用域里、运行时该分支不执行。

    本守卫用 AST 静态分析（不执行被扫代码）：对没有
    `from __future__ import annotations` 的模块，比对「签名注解用到的名字」
    vs「仅 TYPE_CHECKING 块内导入的名字」，交集即崩点。
    """

    def test_no_type_checking_only_names_in_signature_annotations(self):
        import ast
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[1]
        files = []
        for sub in ("src", "tests", "scripts"):
            files.extend(sorted((root / sub).rglob("*.py")))
        entry = root / "scan.py"
        if entry.exists():
            files.append(entry)

        problems = []
        for path in files:
            try:
                tree = ast.parse(path.read_text(encoding="utf-8-sig", errors="replace"),
                                 filename=str(path))
            except SyntaxError as exc:
                problems.append(f"{path}:{exc.lineno}: SyntaxError {exc.msg}")
                continue
            if _has_future_annotations(tree):
                continue  # 注解变字符串、永不求值
            only_tc = _type_checking_imports(tree)
            if not only_tc:
                continue
            for name, lineno in sorted(_signature_annotation_names(tree).items(),
                                       key=lambda kv: kv[1]):
                if name in only_tc:
                    problems.append(
                        f"{path}:{lineno}: 注解用了 `{name}`，但它只在 TYPE_CHECKING 块内"
                        f"导入（第 {only_tc[name]} 行）⇒ py<3.14 求值即 NameError")
        assert not problems, (
            "注解里引用了运行时不可解析的名字（本机 py3.14 会静默、py3.12 会 import 崩）：\n"
            + "\n".join(problems[:20]))