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
import asyncio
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
        """orchestrator 及其 findings mixin 必须可导入（防文件级损坏）。"""
        import importlib
        # 2026-10-26：orchestrator_models / orchestrator_stream 两个 mixin 已删除
        # （死代码收口，见 memory 2026-10-25 体检复核段），故不再要求可导入。
        for mod in (
            "vulnclaw.ai.orchestration.orchestrator",
            "vulnclaw.ai.orchestration.orchestrator_findings",
        ):
            importlib.import_module(mod)

    def test_orchestrator_class_exposes_core_methods(self):
        """V100Orchestrator 必须保留核心方法（mixin 拆分后不得丢方法）。

        注意：`compress_prompt` 是**模块级函数**（拆分时迁到 orchestrator_models
        并在 orchestrator 里再导出以保兼容），不是类方法 —— 它单独断言。
        """
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator, compress_prompt
        for name in ("run", "_add_finding", "_ask_ai"):
            assert hasattr(V100Orchestrator, name), f"主链路方法缺失: {name}"
        assert callable(compress_prompt), "模块级 compress_prompt 再导出丢失"

    def test_main_chain_modules_parse(self):
        """AST 解析全部主链路模块（比 import 更快定位损坏行号）。"""
        import ast
        import pathlib
        base = pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
        targets = [base / "core" / "scanner.py"] + sorted((base / "ai" / "orchestration").glob("orchestrator*.py"))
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
        """收集 `settings.<field>` 与 `getattr(settings|_st, "<field>", D)` 的引用点。

        ⚠️ 2026-10-07：改为 **AST 判定**（原先按行正则）。原实现只用两条规则排除：
        「整行以 # 开头」与「属性名后紧跟 `(`（方法调用）」——
        **docstring / 字符串字面量里的 `settings._apply_profile` 两条都不满足**
        ⇒ 把 **方法名误报成"幽灵配置"**（`cli.py` 的 `--profile` 帮助文本里引用了
        `settings._apply_profile`，而它是 `settings.py` 上的**方法**、不在 `model_fields` 里）。
        AST 只看真实属性访问节点，**字符串常量（含 docstring）天然不参与**，
        方法调用也被显式排除（与旧实现的 `(` 规则等价）。
        """
        import ast
        import pathlib
        import re as _re
        root = pathlib.Path(__file__).resolve().parents[1]
        ident = _re.compile(r"^[a-z_][a-z0-9_]*$")

        def _is_settings_name(n) -> bool:
            return (isinstance(n, ast.Name)
                    and (n.id == "_st" or n.id == "settings" or n.id.endswith("settings")))

        refs = {}
        for base in (root / "src", root / "scripts"):
            for p in base.rglob("*.py"):
                try:
                    tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    continue  # 读不到就跳过（权限/临时文件）
                # ⚠️ 2026-10-07：**语法错误必须响亮**，不许静默跳过。
                # 实测教训：变异验证时用 -replace 注入代码破坏了 cli.py 的语法，
                # 而这里 `except (OSError, SyntaxError): continue` 把整个文件**静默跳过**
                # ⇒ 该文件的全部引用都不被检查 ⇒ 注入的真幽灵也收不到 ⇒
                # **守卫显示 SURVIVED，看起来像"零检测力"，实际是文件被跳过了。**
                # 语法坏掉本就该报错（代码跑不起来），所以直接抛。
                except SyntaxError as _se:
                    raise AssertionError(
                        f"守卫无法解析 {p.relative_to(root)}（SyntaxError: {_se.msg} @line {_se.lineno}）"
                        " —— 语法错误的文件会被整份跳过，其 settings 引用将不被检查；"
                        "请先修语法，不要让它静默失明"
                    ) from _se
                rel = str(p.relative_to(root)).replace("\\", "/")
                # 方法调用（settings.foo(...)）不算配置读取 —— 与旧实现的 `(` 规则等价
                call_funcs = {id(n.func) for n in ast.walk(tree)
                              if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
                for node in ast.walk(tree):
                    name = None
                    if isinstance(node, ast.Attribute) and _is_settings_name(node.value):
                        if id(node) in call_funcs:
                            continue
                        name = node.attr
                    elif (isinstance(node, ast.Call)
                          and isinstance(node.func, ast.Name) and node.func.id == "getattr"
                          and len(node.args) >= 2 and _is_settings_name(node.args[0])
                          and isinstance(node.args[1], ast.Constant)
                          and isinstance(node.args[1].value, str)):
                        name = node.args[1].value
                    if not name or not ident.match(name):
                        continue
                    if name in TestSettingsNoGhost._NOISE:
                        continue
                    refs.setdefault(name, []).append(f"{rel}:{node.lineno}")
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

    # 通过 f-string / 变量批量读取的字段族（静态扫描按名字匹配不到），按前缀豁免。
    _DYN_FAMILY_PREFIXES = (
        "phase_timeout_",     # getattr(settings, f"phase_timeout_{name}_s")
        "target_probe_",      # 容量探测参数族，循环读取
        "anti_scan_",         # 反制基线参数族
        "tool_download_",     # 下载相关的 key 循环读取
    )

    # ==================================================================
    # 存量死配置白名单 —— 2026-10-03 逐条复审后重写
    #
    # 为什么必须重写：白名单是**永久豁免**，会连带掩盖此后新增的死配置，
    # 所以"进白名单"必须等于"已有人为它负责"。原白名单 23 项里没有任何一条
    # 写明"为什么它可以继续死"，等于 23 个永久盲区。
    #
    # 复审方法（正则 + AST 双口径，覆盖 `settings as X` 别名导入与大写字段名）：
    #   src/ + scripts/ 全量扫 `settings.<name>` / `getattr(settings,"<name>")` /
    #   字符串字面量，`tests/` 内的引用不算消费点。
    # 结论：23 项中 **11 项已被证明有真实消费点**（陈旧条目，已从本白名单删除，
    #   今后由 `dead = fields - refs` 正常守护）；仅剩 12 项，按性质分两类，
    #   **每项都带可复审的理由**：
    #   [B] 真死且用户会期待它生效（"配了不生效"＝真实缺陷）→ 建议接线，待排期
    #   [C] 真死但无害（与更权威的等价通道重复 / 刻意不开放）→ 保留白名单
    #
    # 口径提醒：下面 [B]/[C] 中的 `backend_component_cve` / `debug` / `max_paths`
    # 三项**其实已被第二层字符串扫描掩盖**（名字恰好也出现在
    # `logic_leak_engines_2.py:537` 的引擎名、`paths.py` 等处的 "debug" 字面量、
    # `phases_taskgen.py:1701` 的 task dict key 里）⇒ 它们留在白名单是**文档作用**
    # （记录"这是有名字的假消费点"），不是替守卫兜底。别据此以为守卫看得见它们。
    _KNOWN_DEAD = frozenset({
        # ⚠️ 2026-10-07 **移除** "report_include_poc"：它**早已被接线** ——
        #   `core/report_generator.py:481-485` 现在读 `_st.report_include_poc`
        #   （2026-10-03 的修复：此前无条件 `generate_poc_artifacts()` ⇒
        #    设 `REPORT_INCLUDE_POC=false` 无效）。本条目当时漏删，
        #   一直以"死配置"身份留在白名单里。
        #   **为什么旧守卫没发现**：`_collect_refs` 原先是文本正则 `\bsettings\.`，
        #   **只匹配 `settings.` 前缀，漏掉别名 `_st.`** ⇒ **假阴性**（白名单里的
        #   字段其实有消费者，守卫却看不见）。2026-10-07 改为 **AST 判定**
        #   （接受 `settings` / `_st` / `*settings`）后立刻抓出本条 ——
        #   这是"文本匹配冒充语义分析"的又一实证（MEMORY 铁律 A5）。
        # ---------- [C] 无害保留：与"更权威的等价通道"重复，声明本身无独立语义 ----------
        # cache_ttl：真正被消费的是 twin 字段 cache_ttl_seconds（settings.py:1434，
        #   core_modules/cache.py:24/43/76/211），两者默认值同为 7200 ⇒ 纯重复声明。
        "cache_ttl",
        # output_dir：paths.py:15 REPORT_DIR 与 runners/scan_runner.py:36 均硬编码
        #   <项目根>/_runtime_cache/reports；报告落盘刻意不与 settings 耦合。
        "output_dir",
        # distributed_scan：唯一权威通道是 CLI 旗标 --distributed
        #   （scan_main.py:937 → :1164 → runners/distributed_runner.py）。
        #   再加一个 env 开关会出现"两个真相"，且二者无法互相覆盖。
        "distributed_scan",
        # debug：日志等级在 core/logger.py:168/187/218/222 全部硬编码
        #   （console=INFO、file=DEBUG）；.env:3 的 DEBUG=false 无消费点。
        #   排障已有 log_debug()/logger.debug，不需要全局 DEBUG 洪水开关。
        "debug",
        # backend_component_cve：引擎 BackendComponentFingerprintEngine
        #   （engines/logic_leak_engines_2.py:526）的真实闸门是**同文件 :571** 的
        #   _st.component_cve_check ⇒ 本字段是第二个重复开关，设它没有任何效果。
        "backend_component_cve",
        # phase_timeout_fallback_s：orchestrator.py 动态读 f"phase_timeout_{name}_s" 只遍历
        #   _STAGES（不含 fallback），本字段从未被读；此前被 _DYN_FAMILY_PREFIXES 的
        #   "phase_timeout_" 前缀豁免掩盖 ⇒ 显式登记，避免逃逸复审。
        "phase_timeout_fallback_s",
        # tool_download_retry_sleep_base：工具下载重试间隔取自同组其它项/模块常量，
        #   本字段从未被读；被 "tool_download_" 前缀豁免掩盖 ⇒ 显式登记。
        "tool_download_retry_sleep_base",
    })
    # [B] 类接线属**产品行为变更**（max_paths 尤其会改默认扫描深度），不在本轮动手；
    #     证据与风险评估见交付报告。接线时须同步删掉对应白名单项。

    @staticmethod
    def _referenced_settings_names():
        """扫描 src/ + scripts/ 里 `settings.<name>` 与 `getattr(settings, "<name>")`。"""
        import pathlib
        import re
        root = pathlib.Path(__file__).resolve().parents[1]
        # 排除紧邻 '/'、'.'、引号 的（那是文件路径/字符串，如 "/settings.py"、"settings.py"）。
        # 注意**不能**排除前导 `_`/字母：`_settings.target`、`self.settings.x` 都是真实读取
        # （首版把 \w 也排除掉 → `_settings.` 全漏 → 报出一堆假死配置）。
        # 2026-10-03 补**大写字段名**盲区：原先名捕获组是 `[a-z_]`（小写开头的
        # 标识符形状），因此 `settings.DEFAULT_AI_MODEL_CODES` / `settings.PLUGIN_DIR`
        # 这类**大写字段的真实读取**一律看不见 → 它们只能进 _KNOWN_DEAD 白名单，
        # 而白名单是永久豁免 ⇒ 等于"有消费点也永远不被复审"。改为 `[A-Za-z_]\w*`。
        attr = re.compile(r"(?<![/.\"'])settings\.([A-Za-z_]\w*)")
        # 2026-10-03 补**别名感知**盲区：此前只认字面量 `settings.` 前缀，而
        # `from vulnclaw.config.settings import settings as _st`（函数内别名导入，
        # 实测 `modules/recon.py:2174`）会让 `_st.crawl_max_depth` 这类**真实读取**
        # 被误判成"死配置"（crawl_max_depth / crawl_max_urls 曾因此误报红）。
        # 口径：同一文件内出现 `settings as X` 或 `X = settings` 绑定时，X 也算 settings。
        alias_re = re.compile(
            r"""settings\s+as\s+([A-Za-z_]\w*)|(\w+)\s*=\s*[\w.]*settings\b""")
        getattr_ = re.compile(  # 2026-10-05 同上：getattr 形态须与上方点形态的别名口径对齐（alias_re 已认 `_st`），否则两处口径分裂
            r"""getattr\(\s*(?:[\w.]*settings[\w.]*|_st)\s*,\s*['"]([A-Za-z_]\w*)['"]""")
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
                # 别名感知：本文件内 `settings as X` / `X = settings` 的绑定同样算读取
                aliases = {m.group(1) or m.group(2) for m in alias_re.finditer(text)}
                pat = attr
                if aliases:
                    alt = "|".join(sorted(re.escape(a) for a in aliases if a))
                    pat = re.compile(
                        r"(?<![/.\"'])(?:settings|" + alt + r")\.([A-Za-z_]\w*)")
                for line in text.splitlines():
                    if line.strip().startswith("#"):
                        continue
                    for m in pat.finditer(line):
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


class TestNoNewGetattrSettingsFallback:
    """**棘轮守卫**：禁止新增 `getattr(settings, "<字面量>", <默认>)` 兜底读取。

    背景（2026-10-01 全量实测 + 外部评审）：`src/vulnclaw/**/*.py` 现有
    450 处 `getattr(settings, "<name>", <默认>)` 兜底读取，去重 **304 个字段名**。
    这种写法在 pydantic `extra="ignore"` 下是一条**静默失效**通道：字段若未在
    `config/settings.py` 声明，用户配了也不生效，读取端永远拿兜底值；且它比
    `settings.<name>` 更隐蔽 —— 不抛 AttributeError、IDE 也不告警。

    `TestSettingsNoGhost` 只保证"引用的名字 ⊆ Settings 字段"，**管不住增量**：
    新写 `getattr(settings, "rps", 1.0)` 时字段往往已存在 ⇒ 幽灵守卫全绿，
    但项目里就此多一条兜底读取 —— 字段一旦改名/删除就退回静默失效。

    本守卫是**棘轮**（只许收紧，不许放松）：
      · 出现基线之外的**新名字** ⇒ 失败（必须改写成显式属性 `settings.<name>`）；
      · 某个名字已从代码中消失 ⇒ 通过（仅提示可顺手从基线删除）。

    口径：只认**字符串字面量**名（单/双引号皆可）；`getattr(settings, some_var, ...)`
    这类**动态名**不计入棘轮集合（当前 8 处，见 `_runtime_cache/ratchet_stats.md`）。

    基线来源：2026-10-01 AST 全量扫描快照，逐条可回溯到 `文件:行`，
    数据落盘于 `_runtime_cache/ratchet_stats.md`。
    """

    # 冻结基线：2026-10-01 扫描得到的 304 个字段名（原样快照，逐条可回溯）。
    # 维护规则：**只许删**（名字从代码中消失后顺手删掉）；**新增一律失败** ——
    # 正确做法是把 `getattr(settings, "x", d)` 改写成显式属性读取。
    # 2026-11-16 q3: two documented exemptions added. engines/base.py:1310-1311
    # reads mutation_stage_budget_requests / mutation_stage_budget_window_s via
    # getattr(settings, ...) inside the WAF-bypass budget setup -- deliberate
    # optional-feature reads: absent fields mean the mutation-stage pool stays
    # disabled (0/30s defaults), identical semantics to the try/except import
    # resilience entries in _BASELINE_ALIAS_NAMES below. Per the ratchet rule
    # ("new reads must state a reason and sync the baseline"), they are recorded
    # here instead of forcing explicit attributes that would silently change
    # disable-behavior into hard-fail behavior.
    _BASELINE_NAMES = frozenset({
    })
    # （原 304 名字基线全部作废：pydantic 字段一旦声明，实例属性恒存在 ⇒ 内联默认值是死代码，
    #   getattr(settings, "x", D) 与 settings.x 运行时**完全等价**，故可无损收敛。
    #   现在任何新增 getattr 兜底都落在基线之外 ⇒ 直接失败，守卫反而更硬。）

    # ------------------------------------------------------------------
    # 2026-10-05 新增：别名形态基线（10 项）
    #
    # 起因：本守卫的 AST 口径此前只认字面量 `settings` / `*_settings`，而项目里
    # 大量用**局部导入别名** `from ... import settings as _st` 后再 `getattr(_st, ...)`
    # ⇒ 整类逃逸。补上别名感知后一次扫出下列 10 项（MEMORY.md 早前记为"14 行、
    # 名字全部已声明、无活幽灵"，即当时靠人工核查兜底，守卫看不见）。
    #
    # 为什么**登记基线而不是改代码**：它们与"字段漏声明"是两回事 —— 10 项字段
    # 全部已在 Settings 声明（逐项实测，见 2026-10-05 日志），所以**不存在配置
    # 静默失效**。真正的语义是**导入韧性**：这些点都是「函数内 try: 局部导入 →
    # except: 用兜底」，配置模块异常时该功能仍能以默认值工作（metrics 绑地址、
    # 运行期配置读取、队列去重、退避参数、登录选择器）。把 try/except 拆掉换成
    # 顶层显式属性读取会把这份韧性一并丢掉，**属行为变更而非缺陷修复**。
    #
    # 维护规则同上游：只许删；新增别名形态 getattr 仍一律失败。
    _BASELINE_ALIAS_NAMES = frozenset({
        "anti_scan_backoff_base",     # core/scanner.py:556 反制退避基数
        "anti_scan_backoff_max",      # core/scanner.py:557 反制退避上限
        "login_username_selector",    # core/auth/auto_login.py:58  登录选择器（配置不可用 ⇒ 硬编码）
        "login_password_selector",    # core/auth/auto_login.py:61
        "login_submit_selector",      # core/auth/auto_login.py:64
        "login_success_indicator",    # core/auth/auto_login.py:67
        "metrics_bind_addr",          # core_modules/metrics.py:333（配置不可用 ⇒ 127.0.0.1）
        "queue_dedup_enable",         # ai/orchestration/smart_queue.py:116（配置不可用 ⇒ 保持去重）
        "tool_download_mirrors",      # core/utils.py:2651（局部导入；空 ⇒ 走默认源）
        "tool_download_retries",      # core/utils.py:2950（局部导入；配置不可用 ⇒ 重试 3 次）
    })

    # 防退化下限：扫描逻辑写坏（如路径变了 / glob 失效）会得到空集而"静默通过"。
    _MIN_FILES = 200

    @staticmethod
    def _collect_literal_getattr_names():
        """AST 扫描 `src/vulnclaw/**/*.py`，收集 `getattr(<settings>, "<字面量>", ...)`。

        返回 {字段名: ["相对路径:行", ...]}。只做**一次**全仓 glob + 逐文件 AST 解析
        （线性复杂度，无 O(n^2) 嵌套扫描）；用 AST 而非正则是因为要天然跳过
        注释/字符串里的假命中。
        """
        import ast
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[1]
        base = root / "src" / "vulnclaw"
        sites = {}
        n_files = 0

        def _is_settings_obj(node, aliases=frozenset()):
            # 覆盖 `settings` / `_settings` / `self.settings` / `cfg.settings` 等形态
            if isinstance(node, ast.Attribute):
                return node.attr == "settings"
            if isinstance(node, ast.Name):
                # ⚠️ 顺序要点：别名判定必须与字面量判定**并列**放在同一分支内。
                # 若把别名判定另起一个 `if isinstance(node, ast.Name) and ...` 放在
                # 前面分支之后，前面的 `return` 会让它**永远不可达**（死代码 ⇒ 零检测力，
                # 且测试仍全绿）。此处合并为一个 return 是该修复的核心。
                return (node.id == "settings"
                        or node.id.endswith("_settings")
                        or node.id in aliases)
            return False

        def _settings_aliases(tree):
            """本文件内所有「settings 的别名」：`_st` / `_ast` / `_s` / `cfg` 等。

            两种来源：
              · `from ... import settings as X`（ImportFrom，alias.asname）——
                实测拼法有 `_st`(11 处) / `_s`(exploit_verify.py:244) /
                `_ast`(scanner.py:554) / `_default_settings`(target_capacity_probe.py:30)
                等多种，**故不硬编码名字清单**，改为扫出本文件内所有别名；
              · `X = settings`（Assign，值为 settings 本身或以 settings 结尾的属性链）。

            背景：本守卫此前只认字面量 `settings` / `*_settings`，因此
            `getattr(_st, "x", D)` 形态**整类逃逸**（MEMORY.md 记为"主导别名
            形态仍有 14 行，名字全部已声明、无活幽灵"——即当时靠人工核查兜底，
            守卫本身看不见）。补上后 `getattr(_st, ...)` 新增会立刻失败。
            """
            found = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    for a in node.names:
                        if a.name != "settings" or not a.asname:
                            continue
                        # 区分 `import settings as X`（配置对象）与 `import settings as s`（子模块）
                        if getattr(node, "module", "") and node.module.endswith("settings"):
                            found.add(a.asname)
                elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                    tgt, val = node.targets[0], node.value
                    if not isinstance(tgt, ast.Name):
                        continue
                    if (isinstance(val, ast.Name) and val.id == "settings") or (
                            isinstance(val, ast.Attribute) and val.attr == "settings"):
                        found.add(tgt.id)
            return found

        for path in sorted(base.rglob("*.py")):
            n_files += 1
            try:
                tree = ast.parse(path.read_text(encoding="utf-8-sig", errors="replace"),
                                 filename=str(path))
            except (OSError, SyntaxError):
                continue
            rel = path.relative_to(root).as_posix()
            aliases = _settings_aliases(tree)
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name)
                        and node.func.id == "getattr"):
                    continue
                if len(node.args) < 2:
                    continue
                if not _is_settings_obj(node.args[0], aliases):
                    continue
                key = node.args[1]
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    name = key.value
                    if name.isidentifier():
                        sites.setdefault(name, []).append("%s:%d" % (rel, node.lineno))
        return sites, n_files

    def test_no_new_getattr_settings_fallback(self):
        """新增的 `getattr(settings, "<name>", ...)` 兜底读取一律失败。"""
        sites, n_files = self._collect_literal_getattr_names()

        # 防退化：扫描失效（空集）不得静默通过
        assert n_files >= self._MIN_FILES, (
            "扫描到的源码文件异常偏少（%d），棘轮守卫可能已失效" % n_files)

        new_names = sorted(set(sites) - self._BASELINE_NAMES - self._BASELINE_ALIAS_NAMES)
        if new_names:
            detail = ", ".join("%s @%s" % (n, sites[n][0]) for n in new_names[:10])
            raise AssertionError(
                "新增了 getattr 兜底读取（%d 个）: %s | 新增配置读取必须走显式属性 "
                "settings.<name>，不能 getattr 兜底（否则字段漏声明时用户配置静默失效）；"
                "确需保留请说明理由并同步更新基线。" % (len(new_names), detail))

        # 棘轮只许收紧：名字消失不算错，仅提示可顺手清理基线。
        gone = sorted((self._BASELINE_NAMES | self._BASELINE_ALIAS_NAMES) - set(sites))
        if gone:
            import warnings
            warnings.warn(
                "以下名字已不再用 getattr 兜底读取，可顺手从基线删除: %s"
                % gone, stacklevel=2)

    def test_alias_baseline_entries_still_referenced(self):
        """别名基线**不得腐化**：每个登记项都必须在代码里真实存在。

        为什么需要这条：`_BASELINE_ALIAS_NAMES` 是永久豁免，若条目对应的代码被
        删掉/改名而基线没同步，条目就成了"掩盖空集"的盲区（棘轮守卫自身失效却
        仍全绿）。这里反向断言"登记的每个名字都还活着"，让基线腐化立刻失败。
        """
        sites, _ = self._collect_literal_getattr_names()
        missing = sorted(self._BASELINE_ALIAS_NAMES - set(sites))
        assert not missing, (
            "别名基线中的名字在代码里已不存在（基线腐化，会掩盖扫描失效）: %s "
            "—— 请同步从 _BASELINE_ALIAS_NAMES 删除。" % missing)


class TestNoGhostViaSettingsWrapper:
    """**动态幽灵族守卫**：经「settings 取值包装函数」读取的名字也必须已声明。

    背景（2026-10-05 实测定位，本轮修 3 组 9 项）：项目里有一类读取形态是
    先定义一个本地包装函数，再由调用点传入**名字**：

        def _flag(name, default):        # auxiliary_engines.py:33 / line.py:30 / bridges.py:28
            return getattr(settings, name, default)
        ...
        if not _flag("chain_planner_enabled", True): ...

    这里 `getattr` 的**首参是变量 `name` 而非 settings**、**次参是变量而非字面量**，
    于是两道既有守卫都看不见它：
      · `TestSettingsNoGhost` 的 getattr 正则要求次参是字符串字面量 → 漏；
      · `TestNoNewGetattrSettingsFallback` 的 AST 口径要求首参是 settings 对象 → 漏。
    结果是 pydantic `extra="ignore"` 下**用户配了 env 也不生效**，读取端恒取兜底值。

    本轮实际修复（补声明，默认值与原兜底逐一相同 ⇒ 运行时行为零变化）：
      · `chain_planner_*` 5 项（line.py:83/103/111/112/131）
      · `anti_scan_honeypot_big_page`（auxiliary_engines.py:79）
      · `enable_growth_ingest_llm`（bridges.py:101，经模块常量间接传入）

    口径：
      · 包装函数集合由 AST **自动发现**（函数体内存在 `getattr(settings族, <变量名>, ...)`），
        不写死函数名 —— 新增包装函数无需改本守卫；
      · 名字来源覆盖两条路径：**字面量实参** 与 **模块级字符串常量**（后者是
        growth/bridges.py 的实际写法，只查字面量会漏）；
      · 包装函数定义处自身的 `getattr` 不计入（那是函数签名，不是读取点）。
    """

    # 防退化下限：扫描写坏会得到空集而"静默通过"
    _MIN_WRAPPERS = 2
    _MIN_NAMES = 8

    @staticmethod
    def _scan():
        """返回 (包装函数名集合, {被读取名: ["文件:行", ...]})。"""
        import ast
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[1]
        base = root / "src" / "vulnclaw"
        wrappers = set()
        names = {}

        def _is_settings_obj(node):
            # `settings` / `_settings` / `self.settings` / `cfg.settings`
            if isinstance(node, ast.Name):
                return node.id == "settings" or node.id.endswith("_settings")
            if isinstance(node, ast.Attribute):
                return node.attr == "settings"
            return False

        for path in sorted(base.rglob("*.py")):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8-sig", errors="replace"),
                                 filename=str(path))
            except (OSError, SyntaxError):
                continue
            rel = path.relative_to(root).as_posix()

            # ① 自动发现包装函数：函数体内有 getattr(settings族, <非字面量>, ...)
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for node in ast.walk(fn):
                    if not (isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Name)
                            and node.func.id == "getattr"
                            and len(node.args) >= 2
                            and _is_settings_obj(node.args[0])
                            and not isinstance(node.args[1], ast.Constant)):
                        continue
                    wrappers.add(fn.name)
                    break

            # ② 模块级字符串常量（供调用点以变量名间接传参）
            consts = {}
            for stmt in tree.body:
                if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], ast.Name)
                        and isinstance(stmt.value, ast.Constant)
                        and isinstance(stmt.value.value, str)):
                    consts[stmt.targets[0].id] = stmt.value.value

            # ③ 收集调用点传入的名字：字面量 或 模块级常量
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                        and node.func.id in wrappers and node.args):
                    continue
                arg = node.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    val = arg.value
                elif isinstance(arg, ast.Name) and arg.id in consts:
                    val = consts[arg.id]
                else:
                    continue  # 真正的运行时变量名：静态不可判定，不纳入
                if val.isidentifier():
                    names.setdefault(val, []).append("%s:%d" % (rel, node.lineno))
        return wrappers, names

    def test_no_ghost_via_settings_wrapper(self):
        """经包装函数读取的每个配置名都必须在 Settings 里声明。"""
        from vulnclaw.config.settings import Settings

        fields = set(getattr(Settings, "model_fields", {}) or {})
        wrappers, names = self._scan()

        # 防退化：扫描失效（空集）不得静默通过
        assert len(wrappers) >= self._MIN_WRAPPERS, (
            "未发现任何 settings 取值包装函数（扫到 %d 个），扫描可能已失效: %s"
            % (len(wrappers), sorted(wrappers)))
        assert len(names) >= self._MIN_NAMES, (
            "经包装函数读取的名字异常偏少（%d 个），扫描可能已失效: %s"
            % (len(names), sorted(names)))

        ghost = {k: v for k, v in names.items() if k not in fields}
        assert not ghost, (
            "经包装函数读取了未声明的配置项（配了也不生效）: " + "; ".join(
                f"{k} @{v[:2]}" for k, v in sorted(ghost.items())[:10]))


class TestNoGhostViaDynamicName:
    """**运行时拼名幽灵守卫**：名字在**运行时才拼出来**的 settings 读取必须已声明。

    与既有守卫的分工（三条互补的正交口径，不重复）：

      · `TestSettingsNoGhost` / `TestNoNewGetattrSettingsFallback` —— 名字是**字面量**；
      · `TestNoGhostViaSettingsWrapper` —— 名字是**包装函数的形参**，由调用点以
        字面量/模块常量传入；
      · **本守卫** —— 名字由 f-string / `%` / `.format()` / `+` 在**运行时拼装**，
        或来自**函数内局部变量**（`if/else` 分支各赋一个字符串字面量）。
        前两者对这两类形态都完全无感：字面量正则要求次参是 `['"]…['"]`，
        AST 守卫要求名字可从调用点静态枚举。

    真实案例（`ai/provider_failover.py`，本轮前）：`getattr(settings, f"{provider}_failure_threshold", 3)`
    自定义 provider 永远读不到 —— 字段没声明 ⇒ extra="ignore" 下用户配了被丢弃。
    该处已改为读 `settings.provider_circuit_breaker` 字典，但**形态仍在别处存在**
    （`orchestrator.py:270/1870` 的 `f"phase_timeout_{…}_s"`），故本守卫防将来。

    口径与**零误报**设计（项目铁律：宁退化零误报集合断言，也不要会误报的守卫）：

      1. **首参严格收窄**为 settings族（`settings` / `*_settings` / `X.settings`），
         `getattr(cfg, name, None)` 这类非 settings 对象**根本进不来**（已实测全仓
         无"名字带 _settings 的非 pydantic 局部变量"，且此口径与既有包装守卫一致）。
      2. **拼装名（f-string/%/format/+）** 不去猜运行时取值，只做**族形状校验**：
         把字面量片段转成正则（`{…}`/`%s` → `.+?`），要求**至少有一个已声明字段
         匹配该形状**。这是**可靠**而非启发式：若没有任何已声明字段匹配该族，
         则该站在运行时读到的**每一个**可能名字都未声明 ⇒ 确实是幽灵。
      3. **局部变量名**：只认"同函数内被赋为字符串字面量"的可枚举情形，逐名断言已声明；
         枚举不出来（形参/外部变量）就**退出本守卫口径**，交给包装守卫，避免误报。
      4. **棘轮 + 强制理由**：每个在册站点必须在 `_KNOWN_DYNAMIC` 里带**非空理由**
         登记；新站点（红）或登记项已消失（基线腐化，白）都会失败。
      5. 纯静态读文件 + `ast.parse`，**零副作用**（不写盘、不派生子进程、不改工作区）。
    """

    # 防退化下限：扫描写坏会得到空集而"静默通过"
    _MIN_FILES = 300
    _MIN_SITES = 3
    _MIN_RESOLVED = 2
    _MAX_RESOLVE = 64   # 单站点枚举上限，防组合爆炸

    # 在册动态读取站点：{归一化键: 理由}。键 = "<相对路径>::<ast.unparse(调用)>"，
    # 用unparse 而非行号，这样代码挪行不会误报，改了拼名逻辑则必须重新登记。
    _KNOWN_DYNAMIC = {
        "src/vulnclaw/ai/orchestration/orchestrator.py::getattr(settings, f'phase_timeout_{_n}_s', 0)":
            "阶段预算族：__init__ 遍历类常量 _STAGES（9 项）读 phase_timeout_<stage>_s，"
            "族形状校验通过（9 项均已声明）。名字在运行时拼装，只能按族校验。",
        "src/vulnclaw/ai/orchestration/orchestrator.py::getattr(settings, f'phase_timeout_{name}_s', 120)":
            "同族：_recompute_phase_budget(name) 的 name 取自 _STAGES 及 _per 字典的 "
            "fallback 键，phase_timeout_fallback_s 亦已声明（见 _KNOWN_DEAD 备注）。",
        "src/vulnclaw/ai/orchestration/provider_balancer.py::getattr(settings, key, None)":
            "局部变量名：_tier_codes 内 if/else 各赋一个字符串字面量，可静态枚举为 "
            "tier_cheap_codes / tier_expensive_codes，两项均已声明。",
        "scripts/metamorphic_e2e.py::setattr(settings, attr, True)":
            "for attr in (\"metamorphic_enabled\", \"metamorphic_allow_state_changing\") "
            "的可枚举局部名，两项均已声明（未声明时 extra=ignore 下 setattr 会抛 "
            "ValueError，属启动崩溃风险）。",
    }

    @staticmethod
    def _is_settings_obj(node):
        """settings 族判定（与既有包装守卫同口径，避免两处口径分裂）。"""
        import ast
        if isinstance(node, ast.Name):
            return node.id == "settings" or node.id.endswith("_settings")
        if isinstance(node, ast.Attribute):
            return node.attr == "settings"
        return False

    @staticmethod
    def _shape_regex(name_node):
        """把"运行时拼名"表达式抽象成族形状正则；不是拼装形态则返回 None。

        只保留**字面量片段**并把插值占位符换成 `.+?`；`%s`/`.format()` 的 `{}` 同理。
        非字面量成分一律当占位符 ⇒ 只会让形状更宽（更易匹配到已声明字段），
        不会把真幽灵判成已声明，方向上永不产生误报。
        """
        import ast
        import re

        def _esc(text):
            # `%s`/`%d`/`{0}`/`{}` 一律退化成通配，其余字面量再转义。
            # Python 3.7+ 的 re.escape 只转义 ASCII 标点，故 % { } 会被转义，需还原。
            tmp = re.escape(text).replace(r"\%", "%").replace(r"\{", "{").replace(r"\}", "}")
            return re.sub(r"%[-+ #0-9.]*[a-zA-Z]|\{[^{}]*\}", ".+?", tmp)

        def _frag(node):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return _esc(node.value)
            return ".+?"

        if isinstance(name_node, ast.JoinedStr):          # f"phase_timeout_{x}_s"
            return "".join(_frag(v) for v in name_node.values)
        if isinstance(name_node, ast.BinOp):
            if isinstance(name_node.op, ast.Mod):         # "a_%s" % x
                return _frag(name_node.left)
            if isinstance(name_node.op, ast.Add):         # "a_" + x
                return _frag(name_node.left) + _frag(name_node.right)
            return None
        if (isinstance(name_node, ast.Call)                    # "a_{}".format(x)
                and isinstance(name_node.func, ast.Attribute)
                and name_node.func.attr in ("format", "join")
                and isinstance(name_node.func.value, ast.Constant)
                and isinstance(name_node.func.value.value, str)):
            return re.sub(r"%[-+ #0-9.]*[sd]|\{[^{}]*\}", ".+?", name_node.func.value.value)
        return None

    @staticmethod
    def _enclosing_func(node, parents):
        import ast

        cur = parents.get(node)
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return cur
            cur = parents.get(cur)
        return None

    @staticmethod
    def _local_literal_names(fn, var):
        """枚举函数内被赋成字符串字面量的局部变量取值；不可枚举返回 None。

        只认两种**可判定**来源：单目标赋值 `x = "lit"`、以及 `for x in ("lit", …)`。
        形参不计入（那是包装函数形态，归既有守卫）。
        """
        import ast
        names = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign):
                if (len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                        and node.targets[0].id == var
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)):
                    names.add(node.value.value)
            elif isinstance(node, ast.For):
                tgt = node.target
                if (isinstance(tgt, ast.Name) and tgt.id == var
                        and isinstance(node.iter, (ast.List, ast.Tuple, ast.Set))):
                    for elt in node.iter.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            names.add(elt.value)
                        else:
                            return None
        return names or None

    @classmethod
    def _scan(cls):
        """返回 (站点键 -> ["文件:行"], 可枚举名字 -> ["文件:行"], 扫到的文件数)。"""
        import ast
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[1]
        sites = {}
        resolved = {}
        n_files = 0
        for base in (root / "src", root / "scripts"):
            for p in sorted(base.rglob("*.py")):
                try:
                    text = p.read_text(encoding="utf-8-sig", errors="replace")
                    tree = ast.parse(text, filename=str(p))
                except (OSError, SyntaxError, ValueError):
                    continue
                n_files += 1
                rel = p.relative_to(root).as_posix()
                parents = {}
                for node in ast.walk(tree):
                    for child in ast.iter_child_nodes(node):
                        parents[child] = node

                for node in ast.walk(tree):
                    if not (isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Name)
                            and node.func.id in ("getattr", "setattr")
                            and len(node.args) >= 2
                            and cls._is_settings_obj(node.args[0])):
                        continue
                    name_node = node.args[1]
                    if isinstance(name_node, ast.Constant):
                        continue  # 字面量：既有守卫的地盘
                    where = "%s:%d" % (rel, node.lineno)
                    pattern = cls._shape_regex(name_node)
                    if pattern is not None:
                        # 运行时拼装：登记站点 + 按族形状校验
                        sites.setdefault("%s::%s" % (rel, ast.unparse(node)), []).append(where)
                        resolved.setdefault("\x00shape:" + pattern, []).append(where)
                        continue
                    # 局部变量名：仅在可枚举时纳入
                    if not isinstance(name_node, ast.Name):
                        continue
                    fn = cls._enclosing_func(node, parents)
                    if fn is None:
                        continue
                    a = fn.args
                    if name_node.id in {x.arg for x in
                                        (*a.posonlyargs, *a.args, *a.kwonlyargs,
                                         *([a.vararg] if a.vararg else []),
                                         *([a.kwarg] if a.kwarg else []))}:
                        continue  # 形参 ⇒ 包装函数形态，交给 TestNoGhostViaSettingsWrapper
                    names = cls._local_literal_names(fn, name_node.id)
                    if not names or len(names) > cls._MAX_RESOLVE:
                        continue  # 不可枚举 ⇒ 静默退出本口径（宁漏不误报）
                    sites.setdefault("%s::%s" % (rel, ast.unparse(node)), []).append(where)
                    for n in names:
                        resolved.setdefault(n, []).append(where)
        return sites, resolved, n_files

    def test_dynamic_settings_name_declared(self):
        """运行时拼名/局部名读到的每个配置名都必须在 Settings 里声明。"""
        from vulnclaw.config.settings import Settings

        fields = set(getattr(Settings, "model_fields", {}) or {})
        sites, resolved, n_files = self._scan()

        # 防退化：扫描写坏会得到空集而"静默通过"
        assert n_files >= self._MIN_FILES, (
            "扫到的源码文件异常偏少（%d），扫描可能已失效" % n_files)
        assert len(sites) >= self._MIN_SITES, (
            "未发现任何动态拼名读取站点（扫到 %d 个），扫描可能已失效: %s"
            % (len(sites), sorted(sites)))
        assert len(resolved) >= self._MIN_RESOLVED, (
            "动态读取解析结果异常偏少（%d 个），扫描可能已失效: %s"
            % (len(resolved), sorted(resolved)[:5]))

        # ① 棘轮 + 强制理由：新站点必须先登记理由
        unknown = sorted(set(sites) - set(self._KNOWN_DYNAMIC))
        assert not unknown, (
            "新增了运行时拼名的settings 读取（%d 处）: %s —— 守卫无法静态枚举其名字，"
            "请改为显式属性 settings.<name>，或确认无幽灵后在 _KNOWN_DYNAMIC 登记并写明理由。"
            % (len(unknown), "; ".join(unknown[:5])))
        empty_reason = sorted(k for k, v in self._KNOWN_DYNAMIC.items() if not (v or "").strip())
        assert not empty_reason, "在册动态站点必须写明豁免理由，不得留空: %s" % empty_reason

        # ② 基线不得腐化：登记的站点必须还存在于代码里
        gone = sorted(set(self._KNOWN_DYNAMIC) - set(sites))
        assert not gone, (
            "在册动态站点在代码里已不存在（基线腐化，会掩盖扫描失效）: %s "
            "—— 请同步从 _KNOWN_DYNAMIC 删除。" % gone)

        # ③ 名字/族形状必须已声明
        import re
        ghosts = {}
        for key, where in sorted(resolved.items()):
            if key.startswith("\x00shape:"):
                pat = "^" + key[len("\x00shape:"):] + "$"
                if not any(re.match(pat, f) for f in fields):
                    ghosts["family " + pat] = where
            elif key not in fields:
                ghosts[key] = where
        assert not ghosts, (
            "运行时拼名读到了未声明的配置项（配了也不生效）: "
            + "; ".join("%s @%s" % (k, v[:2]) for k, v in list(ghosts.items())[:10]))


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
        import vulnclaw.ai.orchestration.phases as P
        return P._PHASES

    def test_every_all_name_binds_to_orchestrator(self):
        """各 phases 模块 __all__ 里的每个名字，bind 后必须可访问。"""
        from vulnclaw.ai.orchestration.phases import bind_phase_methods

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
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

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
      · `object.__new__` 绕过 __init__（真实构造会做环境检查、建会话，不适合单测）；
      · 只填 `_generate_tasks` 真正需要的状态（清单取自既有 `_FakeSelf`，
        见 tests/test_param_mining_taskgen.py）；
      · **刻意不桩 `_ai_tactical_assessment`** —— 那正是当年把真实缺陷掩盖掉的桩。
        改为让 LLM 客户端获取失败，走它自己的 fail-open 分支：既是真实代码路径，又不联网。
    """

    @pytest.mark.asyncio
    async def test_taskgen_produces_tasks(self, monkeypatch):
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
        from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
        from vulnclaw.ai.orchestration.phases import bind_phase_methods
        from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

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


# ==================================================================
# A：自建 aiohttp 会话登记簿（2026-09-19，「Unclosed client session」收口）
# ==================================================================
class _FakeSession:
    """假会话：只实现收口逻辑需要的 `.closed` 与 `close()`（不起真实 aiohttp）。"""

    def __init__(self, closed: bool = False, boom: bool = False):
        self.closed = closed
        self.boom = boom
        self.close_calls = 0

    async def close(self):
        self.close_calls += 1
        if self.boom:
            raise RuntimeError("close() 故意抛异常（验证收尾静默）")
        self.closed = True


class TestSessionRegistry:
    """`register_session` / `close_all_registered_sessions` 语义钉子。

    背景：扫描期自建会话（共享会话被 DAG 路径跳过关闭、会话管理器换角色留下的
    孤儿会话、身份矩阵匿名会话）都没有统一关闭出口 → aiohttp `__del__` 报
    「Unclosed client session」（每站收尾必出）。收口后必须保证：
    登记幂等、关闭幂等、单个关闭失败不阻断、不影响出报告。
    """

    @staticmethod
    async def _reset():
        from vulnclaw.core.utils import close_all_registered_sessions
        await close_all_registered_sessions()

    @pytest.mark.asyncio
    async def test_register_then_close_all_is_idempotent(self):
        from vulnclaw.core.utils import (
            close_all_registered_sessions, register_session)
        await self._reset()
        s1, s2 = _FakeSession(), _FakeSession()
        assert register_session(s1) is True
        assert register_session(s2) is True
        assert register_session(s1) is True, "重复登记必须幂等"

        assert await close_all_registered_sessions() == 2
        assert s1.closed and s2.closed
        # 幂等：登记簿已清空，再关一次无事发生（不重复 close）
        assert await close_all_registered_sessions() == 0
        assert s1.close_calls == 1 and s2.close_calls == 1

    @pytest.mark.asyncio
    async def test_already_closed_and_none_are_skipped(self):
        from vulnclaw.core.utils import (
            close_all_registered_sessions, register_session)
        await self._reset()
        assert register_session(None) is False
        dead = _FakeSession(closed=True)
        assert register_session(dead) is True
        assert await close_all_registered_sessions() == 0
        assert dead.close_calls == 0, "已关闭的会话不得重复关闭"

    @pytest.mark.asyncio
    async def test_close_failure_is_silent_and_does_not_block_others(self):
        from vulnclaw.core.utils import (
            close_all_registered_sessions, register_session)
        await self._reset()
        bad, good = _FakeSession(boom=True), _FakeSession()
        register_session(bad)
        register_session(good)
        # 不抛异常（收尾绝不影响出报告），只统计成功的
        assert await close_all_registered_sessions() == 1
        assert good.closed is True
        assert bad.close_calls == 1

    @pytest.mark.asyncio
    async def test_non_weakrefable_object_is_ignored(self):
        from vulnclaw.core.utils import (
            close_all_registered_sessions, register_session)
        await self._reset()
        assert register_session(()) is False, "不可弱引用对象应被静默忽略"
        assert await close_all_registered_sessions() == 0

    @pytest.mark.asyncio
    async def test_gc_ed_session_does_not_break_close_all(self):
        from vulnclaw.core.utils import (
            close_all_registered_sessions, register_session)
        await self._reset()
        tmp = _FakeSession()
        register_session(tmp)
        del tmp  # 弱引用集合不阻止回收
        assert await close_all_registered_sessions() == 0

    def test_scan_runner_closes_registry_unconditionally(self):
        """源码级守卫：收尾的关闭调用**不得**再挂在 `if session is not None:` 上。

        事故形态：DAG/多目标路径局部 `session` 恒为 None ⇒ 共享会话（含引擎
        内部经 get_shared_session() 自建的那些）从不关闭。
        """
        import pathlib
        src = (pathlib.Path(__file__).resolve().parents[1]
               / "src" / "vulnclaw" / "runners" / "scan_runner.py").read_text(
                   encoding="utf-8")
        assert "close_all_registered_sessions()" in src, "收尾未调用会话登记簿收口"
        # 事故形态：`if session is not None:` 门槛（DAG/多目标路径该变量恒为 None）。
        # 只查代码行——注释里提及该门槛是说明性文字，不算问题。
        code_lines = [ln for ln in src.splitlines() if not ln.strip().startswith("#")]
        assert "if session is not None:" not in "\n".join(code_lines), (
            "close_shared_session 仍被 `if session is not None:` 门槛挡住"
            "（DAG/多目标路径下共享会话永不关闭）")


# ==================================================================
# B：引擎自身异常不得记到 LLM 供应商头上（2026-09-19）
# ==================================================================
class TestEngineErrorAttribution:
    """归因判据 + 兜底 except 记账分流。

    事故背景：`_execute_engine_check` 兜底 except 无条件把异常记成
    `rate_limiter.record_failure(model, 500, err)` / 模型失败 +1 / balancer 失败 ⇒
    引擎自身 TypeError（响应契约不符）会把模型 QPS ×0.7 连打折，排查"模型不稳"
    时被误导；且只 `logger.debug`，默认不可见。
    """

    @staticmethod
    def _classify():
        from vulnclaw.ai.orchestration.phases.phases_executor import _looks_like_provider_error
        return _looks_like_provider_error

    def test_pure_function_table(self):
        import asyncio
        f = self._classify()

        class _HttpErr(Exception):
            status = 429

        # 引擎自身 bug 族 → False
        for exc in (TypeError("'dict' object has no attribute 'status'"),
                    KeyError(1), AttributeError("no attr"), IndexError("idx"),
                    ValueError("payload too long"),
                    RuntimeError("payload 500 bytes"),   # 裸数字不得误判
                    RuntimeError("engine internal parse failed")):
            assert f(exc) is False, f"引擎自身异常被误判为供应商错误: {exc!r}"

        # 供应商侧 → True
        class _MockStatus(Exception):
            status_code = 503

        for exc in (asyncio.TimeoutError(),
                    RuntimeError("API error 429: rate limit exceeded"),
                    RuntimeError("API error 500: internal"),
                    RuntimeError("HTTP 503 Service Unavailable"),
                    RuntimeError("所有模型调用均失败: zhipu 连接被重置"),
                    RuntimeError("Rate limited, please retry later"),
                    _MockStatus("boom"),
                    _HttpErr("boom")):
            assert f(exc) is True, f"供应商异常未被识别: {exc!r}"

        assert f(None) is False

    @pytest.mark.asyncio
    async def test_engine_typeerror_does_not_touch_llm_accounting(self, monkeypatch):
        """用例①：引擎 TypeError → 模型 QPS 不掉、模型失败计数不增。"""
        rec = await self._drive_engine_check(monkeypatch, TypeError("'str' object has no attribute 'status'"))
        assert rec["result"] is None
        assert rec["rate_limiter_failures"] == [], "引擎 bug 不得记 LLM 失败（会打折 QPS）"
        assert rec["model_results"] == [], "引擎 bug 不得累加模型失败计数"
        assert rec["balancer_calls"] == [], "引擎 bug 不得记 provider 失败"
        # 但要照常记账：引擎指标 + coverage ledger
        assert rec["engine_metrics"] and rec["engine_metrics"][0][1]["error"] is True
        assert rec["ledger_failed"], "引擎异常仍必须落 coverage（否则 ran≠有效覆盖）"

    @pytest.mark.asyncio
    async def test_provider_429_still_degrades_model(self, monkeypatch):
        """用例②：provider 429/超时 → 照旧降级记账（模型 QPS/健康照打）。"""
        rec = await self._drive_engine_check(
            monkeypatch, RuntimeError("API error 429: rate limit exceeded"))
        assert rec["result"] is None
        assert rec["rate_limiter_failures"], "供应商 429 必须记账（维持限流保护）"
        assert rec["rate_limiter_failures"][0][0] == "glm-x"
        assert rec["model_results"] and rec["model_results"][0][1] is False
        assert rec["balancer_calls"], "provider 失败必须通知 balancer"
        assert rec["engine_metrics"] and rec["engine_metrics"][0][1]["error"] is True
        assert rec["ledger_failed"]

    @staticmethod
    async def _drive_engine_check(monkeypatch, exc):
        """真调 `phases_executor._execute_engine_check`，命中其兜底 `except` 分支。

        说明：**没有**退化成只测纯函数 —— 这里用 SimpleNamespace 桩 orchestrator，
        填该函数走到 except 前会读到的状态，引擎 check 直接抛 `exc`
        （零请求、零等待），因此断言的是**真代码路径**的记账分流。
        """
        import asyncio
        from types import SimpleNamespace

        import vulnclaw.core.coverage as _cov
        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        class _BoomEngine:
            name = "xss"
            max_payloads = 5

            async def check(self, **kwargs):
                raise exc

        class _RateLimiter:
            def __init__(self):
                self.failures = []
                self.successes = 0

            async def record_failure(self, *a):
                self.failures.append(a)

            async def record_success(self, *a):
                self.successes += 1

        class _Balancer:
            def __init__(self):
                self.calls = []

            async def record_result(self, *a, **kw):
                self.calls.append((a, kw))

        class _Ledger:
            def __init__(self):
                self.ran = []
                self.failed = []

            def record_run(self, *a, **kw):
                self.ran.append((a, kw))

            def record_failed(self, *a, **kw):
                self.failed.append((a, kw))

            def record_skipped(self, *a, **kw):
                pass

        ledger = _Ledger()
        monkeypatch.setattr(pe, "get_engine_by_name", lambda _n: _BoomEngine())
        monkeypatch.setattr(_cov, "get_coverage_ledger", lambda *a, **kw: ledger)

        rl, bal, metrics, model_results = _RateLimiter(), _Balancer(), [], []
        target = "http://127.0.0.1:9/"

        async def _next_model():
            return "glm-x"

        async def _record_model_result(model, ok, msg=""):
            model_results.append((model, ok, msg))

        orch = SimpleNamespace(
            target=target,
            session=None,
            _collaborator_domain="",
            _processed_params=set(),
            _confirmed_params=set(),
            _confirmed_categories={},
            _incremental_scanned=set(),
            _resume_skip_done=False,
            _pending_verify=[],
            _normal_responses_lock=asyncio.Lock(),
            _normal_responses={target: (200, "", {})},
            _normal_resp_inflight={},
            _model_to_provider={"glm-x": "zhipu"},
            _total_engine_calls=0,
            rate_limiter=rl,
            balancer=bal,
            local_filter=None,
            _get_next_model=_next_model,
            _record_model_result=_record_model_result,
            _record_engine_metric=lambda *a, **kw: metrics.append((a, kw)),
        )
        task = {"engine": "xss", "target": target, "param": "q", "payload_limit": 1}
        result = await pe._execute_engine_check(orch, task)
        return {
            "result": result,
            "rate_limiter_failures": rl.failures,
            "model_results": model_results,
            "balancer_calls": bal.calls,
            "engine_metrics": metrics,
            "ledger_failed": ledger.failed,
        }


# ==================================================================
# A2：会话管理器的「进程退出级」收口（2026-09-19，泄漏收尾第二段）
# ==================================================================
class TestSessionManagerExitCleanup:
    """`SessionManager.close_all()` 必须真关角色会话，且**只在 CLI 进程边界**调用。

    为什么单独钉：`close_all()` 在本仓历史上**零调用点** ⇒ 当前角色会话活到进程退出
    被 GC，报「Unclosed client session」。而它**不能**放进每站收尾——同进程后续扫描
    会拿到已关闭的角色会话，`request` 抛 `RuntimeError: Session is closed` 后被兜底
    `except` 降级成 `(0, err, {})` ⇒ IDOR 等多角色检测**静默失效**。
    """

    @pytest.mark.asyncio
    async def test_close_all_closes_role_sessions(self):
        from vulnclaw.core.auth.session_manager import SessionManager

        async def _noop():
            return None

        sm = SessionManager()
        sm.stop_background_reload = _noop  # 不启后台重载任务
        s1, s2 = _FakeSession(), _FakeSession()
        sm.sessions = {"default": s1, "ins:admin": s2}
        await sm.close_all()
        assert s1.closed is True and s2.closed is True
        assert s1.close_calls == 1 and s2.close_calls == 1

    @pytest.mark.asyncio
    async def test_close_all_is_silent_when_a_session_close_fails(self):
        from vulnclaw.core.auth.session_manager import SessionManager

        async def _noop():
            return None

        sm = SessionManager()
        sm.stop_background_reload = _noop
        bad, good = _FakeSession(boom=True), _FakeSession()
        sm.sessions = {"broken": bad, "default": good}
        await sm.close_all()  # 单个 close 失败不得外抛
        assert good.closed is True
        assert bad.close_calls == 1

    @pytest.mark.asyncio
    async def test_wrapper_always_closes_even_when_scan_raises(self, monkeypatch):
        """包装函数：主流程炸了也必须收口，且收口自身炸了不得外抛。"""
        import vulnclaw.core.auth.session_manager as smgr
        import vulnclaw.scan_main as sm_mod

        seen = {}

        async def _boom_main(args):
            seen["main"] = args
            raise RuntimeError("扫描主流程故意失败")

        class _Mgr:
            async def close_all(self):
                seen["closed"] = True
                raise RuntimeError("收口故意炸：绝不允许外抛覆盖原异常")

        monkeypatch.setattr(sm_mod, "main_async", _boom_main)
        monkeypatch.setattr(smgr, "get_session_manager", lambda: _Mgr())

        with pytest.raises(RuntimeError, match="扫描主流程故意失败"):
            await sm_mod._run_scan_with_exit_cleanup("ARGS")
        assert seen["main"] == "ARGS"
        assert seen["closed"] is True, "主流程异常时收口被跳过（泄漏回退）"

    @pytest.mark.asyncio
    async def test_wrapper_closes_manager_on_success(self, monkeypatch):
        import vulnclaw.core.auth.session_manager as smgr
        import vulnclaw.scan_main as sm_mod

        seen = {}

        async def _ok_main(args):
            seen["main"] = args

        class _Mgr:
            async def close_all(self):
                seen["closed"] = True

        monkeypatch.setattr(sm_mod, "main_async", _ok_main)
        monkeypatch.setattr(smgr, "get_session_manager", lambda: _Mgr())

        assert await sm_mod._run_scan_with_exit_cleanup("ARGS") is None
        assert seen["main"] == "ARGS"
        assert seen["closed"] is True

    def test_scan_path_uses_wrapper_not_bare_main_async(self):
        """源码级钉子：扫描主流程必须走退出收口包装（防被改回裸调）。"""
        import pathlib
        src = (pathlib.Path(__file__).resolve().parents[1]
               / "src" / "vulnclaw" / "scan_main.py").read_text(encoding="utf-8")
        code = "\n".join(ln for ln in src.splitlines()
                         if not ln.strip().startswith("#"))
        # 2026-10-19：进程边界收口改走 _bounded_asyncio_run（Windows loop.shutdown_default_executor
        # 无限 join 修复，见 scan_main._bounded_asyncio_run docstring）；收口包装本体不变，
        # 本守卫放宽为「必须经 _run_scan_with_exit_cleanup，且不是裸 asyncio.run(main_async)」。
        assert "_run_scan_with_exit_cleanup(args)" in code, (
            "扫描主流程未走退出收口包装（会话管理器当前角色会话会泄漏）")
        assert "asyncio.run(main_async(args))" not in code, (
            "扫描主流程仍裸调 main_async ⇒ 退出收口被绕过")
        assert "_bounded_asyncio_run(_run_scan_with_exit_cleanup(args))" in code, (
            "进程边界收口必须走有界退出版（Windows executor join 卡死修复）")
        # 反向钉子：收口**不得**挂在每站收尾（否则同进程后续扫描拿到已关闭会话）。
        runner_src = (pathlib.Path(__file__).resolve().parents[1]
                      / "src" / "vulnclaw" / "runners" / "scan_runner.py").read_text(
                          encoding="utf-8")
        assert "close_all()" not in "\n".join(
            ln for ln in runner_src.splitlines() if not ln.strip().startswith("#")
        ), "会话管理器收口被放进每站收尾（多目标/多轮会拿到已关闭的角色会话）"


# ==================================================================
# C：bundle 引擎并发上限可配置（2026-09-19，watchdog「孤儿协程」假泄漏根因）
# ==================================================================
class TestBundleEngineConcurrency:
    """`_execute_engine_bundle` 的全局信号量上限必须来自 settings **且真正被使用**。

    事故形态（真扫实证）：`Semaphore(2)` 硬编码且缓存到 orchestrator 实例 ⇒ 语义从
    注释原意「每个 bundle（参数）内部限 2」变成「整个扫描全局限 2」，526 个 bundle
    子协程全卡在 `async with bundle_sem` 一行（被 watchdog 报成"孤儿协程泄漏"），
    10 个 worker 实际只有 2 个在干活、队列推进约 3 任务/分钟。
    """

    @pytest.mark.asyncio
    async def test_semaphore_limit_follows_setting(self, monkeypatch):
        from types import SimpleNamespace

        from vulnclaw.ai.orchestration.phases import phases_executor as pe
        from vulnclaw.config.settings import settings

        monkeypatch.setattr(settings, "bundle_engine_concurrency", 7, raising=False)
        seen = []

        async def _fake_check(task):
            seen.append(task["engine"])
            return None  # 全 None ⇒ local_results 为空，函数在 1050 行提前返回

        orch = SimpleNamespace(_execute_engine_check=_fake_check)
        await pe._execute_engine_bundle(orch, {"engines": ["a", "b", "c"]})
        assert sorted(seen) == ["a", "b", "c"], "三个引擎未被并发执行"
        sem = orch._bundle_engine_semaphore
        assert sem._value == 7, (
            f"bundle 并发上限未取 settings（现值 {sem._value}，期望 7）——"
            f"若被改回硬编码 2，全部 bundle 子协程会重新挤在同一个闸门上")

    @pytest.mark.asyncio
    async def test_semaphore_is_shared_across_bundles(self, monkeypatch):
        """同一 orchestrator 内**复用**同一闸门（全局闸门语义，防止越改越松）。"""
        from types import SimpleNamespace

        from vulnclaw.ai.orchestration.phases import phases_executor as pe
        from vulnclaw.config.settings import settings

        monkeypatch.setattr(settings, "bundle_engine_concurrency", 3, raising=False)

        async def _fake_check(task):
            return None

        orch = SimpleNamespace(_execute_engine_check=_fake_check)
        await pe._execute_engine_bundle(orch, {"engines": ["a"]})
        first = orch._bundle_engine_semaphore
        await pe._execute_engine_bundle(orch, {"engines": ["b"]})
        assert orch._bundle_engine_semaphore is first, "闸门未复用（每 bundle 各建一个=放开全局限制）"

    # 2026-10-22（bundle_sem 等锁计时外漏点）：_run_one 的 wait_for 必须包住
    # `async with bundle_sem`。旧写法等锁阻塞发生在 wait_for 计时之外 —— 5 个 worker
    # 各跑 bundle，每 bundle 4 引擎 ⇒ 20 个 _run_one 争抢全局 Semaphore(4)，排在后队的
    # 协程一直挂在 `async with` 上，90s 子超时永不启动；拿到锁的引擎反而在 84.5s 内
    # 正常返回 ⇒ 0 条「[Bundle] 子超时」warning，整份 gather 只能被外层
    # wait_for(_lifecycle) 砍掉 ⇒ /ssrf、/cmdi-blind 全部 finding 蒸发（R21 FN 3 条中 2 条）。
    @pytest.mark.asyncio
    async def test_wait_for_wraps_semaphore_acquisition(self, monkeypatch):
        """wait_for 的 awaitable 必须是『含等锁』的 _run_one，而不是锁内的裸 check。"""

        from vulnclaw.ai.orchestration.phases import phases_executor as pe
        from vulnclaw.config.settings import settings

        monkeypatch.setattr(settings, "bundle_engine_concurrency", 1, raising=False)
        seen = []

        async def _fake_check(task):
            seen.append(task["engine"])
            return None

        class _Orch:
            _execute_engine_check = staticmethod(_fake_check)

        orch = _Orch()
        # 用一个永不可得的信号量强制 _run_one 在 `async with` 上排队等锁
        orch._bundle_engine_semaphore = asyncio.Semaphore(0)
        waits = []

        async def _fake_wait_for(aw, timeout=None):
            waits.append(timeout)
            return await aw

        monkeypatch.setattr(pe.asyncio, "wait_for", _fake_wait_for)

        # 直接调用 _execute_engine_bundle：锁永不可得 ⇒ _run_one 只能靠 wait_for 超时收场，
        # 而等锁本身必须计入该预算（这正是本次回归点）。
        task = asyncio.create_task(
            pe._execute_engine_bundle(orch, {"engines": ["a", "b"]}))
        await asyncio.sleep(0.05)
        assert waits, "bundle 内每个引擎都必须被 wait_for 包裹（含等锁）"
        assert all(w is not None and w > 0 for w in waits), "wait_for 必须有正超时预算"
        # 语义断言：wait_for 出现在 `async with bundle_sem` 之前（即包住等锁）
        import inspect as _inspect

        src = _inspect.getsource(pe._execute_engine_bundle)
        _pos_wait = src.index("await asyncio.wait_for(")
        _pos_ctx = src.index("async with bundle_sem")
        assert _pos_wait < _pos_ctx, ("wait_for 必须位于 `async with bundle_sem` 之外（包住等锁），"
                                      "否则等锁阻塞不计入子预算，整包被外层墙钟砍掉")
        task.cancel()


# ==================================================================
# D：误报治理（2026-09-20）——客户端失败文本不得当"服务端输出"
#    + 注入不得叠加
# ==================================================================
class TestClientFailureIsNotEvidence:
    """事故：一次客户端 HTTP/2 解析失败（`Bad status line: Expected dot`）被报成
    "LDAP注入(通配符-全部匹配)"，证据就是异常原文。两级成因：
      1. `_http_request` 失败时把异常文本当响应正文返回；
      2. `_has_ldap_error` 子串匹配，指示器里的 "AD" 命中 "B**ad**"。
    """

    def test_bad_status_line_not_ldap_error(self):
        from vulnclaw.engines.input_engines import LDAPEngine

        eng = object.__new__(LDAPEngine)
        text = ('400, message="Bad status line:\\n  Expected dot:\\n\\n  '
                "b'HTTP/2 200 OK'\\n          ^\", url='https://t/?a=*?a=*'")
        assert LDAPEngine._has_ldap_error(eng, text) is False, \
            "客户端解析错误（'Bad' 含 'ad'）不得被当 LDAP 错误特征"

    def test_request_failed_sentinel_never_evidence(self):
        from vulnclaw.engines.input_engines import LDAPEngine

        eng = object.__new__(LDAPEngine)
        for t in ("[REQUEST-FAILED] LDAPException: invalid DN",
                  "[REQUEST-FAILED] Network error: connection reset",
                  "[REQUEST-FAILED] Timeout after 30s"):
            assert LDAPEngine._has_ldap_error(eng, t) is False, f"失败文本被当证据: {t}"

    def test_real_ldap_errors_still_detected(self):
        from vulnclaw.engines.input_engines import LDAPEngine

        eng = object.__new__(LDAPEngine)
        for t in ("javax.naming.directory.InvalidSearchFilterException: invalid DN",
                  "LDAPException: bad search filter",
                  "OpenLDAP: size limit exceeded",
                  "com.sun.jndi.toolkit.dir.InvalidSearchFilterException"):
            assert LDAPEngine._has_ldap_error(eng, t) is True, f"真 LDAP 报错漏检: {t}"

    def test_build_attack_url_no_double_injection(self):
        from vulnclaw.core.utils import build_attack_url

        u = build_attack_url("https://t.example/?login_email=*?login_email=*",
                             "login_email", "*")
        assert u.count("?") == 1, f"出现注入叠加（畸形 URL 会引发客户端解析错误）: {u}"
        assert u.startswith("https://t.example/?"), u


class TestHackerOneComplianceMode:
    """合规模式（2026-09-20）：**报告不过滤** + **危险动作默认硬拦截**。

    用户口径修正（重要）：报告要**显示全部**；把 `--dangerous` 反转成"默认开启的合规模式"——
    不依赖 `--dangerous` 就能跑，且不会对目标造成大危害。分类能力保留（人工复核用）。
    """

    def test_report_is_complete_by_default(self, monkeypatch):
        """默认**不过滤**报告（用户明确要求）：全量展示，包括 TLS/CORS/版本披露等。"""
        from vulnclaw.core.finding_schema import split_core_ineligible

        findings = [{'type': 'TLS 配置问题'}, {'type': 'SQL注入'}, {'type': 'CORS 跨源资源共享'}]
        monkeypatch.delenv('REPORT_INELIGIBLE_FILTER', raising=False)
        kept, dropped, by_cat = split_core_ineligible(findings)
        assert len(kept) == 3 and dropped == [] and by_cat == {}, (kept, dropped, by_cat)

    def test_classifier_available_for_manual_review(self, monkeypatch):
        """分类器仍可用（提交前人工自检）：显式开 REPORT_INELIGIBLE_FILTER=1 才过滤。"""
        from vulnclaw.core.finding_schema import split_core_ineligible

        findings = [
            {'type': 'SQL注入', 'evidence': 'union select 回显'},
            {'type': 'HTTPS API 未启用 Strict-Transport-Security', 'url': 'https://x'},
            {'type': '跨源资源共享: 信任任意Origin', 'url': 'https://x/api.js'},
            {'type': 'DNS/域名安全检测: DNSSEC 未启用', 'url': 'x.com'},
            {'type': 'Open Redirect 开放重定向', 'url': 'https://x/r'},
        ]
        monkeypatch.setenv('REPORT_INELIGIBLE_FILTER', '1')
        kept, dropped, by_cat = split_core_ineligible(findings)
        assert [f['type'] for f in kept] == ['SQL注入'], kept
        assert len(dropped) == 4 and len(by_cat) >= 3, (dropped, by_cat)

    def test_danger_guard_blocks_dangerous_in_compliance_mode(self, monkeypatch):
        """合规模式（默认开）：即使 --dangerous / DANGEROUS_MODE=allow 也**拒绝**危险动作。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.core.danger_guard import DangerGuard

        monkeypatch.setattr(settings, 'compliance_mode', True, raising=False)
        monkeypatch.setattr(settings, 'dangerous_mode', 'allow', raising=False)
        monkeypatch.setattr(settings, 'dangerous_allow_list', ['exploit_verify'], raising=False)
        g = DangerGuard()
        assert g.compliance is True
        # exploit_verify 是 DANGEROUS_OPS 里的真实 op_id；合规模式下即便 allow 清单也拒绝
        assert g.require_approval('exploit_verify') is False, "合规模式必须拒绝危险动作"
        assert g.require_approval('some_read_only_op') is True, "非危险操作照常放行"

    def test_bad_baseline_never_produces_diff(self):
        """坏基线（空/非 200）绝不能被当成"差异巨大"⇒ 这是 5 条误报的共同根因。"""
        from vulnclaw.ai.orchestration.phases.phases_executor import _baseline_unusable
        from vulnclaw.engines.base import BaseEngine

        assert _baseline_unusable((0, '', {})) is True
        assert _baseline_unusable((200, '', {})) is True
        assert _baseline_unusable((500, 'err', {})) is True
        assert _baseline_unusable(None) is True
        assert _baseline_unusable((200, 'real page', {})) is False

        class _E(BaseEngine):
            name = 't_baseline_probe'
            description = 'test'

            async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
                return None

        eng = _E()
        assert eng.has_response_diff((0, '', {}), (200, 'x' * 3000, {})) == (False, 0.0)
        assert eng.has_response_diff((200, '', {}), (200, 'x' * 3000, {})) == (False, 0.0)
        # 正例：真正不同的长响应仍应判为有差异（避免一刀切把引擎废掉）
        base = ' '.join('w%d' % i for i in range(400))
        other = ' '.join('z%d' % i for i in range(400))
        has, ratio = eng.has_response_diff((200, base, {}), (200, other, {}))
        assert has and ratio > 0.2, (has, ratio)

    def test_error_page_baseline_keeps_server_bytes(self):
        """报错页基线（非 200 但有真实正文）不得被抹成空基线。

        2026-10-31 修 SSI/EL 结构性 FN：check-only 兜底原用 `_baseline_unusable`
        （非 200 即不可比）判定后把整份基线换成 (0,"",{}) ⇒ 引擎拿不到 5xx 报错页的
        特征串（`[an error occurred while processing this directive]` /
        `javax.el.ELException`），"错误页自证"分支永远不可达。
        新口径拆成两个问题：`_baseline_unusable` = 能不能参与 diff（保持非 200 不可比），
        `_baseline_no_server_bytes` = 有没有服务端输出（非 200 有正文 ⇒ False）。
        """
        from vulnclaw.ai.orchestration.phases.phases_executor import (
            _baseline_no_server_bytes, _baseline_unusable,
        )

        _err_page = (500, '[an error occurred while processing this directive]', {})
        # 旧判据：仍判"不可参与 diff"（不能放宽，否则长度差分会制造误报）
        assert _baseline_unusable(_err_page) is True
        # 新判据：有服务端字节 ⇒ 必须原样下发，不抹成空基线
        assert _baseline_no_server_bytes(_err_page) is False
        assert _baseline_no_server_bytes((404, 'Not Found', {})) is False
        # 真正没拿到字节的三种形态仍要抹
        assert _baseline_no_server_bytes((0, '', {})) is True
        assert _baseline_no_server_bytes((200, '', {})) is True
        assert _baseline_no_server_bytes(
            (0, '[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过', {})) is True
        assert _baseline_no_server_bytes(None) is True

    def test_suspicious_finding_needs_native_signal(self):
        """'疑似'型 finding 不得被 AI 措辞顶成 verified（纯 diff 误报的污染链，实测过）。"""
        from vulnclaw.core.models import apply_evidence_schema

        f = apply_evidence_schema({
            'type': 'CRLF注入-疑似(基础CRLF)', 'url': 'https://t/?src=%0d%0a', 'parameter': 'src',
            'payload': '%0d%0a', 'diff_ratio': 0.9857, 'evidence': '响应长度异常变化 98.6%',
            'ai_verdict': '真实漏洞', 'verdict': 'confirm',
        })
        assert f['verified'] is False, '疑似 + 无原生信号 ⇒ 不得 verified'
        assert f['reproduced'] is False
        # 反例：有原生信号（规则命中）时，疑似型仍可 verified
        g = apply_evidence_schema({'type': 'CRLF注入-疑似(x)', 'rule_hit': 'local_rule:crlf'})
        assert g['verified'] is True

    def test_target_429_halves_global_qps(self, monkeypatch):
        """目标 429 必须触发实时降速（此前只有 LLM 侧认 429，目标侧毫无反应）。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.core import utils as u

        monkeypatch.setattr(settings, 'rps', 4.0, raising=False)
        u._global_rate_limit.rate = 4.0
        u._TARGET_429['last_ts'] = 0.0
        u._TARGET_429['hits'] = 0.0
        u.note_target_429('https://t.example/?a=1')
        # 2026-09-27：实现为 AIMD **乘性减 ×0.7**（非减半），4.0 → 2.8。
        # 旧断言写 2.0（减半）与实现不符，按实现修正，避免长期红灯掩盖真实回归。
        assert abs(u._global_rate_limit.rate - 2.8) < 0.01
        # 5s 内重复 429 不重复降（避免抖动式过度降速）
        u.note_target_429('https://t.example/?a=2')
        assert abs(u._global_rate_limit.rate - 2.8) < 0.01
        # 地板：默认 TARGET_429_QPS_FLOOR=1.0（2026-09-21 由 0.5 上调——0.5 会让一轮的
        # 请求量在 attack 预算内跑不完；且实测真凶是探针指纹而非速率）
        monkeypatch.setattr(settings, 'target_429_qps_floor', 1.0, raising=False)
        u._TARGET_429['last_ts'] = 0.0
        u._global_rate_limit.rate = 1.2
        u.note_target_429('https://t.example/?a=3')
        assert u._global_rate_limit.rate == 1.0

    def test_param_probe_token_is_random(self):
        """参数探测值必须随机且不含产品名（固定 'vulnclaw_p0' 是 429 风暴根因）。"""
        from vulnclaw.modules.recon import _new_probe_token

        a, b = _new_probe_token(), _new_probe_token()
        assert a != b
        for tok in (a, b):
            assert 'vulnclaw' not in tok.lower()
            assert 3 <= len(tok) <= 16

    def test_target_429_recovers_qps_after_quiet_period(self, monkeypatch):
        """429 降速后必须有 AIMD 回升（否则一次瞬时限流把整轮永久压在地板）。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.core import utils as u

        monkeypatch.setattr(settings, 'rps', 4.0, raising=False)
        monkeypatch.setattr(settings, 'target_429_qps_floor', 1.0, raising=False)
        monkeypatch.setattr(settings, 'target_429_recover_s', 60, raising=False)
        monkeypatch.setattr(settings, 'target_429_recover_step', 0.25, raising=False)
        u._TARGET_429.update({'last_ts': 0.0, 'hits': 0.0, 'last_ok_ts': 0.0, 'ceiling': 0.0})
        u._global_rate_limit.rate = 4.0
        u.note_target_429('https://t.example/')           # 4.0 → 2.8 (AIMD ×0.7)
        assert abs(u._global_rate_limit.rate - 2.8) < 0.01
        u._TARGET_429['last_ts'] = 0.0                     # 允许再次降
        u.note_target_429('https://t.example/')           # 2.8 → 1.96
        assert abs(u._global_rate_limit.rate - 1.96) < 0.01
        # 刚 429 过 ⇒ 不回升
        u.note_target_ok()
        assert abs(u._global_rate_limit.rate - 1.96) < 0.01
        # 静默超过 recover_s ⇒ 回升 25%（1.0 → 1.25）
        import time as _t
        u._TARGET_429['last_ts'] = _t.time() - 120
        u._TARGET_429['last_ok_ts'] = 0.0
        u.note_target_ok()
        assert u._global_rate_limit.rate > 1.0

    def test_compact_runtime_artifacts_merges_without_loss(self, tmp_path, monkeypatch):
        """过程文件**无损合并**（用户："我要完整的过程，只是把这些文件合并就行了"）。

        断言三件事：① 旧日志内容**完整**并入 `logs/all.log`（是搬运不是丢弃）；
        ② 0 字节壳删除；③ metrics 冷文件 → `metrics/all.jsonl` 带 `_src` 溯源；
        ④ 活文件（mtime 在保护窗口内）绝不被合并/删除。
        """
        import json
        import os
        import time as _t

        from vulnclaw.core import utils as u

        base = tmp_path / '_runtime_cache'
        (base / 'logs').mkdir(parents=True)
        (base / 'metrics').mkdir(parents=True)
        now = _t.time()
        old_log = base / 'logs' / 'scan_20200101_000000.log'
        old_log.write_text('OLD-LOG-CONTENT', encoding='utf-8')
        empty_log = base / 'logs' / 'scan_20200101_000001.log'
        empty_log.write_text('', encoding='utf-8')
        os.utime(old_log, (now - 7200, now - 7200))
        os.utime(empty_log, (now - 7200, now - 7200))
        metric = base / 'metrics' / 'metrics_20200101_000000.json'
        metric.write_text(json.dumps({'hits': 3}), encoding='utf-8')
        os.utime(metric, (now - 7200, now - 7200))
        live = base / 'live_state.json'          # 刚被写 ⇒ 活文件保护
        live.write_text('{"live": 1}', encoding='utf-8')

        monkeypatch.setattr(u, '_runtime_cache_dir', lambda: str(base))
        out = u.compact_runtime_artifacts(junk_max_age_h=2)

        all_log = (base / 'logs' / 'all.log').read_text(encoding='utf-8')
        assert 'OLD-LOG-CONTENT' in all_log, all_log
        assert not old_log.exists() and not empty_log.exists()
        assert out['logs_merged'] == 1 and out['empty_deleted'] == 1, out

        merged = (base / 'metrics' / 'all.jsonl').read_text(encoding='utf-8').strip()
        rec = json.loads(merged.splitlines()[0])
        assert rec['data'] == {'hits': 3} and rec['_src'].startswith('metrics_'), rec
        assert not metric.exists() and out['metrics_merged'] == 1, out

        assert live.exists(), '活文件被误动'
        assert out['misc_merged'] == 0, out

    def test_roll_if_oversize_caps_archive_growth(self, tmp_path, monkeypatch):
        """2026-09-22 回归：归档单文件**轮转上限**（根治"扫一次涨几十 GB"）。

        背景（用户实测清过 70GB）：`compact_runtime_artifacts` 把每轮 metrics/http_archive
        的 jsonl **无上限追加**进 all.jsonl（目标 429/失败响应全满足 >=400 归档条件，
        一轮数万条 × 单条 32KB ⇒ GB 级），且各 `*_archive.zip` 只增不减。
        判据：all.jsonl 超过 RUNTIME_ROLL_MAX_MB ⇒ 打包成 `all.<ts>.zip` 后新建续写，
        轮转包只保留 RUNTIME_ROLL_KEEP 个。
        """
        import os
        import time as _t

        from vulnclaw.core import utils as u

        base = tmp_path / '_runtime_cache'
        (base / 'metrics').mkdir(parents=True)
        allj = base / 'metrics' / 'all.jsonl'
        allj.write_text('X' * (2 * 1024 * 1024), encoding='utf-8')   # 2MB，已超 1MB 上限
        now = _t.time()
        metric = base / 'metrics' / 'metrics_20200101_000000.json'
        metric.write_text('{"hits": 1}', encoding='utf-8')
        os.utime(metric, (now - 7200, now - 7200))

        monkeypatch.setattr(u, '_runtime_cache_dir', lambda: str(base))
        monkeypatch.setattr(u.settings, 'runtime_roll_max_mb', 1, raising=False)
        monkeypatch.setattr(u.settings, 'runtime_roll_keep', 1, raising=False)
        out = u.compact_runtime_artifacts(junk_max_age_h=2)

        rolls = list((base / 'metrics').glob('all.*.zip'))
        assert rolls, '超过上限未轮转'
        assert len(rolls) <= 1, '轮转包未按 keep 收敛: %s' % rolls
        assert out['metrics_merged'] == 1, out
        new_text = allj.read_text(encoding='utf-8')
        assert 'X' * 100 not in new_text, '旧内容未被轮转走'
        assert 'hits' in new_text, '本轮内容未续写'

    def test_roll_disabled_when_zero(self, tmp_path, monkeypatch):
        """RUNTIME_ROLL_MAX_MB=0 时保持旧行为（零行为变更的可选开关）。"""
        import os
        import time as _t

        from vulnclaw.core import utils as u

        base = tmp_path / '_runtime_cache'
        (base / 'metrics').mkdir(parents=True)
        allj = base / 'metrics' / 'all.jsonl'
        allj.write_text('OLD' * 1000, encoding='utf-8')
        now = _t.time()
        metric = base / 'metrics' / 'metrics_20200101_000000.json'
        metric.write_text('{"hits": 2}', encoding='utf-8')
        os.utime(metric, (now - 7200, now - 7200))

        monkeypatch.setattr(u, '_runtime_cache_dir', lambda: str(base))
        monkeypatch.setattr(u.settings, 'runtime_roll_max_mb', 0, raising=False)
        out = u.compact_runtime_artifacts(junk_max_age_h=2)

        assert not list((base / 'metrics').glob('all.*.zip')), '关闭时不应轮转'
        text = allj.read_text(encoding='utf-8')
        assert text.startswith('OLD') and 'hits' in text, out

    def test_deep_recon_tracks_completed_steps(self):
        """深度侦察超时告警要能点名未完成步骤 ⇒ 每步完成必须记账（含异常路径）。"""
        import asyncio

        from vulnclaw.ai.orchestration.phases import phases_recon as pr

        class _Stub:
            pass

        stub = _Stub()
        stub._deep_recon_done = []

        async def _ok():
            return 1

        async def _boom():
            raise RuntimeError('step failed')

        assert asyncio.run(pr._track_deep_step(stub, 'nuclei', _ok())) == 1
        try:
            asyncio.run(pr._track_deep_step(stub, 'ffuf', _boom()))
        except RuntimeError:
            pass
        assert stub._deep_recon_done == ['nuclei', 'ffuf']

    def test_oob_pending_never_marked_verified(self):
        """OOB 待确认（已注入未回调）不得被下游 verdict/ai_verdict 顶成 verified/reproduced。"""
        from vulnclaw.core.models import apply_evidence_schema

        # 复现真实误报形态：pending + 零回调，但下游写了 verdict=confirm / ai_verdict=真实漏洞
        f = apply_evidence_schema({
            'type': 'SSRF-OOB盲打待确认(DNS/HTTP外带)', 'url': 'https://t/', 'parameter': 'id',
            'payload': 'http://x.dnslog.cn/', 'confidence': 'low',
            'oob_pending': True, 'oob_success': False, 'oob_domain': 'x.dnslog.cn',
            'verdict': 'confirm', 'ai_verdict': '真实漏洞', 'evidence': '已注入，等待回调',
        })
        assert f['verified'] is False, '待确认不得进已验证'
        assert f['reproduced'] is False
        assert f['response_evidence'] is True  # 证据文本仍在，只是不升级为验证
        # 正例：真回调（oob_confirmed）仍然 verified
        ok = apply_evidence_schema({'type': 'SSRF-OOB盲打确认', 'oob_confirmed': True})
        assert ok['verified'] is True and ok['oob_success'] is True

    def test_crlf_payload_not_double_encoded(self):
        """CRLF 载荷必须先 unquote 再注入：单编码才可能注入，双重编码是自欺（实测已证）。"""
        from urllib.parse import unquote

        from vulnclaw.core.utils import build_attack_url

        payload = '%0d%0aSet-Cookie: token=evil%0d%0a'
        bad = build_attack_url('https://t/', 'login_csrf', payload, '')
        assert '%250D%250A' in bad.upper(), '旧行为（保持可见以便回归识别）'
        good = build_attack_url('https://t/', 'login_csrf', unquote(payload), '')
        assert '%0D%0A' in good.upper() and '%250D' not in good.upper(), good
        # 显式的多重编码条目仍保留原意（unquote 一次再编码 = 同样的多重编码）
        two = build_attack_url('https://t/', 'p', unquote('%250d%250a'), '')
        assert '%250D%250A' in two.upper(), two

    def test_repro_url_injects_payload_for_engine_method(self):
        """引擎检测手法（oob_ssrf 等）不是 HTTP 动词，也必须注入 payload（否则 curl 无法复现）。"""
        from vulnclaw.ai.orchestration.orchestrator_findings import FindingEvidenceMixin

        class _Stub(FindingEvidenceMixin):
            target = 'https://www.pornbox.com/'
            _recon_brief = {}

        f = {'url': 'https://www.pornbox.com/', 'parameter': 'id',
             'payload': 'http://oob.example/', 'method': 'oob_ssrf'}
        url = _Stub()._build_repro_url(f)
        assert 'id=http%3A%2F%2Foob.example%2F' in url, url
        # 真 POST 仍不注入 query
        assert _Stub()._build_repro_url(dict(f, method='POST')) == 'https://www.pornbox.com/'

    def test_sandbox_write_refuses_when_docker_unavailable(self, monkeypatch):
        """Docker 不可用时 write/destructive 危险动作必须**显式不可用**，不得静默降级 local。"""
        import asyncio

        from vulnclaw.config.settings import settings
        from vulnclaw.core import tool_registry as tr

        monkeypatch.setattr(settings, 'dangerous_mode', 'allow', raising=False)
        monkeypatch.setattr(settings, 'sandbox_backend', 'local', raising=False)
        monkeypatch.setattr(settings, 'dangerous_mode', 'allow', raising=False)
        tr._UNAVAILABLE_CAPS.clear()

        async def _boom(*a, **k):
            raise tr.SandboxUnavailableError("测试：无虚拟化")

        monkeypatch.setattr(tr, '_sandbox_docker', _boom)
        called_local = {'n': 0}

        async def _local(*a, **k):
            called_local['n'] += 1
            return (0, 'leaked', '')

        monkeypatch.setattr(tr, '_sandbox_local', _local)
        rc, out, err = asyncio.run(tr.sandbox_run(['echo', 'x'], 5, None, level='write'))
        assert rc == -1 and 'UNAVAILABLE' in err, (rc, err)
        assert called_local['n'] == 0, "危险动作不得降级 local 执行"
        assert tr.unavailable_capabilities().get('docker_sandbox')
        # 只读动作仍应 fail-open 降级 local（不影响常规扫描）
        tr._UNAVAILABLE_CAPS.clear()
        rc2, out2, _e2 = asyncio.run(tr.sandbox_run(['echo', 'x'], 5, None, level='read'))
        assert rc2 == 0 and out2 == 'leaked'

    def test_dangerous_flag_exits_compliance_mode(self, monkeypatch):
        """`--dangerous`（+双因子）⇒ 显式退出合规模式（否则该开关会被合规上限吃掉，变成空开关）。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.core.danger_guard import DangerGuard

        monkeypatch.setattr(settings, 'compliance_mode', True, raising=False)
        monkeypatch.setattr(settings, 'dangerous_mode', 'deny', raising=False)
        g = DangerGuard()
        assert g.require_approval('exploit_verify') is False
        g.set_mode('allow')
        assert g.require_approval('exploit_verify') is False, "只 set_mode 不能穿透合规上限"
        g.set_compliance(False)          # ← scan_main 在 --dangerous+双因子 时调用
        assert g.require_approval('exploit_verify') is True, "--dangerous 必须恢复旧语义"

    def test_danger_guard_restores_legacy_when_compliance_off(self, monkeypatch):
        """COMPLIANCE_MODE=0 ⇒ 恢复旧 --dangerous 语义（放行）。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.core.danger_guard import DangerGuard

        monkeypatch.setattr(settings, 'compliance_mode', False, raising=False)
        monkeypatch.setattr(settings, 'dangerous_mode', 'allow', raising=False)
        g = DangerGuard()
        assert g.require_approval('exploit_verify') is True


class TestFindingUrlContract:
    """``finding["url"]`` 一律指向**原始端点**：

    约 50 处 finding 构造把 `build_attack_url(...)` 的结果写进 url，下游再注入一次就叠成
    `?a=*?a=*` —— 畸形 URL 会引发客户端解析错误，失败文本又可能被误当服务端错误回显。
    修法：在统一入库口（orchestrator._add_finding / dispatcher._observe）还原，
    载荷仍留在 payload/parameter，复现命令由 build_reproduction 重建。
    """

    def test_double_injection_artifact_removed(self):
        from vulnclaw.core.utils import restore_original_url

        assert restore_original_url("https://t.example/?login_email=*?login_email=*",
                                    "login_email", "*") == "https://t.example/"

    def test_injected_pair_removed_but_other_params_kept(self):
        from vulnclaw.core.utils import restore_original_url

        assert restore_original_url("https://t.example/p?a=1&x=*&b=2", "x", "*") \
            == "https://t.example/p?a=1&b=2"

    def test_percent_encoded_payload_removed(self):
        from vulnclaw.core.utils import restore_original_url

        assert restore_original_url("https://t.example/p?id=1&x=%2A", "x", "*") \
            == "https://t.example/p?id=1"

    def test_clean_url_and_missing_payload_untouched(self):
        from vulnclaw.core.utils import restore_original_url

        clean = "https://t.example/p?id=1&x=hello"
        assert restore_original_url(clean, "x", "*") == clean, "载荷不在 URL 时不得改动"
        assert restore_original_url(clean, "x", "") == clean, "无 payload 时不做键值对删除"
        assert restore_original_url("", "x", "*") == ""
        assert restore_original_url("not a url", "x", "y") == "not a url"

    def test_protocol_parse_error_detected_and_retried_once(self):
        """对端回 `HTTP/2 200 OK` 这类起始行 ⇒ 判定为"换连接可解"的协议错。"""
        from vulnclaw.core.utils import _is_protocol_parse_error

        msg = ('400, message="Bad status line:\\n  Expected dot:\\n\\n  '
               "b'HTTP/2 200 OK'\\n          ^\", url='https://t.example/'")
        assert _is_protocol_parse_error(RuntimeError(msg)) is True
        assert _is_protocol_parse_error(RuntimeError("connection reset")) is False
        assert _is_protocol_parse_error(RuntimeError("Timeout after 30s")) is False

    def test_seconds_since_last_request_and_flush_logs(self):
        from vulnclaw.core.logger import flush_logs
        from vulnclaw.core.utils import mark_network_activity, seconds_since_last_request

        # 进程内尚未发过请求 ⇒ inf（心跳会显示"尚未发出请求"）
        assert seconds_since_last_request() in (float("inf"), 0.0) or seconds_since_last_request() >= 0
        # 外部工具打点后（katana/httpx 等），"最近网络活动"必须被刷新
        mark_network_activity()
        assert seconds_since_last_request() < 5, "外部工具流量必须计入心跳"
        flush_logs()  # 不得抛异常、幂等
        flush_logs()

    def test_run_tool_marks_network_activity(self):
        """外部工具流量要计入心跳（否则心跳会把"工具在跑"显示成"尚未发出请求"）。"""
        import inspect

        from vulnclaw.core import tool_registry

        src = inspect.getsource(tool_registry.run_tool)
        assert 'mark_network_activity' in src, "run_tool 未打点：心跳口径会漏掉所有外部工具流量"

    def test_active_proxy_follows_settings(self):
        from vulnclaw.core.utils import active_proxy

        px = active_proxy()
        assert px is None or isinstance(px, str)

    def test_log_capacity_env_override(self, monkeypatch):
        """PENTEST_LOG_MEMORY_CAPACITY=1 ⇒ 每条日志立即落盘（VS Code 调试实时可见运行过程）。

        注：本机 subprocess 被安全外壳拦（WinError 50），故直接单测容量计算函数。
        """
        from vulnclaw.core.logger import _memory_capacity

        assert _memory_capacity() == 50, "默认必须仍是 50 条一刷（不得改变生产行为）"
        monkeypatch.setenv('PENTEST_LOG_MEMORY_CAPACITY', '1')
        assert _memory_capacity() == 1, "调试用 env 覆盖未生效"
        monkeypatch.setenv('PENTEST_LOG_MEMORY_CAPACITY', 'abc')
        assert _memory_capacity() == 50, "非法值必须回退默认，不得抛异常"

    def test_launch_json_keeps_user_configs_and_adds_debug(self):
        """`.vscode/launch.json`：既不能覆盖用户原有配置，也要有续扫/实时日志调试配置。"""
        import io
        import json
        import os

        path = os.path.join('.vscode', 'launch.json')
        assert os.path.exists(path), "缺少 .vscode/launch.json"
        cfg = json.load(io.open(path, encoding='utf-8-sig'))
        configs = cfg.get('configurations') or []
        names = [c.get('name', '') for c in configs]
        assert any('local_lab 8090' in n for n in names), f"用户原有配置被覆盖: {names}"
        resume = [c for c in configs if '--resume-scan' in (c.get('args') or [])]
        assert resume, f"缺少 --resume-scan 续扫调试配置: {names}"
        assert all((c.get('env') or {}).get('PENTEST_LOG_MEMORY_CAPACITY') == '1' for c in resume), \
            "续扫调试配置必须开 PENTEST_LOG_MEMORY_CAPACITY=1（否则日志被缓冲，看不到运行时过程）"

    def test_scope_preflight_blocks_out_of_scope_target(self):
        """启动自检：目标不在 allowed_scope 时必须拦下（否则整轮空转）。

        实证场景：HackerOne 官方 scope 是 `https://www.X/`，目标写成裸域 `X` ⇒
        `url_in_scope` 为 False ⇒ 平台 HTTP 客户端拦掉所有请求（流量恒 0、引擎全 0）。
        """
        from vulnclaw.runners.scan_runner import scope_preflight

        scope = ['www.pornbox.com', 'www.ddfcash.com']
        assert scope_preflight('https://www.pornbox.com/', scope) is None, "in-scope 目标不该被拦"
        err = scope_preflight('https://pornbox.com/', scope)
        assert err and 'E5 启动自检' in err, "裸域目标必须被自检拦下"
        assert 'www.pornbox.com' in err, "错误信息要给出 allowed_scope 便于对照"

    def test_scope_preflight_exempts_local_targets(self):
        """靶场/内网目标豁免（local_lab 用），不受 scope 约束。"""
        from vulnclaw.runners.scan_runner import scope_preflight

        scope = ['www.pornbox.com']
        for local in ('http://127.0.0.1:8090', 'http://localhost:8092', 'http://192.168.1.10/'):
            assert scope_preflight(local, scope) is None, f"本地目标不该被拦: {local}"

    def test_tool_targets_are_scope_filtered(self, monkeypatch):
        """外部工具（katana/rad/备用爬虫）的目标必须按 allowed_scope 过滤。

        动机：工具不经过 E5 客户端，官方 scope 无通配符时爬子域=越界（真扫实测发生过）。
        未来要放开子域：把 ALLOWED_SCOPE 写成 apex 或 `*.X`，平台与工具同一口径。
        """
        from vulnclaw.config.settings import settings
        from vulnclaw.modules.recon import _scope_filter_urls

        monkeypatch.setattr(settings, 'allowed_scope', 'www.pornbox.com', raising=False)
        urls = ['https://www.pornbox.com/', 'https://cdn.pornbox.com/x.js', 'https://evil.com/']
        kept = _scope_filter_urls(urls)
        assert kept == ['https://www.pornbox.com/'], kept

        # 放开子域只需改一处：apex 或通配写法
        monkeypatch.setattr(settings, 'allowed_scope', 'pornbox.com', raising=False)
        assert len(_scope_filter_urls(urls)) == 2, "apex 规则应覆盖 apex + 全部子域"

        # 未配置 scope ⇒ 零行为变化
        monkeypatch.setattr(settings, 'allowed_scope', '', raising=False)
        assert _scope_filter_urls(urls) == urls

    def test_scope_preflight_noop_without_scope(self):
        """未配置 scope（默认）⇒ 放行，行为零变化。"""
        from vulnclaw.runners.scan_runner import scope_preflight

        assert scope_preflight('https://anything.example/', []) is None

    @pytest.mark.asyncio
    async def test_heartbeat_emits_progress_line(self, caplog):
        """收尾期（按设计无目标请求）必须能看见心跳，否则会被误判为卡死。"""
        import asyncio
        import logging

        from vulnclaw.scan_main import _progress_heartbeat

        stop = asyncio.Event()
        caplog.set_level(logging.INFO)
        task = asyncio.create_task(_progress_heartbeat(stop, interval=0.05))
        await asyncio.sleep(0.25)
        stop.set()
        task.cancel()
        assert any("心跳" in r.getMessage() for r in caplog.records), "收尾期必须能看到进度心跳"

    def test_orchestrator_cleans_url_on_ingest(self):
        """单点收口真的生效（不依赖逐引擎改造）。"""
        from types import SimpleNamespace

        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator as Orchestrator

        fake = SimpleNamespace(
            _finding_keys=set(), findings=[], _seen_ut=set(),
            _confirmed_params=set(), _confirmed_categories={},
            _bandit=None, _checkpoint=None,
            _classify_finding_verdict=lambda f: "suspicious",
            _enrich_finding=lambda f: None,
            # 2026-09-21：`_add_finding` 现在会打一次命中漏斗计数（`_funnel_bump("published")`），
            # 替身必须满足该契约，否则报 AttributeError（存量红测，与端点池修复无关）。
            _funnel_bump=lambda *a, **k: None,
            # 2026-10-18（第 3 阶段）：`_add_finding` 在**新增分支**里还会触发事件驱动能力图
            # （`_trigger_capabilities_for_finding`）。本组用例只关心 URL 清洗 / 证据判重，
            # 不关心唤醒，故按上面的同款契约用 no-op 占位（否则 AttributeError 掩盖真实断言）。
            _trigger_capabilities_for_finding=lambda f: None,
        )
        # 用真实的清洗实现（只替身掉无关的副作用）
        fake._restore_finding_url = lambda f: Orchestrator._restore_finding_url(fake, f)
        f = {"url": "https://t.example/?login_email=*?login_email=*",
             "parameter": "login_email", "payload": "*", "type": "LDAP注入(通配符-全部匹配)"}
        Orchestrator._add_finding(fake, f)
        assert f["url"] == "https://t.example/", f
        assert fake.findings and fake.findings[0]["url"] == "https://t.example/"

    def test_identical_evidence_is_deduplicated(self):
        """同 url + 同类型 + 证据完全相同 ⇒ 合并为一条（只累加计数）。

        实战：静态特征型 DOM XSS 被 8 个字典参数各报一条（18 条实为 1 条），
        一轮 45 条 finding 只有 27 个唯一 (type,param) ⇒ 约 40% 是重复条目。
        """
        from types import SimpleNamespace

        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator as Orchestrator

        fake = SimpleNamespace(
            _finding_keys=set(), findings=[], _seen_ut=set(),
            _confirmed_params=set(), _confirmed_categories={},
            _bandit=None, _checkpoint=None,
            _classify_finding_verdict=lambda f: "suspicious",
            _enrich_finding=lambda f: None,
            _funnel_bump=lambda *a, **k: None,
            # 2026-10-18（第 3 阶段）：同上，事件驱动能力图的唤醒钩子用 no-op 占位。
            _trigger_capabilities_for_finding=lambda f: None,
        )
        fake._restore_finding_url = lambda f: Orchestrator._restore_finding_url(fake, f)
        base = {"url": "https://t.example/page", "type": "XSS-DOM型",
                "method": "GET", "evidence": "same static feature"}
        Orchestrator._add_finding(fake, dict(base, parameter="email"))
        Orchestrator._add_finding(fake, dict(base, parameter="price"))
        Orchestrator._add_finding(fake, dict(base, parameter="username"))
        assert len(fake.findings) == 1, fake.findings
        assert fake.findings[0]["dup_count"] == 3, fake.findings[0]
        assert set(fake.findings[0]["dup_params"]) == {"price", "username"}

        # 证据不同（且参数不同）⇒ 不合并（防误杀真 finding）
        Orchestrator._add_finding(fake, dict(base, parameter="phone",
                                             evidence="different evidence"))
        assert len(fake.findings) == 2, fake.findings
        assert fake.findings[1]["parameter"] == "phone"


# ==================================================================
# E：引擎家族壳（2026-09-30 纯搬运式拆分）公开 API 冻结守卫
# ==================================================================
class TestEngineShellApiFrozen:
    """web/input/net/auth 四个引擎壳的公开 API 拆分后必须与拆分前一致。

    事故背景（为什么必须钉）：2026-09-30 把四个大模块按漏洞家族拆成新模块
    （web_injection/web_xss/web_file/web_engines_shared、input_content/business/
    header/injection、net_tls_dns/ssrf/graphql、auth_token/idor/credential/
    auth_engines_shared），原文件降级为 **re-export 兼容壳**。

    拆分是**纯搬运** ⇒ 壳的公开 API 必须一字不差。漏搬一个名字的后果是
    `from vulnclaw.engines.<壳> import X` 立刻 ImportError；而这类洞在
    "测试全绿" 下也能潜伏 —— 既有测试只会 import 它自己用到的那些名字，
    8 处 src 侧显式 import 之外的引用点（scripts/、fixtures YAML 的 `module:` 字段）
    不会被任何用例覆盖。

    快照来源（2026-10-01 核验）：`git show HEAD:src/vulnclaw/engines/<壳>.py`
    取拆分前原文 → AST 提取「顶层类名 + 非下划线顶层 函数/赋值/导入绑定」→ 与当前壳
    `dir()` 做**双向差集**。核验结论：4 个壳「少了什么」均为 0；`__all__` 仅 net_engines
    **新增** `DnsRebindingEngine`（拆分前它与 `dns` 同在顶层 try 内、未进旧 `__all__`
    ⇒ 属兼容增强、不破坏既有 import），故按现状冻结。

    钉三件事：
      1. `__all__` 集合 == 拆分前快照（少一个/多一个都要显式说明并更新本表）；
      2. `__all__` 里每个名字都真的能从壳上取到（防"声明了但没 re-export"）；
      3. 外部打桩/外部引用用到的共享常量与兼容再导出名在**壳**上可取
         （tests/ 会按 `<壳>.<name>` 打桩，scripts/ 会按属性读）。
    """

    # 拆分前 `__all__` 的冻结快照（net_engines 含拆分时新增的 DnsRebindingEngine）
    _FROZEN_ALL = {
        "web_engines": [
            "CMDIEngine", "LFIEngine", "NoSQLEngine", "RFIEngine",
            "SQLiEngine", "SSTIEngine", "XSSEngine",
        ],
        "input_engines": [
            "BusinessLogicEngine", "CORSEngine", "CRLFEngine", "ELInjectionEngine",
            "FileUploadEngine", "HPPEngine", "InfoLeakEngine", "LDAPEngine",
        ],
        "net_engines": [
            "DnsRebindingEngine", "DnsSecurityEngine", "GraphQLEngine",
            "SSRFEngine", "TlsSecurityEngine", "XXEEngine",
        ],
        "auth_engines": [
            "IDOREngine", "JWTEngine", "OAuthEngine", "PasswordResetEngine",
            "SessionEngine", "WeakCredentialEngine",
        ],
    }

    # 壳 -> {共享常量: 定义它的实现模块}（外部按 `<壳>.<常量>` 打桩，见下方注释）
    _SHARED_CONSTS = {
        # test_engine_adversarial / test_mutation_fuzzing 等按壳打桩 WAF/不稳定阈值
        "web_engines": {
            "_WAF_BLOCK_BAIL": "web_engines_shared",
            "_FINGERPRINT_UNHELPFUL_BAIL": "web_injection_engines",
            "_UNSTABLE_BAIL": "web_injection_engines",
        },
        "input_engines": {},
        # tests/test_engines_offline_oracle.py 会 patch auth 壳上的该函数
        "auth_engines": {"_is_catch_all_safe": "auth_engines_shared"},
        "net_engines": {},
    }

    # 壳 -> 必须保持可达的**非 `__all__`** 兼容名（有真实外部引用点，逐条注明出处）
    _COMPAT_EXPORTS = {
        "web_engines": (
            "_parse_response",          # 外部按壳路径取用（原文件 import 头再导出）
            "settings",                 # tests/test_ai_plan_and_dom.py 打桩 settings.xss_dom_static_scan
        ),
        "input_engines": (
            "audit_suppressed",         # 原 import 头再导出（引擎内审计抑制计数）
            "_build_cloud_metadata",    # 云元数据构造器（原模块级函数）
        ),
        "net_engines": (
            "dns",                      # tests/test_engines_offline_oracle.py: net_mod.dns.resolver 打桩
            "DNS_AVAILABLE",            # dns 可用性旗标（顶层 try 的产物）
            "async_get",                # tests/test_benchmark_eval.py 断言 net_engines.async_get 身份
        ),
        "auth_engines": (
            "settings",                 # 原 import 头再导出
        ),
    }

    @staticmethod
    def _shell(name):
        import importlib
        return importlib.import_module("vulnclaw.engines." + name)

    def test_shell_all_matches_frozen_snapshot(self):
        """壳 `__all__` 集合必须等于拆分前快照（防"搬家时漏搬/多搬"）。"""
        problems = []
        for shell_name, expected in sorted(self._FROZEN_ALL.items()):
            actual = list(getattr(self._shell(shell_name), "__all__", []) or [])
            if sorted(actual) != sorted(expected):
                lost = sorted(set(expected) - set(actual))
                added = sorted(set(actual) - set(expected))
                problems.append(
                    "vulnclaw.engines.%s: missing=%s added=%s" % (shell_name, lost, added))
        assert not problems, (
            "引擎壳公开 API 与拆分前快照不一致（拆分是纯搬运，壳 API 必须冻结；"
            "确属有意变更请同步更新 _FROZEN_ALL 并注明理由）: " + "; ".join(problems))

    def test_every_all_name_is_gettable_from_shell(self):
        """`__all__` 里每个名字都必须真的能从壳上取到（否则 `from ... import X` 必炸）。"""
        problems = []
        for shell_name in sorted(self._FROZEN_ALL):
            mod = self._shell(shell_name)
            problems += [
                "vulnclaw.engines.%s.%s" % (shell_name, n)
                for n in (getattr(mod, "__all__", []) or [])
                if not hasattr(mod, n)
            ]
        assert not problems, (
            "壳 `__all__` 里的名字取不到（re-export 漏了 / 底层导入失败）: "
            + ", ".join(problems))

    def test_shared_constants_reachable_from_shell_and_impl(self):
        """共享常量在**壳**（打桩路径）与**实现模块**（真身）上都必须存在。"""
        problems = []
        for shell_name, consts in sorted(self._SHARED_CONSTS.items()):
            shell = self._shell(shell_name)
            for const, impl_mod in sorted(consts.items()):
                if not hasattr(shell, const):
                    problems.append(
                        "vulnclaw.engines.%s.%s 缺失（外部按壳路径打桩会 AttributeError）"
                        % (shell_name, const))
                if not hasattr(self._shell(impl_mod), const):
                    problems.append(
                        "vulnclaw.engines.%s.%s 缺失（常量真身没了）" % (impl_mod, const))
        assert not problems, "共享常量缺失: " + ", ".join(problems)

    def test_compat_reexports_still_reachable(self):
        """非 `__all__` 的兼容再导出名（外部打桩/属性读取的真实引用点）不得消失。"""
        problems = []
        for shell_name, names in sorted(self._COMPAT_EXPORTS.items()):
            shell = self._shell(shell_name)
            problems += [
                "vulnclaw.engines.%s.%s" % (shell_name, n)
                for n in names if not hasattr(shell, n)
            ]
        assert not problems, (
            "壳上的兼容再导出名消失（外部打桩/引用点会 AttributeError）: "
            + ", ".join(problems))


# ==================================================================
# N1：asyncio「裸创建任务」守卫（2026-10-04，全仓 asyncio 正确性审计）
# ==================================================================
class TestNoBareAsyncioTaskCreation:
    """禁止**裸**创建 asyncio 任务：返回值既不赋值、也不登记进任何集合。

    两处 fire-and-forget 都是裸调用（2026-10-04 全仓 asyncio 审计）：
      · `dashboard/server.py` 的 `asyncio.create_task(_run())`（启动后台扫描）
      · `core/target_anti_scan_baseline.py` 的 `asyncio.ensure_future(session.close())`

    ⚠️ **真实代价不是"任务被 GC 回收"**（此前注释写错，已由实测纠正）：CPython 的
    event loop 在 `_ready` 队列里对**未完成** Task 持**强**引用，`gc.collect()` 反复施压
    下裸调用照样跑完；CPython 文档里"Save a reference to the result of this function,
    to avoid a task disappearing mid-execution"是**防御性建议**，不是对当前行为的描述。
    留着错误依据会让后人以为"CPython 行为与此不同"而做无谓加固。
    实际代价是两项：
      (a) **异常无人 retrieve** —— 只会在 Task 被回收时由 asyncio 打一句
          "Task exception was never retrieved"，且**异常就此丢失**，无人能处理。
          （`dashboard` 那个尤其要注意：`_run` 里的 `except Exception` 捕不到
          `CancelledError`/BaseException，`finally` 的 `close_shared_session()` 自身抛出
          也会逃出 —— 正是"覆盖错觉"。）
      (b) **无法取消 / 无法等待** —— 没有 handle 就没有 `task.cancel()`。

    口径刻意极窄、只为**零误报**：只抓 `ast.Expr`（纯表达式语句）形态的
    `asyncio.create_task(...)` / `asyncio.ensure_future(...)`。该形态与「结果被赋给
    变量 / 存进 self. 集合 / 传给 add_done_callback」在语法上完全互斥，因此不会误伤
    任何正确写法；反之若扩到「结果没被 await」就会误伤 `create_task` 后紧跟
    `await task` 等正常模式。`asyncio.gather(...)` 返回的是 Future（调用者 await 它、
    内部 Task 由 gather 自己持引用），故不在本口径内。
    ⚠️ **实测确认的盲区**：本守卫抓不到「先赋值再丢弃」（`x = create_task(...)` 后
    `del x`）—— 那是为换取零误报而**刻意接受**的边界，不是遗漏。

    已知未覆盖（另行跟踪，勿当本守卫已覆盖）：`loop.create_task(...)` 形式的裸调用
    目前有两处（`core/utils.py` 的 429 实时降速 / AIMD 回升），本轮**故意不改**。
    理由是**收益低于成本**，不是"改不了"：两处都已在同一函数内同步写好
    `_global_rate_limit.rate`（真正生效的那个字段），底层 `_impl.set_qps` 的同步
    会在**下一次 429 事件**时自动补上 ⇒ 属可自愈的短暂不一致。
    （该文件被 25+ 处行号交叉引用锁定、增删行代价高，是次要因素；
    **不要把理由写成"行号锁定所以无解"** —— 等行数替换并不需要分号，把注释压几行
    就能腾出行数；那样写会让后人误以为无解而永久放弃。）
    """

    _FACTORIES = ("create_task", "ensure_future")

    @staticmethod
    def _bare_task_sites():
        """返回 src/ 下所有「裸创建任务」的位置（相对路径:行号），已排序。"""
        import ast
        from pathlib import Path

        root = Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
        hits = []
        for path in sorted(root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                # 只认 Expr：调用结果被直接丢弃的纯语句形态
                if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
                    continue
                func = node.value.func
                if not isinstance(func, ast.Attribute):
                    continue
                # 必须是 `asyncio.create_task` / `asyncio.ensure_future`（限定调用），
                # 避免把自定义的 loop.create_task 混进来（见类 docstring 的未覆盖声明）
                owner = func.value
                owner_name = owner.id if isinstance(owner, ast.Name) else getattr(owner, "attr", "")
                if owner_name == "asyncio" and func.attr in TestNoBareAsyncioTaskCreation._FACTORIES:
                    rel = path.relative_to(root).as_posix()
                    hits.append(f"{rel}:{node.lineno}")
        return sorted(hits)

    def test_no_bare_task_creation_in_src(self):
        hits = self._bare_task_sites()
        assert hits == [], (
            "以下位置裸创建 asyncio 任务，返回值无人持有 ⇒ 异常无人 retrieve、且无法取消:\n  "
            + "\n  ".join(hits)
            + "\n修法：先赋给局部变量，再存进 self./模块级集合，"
              "并 add_done_callback(collection.discard) 保证完成即移除、并发多轮也不互相覆盖。"
        )

# ==================================================================
# 2026-10-16：full 档（全量引擎 + 保守预算）守卫 —— agent 代号 J
# 语义：engines=() 空元组 = 调度侧展开全部已加载引擎
#      （orchestrator._apply_scan_profile 的 if prof.engines: 分支对空元组不裁剪）。
# 刻意不用显式清单：6 个零档位引擎（deep_chimera 等）engine_priority()==0，
# 显式列出会打红 test_engine_priority_registration 的「档位引擎必须 >0 优先级」守卫，
# 且样本型引擎按既有约定不得出现在任何档位 engines 里。
# ==================================================================
import logging  # noqa: E402 - 文件内既有风格：中部 import 带 noqa


def _full_profile_guard_registry():
    from vulnclaw.engines import ENGINE_REGISTRY

    return ENGINE_REGISTRY


class TestFullProfileGuard:
    """full 档存在性 / 全量展开语义 / 非默认 / 既有档位逐字不变。"""

    def test_full_profile_exists_and_expands_to_all_engines(self):
        """(a) PROFILES["full"] 存在，且空元组语义下引擎全集 == ENGINE_REGISTRY。"""
        from vulnclaw.core.scan_profiles import PROFILES

        assert "full" in PROFILES, f"full 档不存在；实际={sorted(PROFILES)}"
        prof = PROFILES["full"]
        assert prof.engines == (), (
            f"full 档 engines 必须是空元组（= 调度侧展开全部），实际={prof.engines!r}"
        )
        registry = _full_profile_guard_registry()
        # 模拟调度侧展开：orchestrator 按 name∈want 过滤 self.engines，
        # 空元组 ⇒ 不进入该分支 ⇒ 保留全部。等价断言：registry 全集 == 按空集过滤后全集。
        want = set(prof.engines)
        keep = [n for n in registry if (not want or n in want)]
        assert set(keep) == set(registry), "空元组展开语义被破坏"
        assert len(registry) == 105, (
            f"ENGINE_REGISTRY 应为 105 个（2026-12-14 R16 快照：+ua_gate UA 门禁差异引擎），实际 {len(registry)}；"
            "若引擎新增，请同步更新本断言与 full 档 description"
        )

    def test_formerly_unprofiled_engines_now_covered_by_full(self):
        """(b) 6 个此前零档位引擎经 full 档（空元组=全量）全部可达。"""
        from vulnclaw.engines import ENGINE_REGISTRY

        missing = [
            n for n in (
                "deep_chimera", "graphql_introspection", "iac_misconfig",
                "mobile_static", "re_static", "symbolic_logic",
            )
            if n not in ENGINE_REGISTRY
        ]
        assert not missing, f"这些引擎不在 ENGINE_REGISTRY：{missing}"
        # full 档 engines=() ⇒ 调度侧不裁剪 ⇒ registry 全集可达（含这 6 个）。

    def test_full_is_not_default_profile_anywhere(self):
        """(c) full 不是任何**档位**默认值（AST 扫 profile 相关键字/赋值点）。

        判据收窄：只盯名字含 profile 的赋值目标 / keyword，
        排除 --report-detail 轴（report_detail 的 default="full" 是合法值，
        与档位轴同名不同物——与 SCAN_PROFILE 轴混淆同族的既有教训）。
        """
        import ast as _ast
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        offenders = []
        for rel in (
            "src/vulnclaw/config/settings.py",
            "src/vulnclaw/cli.py",
            "src/vulnclaw/scan_main.py",
            "src/vulnclaw/runners/scan_runner.py",
        ):
            src = (root / rel).read_text(encoding="utf-8")
            tree = _ast.parse(src)
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Assign):
                    is_profile_target = any(
                        isinstance(t, _ast.Name) and "profile" in t.id.lower()
                        for t in node.targets
                    ) or any(
                        isinstance(t, _ast.Attribute) and "profile" in t.attr.lower()
                        for t in node.targets
                    )
                    if is_profile_target and any(
                        isinstance(c, _ast.Constant) and c.value == "full"
                        for c in _ast.walk(node.value)
                    ):
                        offenders.append(f"{rel}:{node.lineno}")
                elif isinstance(node, _ast.keyword):
                    if ("profile" in (node.arg or "").lower()
                            and isinstance(node.value, _ast.Constant)
                            and node.value.value == "full"):
                        offenders.append(f"{rel}:{node.lineno} (keyword {node.arg})")
        assert not offenders, (
            f"这些赋值点把 full 当**档位**默认值：{offenders}"
        )

    def test_existing_profiles_engines_unchanged(self):
        """(d) 既有档位的 .engines 与改动前逐字相同。

        * standard/deep/budget 三档**共享同一常量** _GENERIC_ENGINES：
          断言三者引用同一 tuple 对象（identity）⇒ 任何一档被改都破坏同源性。
        * 显式档位用 2026-10-16 改动前快照（集合相等）钉住。
        * 档位总数钉在 11，防"顺手删档"。
          2026-10-27：Burp 集成整体移除后 `burp-led` 档随之删除（原 12 → 11）。
        """
        from vulnclaw.core import scan_profiles as _sp

        PROFILES = _sp.PROFILES
        assert len(PROFILES) == 11, (
            f"档位总数应为 11（Burp 移除后 burp-led 档已删除），实际 {len(PROFILES)}：{sorted(PROFILES)}"
        )
        # 三档共享同一常量对象（identity，不是值相等）
        assert PROFILES["standard"].engines is _sp._GENERIC_ENGINES, (
            "standard.engines 不再引用 _GENERIC_ENGINES 常量"
        )
        assert PROFILES["deep"].engines is _sp._GENERIC_ENGINES, (
            "deep.engines 不再引用 _GENERIC_ENGINES 常量"
        )
        assert PROFILES["budget"].engines is _sp._GENERIC_ENGINES, (
            "budget.engines 不再引用 _GENERIC_ENGINES 常量"
        )
        # len 钉在 90（2026-11-16 q3 fix-2 快照）。此前是 89（deep_chimera 收编后）：
        # 2026-11-16 q3 fix-2: cross_subdomain 补进 PRIORITY_P1 —— L2 producer
        # （子域任务路径）已产出其 evidence bundle，执行器窄透传已接线 ⇒
        # standard/deep/budget 的 _GENERIC_ENGINES 必须包含它，否则档位白名单
        # 会把它裁掉（同 deep_chimera 的结构性覆盖洞家族）⇒ 89 → 90。
        # 再此前是 88（2026-10-20 去重后快照）：P0/P1 曾同时登记 nosql /
        # open_redirect / struts2_ognl（10-19 提级时 P1 旧行未删），
        # _GENERIC_ENGINES 里因此有 3 条重复项，91 项只有 88 个唯一引擎。
        # 2026-11-17: 90 -> 91 (form_post_probe) -> 92 (form_stored_xss); both
        # POST-chain engines are registered in PRIORITY_P1 and covered here.
        assert len(_sp._GENERIC_ENGINES) == 96, (
            f"_GENERIC_ENGINES 应为 96（2026-12-11 R10 快照：+redis_unauth +Session-A 三引擎 P1 补注册），实际 {len(_sp._GENERIC_ENGINES)}"
        )
        _SNAPSHOT = {
            # fast 档 2026-10-20 扩表：P0 13 项 + FAST_COVERAGE_ENGINES 7 项 = 20 项；
            # 2026-10-30 再扩 8 项（poc_meta_lab 归因表第③层）= 28 项；
            # 2026-10-30 晚再扩 1 项 weak_credential（hard_lab 8091 归因：
            # /admin/default 弱口令在 fast 档结构性检不出，弱口令引擎原只登记 P1）。
            # 定因：GT 72 端点里 44 个（61%）在 fast 档无任何 P0 引擎覆盖 ⇒ 结构性
            # 不可能检出（上限 28/72=38.9%）。补齐 dependency_manifest / js_library_cve /
            # business_logic / business_probe / xxe / ldap / cors 七个 P1 引擎，
            # 不动 PRIORITY_P0（engine_priority 被 apply_budget 按序消费，且
            # tests/test_cost_model.py::test_priority_mapping 钉死 xxe==1）。
            # 预算/墙钟/并发一字未改，见 tests/test_fast_profile_coverage.py。
            "fast": {"sqli", "xss", "cmdi", "lfi", "ssrf", "ssti",
                     "deserialization", "idor", "jwt", "file_upload",
                     "nosql", "open_redirect", "struts2_ognl",
                     "xxe", "ldap", "cors", "js_library_cve",
                     "dependency_manifest", "business_logic", "business_probe",
                     # 2026-10-30：poc_meta_lab(8791) 归因表第③层扩容（8 族 P1 引擎，
                     # el/xpath/host/log4shell/graphql/dotnet_deser/rfi/ssi）。
                     "el_injection", "xpath_injection", "host_header", "log4shell", 
                     "graphql", "dotnet_deserialization", "rfi", "ssi_injection",
                     # 2026-10-30：hard_lab(8091) /admin/default 归因扩容 +
                     # 本地靶场(8090) 归因扩容（shiro_rememberme/source_code_leak/
                     # spring_actuator），均只在 PRIORITY_P1、纯调度侧结构性漏报。
                     "weak_credential", "shiro_rememberme",
                     "source_code_leak", "spring_actuator",
                     # 2026-11-17：POST 表单链两引擎进 fast 覆盖集（GT 实弹：
                     # 存储型 XSS 与登录认证绕过都只在 POST 面，GET 链结构性够不着）。
                     "form_post_probe", "form_stored_xss",
                     # 2026-12-07 快照锚更新（选项 A，Round36）：34 -> 80。
                     # 归因：commit 1f67417 起的 fast 档扩表 waves 1-4 单向补齐
                     # （prototype_pollution/info_leak/sequence_chain/api_version 等
                     # 46 项，GT 归因扩表），MISSING=0 无删减，守卫本意=防删防改，
                     # 快照锚到当前 80 项继续履行防删防改语义。
                     "ad_enum", "api_security", "api_version", "api_version_diff", "auth_enumeration", "backup_file_leak", "cache_poison", "crlf",
                     "cross_subdomain", "csrf", "css_exfiltration", "deep_chimera", "dns_rebinding", "dns_security", "dom_clobbering", "exposure_fingerprint",
                     "fastjson_deserialization", "hpp", "http2_ws", "idor_dual_session", "info_leak", "jsonp_hijacking", "llm_agent_injection", "llm_injection",
                     "mass_assignment", "mobile_api", "oauth", "password_reset", "phishing_domain", "prometheus_metrics", "prototype_pollution", "race_condition",
                     "rate_limit", "request_smuggling", "security_headers", "sequence_chain", "session", "state_chain", "stored_tracker", "subdomain_takeover",
                     "swagger_api_doc", "tls_security", "verb_tampering", "view_state", "web_cache_deception", "websocket_security",
                     "redis_unauth",
                     # 2026-12-11: schema_fuzz / second_order_injection / stored_param_chain
                     # (Session-A engines present in FAST_COVERAGE_ENGINES since 2026-12-09;
                     # snapshot anchor now catches up to the real profile, 81 -> 84).
                     "schema_fuzz", "second_order_injection", "stored_param_chain"},
            "low-noise": {"sqli", "cmdi", "lfi", "ssrf", "deserialization",
                          "jwt", "xxe", "log4shell"},
            "oob": {"ssrf", "xxe", "log4shell", "fastjson_deserialization"},
            "api": {"api_security", "api_version", "api_version_diff", "graphql",
                    "mass_assignment", "mobile_api", "idor", "idor_dual_session",
                    "jwt", "oauth", "rate_limit", "cors"},
            "ad-assessment": {"ad_enum"},
            "ot-readonly": {"ot_probe"},
            "fuzz-optin": {"protocol_fuzz"},
        }
        for name, expected in _SNAPSHOT.items():
            assert set(PROFILES[name].engines) == expected, (
                f"档位 {name} 的 engines 集合与 2026-10-16 前快照不一致："
                f"实际={sorted(PROFILES[name].engines)}"
            )
    def test_full_budget_semantics(self):
        """full 档预算语义：timeout=0 / budget=0 / concurrency=standard / detail=full / ceiling None。"""
        from vulnclaw.core.scan_profiles import PROFILES

        full, std = PROFILES["full"], PROFILES["standard"]
        assert full.scan_timeout_s == 0
        assert full.budget_requests == 0
        assert full.concurrency == std.concurrency
        assert full.report_detail == "full"
        assert full.recon_budget_ceiling_s is None
        assert full.effective_recon_ceiling_s() is None

    def test_get_profile_full_emits_warning_and_never_raises(self):
        """档位选择守卫：get_profile('full') 打 WARNING 且异常路径不因新档位而坏。"""
        from vulnclaw.core.scan_profiles import get_profile

        logger_name = "vulnclaw.core.scan_profiles"
        records = []
        handler = logging.Handler()
        handler.emit = lambda rec: records.append(rec)
        lg = logging.getLogger(logger_name)
        old_level, old_prop = lg.level, lg.propagate
        lg.setLevel(logging.DEBUG)
        lg.addHandler(handler)
        try:
            p = get_profile("full")
            assert p.name == "full"
            assert any(r.levelno == logging.WARNING and "full" in r.getMessage()
                       for r in records), f"未打 WARNING：{[r.getMessage() for r in records]}"
            # 异常路径：未登记名仍 fail-closed
            import pytest
            with pytest.raises(ValueError):
                get_profile("no_such_profile_xyz")
            # 其它档位不受守卫影响
            assert get_profile("standard").name == "standard"
        finally:
            lg.removeHandler(handler)
            lg.setLevel(old_level)
            lg.propagate = old_prop


# ==================================================================
# C2.2 接线守卫（2026-10-16）：PrivEscPlanner 接进 _exploit_rce RCE 确认链路
# ==================================================================
class TestPrivEscOnRceWiring:
    """RCE 确认后自动提权面枚举（只枚举不 execute）的三条守卫。

    全部离线：ShellChannel.execute_command 打桩，不发任何真实请求。
    变异验证：删掉 exploit_chain.py 接线块 ⇒ (a)(c) 变红 ⇒ 改回。
    """

    FINDING = {
        "url": "http://lab/cmd.jsp",
        "parameter": "cmd",
        "type": "command_injection",
        "severity": "High",  # 非 Critical：跳过 Metasploit 分支
    }

    @staticmethod
    def _fake_shell():
        """execute_command 打桩：任何命令都回显 docker 组特征（命中提权向量）。"""
        from unittest.mock import AsyncMock

        from vulnclaw.deepsec.shell_channel import ShellChannel

        mock = AsyncMock(
            side_effect=lambda cmd, ctx=None: "uid=1000(www) groups=docker"
        )
        return ShellChannel, mock

    @pytest.mark.asyncio
    async def test_rce_confirmed_includes_priv_esc_plan(self, monkeypatch):
        """(a) dangerous + RCE 确认 + priv_esc_on_rce=True ⇒ 返回 dict 含 priv_esc_plan。"""
        from vulnclaw.config.settings import settings
        from unittest.mock import patch

        from vulnclaw.deepsec.exploit_chain import ExploitChain

        ShellChannel, mock = self._fake_shell()
        monkeypatch.setattr(settings, "priv_esc_on_rce", True, raising=False)
        chain = ExploitChain(target="http://lab/", session=None, dangerous=True)
        with patch.object(ShellChannel, "execute_command", new=mock):
            result = await chain._exploit_rce(self.FINDING)
        assert result["rce_confirmed"] is True
        assert "priv_esc_plan" in result, "RCE 确认后必须产出提权面计划（接线缺失?）"
        plan = result["priv_esc_plan"]
        assert isinstance(plan, list) and plan, "plan() 返回的 step 序列不能为空"
        # 只枚举不 execute：attempt 步必须停在 pending_approval，绝不能出现 done
        attempts = [s for s in plan if s.get("kind") == "attempt"]
        assert attempts, "枚举输出未命中任何提权向量（打桩回显应命中 docker 组）"
        assert all(s.get("status") == "pending_approval" for s in attempts), \
            "接线只允许枚举：attempt 步不得被 execute()"

    @pytest.mark.asyncio
    async def test_priv_esc_disabled_omits_plan(self, monkeypatch):
        """(b) priv_esc_on_rce=False ⇒ 返回 dict 不含 priv_esc_plan（开关生效）。"""
        from unittest.mock import patch

        from vulnclaw.config.settings import settings
        from vulnclaw.deepsec.exploit_chain import ExploitChain

        ShellChannel, mock = self._fake_shell()
        monkeypatch.setattr(settings, "priv_esc_on_rce", False, raising=False)
        chain = ExploitChain(target="http://lab/", session=None, dangerous=True)
        with patch.object(ShellChannel, "execute_command", new=mock):
            result = await chain._exploit_rce(self.FINDING)
        assert result["rce_confirmed"] is True
        assert "priv_esc_plan" not in result

    @pytest.mark.asyncio
    async def test_priv_esc_exception_never_breaks_rce_result(self, monkeypatch):
        """(c) PrivEscPlanner.enumerate 抛异常 ⇒ 主结果不受影响、无 priv_esc_plan。"""
        from vulnclaw.config.settings import settings
        from unittest.mock import patch

        from vulnclaw.deepsec import priv_esc_planner as pep
        from vulnclaw.deepsec.exploit_chain import ExploitChain

        class _BoomPlanner:
            def __init__(self, **kwargs):
                pass

            async def enumerate(self, *a, **k):
                raise RuntimeError("planner boom")

            def plan(self):
                return []

        ShellChannel, mock = self._fake_shell()
        monkeypatch.setattr(settings, "priv_esc_on_rce", True, raising=False)
        monkeypatch.setattr(pep, "PrivEscPlanner", _BoomPlanner)
        chain = ExploitChain(target="http://lab/", session=None, dangerous=True)
        with patch.object(ShellChannel, "execute_command", new=mock):
            result = await chain._exploit_rce(self.FINDING)
        assert result["rce_confirmed"] is True, "提权枚举异常不得影响 RCE 确认主结果"
        assert result["commands_confirmed"] == 4
        assert "priv_esc_plan" not in result


# ==================================================================
# C3 降档守卫（2026-10-16）：AI 成本熔断从"全关"改"降档"的三条守卫
# ==================================================================
class TestAiCostBreakerDegrade:
    """成本熔断降档路径（AI_COST_DEGRADE_MODELS）。

    用 SimpleNamespace 桩 orchestrator（_maybe_trip_cost_breaker 只读
    _ai_cost_usd / _get_model_pool / _cost_degrade_applied 三个属性），
    真调 V100Orchestrator 的未绑定方法，零请求零引擎加载。
    变异验证：删掉 orchestrator.py 降档分支 ⇒ (2) 变红 ⇒ 改回。
    """

    @staticmethod
    def _fake_orch(cost, pool, degraded=False):
        from types import SimpleNamespace

        return SimpleNamespace(
            _ai_cost_usd=lambda: cost,
            _get_model_pool=lambda: list(pool),
            _cost_degrade_applied=degraded,
        )

    def test_no_degrade_pool_keeps_legacy_behavior(self, monkeypatch):
        """(1) 未配置降档池（默认）⇒ 走旧路径：ai_mode=0 全关，池与预算不动。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

        monkeypatch.setattr(settings, "ai_cost_circuit_breaker", True, raising=False)
        monkeypatch.setattr(settings, "ai_cost_degrade_models", [], raising=False)
        monkeypatch.setattr(settings, "ai_cost_budget_usd", 0.5, raising=False)
        monkeypatch.setattr(settings, "ai_models", ["glm-x", "glm-y"], raising=False)
        monkeypatch.setattr(settings, "ai_mode", None, raising=False)
        fake = self._fake_orch(cost=1.0, pool=["glm-x", "glm-y"])
        V100Orchestrator._maybe_trip_cost_breaker(fake)
        assert settings.ai_mode == 0, "降档池为空必须走旧 ai_mode=0 全关路径"
        assert settings.ai_models == ["glm-x", "glm-y"], "旧路径不得改模型池"
        assert settings.ai_cost_budget_usd == 0.5, "旧路径不得放大预算"
        assert fake._cost_degrade_applied is False

    def test_degrade_pool_swaps_models_and_keeps_ai_alive(self, monkeypatch):
        """(2) 配置了降档池且当前模型不在池内 ⇒ 降档：换池+预算×3，ai_mode 不动。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

        monkeypatch.setattr(settings, "ai_cost_circuit_breaker", True, raising=False)
        monkeypatch.setattr(settings, "ai_cost_degrade_models", ["1"], raising=False)
        monkeypatch.setattr(settings, "ai_cost_budget_usd", 0.5, raising=False)
        monkeypatch.setattr(settings, "ai_models", ["glm-x", "glm-y"], raising=False)
        monkeypatch.setattr(settings, "ai_mode", None, raising=False)
        fake = self._fake_orch(cost=1.0, pool=["glm-x", "glm-y"])
        V100Orchestrator._maybe_trip_cost_breaker(fake)
        assert settings.ai_mode is None, "降档后 AI 层必须继续工作（ai_mode 不得置 0）"
        assert settings.ai_models == ["1"], "降档必须把模型池换成降档池"
        assert settings.ai_cost_budget_usd == 1.5, "降档后预算必须放大 3 倍"
        assert fake._cost_degrade_applied is True, "降档必须打幂等标志"

    def test_second_overshoot_after_degrade_shuts_ai_off(self, monkeypatch):
        """(3) 已在降档池上再次超预算 ⇒ 走旧 ai_mode=0 全关。"""
        from vulnclaw.config.settings import settings
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

        monkeypatch.setattr(settings, "ai_cost_circuit_breaker", True, raising=False)
        monkeypatch.setattr(settings, "ai_cost_degrade_models", ["1"], raising=False)
        monkeypatch.setattr(settings, "ai_cost_budget_usd", 1.5, raising=False)
        monkeypatch.setattr(settings, "ai_models", ["1"], raising=False)
        monkeypatch.setattr(settings, "ai_mode", None, raising=False)
        fake = self._fake_orch(cost=2.0, pool=["glm-4-flash"], degraded=True)
        V100Orchestrator._maybe_trip_cost_breaker(fake)
        assert settings.ai_mode == 0, "降档后再超预算必须全关（ai_mode=0）"
        assert settings.ai_models == ["1"], "全关路径不得再改池"

# ==================================================================
# 2026-10-16：handoff / review_manifest 文件路径接线守卫 —— agent 代号 I
# 接线点：phases_report._wire_handoff_into_report / _register_review_manifest_file
# （在 _generate_report 尾部、apply_lifecycle 之后、return 之前各一行调用）。
# 纪律：handoff 与清单路径登记都是纯增强项，任何失败只降级，绝不影响报告落盘。
# ==================================================================


class TestHandoffWiring:
    """handoff 接线行为守卫：(a) 开+非空⇒产出并挂键 (b) 开关关⇒不产出
    (c) _pending_review 空⇒不打空包 (d) write_handoff 异常⇒报告不受影响、无键。"""

    @staticmethod
    def _orch(pending, findings=None, clues=None, target="https://guard.example.com"):
        class _Ctx:
            review_clues = list(clues or [])

        class _Orch:
            pass

        o = _Orch()
        o.target = target
        o._pending_review = list(pending)
        o.findings = list(findings or [])
        o.context = _Ctx()
        return o

    @staticmethod
    def _pr_entry():
        from vulnclaw.core.pending_review import build_entry

        return build_entry(
            kind="finding", reason="low_confidence",
            finding={"type": "sqli", "url": "https://guard.example.com/a?x=1",
                     "severity": "High", "confidence": 0.4},
        )

    def _run(self, monkeypatch, tmp_path, orch, enabled=True):
        import pathlib

        from vulnclaw.ai.orchestration.phases import phases_report

        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.phases.phases_report.settings",
            type("S", (), {"handoff_enabled": enabled})(),
        )
        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.handoff.settings",
            type("S", (), {"handoff_enabled": enabled, "handoff_max_clues": 30})(),
        )
        # 锁定落盘目录到 tmp_path/reports（守住真实 reports 目录的干净）
        monkeypatch.setattr(
            "vulnclaw.config.PROJECT_CACHE_DIR", str(tmp_path), raising=False
        )
        report = {}
        phases_report._wire_handoff_into_report(orch, report)
        return report, pathlib.Path(str(tmp_path)) / "reports"

    def test_a_enabled_and_pending_produces_handoff_file(self, monkeypatch, tmp_path):
        """(a) 开关开 + _pending_review 非空 ⇒ report 含 handoff_file 且文件存在。"""
        import json as _json
        import pathlib

        # 注：write_handoff 的真实数据源是 findings(verdict) + context.review_clues
        # （handoff.py collect_handoff_items），_pending_review 只是接线触发条件；
        # 故这里给一条 verdict=suspicious 的 finding 保证包非空。
        orch = self._orch(pending=[self._pr_entry()],
                          findings=[{"type": "sqli", "url": "https://guard.example.com/a?x=1",
                                    "severity": "High", "verdict": "suspicious"}])
        report, rdir = self._run(monkeypatch, tmp_path, orch)
        assert report.get("handoff_file"), "handoff_file 键缺失（接线失效）"
        p = pathlib.Path(report["handoff_file"])
        assert p.is_file(), f"移交包文件不存在: {p}"
        assert p.parent == rdir, f"移交包必须落在 reports 目录（与 needs_review_* 同目录）: {p.parent}"
        doc = _json.loads(p.read_text(encoding="utf-8"))
        assert doc.get("items"), "移交包内容为空（与 _pending_review 非空矛盾）"
        assert doc.get("target") == "https://guard.example.com"

    def test_b_disabled_no_handoff(self, monkeypatch, tmp_path):
        """(b) 开关关 ⇒ 不产出（文件目录为空、无 handoff_file 键）。"""
        orch = self._orch(pending=[self._pr_entry()],
                          findings=[{"type": "sqli", "url": "https://guard.example.com/a?x=1",
                                    "severity": "High", "verdict": "suspicious"}])
        report, rdir = self._run(monkeypatch, tmp_path, orch, enabled=False)
        assert "handoff_file" not in report
        assert not rdir.exists() or not any(rdir.iterdir())

    def test_c_empty_pending_no_empty_pack(self, monkeypatch, tmp_path):
        """(c) _pending_review 为空 ⇒ 不打无意义的空包。"""
        # findings 里即便有 likely/suspicious（collect_handoff_items 的另一来源），
        # 触发条件也只看 _pending_review 非空 —— 与报告 pending_review 口径一致。
        orch = self._orch(pending=[], findings=[{"verdict": "likely", "severity": "High"}])
        report, rdir = self._run(monkeypatch, tmp_path, orch)
        assert "handoff_file" not in report
        assert not rdir.exists() or not any(rdir.iterdir())

    def test_d_write_handoff_failure_does_not_break_report(self, monkeypatch, tmp_path):
        """(d) write_handoff 抛异常 ⇒ 函数吞掉、报告 dict 无键（fail-open 纪律）。"""
        import vulnclaw.ai.orchestration.handoff as handoff_mod
        from vulnclaw.ai.orchestration.phases import phases_report

        orch = self._orch(pending=[self._pr_entry()],
                          findings=[{"type": "sqli", "url": "https://guard.example.com/a?x=1",
                                    "severity": "High", "verdict": "suspicious"}])

        def _boom(orch_, out_dir=""):
            raise RuntimeError("guard: simulated handoff failure")

        monkeypatch.setattr(handoff_mod, "write_handoff", _boom)
        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.phases.phases_report.settings",
            type("S", (), {"handoff_enabled": True})(),
        )
        monkeypatch.setattr(
            "vulnclaw.config.PROJECT_CACHE_DIR", str(tmp_path), raising=False
        )
        report = {}
        # 绝不抛 —— handoff 绝不影响报告落盘
        phases_report._wire_handoff_into_report(orch, report)
        assert "handoff_file" not in report

    def test_wiring_is_reachable_from_generate_report(self):
        """静态守卫：两个接线函数必须在 _generate_report 可达路径上被调用
        （防"接了但永远走不到"——本仓 head 缺陷族）。"""
        import ast
        import inspect

        from vulnclaw.ai.orchestration.phases import phases_report

        src = inspect.getsource(phases_report._generate_report)
        tree = ast.parse(src)
        names = {
            n.func.id
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        }
        assert "_wire_handoff_into_report" in names, (
            "_generate_report 不再调用 _wire_handoff_into_report ⇒ handoff 接线失效"
        )
        assert "_register_review_manifest_file" in names, (
            "_generate_report 不再调用 _register_review_manifest_file ⇒ 清单路径登记失效"
        )


class TestReviewManifestFileWiring:
    """review_manifest 文件路径登记守卫（T2）：不新增导出，只回填本轮文件路径。"""

    @staticmethod
    def _mk_clue():
        return {
            "type": "waf_block", "url": "https://guard.example.com/x",
            "priority": "high", "evidence": "403 on payload",
            "suggestion": "try alternate encoding", "params": {}, "raw": {},
            "timestamp": 0,
        }

    def test_registers_fresh_manifest_file(self, monkeypatch, tmp_path):
        """本轮 120s 内刚写出的 manual_review_*.json ⇒ 路径进 report。"""
        import time
        from vulnclaw.ai.orchestration.phases import phases_report

        d = tmp_path / "reports" / "review_clues"
        d.mkdir(parents=True)
        f = d / ("manual_review_guard.example.com_%d.json" % int(time.time()))
        f.write_text('{"total_clues": 1}', encoding="utf-8")

        class _Ctx:
            review_clues = [self._mk_clue()]

        class _Orch:
            target = "https://guard.example.com"
            context = _Ctx()

        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.phases.phases_report.settings",
            type("S", (), {"handoff_enabled": True})(),
        )
        monkeypatch.setattr(
            "vulnclaw.config.PROJECT_CACHE_DIR", str(tmp_path), raising=False
        )
        report = {}
        phases_report._register_review_manifest_file(_Orch(), report)
        assert report.get("review_manifest_file") == str(f)

    def test_no_clues_no_registration(self, monkeypatch, tmp_path):
        """无线索 ⇒ 不登记（与 export_review_manifest 的空跳出口径一致，
        防止把上一轮的陈旧文件当本轮产物）。"""
        from vulnclaw.ai.orchestration.phases import phases_report

        class _Ctx:
            review_clues = []

        class _Orch:
            target = "https://guard.example.com"
            context = _Ctx()

        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.phases.phases_report.settings",
            type("S", (), {"handoff_enabled": True})(),
        )
        report = {}
        phases_report._register_review_manifest_file(_Orch(), report)
        assert "review_manifest_file" not in report

    def test_stale_files_never_registered(self, monkeypatch, tmp_path):
        """陈旧文件（mtime 超 120s 窗口）⇒ 不登记。"""
        import os
        import time
        from vulnclaw.ai.orchestration.phases import phases_report

        d = tmp_path / "reports" / "review_clues"
        d.mkdir(parents=True)
        f = d / "manual_review_guard.example.com_1.json"
        f.write_text("{}", encoding="utf-8")
        old = time.time() - 3600
        os.utime(f, (old, old))

        class _Ctx:
            review_clues = [self._mk_clue()]

        class _Orch:
            target = "https://guard.example.com"
            context = _Ctx()

        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.phases.phases_report.settings",
            type("S", (), {"handoff_enabled": True})(),
        )
        monkeypatch.setattr(
            "vulnclaw.config.PROJECT_CACHE_DIR", str(tmp_path), raising=False
        )
        report = {}
        phases_report._register_review_manifest_file(_Orch(), report)
        assert "review_manifest_file" not in report

    def test_export_review_manifest_has_production_caller(self):
        """T2 前提核实：export_review_manifest 必须有生产调用点
        （phases_report._build_review_manifest_safe）——防接线再次脱扣。"""
        import ast
        import inspect

        from vulnclaw.ai.orchestration.phases import phases_report

        src = inspect.getsource(phases_report._build_review_manifest_safe)
        assert "export_review_manifest" in src
        tree = ast.parse(src)
        calls = [
            n.func.id
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        ]
        assert "export_review_manifest" in calls


class TestAiModelsEnvNotJsonMustNotCrash:
    """P0 回归守卫：AI_MODELS 写非 JSON 不能让整个扫描器起不来。

    为什么必须锁死：settings 是**模块级单例**（settings.py 末尾
    `settings = Settings()`），抛错发生在**导入期**，不是"AI 配置不生效"这种局部
    降级 —— `import vulnclaw.core.scanner` 直接崩，扫描器在仓库根目录根本起不来。

    根因（2026-10-18 实测确认）：`ai_models: List[str]` 是复杂类型，
    pydantic-settings 会在 `field_validator(mode="before")` **之前**先对值做
    `json.loads` 预解码（EnvSettingsSource.prepare_field_value），非 JSON 值直接
    json.JSONDecodeError → SettingsError；因此 settings.py 里那个兜底的
    parse_ai_models **永远跑不到**。当时 `.env:14` 恰好写成了合法 JSON
    `AI_MODELS=["claude-sonnet-5"]`，症状被掩盖 —— 离再次崩机只差一个逗号。
    修法：字段改 `Annotated[List[str], NoDecode]`，把原始字符串交给 parse_ai_models。

    为什么必须用**子进程**：settings 是模块级单例，同进程内改 os.environ 对已构造
    的单例无效（重复 import 也不会重跑构造），只有全新进程才能真实复现
    "导入期是否崩" 这一现象。
    """

    _PROBE = (
        "import json, sys\n"
        "sys.path.insert(0, 'src')\n"
        "from vulnclaw.core.scanner import _load_engines  # noqa: F401\n"
        "from vulnclaw.config.settings import settings\n"
        "print('AI_MODELS_JSON=' + json.dumps(settings.ai_models))\n"
    )

    @staticmethod
    def _run(raw_value):
        """仓库根目录起子进程，以 AI_MODELS=raw_value 导入 scanner。

        返回 (returncode, 解析出的 ai_models 或 None, 合并输出)。
        """
        import json
        import os
        import pathlib
        import subprocess
        import sys

        root = pathlib.Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["AI_MODELS"] = raw_value
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        # 2026-12-07：Python 3.14 间歇性 WinError 6/50（进程内句柄噪声，Round91 定案）
        # ——三次退避重试，与 tests/test_generated_reports_guard.py 同款治法。
        import time as _time
        _last = None
        proc = None
        for _attempt in range(6):
            try:
                # stdin=DEVNULL：pytest capture 下 GetStdHandle(STD_INPUT_HANDLE)
                # 可能返回已失效句柄（WinError 6 根因），显式绕开 std 句柄继承。
                proc = subprocess.run(
                    [sys.executable, "-c", TestAiModelsEnvNotJsonMustNotCrash._PROBE],
                    cwd=str(root),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=300,
                )
                break
            except OSError as _e:
                if getattr(_e, "winerror", None) not in (6, 50):
                    raise
                _last = _e
                _time.sleep(0.5 * (_attempt + 1))  # 密度高峰 3 次不够（实测），6 次 × 0.5-3s
        if proc is None:
            raise _last
        # 刻意不用 text=True：本机 locale 是 GBK，而子进程会输出 UTF-8
        # （导入链里的 chromadb 中文 INFO 日志），用 text=True 会在读取线程里
        # 抛 UnicodeDecodeError('gbk')，让 stdout 变 None 而掩盖真正的判定。
        out = (proc.stdout or b"").decode("utf-8", errors="replace")
        err = (proc.stderr or b"").decode("utf-8", errors="replace")
        blob = out + err
        parsed = None
        for line in out.splitlines():
            if line.startswith("AI_MODELS_JSON="):
                parsed = json.loads(line.split("=", 1)[1])
        return proc.returncode, parsed, blob

    @pytest.mark.parametrize(
        "raw_value,expected",
        [
            ("a,b", ["a", "b"]),           # 逗号分隔：.env 里最自然的写法，历史崩机点
            ('["x","y"]', ["x", "y"]),     # JSON 数组：旧 .env 格式，必须仍然可用
            ("a", ["a"]),                  # 单值
            ("a, b ,c", ["a", "b", "c"]),  # 带空格：逐项 strip
            ("", []),                      # 空串 → []，兜底见 ai/core.py:378-379
        ],
    )
    def test_ai_models_env_values_import_cleanly(self, raw_value, expected):
        rc, models, blob = self._run(raw_value)
        assert rc == 0, (
            f"AI_MODELS={raw_value!r} 让导入崩了（rc={rc}）—— "
            f"导入期 SettingsError 会让整个扫描器起不来。输出：\n{blob[-2000:]}"
        )
        assert models == expected, (
            f"AI_MODELS={raw_value!r} 解析为 {models!r}，期望 {expected!r}"
        )


# ==================================================================
# 2026-11-02 severity 收口守卫：AST 级别锁死 src/vulnclaw 全部 severity
# 字面量档位（防止大小写分裂复发）。
#
# 为什么用 AST 而不是正则扫源码文本：注释/docstring 里有同样的文本
# （例如本文件上方的说明）会造成假红/假绿；ast.walk 只看真实语法节点。
# ==================================================================
import ast  # noqa: E402 - 守卫区块内 import（文件中部既有风格）

_SEVERITY_TITLE_SET = {"Critical", "High", "Medium", "Low", "Info"}
_SEVERITY_CSV_LOWER_SET = {"critical", "high", "medium", "low", "info"}
#: 档位词表：值 strip().lower() 命中词表却不在允许集 ⇒ 违规（大小写分裂/别名档）。
#: 词表外的东西（GraphML 键 id "k_severity"、字段映射 "ext.severity | severity"、
#: 空占位符 "" 等**结构性字典**）不是档位写点，不属本守卫射程——见
#: attack_graph.py:661 / interop.py FIELD_MAPPING / phishing_domain.py:735 实例。
_GRADE_VOCAB = {
    "critical", "high", "medium", "low", "info",
    "informational", "information", "none", "unknown", "moderate", "severe",
    "严重", "高", "中", "低", "信息",
}


def _scan_severity_dict_literals(source: str, filename: str = "<string>"):
    """AST 扫描一段源码里所有 ``"severity": <Constant>`` 字面量。

    返回违规列表：[(filename, lineno, value), ...]。
    规则（只对**档位词形态**的值判定，结构性字符串出射程）：
    * 单值：strip().lower() ∈ 档位词表 ⇒ 必须精确等于标准 Title 五档之一
      （大小写敏感；``moderate``/``none``/``informational`` 等别名档也违规，
      写点一律用 Title，运行时归一交给 canonical_severity）；
    * 含逗号的 csv（nuclei CLI ``-severity`` 参数契约）→ 每段必须 ∈
      小写五档集；
    * 非 Constant 值（变量/表达式）不在此守卫射程（人工 + 定向测试管）。
    """
    violations = []
    tree = ast.parse(source, filename=filename)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        for key_node, value_node in zip(node.keys, node.values):
            if (
                isinstance(key_node, ast.Constant)
                and key_node.value == "severity"
                and isinstance(value_node, ast.Constant)
                and isinstance(value_node.value, str)
            ):
                raw = value_node.value
                if "," in raw:
                    parts = [p.strip() for p in raw.split(",")]
                    for part in parts:
                        if part not in _SEVERITY_CSV_LOWER_SET:
                            violations.append(
                                (filename, node.lineno, raw)
                            )
                            break
                elif raw.strip().lower() in _GRADE_VOCAB and raw not in _SEVERITY_TITLE_SET:
                    violations.append((filename, node.lineno, raw))
    return violations


class TestSeverityLiteralHygiene:
    """全仓 severity 字面量档位守卫（AST，单一归一化入口收口的机械防线）。"""

    def test_all_severity_literals_are_standard(self):
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
        py_files = sorted(root.rglob("*.py"))
        # 文件数门槛：glob 失效/路径错会静默空跑成"假绿"。
        # 2026-11-02 实测 src/vulnclaw 共 319 个 .py —— 任务书写 400 已过时，
        # 门槛定为 >=300（低于此必是扫描出了问题）。
        assert len(py_files) >= 300, (
            f"src/vulnclaw 只扫到 {len(py_files)} 个 .py（应 >=300），glob 可能失效"
        )
        violations = []
        for path in py_files:
            source = path.read_text(encoding="utf-8", errors="replace")
            for fname, lineno, value in _scan_severity_dict_literals(
                source, filename=str(path.relative_to(root.parent))
            ):
                violations.append((fname, lineno, value))
        assert not violations, (
            "发现非标准 severity 字面量（唯一归一化入口 = "
            "vulnclaw.core.vulnspec.loader.canonical_severity；写点只允许标准 "
            "Title 五档；nuclei CLI csv 参数允许小写集）：\n"
            + "\n".join(f"  {f}:{ln} value={v!r}" for f, ln, v in violations[:50])
            + ("\n  ...（更多省略）" if len(violations) > 50 else "")
        )

    def test_guard_catches_lowercase_severity(self):
        """负向对照：守卫必须真的能抓到违规，防止守卫空过（假绿）。"""
        bad_source = (
            'FINDING = {"severity": "low", "title": "x"}\n'
            'BAD = {"severity": "HIGH"}\n'
        )
        violations = _scan_severity_dict_literals(bad_source, "negative_case.py")
        caught = {v for (_, _, v) in violations}
        assert caught == {"low", "HIGH"}, (
            f"负向对照失败：守卫只抓到 {caught!r}（应包含 'low' 和 'HIGH'）"
        )

    def test_guard_csv_lowercase_contract_allowed(self):
        """nuclei CLI -severity 参数契约：小写 csv 合法，不误报。"""
        ok_source = (
            'SPEC = {"severity": "critical,high"}\n'
            'SPEC2 = {"severity": "critical,high,medium"}\n'
        )
        violations = _scan_severity_dict_literals(ok_source, "csv_case.py")
        assert violations == [], f"csv 契约被误报：{violations!r}"

    def test_guard_ignores_non_constant_and_comments(self):
        """变量赋值/注释里的 severity 文本不属 Dict Constant 射程（防假红）。"""
        tricky_source = (
            '# 注释里出现 "severity": "low" 不应被抓\n'
            'DOC = """docstring 里 "severity": "HIGH" 也不应被抓"""\n'
            'V = {"severity": computed()}\n'
            'STRUCT = {"severity": "k_severity"}\n'      # GraphML 键 id 映射
            'MAPPING = {"severity": "ext.severity | severity"}\n'  # 字段映射表
            'EMPTY = {"severity": ""}\n'                  # 空占位符
        )
        violations = _scan_severity_dict_literals(tricky_source, "tricky_case.py")
        assert violations == [], f"注释/表达式/结构值被误报：{violations!r}"
