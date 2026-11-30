"""P1-3 + P1-2 行为守卫（2026-10-07）。

覆盖两件事：
  P1-3文档里的 `--profile safe` **档位根本不存在**（最轻是 `low-noise`）。
        连带另一例"声明≠实际"：`--help` 的档位列表此前两处手写且都不完整。
  P1-2  `RECON_BUDGET_FLOOR_S` 与 `DEEP_RECON_TIMEOUT_S` **耦合**
        ⇒ `max(floor, inner+300)` 使轻档位也降不下来，最小工作量验证不可能。

**为什么用 AST 而不是文本匹配**
本项目被假绿坑过多次（`tests/test_scope_enforcement.py` 的路径写错、
`test_phase_breakdown` 指向不存在的目录而一直 skip）。
`assert "xxx" in src` 这类文本匹配正是同型弱守卫：
注释里出现一个词就算"通过"，而代码删了它也测不出来。
⇒ 本文件所有"代码必须怎么写"的判据都走 **AST 结构化判定**；
仅"文档不得再教人写错档位"这类**本质是文本**的判据用文本，且都配变异验证。
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
SCAN_PROFILES = SRC / "vulnclaw" / "core" / "scan_profiles.py"
ORCH = SRC / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
CLI = SRC / "vulnclaw" / "cli.py"
SCAN_MAIN = SRC / "vulnclaw" / "scan_main.py"

#: 合法的轻量档位（用于断言"文档教的没错"）
LIGHT_PROFILE = "low-noise"


# ============================================================
# 工具：AST 判定
# ============================================================
def _parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _find_func(tree: ast.Module, name: str, in_class: str | None = None) -> ast.FunctionDef:
    """按名取函数定义（可限定类名）；找不到直接失败——守卫不许静默空转。"""
    scope = tree
    if in_class:
        cls = next(
            (n for n in ast.walk(tree)
             if isinstance(n, ast.ClassDef) and n.name == in_class), None)
        assert cls is not None, f"找不到类 {in_class}（守卫前提失效）"
        scope = cls
    fn = next(
        (n for n in ast.walk(scope)
         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name), None)
    assert fn is not None, f"找不到函数 {name}（守卫前提失效：可能已被重命名/删除）"
    return fn


def _calls(fn: ast.AST) -> list[ast.Call]:
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call)]


def _called_names(fn: ast.AST) -> set[str]:
    out = set()
    for c in _calls(fn):
        f = c.func
        if isinstance(f, ast.Name):
            out.add(f.id)
        elif isinstance(f, ast.Attribute):
            out.add(f.attr)
    return out


def _attr_names(fn: ast.AST) -> set[str]:
    return {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}


def _name_strings(fn: ast.AST) -> set[str]:
    """函数内出现的字符串常量（`getattr(self, "_x")` 这类取属性名只能这么认）。"""
    return {n.value for n in ast.walk(fn)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def _consts(fn: ast.AST) -> set[int | float]:
    return {n.value for n in ast.walk(fn)
            if isinstance(n, ast.Constant) and isinstance(n.value, (int, float))
            and not isinstance(n.value, bool)}


# ============================================================
# ① P1-3：`--profile` 的合法档位集合（唯一事实源）
# ============================================================
class TestProfileRegistry:
    def test_low_noise_is_the_lightest_profile(self):
        """最轻档必须叫 `low-noise`，且真的最轻（请求预算/并发/墙钟都最小档）。"""
        from vulnclaw.core.scan_profiles import PROFILES

        assert LIGHT_PROFILE in PROFILES, (
            f"最轻档 {LIGHT_PROFILE} 不存在；实际档位={sorted(PROFILES)}")
        assert "safe" not in PROFILES, (
            "`safe` 不该是--profile 的档位（它属于 SCAN_PROFILE 轴）。"
            "若你真要加，请先想清楚它与 SCAN_PROFILE 的歧义。")

        ln = PROFILES[LIGHT_PROFILE]
        # ⚠️ 2026-10-11：比较集合排除**专用单引擎档位**。
        #    `ad-assessment`（新增，见 P1-4 工作单 R6）的 engines=("ad_enum",) 且
        #    budget_requests=50 —— 它是"只跑 AD 只读枚举"的**专用**档位，
        #    与"通用扫描档位里谁最轻"不是同一条比较轴（它只发 LDAP 查询，
        #    跟跑全量引擎的档位比请求预算没有意义）。
        #    ⇒ 这里只改**比较集合**，不改测试语义：
        #      「low-noise 必须是**通用**档位里请求预算/并发最低的」仍然成立且仍被断言。
        #      （若将来有第二个专用档位，一并加进 _SPECIALIZED 并在报告里说明。）
        # 2026-10-12：按上一条指示补登记两个新的专用单引擎档位：
        #   `ot-readonly`（engines=("ot_probe",)）与 `fuzz-optin`（engines=("protocol_fuzz",)）
        #   —— 与 `ad-assessment` 完全同型：都是"只跑一个引擎"的**专用**档位，
        #   与"通用扫描档位里谁最轻"不是同一条比较轴。
        #   ⚠️ 不登记就会红：两者 budget_requests=50（真值 ⇒ 进 budgeted），
        #      且 concurrency=1（〈low-noise 的 2）⇒ 并发比较也会翻。
        _SPECIALIZED = {"ad-assessment", "ot-readonly", "fuzz-optin"}
        budgeted = {
            k: v.budget_requests
            for k, v in PROFILES.items()
            if v.budget_requests and k not in _SPECIALIZED
        }
        assert ln.budget_requests == min(budgeted.values()), (
            f"{LIGHT_PROFILE} 不再是最省的预算档："
            f"{ln.budget_requests} vs 各档 {budgeted}")
        # 同上：并发比较也排除专用单引擎档位（`ad-assessment` concurrency=1，
        # 但那是因为它只有一个引擎，不是"通用档位里最保守"的意思）。
        assert ln.concurrency == min(
            p.concurrency for k, p in PROFILES.items() if k not in _SPECIALIZED
        ), f"{LIGHT_PROFILE} 不再是最低并发档（并发={ln.concurrency}）"

    def test_safe_is_only_valid_on_scan_profile_axis(self):
        """⛔ `safe` 合法的地方是 `SCAN_PROFILE`（settings），不是 `--profile`。

        两条同名轴是本轮两次绕路的根因，本守卫把"归属"钉死。
        """
        settings_src = (SRC / "vulnclaw" / "config" / "settings.py").read_text(encoding="utf-8")
        tree = ast.parse(settings_src)
        fn = _find_func(tree, "_apply_profile", in_class="Settings")
        assert "safe" in {c.value for c in ast.walk(fn)
                          if isinstance(c, ast.Constant) and isinstance(c.value, str)}, (
            "SCAN_PROFILE 轴的 safe 档被移除了 ⇒ 依赖它的守卫/文档全部悬空")

        from vulnclaw.core.scan_profiles import get_profile
        with pytest.raises(ValueError):
            get_profile("safe")   # fail-closed，不静默回退


# ============================================================
# ② P1-3b：`--help` 档位列表== PROFILES 键集合（AST 判定，非肉眼）
# ============================================================
class TestHelpTextMatchesRegistry:
    """`--help` 里列出的档位必须**恰好等于** `PROFILES` 的键集合。

    此前 `cli.py` 漏 `budget`、`scan_main.py` 漏 `budget` + 另一个档位
    ⇒ 用户照 `--help` 拼档位名会被 `get_profile()` fail-closed 抛 ValueError。
    """

    @pytest.mark.parametrize("mod_path", [CLI, SCAN_MAIN],
                             ids=["cli.py", "scan_main.py"])
    def test_help_text_is_derived_not_handwritten(self, mod_path):
        """⛔ help 文本必须**从 PROFILES 派生**，不得手写字面量列表。

        判据是 AST：help 参数不得是含"多个档位名斜杠串"的常量。
        派生后新增档位自动出现，杜绝再次漂移。
        """
        tree = _parse(mod_path)
        offenders = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and _is_add_argument(node)):
                continue
            # 定位 --profile 那个 add_argument
            if not any(isinstance(a, ast.Constant) and a.value == "--profile"
                       for a in node.args):
                continue
            # 其help 实参：要么是 Name（调用 _profile_help_text），要么是常量（手写）
            for kw in node.keywords:
                if kw.arg == "help" and isinstance(kw.value, ast.Constant):
                    offenders.append(kw.value.value)
        assert not offenders, (
            f"{mod_path.name} 的 --profile help 仍是**手写字面量**，会与 PROFILES 漂移："
            f"{offenders}\n⇒ 改为调用 cli._profile_help_text()（从 PROFILES 派生）")

    @pytest.mark.parametrize("mod_path", [CLI, SCAN_MAIN],
                             ids=["cli.py", "scan_main.py"])
    def test_every_profile_appears_in_help(self, mod_path):
        """⛔ `PROFILES` 每个键都必须出现在该文件的 help 产出里。"""
        from vulnclaw.core.scan_profiles import PROFILES
        from vulnclaw.cli import _profile_help_text

        # scan_main 复用 cli 的同一个函数 ⇒ 断言同一份文本即可覆盖两个入口
        text = _profile_help_text()
        missing = sorted(k for k in PROFILES if k not in text)
        assert not missing, (
            f"--help 缺档位 {missing}；PROFILES 键集合={sorted(PROFILES)}\n"
            "⇒ 用户照 --help 拼档位名会直接撞 ValueError")

    def test_scan_main_reuses_the_shared_helper(self):
        """⛔ `scan_main.py` 必须**复用** `cli._profile_help_text`（不得各写一份）。"""
        tree = _parse(SCAN_MAIN)
        imported = False
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("cli"):
                imported |= any(a.name == "_profile_help_text" for a in node.names)
        assert imported, (
            "scan_main.py 没有从 cli 导入 _profile_help_text ⇒ 两处 help 会各自漂移"
            "（历史上正是这样漏掉档位名的）")

    def test_no_stale_handwritten_profile_list_anywhere(self):
        """⛔ 全仓不得再有手写的档位字面量列表。

        判据：一条斜杠串里**同时含 ≥3 个不同档位名**才算"档位列表"。
        ⚠️ 第一版守卫栽在 `api` **本身也是档位名** ⇒ `api/status` 这类 URL 全被误报。
        ⇒ 必须数"命中几个档位名"，不能只问"有没有档位名"。
        """
        known = {"fast", "standard", "deep", "low-noise", "oob", "api", "budget"}
        pat = re.compile(r"\b([a-z][a-z\-]*(?:/[^/\s\"',)]+)+)")
        offenders = []
        for p in list(SRC.rglob("*.py")) + list((ROOT / "docs").rglob("*.md")):
            for i, line in enumerate(p.read_text(encoding="utf-8",
                                                  errors="replace").splitlines(), 1):
                if line.strip().startswith(("#", '"', "*")):
                    continue
                for m in pat.finditer(line):
                    parts = set(m.group(1).split("/"))
                    hits = parts & known
                    if len(hits) < 3:
                        continue          # 不是档位列表（如 api/status）
                    if known <= parts:
                        continue          # 派生文本含全档位 ⇒ 放行
                    offenders.append(
                        f"{p.relative_to(ROOT)}:{i}: {m.group(1)}（含 {sorted(hits)}）")
        assert not offenders, (
            "发现手写的档位列表（会与 PROFILES 漂移）：\n  "
            + "\n  ".join(offenders))


def _is_add_argument(node: ast.Call) -> bool:
    f = node.func
    return isinstance(f, ast.Attribute) and f.attr == "add_argument"


# ============================================================
# ③ P1-2：recon 地板耦合（核心）
# ============================================================
class TestReconBudgetCoupling:
    """`floor = max(RECON_BUDGET_FLOOR_S, DEEP_RECON_TIMEOUT_S + 300)` 的耦合。

    要锁住的**行为**：
      ① 生产默认（不选档位）下地板仍是 `max(floor, inner+300)`，逐位不变；
      ② 显式选档位时地板被压到档位墙钟之下（否则最小验证不可能）；
      ③ 收紧后仍守"外层 ≥ 内层 + 300"不变量（否则重演 2026-09-21 事故）；
      ④ 用 `min()` 而非赋值（档位只收紧、不放宽）。
    """

    def test_floor_still_uses_inner_plus_300(self):
        """① `+300` 不变量必须**仍在代码里**（不能被"优化"掉）。"""
        tree = _parse(ORCH)
        fn = _find_func(tree, "_recompute_phase_budget", in_class="V100Orchestrator")
        assert 300 in _consts(fn), (
            "_recompute_phase_budget 里找不到 300 ⇒ 「外层 ≥ 内层 + 300」不变量可能被删"
            "（那是 2026-09-21 事故的修复，删掉会重演）")

    def test_ceiling_read_from_instance_not_hardcoded(self):
        """② 上界必须来自**档位**（`self._recon_budget_ceiling_s`），不得写死常量。

        写死 = 又变成"又一个和 .env 打架的魔数"，正是本缺陷家族的成因。
        """
        tree = _parse(ORCH)
        fn = _find_func(tree, "_recompute_phase_budget", in_class="V100Orchestrator")
        # 取属性既可能写 `self._x`（ast.Attribute）也可能写 getattr(self, "_x")（字符串常量）
        assert ("_recon_budget_ceiling_s" in _attr_names(fn)
                or "_recon_budget_ceiling_s" in _name_strings(fn)), (
            "recon 分支没有读 self._recon_budget_ceiling_s ⇒ 档位上界没被接线")

    def test_ceiling_applied_with_min_not_assignment(self):
        """④ 收紧必须用 `min(_floor_seed, ceiling)`（只收紧不放宽），不得直接赋值。

        ⚠️ 变异验证揪出过本守卫的假绿：第一版只断言"函数里有 min()"，而函数里
        本来就有别的 `min()`（多目标封顶那行）⇒ 把收紧改成赋值仍然绿。
        ⇒ 必须**定位到收紧那一行**：对 `_floor_seed` 的赋值里，
        右侧必须是 `min(...)` 且**同时引用 `_floor_seed` 与上界变量**。
        """
        tree = _parse(ORCH)
        fn = _find_func(tree, "_recompute_phase_budget", in_class="V100Orchestrator")
        # 上界先被读进局部变量 `_ceil`，收紧那行引用的是 `_ceil`（不是属性名）
        assert "_ceil" in {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}, (
            "找不到承载上界的局部变量 `_ceil`")
        ceil_assigns = [
            n for n in ast.walk(fn)
            if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "_floor_seed"
                    for t in n.targets)
            # 右侧引用了上界局部变量 ⇒ 这就是"收紧"那一行
            and "_ceil" in {x.id for x in ast.walk(n.value) if isinstance(x, ast.Name)}
        ]
        assert ceil_assigns, (
            "找不到把上界应用到 _floor_seed 的赋值 ⇒ 档位上界没有真正收紧地板")

        for a in ceil_assigns:
            v = a.value
            is_min = (isinstance(v, ast.Call) and isinstance(v.func, ast.Name)
                      and v.func.id == "min")
            names = {x.id for x in ast.walk(v) if isinstance(x, ast.Name)}
            assert is_min, (
                f"收紧用的不是 min()，而是 {_src(v)} ⇒ 直接赋值会把小地板"
                "（如 480）**抬高**到档位墙钟 = 放宽，方向相反")
            assert "_floor_seed" in names, (
                f"min() 里没有原地板 `_floor_seed`（实际 {_src(v)}）⇒ "
                "这不是「取更小者」而是「设成上界」")

    def test_inner_budget_is_clamped_too(self):
        """③ 选档位时**内层** `deep_recon_timeout_s` 必须**真的被赋值收紧**。

        只压外层 ⇒ 外层 < 内层 ⇒ 深度侦察永远跑不满、外层先cancel
        ⇒ 正是 2026-09-21「内层 > 外层」事故的重演。

        ⚠️ 变异验证揪出过本守卫的假绿：第一版只查"函数里出现过
        `deep_recon_timeout_s` 这个名字"，把 `if _old_inner > _inner_cap:`
        改成 `if False:` 后名字与常量都还在 ⇒ 仍然绿。
        ⇒ 必须断言**存在一条可达的赋值语句**真的写这个属性。
        """
        tree = _parse(ORCH)
        fn = _find_func(tree, "_apply_scan_profile", in_class="V100Orchestrator")
        writes = [
            n for n in ast.walk(fn)
            if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign))
            and any(isinstance(t, ast.Attribute)
                    and t.attr == "deep_recon_timeout_s" for t in _targets_of(n))
        ]
        assert writes, (
            "_apply_scan_profile 没有对 deep_recon_timeout_s 赋值 ⇒ "
            "只压外层地板会造出「外层 < 内层」矛盾（2026-09-21 事故重演）")

        # 反向：赋值不得被 `if False:` / `if 0:` 这类恒假条件包住（变异 M2 的形态）
        for w in writes:
            for guard in _enclosing_if_tests(fn, w):
                assert not (isinstance(guard, ast.Constant) and not guard.value), (
                    f"内层收紧被恒假条件 `{_src(guard)}` 包住 ⇒ "
                    "代码在，但永远不执行（假绿）")

        # 内层收紧必须真的变小：用 min/上界-300，而不是直接赋一个更大的常量
        assert 300 in _consts(fn), (
            "内层收紧没有用 300s 收尾余量 ⇒ 与外层口径不一致")


def _targets_of(node: ast.AST) -> list[ast.expr]:
    if isinstance(node, ast.Assign):
        return list(node.targets)
    if isinstance(node, (ast.AugAssign, ast.AnnAssign)):
        return [node.target]
    return []


# ============================================================
# 2026-11-18 真实扫描实测：档位墙钟被 env 静默覆盖
# ============================================================
def _wall_stub(left_s: float, reserve: float = 60.0):
    """最小 stub：只带全局墙钟两个字段（其余方法用真实实现）。"""
    import time as _t

    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    o = object.__new__(V100Orchestrator)
    o._wall_deadline_ts = (_t.time() + left_s) if left_s is not None else 0.0
    o._wall_report_reserve_s = reserve
    return o


def test_override_raises_recon_ceiling_not_only_lowers_it(monkeypatch):
    """PROFILE_SCAN_TIMEOUT_S 是运维给的总墙钟：它抬预算时 recon 上界/内层必须跟着抬。

    2026-11-19 实测：--profile fast（档位 300s）+ override 1800 ⇒ 墙钟 1800s，
    但 recon 上界仍被 min() 压回 300s ⇒ 内层深侦察只剩 60s、短预算模式跳过
    subdomains/nuclei/ffuf。min() 只能收紧、不会放宽，这就是那次的根因。
    """
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
    import vulnclaw.ai.orchestration.orchestrator as om

    class _E:
        def __init__(self, name):
            self.name = name

    orch = object.__new__(V100Orchestrator)
    orch.scan_profile_name = LIGHT_PROFILE
    orch.engines = [_E("sqli"), _E("cmdi")]
    orch.engine_map = {}

    for k, v in (("max_scan_time", om.settings.max_scan_time),
                 ("deep_recon_timeout_s", om.settings.deep_recon_timeout_s),
                 ("profile_scan_timeout_override", 1800),
                 ("scan_completeness_mode", False),
                 ("scan_drain_hard_cap_s", 0)):
        monkeypatch.setattr(om.settings, k, v, raising=False)

    V100Orchestrator._apply_scan_profile(orch)
    assert orch._recon_budget_ceiling_s == 1800, orch._recon_budget_ceiling_s
    # 内层只会被"收紧"（旧值 600 < 上限 1500 ⇒ 保持 600）；真正的不变量是
    # 「外层 ≥ 内层 + 300」，即内层必须 ≤ 1500，且不能低于下限 60。
    _inner = int(om.settings.deep_recon_timeout_s)
    # recon 阶段只拿总预算的 40% ⇒ 内层必须 ≤ 0.4*ceiling − 300，否则又是「内层 > 外层」
    _recon_outer = int(orch._recon_budget_ceiling_s * 0.40)
    assert 60 <= _inner <= max(60, _recon_outer - 300), (_inner, _recon_outer)
    assert _inner + 300 <= _recon_outer, (_inner, _recon_outer)


def test_drain_mode_scan_still_reserves_the_tail(monkeypatch):
    """完整性模式（队列 drain）不是"无限跑"：必须让出收尾留白给 verify/report。

    2026-11-19 实测（testasp，2400s 硬墙 + drain）：recon 960 + scan 938 吃光时间，verify 只剩 27.6s
    ⇒ 3 条真 finding 全进待复核，正文 0 条、召回 0。
    """
    import asyncio
    import time as _t

    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    o = object.__new__(V100Orchestrator)
    o._scan_drain_mode = True
    o._wall_deadline_ts = _t.time() + 100
    o._wall_tail_s = 60.0
    o._phase_budgets = {}
    o._phase_timeouts_hit = []
    o._pending_review_add = lambda **kw: None
    o._recompute_phase_budget = lambda name: 500  # noqa: ARG005

    async def _coro():
        return "done"

    asyncio.run(V100Orchestrator._run_phase_timeboxed(o, 'scan', _coro()))
    _budget = o._phase_budgets.get('scan')
    assert _budget is not None, 'drain 模式下没有把预算写回'
    assert 30 <= _budget <= 45, _budget  # 剩余 100 − 留白 60 ≈ 40


def test_clamp_is_noop_without_global_wall():
    o = _wall_stub(None)
    assert o._clamp_to_global_wall("scan", 900) == 900


def test_clamp_limits_phase_to_remaining_minus_reserve():
    """剩 100s、收尾留 60s ⇒ 阶段最多 40s（不是原来的 900s）。"""
    o = _wall_stub(100, 60)
    assert o._clamp_to_global_wall("extras", 900) == pytest.approx(40, abs=1.5)


def test_deep_recon_plan_skips_expensive_steps_on_short_budget():
    """短预算（fast 档内层 60s）必须跳过 subdomains/nuclei/ffuf，把切片让给 js/ports。

    2026-11-19 实测：组1 切片 36s 里塞 5 个并发步骤 ⇒ 已完成 ['js','ports','alive']，
    未完成 ['subdomains','nuclei','ffuf','collaborator'] —— 三个昂贵步骤既跑不完，
    又把 js/ports 的带宽挤掉。跳过并记账比"挤在一起谁都跑不完"更诚实。
    """
    from vulnclaw.ai.orchestration.phases.phases_recon import _deep_recon_plan

    cheap = _deep_recon_plan(60)
    assert cheap["cheap"] is True
    assert cheap["subdomains"] is False and cheap["nuclei"] is False and cheap["ffuf"] is False
    assert cheap["js"] is True and cheap["ports"] is True

    full = _deep_recon_plan(600)
    assert full["cheap"] is False
    assert all(full[k] for k in ("subdomains", "nuclei", "ffuf", "js", "ports"))

    # 阈值边界：299.9 跳过、300 不跳（standard/deep 档行为逐位不变）
    assert _deep_recon_plan(299.9)["cheap"] is True
    assert _deep_recon_plan(300)["cheap"] is False


def test_hard_wall_budget_includes_tail_and_grace(monkeypatch):
    """进程级硬上限 = 档位墙钟 + 收尾(25%) + 90s grace。

    没有这层兜底时，阶段内部不受预算约束的 await（ReAct 深挖 / 收尾 flush）
    能把整轮拖到 30 分钟以上（r7 实测）。
    """
    from vulnclaw.config import settings as st   # 这个符号就是 Settings 实例
    from vulnclaw.scan_main import _resolve_hard_wall_s

    class _A:
        profile = "fast"

    monkeypatch.setattr(st, "profile_scan_timeout_override", 0, raising=False)
    monkeypatch.setattr(st, "max_scan_time", 3600, raising=False)
    assert _resolve_hard_wall_s(_A()) == pytest.approx(300 + 120 + 90, abs=1.0)

    monkeypatch.setattr(st, "profile_scan_timeout_override", 900, raising=False)
    assert _resolve_hard_wall_s(_A()) == pytest.approx(900 + 225 + 90, abs=1.0)


def test_hard_wall_is_unlimited_when_nothing_declares_a_budget(monkeypatch):
    from vulnclaw.config import settings as st
    from vulnclaw.scan_main import _resolve_hard_wall_s

    class _A:
        profile = ""

    monkeypatch.setattr(st, "profile_scan_timeout_override", 0, raising=False)
    monkeypatch.setattr(st, "max_scan_time", 0, raising=False)
    assert _resolve_hard_wall_s(_A()) == 0.0


def test_snapshot_includes_pending_review_rows(monkeypatch):
    """硬墙钟落盘必须带上待复核桶（实测两次 dump 都是 0 条，因为条目已被阶段超时搬过去）。"""
    import vulnclaw.ai.orchestration.orchestrator as orch_mod

    class _O:
        findings = [{"url": "http://t/a", "type": "XSS", "parameter": "q"}]
        _pending_verify = []
        _pending_review = [
            {"reason": "phase_timeout",
             "finding": {"url": "http://t/b", "type": "SQL注入", "parameter": "uid"}},
            {"reason": "global_wall_clock"},  # 没有 finding 的行必须被跳过
        ]

    monkeypatch.setattr(orch_mod, "_ACTIVE_ORCHESTRATOR", _O())
    out = orch_mod.snapshot_partial_findings()
    keys = {(f["url"], f["type"]) for f in out}
    assert ("http://t/a", "XSS") in keys, out
    assert ("http://t/b", "SQL注入") in keys, out


def test_hard_wall_snapshot_keeps_partial_findings(monkeypatch, tmp_path):
    """超时也必须留下部分产出（否则等于静默丢弃已命中的东西）。"""
    import json

    import vulnclaw.ai.orchestration.orchestrator as orch_mod
    import vulnclaw.core.utils as utils_mod
    from vulnclaw.scan_main import _dump_hard_wall_snapshot

    monkeypatch.setattr(
        orch_mod, "snapshot_partial_findings",
        lambda: [{"url": "http://t/search.jsp", "type": "XSS", "parameter": "query"}])
    monkeypatch.setattr(utils_mod, "_runtime_cache_dir", lambda: str(tmp_path))

    path = _dump_hard_wall_snapshot("http://t", 510.0)
    assert path, "硬墙钟触发却没落盘"
    data = json.load(open(path, encoding="utf-8"))
    assert data["reason"] == "hard_wall_clock"
    assert data["partial_findings"], data
    assert data["budget_s"] == 510.0


def test_verify_and_report_share_the_tail_budget():
    """900s 档实测只给 verify 60s ⇒ 10 条 finding 全进待复核、正文 0 条。

    收尾要按预算比例分配：verify 占尾巴 60%、report 占 40%，不得都被压到 60s。
    """
    o = _wall_stub(200, 120)
    o._wall_tail_s = 240.0
    assert o._clamp_to_global_wall("verify", 900) == pytest.approx(144, abs=1.5)
    assert o._clamp_to_global_wall("report", 900) == pytest.approx(96, abs=1.5)
    # 前置阶段必须把整条尾巴让出来，不能挤占验证时间
    assert o._clamp_to_global_wall("extras", 900) == pytest.approx(80, abs=1.5)


def test_clamp_zero_when_wall_clock_is_gone():
    """剩 10s、收尾要留 60s ⇒ 给 0，调用方跳过该阶段。"""
    o = _wall_stub(10, 60)
    assert o._clamp_to_global_wall("extras", 900) == 0


def test_clamp_never_starves_report():
    """报告阶段必须能跑：墙钟耗尽也要给 ≥60s。"""
    o = _wall_stub(-5, 60)
    assert o._clamp_to_global_wall("report", 900) >= 60


def test_timeboxed_skips_phase_after_wall_clock_and_leaves_trace(monkeypatch, caplog):
    """墙钟到点：阶段不执行，且必须写进待复核台账（不静默）。"""
    import asyncio
    import logging

    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    caplog.set_level(logging.INFO, logger="pentest_agent")
    o = _wall_stub(-5, 60)
    o._phase_budgets = {}
    o._phase_timeouts_hit = []
    gaps = []
    o._pending_review_add = lambda **kw: gaps.append(kw)
    o._recompute_phase_budget = lambda name: 300  # noqa: ARG005

    ran = {"v": False}

    async def _coro():
        ran["v"] = True

    coro = _coro()
    asyncio.run(V100Orchestrator._run_phase_timeboxed(o, "extras", coro))
    coro.close()  # 被跳过的阶段不会 await，显式关闭避免 RuntimeWarning
    assert ran["v"] is False, "墙钟已到却仍然跑了该阶段"
    assert gaps and gaps[0]["reason"] == "global_wall_clock", gaps
    assert any("全局墙钟已到" in r.getMessage() for r in caplog.records)


def test_profile_wall_clock_override_is_announced(monkeypatch, caplog):
    """`--profile fast` 承诺 300s 墙钟，testaspnet 真实扫描实测跑了 2256s。

    原因不是引擎慢，而是两层静默覆盖：
      ① `PROFILE_SCAN_TIMEOUT_S=7200`（env 优先于档位）⇒ 档位的 300s 从未生效；
      ② `SCAN_COMPLETENESS_MODE=1` + `SCAN_DRAIN_HARD_CAP_S=0` ⇒ 攻击阶段 drain 到空。
    运维看日志只看到「耗时: 2256s」，看不到"档位根本没被采纳" ⇒ 必须明写。
    """
    import logging

    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
    import vulnclaw.ai.orchestration.orchestrator as om

    class _E:
        def __init__(self, name):
            self.name = name

    orch = object.__new__(V100Orchestrator)
    orch.scan_profile_name = LIGHT_PROFILE
    orch.engines = [_E("sqli"), _E("cmdi")]
    orch.engine_map = {}

    # 用 monkeypatch 注册原值：函数内部直接写 settings.max_scan_time，测后必须还原，
    # 否则同一进程里后续用例会带着 7200 跑（静默串味）。
    monkeypatch.setattr(om.settings, "max_scan_time", om.settings.max_scan_time, raising=False)
    monkeypatch.setattr(om.settings, "profile_scan_timeout_override", 7200, raising=False)
    monkeypatch.setattr(om.settings, "scan_completeness_mode", True, raising=False)
    monkeypatch.setattr(om.settings, "scan_drain_hard_cap_s", 0, raising=False)
    caplog.set_level(logging.INFO, logger="pentest_agent")

    V100Orchestrator._apply_scan_profile(orch)

    msgs = [r.getMessage() for r in caplog.records]
    warns = [m for m in msgs if "档位墙钟" in m and "覆盖" in m]
    assert warns, f"档位墙钟被 env 覆盖却没有任何告警：{msgs}"
    msg = warns[0]
    assert "7200" in msg and "900" in msg, msg
    assert "SCAN_COMPLETENESS_MODE=0" in msg, (
        f"告警没有给出可执行的解法（档位墙钟需 SCAN_COMPLETENESS_MODE=0）：{msg}")

    notes = [m for m in msgs if "SCAN_COMPLETENESS_MODE=1" in m and "drain" in m.lower()]
    assert notes, f"完整性模式会取消丢弃式截止，这个事实没有任何留痕：{msgs}"


def _enclosing_if_tests(fn: ast.AST, target: ast.AST) -> list[ast.expr]:
    """返回**所有**包住 `target` 的 `if` 的 test（由外到内）。

    ⚠️ 必须返回全部而非第一个：真实代码是两层守卫嵌套
    （`if _ceil and _ceil>0:` → `if _old_inner > _inner_cap:` → 赋值），
    只看第一层会漏掉被变异的那一层 ⇒ 假绿。
    """
    found: list[ast.expr] = []
    for n in ast.walk(fn):
        if isinstance(n, ast.If):
            for stmt in n.body:
                if any(sub is target for sub in ast.walk(stmt)):
                    found.append(n.test)
                    break
    return found


def _src(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001
        return "<unparse failed>"

    def test_ceiling_defaults_to_none(self):
        """① 默认必须是 `None`（不设上界）⇒ 不选档位时生产默认逐位不变。"""
        tree = _parse(ORCH)
        init = _find_func(tree, "__init__", in_class="V100Orchestrator")
        targets = [n for n in ast.walk(init)
                   if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Attribute)
                           and t.attr == "_recon_budget_ceiling_s" for t in n.targets)]
        assert targets, "__init__ 里没有初始化 _recon_budget_ceiling_s"
        # 赋值右侧直接是 ast.Constant(None) 时，ast.walk 会把该节点本身也吐出来
        vals = [n.value for t in targets for n in ast.walk(t.value)
                if isinstance(n, ast.Constant)]
        assert any(v is None for v in vals), (
            f"_recon_budget_ceiling_s 的默认值不是 None（实际 {vals!r}）⇒ "
            "不选档位时也会收紧 = 削弱生产默认")

    def test_effective_ceiling_defaults_to_scan_timeout(self):
        """档位上界缺省取该档位的 `scan_timeout_s`（语义：墙钟即全局上界）。"""
        from vulnclaw.core.scan_profiles import PROFILES, ScanProfile

        for name, prof in PROFILES.items():
            if int(prof.scan_timeout_s) > 0:
                assert prof.effective_recon_ceiling_s() == int(prof.scan_timeout_s), (
                    f"档位 {name} 的上界应为 {prof.scan_timeout_s}，实际 "
                    f"{prof.effective_recon_ceiling_s()}")
        # 显式字段优先
        p = ScanProfile(name="x", description="d", engines=(), scan_timeout_s=900,
                        recon_budget_ceiling_s=300)
        assert p.effective_recon_ceiling_s() == 300
        # 0/None = 不设上界
        assert ScanProfile(name="x", description="d", engines=()).effective_recon_ceiling_s() is None


# ============================================================
# ④ 真实地板函数在真实耦合下的行为（打真函数，不复刻算术）
# ============================================================
class _FakeOrch:
    """只提供 `_recompute_phase_budget` 真正读取的属性（隔离 IO，不复制逻辑）。"""

    def __init__(self, ceiling, targets):
        self._recon_budget_ceiling_s = ceiling
        self.targets = targets
        self.target = targets[0] if targets else ""
        self.findings = []
        self._budget_epoch_ts = 0.0

        class _TQ:
            @staticmethod
            def pending_count():
                return 0

        self.task_queue = _TQ()


def _recon_floor(inner: float, floor_cfg: float, ceiling: int | None,
                 *, n_targets: int = 1) -> float:
    """**直接调用真实的 `orchestrator._recompute_phase_budget`**，不复刻算术。

    ⚠️ 为什么要这样（第一版踩的坑）：
    第一版在测试里**手抄**了一遍地板算术，结果它比实现多了一次 `max(...)`
    ⇒ 算出来的数与生产日志对不上（手抄版说 340，真实现跑出 120），
    差点让"手抄fixture 冒充端到端" —— 正是本项目反复吃亏的同型错误
    （见 `TASK_SCOPED_CONFIG_20261006.md` 坑 B）。
    ⇒ 一律打真函数，用替身注入 settings，只隔离 IO 不复制逻辑。
    """
    import importlib

    from vulnclaw.config import settings as _st

    mod = importlib.import_module("vulnclaw.ai.orchestration.orchestrator")
    fn = mod.V100Orchestrator._recompute_phase_budget
    old = (_st.deep_recon_timeout_s, _st.recon_budget_floor_s)
    try:
        _st.deep_recon_timeout_s = inner
        _st.recon_budget_floor_s = floor_cfg
        targets = [f"http://t{i}/" for i in range(max(1, n_targets))]
        return float(fn(_FakeOrch(ceiling, targets), "recon"))
    finally:
        _st.deep_recon_timeout_s, _st.recon_budget_floor_s = old


class TestReconFloorArithmetic:
    def test_production_env_unchanged_without_profile(self):
        """① 生产 `.env`（1500/1200）+ 不选档位 ⇒ 地板仍是 1500s（逐位不变）。"""
        assert _recon_floor(1200, 1500, None) == 1500

    def test_profile_ceiling_actually_lowers_the_floor(self):
        """② `low-noise`（墙钟 900）⇒ 地板 900s，**远小于** 1500。"""
        assert _recon_floor(1200, 1500, 900) == 900
        assert _recon_floor(1200, 1500, 900) < 1500

    def test_floor_seed_alone_is_useless(self):
        """⛔ 只压 `RECON_BUDGET_FLOOR_S` **无效**（被 max顶回）——本缺陷的核心。"""
        assert _recon_floor(1200, 40, None) == 1500, (
            "只压 RECON_BUDGET_FLOOR_S 竟然生效了 ⇒ max 耦合没了？"
            "请确认 _recompute_phase_budget 仍保留 max(inner+300)")

    def test_both_env_vars_together_work(self):
        """实测有效配方：两个一起压 ⇒ 地板 = inner + 300（内层 40 ⇒ 340）。"""
        assert _recon_floor(40, 40, None) == 340

    @pytest.mark.parametrize("ceiling", [300, 340, 360, 600, 900, 1200, 1800, 7200])
    def test_outer_never_less_than_inner(self, ceiling):
        """⛔ 收紧后外层**绝不能小于内层**（2026-09-21 事故的核心禁令）。

        这是真正必须守住的不变量：外层 `wait_for` 一旦早于内层到点，
        深度侦察被 cancel、产出丢失（2026-09-21 实测 3048 条流量刚入池被掐）。
        「外层 ≥ 内层 + 300」里的 300 是**收尾余量**，极小上界下会被压缩
        （见下一条用例）—— 但余量归零不可接受。
        """
        inner_after = min(1200, max(60, ceiling - 300))
        outer = _recon_floor(inner_after, 1500, ceiling)
        assert outer >= inner_after, (
            f"ceiling={ceiling}: 外层 {outer} < 内层 {inner_after} ⇒ "
            "重演 2026-09-21「内层 > 外层」事故（深度侦察会被 cancel）")

    @pytest.mark.parametrize("name,ceil,inner_after,expected_outer",
                             [("fast", 300, 60, 300),
                              ("low-noise", 900, 600, 900)])
    def test_tiny_ceiling_trades_margin_not_safety(self, name, ceil,
                                                  inner_after, expected_outer):
        """⚠️ 极小上界下「收尾余量 < 300s」是**已知取舍**，如实钉住。

        上界 300s 时内层被压到 60s 下界；若还要满 300s 余量，外层需 360s，
        与上界 300s 冲突。实现选择**保安全（外层 ≥ 内层）、牺牲余量**
        ⇒ 外层 300 / 内层 60，余量 240s（**不是** 300s）。

        ⚠️ 这条同时纠正了本轮的一个错误结论：初版事故记录把 `fast` 写成 360s，
        是因为测试里**手抄**了一遍算术（多算一次 max）⇒ 与真实日志对不上。
        ⇒ 表里的数必须来自真实函数。
        """
        assert _recon_floor(inner_after, 1500, ceil) == expected_outer, (
            f"{name}: 上界 {ceil} 的实际地板变了 ⇒ 事故记录里的表要一起更新")
        outer = _recon_floor(inner_after, 1500, ceil)
        assert outer - inner_after >= 240, (
            f"{name}: 余量 {outer - inner_after}s < 240s ⇒ 收尾动作可能被掐")

    def test_ceiling_never_relaxes_a_small_floor(self):
        """④ 档位只收紧、不放宽：480 的地板不得被抬到 900。"""
        assert _recon_floor(60, 480, 900) == 480, (
            "档位把 480 的地板**抬高**了 ⇒ 方向错了，档位只能收紧")

    def test_end_to_end_numbers_match_documented_recipe(self):
        """⛔ 与事故记录里那张表**逐格对齐**（防止文档与实现漂移）。

        表里的数来自**真实函数**（第一版手抄算术多算了一次 max ⇒ 与日志对不上）。
        """
        # 表行：不选档位（生产默认）⇒ 1500
        assert _recon_floor(1200, 1500, None) == 1500
        # 表行：low-noise（墙钟 900，内层同步压到 600）⇒ 900（余量 300）
        assert _recon_floor(600, 1500, 900) == 900
        # 表行：fast（墙钟 300，内层压到 60）⇒ 300（余量 240，**不是** 360）
        assert _recon_floor(60, 1500, 300) == 300

    def test_all_profiles_keep_outer_at_least_inner(self):
        """⛔ 逐个档位过一遍：外层 ≥ 内层，且地板 ≤ 该档位墙钟。"""
        from vulnclaw.core.scan_profiles import PROFILES

        for name, prof in PROFILES.items():
            ceil = prof.effective_recon_ceiling_s()
            if not ceil:
                continue
            inner_after = min(1200, max(60, int(ceil) - 300))
            outer = _recon_floor(inner_after, 1500, int(ceil))
            assert outer >= inner_after, f"档位 {name}: 外层 {outer} < 内层 {inner_after}"
            assert outer <= int(ceil), (
                f"档位 {name}: 地板 {outer} 超过档位墙钟 {ceil} ⇒ 上界没生效")


# ============================================================
# ⑤ 文档不得再教人写不存在的档位（文本判据 + 订正标注）
# ============================================================
class TestDocsNoPhantomProfile:
    """`--profile safe` 不存在；文档再教人这么写就会有人再绕路。

    对**历史事故记录**采取"加订正"而非"抹原文"（本项目看重错误结论留痕），
    所以判据是：要么已改正，要么**同处有订正标注**。
    """

    #: 走订正路线的文件（历史记录，保留原文 + 必须带订正标记）
    _ANNOTATED = {
        "docs/records/TASK_SCOPED_CONFIG_20261006.md": "订正",
        "docs/records/PHASE_BREAKDOWN_20261006.md": "订正",
        ".codebuddy/memory/2026-10-06.md": "订正",
        ".codebuddy/memory/MEMORY.md": "订正",
        # 2026-10-25：归档目录（逐字历史）不参与"活文件"判定，但**必须**带订正标注 ——
        # 这两条登记就是它的守卫（撤销订正 ⇒ marker 用例立刻红）。
        ".codebuddy/memory/archive/2026-10-early.md": "订正",
        ".codebuddy/memory/archive/MEMORY_DEEP_DIVE.md": "订正",
        ".codebuddy/memory/archive/2026-09.md": "订正",
    }

    #: 本守卫自身 + 变异验证脚本：它们**必须**引用错档位才能测试/守住它
    _SELF = {
        "tests/test_profile_and_recon_budget.py",
        "scripts/_mut_verify_profile_recon.py",
        # 2026-10-07（T1-2）：本批新增的两个文件同属"必须引用该字面量才能守住它"的类别
        #  —— test_batch1_disclosure_guards 断言 `.env` 不得教它、
        #     _mut_verify_batch1的 M11 变异就是"让 .env 重新教它"。
        # 两者都必须**原样写出** `--profile safe` 才有意义 ⇒ 按设计意图豁免。
        # ⚠️ 豁免的是"文件"，不是"文件里所有行" —— 仍受 marks 行内订正规则约束。
        "tests/test_batch1_disclosure_guards.py",
        "scripts/_mut_verify_batch1.py",
    }

    def _offending_lines(self) -> list[tuple[str, int, str]]:
        """返回**真正在教人用错档位**的行（而不是提到它并纠正它的行）。

        ⚠️ 两个必须避免的假红（本守卫第一版都犯了）：

        1. **不能按文件判定**：订正说明本身要引用 `--profile safe` 才能说清
           "这玩意不存在"。按文件判 ⇒ 订正被判成违规。
        2. **不能靠"上一行有订正"**：历史记录的订正是**加在段落里/下方**的
           （原文逐字保留是纪律），订正块与被订正行相隔几十行。
           ⇒ 对**已登记的历史记录文件**整体豁免，改由
             `test_historical_records_keep_correction_marker` 强制"必须带订正标记"
             （那个用例才是这批文件的守卫）；**其余文件**一律要求行内订正。
        """
        pat = re.compile(r"--profile\s+safe")
        marks = ("订正", "不存在", "另一条轴", "写错", "写成了", "不是本",
                 "原写", "原为", "非历史", "误", "错引用", "易被", "曾")
        out: list[tuple[str, int, str]] = []
        for base in (ROOT / "docs", ROOT / ".codebuddy", ROOT / "scripts",
                     ROOT / "src", ROOT / "tests"):
            if not base.exists():
                continue
            for p in base.rglob("*"):
                if p.suffix not in (".md", ".py", ".ps1", ".sh"):
                    continue
                rel = str(p.relative_to(ROOT)).replace("\\", "/")
                if rel in self._ANNOTATED or rel.startswith("docs/records/"):
                    continue          # 历史记录：由 marker 用例治理
                if rel.startswith(".codebuddy/memory/archive/"):
                    # 2026-10-25：归档目录与 docs/records/ **同性质** —— 它是历史日志的
                    # 逐字拼接（archive/README.md：「内容原样保留，未改写、未删段」），
                    # 改写归档等于篡改事故留痕。此前漏了这一类，2026-10-01~17 归档里
                    # 四处原文（含「我用 --profile safe」的现场记录）被判成"活文件在教错档位"。
                    # 与 docs/records/ 同口径：整体豁免"活文件"判定，改由
                    # `test_historical_records_keep_correction_marker` 强制必须带订正标注。
                    continue
                if rel in self._SELF:
                    continue          # 守卫/变异脚本自身必须引用它才能守住它
                try:
                    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                except Exception:  # noqa: BLE001 - [parse_toler] 单行解析失败只跳过
                    continue
                for i, line in enumerate(lines, 1):
                    if not pat.search(line):
                        continue
                    if any(m in line for m in marks):
                        continue          # 这行在纠正它，不是教人用它
                    out.append((rel, i, line.strip()[:110]))
        return out

    def test_no_live_file_teaches_phantom_profile(self):
        """⛔ 非历史文件不得**裸教** `--profile safe`（不存在的档位）。

        提到它是为了纠正它（行内带订正标记）—— 那种行放行。
        """
        offenders = [(r, i, s) for r, i, s in self._offending_lines()
                     if Path(r).resolve() != Path(__file__).resolve()]
        assert not offenders, (
            "这些行在教人用不存在的档位 `--profile safe`（且无行内订正标注）：\n  "
            + "\n  ".join(f"{r}:{i}: {s}" for r, i, s in offenders)
            + "\n⇒ 改成 --profile low-noise，或加订正标注说明该档位不存在")

    def test_env_example_does_not_teach_phantom_profile(self):
        """`.env.example` 是**模板**（会被照抄），绝不能教错档位。"""
        txt = (ROOT / ".env.example").read_text(encoding="utf-8")
        offenders = [i for i, line in enumerate(txt.splitlines(), 1)
                     if re.search(r"--profile\s+safe", line)
                     and "订正" not in line and "不存在" not in line]
        assert not offenders, f".env.example 仍在教 `--profile safe`：行 {offenders}"

    @pytest.mark.parametrize("rel,marker", sorted(_ANNOTATED.items()))
    def test_historical_records_keep_correction_marker(self, rel, marker):
        """历史记录里若仍出现 `--profile safe`，**必须同处有订正标注**。

        本项目看重"错误结论要留痕并标注订正"⇒ 不抹原文，但必须留订正。
        """
        p = ROOT / rel
        if not p.exists():
            pytest.skip(f"{rel} 不存在")
        txt = p.read_text(encoding="utf-8")
        if not re.search(r"--profile\s+safe", txt):
            pytest.skip(f"{rel} 已无该引用，无需订正标注")
        assert marker in txt, (
            f"{rel} 仍出现 `--profile safe` 但全文没有「{marker}」标注\n"
            "⇒ 要么改正，要么加订正说明（不得留一个无标记的错误结论）")

    def test_coupling_is_documented_somewhere(self):
        """P1-2 的耦合关系必须被写进文档/注释（今天反复踩坑的就是这个）。"""
        inc = (ROOT / "docs/records/incidents"
               / "2026-10-07-recon-floor-inner-timeout-coupling.md")
        assert inc.exists(), "缺 P1-2 事故记录（耦合关系必须留痕）"
        txt = inc.read_text(encoding="utf-8")
        for token in ("RECON_BUDGET_FLOOR_S", "DEEP_RECON_TIMEOUT_S"):
            assert token in txt, f"事故记录没提 {token} ⇒ 讲不清耦合"
        assert "max(" in txt, "事故记录没写出 max() 这个耦合点"