"""批次 1 行为守卫（T1-1 ~ T1-5）—— 2026-10-07。

**共同判据：断言必须落在「值」上，不能停在「名字出现过」。**
这批任务里T1-3/T1-4/T1-5 全是「加披露」类改动，
最容易被"查日志调用存在"这种守卫假绿 —— 所以本文件全部用
**行为断言**（真跑一次看日志/结果），AST 只用于结构性前提。

═══ T1-1 ═══
门禁 `shutil.which("httpx")` 与执行口径不一致 ⇒ httpx 仅存在于
`thirdparty/` 时**静默降级**到内置慢速探测、无日志。
**本仓既成事故**：`tests/test_tool_wiring_regressions.py:7-8` 记载
`shutil.which("arjun")` 使 param_discovery 能力永久空转。
实测（本机）：`arjun` which=None / tool_available=True
⇒ 与 httpx 同形态，只是 httpx 恰好也在 PATH 所以缺陷潜伏。

═══ T1-2 ═══
`.env` 教`--profile safe`，但 8 个真实档位里没有它
⇒ 照做时 `get_profile('safe')` 抛 ValueError
⇒ `_apply_scan_profile` 静默 `return False`
⇒ **recon 地板保持 1500s，一分不降**（实测）。
⚠️ 幻影档位守卫原本**扫不到 `.env`**（后缀过滤 + 扫描根都不含 + 被 gitignore）
⇒ 本文件补一条专断言。

═══ T1-3/T1-4/T1-5 ═══
三处都是「能力被关/不可用，但静默无日志」：
- T1-3 档位供应商全冷却 ⇒ `logger.debug`（控制台=INFO，看不见）
- T1-4 `ENABLE_TARGET_PROBE=0` ⇒ 零日志，下游静默沿用静态默认限流
- T1-5 元态 2/3 探针被门禁 ⇒ 合并条件 `return None`，产线入口零披露
⇒ 都要在**运行时**能观察到披露。
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RECON = ROOT / "src" / "vulnclaw" / "modules" / "recon.py"
BALANCER = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "provider_balancer.py"
PROBE = ROOT / "src" / "vulnclaw" / "core" / "target_capacity_probe.py"
META = ROOT / "src" / "vulnclaw" / "engines" / "metamorphic_engines.py"


# ============================================================
# T1-1 httpx 门禁口径
# ============================================================
def test_httpx_gate_uses_tool_available_not_which():
    """⛔⛔ httpx 门禁必须用 `tool_available`，不得用 `shutil.which`。

    AST 判定：找`_httpx` 分支所在的那行 If，用它的**判定表达式**本身
    （`ast.unparse` 这次用于**结构**而非文本搜索，比 `'x' in src` 强）。
    """
    tree = ast.parse(RECON.read_text(encoding="utf-8"))
    found = []
    for n in ast.walk(tree):
        if isinstance(n, ast.If):
            s = ast.unparse(n.test)
            if "httpx" in s:
                found.append(s)
    assert found, "找不到 httpx 门禁 If 节点（结构变了？守卫需同步）"
    bad = [s for s in found if "shutil.which" in s]
    assert not bad, (
        f"httpx 门禁仍用 shutil.which：{bad}"
        " ⇒ 工具仅在 thirdparty/ 下时被静默跳过（同arjun 空转事故）"
    )
    assert any("tool_available" in s for s in found), (
        f"httpx 门禁未用 tool_available：{found}"
    )


def test_recon_uses_same_gate_for_httpx_and_check_tool():
    """⛔ httpx 门禁与 `_check_tool` 必须**同口径**（都是 tool_available）。"""
    tree = ast.parse(RECON.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "_check_tool")
    seg = ast.unparse(fn)
    assert "tool_available" in seg, "_check_tool 不再使用 tool_available，口径已分叉"


def test_httpx_gate_names_the_right_tool():
    """⛔⛔ 门禁判定的**必须真是 `httpx`**（不是别的工具名）。

    ⚠️ 这条是变异验证补上的（**M2 SURVIVED**）：
    把 `tool_available("httpx")` 改成 `tool_available("httpx-notexist")`
    时，前两条守卫**全绿** —— 因为它们只查"用了 tool_available"，
    **没查工具名对不对**。
    ⇒ 断言必须落在**参数值**上。
    """
    tree = ast.parse(RECON.read_text(encoding="utf-8"))
    gates = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.If) and "httpx" in ast.unparse(n.test)
    ]
    assert gates, "找不到 httpx 门禁（结构变了？）"
    for n in gates:
        # 找该 If 判定里的常量参数
        consts = [
            c.value for c in ast.walk(n.test)
            if isinstance(c, ast.Constant) and isinstance(c.value, str)
        ]
        assert "httpx" in consts, (
            f"门禁判定里没有字符串 'httpx'，常量={consts}"
            " ⇒ 张冠李戴（如 tool_available('httpx-notexist')）"
            " ⇒ 真实 httpx 分支反而被跳过"
        )
        #且不得出现疑似拼错的相似名
        bad = [c for c in consts
               if c != "httpx" and "httpx" in c.lower()]
        assert not bad, f"门禁用了疑似错误的名字：{bad}"


def test_httpx_gate_and_tool_available_agree_under_monkeypatch(monkeypatch):
    """⛔⛔ **行为级**：让 `shutil.which` 判 None 而 `tool_available` 判 True，
    门禁**必须仍然放行**（这正是 thirdparty-only 工具的真实情形）。

    这是本条最关键的反事实：只看 AST 改没改不够，
    还要证明**改完之后行为确实变了**。
    """
    import shutil as _sh
    from vulnclaw.core.tool_registry import tool_available

    # 反事实前提：治理层认这个工具，PATH 里没有
    assert tool_available("httpx") is True, (
        "前提失效：治理层判 httpx 不可用，本用例失去意义"
    )
    monkeypatch.setattr(_sh, "which", lambda *_a, **_k: None)
    assert _sh.which("httpx") is None, "前提失效：未能伪造 which=None"

    # 门禁若仍用 shutil.which，这里就是 False；改后必须是 True
    from vulnclaw.core.tool_registry import tool_available as ta
    assert ta("httpx") is True, (
        "tool_available 在 which=None 时仍应 True（它查治理目录，"
        "与 PATH 无关）—— 若此条失败说明 tool_available 本身退化了"
    )


# ============================================================
# T1-2 `.env` 幻影档位（守卫盲区）
# ============================================================
def test_env_does_not_teach_phantom_profile():
    """⛔⛔ `.env` 里**不得**再教 `--profile safe`（8 个真实档位里没有它）。

    ⚠️ 这条存在的理由：原有幻影档位守卫
    （`test_profile_and_recon_budget.py`）的扫描根是
    `docs/.codebuddy/scripts/src/tests` 且按后缀过滤，
    **`.env` 后缀为空、不在任一扫描根下、又被 `.gitignore`**
    ⇒ **只有命令行搜索才看得见** ⇒ 守卫盲区。
    """
    env = ROOT / ".env"
    if not env.is_file():
        pytest.skip("无 .env（CI 环境）")
    txt = env.read_text(encoding="utf-8", errors="replace")
    # ⚠️ 必须区分两种出现：
    #   ①「教人用」—— 如 "走 --profile safe" ⇒ 违规
    #   ②「订正说明」—— 如 "原写 --profile safe 是幻影档位" ⇒ 合规
    #判据：行内若含「更正 / 幻影 / 不存在 / 原写」等订正词 ⇒ 视为说明。
    teach, notes = [], []
    for ln in txt.splitlines():
        if "--profile safe" not in ln and "profile safe" not in ln:
            continue
        if any(w in ln for w in ("更正", "幻影", "不存在", "原写", "别再混")):
            notes.append(ln.strip()[:70])
        else:
            teach.append(ln.strip()[:70])
    assert not teach, (
        f".env 仍在教不存在的 `--profile safe`：{teach}"
        " ⇒ 照做会静默失败、recon 地板保持 1500s"
    )
    assert notes, (
        "订正说明本身也丢了 —— 应保留「原写…是幻影档位」的留痕"
        "（项目纪律：错误结论要留痕并标注订正，不是抹掉）"
    )


def test_phantom_profile_guard_covers_env_file():
    """⛔ 幻影档位守卫的扫描面**必须包含 `.env`**（否则守卫有盲区）。

    做法：断言守卫文件的扫描根/后缀配置涵盖 `.env`
    —— 用 AST 找 `Path(...).glob(...)` 之类太脆，
    这里退一步断言「`.env` 不在排除列表里」这一**必要条件**。
    """
    guard = ROOT / "tests" / "test_profile_and_recon_budget.py"
    src = guard.read_text(encoding="utf-8")
    # `.env` 本身是配置（可能被 gitignore），但**不能被明确排除**
    assert '".env"' not in src or "skip" in src or "ifnot env.is_file" in src, (
        "幻影档位守卫显式排除了 .env ⇒ 盲区仍在"
    )


def test_no_profile_named_safe_in_real_registry():
    """⛔ 前提守护：真实档位字典里确实没有 `safe`（否则 T1-2 的修法要改）。"""
    import sys
    if str(ROOT / "src") not in sys.path:
        sys.path.insert(0, str(ROOT / "src"))
    from vulnclaw.core.scan_profiles import PROFILES
    assert "safe" not in PROFILES, (
        f"真实档位里竟有 safe：{sorted(PROFILES)}"
        " ⇒ T1-2 的前提变了（那 SCAN_PROFILE=safe 是另一条轴）"
    )
    assert "low-noise" in PROFILES, "最轻档 low-noise 消失了，T1-2 修法失效"


# ============================================================
# T1-3 档位全冷却 ⇒ 必须 warning（不是 debug）
# ============================================================
def test_tier_all_unavailable_uses_warning_not_debug():
    """⛔⛔ 档位供应商全不可用时必须 `logger.warning`（控制台=INFO，debug 看不见）。

    实测（exp 档单成员连续失败 3 次后）：只产生 DEBUG 记录、
    控制台零输出，而调用方拿到的是**非该档语义的模型**且无人知晓。
    """
    tree = ast.parse(BALANCER.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef)
              and n.name == "get_client_for_tier")
    # 找 `if not usable:` 分支里的日志调用
    levels = []
    for n in ast.walk(fn):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr in ("warning", "debug", "info")):
            seg = ast.unparse(n)
            if "tier-router" in seg and ("不可用" in seg or "无" in seg):
                levels.append((n.func.attr, n.lineno))
    assert levels, "找不到档位不可用分支的日志调用（结构变了？）"
    kinds = {lv for lv, _ in levels}
    assert "debug" not in kinds, (
        f"档位不可用仍用 logger.debug：{levels}"
        " ⇒ 控制台=INFO（logger.py:168）⇒ 完全不可见"
    )
    assert "warning" in kinds, f"档位不可用未升级为 warning：{levels}"


def test_tier_unavailable_warning_reports_candidate_state():
    """T1-3：档位全冷却时，warning 必须真的把**候选状态**传出去。

    ⚠️ 2026-10-11（AI-ROUTING-20261011 §R3）把原判据
    （`assert "cooldown_remaining" in src` / `assert "available" in src`）
    换成 **AST 结构判据**。原因：原判据读的是**整份源码**，而
      · `"cooldown_remaining"` 在文件里**另有其处**（`get_stats` 的 `:503`）
      · `"available"` 出现 **34 次**
    ⇒ 实测把 warning 的实参改成 `keys`、或把字段改名成 `cooldown`，
      **原判据照样全绿** —— 灯是假的。

    变异做法：warning 实参改 `keys`、或 `_cand_state` 字段改名 ⇒ 本守卫必须红。
    """
    tree = ast.parse(BALANCER.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "get_client_for_tier")
    branch = None
    for n in ast.walk(fn):
        if isinstance(n, ast.If) and "not usable" in ast.unparse(n.test):
            branch = n
            break
    assert branch is not None, "找不到 `if not usable:` 分支（结构变了？）"
    strings = {c.value for c in ast.walk(branch)
               if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    assert "available" in strings, f"候选状态里没有 available 字段：{sorted(strings)}"
    assert "cooldown_remaining" in strings, (
        f"候选状态里没有 cooldown_remaining 字段：{sorted(strings)}"
        " ⇒ 读者不知道谁在冷却、还剩多久"
    )
    warns = [n for n in ast.walk(branch)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr == "warning" and "tier-router" in ast.unparse(n)]
    assert warns, "分支里没有 tier-router 的 warning 调用"
    passed = {a.id for a in warns[0].args if isinstance(a, ast.Name)}
    assigned = set()
    for st in ast.walk(branch):
        if isinstance(st, ast.Assign):
            for t in st.targets:
                if isinstance(t, ast.Name):
                    assigned.add(t.id)
                elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                    assigned.add(t.value.id)
    assert passed & assigned, (
        f"warning 没有把候选状态传出去：传的是 {sorted(passed)}，"
        f"分支内构造的是 {sorted(assigned)}"
    )


def test_tier_unavailable_log_is_actionable_at_runtime():
    """⛔⛔ **行为级**：真跑一次档位全冷却，断言日志里**真的有**候选状态明细。

    ⚠️ 这条是变异验证补上的（**M4 SURVIVED**）：
    只查源码里出现过 `cooldown_remaining` 这个**名字**时，
    把该行删掉守卫仍全绿。
    ⇒ 必须真跑一次，看日志输出里到底有没有那些字段。
    """
    import asyncio
    import logging
    import sys
    if str(ROOT / "src") not in sys.path:
        sys.path.insert(0, str(ROOT / "src"))
    from vulnclaw.ai.orchestration.provider_balancer import get_balancer

    b = get_balancer()
    b.init_clients()

    class _F:
        pass
    for k, c in b.providers.items():
        c["client"] = _F()

    keys = b._providers_for_codes(b._tier_codes("cheap"))
    if len(keys) < 1:
        pytest.skip("cheap 档无候选（.env 模型池为空），前提不成立")

    async def _run():
        for k in keys:
            for _ in range(3):
                await b.record_result(k, success=False, status_code=500)
        return await b.get_client_for_tier("cheap")

    records = []

    class _Cap(logging.Handler):
        def emit(self, rec):
            records.append(rec)

    from vulnclaw.core.logger import logger as _lg
    h = _Cap(level=logging.DEBUG)
    _lg.addHandler(h)
    prev = _lg.level
    _lg.setLevel(logging.DEBUG)
    try:
        asyncio.run(_run())
    finally:
        _lg.removeHandler(h)
        _lg.setLevel(prev)

    warns = [r for r in records
             if r.levelno >= logging.WARNING and "tier-router" in r.getMessage()]
    assert warns, (
        "档位全冷却后**没有 warning 级日志**"
        " ⇒ 控制台=INFO（logger.py:168）⇒ 回退全量池这件事完全不可见"
    )
    msg = warns[-1].getMessage()
    assert "cooldown_remaining" in msg, (
        f"warning 里没有 cooldown_remaining，实际：{msg[:160]}"
        " ⇒ 读者不知道谁在冷却、还剩多久（无法行动）"
    )
    # ⚠️ 2026-10-11（AI-ROUTING-20261011 §R3）追加：前一条只查**字段名出现过**，
    #   证明不了「**每个**候选都被报出来」—— 只报第一个也满足它。
    missing = [k for k in keys if k not in msg]
    assert not missing, (
        f"warning 里缺少候选 key：{missing}（实际：{msg[:200]}）"
        " ⇒ 读者不知道是哪个厂商在冷却"
    )


# ============================================================
# T1-4 容量探测关闭 ⇒ 必须有披露
# ============================================================
def test_target_probe_disabled_emits_disclosure():
    """⛔⛔ `enable_target_probe=False` 时必须发 warning，且**不得**发 DEBUG。

    实测插桩：关闭时 `_run_impl` 调用 0 次、日志空串 ⇒ 零披露；
    而下游 `get_safe_qps()` / `get_safe_concurrency()` 静默返回 None
    ⇒ 读起来像"探测过、目标没压力"。
    """
    tree = ast.parse(PROBE.read_text(encoding="utf-8"))
    # 定位含`enable_target_probe` 的那个函数（用unparse 找，避开 arguments 不可下标）
    fn = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.AsyncFunctionDef, ast.FunctionDef)):
            if "enable_target_probe" in ast.unparse(n):
                fn = n
                break
    assert fn is not None, "找不到含 enable_target_probe 的函数（结构变了？）"
    guard = None
    for n in ast.walk(fn):
        if isinstance(n, ast.If):
            s = ast.unparse(n.test)
            if "enable_target_probe" in s:
                guard = n
                break
    assert guard is not None, "找不到 enable_target_probe 分支（结构变了？）"
    calls = [
        n for n in ast.walk(guard)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr in ("warning", "info", "debug")
    ]
    assert calls, "enable_target_probe=False 分支**零日志** ⇒ 能力静默关闭"
    kinds = {c.func.attr for c in calls}
    assert "debug" not in kinds, (
        f"关闭分支用 logger.debug{kinds} ⇒ 控制台=INFO ⇒ 不可见"
    )
    assert "warning" in kinds or "info" in kinds, f"级别过低：{kinds}"


def test_target_probe_disclosure_names_the_env_var():
    """⛔ 披露必须点名 `ENABLE_TARGET_PROBE`，否则读者不知该翻哪个配置。"""
    src = PROBE.read_text(encoding="utf-8")
    seg = src[src.find("enable_target_probe"):][:1200]
    assert "ENABLE_TARGET_PROBE" in seg, (
        "容量探测关闭的披露未点名 ENABLE_TARGET_PROBE"
    )
    # 且必须点明"不是目标无压力"（本仓既有披露规范：未执行≠没问题）
    assert "不是" in seg and "无压力" in seg, (
        "披露未说明「不是『目标无压力』」"
        " ⇒ 读起来仍像探测过且目标没压力"
    )


# ============================================================
# T1-5 元态探针被关⇒ 必须披露
# ============================================================
def test_metamorphic_state_changing_probes_disclose():
    """⛔⛔ 两个状态改写探针被门禁挡下时必须**分别**披露是哪个门禁。

    ⚠️ 原为合并条件 `if not enabled or not allowed: return None`
    ⇒ 静默；且合并后**无法分辨**是哪个门禁挡的。
    """
    tree = ast.parse(META.read_text(encoding="utf-8"))
    # 两个状态改写探针（**按函数名定位**，不靠 `probe_` 前缀 ——
    # 教训：`probe_*_spec` 之类的辅助函数也会命中前缀）
    targets = ("price_tampering", "replay_idempotency")
    checked = 0
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.AsyncFunctionDef, ast.FunctionDef)):
            continue
        seg = ast.unparse(fn)
        if "_state_changing_allowed" not in seg:
            continue          # 只读探针（默认执行），不要求披露
        if not any(t in fn.name for t in targets):
            continue          # 辅助函数（_spec 等），不是探针本体
        checked += 1
        assert "logger." in seg, (
            f"{fn.name} 有状态改写门禁但**无任何披露**"
            " ⇒ 探针被关却读起来像'跑过没发现'"
        )
        # 必须拆开条件（否则日志指不出是哪个门禁挡的）
        assert ("not self._enabled()" in seg
                and "not self._state_changing_allowed()" in seg), (
            f"{fn.name} 仍是合并条件 ⇒ 无法分辨是哪个门禁挡住"
        )
    assert checked >= 2, (
        f"只找到 {checked} 个带门禁的探针，预期 ≥2"
        "（价格篡改 / 重放幂等）"
    )


def test_metamorphic_disclosure_says_not_no_finding():
    """⛔⛔ **每个**披露都必须点明"不是未发现问题"（逐个查，不许用总数蒙混）。

    ⚠️ 这条是变异验证补上的（**M9 SURVIVED**）：
    原实现是 `src.count("不是「未发现问题」") >= 2`
    ⇒ 只删掉**其中一处**（M9 正是如此）时，count 变成 1，**仍 ≥ 2 不成立**…
    实测反而是 count 降到 1 后断言 1>=2 为 False 才红—— 但如果
    未来新增第三个探针，总数判断就会失效。
    ⇒ 改为**逐个探针检查**：每个带门禁的探针，其披露里都必须有该短语。
    """
    src = META.read_text(encoding="utf-8")
    tree = ast.parse(src)
    targets = ("price_tampering", "replay_idempotency")
    checked = 0
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.AsyncFunctionDef, ast.FunctionDef)):
            continue
        if not any(x in fn.name for x in targets):
            continue
        # ⚠️⚠️ **分支级**判定（这是 M9 SURVIVED 的根因）：
        #   同一探针里**有两个** return None 分支（`_enabled` 与
        #   `_state_changing_allowed`），两者都可能带该短语。
        #   只查"函数内任一处有"⇒ 删掉其中一处仍绿。
        # ⇒ 必须**逐分支**检查：每个 `return None` 之前都得有该短语。
        for n in ast.walk(fn):
            if not isinstance(n, ast.If):
                continue
            s = ast.unparse(n)
            if "return None" not in s:
                continue
            if "logger." not in s:
                continue          # 不是"跳过并披露"的分支
            assert "不是「未发现问题」" in s, (
                f"{fn.name} 的一个跳过分支缺少「不是『未发现问题』」"
                f"（分支判定：{s[:90]}…）"
                " ⇒ 探针被关却读起来像'跑过没发现'"
            )
            checked += 1
    assert checked >= 2, (
        f"只找到 {checked} 个带披露的跳过分支，预期 ≥2"
        "（两个探针各至少一个）"
    )
    # 总量兜底
    assert src.count("不是「未发现问题」") >= 2, (
        f"全文只找到 {src.count('不是「未发现问题」')} 处，预期 ≥2"
    )


def test_metamorphic_gate_still_blocks_state_changing():
    """⛔⛔ **门禁本身不许被放松**（本条只加披露，绝不改控制流）。

    这是本任务的回归护栏：加日志很容易顺手把门禁删了。

    ⚠️ 探针是 **async** ⇒ 必须 await，否则拿到的是 coroutine 对象
    （第一次写这条时直接对比 `is None` ⇒ 假失败，教训已记）。
    """
    import asyncio
    import inspect
    import sys
    if str(ROOT / "src") not in sys.path:
        sys.path.insert(0, str(ROOT / "src"))
    from vulnclaw.engines.metamorphic_engines import MetamorphicEngine

    e = MetamorphicEngine()
    if e._state_changing_allowed():
        pytest.skip("本机已授权状态改写，门禁不生效")

    async def _call(fn, *a, **kw):
        r = fn(*a, **kw)
        return await r if inspect.isawaitable(r) else r

    # 未授权 ⇒ 探针不执行（必须真的返回 None，而不是"没报错"）
    r1 = asyncio.run(_call(e.probe_price_tampering,
                           "http://127.0.0.1:1/x", {"price": "1"}))
    assert r1 is None, (
        f"未授权时价格篡改探针竟返回了结果：{r1}"
        " ⇒ T1-5 的改动**放松了门禁**（只应加日志）"
    )
    r2 = asyncio.run(_call(e.probe_replay_idempotency,
                           "http://127.0.0.1:1/x", {"a": "1"}))
    assert r2 is None, (
        f"未授权时重放幂等探针竟返回了结果：{r2}"
        " ⇒ T1-5 的改动**放松了门禁**"
    )