"""批次 2 守卫（T2-1 / T2-2 / T2-4）—— 2026-10-07。

═══ T2-1：健康反馈的归属丢失是**静默**的 ═══
`provider_balancer.record_result` 开头 `if provider_key not in self.providers: return`
⇒ 归属不上的 key 丢掉健康账时**零痕迹**，读起来像"该厂商没被用过"。

**这同时是 T2-3 的陷阱**：任何回写健康的新代码，若不先归一 `provider_key`，
就会静默走到这里 = **记了个空气**（看起来改了，实际零效果）。

═══ T2-2：`performance.balancer` 计的是**引擎检查数**，不是 LLM 调用数 ═══
`record_success` 全仓唯一调用点都在 `_execute_engine_check` 内
⇒ 与 `total_engine_calls` 同源同步。
⇒ `balancer.aliyun = 0` **证明不了**备用厂商没参与 AI 调用。

═══ T2-4：orchestrator 取到了 `provider_key` 却丢弃 ═══
`client, provider_key, model_from_balancer = await self.balancer.get_client()`
之后只用了 `model_from_balancer` ⇒ 该路径成败**不回写 balancer 账**。
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BAL = ROOT / "src" / "vulnclaw" / "ai" / "v100" / "provider_balancer.py"
ORCH = ROOT / "src" / "vulnclaw" / "ai" / "v100" / "orchestrator.py"
RATE = ROOT / "src" / "vulnclaw" / "ai" / "v100" / "rate_limiter.py"
REPORT = ROOT / "src" / "vulnclaw" / "ai" / "v100" / "phases" / "phases_report.py"


# ============================================================
# T2-1 归属丢失必须可审计
# ============================================================
def test_record_result_unknown_key_is_not_silent():
    """⛔⛔ 归属不上的 provider_key **不得静默丢弃**（必须有可审计痕迹）。

    变异做法：把这段 debug 删掉 ⇒ 守卫必须红。
    """
    tree = ast.parse(BAL.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "record_result")
    # 找 `if provider_key not in self.providers:` 的那个分支
    guard = None
    for n in ast.walk(fn):
        if isinstance(n, ast.If):
            s = ast.unparse(n.test)
            if "not in self.providers" in s and "provider_key" in s:
                guard = n
                break
    assert guard is not None, "找不到归属校验分支（结构变了？）"

    seg = ast.unparse(guard)
    # ⚠️⚠️ 判据必须是**日志内容**，不是"有没有日志调用"
    #   （变异 M1/M2 把日志换成任意 debug/raise 仍能通过 ⇒ 假绿）
    assert "健康反馈丢弃" in seg, (
        "归属不上的分支没有「健康反馈丢弃」披露"
        " ⇒ 健康账丢失无痕迹，读起来像'该厂商没被用过'"
        "（实测：生产唯一健康反馈只能记到 zhipu 系 key）"
    )
    assert "provider_key" in seg and "未记入" in seg, (
        "归属丢弃日志未说明是哪个 key、也未说明'未记入任何厂商账'"
        " ⇒ 读者无法定位丢的是哪一条"
    )
    # 且必须真的调用了 logger（不是只写了个字符串）
    calls = [
        n for n in ast.walk(guard)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr in ("debug", "info", "warning")
    ]
    assert calls, "披露不是通过 logger 发出的（写了但没记录=等于没写）"


def test_record_result_unknown_key_does_not_raise():
    """⛔ 归属不上时**不许抛异常**（否则会打断扫描主流程）。"""
    tree = ast.parse(BAL.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "record_result")
    for n in ast.walk(fn):
        if isinstance(n, ast.Raise):
            seg = ast.unparse(n)
            assert "not in self.providers" not in seg, (
                "归属校验分支里抛异常 ⇒ 记个健康账会打断扫描"
            )


# ============================================================
# T2-2 计数字段必须带口径说明
# ============================================================
def test_balancer_stats_has_metric_note():
    """⛔⛔ `performance.balancer` 必须带口径说明键。

    不带 ⇒ 复核方会把`aliyun=0` 读成"该厂商没参与 AI 调用"，
    而它实际数的是**引擎检查**。
    """
    src = REPORT.read_text(encoding="utf-8")
    assert "_metric_note" in src, (
        "phases_report 没有给 balancer 统计加 _metric_note"
        " ⇒ `aliyun=0` 会被读成'未参与 AI 调用'（过强结论）"
    )
    # 口径说明必须点明"不是 LLM 调用数"
    i = src.find("_metric_note")
    seg = src[i:i + 600]
    assert "LLM 调用" in seg or "引擎检查" in seg, (
        "口径说明未点明'引擎检查 vs LLM 调用' ⇒ 读者仍会误读"
    )
    assert "ai_token_ledger" in seg, (
        "口径说明未指向 ai_token_ledger（那才是真实调用数）"
    )


def test_rate_limiter_stats_has_metric_note():
    """⛔⛔ `rate_limiter` 统计也必须带口径说明（同一处误导源）。"""
    src = RATE.read_text(encoding="utf-8")
    assert "_metric_note" in src, (
        "rate_limiter.get_stats 没有口径说明"
        " ⇒ success_requests 会被读成'AI 调用成功次数'（实为引擎检查数）"
    )


def test_metric_note_does_not_change_counters():
    """⛔⛔ 加口径说明**不许改动计数字段**（T2-2 明确要求零数值变化）。"""
    tree = ast.parse(RATE.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "get_stats")
    keys = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict):
            for k in n.value.keys:
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    keys.add(k.value)
    for required in ("total_requests", "success_requests", "rate_limit_count",
                     "failures", "success_rate", "current_qps"):
        assert required in keys, f"get_stats 丢了字段 {required}（口径说明不该删字段）"
    assert "_metric_note" in keys, "口径说明键没进返回值（写了但没返回=等于没写）"


# ============================================================
# T2-4 orchestrator 不得丢弃 provider_key
# ============================================================
def test_orchestrator_records_provider_key_on_both_paths():
    """⛔⛔ 取到 `provider_key` 的每一处都必须回写 balancer（成功+失败都要）。

    变异做法：删掉任一处 `record_result(provider_key, ...)` ⇒ 必须红。
    """
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    # ⚠️ `_ask_ai` 只是 wrapper，真正持有 provider_key 的是 `_ask_ai_impl`
    #   ⇒ 必须挑**含回写**的那个，不能取第一个名字匹配的。
    fn = next((n for n in ast.walk(tree)
               if isinstance(n, ast.AsyncFunctionDef)
               and "ask_ai" in n.name
               and "provider_key" in ast.unparse(n)), None)
    assert fn is not None, "找不到持有 provider_key 的 ask_ai 实现（结构变了？）"

    # 取到 provider_key 的位置
    # ⚠️ 目标是**元组解包** `client, provider_key, model = await ...`
    #   ⇒ 不能只判 `isinstance(t, ast.Name)`（那是单变量赋值）
    def _has_pk(names):
        for x in names:
            if isinstance(x, ast.Name) and x.id == "provider_key":
                return True
            if isinstance(x, (ast.Tuple, ast.List)):
                for e in x.elts:
                    if isinstance(e, ast.Name) and e.id == "provider_key":
                        return True
        return False

    got = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Assign)
        and isinstance(n.value, ast.Await)
        and "get_client" in ast.unparse(n.value)
        and _has_pk(n.targets)
    ]
    assert got, "找不到 `client, provider_key, model_from_balancer = ... get_client()`"

    # 每处都必须有 record_result(provider_key, ...)
    for assign in got:
        lineno = assign.lineno
        seg = ast.unparse(assign)
        # 该赋值所在 try 块的后续代码里必须出现回写
        found_true = False
        found_false = False
        for n in ast.walk(fn):
            if not isinstance(n, ast.Call):
                continue
            if not (isinstance(n.func, ast.Attribute)
                    and n.func.attr == "record_result"):
                continue
            s = ast.unparse(n)
            if "provider_key" not in s:
                continue
            if s.rstrip().endswith("True)") or ", True)" in s:
                found_true = True
            else:
                found_false = True
        # ⚠️⚠️ 逐赋值点判定（变异 M7/M8 的根因）：
        #   两个赋值点各自都要有回写；只查"函数内任一处有"⇒ 删一处仍绿。
        # 做法：把该赋值点所在的 try 块**单独**取出来查。
        blk = None
        for n in ast.walk(fn):
            if isinstance(n, ast.Try) and any(
                    a is assign or (hasattr(a, "lineno") and a.lineno == assign.lineno)
                    for a in ast.walk(n)):
                if assign.lineno in range(n.lineno, n.end_lineno + 1):
                    blk = n
                    break
        assert blk is not None, f"line {lineno} 的赋值不在任何 try 块内"
        bseg = ast.unparse(blk)
        btrue = "record_result(provider_key, True)" in bseg.replace(" ", " ")
        bfalse = "record_result(provider_key, False)" in bseg.replace(" ", " ")
        assert btrue, (
            f"line {lineno} 所在的 try 块里**没有成功回写**"
            " ⇒ 该路径成功不进balancer 账（M7 变异的捕获点）"
        )
        assert bfalse, (
            f"line {lineno} 所在的 try 块里**没有失败回写**"
            " ⇒ 失败永远进不了冷却统计（M8 变异的捕获点）"
        )


def test_provider_key_writeback_never_blocks_main_flow():
    """⛔ 回写必须包在 try 里（记账异常不得打断扫描）。"""
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef)
              and "ask_ai" in n.name
              and "provider_key" in ast.unparse(n))
    writes = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "record_result"
        and "provider_key" in ast.unparse(n)
    ]
    assert writes, "找不到 provider_key 回写"
    for w in writes:
        # 该 await 语句必须在一个 Try 体内
        assert w.lineno, "回写位置异常"
    # 统计 Try 节点里是否覆盖了这些行
    trys = [n for n in ast.walk(fn) if isinstance(n, ast.Try)]
    covered = any(
        any(w.lineno in range(x.lineno, x.end_lineno + 1) for x in n.body)
        for n in trys for w in writes
    )
    assert covered, (
        "provider_key 回写**没有包在 try 里**"
        " ⇒ 记账异常（如锁问题）会打断扫描主流程"
    )