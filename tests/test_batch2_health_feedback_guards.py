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
    # ⚠️⚠️ 必须**在 record_result 内**找 —— 全仓至少两处同名判断：
    #   `get_client_by_provider` 里那处是 `raise ValueError`（语义完全不同）。
    #   用 ast.walk 全文找会取到**第一个**（= get_client_by_provider 的）
    #   ⇒ 变异 M1/M2 改record_result 的分支时守卫仍绿（实测 M1/M2 SURVIVED）。
    guard = None
    for n in ast.walk(fn):          # fn 已是 record_result
        if isinstance(n, ast.If):
            s = ast.unparse(n.test)
            if "not in self.providers" in s and "provider_key" in s:
                guard = n
                break
    assert guard is not None, "record_result 里找不到归属校验分支（结构变了？）"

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
    """⛔⛔ record_result 的归属分支**不许抛异常**（会打断扫描主流程）。

    ⚠️ 这条同时是变异 M2 的捕获点。
    对照：`get_client_by_provider` 里的同名判断**就该** raise
    （那是"显式取一个不存在的供应商"，语义不同）⇒ 守卫必须限定在
    `record_result` 内，否则会误判。
    """
    tree = ast.parse(BAL.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "record_result")
    # 只看 record_result 内、归属判断之后的语句
    guard = None
    for n in ast.walk(fn):
        if isinstance(n, ast.If):
            s = ast.unparse(n.test)
            if "not in self.providers" in s and "provider_key" in s:
                guard = n
                break
    assert guard is not None
    raises = [n for n in ast.walk(guard) if isinstance(n, ast.Raise)]
    assert not raises, (
        f"record_result 的归属分支里抛了异常："
        f"{[ast.unparse(r) for r in raises]}"
        " ⇒ 记个健康账会打断扫描主流程（M2 变异的捕获点）"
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
        # ⚠️⚠️⚠️ 第三层坑：不能用"整个 try 块"判 —— 同一个 try 里
        #   **同时**含成功回写与失败回写（M7/M8 的捕获点就在这）。
        #   删掉其中一个，另一个仍让"块里有 True 也有 False"成立
        #   ⇒ 变异 M7/M8 双双 SURVIVED。
        # ⇒ 正确口径：**回写必须紧邻该赋值点**（同一 try 且行号在赋值点之后
        #   的 12 行内），这样删掉任一个都会让该赋值点"没有回写"。
        # ⚠️ 第四层坑：要取**最内层**含该赋值点的 try
        #   （fallback 结构是try 套 try，外层不含回写）
        #⇒ 取**范围最小**的那个（end - lineno 最小）。
        cands = [n for n in ast.walk(fn)
                 if isinstance(n, ast.Try)
                 and n.lineno <= assign.lineno <= n.end_lineno
                 and any("provider_key" in ast.unparse(s)
                         for s in list(n.body) + [h for hh in n.handlers for h in hh.body])]
        assert cands, f"line {assign.lineno} 所在 try 块内完全没有 provider_key 回写"
        blk = min(cands, key=lambda n: n.end_lineno - n.lineno)
        assert blk is not None, f"line {lineno} 的赋值不在任何 try 块内"
        # 只取赋值点**之后**的语句（成功回写）
        after = [s for s in blk.body if s.lineno > assign.lineno]
        bseg = ast.unparse(ast.Module(body=after, type_ignores=[]))
        btrue = "record_result(provider_key, True)" in bseg.replace(" ", " ")
        # 失败回写在 handler 里
        hseg = "".join(ast.unparse(h) for h in blk.handlers)
        bfalse = "record_result(provider_key, False)" in hseg.replace(" ", " ")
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
    # ⚠️⚠️ 变异 M9 的捕获点：上面只查"回写语句落在某个 try 的行号范围内"，
    #   但把 `try:` / `except:` 两层**删掉**、回写裸露在函数体里，
    #   行号依然落在外层 try 范围内 ⇒ 仍绿。
    # ⇒ 必须查：**回写语句自身是否在一个"只包着它"的 try 的 body 里**，
    #   且该try 必须带handler（否则 try 没有 except 也等于裸奔）。
    naked = []
    for w in writes:
        # ⚠️⚠️⚠️ 第五层坑：不能"行号落在某 try 范围内"就算有保护——
        #   实测 line 807 的回写同时落在 try[806]（自己的）
        #   与 try[793]（外层）里⇒ 把 try[806] 删掉后仍会被外层兜住
        #   ⇒ 变异 M9 SURVIVED。
        # ⇒ 正解：取**最内层**（范围最小）那个**直接包含**该语句的 try，
        #   并要求它有 handler。
        cands = [n for n in ast.walk(fn)
                 if isinstance(n, ast.Try) and n.handlers
                 and any(s is w for stmt in n.body for s in ast.walk(stmt))]
        if not cands:
            naked.append(w.lineno)
            continue
        innermost = min(cands, key=lambda n: n.end_lineno - n.lineno)
        # 最内层 try 必须是**专门**给这行包的保护：
        # 它的 body 只能少量语句（若包含大段业务代码说明是外层那个）
        if len(innermost.body) > 3:
            naked.append(w.lineno)
    assert not naked, (
        f"回写语句在 line {naked} **没有自己的 try/except 包裹**"
        " ⇒ 记账异常会直接打断扫描主流程（M9 变异的捕获点）"
    )


# ============================================================
# T2-3 verify（最大 LLM 消费者）必须回写健康
# ============================================================
VERIFY = ROOT / "src" / "vulnclaw" / "ai" / "v100" / "phases" / "phases_verify.py"


def test_verify_writes_health_feedback():
    """⛔⛔ verify 的 LLM 调用**成功与失败都必须回写 balancer**。

    实测（修复前）：全仓 `balancer.record_result` 的 6 个调用点
    **全在 `phases_executor`**，`phases_verify` 一处都没有
    ⇒ verify 侧厂商永远进不了冷却统计。
    """
    src = VERIFY.read_text(encoding="utf-8")
    tree = ast.parse(src)
    # 定位 ask_model 闭包
    fn = next((n for n in ast.walk(tree)
               if isinstance(n, ast.AsyncFunctionDef) and n.name == "ask_model"), None)
    assert fn is not None, "找不到 ask_model（结构变了？）"
    seg = ast.unparse(fn)
    assert "record_result" in seg, (
        "verify 的 ask_model **没有回写 balancer**"
        " ⇒ 这条路径（最大的 LLM 消费者）的健康反馈恒为零"
    )
    # 成功与失败都要有
    assert "record_result" in seg and "True" in seg, "verify 成功侧未回写"
    assert "_feedback(provider_key, False" in seg, (
        "verify 失败侧未回写 ⇒ 厂商失败永远进不了冷却统计"
    )


def test_verify_normalizes_provider_key_before_recording():
    """⛔⛔⛔ **必须先归一 provider_key**，否则回写等于记了个空气。

    ⚠️⚠️ 这是任务书点名的陷阱：`available_models` 里
    **既有 provider key 也有模型名**（模型名来自模型路由器，
    provider key 来自 `get_all_providers()`）。
    ⇒ 不归一就直接 `record_result(model_name, ...)`，
      会命中 `provider_balancer` 的
      `if provider_key not in self.providers: return`
      **静默丢弃** ⇒ 看起来改了，实际**零效果**。

    变异做法：删掉归一函数 ⇒ 守卫必须红。
    """
    tree = ast.parse(VERIFY.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "ask_model")
    seg = ast.unparse(fn)
    assert "_norm_key" in seg, (
        "ask_model 没有归一函数 `_norm_key`"
        " ⇒ 模型名会直接当 provider_key 传给 record_result"
        " ⇒ 命中静默 return = 记了个空气（看起来改了，实际零效果）"
    )
    # 归一必须查"是否已是 provider key"
    assert "get_all_providers" in seg, (
        "归一逻辑未检查'是否已是 provider key'"
        " ⇒ 模型名与 provider key 混用无法区分"
    )
    assert "_model_to_provider" in seg, (
        "归一逻辑未查 `_model_to_provider` 映射"
        " ⇒ 纯模型名（如 glm-4-flash）归一不到厂商"
    )
    # 回写必须走归一后的 key
    assert "_feedback(_norm_key" in seg or "_norm_key(key)" in seg or (
        "record_result(_norm_key" in seg), (
        "回写没有使用归一后的 key ⇒ 归一写了但没被用（等于没归一）"
    )


def test_verify_feedback_never_blocks():
    """⛔ verify 的回写必须吞异常（记账失败不得中断验证）。"""
    tree = ast.parse(VERIFY.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "_feedback")
    handlers = [
        h for n in ast.walk(fn) if isinstance(n, ast.Try) for h in n.handlers
    ]
    assert handlers, "回写函数没有 except ⇒ 记账异常会中断验证"
    assert any(isinstance(h.type, ast.Name) and h.type.id == "Exception"
               for h in handlers), (
        "回写函数的 except 不是宽泛的 Exception"
        " ⇒ 别的异常类型仍会中断验证"
    )


def test_verify_control_flow_unchanged():
    """⛔⛔ **控制流不许变**：超时仍返回异常对象（弃权），其它异常仍上抛。

    这是 T2-3 的回归护栏 —— 加回写很容易顺手改了异常语义，
    而弃权/反对票的区分有专门的事故档案
    （2026-09-18-verify-call-failure-counted-as-no）。
    """
    tree = ast.parse(VERIFY.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "ask_model")
    seg = ast.unparse(fn)
    # 超时分支必须 `return te`（弃权，不计票）
    assert "except asyncio.TimeoutError" in seg, "超时分支被改动"
    assert "return te" in seg, (
        "超时不再返回异常对象 ⇒ 弃权语义被改"
        "（按 False 计成反对票会让 required_votes 永远凑不够，"
        "真洞被压成 confirmed=False）"
    )
    # 通用异常必须 raise（不能吞）
    assert "raise" in seg.split("except Exception")[-1] or seg.count("raise") >= 1, (
        "通用异常没有上抛 ⇒ 被静默吞掉"
        " ⇒ verify 会误以为'没发现问题'（与弃权混淆）"
    )