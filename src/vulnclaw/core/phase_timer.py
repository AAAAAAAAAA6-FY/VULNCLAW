"""阶段耗时台账（2026-10-06）。

**为什么需要它**（实测依据，见 docs/records/SCAN_TIME_ATTRIBUTION_20261006.md）：

一次真实扫描耗时 1708 s，其中：

- AI 调用节流 = 70 次 × 2.0 s = **140 s（8.2%）** ⇒ **不是**主要矛盾
- 剩下 **1568 s（26 分钟）归属未知**

而当时的报告里**只有一个** `elapsed_seconds: 1651`，
**没有任何分阶段计时** ⇒ 回答不了
「哪条车道慢 / 值不值」「时间花在哪」这两个必答问题。

⚠️ 为什么不能靠 `performance` 段（v100 的`phases_report.py`）：

`performance`（rate_limiter / local_filter / smart_queue / balancer）
是在 **v100 编排内部**组装的（`phases_report.py:688`），
只覆盖 `run_v100_scan()` 那**一段**。
而 `scan_runner.main_async()` 在它之前还有环境检查 / cookie 获取 /
scope 预检 / 侦察，之后还有报告生成 / 落盘 / 经验回灌
⇒ 那些时间**在任何现有台账里都不出现**。

⇒ 本模块在 **scan_runner 层**计时，覆盖**完整生命周期**。

设计约束（严格遵守）：
    ① **只加观测，不改判定** —— 不改变任何分支、返回值、异常传播；
    ② 计时**失败绝不阻断** —— 任何异常都吞掉，台账只是台账；
    ③ **不可静默** —— 计时器自身出错要能看到（但不影响主流程）。
"""

from __future__ import annotations

import time
from contextlib import contextmanager
from typing import Dict, List, Optional

#: 阶段名白名单 —— 固定四个，与 `scan_runner` 的真实阶段边界对应。
#: 刻意**不用枚举自动发现**：阶段划分是业务决定，
#: 自动推断会随代码重构漂移，反而不可信。
PHASES = ("recon", "ai_orchestrate", "verify", "report")

#: DAG 节点类型 → 阶段 的映射（`dag/graph.py::NodeType` 的 `.value` 为准）。
#:
#: 2026-10-06 实测补：`--dag` 模式下 `scan_runner` 走的是 `if args.dag:` 分支，
#: 而原先唯一的 `ai_orchestrate` 埋点挂在 **`else`（非 DAG）分支**里
#: ⇒ **DAG 模式下整个台账恒为全 0**（"看起来有台账，实则一个数都没有"，
#: 与 2026-10-06 归档事故同型）。
#:
#: DAG 模式的真实数据源是 `dag_profile.nodes[*].duration_ms`（`scheduler._build_profile`
#: 已按节点记录毫秒耗时 + 类型）⇒ 这里把它折算进对应阶段，**不新增任何计时开销**。
#:
#: ⚠️ 未列出的类型（如 `subgraph`）是**结构性容器**、不是工作阶段，
#: 归入 `unattributed`（这正是"故意暴露"的意义：读者能看到差额）。
DAG_TYPE_TO_PHASE: Dict[str, str] = {
    "recon": "recon",
    "recon_sub": "recon",
    "recon_alive": "recon",
    "recon_nuclei": "recon",
    "recon_js": "recon",
    "recon_port": "recon",
    "recon_ffuf": "recon",
    "attack": "ai_orchestrate",
    "exploit": "ai_orchestrate",
    "exploit_deep": "ai_orchestrate",
    "code_scan": "ai_orchestrate",
    "deserialization": "ai_orchestrate",
    "verify": "verify",
    "report": "report",
}


class PhaseTimer:
    """阶段计时器：累计 duration 与调用次数。

    ⚠️ 与 `scan_runner.py` 的 CRLF 换行风格一致（该文件是 Windows 换行）。
    """

    __slots__ = ("_durations", "_calls", "_errors", "_t0")

    def __init__(self) -> None:
        self._durations: Dict[str, float] = {}
        self._calls: Dict[str, int] = {}
        #: 计时器自身的错误（**不抛给调用方**，但会被写进台账 ⇒ 不静默）
        self._errors: List[str] = []
        self._t0 = time.time()

    @contextmanager
    def phase(self, name: str):
        """计时一个阶段。**异常照常向上抛**（不改变控制流）。"""
        if name not in self._durations:
            self._durations[name] = 0.0
            self._calls[name] = 0
        start = time.perf_counter()
        try:
            yield
        finally:
            # `finally` ⇒ 即使阶段抛异常也记录耗时
            #（这正是排障最需要的信息："炸在哪一步、那步花了多久"）
            try:
                self._durations[name] += time.perf_counter() - start
                self._calls[name] += 1
            except Exception as exc:  # noqa: BLE001 - 计时绝不阻断主流程
                self._errors.append(f"{name}: {type(exc).__name__}: {exc}")

    def add_duration(self, name: str, seconds: float) -> None:
        """给某阶段累加一段耗时（用于跨 `await` 的手工计时）。

        与 `phase()` 的区别：本方法**不改变控制流**、不捕获异常
        —— 适合包不住整块代码的场景（如 `await run_v100_scan(...)`
        这种需要保持原缩进/原调用形态的调用）。

        异常安全：调用方若在计时区间内抛异常，那段耗时就记不上
        （这是 `add_duration` 的固有局限）；此时若已`phase()` 记过，
        仍会有记录。**要精确覆盖异常路径请用 `phase()`。**
        """
        if name not in self._durations:
            self._durations[name] = 0.0
            self._calls[name] = 0
        try:
            self._durations[name] += max(0.0, float(seconds))
            # ⚠️ 也计 calls：手工计时同样代表"该阶段执行了一次"，
            # 不记会让 `calls=0` 与 `duration>0` 并存 ⇒ 读者误以为计时器坏了。
            self._calls[name] += 1
        except (TypeError, ValueError) as exc:
            self._errors.append(f"add_duration({name}): {exc}")

    def add_call(self, name: str, n: int = 1) -> None:
        """给某阶段的调用计数加 n（用于「一个阶段里跑了 70 次引擎」这类计数）。"""
        if name not in self._calls:
            self._durations.setdefault(name, 0.0)
            self._calls[name] = 0
        try:
            self._calls[name] += int(n)
        except (TypeError, ValueError) as exc:
            self._errors.append(f"add_call({name}): {exc}")

    def absorb_phase_timings(self, phase_timings: object) -> int:
        """把编排层 `orchestrator._phase_timings` 折算进四阶段。

        2026-10-06 P0-3（非 DAG 路径三段埋点）：
        `V100Orchestrator` **本来就**逐阶段记了真实耗时
        （`_phase_timings['recon'|'scan'|'report'...]`，
        由 `_record_coord_timing` / 各阶段 `_pt` 埋点写入），
        但**没人把它喂进台账** ⇒ `recon`/`report` 恒为 0
        ⇒ 端到端实测报告里 `unmeasured_phases` 含这两项。
        ⇒ 这里做映射折算，**零额外计时开销**。

        映射（编排阶段名 → 台账阶段名）：
            ``recon``            → ``recon``
            ``scan``/``taskgen``/``attack`` 等攻击段 → ``ai_orchestrate``
            ``verify``           → ``verify``
            ``report``           → ``report``

        ⚠️ 编排层的 `scan` 段是"引擎执行"，与 `ai_orchestrate` 同义；
           若两者同时存在，**取较大者**而非相加——
           相加会把同一段时间**重复计入**（虚高覆盖率）。
        """
        if not isinstance(phase_timings, dict):
            return 0
        mapping = {
            "recon": "recon",
            "taskgen": "ai_orchestrate",
            "scan": "ai_orchestrate",
            "attack": "ai_orchestrate",
            "chain_router": "ai_orchestrate",
            "react_deep_dive": "ai_orchestrate",
            "agent_coordinator": "ai_orchestrate",
            "extras": "ai_orchestrate",
            "fallback": "ai_orchestrate",
            "verify": "verify",
            "report": "report",
        }
        # 先按阶段聚合（多个编排阶段可能映射到同一台账阶段）
        agg: Dict[str, float] = {}
        counts: Dict[str, int] = {}
        for name, secs in phase_timings.items():
            phase = mapping.get(str(name))
            if phase is None:
                continue
            try:
                v = float(secs)
            except (TypeError, ValueError):
                continue
            if v <= 0:
                continue
            if phase == "ai_orchestrate":
                # 攻击段之间是串行/包含关系不确定 ⇒ 取最大，不相加（防重复计入）
                agg[phase] = max(agg.get(phase, 0.0), v)
            else:
                agg[phase] = agg.get(phase, 0.0) + v
            counts[phase] = counts.get(phase, 0) + 1
        for phase, dur in agg.items():
            self._durations[phase] = dur
            # calls 至少为 1（该阶段确实被计时到了）
            self._calls[phase] = max(self._calls.get(phase, 0), counts.get(phase, 0))
        return len(agg)

    def absorb_dag_profile(self, dag_profile: object) -> int:
        """把 `report["dag_profile"]` 的**真实节点耗时**折算进各阶段。

        2026-10-06 实测补的**关键缺口**：原先唯一的 `ai_orchestrate` 埋点
        在 `scan_runner` 的**非 DAG 分支**里，而 `--dag` 走另一条分支
        ⇒ DAG 模式下台账恒全 0。本方法让 DAG 模式也有真实数字，
        **不新增任何计时开销**（`scheduler._build_profile` 已经按节点
        记好毫秒耗时与类型）。

        返回成功折算的节点数。任何异常只记录不抛（台账绝不阻断扫描）。
        """
        if not isinstance(dag_profile, dict):
            return 0
        nodes = dag_profile.get("nodes")
        if not isinstance(nodes, dict):
            return 0
        absorbed = 0
        for node_id, info in nodes.items():
            try:
                if not isinstance(info, dict):
                    continue
                phase = DAG_TYPE_TO_PHASE.get(str(info.get("type") or ""))
                if phase is None:
                    continue
                # `duration_ms` 为 None 表示该节点从未真正跑完（未开始/被取消）
                # ⇒ 不能当 0 计入，那会把"没跑"说成"跑了但 0 秒"。
                raw_ms = info.get("duration_ms")
                if raw_ms is None:
                    continue
                self._durations[phase] = self._durations.get(phase, 0.0) + max(
                    0.0, float(raw_ms) / 1000.0
                )
                self._calls[phase] = self._calls.get(phase, 0) + 1
                absorbed += 1
            except (TypeError, ValueError) as exc:
                self._errors.append(f"absorb_dag_profile({node_id}): {exc}")
        return absorbed

    def snapshot(self, total_seconds: Optional[float] = None) -> Dict[str, object]:
        """导出可直接放进报告的结构。

        字段设计（每条都有明确判据，便于机器消费）：
            ``total_seconds``  顶层总耗时（调用方给，通常是 elapsed_seconds；
                               缺省时回退为计时器自身存活时长）
            ``phases``         每阶段的 duration_seconds / calls / pct
            ``coverage_pct``   四阶段合计占总耗时的百分比 —— 直接回答
              「台账覆盖了多少」
            ``unattributed_seconds``  **总耗时减去各阶段之和**（带符号）
            ``unattributed_pct``它占多少 —— 不可解释的比例越高，
              说明台账覆盖越差
            ``over_attributed_seconds``  阶段之和**超过**总耗时的部分
              （台账自相矛盾时非空，说明两处计时口径不一致）
            ``unmeasured_phases`` **压根没被计时**的阶段名单
            ``fully_attributed``  是否"总耗时已被完整解释"的布尔判据
            ``timer_errors``   计时器自身的错误（**不静默**）

        ⚠️ `unattributed_seconds` 是**故意暴露**的：
        若不报它，"阶段耗时加起来对不上总耗时"这件事就会被藏起来
        —— 那正是本次事故的形态（26 分钟无处可查）。

        ⚠️⛔ 2026-10-06 **端到端实测打脸**（这是本模块最重要的一条）：
        第一次真跑出报告后，台账长这样：

            total_seconds=489.0  ai_orchestrate=490.44  其余三阶段=0.0
            coverage_pct=100.3   unattributed_pct=0.0

        `unattributed_pct: 0.0` 读起来像"489 秒全部解释清楚了"，
        而真相是 **recon/verify/report 三个阶段根本没埋点**
        （`ai_orchestrate` 一个阶段就把总数盖过了）。
        原实现里的 ``max(0.0, total - measured)`` 正是帮凶：
        它把"矛盾"夹成 0，让台账在最该报警的时候报了最好的消息。
        ⇒ 由此确立本模块的判据：
            **宁可直接说"没测出来"，也不要把未测量说成零耗时。**

        ⚠️ 2026-10-06 实测补：`total_seconds` 缺失时**不能全字段变 None**。
        原实现下 `unattributed_pct=None`，台账就"什么都答不出来"——
        而报告确实可能没有 `elapsed_seconds`（DAG 异常路径就是）。
        ⇒ 回退用计时器自身存活时长（`_t0` 到此刻），
        宁可给一个**偏保守**的总数，也好过把问题藏起来。
        """
        total = total_seconds
        total_source = "report"
        try:
            if not isinstance(total, (int, float)) or float(total) <= 0:
                total = max(0.0, time.time() - self._t0)
                total_source = "timer_liveness"
        except (TypeError, ValueError):
            total = None
            total_source = "unknown"

        phases: Dict[str, Dict[str, object]] = {}
        for name in PHASES:
            dur = round(self._durations.get(name, 0.0), 2)
            calls = self._calls.get(name, 0)
            pct = round(dur / total * 100, 1) if total else None
            phases[name] = {
                "duration_seconds": dur,
                "calls": calls,
                "pct_of_total": pct,
            }
        measured = sum(v["duration_seconds"] for v in phases.values())  # type: ignore[index]
        unattributed = None
        unattributed_pct = None
        coverage_pct = None
        over_attributed = None
        if total:
            # ⛔ 2026-10-06 端到端实测打脸：`max(0.0, total - measured)`
            #   把"阶段耗时超过总耗时"这种**自相矛盾**悄悄夹成 0，
            #   于是 `unattributed_pct` 报 0.0% ⇒ 读起来像"100% 都解释清了"，
            #   而真实情况是四阶段里三个**根本没被计时**。
            #   ⇒ 差额**原样带符号**输出，并单独给出 over_attributed_seconds。
            delta = total - measured
            unattributed = round(delta, 2)
            unattributed_pct = round(delta / total * 100, 1)
            coverage_pct = round(measured / total * 100, 1)
            if delta < 0:
                over_attributed = round(-delta, 2)

        # ⛔ 「有几个阶段压根没被计时」必须显式报出来。
        #   否则 phases 里三项0.0/calls=0 会被读成"这三个阶段确实不耗时"，
        #   而真实含义是"没埋点"——这正是"未执行"伪装成"已执行但无发现"的同型错误。
        unmeasured = [n for n in PHASES if self._calls.get(n, 0) == 0]
        return {
            "total_seconds": round(total, 2) if total else None,
            "total_source": total_source,
            "phases": phases,
            "measured_seconds": round(measured, 2),
            "coverage_pct": coverage_pct,
            "unattributed_seconds": unattributed,
            "unattributed_pct": unattributed_pct,
            "over_attributed_seconds": over_attributed,
            "unmeasured_phases": unmeasured,
            "fully_attributed": bool(total) and not unmeasured and delta >= 0,
            "timer_errors": list(self._errors),
        }


def install_on_report(report: object, timer: PhaseTimer) -> bool:
    """把台账挂到 report 的 ``performance.phase_breakdown``。

    返回是否成功。**失败只记录、不抛**（台账不该让扫描失败）。

    ⚠️ `elapsed_seconds` 缺失/非数值时**照样挂载**（`snapshot` 会回退到
    计时器存活时长）。原实现在这种情况下 `total=None` ⇒ pct 全 None，
    台账变成"存在但答不出任何问题"——比不装更糟，因为它看起来像有台账。
    """
    if not isinstance(report, dict):
        return False
    try:
        perf = report.get("performance")
        if not isinstance(perf, dict):
            perf = {}
            report["performance"] = perf
        total = report.get("elapsed_seconds")
        perf["phase_breakdown"] = timer.snapshot(
            float(total) if isinstance(total, (int, float)) else None
        )
        return True
    except Exception:  # noqa: BLE001 - 台账绝不阻断
        return False