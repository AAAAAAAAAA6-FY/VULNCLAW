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

    def snapshot(self, total_seconds: Optional[float] = None) -> Dict[str, object]:
        """导出可直接放进报告的结构。

        字段设计（每条都有明确判据，便于机器消费）：
            ``total_seconds``  顶层总耗时（调用方给，通常是 elapsed_seconds）
            ``phases``         每阶段的 duration_seconds / calls / pct
            ``unattributed_seconds``  **总耗时减去各阶段之和**
            ``unattributed_pct``它占多少 —— 不可解释的比例越高，
              说明台账覆盖越差
            ``timer_errors``   计时器自身的错误（**不静默**）

        ⚠️ `unattributed_seconds` 是**故意暴露**的：
        若不报它，"阶段耗时加起来对不上总耗时"这件事就会被藏起来
        —— 那正是本次事故的形态（26 分钟无处可查）。
        """
        phases: Dict[str, Dict[str, object]] = {}
        for name in PHASES:
            dur = round(self._durations.get(name, 0.0), 2)
            calls = self._calls.get(name, 0)
            pct = round(dur / total_seconds * 100, 1) if total_seconds else None
            phases[name] = {
                "duration_seconds": dur,
                "calls": calls,
                "pct_of_total": pct,
            }
        measured = sum(v["duration_seconds"] for v in phases.values())  # type: ignore[index]
        unattributed = None
        unattributed_pct = None
        if total_seconds:
            unattributed = round(max(0.0, total_seconds - measured), 2)
            unattributed_pct = round(unattributed / total_seconds * 100, 1)
        return {
            "total_seconds": round(total_seconds, 2) if total_seconds else None,
            "phases": phases,
            "measured_seconds": round(measured, 2),
            "unattributed_seconds": unattributed,
            "unattributed_pct": unattributed_pct,
            "timer_errors": list(self._errors),
        }


def install_on_report(report: object, timer: PhaseTimer) -> bool:
    """把台账挂到 report 的 ``performance.phase_breakdown``。

    返回是否成功。**失败只记录、不抛**（台账不该让扫描失败）。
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