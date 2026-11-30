"""守卫：`AdaptiveRateLimiter.acquire()` 的等待必须有上界，且必须在锁外睡。

## 为什么需要这个文件

子代理做挂起风险静态扫描时，把 `tests/` 里 14 处 `await lim.acquire(...)` 报成
"unbounded await"（`tests/test_http_bucket_feedback.py` 8 处、
`tests/test_rate_limiter_concurrency.py` 14 处 AST 命中）。

**查完源码，结论是这 14 处不需要加 `timeout=`** —— 给它们包 `asyncio.wait_for`
反而会掩盖"限流器本来就该等"的语义，把正常的节流写成偶发失败。理由是
`src/vulnclaw/ai/orchestration/rate_limiter.py:113` 早就封了顶：

    slept = min(wait, self._max_wait_time)
    if slept > 0:
        await asyncio.sleep(slept)

`self._max_wait_time` 来自 `settings.rate_limiter_max_wait`（`:42`），默认 `60.0`
（`src/vulnclaw/config/settings.py:1796`）。已实测两条等待路径（槽位链 / 冷却）都被封顶：
把上限设成 `0.05`、qps=1 连取 8 次，未封顶应累计 ~7s，实测单次全部 ≤0.05、总耗时 0.433s。

所以真正的风险不是"无限等"，而是这条上界**悄悄消失**：

1. 有人把 `min(wait, self._max_wait_time)` 改成 `wait`（或直接 `sleep(wait)`）——
   代码看着一样合理，行为退化成无上界；
2. 有人把上限配成 `0`——`min()` 恒为 0 ⇒ **完全不等待 ⇒ 限速静默失效**。
   实测 cap=0 时 4 次 acquire 全返回 `0.0`、总耗时 0.0002s。`RATE_LIMITER_MAX_WAIT=0`
   这个环境变量就能触发，且没有任何告警。它不是"等得更短"，是"没有限速了"；
3. 有人把 `await asyncio.sleep(...)` 挪回 `async with self._lock:` 内部——
   这正是 2026-10-22 的事故（10 路并发每路 76.8~81.4s、累计 790.68s，
   与引擎 deadline 76.5s 撞车 ⇒ SQLi 布尔确认前预算耗尽、finding=0）。

三条都是"改一行、测试全绿、线上才炸"的类型，所以用守卫钉住。

## 判据为什么用 AST 不用字符串

`assert "min(wait, self._max_wait_time)" in src` 只能证明这些字出现过——注释里有、
docstring 里有（`:73` 就写着"受 _max_wait_time 封顶"）、把 sleep 参数换成 `wait` 之后
依然有。**必须看语法树：谁被赋值、谁被传进 sleep、sleep 在不在 with 块的行号区间里。**

## 边界

- 只管 `src/vulnclaw/ai/orchestration/rate_limiter.py` 的 `acquire`。别处调用 `acquire()` 的
  代码不需要各自加超时——上界在限流器内部，重复设防只会制造假失败。
- 不管 `set_qps` / `record_failure` 等其它方法：它们不 sleep。
- 上限的**取值合理性**（60s 是不是太宽）不在守卫范围。守卫只管"有且为正"。
"""

from __future__ import annotations

import ast
import asyncio
import math
import time
from pathlib import Path

import pytest

from vulnclaw.ai.orchestration.rate_limiter import AdaptiveRateLimiter
from vulnclaw.config.settings import settings

ROOT = Path(__file__).resolve().parents[1]
LIMITER_SRC = ROOT / "src/vulnclaw/ai/orchestration/rate_limiter.py"

# 实测单次封顶等待 + 调度抖动的余量
_EPS = 1e-6


def _read_source(path: Path) -> str:
    """按字节读并归一化换行。

    本仓 `src/vulnclaw/ai/orchestration/rate_limiter.py` 与 `scripts/predicate_mutation.py`
    都是全文 CRLF。之前写负向对照时用 `\\n` 拼锚点，在 CRLF 文件上永远匹配不上，
    脚本却只打一行日志就 `continue` —— 看起来跑过、实际什么都没验证。
    """
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def _call_name(node: ast.Call) -> str:
    fn = node.func
    if isinstance(fn, ast.Attribute):
        return fn.attr
    if isinstance(fn, ast.Name):
        return fn.id
    return ""


def _has_max_wait_attr(node: ast.AST) -> bool:
    return any(
        isinstance(sub, ast.Attribute) and sub.attr == "_max_wait_time"
        for sub in ast.walk(node)
    )


def _find_acquire(tree: ast.Module) -> ast.AsyncFunctionDef | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "acquire":
            return node
    return None


def find_uncapped_sleep(src: str) -> list[tuple[int, str]]:
    """返回 `acquire()` 里"睡的值没有被封顶"的位置。

    判定：`await ...sleep(X)` 的 `X` 必须是某个 `name = min(..., self._max_wait_time)`
    里被赋值的 name。传 `wait`、传 `max(0.0, slot - now)`、或压根没有 `min()`，
    都算违规。
    """
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    fn = _find_acquire(tree)
    if fn is None:
        return [(1, "找不到 acquire()：守卫失去观察对象，不是通过")]

    capped: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            value = node.value
            if not (isinstance(value, ast.Call) and _call_name(value) == "min"):
                continue
            if not _has_max_wait_attr(value):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    capped.add(target.id)

    sleeps: list[ast.Call] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and _call_name(node) == "sleep":
            sleeps.append(node)

    out: list[tuple[int, str]] = []
    if not capped:
        out.append((fn.lineno, "acquire() 里没有 `min(..., self._max_wait_time)` 封顶赋值"))
    for call in sleeps:
        arg = call.args[0] if call.args else None
        if isinstance(arg, ast.Name) and arg.id in capped:
            continue
        written = ast.unparse(arg) if arg is not None else "<无参数>"
        out.append((call.lineno, f"sleep({written}) 睡的不是被封顶的值"))
    return out


def find_sleep_inside_lock(src: str) -> list[tuple[int, str]]:
    """返回落在 `async with self._lock:` 行号区间内的 sleep 调用。"""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    fn = _find_acquire(tree)
    if fn is None:
        return [(1, "找不到 acquire()：守卫失去观察对象，不是通过")]

    spans = [
        (node.lineno, node.end_lineno or node.lineno)
        for node in ast.walk(fn)
        if isinstance(node, ast.AsyncWith)
    ]
    out: list[tuple[int, str]] = []
    for node in ast.walk(fn):
        if not (isinstance(node, ast.Call) and _call_name(node) == "sleep"):
            continue
        for start, end in spans:
            if start <= node.lineno <= end:
                out.append(
                    (
                        node.lineno,
                        f"sleep 落在 async with self._lock（第 {start}-{end} 行）内部 "
                        "⇒ 全局串行化回归（2026-10-22 事故）",
                    )
                )
                break
    return out


class TestAcquireWaitIsBounded:
    """结构性守卫：封顶存在、slept 被真的传进 sleep、sleep 在锁外。"""

    def test_acquire_is_found(self) -> None:
        """先确认观察对象还在——重命名后守卫不能假装通过。"""
        tree = ast.parse(_read_source(LIMITER_SRC))
        fn = _find_acquire(tree)
        assert fn is not None, (
            "`src/vulnclaw/ai/orchestration/rate_limiter.py` 里找不到 `async def acquire`。"
            " 要么它被改名/搬走了，要么守卫的观察对象没了 —— 两种情况都必须先修守卫，"
            " 不能当成「没有风险」。"
        )

    def test_sleep_uses_the_capped_value(self) -> None:
        hits = find_uncapped_sleep(_read_source(LIMITER_SRC))
        assert not hits, (
            "`acquire()` 的等待失去上界。上界来自 "
            "`slept = min(wait, self._max_wait_time)`（默认 60s，见 settings.rate_limiter_max_wait）。"
            " 少了这一步，冷却 30s / 槽位链堆积时 worker 会被真正卡死，"
            " 并复现 2026-10-22 的 deadline 撞车。违规点：\n"
            + "\n".join(f"  rate_limiter.py:{lineno} {why}" for lineno, why in hits)
        )

    def test_sleep_is_outside_the_lock(self) -> None:
        hits = find_sleep_inside_lock(_read_source(LIMITER_SRC))
        assert not hits, (
            "`await asyncio.sleep(...)` 回到了 `async with self._lock:` 内部 ⇒ 限流器被全局串行化。"
            " 2026-10-22 实测：10 路并发每路 76.8~81.4s、累计 790.68s，"
            "与引擎 deadline 76.5s 撞车后 SQLi 布尔 A/B 确认预算耗尽、finding=0。违规点：\n"
            + "\n".join(f"  rate_limiter.py:{lineno} {why}" for lineno, why in hits)
        )


class TestCapValueIsSane:
    """配置层：默认上限必须是正数且有限。"""

    def test_default_cap_is_positive_and_finite(self) -> None:
        cap = settings.rate_limiter_max_wait
        assert math.isfinite(cap) and cap > 0, (
            f"`settings.rate_limiter_max_wait = {cap!r}` 不是正数。"
            " `min(wait, 0)` 恒为 0 ⇒ 完全不等待 ⇒ **限速静默失效**（实测 cap=0 时"
            " 4 次 acquire 全返回 0.0、总耗时 0.0002s）。它不是「等得更短」，是「没有限速了」。"
        )

    def test_ctor_picks_up_the_cap_from_settings(self) -> None:
        limiter = AdaptiveRateLimiter(initial_qps=1)
        assert limiter._max_wait_time == pytest.approx(settings.rate_limiter_max_wait), (
            "构造函数没有从 settings 取上限 ⇒ 配置项变成死配置（改了不生效），"
            "而守卫只看 `_max_wait_time` 会继续通过，属于最坏的一种绿。"
        )


class TestCapHoldsOnBothPaths:
    """行为层：不只看代码长得对，还要看两条等待路径真的被封顶。"""

    def test_slot_chain_wait_is_capped(self) -> None:
        """qps=1 ⇒ 槽位链每次 +1s；未封顶时第 8 次应等 7s。"""
        limiter = AdaptiveRateLimiter(initial_qps=1)
        limiter._max_wait_time = 0.05
        start = time.time()
        waits = [asyncio.run(limiter.acquire("glm-4-flash")) for _ in range(8)]
        elapsed = time.time() - start

        assert max(waits) <= 0.05 + _EPS, (
            f"槽位链路径没有被封顶：waits={[round(w, 4) for w in waits]}，"
            f" 上限是 0.05。未封顶时第 8 次应等约 7s。"
        )
        assert elapsed < 1.0, (
            f"总耗时 {elapsed:.3f}s 说明封顶没有真的作用在 sleep 上"
            f"（未封顶应约 7s，封顶后应约 7×0.05=0.35s）。"
        )

    def test_cooldown_wait_is_capped(self) -> None:
        """冷却 30s + 上限 0.05 ⇒ 只睡 0.05，不能真的睡 30s。"""
        limiter = AdaptiveRateLimiter(initial_qps=10)
        limiter._max_wait_time = 0.05
        limiter._cooldown_until["glm-4-flash"] = time.time() + 30.0
        start = time.time()
        wait = asyncio.run(limiter.acquire("glm-4-flash"))
        elapsed = time.time() - start

        assert wait <= 0.05 + _EPS, f"冷却路径没有被封顶：wait={wait:.4f}，上限 0.05"
        assert elapsed < 1.0, f"冷却路径真的睡了 {elapsed:.3f}s，封顶没生效"


class TestGuardHasTeeth:
    """负向对照：判据对真违规必须判红，否则它就是装饰。"""

    _CAPPED_BODY = (
        "    async with self._lock:\n"
        "        wait = max(0.0, slot - now)\n"
        "    slept = min(wait, self._max_wait_time)\n"
        "    if slept > 0:\n"
        "        await asyncio.sleep(slept)\n"
        "    return slept\n"
    )

    def test_correct_shape_passes(self) -> None:
        src = "async def acquire(self, model='m'):\n" + self._CAPPED_BODY
        assert find_uncapped_sleep(src) == []
        assert find_sleep_inside_lock(src) == []

    def test_sleeping_raw_wait_is_detected(self) -> None:
        """留着 min() 但那行不生效（睡的是 wait）也必须判红。"""
        body = self._CAPPED_BODY.replace("await asyncio.sleep(slept)", "await asyncio.sleep(wait)")
        src = "async def acquire(self, model='m'):\n" + body
        hits = find_uncapped_sleep(src)
        # 行号：1=async def / 2=async with / 3=wait=max / 4=slept=min / 5=if slept / 6=await sleep
        assert hits == [(6, "sleep(wait) 睡的不是被封顶的值")], hits

    def test_missing_min_assignment_is_detected(self) -> None:
        body = (
            "    wait = max(0.0, slot - now)\n"
            "    await asyncio.sleep(wait)\n"
            "    return wait\n"
        )
        src = "async def acquire(self, model='m'):\n" + body
        hits = find_uncapped_sleep(src)
        # 缺 min 的告警挂在 `async def` 那一行（1），sleep 违规挂在 3
        assert (1, "acquire() 里没有 `min(..., self._max_wait_time)` 封顶赋值") in hits, hits
        assert (3, "sleep(wait) 睡的不是被封顶的值") in hits, hits

    def test_min_of_something_else_is_not_a_cap(self) -> None:
        """`min(wait, 5)` 之类和 `_max_wait_time` 无关的封顶不算数。"""
        body = (
            "    slept = min(wait, 5)\n"
            "    await asyncio.sleep(slept)\n"
            "    return slept\n"
        )
        src = "async def acquire(self, model='m'):\n" + body
        assert find_uncapped_sleep(src) != []

    def test_sleep_inside_lock_is_detected(self) -> None:
        body = (
            "    async with self._lock:\n"
            "        slept = min(wait, self._max_wait_time)\n"
            "        await asyncio.sleep(slept)\n"
            "    return slept\n"
        )
        src = "async def acquire(self, model='m'):\n" + body
        hits = find_sleep_inside_lock(src)
        assert hits and "async with self._lock" in hits[0][1], hits

    def test_missing_acquire_is_reported_not_silently_green(self) -> None:
        assert find_uncapped_sleep("async def other(self):\n    pass\n") == [
            (1, "找不到 acquire()：守卫失去观察对象，不是通过")
        ]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
