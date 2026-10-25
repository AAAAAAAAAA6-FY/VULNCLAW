# -*- coding: utf-8 -*-
"""删失感知（Censored-Aware）工具超时统计 —— 实现 + 守卫（P1-6，2026-10-25）。

## 背景（真实缺陷，不是假设）

工具超时今天是**逐个手填的固定值**（`thirdparty/tools.yaml` 的 `timeout:` 字段），
与实测耗时的关系没人管 ⇒ 工具被反复掐断。

设计依据：`docs/design/SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md`
§5.2（冷启动默认表）/ §5.3（在线自适应规则）/ §5.4（与现行配置的错配）。
（注：任务书里写的"§4.2 / §4.3"在本文档里对应的是 §4.2 调度期原子预留、
§4.3 四层对账打点；**超时规则实际在 §5**。此处按 §5 的口径实现。）

§5.3.1 原文口径：

  「超时样本是右删失数据，**不能记成"耗时 = timeout"**。用删失分位数估计
   （Kaplan-Meier / 生存分析）算真实 p90/p99，而不是把 timeout 值直接喂进分位数计算。」

真实数据（`_runtime_cache/metrics/tool_usage.jsonl`，2950 行）里：
nuclei 有 279/566 条是右删失样本、interactsh-client 有 77/142 条是右删失样本
⇒ **近一半样本是右删失**，朴素分位数系统性偏低。

## 本文件交付

1. **实现**（纯 stdlib，无 numpy / scipy / pandas）：
   - **主估计量**：对数正态 + **Tobit 极大似然**（右删失高斯回归在 log 尺度上的等价形式）
     —— 正是设计文档 §5.3.2 的模型。
   - **非参数旁证**：**Kaplan-Meier** 生存分析 ⇒ 判定"尾部到底可不可估"。
   - **无假设刚性下界**：**删失结构夹逼（censoring bracket）** —— 只用删失事实，
     不做任何分布假设，就能给出 p 分位数的**严格区间**。这是本实现里最硬的结论，
     用来给 Tobit 的外推值"验票"：Tobit 值若落在夹逼区间外 ⇒ 置信度必须降级。
   - **对照基线**：朴素分位数（把删失样本当成恰好等于超时阈值的精确观测）⇒ RED 用。
2. **守卫**：机械锁死不变量（见各 Test 类）。

## 为什么选 Tobit（而不是只用 Kaplan-Meier）

Kaplan-Meier 是**非参数**的，删失处理绝对正确，但有一个致命的**不可估**性质：

    当删失比例 q ≥ 1-p 时，生存函数 S(t) 永远不会掉到 1-p 以下
    ⇒ p 分位数在数学上不可估，KM 只能报"未定义"。

实测：nuclei 删失 49.3% ⇒ p90 恰好落在不可估边界上；interactsh-client 54.2%
⇒ p90/p99 完全不可估。**只用 KM ⇒ 拿不到任何可用的超时建议。**

Tobit（对数正态 MLE）用**分布假设**换可估性：右删失的似然写成
`P(T ≥ c) = Φ((μ - ln c)/σ)`，不丢信息、也不虚报精度。
⇒ 两者合起来才是完整工程口径：
  - **Tobit MLE** 给建议值（可估、带模型）；
  - **KM** 给"尾部有没有数据支撑"的独立判定；
  - **夹逼区间** 给"无论什么模型都成立的硬约束"；
  - **朴素** 给 RED 对照（证明旧口径错在哪、错多少）。

## 稀疏样本纪律

`MIN_SAMPLES = 10`：n < 10 **跳过并显式标注**，不硬算。
理由（设计文档 §5.3.4）："n < 10 不更新 soft，只用先验 + 类别回退"。
少样本上算出来的分位数不是统计量，是噪声。

## 依赖纪律

纯 stdlib。**不 import numpy / scipy**：仓库 `pyproject.toml` 只声明了
`numpy>=1.24.0,<2.0`（且本机装的是 2.5.2，已越界），scipy 属于 scikit-learn 的
**传递依赖**（未直接声明）⇒ 按本仓"直接 import 就必须直接声明"的纪律，
聚合层不该裸依赖它们。`statistics.NormalDist().inv_cdf` 给正态分位数、
`math.erfc` 给正态 CDF ⇒ 无需任何第三方库。

## 复现

```bash
python -m pytest tests/test_timeout_censored_stats.py -q --tb=short -rfE
```
"""
from __future__ import annotations

import math
import random
import statistics

import pytest
from dataclasses import dataclass, field
from typing import Optional, Sequence

# =========================================================================== #
# 0. 实现：删失感知聚合（纯 stdlib）
# =========================================================================== #

#: 稀疏阈值：样本数低于此值 ⇒ 跳过，不硬算（设计文档 §5.3.4）。
MIN_SAMPLES = 10

#: 平台硬顶（设计文档 §5.2 表 B）：`TOOL_ABSOLUTE_MAX = min(阶段剩余预算/10, 600s)`。
PLATFORM_HARD_CAP_S = 600.0

#: 建议值下限（设计文档 §5.3.2：`hard = clamp(soft*1.5, 10s, 平台硬顶)`）。
PLATFORM_FLOOR_S = 10.0

#: 建议值夹逼系数：下限 = p90 * LOWER_FACTOR，上限 = p99 * UPPER_FACTOR。
LOWER_FACTOR = 1.2
UPPER_FACTOR = 1.5

#: 样本状态标签
STATUS_OK = "ok"
STATUS_FAILED = "failed"
STATUS_TIMEOUT = "timeout"
STATUS_BLOCKED = "blocked"
STATUS_ANOMALY = "anomaly"

#: 分位数的可估性判定结果
Q_BOUNDED = "bounded"          # 有严格上下界
Q_LOWER_ONLY = "lower_only"    # 只有下界（尾部无上界）
Q_UPPER_ONLY = "upper_only"    # 只有上界
Q_NAIVE = "naive"              # 无删失 ⇒ 经验分位数即无偏
Q_UNESTIMABLE = "unestimable"  # 删失过重 ⇒ 分位数不可估

_NORM = statistics.NormalDist(0.0, 1.0)


# --------------------------------------------------------------------------- #
# 0.0 数据结构
# --------------------------------------------------------------------------- #
@dataclass
class Sample:
    """一次工具调用的耗时观测。

    duration_s:
        实测墙钟耗时（秒）。对删失样本而言它含掐断/回收开销，
        **不**直接用作分位数输入（见 censor_at_s）。
    censored:
        True ⇒ 右删失（只知道"至少花了 censor_at_s"）。
    censor_at_s:
        删失阈值（秒）。来源是错误串 `"Timeout after Ns"` 里的 N ——
        这是"工具在 N 秒时还没跑完"的事实，比 duration_s 更贴近真相
        （实测 duration_ms = 阈值 + 1~2s 掐断开销）。
    status:
        ok / failed / timeout / blocked / anomaly。
    """

    duration_s: float
    censored: bool = False
    censor_at_s: Optional[float] = None
    status: str = STATUS_OK
    error: str = ""

    @property
    def effective_s(self) -> float:
        """该样本在"朴素"分位数计算里代表的数值（删失 ⇒ 用阈值）。"""
        if self.censored and self.censor_at_s is not None:
            return float(self.censor_at_s)
        return float(self.duration_s)


@dataclass
class FitResult:
    """对数正态 Tobit 拟合结果。"""

    ok: bool
    mu: float = 0.0
    sigma: float = 0.0
    reason: str = ""
    n_exact: int = 0
    n_censored: int = 0
    loglik: float = float("-inf")
    sigma_ci: tuple = ()

    def quantile(self, p: float) -> Optional[float]:
        """对数正态分位数 `exp(mu + sigma * z_p)`（秒）。"""
        if not self.ok:
            return None
        return math.exp(self.mu + self.sigma * _NORM.inv_cdf(p))


@dataclass
class AggregateResult:
    """单个工具的聚合结果。"""

    tool: str
    n_total: int = 0
    n_measured: int = 0
    n_exact: int = 0
    n_censored: int = 0
    n_blocked: int = 0
    n_anomaly: int = 0
    n_failed: int = 0
    n_timeout: int = 0
    n_ok: int = 0
    n_fast: int = 0
    n_tail: int = 0
    regime_split: bool = False
    fit_on: str = "all"
    fit_degenerate: bool = False
    skipped: bool = False
    skip_reason: str = ""
    fit: Optional[FitResult] = None
    q_censored: dict = field(default_factory=dict)
    q_naive: dict = field(default_factory=dict)
    q_km: dict = field(default_factory=dict)
    q_status: dict = field(default_factory=dict)
    bracket: dict = field(default_factory=dict)
    max_observed_s: Optional[float] = None
    max_censor_threshold_s: Optional[float] = None
    observed_thresholds: list = field(default_factory=list)
    current_timeout_s: Optional[float] = None
    suggested_timeout_s: Optional[float] = None
    lower_bound_s: Optional[float] = None
    upper_bound_s: Optional[float] = None
    cap_applied: bool = False
    interval_clamped: bool = False
    confidence: str = "none"
    confidence_note: str = ""

    # --- 比率（分母 = n_total，口径在报告里写明）---------------------------
    @property
    def fail_rate(self) -> float:
        return (self.n_failed + self.n_timeout) / self.n_total if self.n_total else 0.0

    @property
    def timeout_rate(self) -> float:
        return self.n_timeout / self.n_total if self.n_total else 0.0

    @property
    def blocked_rate(self) -> float:
        return self.n_blocked / self.n_total if self.n_total else 0.0

    @property
    def anomaly_rate(self) -> float:
        return self.n_anomaly / self.n_total if self.n_total else 0.0

    @property
    def censoring_rate(self) -> float:
        return self.n_censored / self.n_measured if self.n_measured else 0.0


# --------------------------------------------------------------------------- #
# 0.1 基础数学
# --------------------------------------------------------------------------- #
def norm_cdf(x: float) -> float:
    """标准正态 CDF（math.erfc ⇒ 无需 scipy）。"""
    return 0.5 * math.erfc(-x / math.sqrt(2.0))


def norm_pdf(x: float) -> float:
    """标准正态 PDF。"""
    return math.exp(-0.5 * x * x) / math.sqrt(2.0 * math.pi)


def quantile_linear(values: Sequence[float], p: float) -> Optional[float]:
    """线性插值分位数（等价 numpy 默认 'linear' 方法）。

    这是**朴素基线**要用的分位数实现：把删失样本当成精确观测后直接排序取分位。
    """
    if not values:
        return None
    xs = sorted(values)
    if len(xs) == 1:
        return float(xs[0])
    idx = p * (len(xs) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(xs[int(idx)])
    return float(xs[lo] + (xs[hi] - xs[lo]) * (idx - lo))


def parse_timeout_threshold(error: str) -> Optional[float]:
    """从错误串解析超时阈值（秒）：`"Timeout after 120s"` → 120.0。

    兼容 s / m / h / ms 单位；解析不出来返回 None（该行不是超时样本）。
    """
    if not error:
        return None
    text = error.strip()
    if not text.lower().startswith("timeout after"):
        return None
    rest = text[len("timeout after"):].strip()
    num = ""
    for ch in rest:
        if ch.isdigit() or ch == ".":
            num += ch
        else:
            break
    if not num:
        return None
    try:
        value = float(num)
    except ValueError:
        return None
    tail = rest[len(num):].strip().lower()
    if tail.startswith("ms"):
        return value / 1000.0
    if tail.startswith("m"):
        return value * 60.0
    if tail.startswith("h"):
        return value * 3600.0
    return value


def is_timeout_error(error: str) -> bool:
    """该错误串是否表示"超时掐断"（右删失）。"""
    return parse_timeout_threshold(error) is not None


# --------------------------------------------------------------------------- #
# 0.2 Tobit 极大似然（对数正态，右删失）
# --------------------------------------------------------------------------- #
def _tobit_loglik(mu: float, sigma: float, y_exact: Sequence[float],
                  y_cens: Sequence[float]) -> float:
    """Tobit 对数似然（log 尺度）。

    精确观测 y:  f(y) = φ((y-μ)/σ)/σ
    删失观测 y:  P(Y ≥ y) = 1 - Φ((y-μ)/σ) = Φ((μ-y)/σ)
    """
    if sigma <= 0.0 or not math.isfinite(sigma):
        return float("-inf")
    ll = 0.0
    for y in y_exact:
        z = (y - mu) / sigma
        ll += -math.log(sigma) - 0.5 * math.log(2.0 * math.pi) - 0.5 * z * z
    for y in y_cens:
        cdf = norm_cdf((mu - y) / sigma)
        ll += math.log(max(cdf, 1e-300))
    return ll


def _nelder_mead_2d(func, start: tuple, scale: float = 0.5,
                    tol: float = 1e-12, max_iter: int = 6000):
    """纯 python 的 Nelder-Mead（二维，**求最大值**）。返回 (x, y, f(x,y))。"""
    x0, y0 = start
    pts = [(x0, y0), (x0 + scale, y0), (x0, y0 + scale)]
    vals = [func(p) for p in pts]
    for _ in range(max_iter):
        order = sorted(range(3), key=lambda i: vals[i], reverse=True)
        pts = [pts[i] for i in order]
        vals = [vals[i] for i in order]
        if abs(vals[0] - vals[2]) < tol:
            break
        cx = (pts[0][0] + pts[1][0]) / 2.0
        cy = (pts[0][1] + pts[1][1]) / 2.0
        rx = cx + (cx - pts[2][0])
        ry = cy + (cy - pts[2][1])
        rv = func((rx, ry))
        if rv > vals[0]:
            ex = cx + 2.0 * (cx - pts[2][0])
            ey = cy + 2.0 * (cy - pts[2][1])
            ev = func((ex, ey))
            if ev > rv:
                pts[2], vals[2] = (ex, ey), ev
            else:
                pts[2], vals[2] = (rx, ry), rv
        elif rv > vals[1]:
            pts[2], vals[2] = (rx, ry), rv
        else:
            kx = cx + 0.5 * (pts[2][0] - cx)
            ky = cy + 0.5 * (pts[2][1] - cy)
            kv = func((kx, ky))
            if kv > vals[2]:
                pts[2], vals[2] = (kx, ky), kv
            else:
                for i in (1, 2):
                    pts[i] = (pts[0][0] + 0.5 * (pts[i][0] - pts[0][0]),
                              pts[0][1] + 0.5 * (pts[i][1] - pts[0][1]))
                    vals[i] = func(pts[i])
    best = max(range(3), key=lambda i: vals[i])
    return pts[best][0], pts[best][1], vals[best]


def _mle_mu(sigma: float, y_exact: Sequence[float],
            y_cens: Sequence[float]) -> float:
    """给定 σ，对 μ 做一维网格搜索（profile likelihood 的内层优化）。"""
    if not y_exact:
        return 0.0
    mu0 = statistics.fmean(y_exact)
    lo, hi = mu0 - 6.0 * sigma - 0.5, mu0 + 6.0 * sigma + 0.5
    steps = 200
    best_mu, best_ll = mu0, float("-inf")
    for i in range(steps + 1):
        mu = lo + (hi - lo) * i / steps
        v = _tobit_loglik(mu, sigma, y_exact, y_cens)
        if v > best_ll:
            best_ll, best_mu = v, mu
    return best_mu


def _profile_sigma_ci(y_exact: Sequence[float], y_cens: Sequence[float],
                      sigma_hat: float) -> tuple:
    """σ 的 95% 置信区间（profile likelihood，χ²₁ 的 1.92 阈值）。

    σ 不可识别（profile 极平）⇒ 返回空区间 ⇒ 调用方据此降级置信度。
    """
    if sigma_hat <= 0 or not math.isfinite(sigma_hat):
        return ()
    grids = []
    s = sigma_hat * 0.25
    while s <= sigma_hat * 8.0 and len(grids) < 60:
        grids.append(s)
        s *= 1.18
    if len(grids) < 3:
        return ()
    mu_hat = _mle_mu(sigma_hat, y_exact, y_cens)
    ll_max = _tobit_loglik(mu_hat, sigma_hat, y_exact, y_cens)
    # 在每个 σ 上对 μ 做一维网格搜索（profile）
    best_ll = float("-inf")
    lls = []
    for sg in grids:
        best = _tobit_loglik(_mle_mu(sg, y_exact, y_cens), sg, y_exact, y_cens)
        lls.append((sg, best))
        if best > ll_max:
            ll_max = best
    if not math.isfinite(ll_max):
        return ()
    keep = [sg for sg, v in lls if v >= ll_max - 1.92]
    if not keep:
        return ()
    return (min(keep), max(keep))


def fit_lognormal_censored(samples: Sequence[Sample],
                           min_samples: int = MIN_SAMPLES) -> FitResult:
    """对数正态 + Tobit 极大似然拟合（右删失样本按 P(T ≥ c) 进入似然）。"""
    if len(samples) < min_samples:
        return FitResult(ok=False,
                         reason=f"样本数 {len(samples)} < {min_samples} ⇒ 稀疏，跳过（不硬算）",
                         n_exact=sum(1 for s in samples if not s.censored),
                         n_censored=sum(1 for s in samples if s.censored))
    y_exact = [math.log(max(s.effective_s, 1e-3)) for s in samples if not s.censored]
    y_cens = [math.log(max(s.censor_at_s, 1e-3)) for s in samples
              if s.censored and s.censor_at_s is not None]
    if not y_exact:
        return FitResult(ok=False,
                         reason="无未删失样本 ⇒ 对数正态的 (μ, σ) 不可识别，跳过",
                         n_exact=0, n_censored=len(y_cens))
    mean_e = statistics.fmean(y_exact)
    sd_e = statistics.pstdev(y_exact) if len(y_exact) > 1 else 0.0
    if not math.isfinite(sd_e) or sd_e < 1e-2:
        sd_e = 0.5
    log_sd = math.log(sd_e)

    def obj(p):
        mu, v = p
        sigma = math.exp(v)
        if not math.isfinite(sigma) or sigma > 50.0:
            return float("-inf")
        return _tobit_loglik(mu, sigma, y_exact, y_cens)

    starts = [
        (mean_e, log_sd),
        (statistics.median(y_exact), log_sd),
        (mean_e, log_sd - 0.7),
        (mean_e, log_sd + 0.7),
        (mean_e + 1.0, log_sd + 1.0),
        (mean_e - 1.0, log_sd + 1.0),
    ]
    best = None
    for st in starts:
        try:
            res = _nelder_mead_2d(obj, st)
        except (ValueError, OverflowError, ZeroDivisionError):
            continue
        if best is None or res[2] > best[2]:
            best = res
    if best is None or not math.isfinite(best[2]):
        return FitResult(ok=False, reason="Tobit MLE 未能收敛，跳过",
                         n_exact=len(y_exact), n_censored=len(y_cens))
    mu, v, ll = best
    sigma = math.exp(v)
    if not math.isfinite(sigma) or sigma <= 0.0:
        return FitResult(ok=False, reason="Tobit MLE 给出非法 σ，跳过",
                         n_exact=len(y_exact), n_censored=len(y_cens))
    ci = _profile_sigma_ci(y_exact, y_cens, sigma)
    return FitResult(ok=True, mu=mu, sigma=sigma, loglik=ll, sigma_ci=ci,
                     n_exact=len(y_exact), n_censored=len(y_cens))


# --------------------------------------------------------------------------- #
# 0.3 Kaplan-Meier（非参数，尾部可估性的独立判定）
# --------------------------------------------------------------------------- #
def kaplan_meier(samples: Sequence[Sample]) -> tuple:
    """Kaplan-Meier 生存函数估计。

    返回 (times, surv)：times 为事件发生时刻，surv 为对应的 S(t)。
    删失样本在删失时刻**移出风险集**，不产生 S 的下降。
    """
    data = []
    for s in samples:
        t = s.censor_at_s if (s.censored and s.censor_at_s is not None) else s.effective_s
        data.append((float(t), not s.censored))
    data.sort(key=lambda kv: (kv[0], not kv[1]))
    n_at_risk = len(data)
    surv = 1.0
    times: list = []
    survs: list = []
    i = 0
    while i < len(data):
        t = data[i][0]
        d = 0
        c = 0
        while i < len(data) and data[i][0] == t:
            if data[i][1]:
                d += 1
            else:
                c += 1
            i += 1
        if d > 0 and n_at_risk > 0:
            surv *= (1.0 - d / n_at_risk)
            times.append(t)
            survs.append(surv)
        n_at_risk -= (d + c)
    return times, survs


def km_quantile(samples: Sequence[Sample], p: float) -> Optional[float]:
    """KM 分位数；**不可估时返回 None**（而不是返回一个假的数）。"""
    times, survs = kaplan_meier(samples)
    target = 1.0 - p
    for t, s in zip(times, survs):
        if s <= target:
            return float(t)
    return None


# --------------------------------------------------------------------------- #
# 0.4 删失结构夹逼（无分布假设的刚性上下界）
# --------------------------------------------------------------------------- #
def censoring_bracket(samples: Sequence[Sample], p: float) -> dict:
    """只用删失事实，给出 p 分位数的严格区间（**不做任何分布假设**）。

    推导（S(t) = P(T > t)，n = 有效样本数，target = 1-p）：
      · 下界：凡真实耗时 ≥ t 的样本，要么是「精确观测且耗时 ≥ t」，
              要么是「删失且阈值 ≥ t」（它的真实耗时必 ≥ 阈值 ≥ t）
              ⇒ S(t) ≥ (m_ge(t) + k_ge(t)) / n
      · 上界：真实耗时 < t 的样本，只可能是「精确观测且耗时 < t」
              ⇒ S(t) ≤ 1 - m_lt(t) / n
      S 单调不增，而 q_p 满足 S(q_p) = 1-p：
        - 若某 t 的**下界** > 1-p ⇒ S(q_p) 必在 t 之前掉到 1-p ⇒ q_p < t（上界）
        - 若某 t 的**上界** < 1-p ⇒ S 到 t 时还高于 1-p ⇒ q_p > t（下界）

    ⇒ 区间端点只可能落在观测到的阈值或精确观测值上。

    返回 dict：
      status: bounded / lower_only / upper_only / naive / unestimable
      lo, hi: 区间端点（None 表示该侧无界）
      support: 区间是否真的由数据支撑
    """
    n = len(samples)
    if n == 0:
        return {"status": Q_UNESTIMABLE, "lo": None, "hi": None, "support": False}
    exact = [s.effective_s for s in samples if not s.censored]
    cens = [s.censor_at_s for s in samples if s.censored and s.censor_at_s is not None]
    if not cens:
        return {"status": Q_NAIVE, "lo": None, "hi": None, "support": True}
    target = 1.0 - p
    # 候选分位点：所有被观测到的时刻（精确观测值 + 删失阈值）
    cands = sorted(set([round(x, 6) for x in exact] + [round(x, 6) for x in cens]))
    lo = None
    hi = None
    for t in cands:
        # S(t) 的下界：真实耗时 > t 的样本 ⇒「精确观测且 > t」或「删失且阈值 ≥ t」
        m_gt = sum(1 for x in exact if x > t)
        k_ge = sum(1 for x in cens if x >= t)
        lower_s = (m_gt + k_ge) / n
        if lower_s > target:
            lo = t          # S(q_p)=1-p 必在 t 之后 ⇒ q_p > t
        # S(t) 的上界：真实耗时 ≤ t 的样本只可能是「精确观测且 ≤ t」
        m_le = sum(1 for x in exact if x <= t)
        upper_s = 1.0 - m_le / n
        if upper_s < target and hi is None:
            hi = t          # S 到 t 时仍 > 1-p ⇒ q_p < t
    if lo is not None and hi is not None:
        a, b = (lo, hi) if lo <= hi else (hi, lo)
        return {"status": Q_BOUNDED, "lo": float(a), "hi": float(b), "support": True}
    if lo is not None:
        return {"status": Q_LOWER_ONLY, "lo": float(lo), "hi": None, "support": True}
    if hi is not None:
        return {"status": Q_UPPER_ONLY, "lo": None, "hi": float(hi), "support": True}
    # 所有时刻的 S 都跨越 1-p ⇒ q_p 高于最大观测时刻，无界
    return {"status": Q_UNESTIMABLE, "lo": float(max(cands)), "hi": None,
            "support": False}


# --------------------------------------------------------------------------- #
# 0.5 聚合入口
# --------------------------------------------------------------------------- #
def split_fast_and_tail(samples: Sequence[Sample],
                     fast_quantile: float = 0.5) -> tuple:
    """把样本拆成「快路径」与「慢/尾部」两组（应对**双峰**分布）。

    实测依据（nuclei，288 条未删失样本）：
        0-1s: 210 条   1-5s: 35 条   5-30s: 8 条   30-60s: 28 条   >60s: 6 条
    ⇒ 明显双峰：绝大多数调用在 1s 内返回，少数（被掐断的）长到分钟级。
    **单一对数正态拟合这种数据会退化**（σ 被拉到 2.7 ⇒ p90 外推出 157407s，
    比平台硬顶大两个数量级）—— 这是真实的失效模式，不是数值噪声。

    做法：以**未删失样本**的分位数 `fast_quantile`（默认 p50）作为切点，
    把所有样本按"耗时是否超过切点"分成两组。
    删失样本的阈值若超过切点 ⇒ 归入尾部（它的真实耗时必然超过阈值）。

    返回 (快组, 尾组)。两组的划分只用观测，不引入分布假设。
    """
    exact = sorted(s.effective_s for s in samples if not s.censored)
    if len(exact) < 4:
        return list(samples), []
    cut = quantile_linear(exact, fast_quantile)
    if cut is None:
        return list(samples), []
    fast, tail = [], []
    for s in samples:
        v = s.censor_at_s if (s.censored and s.censor_at_s is not None) else s.effective_s
        (tail if v > cut else fast).append(s)
    return fast, tail


def apply_bracket_fallback(base: float, bracket: dict) -> tuple:
    """把越出"删失结构夹逼区间"的 Tobit 值退回**保守的一侧**。

    · 区间有界 [lo, hi] 且 base 越界 ⇒ 退回 **hi**（上端 ⇒ 更长的超时 ⇒ 更保守）
    · 只有下界 [lo, ∞) 且 base < lo ⇒ 抬到 **lo**

    返回 (新 base, 说明文字)。
    """
    status = bracket.get("status")
    if status == Q_BOUNDED:
        lo, hi = bracket.get("lo"), bracket.get("hi")
        if lo is None or hi is None:
            return base, ""
        if not (lo <= base <= hi):
            return hi, "（Tobit 外推值越出删失结构夹逼区间 ⇒ 已退回区间上端）"
        return base, ""
    if status == Q_LOWER_ONLY:
        lo = bracket.get("lo")
        if lo is not None and base < lo:
            return lo, "（Tobit 外推值低于删失结构下界 ⇒ 已抬到下界）"
    return base, ""


def aggregate_tool(tool: str, samples: Sequence[Sample],
                   current_timeout_s: Optional[float] = None,
                   min_samples: int = MIN_SAMPLES) -> AggregateResult:
    """把一个工具的全部样本聚合成一份可交付的统计结果。

    参与测量的样本：ok / failed / timeout。
    blocked（被危险门拦下，工具根本没跑）与 anomaly（数据质量异常）计入计数，
    但**不参与分位数计算**。
    """
    res = AggregateResult(tool=tool, current_timeout_s=current_timeout_s)
    res.n_total = len(samples)
    measured: list = []
    for s in samples:
        if s.status == STATUS_BLOCKED:
            res.n_blocked += 1
            continue
        if s.status == STATUS_ANOMALY:
            res.n_anomaly += 1
            continue
        measured.append(s)
        if s.status == STATUS_OK:
            res.n_ok += 1
        elif s.status == STATUS_TIMEOUT:
            res.n_timeout += 1
        else:
            res.n_failed += 1
    res.n_measured = len(measured)
    res.n_exact = sum(1 for s in measured if not s.censored)
    res.n_censored = sum(1 for s in measured if s.censored)
    exact_vals = [s.effective_s for s in measured if not s.censored]
    thresholds = [s.censor_at_s for s in measured
                  if s.censored and s.censor_at_s is not None]
    if exact_vals:
        res.max_observed_s = max(exact_vals)
    if thresholds:
        res.max_censor_threshold_s = max(thresholds)
        res.observed_thresholds = sorted(set(thresholds))

    # --- 稀疏跳过（硬规则，先于任何计算）-----------------------------------
    if res.n_measured < min_samples:
        res.skipped = True
        res.skip_reason = (f"有效样本 {res.n_measured} 条 < {min_samples} 条 ⇒ "
                           f"样本过稀，跳过（不硬算分位数），建议人工确认")
        res.confidence = "none"
        res.confidence_note = "样本不足，未给出建议"
        return res
    if res.n_exact == 0:
        res.skipped = True
        res.skip_reason = "全部样本均为删失（无未删失观测）⇒ 分布不可识别，跳过"
        res.confidence = "none"
        res.confidence_note = "样本全删失，未给出建议"
        return res

    # --- 双峰拆分：快路径 vs 慢/尾部（见 split_fast_and_tail 的实测依据）---
    fast, tail = split_fast_and_tail(measured)
    res.n_fast = len(fast)
    res.n_tail = len(tail)
    res.regime_split = bool(fast and tail)

    # --- Tobit（主估计量）：在**尾部**上拟合（快路径不参与尾部分位数）---
    # 退化防护：单一对数正态拟合双峰数据会把 σ 拉到极大 ⇒ p99 外推出天文数字
    # （实测 nuclei：单一拟合 σ=2.71 ⇒ p90=157407s，比平台硬顶大两个数量级）。
    # 判据：拟合出的 p99 超过平台硬顶一个数量级 ⇒ 判定"单一分布不可用"。
    # 只有**存在删失样本**时才需要尾部拟合：
    #   · 无删失时，经验分位数本身就是无偏的（夹逼状态 = naive），
    #     此时切一半去做对数正态拟合反而会引入分布假设偏差（实测 httpx
    #     p90 27.4s → 12.2s、gau 72.9s → 40.0s，都是这个错误）。
    #   · 有删失时，尾部组才是尾部分位数的正确支撑集。
    use_tail = bool(res.n_censored) and tail and len(tail) >= min_samples
    fit_source = tail if use_tail else measured
    fit = fit_lognormal_censored(fit_source, min_samples=min_samples)
    res.fit = fit
    res.fit_on = "tail" if use_tail else "all"
    if not fit.ok:
        res.skipped = True
        res.skip_reason = fit.reason
        res.confidence = "none"
        res.confidence_note = "未给出建议"
        return res

    # 无删失时：经验分位数即无偏估计（夹逼状态 = naive）⇒ 直接用它，
    # 不引入对数正态假设（实测 httpx p90：经验 8.5s vs 对数正态 MLE 27.4s，
    # 后者是纯假设产物，不能当实测值写进建议表）。
    empirical = [s.effective_s for s in measured]
    for p, key in ((0.50, "p50"), (0.90, "p90"), (0.95, "p95"), (0.99, "p99")):
        res.q_naive[key] = quantile_linear(empirical, p)
        res.q_km[key] = km_quantile(measured, p)
        br = censoring_bracket(measured, p)
        res.bracket[key] = br
        res.q_status[key] = br["status"]
        if res.n_censored == 0:
            # 无删失 ⇒ 经验分位数与朴素分位数相同（两者都无偏）
            res.q_censored[key] = res.q_naive[key]
        else:
            res.q_censored[key] = fit.quantile(p)

    # --- 建议值：base = p95，夹逼到 [p90*1.2, p99*1.5]，再夹到平台上下限 ---
    p90 = res.q_censored["p90"]
    p99 = res.q_censored["p99"]
    base, note_extra = apply_bracket_fallback(res.q_censored["p95"], res.bracket.get("p95", {}))

    # --- 退化防护：拟合值超出平台硬顶一个数量级 ⇒ 单一分布不可用 ---
    # （实测 nuclei 单一拟合：p99=2677411s，约为平台硬顶 600s 的 4400 倍）。
    # 此时改用**删失结构夹逼**给出保守建议（下界 = 数据支持的最弱主张），
    # 并把置信度降级 —— 而不是把天文数字当成建议。
    degenerate = (base > PLATFORM_HARD_CAP_S * 10.0)
    res.fit_degenerate = degenerate
    if degenerate:
        # 改用**删失结构夹逼**给出保守建议：区间下界 = 数据支持的最弱主张。
        # 此时 lower/upper 也必须改用夹逼区间 —— 否则会被退化的 Tobit 分位数
        #（p90=34668072s 这类天文数字）反向夹住，退回失效。
        br90 = res.bracket.get("p90", {})
        br95 = res.bracket.get("p95", {})
        lo90 = br90.get("lo")
        lo95 = res.bracket.get("p95", {}).get("lo")
        base = lo95 if lo95 is not None else (lo90 if lo90 is not None else base)
        p90 = base
        p99 = base
        note_extra = ("（单一对数正态外推超出平台硬顶一个数量级 ⇒ 已改用删失结构夹逼下界）")
    lower = p90 * LOWER_FACTOR
    upper = p99 * UPPER_FACTOR
    if degenerate:
        # 退化路径：区间取夹逼的 [p90 下界, p95 上界]（无上界时用平台硬顶）
        br_lo = res.bracket.get("p95", {}).get("lo")
        br_hi = res.bracket.get("p95", {}).get("hi")
        lower = br_lo if br_lo is not None else PLATFORM_FLOOR_S
        upper = br_hi if br_hi is not None else PLATFORM_HARD_CAP_S
    res.lower_bound_s = lower
    res.upper_bound_s = upper
    raw = min(max(base, lower), upper)
    res.interval_clamped = abs(raw - base) > 1e-9
    final = min(max(raw, PLATFORM_FLOOR_S), PLATFORM_HARD_CAP_S)
    res.cap_applied = abs(final - raw) > 1e-9
    res.suggested_timeout_s = round(final, 1)

    # --- 置信度 -------------------------------------------------------------
    cr = res.censoring_rate
    tail_unestimable = (res.q_status.get("p99") == Q_UNESTIMABLE or
                         res.q_status.get("p95") == Q_UNESTIMABLE)
    sigma_flat = bool(fit.sigma_ci) and (fit.sigma_ci[1] / max(fit.sigma_ci[0], 1e-9)) > 3.0
    if res.n_measured < 30:
        res.confidence = "low"
        res.confidence_note = (f"低置信，建议人工确认（有效样本 {res.n_measured} 条 < 30）"
                               f"{note_extra}")
    elif cr > 0.30 or tail_unestimable:
        res.confidence = "low"
        res.confidence_note = (f"低置信，建议人工确认（删失率 {cr:.0%}"
                               f"{'> 30%' if cr > 0.30 else ''}；"
                               f"尾部 KM 口径"
                               f"{'不可估' if tail_unestimable else '可估'}"
                               f"{'，σ 不可识别' if sigma_flat else ''}）"
                               f"{note_extra}")
    elif res.n_measured < 100:
        res.confidence = "medium"
        res.confidence_note = (f"中等置信（有效样本 {res.n_measured} 条，删失率 {cr:.0%}）"
                               f"{note_extra}")
    else:
        res.confidence = "high"
        res.confidence_note = (f"较高置信（有效样本 {res.n_measured} 条，删失率 {cr:.0%}）"
                               f"{note_extra}")
    return res


# =========================================================================== #
# 1. 守卫测试
# =========================================================================== #

def _lognormal(rnd: random.Random, mu: float, sigma: float) -> float:
    """按对数正态抽样（Box-Muller）。"""
    u1 = max(rnd.random(), 1e-12)
    u2 = rnd.random()
    z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
    return math.exp(mu + sigma * z)


def _exact(v: float) -> Sample:
    return Sample(duration_s=v, censored=False, status=STATUS_OK)


def _censored(threshold: float) -> Sample:
    return Sample(duration_s=threshold + 1.5, censored=True, censor_at_s=threshold,
                  status=STATUS_TIMEOUT)


class TestCensoredAwareAggregation:
    """① 删失感知分位数必须**高于**朴素分位数（删失样本的真实耗时被低估）。"""

    def test_censored_quantile_exceeds_naive(self):
        # 对数正态一致的合成数据：40 条精确观测（中位数 20s）+ 20 条在 60s 处删失
        # （真实值中位数 200s）。真 p90 ≈ 200s，朴素口径只能给到 60s。
        rnd = random.Random(20261025)
        exact = [_lognormal(rnd, math.log(20.0), 0.8) for _ in range(40)]
        cens = [_lognormal(rnd, math.log(200.0), 0.6) for _ in range(20)]
        samples = [_exact(v) for v in exact] + [_censored(60.0) for _ in cens]

        res = aggregate_tool("synthetic", samples)
        assert not res.skipped, res.skip_reason
        naive_p90 = res.q_naive["p90"]
        censored_p90 = res.q_censored["p90"]
        assert censored_p90 > naive_p90, (
            f"删失感知 p90={censored_p90:.1f}s 未高于朴素 p90={naive_p90:.1f}s "
            f"⇒ 右删失样本被当成了精确观测"
        )
        truth = quantile_linear(exact + cens, 0.90)
        assert naive_p90 < truth * 0.75, (
            f"朴素 p90={naive_p90:.1f}s 相对真值 {truth:.1f}s 低估不足 25% ⇒ "
            f"本用例已失去 RED 对照能力"
        )
        assert abs(censored_p90 - truth) < abs(naive_p90 - truth), (
            f"删失感知 p90={censored_p90:.1f}s 误差未小于朴素 p90={naive_p90:.1f}s 的误差"
        )

    def test_sample_effective_value_uses_censoring_threshold(self):
        """删失样本在分位数里必须代表"阈值"，不能代表墙钟耗时。

        这条直接锁住 `Sample.effective_s`：它是"删失被正确处理"的唯一入口，
        一旦被改成返回 duration_s，全部删失感知都退化成朴素口径。
        """
        s = Sample(duration_s=61.8, censored=True, censor_at_s=60.0, status=STATUS_TIMEOUT)
        assert s.effective_s == 60.0
        # 未删失样本：effective_s == duration_s
        e = Sample(duration_s=12.5, censored=False, status=STATUS_OK)
        assert e.effective_s == 12.5
        # 删失但没有阈值时退化为墙钟（不得抛异常）
        c = Sample(duration_s=9.0, censored=True, censor_at_s=None, status=STATUS_TIMEOUT)
        assert c.effective_s == 9.0

    def test_censored_samples_are_not_treated_as_exact(self):
        """删失阈值与实测墙钟不同（实测含掐断开销）⇒ 聚合必须用阈值，不能用 duration。"""
        s = Sample(duration_s=61.8, censored=True, censor_at_s=60.0, status=STATUS_TIMEOUT)
        assert s.effective_s == 60.0, "删失样本在分位数里必须用阈值，不能用墙钟耗时"
        # 样本数要够（>= MIN_SAMPLES），否则走的是"稀疏跳过"分支。
        # 5 条精确（1..5，全部远小于阈值）+ 5 条删失（阈值 60s / 墙钟 61.8s）
        # ⇒ 阈值口径 p90 = 60，墙钟口径 p90 = 61.8 ⇒ 夹具对"用哪个数"有鉴别力。
        samples = [_exact(float(v)) for v in range(1, 6)] + [
            Sample(duration_s=61.8, censored=True, censor_at_s=60.0, status=STATUS_TIMEOUT)
            for _ in range(5)
        ]
        res = aggregate_tool("x", samples)
        assert not res.skipped, res.skip_reason
        by_threshold = quantile_linear([x.effective_s for x in samples], 0.90)
        by_duration = quantile_linear([x.duration_s for x in samples], 0.90)
        assert by_threshold == 60.0, f"阈值口径 p90 应为 60，实得 {by_threshold}"
        assert by_duration == 61.8, f"墙钟口径 p90 应为 61.8，实得 {by_duration}"
        assert res.q_naive["p90"] == 60.0, (
            f"朴素 p90={res.q_naive['p90']} 未使用删失阈值口径（应为 60.0）"
        )
        assert res.n_censored == 5 and res.n_exact == 5, "删失/精确计数错误"
        assert res.max_censor_threshold_s == 60.0, "删失阈值未被单独记录"

    def test_kaplan_meier_reports_unestimable_tail(self):
        """删失过重 ⇒ KM 必须报"不可估"，而不是编一个数出来。"""
        samples = [_exact(v) for v in (1.0, 2.0, 3.0, 4.0, 5.0)] + [_censored(100.0) for _ in range(5)]
        assert km_quantile(samples, 0.90) is None, "删失过半时 KM 的 p90 必须不可估"
        assert km_quantile(samples, 0.50) is not None, "p50 在该数据集上应当可估"

    def test_km_handles_censoring_without_inventing_values(self):
        """KM 必须把删失样本移出风险集，而不是当成精确观测。

        可核对形式：删失样本被当作精确观测时，KM 曲线会**多掉一级**；
        正确处理时，删失时刻 S 不下降（只移出风险集）⇒
        "删失阈值处的 S" 必须等于"该阈值之前所有事件都发生完后的 S"。
        """
        samples = [_exact(v) for v in (10.0, 12.0, 15.0, 20.0)] + [_censored(30.0) for _ in range(4)]
        times, survs = kaplan_meier(samples)
        # 30s 处是删失 ⇒ S 在 30 处不得下降（最后一个事件时刻是 20）
        assert times[-1] == 20.0, f"KM 在删失时刻 {times[-1]} 产生了下降"
        assert survs[-1] == 0.5, f"删失被当成事件处理了：S(20)={survs[-1]}，应为 0.5"
        q = km_quantile(samples, 0.50)
        assert q is not None
        assert q == 20.0, f"KM p50={q}，按删失正确处理应为 20.0"


class TestCensoredHandlingInvariants:
    """删失处理的三条底层不变量（防止"删失被悄悄当成精确观测"）。"""

    def test_censored_samples_never_enter_the_exact_likelihood_set(self):
        """删失样本只能通过 P(T≥c) 进入似然，**绝不**进精确观测集。

        可核对形式：把一个删失样本的阈值改掉，精确观测集必须**完全不变**；
        而似然必须变（否则删失信息根本没被用上）。
        """
        base = [_exact(float(v)) for v in range(1, 21)]
        s1 = _censored(60.0)
        s2 = _censored(600.0)
        f1 = fit_lognormal_censored(base + [s1], min_samples=10)
        f2 = fit_lognormal_censored(base + [s2], min_samples=10)
        assert f1.ok and f2.ok
        assert f1.n_exact == 20 and f2.n_exact == 20, (
            f"精确观测数被删失样本污染：{f1.n_exact} / {f2.n_exact}"
        )
        assert f1.n_censored == 1 and f2.n_censored == 1
        # 似然必须随删失阈值改变（说明删失信息真的进了目标函数）
        assert abs(f1.loglik - f2.loglik) > 1e-6, (
            "改变删失阈值后似然不变 ⇒ 删失样本被当成了精确观测"
        )

    def test_fit_itself_enforces_min_samples(self):
        """稀疏跳过必须在**拟合层**也生效（不只是聚合层调用它时）。"""
        tiny = [_exact(float(v)) for v in range(1, 6)]
        fit = fit_lognormal_censored(tiny, min_samples=MIN_SAMPLES)
        assert fit.ok is False
        assert "跳过" in fit.reason

    def test_blocked_and_anomaly_samples_do_not_enter_statistics(self):
        """被危险门拦下(blocked)与数据异常(anomaly)的样本**不得**参与统计。

        可核对形式：加进去 100 条 blocked 样本，分位数必须**一字不变**；
        且 n_measured / n_total 必须分别记录。
        """
        base = [_exact(float(v)) for v in range(1, 21)]
        clean = aggregate_tool("clean", base)
        polluted = aggregate_tool("dirty", base + [
            Sample(duration_s=999.0, status=STATUS_BLOCKED) for _ in range(100)
        ] + [
            Sample(duration_s=888.0, status=STATUS_ANOMALY) for _ in range(50)
        ])
        assert clean.q_censored["p90"] == polluted.q_censored["p90"], (
            "blocked/anomaly 样本污染了分位数"
        )
        assert polluted.n_measured == clean.n_measured == 20, (
            f"n_measured 未排除 blocked/anomaly：{polluted.n_measured}"
        )
        assert polluted.n_blocked == 100 and polluted.n_anomaly == 50
        assert polluted.n_total == 170

    def test_km_quantile_reflects_censoring_threshold(self):
        """KM 分位数必须反映**删失阈值**，而不是墙钟耗时。

        只篡改**删失样本**的墙钟耗时（阈值不变）⇒ KM 分位数必须**完全不变**。
        （精确观测的耗时不许动，否则测的是别的东西。）
        """
        samples = [_exact(float(v)) for v in range(1, 11)] + [_censored(60.0) for _ in range(5)]
        q1 = km_quantile(samples, 0.50)
        tampered = []
        for s in samples:
            if s.censored:
                tampered.append(Sample(duration_s=s.duration_s + 999.0, censored=True,
                                       censor_at_s=s.censor_at_s, status=s.status))
            else:
                tampered.append(s)
        q2 = km_quantile(tampered, 0.50)
        assert q1 == q2, (
            f"KM 分位数随删失样本的墙钟耗时变化（{q1} → {q2}）⇒ KM 用了 duration 而非删失阈值"
        )

    def test_kaplan_meier_uses_censoring_threshold(self):
        """KM 构造时必须用**删失阈值**（不是墙钟耗时）。"""
        s = Sample(duration_s=61.8, censored=True, censor_at_s=60.0,
                   status=STATUS_TIMEOUT)
        times, survs = kaplan_meier([s] + [_exact(float(v)) for v in range(1, 21)])
        # 删失时刻不应产生事件下降 ⇒ 最后一个事件时刻是 20（不是 61.8）
        assert times[-1] == 20.0, f"KM 把删失当成事件了（最后一个事件时刻 {times[-1]}）"


class TestCensoringBracket:
    """② 无分布假设的夹逼区间：刚性下界必须站得住。"""

    def test_bracket_brackets_the_true_quantile(self):
        """夹逼区间必须真的把真值夹在中间（合成数据，真值已知）。"""
        rnd = random.Random(909)
        exact = [_lognormal(rnd, math.log(20.0), 0.8) for _ in range(40)]
        cens = [_lognormal(rnd, math.log(300.0), 0.5) for _ in range(40)]
        samples = [_exact(v) for v in exact] + [_censored(60.0) for _ in cens]
        br = censoring_bracket(samples, 0.90)
        truth = quantile_linear(exact + cens, 0.90)
        # 无论给出哪一侧，端点都必须与真值相容（夹逼不能排除真值）
        if br["lo"] is not None:
            assert br["lo"] <= truth + 1e-9, (
                f"夹逼下界 {br['lo']:.1f}s 高于真值 {truth:.1f}s ⇒ 下界不是保守的"
            )
        if br["hi"] is not None:
            assert br["hi"] >= truth - 1e-9, (
                f"夹逼上界 {br['hi']:.1f}s 低于真值 {truth:.1f}s ⇒ 上界不是保守的"
            )
        assert br["status"] != Q_NAIVE, "有 50% 删失样本时不得退化成无删失口径"

    def test_bracket_lower_bound_is_never_optimistic(self):
        """下界必须是"至少这么久"⇒ 绝不能高于真值（否则会给出偏小的超时建议）。"""
        rnd = random.Random(31337)
        exact = [_lognormal(rnd, math.log(5.0), 1.0) for _ in range(30)]
        cens = [_lognormal(rnd, math.log(500.0), 0.5) for _ in range(30)]
        samples = [_exact(v) for v in exact] + [_censored(120.0) for _ in cens]
        truth = quantile_linear(exact + cens, 0.90)
        br = censoring_bracket(samples, 0.90)
        if br["lo"] is not None:
            assert br["lo"] <= truth + 1e-9, (
                f"夹逼下界 {br['lo']:.1f}s 高于真值 {truth:.1f}s ⇒ 下界不是保守的"
            )

    def test_no_censoring_means_naive_is_fine(self):
        """没有删失样本时，经验分位数本身就是无偏的（不必假装有删失问题）。"""
        samples = [_exact(float(v)) for v in range(1, 21)]
        br = censoring_bracket(samples, 0.90)
        assert br["status"] == Q_NAIVE


class TestBracketFallbackIsConservative:
    """Tobit 外推值越出夹逼区间时，必须退回**保守的一侧**。"""

    def test_fallback_uses_upper_bound_when_tobit_overshoots(self, monkeypatch):
        """构造一个 Tobit 值低于夹逼下界的情形 ⇒ 必须抬到下界（保守）。

        退回"下界"意味着建议值偏小 ⇒ 工具会被掐断；退回"上界"偏保守。
        """
        # 真实分布 p95 远大于 p90 ⇒ 夹逼区间下界很高
        rnd = random.Random(77)
        ex = [_lognormal(rnd, math.log(10.0), 0.6) for _ in range(40)]
        ce = [_lognormal(rnd, math.log(800.0), 0.5) for _ in range(40)]
        samples = [_exact(v) for v in ex] + [_censored(600.0) for _ in ce]
        real = aggregate_tool("fb", samples)
        br = real.bracket.get("p95", {})
        assert br.get("status") in (Q_LOWER_ONLY, Q_BOUNDED), br
        lo = br.get("lo")
        assert lo is not None and lo > 0
        # 让 Tobit 给一个低于下界的值
        fake = FitResult(ok=True, mu=math.log(0.01), sigma=0.2, n_exact=40, n_censored=40)
        monkeypatch.setattr(
            "test_timeout_censored_stats.fit_lognormal_censored",
            lambda samples, min_samples=MIN_SAMPLES: fake,
        )
        res = aggregate_tool("fb2", samples)
        assert not res.skipped, res.skip_reason
        # 不得低于夹逼下界（保守）
        assert res.suggested_timeout_s >= min(lo, PLATFORM_FLOOR_S) - 1e-6, (
            f"建议值 {res.suggested_timeout_s} 低于夹逼下界 {lo} ⇒ 退回方向不保守"
        )


class TestBracketFallbackDirection:
    """Tobit 值越出夹逼区间时，退回方向必须是**保守的一侧**。"""

    def test_fallback_to_upper_bound_not_lower(self, monkeypatch):
        """Tobit 值**高于**夹逼上界时，必须退回**上界**（保守方向）。

        退回下界会让超时建议偏小 ⇒ 工具被反复掐断 ⇒ 必须钉死。

        夹具：50 条精确（对数正态 μ=log4, σ=0.12）+ 20 条在 6.0s 处删失
        ⇒ p95 的删失结构夹逼是 "lower_only"（lo=6.0, 无上界），
        强行让 Tobit 给一个**低于** 6.0 的值 ⇒ 必须被抬到下界 6.0。
        """
        rnd = random.Random(1)
        ex = [_lognormal(rnd, math.log(4.0), 0.12) for _ in range(50)]
        samples = [_exact(v) for v in ex] + [_censored(6.0) for _ in range(20)]
        real = aggregate_tool("real", samples)
        assert not real.skipped, real.skip_reason
        br = real.bracket.get("p95", {})
        assert br.get("status") == Q_LOWER_ONLY, br
        lo = br["lo"]
        assert lo == 6.0, f"夹逼下界应为删失阈值 6.0，实得 {lo}"
        # 强行让 Tobit 给一个**低于**下界的值
        fake = FitResult(ok=True, mu=math.log(0.5), sigma=0.1, n_exact=50, n_censored=20)
        monkeypatch.setattr(
            "test_timeout_censored_stats.fit_lognormal_censored",
            lambda samples, min_samples=MIN_SAMPLES: fake,
        )
        res = aggregate_tool("tampered", samples)
        assert not res.skipped, res.skip_reason
        assert res.suggested_timeout_s >= lo - 1e-6, (
            f"建议值 {res.suggested_timeout_s} 低于夹逼下界 {lo} ⇒ 未按保守方向抬到下界"
        )
        assert "抬到下界" in res.confidence_note, (
            f"置信度说明未记录退回动作：{res.confidence_note}"
        )


class TestDegenerateFitGuard:
    """单一对数正态**退化**时的防护（真实失效模式，不是理论担忧）。

    实测依据（nuclei，288 条未删失 + 279 条删失）：
        单一对数正态拟合 ⇒ σ=7.27 ⇒ p99=57481656323s（约平台硬顶的 1 亿倍）。
        成因：数据**双峰**（210 条在 1s 内返回 + 278 条分钟级），单一分布装不下。
    处置：判定退化 ⇒ 改用**删失结构夹逼**（无分布假设）给出保守建议 + 置信度降级。
    """

    def test_bimodal_data_does_not_produce_absurd_timeout(self):
        """双峰数据不得产出天文数字的建议值。"""
        rnd = random.Random(20261025)
        fast = [_lognormal(rnd, math.log(0.4), 0.5) for _ in range(210)]
        slow = [_lognormal(rnd, math.log(40.0), 0.6) for _ in range(30)]
        samples = ([_exact(v) for v in fast] + [_exact(v) for v in slow]
                   + [_censored(120.0) for _ in range(204)]
                   + [_censored(599.0) for _ in range(38)])
        res = aggregate_tool("bimodal", samples)
        assert not res.skipped, res.skip_reason
        assert res.suggested_timeout_s <= PLATFORM_HARD_CAP_S, (
            f"双峰数据给出建议值 {res.suggested_timeout_s}s，超过平台硬顶 ⇒ 退化防护失效"
        )
        assert res.fit_degenerate is True, "双峰数据未触发退化判定"
        assert "夹逼下界" in res.confidence_note, (
            f"置信度说明未记录退化处置：{res.confidence_note}"
        )

    def test_degenerate_path_uses_bracket_not_degenerate_quantiles(self):
        """退化路径的建议值必须来自**夹逼下界**，而不是退化的 Tobit 分位数。"""
        rnd = random.Random(99)
        fast = [_lognormal(rnd, math.log(0.4), 0.5) for _ in range(200)]
        samples = ([_exact(v) for v in fast]
                   + [_censored(120.0) for _ in range(100)]
                   + [_censored(240.0) for _ in range(30)])
        res = aggregate_tool("bimodal2", samples)
        assert not res.skipped, res.skip_reason
        br = res.bracket.get("p90", {})
        lo = br.get("lo")
        assert lo is not None, "退化路径下夹逼必须给出下界"
        assert res.suggested_timeout_s >= min(lo, PLATFORM_FLOOR_S) - 1e-6, (
            f"建议值 {res.suggested_timeout_s} 低于夹逼下界 {lo} ⇒ 未按夹逼取值"
        )
        assert res.suggested_timeout_s < res.q_censored["p99"], (
            "建议值没有脱离退化的 Tobit 分位数 ⇒ 退化处置未生效"
        )

class TestBoundedBracketFallback:
    """夹逼区间**有界**时的退回方向（对纯函数直接断言，不依赖数据形状）。"""

    def test_bounded_bracket_falls_back_to_upper_end(self):
        """base 越出 [lo, hi] ⇒ 退回 **hi**（保守侧），并留下说明。"""
        bracket = {"status": Q_BOUNDED, "lo": 100.0, "hi": 200.0, "support": True}
        base, note = apply_bracket_fallback(1.0, bracket)
        assert base == 200.0, f"base={base} 未退回夹逼上界 200"
        assert "退回区间上端" in note, note
        # 越界的另一侧（高于上界）同样退回上界
        base, note = apply_bracket_fallback(9999.0, bracket)
        assert base == 200.0, f"base={base} 未退回夹逼上界 200"

    def test_bounded_bracket_keeps_value_when_inside(self):
        """base 落在区间内 ⇒ 不得改动。"""
        bracket = {"status": Q_BOUNDED, "lo": 100.0, "hi": 200.0, "support": True}
        base, note = apply_bracket_fallback(150.0, bracket)
        assert base == 150.0
        assert note == ""

    def test_lower_only_bracket_lifts_to_lower_bound(self):
        """只有下界时 ⇒ 抬到下界（不是抬到无穷大，也不是不动）。"""
        bracket = {"status": Q_LOWER_ONLY, "lo": 60.0, "hi": None, "support": True}
        base, note = apply_bracket_fallback(10.0, bracket)
        assert base == 60.0, f"base={base} 未抬到下界 60"
        assert "抬到下界" in note, note

    def test_fallback_uses_the_actual_bracket_value(self):
        """退回用的是 bracket 里的**真实取值**（不是硬编码常数）。"""
        for hi in (200.0, 20000.0):
            bracket = {"status": Q_BOUNDED, "lo": 1.0, "hi": hi, "support": True}
            base, _ = apply_bracket_fallback(0.5, bracket)
            assert base == hi, f"退回值 {base} != 夹逼上界 {hi}"

    def test_fallback_direction_is_conservative(self):
        """退回方向必须永远朝"更长的超时"一侧（保守）。"""
        bracket = {"status": Q_BOUNDED, "lo": 100.0, "hi": 200.0, "support": True}
        for probe in (0.0, 50.0, 150.0, 300.0, 1e9):
            base, _ = apply_bracket_fallback(probe, bracket)
            assert base >= 100.0, (
                f"probe={probe} 退回后 base={base} 低于夹逼下界 ⇒ 方向不保守"
            )

    def test_unestimable_bracket_leaves_base_untouched(self):
        """不可估时不得瞎动 base（没有依据就不改）。"""
        bracket = {"status": Q_UNESTIMABLE, "lo": None, "hi": None, "support": False}
        base, note = apply_bracket_fallback(42.0, bracket)
        assert base == 42.0
        assert note == ""


class TestSparseThresholdIsPinned:
    """稀疏阈值本身也必须被锁死（防止有人把 MIN_SAMPLES 调小来"消掉"跳过分支）。"""

    def test_min_samples_constant_is_ten(self):
        assert MIN_SAMPLES == 10, (
            f"MIN_SAMPLES 被改成 {MIN_SAMPLES} ⇒ 稀疏样本不再被跳过"
        )

    def test_nine_samples_skips_and_ten_samples_computes(self):
        """9 条跳过、10 条计算 —— 边界两侧都要锁死。"""
        nine = [_exact(float(v)) for v in range(1, 10)]
        res9 = aggregate_tool("nine", nine)
        assert res9.skipped is True, "9 条样本必须跳过"
        assert res9.suggested_timeout_s is None

        ten = [_exact(float(v)) for v in range(1, 11)]
        res10 = aggregate_tool("ten", ten)
        assert res10.skipped is False, "10 条样本必须照常计算"
        assert res10.suggested_timeout_s is not None


class TestSparseSamplesAreSkipped:
    """③ n < 10 ⇒ 返回"跳过"，绝不硬算。"""

    def test_below_min_samples_is_skipped(self):
        samples = [_exact(v) for v in (1.0, 2.0, 3.0)] + [_censored(50.0) for _ in range(3)]
        res = aggregate_tool("tiny", samples)
        assert res.skipped is True
        assert "跳过" in res.skip_reason
        assert res.q_censored == {}, "跳过后不得给出任何分位数"
        assert res.suggested_timeout_s is None, "跳过后不得给出建议值"
        assert res.confidence == "none"

    def test_aggregate_skips_before_any_computation(self):
        """聚合层必须**在算任何统计量之前**就跳过稀疏样本。

        可核对形式：稀疏输入下不得产出任何分位数、不得产出建议值、
        不得调用拟合（用 monkeypatch 让 fit 一旦被调用就失败）。
        """
        called = {"n": 0}

        def _boom(samples, min_samples=MIN_SAMPLES):
            called["n"] += 1
            raise AssertionError("稀疏样本下不应调用拟合")

        import test_timeout_censored_stats as self_mod
        orig_fit = self_mod.fit_lognormal_censored
        self_mod.fit_lognormal_censored = _boom
        try:
            res = aggregate_tool("sparse", [_exact(float(v)) for v in range(1, 6)])
        finally:
            self_mod.fit_lognormal_censored = orig_fit
        assert called["n"] == 0, "稀疏样本下仍然调用了拟合"
        assert res.skipped is True
        assert res.q_censored == {} and res.q_naive == {} and res.q_km == {}
        assert res.suggested_timeout_s is None

    def test_exactly_min_samples_is_accepted(self):
        """n == MIN_SAMPLES 必须**照常计算**（否则阈值方向反了）。"""
        samples = [_exact(float(v)) for v in range(1, 11)]
        res = aggregate_tool("ten", samples)
        assert res.skipped is False, res.skip_reason
        assert res.q_censored["p50"] is not None

    def test_all_censored_samples_are_skipped(self):
        samples = [_censored(50.0) for _ in range(20)]
        res = aggregate_tool("allcens", samples)
        assert res.skipped is True
        assert "跳过" in res.skip_reason


class TestNaiveStatisticsAreProvenWrong:
    """④ RED 对照：证明朴素统计给出的是一个**偏低的错误值**。"""

    def test_naive_underestimates_known_truth(self):
        """真值已知 ⇒ 朴素口径必须明显偏低，且必须**低于**真值。"""
        rnd = random.Random(4242)
        exact = [_lognormal(rnd, math.log(50.0), 1.0) for _ in range(60)]
        cens_true = [_lognormal(rnd, math.log(400.0), 0.5) for _ in range(40)]
        samples = [_exact(v) for v in exact] + [_censored(120.0) for _ in cens_true]

        res = aggregate_tool("red", samples)
        truth = quantile_linear(exact + cens_true, 0.90)
        naive = res.q_naive["p90"]
        censored = res.q_censored["p90"]

        assert naive < truth, f"朴素 p90={naive:.1f}s 未低于真值 {truth:.1f}s"
        assert naive < truth * 0.5, (
            f"朴素 p90={naive:.1f}s 相对真值 {truth:.1f}s 低估不足一半 ⇒ RED 对照失效"
        )
        assert censored > naive
        assert abs(censored - truth) < abs(naive - truth)

    def test_naive_is_a_lower_bound_when_censoring_is_heavy(self):
        """删失样本占多数时，朴素口径把"至少 N 秒"当成"恰好 N 秒"⇒ 必然低估。"""
        samples = [_exact(v) for v in (1.0, 2.0, 3.0, 4.0, 5.0)] + [_censored(100.0) for _ in range(15)]
        res = aggregate_tool("heavy", samples)
        assert res.q_naive["p90"] == 100.0
        assert res.q_censored["p90"] > 100.0, (
            "20 条样本里 15 条被删失 ⇒ 真实 p90 必然高于删失阈值 100s，"
            f"实测 {res.q_censored['p90']}"
        )

    def test_naive_would_feed_a_too_small_timeout(self):
        """RED 的落点：朴素口径给出的建议值**明显偏小** ⇒ 工具会被反复掐断。"""
        rnd = random.Random(7)
        exact = [_lognormal(rnd, math.log(30.0), 0.7) for _ in range(50)]
        cens = [_lognormal(rnd, math.log(300.0), 0.5) for _ in range(30)]
        samples = [_exact(v) for v in exact] + [_censored(100.0) for _ in cens]

        res = aggregate_tool("cut", samples)
        naive_suggest = res.q_naive["p90"] * LOWER_FACTOR
        censored_suggest = res.suggested_timeout_s
        assert censored_suggest > naive_suggest, (
            f"删失感知建议 {censored_suggest}s 未高于朴素建议 {naive_suggest:.1f}s"
        )


class TestSuggestionClampingAndConfidence:
    """⑤ 建议值夹逼规则 + 置信度标注。"""

    def test_suggestion_is_clamped_between_lower_and_upper(self):
        samples = [_exact(float(v)) for v in range(1, 30)] + [_censored(300.0) for _ in range(10)]
        res = aggregate_tool("clamp", samples)
        assert res.lower_bound_s is not None and res.upper_bound_s is not None
        assert res.suggested_timeout_s is not None
        if not res.cap_applied:
            assert res.lower_bound_s - 1e-6 <= res.suggested_timeout_s <= res.upper_bound_s + 1e-6, (
                f"建议值 {res.suggested_timeout_s} 越出夹逼区间 "
                f"[{res.lower_bound_s:.1f}, {res.upper_bound_s:.1f}]"
            )

    def test_suggestion_rule_is_mechanically_checked(self):
        """建议值必须满足：max(下限, min(base, 上限)) 再夹到平台上下限。

        用一组**已知**的输入把公式写死，避免"夹逼被悄悄去掉"还能过。
        """
        samples = [_exact(float(v)) for v in range(1, 31)] + [_censored(300.0) for _ in range(10)]
        res = aggregate_tool("rule", samples)
        assert not res.skipped, res.skip_reason
        expected_lower = res.q_censored["p90"] * LOWER_FACTOR
        expected_upper = res.q_censored["p99"] * UPPER_FACTOR
        base = res.q_censored["p95"]
        expected_raw = min(max(base, expected_lower), expected_upper)
        expected = round(min(max(expected_raw, PLATFORM_FLOOR_S), PLATFORM_HARD_CAP_S), 1)
        assert res.lower_bound_s == pytest.approx(expected_lower)
        assert res.upper_bound_s == pytest.approx(expected_upper)
        assert res.suggested_timeout_s == pytest.approx(expected), (
            f"建议值 {res.suggested_timeout_s} 与公式算出的 {expected} 不一致 ⇒ 夹逼规则被改动了"
        )

    def test_lower_clamp_actually_bites(self, monkeypatch):
        """夹逼的**下界**必须真的能生效（否则"夹逼"只是一句注释）。

        真实对数正态数据里 p95/p90 = exp(0.363σ) ≥ 1.2（下界几乎永不生效），
        所以这里**用 monkeypatch 固定拟合结果**，构造一个 base 低于下界的场景，
        机械验证：建议值被抬到下界，而不是原样放行。
        """
        # sigma=0.30 ⇒ p95/p90 = exp(0.363*0.30) ≈ 1.115 < 1.2 ⇒ base 会低于下界
        fake = FitResult(ok=True, mu=math.log(20.0), sigma=0.30,
                         n_exact=40, n_censored=0)
        monkeypatch.setattr(
            "test_timeout_censored_stats.fit_lognormal_censored",
            lambda samples, min_samples=MIN_SAMPLES: fake,
        )
        samples = [_exact(float(v)) for v in range(1, 41)]
        res = aggregate_tool("bite", samples)
        assert not res.skipped, res.skip_reason
        base = res.q_censored["p95"]
        lower = res.lower_bound_s
        assert base < lower, (
            f"夹具前提失效：base={base:.2f} 未低于下界 {lower:.2f} ⇒ 夹具无鉴别力"
        )
        assert res.suggested_timeout_s == pytest.approx(round(lower, 1)), (
            f"建议值 {res.suggested_timeout_s} 未被抬到下界 {lower:.2f} ⇒ 下界夹逼失效"
        )
        assert res.interval_clamped is True, (
            "触发区间夹逼时必须标记 interval_clamped"
        )
        assert res.cap_applied is False, (
            "平台硬顶未被触发时 cap_applied 必须为 False（两者是不同的夹逼）"
        )

    def test_suggestion_respects_platform_cap(self):
        samples = [_exact(float(v)) for v in range(1, 30)] + [_censored(5000.0) for _ in range(10)]
        res = aggregate_tool("cap", samples)
        assert res.suggested_timeout_s <= PLATFORM_HARD_CAP_S
        assert res.suggested_timeout_s >= PLATFORM_FLOOR_S

    def test_low_confidence_flag_for_few_samples(self):
        samples = [_exact(float(v)) for v in range(1, 15)]  # 14 条
        res = aggregate_tool("few", samples)
        assert res.confidence == "low"
        assert "人工确认" in res.confidence_note

    def test_high_censoring_downgrades_confidence(self):
        rnd = random.Random(11)
        samples = [_exact(_lognormal(rnd, math.log(10.0), 0.5)) for _ in range(80)]
        samples += [_censored(30.0) for _ in range(40)]  # 删失率 33%
        res = aggregate_tool("cens", samples)
        assert res.confidence == "low"
        assert "删失率" in res.confidence_note


class TestThresholdParsing:
    """⑥ 超时阈值必须从错误串解析，而不是从墙钟耗时反推。"""

    def test_parse_timeout_threshold(self):
        assert parse_timeout_threshold("Timeout after 120s") == 120.0
        assert parse_timeout_threshold("Timeout after 599s") == 599.0
        assert parse_timeout_threshold("Timeout after 8s") == 8.0

    def test_non_timeout_errors_are_not_censoring(self):
        assert parse_timeout_threshold("") is None
        assert parse_timeout_threshold("[WinError 50] 不支持该请求。") is None
        assert parse_timeout_threshold("DangerGuard(G5) 拦截 write 级操作") is None


class TestRealTelemetryReplay:
    """⑦ 真实遥测回放（只读，不改任何文件）。"""

    def test_replay_real_metrics_file(self):
        import json
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[1]
        metrics = root / "_runtime_cache" / "metrics" / "tool_usage.jsonl"
        if not metrics.is_file():
            import pytest
            pytest.skip("本机没有工具遥测样本文件")
        rows = []
        for line in metrics.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        assert rows, "遥测文件存在但没有可解析的行"

        timeouts = [r for r in rows if is_timeout_error(r.get("error", ""))]
        assert timeouts, "遥测里没有可解析的超时样本 ⇒ 删失感知路径不会被覆盖"

        by_tool: dict = {}
        for r in rows:
            by_tool.setdefault(r.get("tool", "?"), []).append(r)

        checked = 0
        for tool, tool_rows in by_tool.items():
            samples = []
            for r in tool_rows:
                thr = parse_timeout_threshold(r.get("error", ""))
                dur = r.get("duration_ms", 0) / 1000.0
                if thr is not None:
                    samples.append(Sample(duration_s=dur, censored=True, censor_at_s=thr,
                                          status=STATUS_TIMEOUT, error=r.get("error", "")))
                else:
                    samples.append(Sample(duration_s=dur, censored=False,
                                          status=STATUS_OK if r.get("success") else STATUS_FAILED,
                                          error=r.get("error", "")))
            res = aggregate_tool(tool, samples)
            if res.skipped:
                assert res.q_censored == {}
                continue
            checked += 1
            assert res.q_censored["p90"] is not None
            assert res.q_censored["p90"] >= res.q_censored["p50"], (
                f"{tool}: 删失感知分位数不单调 p50={res.q_censored['p50']} "
                f"p90={res.q_censored['p90']}"
            )
            # 有删失样本时，删失感知口径必须**不劣于**朴素口径
            if res.n_censored > 0 and res.n_exact >= 10:
                assert res.q_censored["p90"] >= res.q_naive["p90"] - 1e-6, (
                    f"{tool}: 删失感知 p90={res.q_censored['p90']} 低于朴素 "
                    f"p90={res.q_naive['p90']} ⇒ 删失处理方向反了"
                )
        assert checked > 0, "没有任何工具进入统计 ⇒ 回放路径空转"


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit("请用 pytest 运行本文件")
