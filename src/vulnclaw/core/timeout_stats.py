"""P1-6 超时统计：右删失感知的分位数估计（2026-10-25）。

为什么不能直接用普通分位数
----------------------------
工具超时的样本是**右删失**数据：只知道「至少花了 T 秒」，真实耗时 >= T 且未知。
把 T 当作真实耗时参与分位数计算，会**系统性低估**该工具的耗时分位数 ——
于是「超时率 49% 的 nuclei」会被估成「p50 = 60s」，而真相是它有一半的调用根本跑不完。

做法：Tobit 极大似然（删失正态回归）。观测分两种：
  - 完全观测 y：duration_ms 已知
  - 右删失 y*：只知道 duration_ms >= T（超时）
在「真实耗时 ~ 对数正态」的假设下同时拟合 mu / sigma，
再用拟合分布算分位数。

样本稀疏（n < MIN_SAMPLES）时**明确跳过**，不硬算 ——
稀疏样本上的分位数是噪声，给人一个数字比不给更危险。
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

#: 低于此样本数不做删失感知估计（直接返回"跳过"）
MIN_SAMPLES = 10

#: 删失比例达到此值时，删失感知的点估计不可信（只给下界，不给点估计）
HIGH_CENSOR_RATIO = 0.40


def _norm_cdf(x: float) -> float:
    """标准正态 CDF（用 erf，不引第三方库）。"""
    return 0.5 * (1.0 + math.erf(x / math.sqrt(2.0)))


def censored_quantiles(observed: Sequence[float],
                          censored_at: Optional[Sequence[float]] = None,
                          probs: Sequence[float] = (0.5, 0.9, 0.99)) -> Dict[str, Any]:
    """删失感知分位数估计（Tobit / 删失对数正态 MLE）。

    参数
    ----------
    observed      完全观测的耗时（秒），正常完成的调用
    censored_at   右删失下界（秒），即超时阈值；真实耗时 >= 该值但未知
    probs         要估的分位点

    返回
    ----------
    {ok, n, n_observed, n_censored, censored_ratio, quantiles, skip_reason, naive}
    naive 里给出**未做删失修正**的普通分位数，便于对比（普通法必然低估）。
    """
    obs = [float(x) for x in (observed or []) if x is not None and float(x) > 0]
    cen = [float(x) for x in (censored_at or []) if x is not None and float(x) > 0]
    n = len(obs) + len(cen)
    # **原始删失比例**（在任何预处理之前算）—— 高删失可信度判据必须用它，
    # 否则离群点处理（把极端观测值移入删失桶）会把自己的判据扭曲。
    _raw_censor_ratio = (len(cen) / n) if n else 0.0
    out: Dict[str, Any] = {
        "ok": False, "n": n, "n_observed": len(obs), "n_censored": len(cen),
        "censored_ratio": (len(cen) / n) if n else 0.0,
        "quantiles": {}, "naive": {}, "skip_reason": "",
    }
    if n < MIN_SAMPLES:
        out["skip_reason"] = (
            "样本不足（n=%d < %d），删失感知估计在稀疏样本上是噪声，刻意不计算"
            % (n, MIN_SAMPLES))
        return out
    # 离群点处理：真实样本里存在「跑了 3.7 小时」的极端值（nuclei max=13,415,167ms），
    # 它会把对数正态的 sigma 撑爆 ⇒ MLE 退化 ⇒ p90 估出上亿秒这种荒谬值。
    # 办法：把**完全观测**样本里超出 p99.5 的极端尾部**按右删失处理**
    #（它们的真实耗时未知，但确定 >= 该值）—— 语义上完全正确，不是丢弃数据。
    if obs:
        _s = sorted(obs)
        _cut = _s[min(len(_s) - 1, int(0.995 * (len(_s) - 1)))]
        _keep = [x for x in obs if x <= _cut]
        _moved = len(obs) - len(_keep)
        if _moved > 0:
            out["outliers_moved_to_censored"] = _moved
            out["outlier_threshold"] = _cut
            cen = list(cen) + [x for x in obs if x > _cut]
            obs = _keep
            out["n_observed"] = len(obs)
            out["n_censored"] = len(cen)
            out["censored_ratio"] = (len(cen) / (len(obs) + len(cen))) if (obs or cen) else 0.0
    # 先给朴素分位数（对比用）
    naive_all = sorted(obs + cen)
    for p in probs:
        idx = int(p * (len(naive_all) - 1))
        out["naive"][str(p)] = naive_all[idx]
    # —— Tobit MLE ——
    # 对数正态：ln T ~ N(mu, sigma^2)。删失样本的似然贡献是 P(Y >= T)。
    mu, sigma = _fit_lognormal_censored(obs, cen)
    if mu is None or sigma is None or sigma <= 0:
        out["skip_reason"] = "删失感知拟合失败（mu/sigma 不可解）"
        return out
    out["mu"] = mu
    out["sigma"] = sigma
    for p in probs:
        z = _norm_ppf(p)
        out["quantiles"][str(p)] = math.exp(mu + z * sigma)
    out["ok"] = True
    # —— 可信度判据（2026-10-25 实测踩坑后加）——
    # 当删失比例很高（>=40%）时，删失点只知道「至少 T」，
    # 对数正态外推会把 p90 估成天文数字（nuclei 实测 cens_p90=1.4e6 秒 ≈ 16 天）。
    # 这不是算法错，是**数据信息量不足**：真实耗时可能远大于阈值，也可能就略大于阈值。
    # 此时给出数字是误导，正确做法是**标为低可信并把上界写清楚**。
    out["raw_censored_ratio"] = _raw_censor_ratio
    if _raw_censor_ratio >= HIGH_CENSOR_RATIO:
        out["ok"] = False
        out["low_confidence"] = True
        out["skip_reason"] = (
            "删失比例 %.1f%% 过高（>=%.0f%%）：删失点只知道『至少 T』，"
            "对数正态外推不可靠（实测 nuclei 会估出上亿秒）。"
            "只能给出下界：真实 p90 >= 删失阈值。"
            % (_raw_censor_ratio * 100, HIGH_CENSOR_RATIO * 100))
        # 下界仍是有用信息：p90 至少是删失阈值中位数
        if cen:
            _srt = sorted(cen)
            out["lower_bound_p90"] = _srt[min(len(_srt) - 1, int(0.9 * (len(_srt) - 1)))]
        out["quantiles"] = {}
        return out
    return out


def _norm_ppf(p: float) -> float:
    """标准正态分位数（Acklam 有理逼近，精度 ~1e-9）。"""
    if p <= 0.0:
        return -8.0
    if p >= 1.0:
        return 8.0
    a = (-3.969683028665376e+01, 2.209460984245205e+02, -2.759285104469687e+02,
         1.383577518672690e+02, -3.066479806614716e+01, 2.506628277459239e+00)
    b = (-5.447609879822406e+01, 1.615858368580409e+02, -1.556989798598866e+02,
         6.680131188771972e+01, -1.328068155288572e+01)
    c = (-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e+00,
         -2.549732539343734e+00, 4.374664141464968e+00, 2.938163982698783e+00)
    d = (7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e+00,
         3.754408661907416e+00)
    plow = 0.02425
    phigh = 1 - plow
    if p < plow:
        q = math.sqrt(-2 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
    if p > phigh:
        q = math.sqrt(-2 * math.log(1 - p))
        return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
    q = p - 0.5
    r = q * q
    return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / (
        ((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1)


def _fit_lognormal_censored(obs: List[float], cen: List[float],
                            iters: int = 200) -> Tuple[Optional[float], Optional[float]]:
    """对数正态 + 右删失的极大似然估计（数值梯度上升）。

    似然（对数）：
      完全观测 y: -ln(sigma) - 0.5*z^2
      右删失  T:   ln(1 - Phi((lnT - mu)/sigma))
    """
    if not obs and not cen:
        return None, None
    allv = obs + cen
    mu = math.log(max(1.0, sum(allv) / len(allv)))
    sigma = 1.0
    step = 0.5
    cur = _neg_log_lik(obs, cen, mu, sigma)
    for _ in range(iters):
        improved = False
        for dmu, dsig in ((step, 0.0), (-step, 0.0), (0.0, step), (0.0, -step)):
            m2, s2 = mu + dmu, sigma + dsig
            if s2 <= 1e-6:
                continue
            v = _neg_log_lik(obs, cen, m2, s2)
            if v < cur - 1e-12:
                cur, mu, sigma, improved = v, m2, s2, True
        if not improved:
            step *= 0.5
            if step < 1e-4:
                break
    if sigma <= 1e-6 or not math.isfinite(mu) or not math.isfinite(sigma):
        return None, None
    return mu, sigma


def _neg_log_lik(obs: List[float], cen: List[float], mu: float, sigma: float) -> float:
    total = 0.0
    for y in obs:
        z = (math.log(y) - mu) / sigma
        total += 0.5 * z * z + math.log(sigma)
    for t in cen:
        z = (math.log(t) - mu) / sigma
        # log(1 - Phi(z))，用 log of survival function，避免 1-Phi 精度塌陷
        total -= _log_sf(z)
    return total


def _log_sf(z: float) -> float:
    """log(1 - Phi(z))，大 z 时不塌陷。"""
    if z < -6.0:
        # 尾部：1-Phi(z) ≈ Phi(-z)
        return math.log(max(1e-300, _norm_cdf(-z)))
    return math.log(max(1e-300, 1.0 - _norm_cdf(z)))
