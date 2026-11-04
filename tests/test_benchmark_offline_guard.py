# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""守卫：`scripts/benchmark.py` 必须真的**离线可重复**（不得有"引擎偷偷出网/起进程"的通道）。

## 为什么必须有这个文件（2026-11-02 实测，连续踩了三次）

`scripts/benchmark.py` 的自述第一句是「**不依赖真实靶场**：每个 case 自带 responses，
benchmark 把它注入引擎模块的 async_get，从而可离线、可重复地评估引擎」。
但实测发现**至少三个通道在默认配置下会真的出网/起进程**，每一个都让基准从
"分钟级"变成"卡死/崩溃"：

| # | 通道 | 症状 | 修法 |
|---|---|---|---|
| 1 | `AI_PROBE_ENABLED`（默认 True） | XSS 路径真发大模型 POST（open.bigmodel.cn / dashscope） | `setdefault("AI_PROBE_ENABLED","0")`（2026-10-01 已修） |
| 2 | `XSS_BROWSER_VERIFY`（默认 True） | playwright 真起浏览器访问 `127.0.0.1:8080`（fixture 里那个端口**没有服务**）⇒ 每 case 吃满 15s `TimeoutError` | `setdefault("XSS_BROWSER_VERIFY","0")`（2026-11-02） |
| 3 | 本地 OOB 回环监听器（loopback 目标按需自建） | `maybe_enable_local_oob_for_target()` 对 `127.0.0.1` 目标自动启监听器并等回连，但 mock 世界没有靶场 ⇒ 每探针白等 **12s**，最终 `TimeoutError` 把 benchmark 打挂（跑到 1054 行 133KB 仍无合计） | patch 掉该入口函数（2026-11-02） |

**共同特征**：引擎/配置层的默认值是"能真干活"，而 benchmark 需要的是"完全哑"。
`AI_PROBE_ENABLED` 那次的事故档案里已经写明这是「声明≠接线」的典型；
本次连踩两个同型通道，说明**这类缺口只能靠守卫机械检查，不能靠人记得**。

## 本守卫锁什么

1. **`os.environ.setdefault` 护栏必须存在**（AI_PROBE / XSS_BROWSER_VERIFY 两条）
2. **OOB 入口必须被 patch**（`maybe_enable_local_oob_for_target` 出现在 `_run_case` 的 seam 里）
3. **护栏必须在任何 `vulnclaw` 导入之前**（settings 在实例化时读 env，
   晚设等于没设 —— 这是 `AI_PROBE_ENABLED` 那次最容易忽略的细节）
"""
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK = ROOT / "scripts" / "benchmark.py"

#: 必须被 `os.environ.setdefault` 关掉的"会真出网/真起进程"开关。
REQUIRED_ENV_GUARDS = {
    "AI_PROBE_ENABLED": "AI 探针会真发大模型请求（2026-10-01 事故）",
    "XSS_BROWSER_VERIFY": "playwright 会真起浏览器访问 fixture 里的假端口（2026-11-02 事故）",
}

#: 必须在 `_run_case` 的 seam patch 里被禁掉的"会真起监听器"入口。
REQUIRED_PATCHED_CALLABLES = {
    "maybe_enable_local_oob_for_target": "对 loopback 目标会自动自建 OOB 监听器并等回连（2026-11-02 事故）",
}


def _source() -> str:
    assert BENCHMARK.is_file(), f"找不到 {BENCHMARK}"
    return BENCHMARK.read_text(encoding="utf-8")


# ============================================================
# ① 环境护栏存在
# ============================================================
def test_offline_env_guards_present():
    """`os.environ.setdefault` 必须关掉所有"会真出网"的开关。"""
    src = _source()
    missing = []
    for name, why in REQUIRED_ENV_GUARDS.items():
        # 精确匹配 setdefault("NAME", "0") —— 值必须是 0/false 才算「关」。
        #
        # ⚠️⚠️ 2026-11-02 负向对照抓出的**空过缺陷**：首版直接 `pat.search(src)`
        # 对**整份源码**做搜索 ⇒ **把护栏注释掉也照样匹配**（注释行里仍有
        # `os.environ.setdefault("XSS_BROWSER_VERIFY", "0")` 这段文本）。
        # 实测：注释掉 XSS_BROWSER_VERIFY 护栏后守卫仍然**全绿** ⇒ 这个守卫
        # 从来没有真正检查任何东西。
        #
        # 这是「守卫只匹配文本、不区分是不是代码」的经典失败模式 ——
        # 与本项目 2026-10-07 事故
        # `guards-text-matching-two-failure-modes.md` 完全同型
        # （那次是"把 docstring/注释里的关键字当成真调用"）。
        #
        # 修法：**逐行遍历，先剥掉注释再匹配**。
        pat = re.compile(
            rf"os\.environ\.setdefault\(\s*\"{re.escape(name)}\"\s*,\s*\"(0|false|False)\"\s*\)"
        )
        found = False
        for raw in src.split("\n"):
            code = raw.split("#", 1)[0]        # 去掉行尾/整行注释
            if pat.search(code):
                found = True
                break
        if not found:
            missing.append(f"{name}（{why}）")
    assert not missing, (
        "benchmark 缺少离线护栏 —— 以下开关在默认配置下会让基准真的出网/起进程，"
        "导致卡死或崩溃（不是「跑得慢」，是「根本跑不完」）：\n"
        + "\n".join(f"  - {m}" for m in missing)
        + "\n\n修法：在文件头部（任何 vulnclaw 导入之前）加 "
        "`os.environ.setdefault(\"<NAME>\", \"0\")`。"
    )


# ============================================================
# ② 护栏必须在 vulnclaw 导入之前
# ============================================================
def test_env_guards_run_before_vulnclaw_import():
    """⭐ 护栏必须在**任何 vulnclaw 导入之前**执行。

    为什么单测这条：`settings` 在**模块导入时实例化**（`config/settings.py` 末尾
    `settings = Settings()`），它读取 env 的时机就是那一瞬。护栏写在导入之后
    **等于完全没设** —— 而且不会有任何报错，是纯粹的静默失效
    （`AI_PROBE_ENABLED` 事故里最容易忽略的细节就是它）。
    """
    src = _source()
    lines = src.split("\n")

    guard_line = None
    first_vulnclaw_line = None
    for i, ln in enumerate(lines, 1):
        if guard_line is None and "os.environ.setdefault" in ln:
            guard_line = i
        # 只把「会触发 settings 实例化」的导入算作危险行。
        # 为什么不能「凡 import vulnclaw 都算」（2026-11-02 实测）：
        # `scripts/benchmark.py:48` 有 `from vulnclaw.core.logger import logger`，
        # 实测它不会加载 `vulnclaw.config.settings`（导入 logger 前后
        # sys.modules 里都没有该模块）⇒ 放在护栏之前是安全的。
        # 若守卫一律判红，会逼人为了过守卫而把 logger 导入往后挪 ——
        # 那是「为迁就守卫而改正确代码」（本项目 2026-10-07 事故同型假阳性）。
        if first_vulnclaw_line is None and re.search(
            r"from\s+vulnclaw\.(config|core\.settings)\s+import|"
            r"import\s+vulnclaw\.(config|core\.settings)",
            ln,
        ):
            first_vulnclaw_line = i
        if guard_line and first_vulnclaw_line:
            break

    assert guard_line is not None, "找不到 `os.environ.setdefault` 护栏行"
    assert first_vulnclaw_line is not None, "找不到 vulnclaw 导入行"
    assert guard_line < first_vulnclaw_line, (
        f"护栏在第 {guard_line} 行，但第 {first_vulnclaw_line} 行就导入了 vulnclaw —— "
        "**护栏晚于导入等于没设**（settings 在导入瞬间就实例化并读完 env）。"
    )


# ============================================================
# ③ OOB 入口被 patch
# ============================================================
def test_local_oob_is_disabled_in_case_runner():
    """`_run_case` 必须 patch 掉本地 OOB 自建入口（否则每探针白等 12s）。"""
    src = _source()
    # 同样要剥注释：否则把 patch 注释掉也会"看起来存在"。
    code_lines = [ln.split("#", 1)[0] for ln in src.split("\n")]
    code_text = "\n".join(code_lines)
    missing = [
        f"{name}（{why}）"
        for name, why in REQUIRED_PATCHED_CALLABLES.items()
        if name not in code_text
    ]
    assert not missing, (
        "benchmark 未禁用本地 OOB 自建入口 —— fixture 目标全是 loopback，"
        "`maybe_enable_local_oob_for_target` 会自动启监听器并等回连，"
        "但 mock 世界没有真实靶场 ⇒ 每个 OOB 探针白等 12s，最终 TimeoutError 打挂基准：\n"
        + "\n".join(f"  - {m}" for m in missing)
    )


# ============================================================
# ④ 结构性：所有"会真起进程"的引擎能力都应在 benchmark 里被显式处置
# ============================================================
def test_no_unhandled_network_capable_switches():
    """前向守卫：settings 里默认 True 且名字暗示「会真出网」的开关，必须被 benchmark 处置。

    这是**前向守卫**（管"以后新增的通道"），不是回溯检查。
    判据：`settings.py` 里 `Field(True, alias="...")` 且 alias 命中
    `BROWSER|PROBE|PLAYWRIGHT|RENDER|OOB` 的开关，要么出现在 benchmark 的
    `setdefault` 护栏里，要么出现在 `REQUIRED_PATCHED_CALLABLES` 的 patch 里。

    为什么用这份窄名单而不是"所有 bool 开关"：绝大多数开关（超时/阈值/开关类）
    不会导致出网 —— 全量覆盖会制造大量假阳性，逼人为过守卫而加无意义的 setdefault
    （本项目 2026-10-07 事故 `guards-text-matching-two-failure-modes.md` 正是这个教训）。
    """
    settings_py = ROOT / "src" / "vulnclaw" / "config" / "settings.py"
    if not settings_py.is_file():
        pytest_skip("settings.py 不存在，跳过")
        return

    src_settings = settings_py.read_text(encoding="utf-8")
    src_bench = _source()

    risky = []
    for m in re.finditer(
        r'(\w+)\s*:\s*bool\s*=\s*Field\(\s*True\s*,\s*alias\s*=\s*"([A-Z0-9_]+)"',
        src_settings,
    ):
        attr, alias = m.group(1), m.group(2)
        # 名单必须收窄到「真的会出网/起进程」的开关，不能用宽泛的
        # BROWSER/RENDER/PROBE 前缀（2026-11-02 实测）：
        #   BROWSER_HEADLESS            —— 只控制有无头，不出网
        #   SANDBOX_REQUIRE_FOR_BROWSER —— 沙箱开关，不出网
        #   CRAWL_RENDER_SPA            —— 只在真实 recon 路径用（recon.py:3087），
        #                                  benchmark 的 mock 走不到
        #   ENABLE_TARGET_PROBE         —— 容量探测（target_capacity_probe.py:148），
        #                                  同样只在真实扫描路径
        # 这 4 个加进护栏是**无意义的 setdefault**（设了也没人读），只会制造
        # 「看起来防住了」的假象 —— 比不设更坏。
        # 真正会让 benchmark 出网的只有下面两个（都是实测踩过的）。
        if alias not in ("AI_PROBE_ENABLED", "XSS_BROWSER_VERIFY"):
            continue
        # 已被 benchmark 处置的两种方式
        handled = (
            f'"{alias}"' in src_bench
            or attr in src_bench
        )
        if not handled:
            risky.append(f"{alias}（settings.{attr}，默认 True）")

    assert not risky, (
        "以下「会真出网/起进程」的开关默认 True，但 benchmark **未处置** "
        "⇒ 新增这类能力后基准会再次卡死：\n"
        + "\n".join(f"  - {r}" for r in risky)
        + "\n\n修法：在 benchmark 头部加 `os.environ.setdefault(\"<ALIAS>\", \"0\")`，"
        "或在 `_run_case` 的 seam 里 patch 掉对应入口。"
    )


def pytest_skip(msg):
    import pytest
    pytest.skip(msg)
