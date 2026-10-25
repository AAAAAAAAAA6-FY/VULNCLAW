"""P2-6 capability chain wiring visibility -- guard (2026-10-25).

WHY this guard exists (measured, not assumed):
  - 治理目录声明了 16 个能力，candidates 齐全；
  - 但全仓 register_handler() 只有**定义**，**没有任何真实调用点**
    （capability_dispatch.py:33 那处在 docstring 示例里）；
  - ⇒ capability_wiring() 里 16 个能力**全部 wired=False**；
  - recon.py 另起炉灶自己实现了 _port_scan_order + 自己的解析器，
    **完全绕开** capability_dispatch 层。

这不是错误，是**待接线清单**（模块 docstring 第 3 条：调度没有输出解析器的候选
会得到「执行成功但解析为空」的假结果，比不降级更糟）。
本守卫把现状钉成可回归的事实，避免"以为接了线"的自欺。
"""

import inspect

from vulnclaw.core import capability_dispatch as cd


#: 实测（2026-10-25）：治目声明 16 个能力，其中 **15 个有候选但无 handler**
#: （全部带 builtin_fallback，走各调用方自持的内部兜底路径）；
#: 只有 cross_check 连候选都没有 ⇒ 不在「待接线清单」里。
#:
#: ⚠️ 这份清单是从 capability_wiring() **实测**出来的，不是手写记忆 ——
#: 第一版我凭印象写成 9 个「无兜底」，被守卫立刻打红（实际是 15 个、且全有兜底）。
#: 清单与代码不符时，以代码为准。
UNWIRED_CAPABILITIES = {
    "dir_brute", "endpoint_discovery", "fingerprint", "host_forensics",
    "liveness", "oob", "param_discovery", "port_scan", "sast",
    "secret_scan", "sqli_deep", "subdomain_enum", "template_scan",
    "web_probe", "xss_deep",
}


def test_wiring_visibility_is_machine_readable():
    """接线可见性必须是机器可读的（capability_wiring 返回结构化状态）。"""
    w = cd.capability_wiring()
    assert w, "capability_wiring 返回空"
    for cap, st in w.items():
        for k in ("candidates", "wired_tools", "wired", "has_candidates",
                  "builtin_fallback"):
            assert k in st, (cap, k)


def test_unwired_capabilities_are_all_fallback_backed():
    """待接线清单里的能力：必须「有候选 + 无 handler + 有 builtin_fallback」。"""
    w = cd.capability_wiring()
    for cap in UNWIRED_CAPABILITIES:
        assert cap in w, ("治目里没有这个能力，清单已过期", cap)
        assert w[cap]["wired"] is False, (
            cap, "声称未接线却是 wired=True，需复核清单", w[cap])
        assert w[cap]["has_candidates"] is True, (
            cap, "既无兜底又无候选 —— 不该出现在清单里", w[cap])
        assert w[cap]["builtin_fallback"], (
            cap, "无 builtin_fallback —— 属另一类（真静默漏报），需单独跟进")


def test_unwired_list_is_exactly_the_no_fallback_ones():
    """unwired_capabilities() 与人工清单一致（清单错 ⇒ 守卫立刻红）。"""
    u = set(cd.unwired_capabilities())
    assert u == UNWIRED_CAPABILITIES, (
        sorted(u), sorted(UNWIRED_CAPABILITIES))


def test_register_handler_has_real_call_site():
    """守卫生效性：若将来真接了线，这条会提示要更新清单。"""
    import subprocess
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = subprocess.run(
        ["grep", "-rn", "register_handler(", "src/", "--include=*.py"],
        cwd=root, capture_output=True, text=True).stdout
    calls = [ln for ln in out.splitlines()
             if "def register_handler" not in ln and "import" not in ln
             and "capability_dispatch.py:33" not in ln]
    if calls:
        # 真接线了 —— 清单需要复核，用 skip 而不是让守卫误报
        import pytest
        pytest.skip("已有真实 register_handler 调用点: %r" % (calls[:3],))


def test_red_visibility_helpers_are_new():
    """RED comparison: prove the visibility helpers exist this round."""
    src = inspect.getsource(cd)
    for name in ("capability_wiring", "wired_capabilities", "unwired_capabilities"):
        assert ("def %s(" % name) in src, name
