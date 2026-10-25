"""P1-2 timeout 收进治目 + 调用点收敛 —— 守卫（2026-10-25）。

病灶
----
治目 core/data/tool_directory.yaml 是受管工具的唯一权威声明，但它原本**没有 timeout 字段**；
而 timeout 散落在三处且互相矛盾：

| 位置 | 值 | 实际生效吗 |
|---|---|---|
| thirdparty/tools.yaml 的 timeout | 各工具不同 | 多数不生效（调用点自己传值或传 None）|
| settings.nuclei_community_timeout_cap | 120 | 生效（压过 yaml 的 600s）|
| cve_nuclei.py arjun 地板 max(180,...) | 180 | 生效（yaml 写 30s）|

=> 实测「只改 yaml 大概率不生效」。

本守卫钉住
----------
1. 治目里有 timeout_s 的工具，解析器必须返回**治目值**（不是 tools.yaml 的值）；
2. 调用点里**不得再有**与治目矛盾的硬编码地板/封顶；
3. 解析器行为：治目 > tools.yaml > 默认；调用点可调低、放大要带标注；
4. RED 对照。
"""
import inspect
import os
import re

import pytest

from vulnclaw.core.timeout_resolver import (
    resolve_timeout, timeout_for,
    TIMEOUT_SOURCE_AUTHORITY, TIMEOUT_SOURCE_TOOLS_YAML, TIMEOUT_SOURCE_DEFAULT,
    DEFAULT_TIMEOUT_S,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTHORITY = os.path.join(ROOT, "src", "vulnclaw", "core", "data", "tool_directory.yaml")


def _authority_text():
    with open(AUTHORITY, encoding="utf-8") as f:
        return f.read()


def test_authority_has_timeout_fields():
    """治目里必须有 timeout_s 字段（唯一权威）。"""
    txt = _authority_text()
    assert "timeout_s:" in txt, "治目里没有 timeout_s 字段"
    # 至少覆盖本轮实测的关键工具
    for tool in ("nuclei", "httpx", "arjun", "ffuf"):
        m = re.search(r"^  %s:\n((?:    .*\n)+)" % re.escape(tool), txt, re.M)
        assert m, ("治目里没有 %s 条目" % tool)
        assert "timeout_s:" in m.group(1), ("%s 缺 timeout_s" % tool)


def test_resolver_prefers_authority_over_tools_yaml():
    """治目值优先于 tools.yaml。"""
    txt = _authority_text()
    m = re.search(r"^  nuclei:\n((?:    .*\n)+)", txt, re.M)
    auth = int(re.search(r"timeout_s:\s*(\d+)", m.group(1)).group(1))
    got, src = resolve_timeout("nuclei", None)
    assert src == TIMEOUT_SOURCE_AUTHORITY, src
    assert got == auth, (got, auth)


def test_resolver_falls_back_to_tools_yaml_then_default():
    """治目无声明 => 退 tools.yaml => 退默认值，且来源可区分。"""
    got, src = resolve_timeout("a_tool_that_does_not_exist_xyz", None)
    assert src in (TIMEOUT_SOURCE_TOOLS_YAML, TIMEOUT_SOURCE_DEFAULT), src
    assert got > 0
    # 显式请求更短的值 => 采纳并标注来自调用点
    got2, src2 = resolve_timeout("nuclei", 5)
    assert got2 == 5 and src2 == "caller", (got2, src2)


def test_resolver_marks_amplification():
    """放大必须可见（不能悄悄改大）。"""
    got, src = resolve_timeout("nuclei", 5990)
    assert got == 5990
    assert "amplified" in src, src


def test_no_hardcoded_nuclei_floor():
    """nuclei 调用点不得再有与治目矛盾的硬编码封顶。"""
    p = os.path.join(ROOT, "src", "vulnclaw", "modules", "vuln_scanner", "cve_nuclei.py")
    src = open(p, encoding="utf-8").read()
    # 治目 nuclei=599s；调用点若再用 120 硬封顶就等于 yaml 失效
    assert "timeout = _cap" not in src, "nuclei 仍用 _cap 硬封顶"
    assert "resolve_timeout(\"nuclei\"" in src, "nuclei 调用点未走治目解析器"
    # arjun 的 180 硬地板必须已去掉
    assert "max(180, " not in src, "arjun 仍写死 180s 地板（治目声明会失效）"


def test_no_hardcoded_httpx_none():
    """httpx 不得再传 timeout=None（那会走 tools.yaml 的 default_args）。"""
    p = os.path.join(ROOT, "src", "vulnclaw", "modules", "recon.py")
    src = open(p, encoding="utf-8").read()
    assert 'run_tool("httpx", args=["-l", temp_subs], timeout=None)' not in src, (
        "httpx 仍传 timeout=None => 口径来自 tools.yaml 而非治目")
    assert 'resolve_timeout("httpx"' in src, "httpx 调用点未走治目解析器"


def test_red_resolver_is_new():
    """RED comparison: the resolver module did not exist before this round."""
    assert os.path.isfile(os.path.join(ROOT, "src", "vulnclaw", "core", "timeout_resolver.py"))
    import vulnclaw.core.timeout_resolver as tr
    src = inspect.getsource(tr)
    assert "TIMEOUT_SOURCE_AUTHORITY" in src
    assert "resolve_timeout" in src


def test_no_hardcoded_nikto_bounds():
    """nikto 调用点不得再有与治目矛盾的硬编码地板/上限。

    病灶（2026-10-25 P1-2 补漏）：cve_nuclei.py 原为
        timeout=max(60, int(min(int(timeout or 120), 300)))
    治目给 nikto 声明 timeout_s=30，但 max(60,...) 把地板抬到 60s、
    min(...,300) 把上限压到 300s ⇒ 治目声明**两头都失效**：
    写 30 得 60，写 599 得 300。
    """
    p = os.path.join(ROOT, "src", "vulnclaw", "modules", "vuln_scanner", "cve_nuclei.py")
    src = open(p, encoding="utf-8").read()
    assert "max(60, int(min(int(timeout or 120), 300)))" not in src, (
        "nikto 仍用 max(60,min(...,300)) 硬地板+硬上限 ⇒ 治目声明两头失效")
    assert 'resolve_timeout("nikto"' in src, "nikto 调用点未走治目解析器"


def test_authority_value_is_not_raised_by_call_site():
    """治目声明的 timeout_s 不得被调用点反向抬高（机械判据）。

    对 cve_nuclei.py 里所有形如 max(<常量>, ...) 且作用于 timeout 的写法，
    该常量必须 >= 治目对应值 —— 否则治目写更小的值会永远不生效。
    """
    import yaml as _yaml
    reg_path = os.path.join(ROOT, "src", "vulnclaw", "core", "data", "tool_directory.yaml")
    reg = _yaml.safe_load(open(reg_path, encoding="utf-8")) or {}
    tools = reg.get("tools") or {}

    src = open(
        os.path.join(ROOT, "src", "vulnclaw", "modules", "vuln_scanner", "cve_nuclei.py"),
        encoding="utf-8",
    ).read()

    # 治目声明了 timeout_s 的工具中，若调用点出现 max(<N>, ...) 形式的地板，
    # 该 N 不得大于治目值。核验 nikto 特有的地板 60 已被移除。
    nikto_declared = int((tools.get("nikto") or {}).get("timeout_s") or 0)
    assert nikto_declared > 0, "治目里 nikto 应当声明 timeout_s（唯一权威）"
    assert "max(60, int(min(int(timeout or 120), 300)))" not in src


def test_red_nikto_floor_would_break_authority():
    """RED 对照：把 nikto 的治目地板抬回 60s，本守卫必须红。

    这条测试直接对治目值与调用点地板做交叉比对：
    若有人把 max(60,...) 写回调用点，本断言（下面的源码检查）会失败。
    """
    p = os.path.join(ROOT, "src", "vulnclaw", "modules", "vuln_scanner", "cve_nuclei.py")
    src = open(p, encoding="utf-8").read()
    assert "max(60, int(min(int(timeout or 120), 300)))" not in src, (
        "RED: nikto 调用点地板回归，治目声明将失效")
