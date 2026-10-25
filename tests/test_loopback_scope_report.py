# -*- coding: utf-8 -*-
"""P3-2 守卫：回环豁免（1）判定真值表（2）报告显式标注（3）RED 对照。

病灶（GEN:276-284 P3 + core/http_client.py:113-123）：
`url_in_scope()` 对 127.0.0.0/8 / ::1 / localhost 一律放行（这是**对的**——回环不可能
是第三方资产）。但豁免一旦**无声**，读者会把"本机靶场上 72 个端点报出 N 个洞"读成
"公网目标命中率 N/72"。实测记录：ALLOWED_SCOPE=signup.ticketmaster.com 时 eval_prf 的
72 个真值端点有 69 个探测失败、端点记 ERR，Recall 直接变成假指标。

本文件守三件事：
  A. 七条输入的真值表 —— 尤其 **http://127.0.0.1.evil.com/ 绝不能豁免**。
     这是最危险的一条：一个"包含 127.0.0.1 子串就豁免"的实现会把攻击者域名
     当成自己本机，E5 越界守卫直接失效。
  B. 报告**必须显式标注**豁免数量与"检出率不可外推"；**没有豁免时不许出现**这条声明
     （固定样板会被当套话略过，反而稀释真正的风险提示）。
  C. RED 对照：把判定换成"包含 127.0.0.1 子串就豁免"的坏实现 ⇒ 伪装域名那条必须红。

既有守卫的边界（不重复造）：tests/test_egress_ssrf_guard.py 已覆盖
"回环放行 / 私网段不豁免 / 显式 CIDR 仍生效"，本文件**不重写**这三条，
只补它没覆盖的**伪装域名**与**报告标注**两块。
"""

import pytest

from vulnclaw.core.http_client import url_in_scope
from vulnclaw.core.settings import settings
from vulnclaw.core import report_generator as RG

#: 与既有守卫同样的"已配置 scope"前提：scope 未配置时 url_in_scope 恒 True
#: （未配置=不限制的旧行为），那时谈不上"豁免"，真值表就没意义了。
SCOPE = "signup.example.com"


# ============================================================================
# A. 七条输入的真值表
# ============================================================================
#: (url, 是否应豁免/放行, 归类)
TRUTH_TABLE = [
    ("http://127.0.0.1:8090/", True, "真回环"),
    ("http://localhost:8090/", True, "真回环"),
    ("http://10.0.0.5/", False, "私网段（不豁免）"),
    ("http://172.16.0.1/", False, "私网段（不豁免）"),
    ("http://192.168.1.1/", False, "私网段（不豁免）"),
    ("http://8.8.8.8/", False, "公网（不豁免）"),
    ("http://127.0.0.1.evil.com/", False, "伪装回环域名（绝不豁免）"),
]


@pytest.mark.parametrize("url,expected,kind", TRUTH_TABLE,
                         ids=[f"{k}:{u}" for u, _, k in TRUTH_TABLE])
def test_scope_truth_table(monkeypatch, url, expected, kind):
    """七条输入逐一钉死。伪装域名与私网段同属"必须拦"，真回环才放行。"""
    monkeypatch.setattr(settings, "allowed_scope", SCOPE)
    assert url_in_scope(url) is expected, f"[{kind}] {url} 判定错误"


def test_disguised_loopback_is_the_dangerous_one(monkeypatch):
    """专项：伪装回环域名是"回环豁免"这条旁路唯一的越界入口，必须显式钉住。

    为什么单列一条而不是混在参数化里：这条一旦回归，症状是**静默放行**
    （攻击者域名照扫、报告一切正常），没有报错、没有日志，只有一条会说话的用户
    被扫了才知道。它值得一条有名字的断言。
    """
    monkeypatch.setattr(settings, "allowed_scope", SCOPE)
    for u in ("http://127.0.0.1.evil.com/",
              "http://localhost.evil.com/",
              "http://127.0.0.1.evil.com:8090/x",
              "http://evil.com/127.0.0.1",
              "http://evil.com/?h=127.0.0.1"):
        assert url_in_scope(u) is False, f"伪装回环域名被误判为本机资产: {u}"


def test_loopback_detector_is_not_substring_based():
    """`_is_loopback_host` 必须是**解析后判定**，不是子串匹配。

    子串实现（`"127.0.0.1" in host`）对 127.0.0.1.evil.com 返回 True ⇒ 越界。
    本断言直接钉住检测器本体，比只测 url_in_scope 更早暴露问题。
    """
    from vulnclaw.core.http_client import _is_loopback_host

    assert _is_loopback_host("127.0.0.1") is True
    assert _is_loopback_host("localhost") is True
    for bad in ("127.0.0.1.evil.com", "localhost.evil.com", "evil.com",
                "10.0.0.1", "192.168.1.1", "notlocal.host"):
        assert _is_loopback_host(bad) is False, f"检测器把 {bad} 当成回环"


# ============================================================================
# B. 报告显式标注
# ============================================================================
def _report(target, urls):
    return {
        "target": target,
        "scan_time": "2026-10-25 22:00:00",
        "alive_assets": [target],
        "crawled_endpoints": [{"url": u, "params": ["q"]} for u in urls],
        "js_endpoints": [],
        "vulnerabilities": [],
        "pending_review": [],
    }


DECL = "个目标是回环地址豁免，检出率不可外推到公网"


def test_report_declares_loopback_exemption(monkeypatch, tmp_path):
    """含回环目标 ⇒ 报告里必须出现豁免声明（HTML 与 Markdown 都要有）。

    这条同时是"声明 ≠ 接线"守卫：只写一个 _render_* 函数而不接进渲染层，
    HTML 里根本不会有这段字 —— 所以断言直接落在**渲染产物**上，不断言函数存在。
    """
    monkeypatch.setattr(settings, "allowed_scope", SCOPE)
    rd = _report("http://127.0.0.1:8090",
                 ["http://127.0.0.1:8090/xss?q=1", "http://localhost:8090/a"])
    RG.enrich_report(rd)

    sl = rd["scope_ledger"]
    assert sl["scope_exempted"] is True
    assert sl["scope_exemption_count"] == 3

    html = RG.render_html(rd)
    assert DECL in html, "HTML 报告缺少回环豁免声明"
    assert "本次扫描有 3 个目标" in html

    md_path = tmp_path / "r.md"
    RG.generate_markdown_report(rd, str(md_path))
    md = md_path.read_text(encoding="utf-8")
    assert DECL in md, "Markdown 报告缺少回环豁免声明（跨格式口径断裂）"
    assert "本次扫描有 3 个目标" in md


def test_report_has_no_declaration_without_loopback(monkeypatch):
    """不含回环目标 ⇒ 声明**不许出现**。

    固定样板声明会被读者当套话略过，这条风险提示就白写了。
    "没有豁免"与"有豁免"是两件事，报告不能对两者说同一句话。
    """
    monkeypatch.setattr(settings, "allowed_scope", SCOPE)
    rd = _report("http://8.8.8.8", ["http://8.8.8.8/a"])
    RG.enrich_report(rd)
    assert rd["scope_ledger"]["scope_exempted"] is False
    assert rd["scope_ledger"]["scope_exemption_count"] == 0
    assert DECL not in RG.render_html(rd)
    assert RG._render_scope_exemption_note(rd) == ""


def test_whitelisted_loopback_is_not_counted_as_exemption(monkeypatch):
    """回环**已写进 allowed_scope** ⇒ 不算豁免（白名单命中 ≠ 旁路豁免）。

    两者结论相同（都放行）但性质完全不同：前者是操作者显式声明的范围，
    后者是守卫的旁路。混在一起会把豁免数字虚报，读者据此高估风险。
    """
    monkeypatch.setattr(settings, "allowed_scope", "127.0.0.1,localhost")
    rd = _report("http://127.0.0.1:8090", ["http://127.0.0.1:8090/x"])
    RG.enrich_report(rd)
    sl = rd["scope_ledger"]
    assert sl["scope_loopback_target_count"] >= 1, "回环目标应被识别出来"
    assert sl["scope_exemption_count"] == 0, "白名单命中的回环被误计为豁免"
    assert sl["scope_exempted"] is False


def test_unconfigured_scope_has_no_exemption(monkeypatch):
    """未配置 allowed_scope ⇒ 不存在"豁免"概念（没有边界就无所谓越界）。

    此时 `url_in_scope` 对一切放行，若把"放行的回环"都算成豁免，
    报告会给一个自己从未设限的扫描贴上"豁免 N 个"的标签——纯噪声。
    """
    monkeypatch.setattr(settings, "allowed_scope", "")
    rd = _report("http://127.0.0.1:8090", ["http://127.0.0.1:8090/x"])
    RG.enrich_report(rd)
    sl = rd["scope_ledger"]
    assert sl["scope_configured"] is False
    assert sl["scope_exemption_count"] == 0
    assert RG._render_scope_exemption_note(rd) == ""


# ============================================================================
# C. RED 对照：坏实现必须让上面某条断言变红
# ============================================================================
def _bad_scope_judge(url, entries):
    """坏实现：**包含 127.0.0.1 子串就豁免**（不解析 host，只做子串匹配）。

    这正是本次要防的回归形态：有人图省事把 `_is_loopback_host` 换成
    `"127.0.0.1" in url`，本机靶场照样能跑、既有测试照样绿，
    只有伪装域名那条会红。
    """
    raw = str(url or "").lower()
    if "127.0.0.1" in raw or "localhost" in raw:
        return True
    return any((e or "").lower() in raw for e in (entries or []))


def test_red_substring_judge_exempts_disguised_domain():
    """RED 对照：证明"子串即豁免"的坏实现确实会误放伪装域名。

    断言方向是**反的**——坏实现返回 True（放行），而正确实现必须返回 False。
    两条并列，差异就是这条守卫的价值所在。
    """
    bad = _bad_scope_judge("http://127.0.0.1.evil.com/", [SCOPE])
    assert bad is True, "坏实现本身应（错误地）放行伪装域名，RED 对照才成立"
    assert url_in_scope("http://127.0.0.1.evil.com/", [SCOPE]) is False


def test_red_would_fail_truth_table():
    """RED 对照：把坏实现套进真值表，伪装域名那条必须判错。

    这一步是"守卫有效"的证明：如果换坏实现后真值表仍然全绿，
    说明参数化断言写漏了（比如只测了放行方向），守卫其实是摆设。
    """
    failures = []
    for url, expected, kind in TRUTH_TABLE:
        got = _bad_scope_judge(url, [SCOPE])
        if got is not expected:
            failures.append((url, kind, expected, got))
    assert failures, "坏实现竟然通过了全部真值表 ⇒ 真值表没覆盖伪装域名"
    assert any("伪装回环" in k for _, k, _, _ in failures), failures
