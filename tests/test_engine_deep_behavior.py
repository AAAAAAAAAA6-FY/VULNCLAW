"""P0-4（audit-test ①-1）：Top5 核心引擎行为级 deep 契约测试 + deep 缺口名单披露回归。

两层验收（BACKLOG_LEDGER P0-4）：
1. 披露回归：`scripts/test_coverage_audit.py` 生成的 TEST_GAP.md 必须带
   「深度缺口引擎名单」表 —— 此前只报 DEPTH 数字不出名单，缺口不可执行；
   audit 脚本同时声明 DEEP_GAP_TOP_CANDIDATES 优先补测候选。
2. 行为级 deep 契约：xss / idor / dotnet_deserialization / business_logic /
   request_smuggling 五个核心引擎 —— 实例化引擎、喂合成 normal_resp、
   打桩全部网络出口（async_get / safe_request），调用 check() 断言
   「不抛异常 + 返回 None 或字段齐全的 finding dict」。
   不追求命中（命中路径由各引擎专项 deep 测试保证），追求 check 全路径
   可执行且输出契约稳定。

零外连纪律：本文件所有 HTTP 出口均打桩；XSS 的 AI 探针与浏览器验证开关
（engine 模块持有的 settings 实例属性）显式关闭，禁止真实网络与渲染。
"""

from __future__ import annotations

from urllib.parse import unquote

import pytest

# ---------------------------------------------------------------- 合成响应基元

NORMAL_HTML = (
    "<html><body><h1>Normal Page</h1>"
    "<p>Hello World baseline content for engine behavior tests.</p>"
    "</body></html>"
)


def _normal_resp(text: str = NORMAL_HTML, status: int = 200, headers=None):
    """合成 normal_resp：与引擎契约 (status, text, headers) 三元组一致。"""
    return (
        status,
        text,
        dict(headers or {"Server": "nginx", "Content-Type": "text/html"}),
    )


def _assert_finding_contract(finding, method=None) -> None:
    """finding dict 的输出契约：核心字段齐全，method 可选核对。"""
    assert isinstance(finding, dict)
    for key in ("url", "type", "severity", "evidence"):
        assert finding.get(key), f"finding 缺契约字段 {key}: {finding}"
    if method is not None:
        assert finding.get("method") == method, finding


# ---------------------------------------------------------------- P0-4 披露回归

def _deep_gap_section(content: str):
    """切出「深度缺口引擎名单」节，返回 (自报计数, 表体数据行)。"""
    import re

    marker = "## 深度缺口引擎名单"
    assert marker in content, "TEST_GAP.md 缺少深度缺口引擎名单节"
    after = content[content.index(marker):]
    m = re.search(r"严格口径：(\d+) 个引擎缺", after.splitlines()[0])
    assert m, "节标题缺少自报计数（严格口径：N 个引擎缺…）: " + after.splitlines()[0]
    declared = int(m.group(1))
    header = "| 引擎名 | 文件 | 类 | Top候选 |"
    assert header in after, "深度缺口表头缺失"
    table_tail = after[after.index(header) + len(header):].lstrip("\n")
    # 表体到下一个空行/下一节为止（先吃掉表头后紧邻的换行）
    body = []
    for ln in table_tail.splitlines():
        if not ln.strip() or ln.startswith("## "):
            break
        body.append(ln)
    data_rows = [ln for ln in body if ln.startswith("| `")]
    return declared, data_rows


def test_deep_gap_disclosure_table_in_test_gap_report():
    """TEST_GAP.md 的「深度缺口引擎名单」表必须与自报计数对账（披露语义回归）。

    R16ax(2026-12-23): 全量 deep 清零后严格口径 deep_gap=0，生成器如实输出空表；
    旧版无条件 `assert data_rows` 把「0 缺口」误报成「披露失效」。现在按计数对账：
    N>0 必须列出 N 行实体（可执行清单不丢）；N==0 表体必须为空（不许残留过期行）。
    """
    from pathlib import Path

    report = (
        Path(__file__).resolve().parents[1] / "docs" / "reports" / "TEST_GAP.md"
    )
    content = report.read_text(encoding="utf-8-sig")
    # 正文摘要行与名单节必须同口径
    assert "- 深度缺口（严格口径）：**" in content
    declared, data_rows = _deep_gap_section(content)
    assert f"- 深度缺口（严格口径）：**{declared}** 个引擎缺" in content, (
        f"摘要行与名单节计数不一致：节报 {declared}"
    )
    if declared > 0:
        assert data_rows, "深度缺口名单表体为空（披露失效）"
        assert len(data_rows) == declared, (
            f"名单表体 {len(data_rows)} 行 ≠ 自报缺口数 {declared}（披露不完整）"
        )
        for ln in data_rows:
            cells = [c.strip() for c in ln.strip().strip("|").split("|")]
            assert len(cells) == 4 and cells[0].startswith("`") and cells[0].endswith("`"), ln
    else:
        assert not data_rows, f"自报 0 缺口但表体残留 {len(data_rows)} 行: {data_rows[:3]}"


def test_audit_selfcheck_zero_gap_keeps_table_wellformed():
    """判据自检（内存构造，不写盘）：_deep_gap_section 对 0 缺口 / 有缺口两态都自洽。"""
    zero = (
        "## 深度缺口引擎名单（严格口径：0 个引擎缺 deep 行为级测试）\n\n"
        "| 引擎名 | 文件 | 类 | Top候选 |\n|---|---|---|---|\n\n## 下一节\n"
    )
    assert _deep_gap_section(zero) == (0, [])
    some = (
        "## 深度缺口引擎名单（严格口径：2 个引擎缺 deep 行为级测试）\n\n"
        "| 引擎名 | 文件 | 类 | Top候选 |\n|---|---|---|---|\n"
        "| `xss` | web_xss_engines.py | XSSEngine | ⭐ |\n"
        "| `idor` | idor_engines.py | IdorEngine | ⭐ |\n\n## 下一节\n"
    )
    declared, rows = _deep_gap_section(some)
    assert declared == 2 and len(rows) == 2


def test_deep_gap_top_candidates_constant_declared():
    """audit 脚本必须声明 DEEP_GAP_TOP_CANDIDATES 且含 Top5（BACKLOG_LEDGER P0-4）。"""
    import ast
    from pathlib import Path

    script = (
        Path(__file__).resolve().parents[1] / "scripts" / "test_coverage_audit.py"
    )
    tree = ast.parse(script.read_text(encoding="utf-8-sig"))
    consts = {
        node.targets[0].id: node.value
        for node in tree.body
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
    }
    candidates = consts.get("DEEP_GAP_TOP_CANDIDATES")
    assert isinstance(candidates, (ast.List, ast.Tuple)), consts.keys()
    names = [
        elt.value for elt in candidates.elts if isinstance(elt, ast.Constant)
    ]
    for required in (
        "xss", "idor", "dotnet_deserialization", "business_logic",
        "request_smuggling",
    ):
        assert required in names, f"Top 候选缺 {required}: {names}"


# ---------------------------------------------------------------- ① XSS

@pytest.mark.asyncio
async def test_xss_check_contract_no_reflection_returns_none(monkeypatch):
    """XSSEngine.check：恒定无反射正文 ⇒ 走完全路径稳定返回 None。"""
    from vulnclaw.engines import web_xss_engines
    from vulnclaw.engines.web_xss_engines import XSSEngine

    async def _fake_get(url, session=None, timeout=None, **kwargs):
        return (200, NORMAL_HTML, {"Server": "nginx"})

    monkeypatch.setattr(web_xss_engines, "async_get", _fake_get)
    monkeypatch.setattr(web_xss_engines.settings, "ai_probe_enabled", False)
    monkeypatch.setattr(web_xss_engines.settings, "xss_browser_verify", False)

    eng = XSSEngine()
    result = await eng.check(
        "http://t.example.com/search?q=xss", "q",
        _normal_resp(), "q=xss", None,
    )
    assert result is None


@pytest.mark.asyncio
async def test_xss_check_contract_reflection_finding_shape(monkeypatch):
    """XSSEngine.check：稳定反射 ⇒ 命中路径产出字段齐全的 finding dict。"""
    from vulnclaw.engines import web_xss_engines
    from vulnclaw.engines.web_xss_engines import XSSEngine

    async def _fake_get(url, session=None, timeout=None, **kwargs):
        # 回显完整 URL（含解码形态）⇒ 任意反射探针/载荷确定性命中。
        page = (
            "<html><body><p>request:" + str(url)
            + "</p><p>decoded:" + unquote(str(url)) + "</p></body></html>"
        )
        return (200, page, {"Server": "nginx"})

    monkeypatch.setattr(web_xss_engines, "async_get", _fake_get)
    monkeypatch.setattr(web_xss_engines.settings, "ai_probe_enabled", False)
    monkeypatch.setattr(web_xss_engines.settings, "xss_browser_verify", False)

    eng = XSSEngine()
    eng.enable_obfuscation = False  # 契约测试消除随机性，不改判据
    result = await eng.check(
        "http://t.example.com/search?q=xss", "q",
        _normal_resp(), "q=xss", None,
    )
    _assert_finding_contract(result)
    assert str(result.get("type", "")).startswith("XSS-反射型")
    assert result.get("parameter") == "q"
    assert result.get("payload")


# ---------------------------------------------------------------- ② IDOR

@pytest.mark.asyncio
async def test_idor_check_contract_candidate_with_identity_markers():
    """IDOREngine.check：id 参数 + 基线含身份标记 ⇒ Info 候选线索（纯内存零网络）。"""
    from vulnclaw.engines.auth_idor_engines import IDOREngine

    eng = IDOREngine()
    baseline = _normal_resp(
        text="<html><body>contact alice@example.com phone 13800138000</body></html>"
    )
    result = await eng.check(
        "http://t.example.com/api/user?id=42", "id", baseline, "id=42", None
    )
    _assert_finding_contract(result, "idor_candidate")
    assert result.get("type") == "IDOR候选参数"
    assert result.get("severity") == "Info"
    assert result.get("is_candidate") is True
    assert result.get("identity_markers")


@pytest.mark.asyncio
async def test_idor_check_contract_no_marks_returns_none():
    """基线零身份标记 ⇒ 不产出 finding（GT 负样本防误报契约）。"""
    from vulnclaw.engines.auth_idor_engines import IDOREngine

    eng = IDOREngine()
    result = await eng.check(
        "http://t.example.com/api/user?id=42", "id",
        _normal_resp(), "id=42", None,
    )
    assert result is None


# ---------------------------------------------------------------- ③ dotnet_deserialization

@pytest.mark.asyncio
async def test_dotnet_check_contract_clean_target_returns_none(monkeypatch):
    """DotNetDeserializationEngine.check：响应无 .NET 错误特征 ⇒ 稳定 None。"""
    from vulnclaw.core import scanner
    from vulnclaw.engines.dotnet_deserialization import DotNetDeserializationEngine

    async def _fake_safe_request(test_url, session, method="GET", timeout=None, **kwargs):
        return (200, "<html><body>ok</body></html>", {"Server": "nginx"})

    monkeypatch.setattr(scanner, "safe_request", _fake_safe_request)
    monkeypatch.setattr(DotNetDeserializationEngine, "_YSOSERIAL_PROBED", True)
    monkeypatch.setattr(DotNetDeserializationEngine, "_YSOSERIAL_CACHE", [])

    eng = DotNetDeserializationEngine()
    result = await eng.check(
        "http://t.example.com/api/convert?data=x", "data",
        _normal_resp(), "data=x", None,
    )
    assert result is None


@pytest.mark.asyncio
async def test_dotnet_check_contract_error_signature_finding(monkeypatch):
    """响应带 .NET 反序列化错误特征（非载荷自证）⇒ 字段齐全 High finding。"""
    from vulnclaw.core import scanner
    from vulnclaw.engines.dotnet_deserialization import DotNetDeserializationEngine

    async def _fake_safe_request(test_url, session, method="GET", timeout=None, **kwargs):
        body = (
            "<html><pre>System.Runtime.Serialization.SerializationException: "
            "Unable to find assembly.</pre></html>"
        )
        return (500, body, {"Server": "nginx"})

    monkeypatch.setattr(scanner, "safe_request", _fake_safe_request)
    monkeypatch.setattr(DotNetDeserializationEngine, "_YSOSERIAL_PROBED", True)
    monkeypatch.setattr(DotNetDeserializationEngine, "_YSOSERIAL_CACHE", [])

    eng = DotNetDeserializationEngine()
    result = await eng.check(
        "http://t.example.com/api/convert?data=x", "data",
        _normal_resp(), "data=x", None,
    )
    _assert_finding_contract(result, "dotnet_deserialization")
    assert result.get("severity") == "High"
    assert result.get("payload")


# ---------------------------------------------------------------- ④ business_logic

@pytest.mark.asyncio
async def test_business_logic_check_contract_non_business_param(monkeypatch):
    """BusinessLogicEngine.check：非业务参数 + 无业务关键词 URL ⇒ 门禁即拒 None。"""
    from vulnclaw.engines import input_business_engines
    from vulnclaw.engines.input_business_engines import BusinessLogicEngine

    async def _fake_get(url, session=None, timeout=None, **kwargs):
        return (200, NORMAL_HTML, {"Server": "nginx"})

    monkeypatch.setattr(input_business_engines, "async_get", _fake_get)

    eng = BusinessLogicEngine()
    result = await eng.check(
        "http://t.example.com/search?q=hello", "q",
        _normal_resp(), "q=hello", None,
    )
    assert result is None


@pytest.mark.asyncio
async def test_business_logic_check_contract_amount_tamper_finding(monkeypatch):
    """amount 参数 + 响应回显金额语义差异 ⇒ 支付金额篡改 Critical finding。"""
    from vulnclaw.engines import input_business_engines
    from vulnclaw.engines.input_business_engines import BusinessLogicEngine

    hit_body = (
        "<html><body><div id='total'>Total: $8888.00</div>"
        "<p>order confirmed for your payment, please review the amount and price."
        "</p>" + "filler" * 40 + "</body></html>"
    )

    async def _fake_get(url, session=None, timeout=None, **kwargs):
        if "amount=" in str(url):
            return (200, hit_body, {"Server": "nginx"})
        return (200, NORMAL_HTML, {"Server": "nginx"})

    monkeypatch.setattr(input_business_engines, "async_get", _fake_get)

    eng = BusinessLogicEngine()
    result = await eng.check(
        "http://t.example.com/api/order?amount=100", "amount",
        _normal_resp(), "amount=100", None,
    )
    _assert_finding_contract(result, "amount_tamper")
    assert result.get("severity") == "Critical"
    assert result.get("parameter") == "amount"


# ---------------------------------------------------------------- ⑤ request_smuggling

@pytest.mark.asyncio
async def test_request_smuggling_check_contract_returns_none():
    """RequestSmugglingEngine.check：契约钉死「check 恒 None（检测走 scan）」形态，
    防未来改 check 却不接 finding 结构。"""
    from vulnclaw.engines.auxiliary_engines import RequestSmugglingEngine

    eng = RequestSmugglingEngine()
    assert eng.name == "request_smuggling"
    result = await eng.check(
        "http://t.example.com/", "q", _normal_resp(), "q=x", None
    )
    assert result is None
