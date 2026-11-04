# -*- coding: utf-8 -*-
"""finding.type 与 GT 真值表（scripts/local_lab.py EXPECTED_FINDINGS）对齐的离线回归
（2026-10-20，vulnclaw）。

背景
----
2026-10-20 修复「引擎确实检出、却因 finding.type 对不上而被记 FN」的错配：

* /.env?q= ：lfi 引擎命中，但 type 写成 "文件包含-LFI(Windows win.ini)"，
  与真值 expect ['环境变量泄露', '.env'] 双向子串不匹配 ⇒ 对账记 FN；
* /package.json?q=、/composer.json?q=、/go.mod?q=、/composer.lock?q= ：
  ffuf 先记了一条「发现目录」，而清单引擎 dependency_manifest 的 type 缺失 ⇒ 记 FN；
* /shiro/app ：crlf/idor 先记了一条，而 shiro_rememberme 的 type 缺失 ⇒ 记 FN。

本测试不依赖靶场存活、不发一个包：把各引擎模块的 async_get（模块级名字绑定，
见 src/vulnclaw/engines/web_file_engines.py:18、dependency_manifest_engine.py:35、
framework_zero_day_engines_2.py:19、input_content_engines.py:19）monkeypatch 成
返回与 scripts/local_lab.py 逐字一致的响应体的假 transport，再用
scripts/detect_regression.py 的权威判据校验（测试内不另写匹配逻辑）。

判据来源
--------
* scripts/detect_regression.py:111-113 _match_type(vuln_type, expect) —— 双向子串；
* scripts/detect_regression.py:209-277 _evaluate(report_path, expected) —— 逐端点
  ep_path in str(v.get("url","")) and _match_type(v.get("type",""), expect)。

本地脚本导入方式（不用 subprocess，两文件都在 __main__ 守卫下才产生副作用）：
* scripts/detect_regression.py:366 if __name__ == "__main__": ；
* scripts/local_lab.py:682 if __name__ == '__main__': 。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）

import asyncio
import importlib.util
import json
import pathlib
import urllib.parse

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_script(name, rel):
    """按路径加载 scripts/ 下的模块（两个文件都是 __main__ 守卫，import 无副作用）。"""
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


detect_regression = _load_script("vulnclaw_detect_regression", "scripts/detect_regression.py")
local_lab = _load_script("vulnclaw_local_lab", "scripts/local_lab.py")


# ---------------------------------------------------------------------------
# 靶场 6 端点的响应体（与 scripts/local_lab.py do_GET 逐字一致，:194/:319/:328/:338/:350/:415）
# ---------------------------------------------------------------------------
LAB_BODIES = {
    "/.env": "DB_PASSWORD=secret123\nAPI_KEY=ak-xxxx\n",
    "/package.json": '{"name":"demo-app","dependencies":{"lodash":"4.17.20","axios":"0.21.1",'
                     '"node-fetch":"2.6.6","debug":"2.6.8","minimist":"1.2.5"}}',
    "/composer.json": '{"require":{"guzzlehttp/guzzle":"6.5.0"}}',
    "/composer.lock": '{"packages":[{"name":"guzzlehttp/guzzle","version":"7.4.4"}]}',
    "/go.mod": "module demo\n\ngo 1.20\n\nrequire (\n\tgolang.org/x/text v0.3.6\n)\n",
    "/shiro/app": "<html><body>logged in as alice</body></html>",
}

SHIRO_INJECT_HEADERS = {"Set-Cookie": "rememberMe=deleteMe; Path=/; Max-Age=0; HttpOnly"}

# 6 个端点 → GT expect 列表（全部逐字取自 local_lab.EXPECTED_FINDINGS['endpoints']，
# 由 test_expect_matches_gt_truth 对 6 条逐条校验：/.env?q=、4 个清单端点、/shiro/app）。
EXPECTED_BY_ENDPOINT = {
    "/.env?q=": ["环境变量泄露", ".env"],
    "/package.json?q=": ["依赖审计"],
    "/composer.json?q=": ["依赖审计"],
    "/go.mod?q=": ["依赖审计"],
    "/composer.lock?q=": ["依赖审计"],
    "/shiro/app": ["Shiro", "rememberMe"],
}

BASE = LAB_BASE + ""


def _path_of(url):
    """取 URL 的 path 部分（去 query/fragment/trailing slash），对齐 local_lab.do_GET 的 p。"""
    path = urllib.parse.urlsplit(str(url)).path
    return path if path.startswith("/") else ("/" + path if path else "/")


async def _lab_get(url, session=None, timeout=None, no_retry=False, headers=None, **kwargs):
    """假 transport：按 local_lab 的响应体返回 (status, text, headers)。

    必须是 async def：四处引擎都是 `await async_get(...)`。

    签名兼容 async_get(url, session=..., timeout=..., no_retry=..., headers=...)。
    /shiro/app 只在 Cookie 含 rememberme 时回 Set-Cookie（对齐 local_lab.py:194）。
    """
    path = _path_of(url)
    body = LAB_BODIES.get(path)
    if body is None:
        return (404, "not found", {"Content-Type": "text/html"})
    if path == "/shiro/app":
        cookie = str((headers or {}).get("Cookie", ""))
        if "rememberme" not in cookie.lower():
            return (404, "not found", {"Content-Type": "text/html"})
        return (200, body, dict(SHIRO_INJECT_HEADERS))
    if path in ("/.env", "/go.mod"):
        return (200, body, {"Content-Type": "text/plain"})
    return (200, body, {"Content-Type": "application/json"})


def _run(coro):
    """asyncio_mode=strict（pyproject.toml:175）⇒ 同步测试内用 asyncio.run 驱动引擎。

    引擎的 async_get 已被 monkeypatch 成纯函数，不涉及 aiohttp session，因此不存在
    「模块级 _SHARED_SESSION 绑旧事件循环」的坑。
    """
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# 1) LFIEngine：敏感配置家族端点必须命名为「环境变量泄露」
#    修复点：src/vulnclaw/engines/web_file_engines.py:138-145 _env_config_basename + :296-304
# ---------------------------------------------------------------------------
def test_lfi_env_endpoint_type_is_named_env_leak(monkeypatch):
    from vulnclaw.engines import web_file_engines

    monkeypatch.setattr(web_file_engines, "async_get", _lab_get)

    from vulnclaw.engines.web_file_engines import LFIEngine

    url = BASE + "/.env?q="
    finding = _run(LFIEngine().check(url, "id", (200, "baseline", {}), "q=", None))

    assert finding is not None, "lfi 引擎应命中 /.env 的敏感文件内容"
    assert finding["url"] == url
    assert finding["file_read"] is True
    # 修复前这里是 "文件包含-LFI(<payload desc>)"（活体证据：Windows win.ini）
    assert "环境变量泄露" in finding["type"], finding["type"]
    assert ".env" in finding["type"], finding["type"]
    assert detect_regression._match_type(finding["type"], EXPECTED_BY_ENDPOINT["/.env?q="])


# ---------------------------------------------------------------------------
# 2) DependencyManifestEngine：消费 endpoints 后必须产出「依赖审计」type
#    修复点：src/vulnclaw/engines/dependency_manifest_engine.py:515-549 scan() 路由层
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("endpoint,basename", [
    ("/package.json?q=", "package.json"),
    ("/composer.json?q=", "composer.json"),
    ("/go.mod?q=", "go.mod"),
    ("/composer.lock?q=", "composer.lock"),
])
def test_dependency_manifest_endpoints_type(monkeypatch, endpoint, basename):
    from vulnclaw.engines import dependency_manifest_engine

    monkeypatch.setattr(dependency_manifest_engine, "async_get", _lab_get)

    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine

    query = endpoint.partition("?")[2]
    target = BASE + "/" + basename + "?" + query
    findings = _run(DependencyManifestEngine().scan(BASE + "/", None, endpoints=[target]))

    assert findings, "清单引擎应处理 endpoints 里的 " + basename
    for item in findings:
        assert item["url"] == BASE + "/" + basename, item["url"]
        assert detect_regression._match_type(item["type"], EXPECTED_BY_ENDPOINT[endpoint])


def test_dependency_manifest_ignores_root_without_endpoints(monkeypatch):
    """反向证据：endpoints 就是全部杠杆 —— 不传时根 URL（path='/'）零检出（引擎不回归）。"""
    from vulnclaw.engines import dependency_manifest_engine

    monkeypatch.setattr(dependency_manifest_engine, "async_get", _lab_get)

    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine

    assert _run(DependencyManifestEngine().scan(BASE + "/", None)) == []
    non_manifest = [BASE + "/api/v1/users"]
    assert _run(DependencyManifestEngine().scan(BASE + "/", None, endpoints=non_manifest)) == []


# ---------------------------------------------------------------------------
# 3) ShiroRememberMeEngine：/shiro/app 必须产出 Shiro/rememberMe 指纹 type
#    引擎侧 src/vulnclaw/engines/framework_zero_day_engines_2.py:43-91（check() 恒 None）
# ---------------------------------------------------------------------------
def test_shiro_endpoint_type_is_rememberme_fingerprint(monkeypatch):
    from vulnclaw.engines import framework_zero_day_engines_2

    monkeypatch.setattr(framework_zero_day_engines_2, "async_get", _lab_get)

    from vulnclaw.engines.framework_zero_day_engines_2 import ShiroRememberMeEngine

    findings = _run(ShiroRememberMeEngine().scan(BASE + "/shiro/app", None))

    assert findings, "shiro 引擎应捕捉 deleteMe 指纹"
    matched = [item for item in findings
               if detect_regression._match_type(item["type"], EXPECTED_BY_ENDPOINT["/shiro/app"])]
    assert matched, [item["type"] for item in findings]
    assert matched[0]["url"] == BASE + "/shiro/app"


# ---------------------------------------------------------------------------
# 4) InfoLeakEngine：/.env 直出敏感正文
#    修复点：src/vulnclaw/engines/input_content_engines.py:875-886
# ---------------------------------------------------------------------------
def test_info_leak_env_endpoint_type(monkeypatch):
    from vulnclaw.core import catch_all
    from vulnclaw.engines import input_content_engines

    monkeypatch.setattr(input_content_engines, "async_get", _lab_get)
    # catch_all.get_baseline 在函数体内 from vulnclaw.core.utils import async_get
    # （延迟解析模块属性）⇒ patch core.utils 即可让基线探针返回 404
    # （html=False ⇒ matches_baseline 恒 False，fail-open 放行）。
    monkeypatch.setattr("vulnclaw.core.utils.async_get", _lab_get)
    catch_all.invalidate()

    from vulnclaw.engines.input_content_engines import InfoLeakEngine

    findings = _run(InfoLeakEngine().scan(BASE, None))

    matched = [item for item in findings
               if detect_regression._match_type(item["type"], EXPECTED_BY_ENDPOINT["/.env?q="])
               and _path_of(item["url"]) == "/.env"]
    assert matched, [item["type"] for item in findings]
    assert matched[0]["severity"] == "Critical"


# ---------------------------------------------------------------------------
# 5) 端到端：把 4 个引擎的真实产出喂进权威判据 _evaluate，6 个端点全部 TP、零 FN
# ---------------------------------------------------------------------------
def test_evaluate_reports_no_fn_for_six_endpoints(monkeypatch, tmp_path):
    from vulnclaw.core import catch_all
    from vulnclaw.engines import (
        dependency_manifest_engine,
        framework_zero_day_engines_2,
        input_content_engines,
        web_file_engines,
    )

    for module in (web_file_engines, dependency_manifest_engine,
                   framework_zero_day_engines_2, input_content_engines):
        monkeypatch.setattr(module, "async_get", _lab_get)
    monkeypatch.setattr("vulnclaw.core.utils.async_get", _lab_get)
    catch_all.invalidate()
    # _tier_engines 读环境变量 VULNCLAW_BENCH_PROFILE；必须清掉，否则被宿主环境污染
    monkeypatch.delenv("VULNCLAW_BENCH_PROFILE", raising=False)

    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine
    from vulnclaw.engines.framework_zero_day_engines_2 import ShiroRememberMeEngine
    from vulnclaw.engines.input_content_engines import InfoLeakEngine
    from vulnclaw.engines.web_file_engines import LFIEngine

    vulnerabilities = []
    finding = _run(LFIEngine().check(BASE + "/.env?q=", "id", (200, "baseline", {}), "q=", None))
    if finding:
        vulnerabilities.append(finding)
    manifest_targets = [
        BASE + "/package.json?q=",
        BASE + "/composer.json?q=",
        BASE + "/go.mod?q=",
        BASE + "/composer.lock?q=",
    ]
    vulnerabilities += _run(
        DependencyManifestEngine().scan(BASE + "/", None, endpoints=manifest_targets)
    )
    vulnerabilities += _run(ShiroRememberMeEngine().scan(BASE + "/shiro/app", None))
    vulnerabilities += _run(InfoLeakEngine().scan(BASE, None))

    report_path = tmp_path / "report_alignment_fixture.json"
    report_path.write_text(
        json.dumps({"vulnerabilities": vulnerabilities}, ensure_ascii=False),
        encoding="utf-8",
    )

    expected = {"endpoints": {ep: {"expect": exp} for ep, exp in EXPECTED_BY_ENDPOINT.items()}}
    result = detect_regression._evaluate(str(report_path), expected)

    assert result["fn"] == [], result["fn"]
    assert set(ep for ep, _ in result["tp"]) == set(EXPECTED_BY_ENDPOINT), result["tp"]
    assert result["detect_rate"] == 1.0
    # 6 个 expect 全部能映射到承接引擎（detect_regression.py:134-140
    # _GT_TOKEN_ENGINES：依赖审计→dependency_manifest、环境变量→info_leak 等、
    # shiro→shiro_rememberme）⇒ 全部计入 reachable 分母，覆盖口径也应是 100%。
    assert result["no_engine_map"] == [], result["no_engine_map"]
    assert result["tier_blocked"] == [], result["tier_blocked"]
    assert result["reachable_ep"] == len(EXPECTED_BY_ENDPOINT)
    assert result["detect_rate_covered"] == 1.0


# ---------------------------------------------------------------------------
# 6) 真值一致性：4 个有 GT 条目的端点，测试常量必须与 local_lab.EXPECTED_FINDINGS 一致
# ---------------------------------------------------------------------------
def test_expect_matches_gt_truth():
    gt = local_lab.EXPECTED_FINDINGS["endpoints"]
    for endpoint in ("/.env?q=", "/package.json?q=", "/composer.json?q=", "/go.mod?q=",
                     "/composer.lock?q=", "/shiro/app"):
        assert endpoint in gt, endpoint + " 应在 local_lab.EXPECTED_FINDINGS 里"
        assert gt[endpoint]["expect"] == EXPECTED_BY_ENDPOINT[endpoint], endpoint


# ---------------------------------------------------------------------------
# 7) 负控：修复前的三个 type 都匹配不上（证明上面的断言是有效载荷，不是恒真）
#    —— 修复前的活体报告（_runtime_cache/reports/needs_review_*_20261020_035856_*.jsonl）
#    在这 6 个端点上只有这些 type，它们正是 FN 的成因。
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("old_type,expect", [
    ("文件包含-LFI(Windows win.ini)", ["环境变量泄露", ".env"]),
    ("发现目录: package.json", ["依赖审计"]),
    ("CRLF注入-响应拆分(基础CRLF)", ["Shiro", "rememberMe"]),
])
def test_pre_fix_types_would_still_be_recorded_as_fn(old_type, expect):
    assert not detect_regression._match_type(old_type, expect), old_type


# ---------------------------------------------------------------------------
# 8) CRLFEngine：空基线 headers 不得把正常页自带的 Content-Length 当注入证据
#    修复点：src/vulnclaw/engines/input_header_engines.py:793-802（_base_has_headers 门）
#            + :819-822 判据(1) + :828-832 判据(2)
#    旧行为（活体证据：_runtime_cache/reports/needs_review_*_20261020_035856_*.jsonl 里
#    /shiro/app 的 'CRLF注入-响应拆分(基础CRLF)' Critical）：
#      CRLF_BUILTIN_HEADERS 不含 content-length 而 CRLF_OBSERVABLE_HEADERS 含它 ⇒
#      基线 headers 为 {} 时，正常页自带的 Content-Length 被当成注入证据。
# ---------------------------------------------------------------------------
def _crlf_attack_get(payload_headers):
    """假 transport：对所有攻击请求都回 payload_headers（模拟服务端把 payload 落进响应头）。"""
    async def _get(url, session=None, timeout=None, no_retry=False, headers=None, **kwargs):
        return (200, "<html><body>logged in as alice</body></html>", dict(payload_headers))
    return _get


def test_crlf_empty_baseline_headers_produces_no_critical(monkeypatch):
    """空基线（normal_resp[2] == {}）：零 finding，绝不产 Critical。"""
    from vulnclaw.engines import input_header_engines

    monkeypatch.setattr(input_header_engines, "async_get",
                        _crlf_attack_get({"Content-Length": "44", "Content-Type": "text/html"}))

    from vulnclaw.engines.input_header_engines import CRLFEngine

    finding = _run(CRLFEngine().check(
        BASE + "/shiro/app?q=", "url",
        (200, "<html><body>logged in as alice</body></html>", {}), "q=", None))
    assert finding is None, finding and finding["type"]


def test_crlf_real_injection_header_still_detected(monkeypatch):
    """非空基线 + 攻击响应真的多出 payload 命名的头 ⇒ 必须仍是 Critical（不削弱检出）。"""
    from vulnclaw.engines import input_header_engines

    monkeypatch.setattr(input_header_engines, "async_get",
                        _crlf_attack_get({"X-Test": "injected", "Content-Type": "text/html"}))

    from vulnclaw.engines.input_header_engines import CRLFEngine

    finding = _run(CRLFEngine().check(
        BASE + "/page?url=ORIG", "url",
        (200, "<html>ok</html>", {"Content-Type": "text/html"}), "", None))
    assert finding is not None, "真注入头必须检出"
    assert finding["type"] == "CRLF注入-响应拆分(注入自定义头)", finding["type"]
    assert finding["severity"] == "Critical"
    assert finding["confirmed"] is True
    assert "X-Test" in str(finding.get("injected_headers")), finding.get("injected_headers")


# ---------------------------------------------------------------------------
# 9) 真跑实测（非 mock）：直连本地靶场 127.0.0.1:8090，6 个端点全部 TP
#    靶场未起时自动 skip（CI 上不红），本地起靶场时是真 HTTP 证据。
# ---------------------------------------------------------------------------
def _lab_reachable():
    import urllib.request

    try:
        with urllib.request.urlopen(BASE + "/.env", timeout=3) as resp:
            return resp.status == 200
    except Exception:  # noqa: BLE001 - [probe] AST 探测失败即视为不匹配
        return False


@pytest.mark.skipif(not _lab_reachable(), reason=f"本地靶场 {BASE} 未运行")
def test_real_lab_six_endpoints_are_tp(tmp_path):
    from vulnclaw.core import catch_all, utils as core_utils

    core_utils.reset_http_breaker()
    core_utils.reset_http_budget()
    catch_all.invalidate()

    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine
    from vulnclaw.engines.framework_zero_day_engines_2 import ShiroRememberMeEngine
    from vulnclaw.engines.input_content_engines import InfoLeakEngine
    from vulnclaw.engines.logic_leak_engines_2 import BackupFileLeakEngine
    from vulnclaw.engines.web_file_engines import LFIEngine

    vulnerabilities = []
    try:
        finding = _run(LFIEngine().check(BASE + "/.env?q=", "id", None, "q=", None))
        if finding:
            vulnerabilities.append(finding)
        vulnerabilities += _run(BackupFileLeakEngine().scan(BASE, None))
        vulnerabilities += _run(DependencyManifestEngine().scan(BASE + "/", None, endpoints=[
            BASE + "/package.json?q=", BASE + "/composer.json?q=",
            BASE + "/go.mod?q=", BASE + "/composer.lock?q=",
        ]))
        vulnerabilities += _run(ShiroRememberMeEngine().scan(BASE + "/shiro/app", None))
        vulnerabilities += _run(InfoLeakEngine().scan(BASE, None))
    finally:
        # 真跑会创建 aiohttp 共享会话 ⇒ 必须收口，否则 pytest 尾部报 "Unclosed client session"
        _run(core_utils.close_all_registered_sessions())
        _sess = getattr(core_utils, "_SHARED_SESSION", None)
        if _sess is not None and not getattr(_sess, "closed", True):
            _run(_sess.close())
        core_utils._SHARED_SESSION = None

    assert vulnerabilities, "真跑靶场应至少产出一条 finding"

    report_path = tmp_path / "report_real_lab.json"
    report_path.write_text(json.dumps({"vulnerabilities": vulnerabilities}, ensure_ascii=False),
                           encoding="utf-8")
    expected = {"endpoints": {ep: {"expect": exp} for ep, exp in EXPECTED_BY_ENDPOINT.items()}}
    result = detect_regression._evaluate(str(report_path), expected)

    assert result["fn"] == [], result["fn"]
    assert set(ep for ep, _ in result["tp"]) == set(EXPECTED_BY_ENDPOINT), result["tp"]
