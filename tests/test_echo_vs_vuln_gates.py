# -*- coding: utf-8 -*-
"""P2-7 fp_gate：回显/枚举 ≠ 漏洞 —— 4 道扫描器侧确认门的正反例回归。

背景：converter-fix 后仍存 3 条负例 FP（t28 forgot-XSS、t08/t40 .env 引用/上传表单枚举）。
本文件钉死 4 道门的判别语义（正例保护 + 负例拦截）:
  G1 XSS 执行上下文门  web_xss_engines._test_xss_payload（非 HTML 响应回显不报）
  G2 SSTI 二次复核门    web_injection_engines._check_l1（复核未命中不报）
  G3 上传表单证据门    input_content_engines.FileUploadEngine.check（无表单不报）
  G4 泄露内容取证门    verify_ai.attach_leak_content_evidence/leak_gate_blocks
外加 fixture 回归：ssti.yaml 复核响应路由 + file_upload.yaml 表单保真（经 benchmark._run_case）。
"""
import asyncio
import io
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))


# ---------------- G1: XSS 执行上下文门 ----------------
CRED_PLAIN = '<pre>reset_token=<SCRipt>alERT(1)</sCRIpT>@230056da</pre>'
HTML_ECHO = '<html><body><p>echo: <script>alert(1)</script></p></body></html>'


def _xss_engine(monkeypatch, body, ctype):
    from vulnclaw.engines.web_xss_engines import XSSEngine

    async def fake_get(url, **kwargs):
        return 200, body, {"Content-Type": ctype}

    monkeypatch.setattr("vulnclaw.engines.web_xss_engines.async_get", fake_get)
    return XSSEngine()


@pytest.mark.asyncio
async def test_g1_textplain_credential_echo_not_reported(monkeypatch):
    """t28 实证形态：text/plain 凭据展示块回显 ⇒ 不得产出 XSS finding。"""
    eng = _xss_engine(monkeypatch, CRED_PLAIN, "text/plain")
    res = await eng._test_xss_payload(
        "http://fixture.test/logic/forgot", "user",
        "<SCRipt>alERT(1)</sCRIpT>", "基础script标签(混淆)",
        (200, "user required", {}), "user=bob", None)
    assert res is None, f"text/plain 回显被误报: {res}"


@pytest.mark.asyncio
async def test_g1_html_document_echo_still_reported(monkeypatch):
    """正例保护：HTML 文档响应中的结构反射照常产出（hard_lab 双正例形态）。"""
    eng = _xss_engine(monkeypatch, HTML_ECHO, "text/html; charset=utf-8")
    res = await eng._test_xss_payload(
        "http://fixture.test/double_encode", "q",
        "<script>alert(1)</script>", "基础script标签",
        (200, "<html>results</html>", {}), "q=x", None)
    assert res is not None, "HTML 响应反射被误杀"
    assert str(res.get("type", "")).startswith("XSS-反射型"), res


# ---------------- G2: SSTI 二次复核门 ----------------


def _ssti_engine(monkeypatch, recheck_body):
    from vulnclaw.engines.web_injection_engines import SSTIEngine

    async def fake_get(url, **kwargs):
        if "1337" in str(url):
            return 200, recheck_body, {}
        return 200, "rendered output: 49", {}

    monkeypatch.setattr("vulnclaw.engines.web_injection_engines.async_get", fake_get)
    return SSTIEngine()


@pytest.mark.asyncio
async def test_g2_recheck_miss_not_reported(monkeypatch):
    """t28 实证形态：单次 49 命中但 1337*2 复核未命中 ⇒ 不产出。"""
    eng = _ssti_engine(monkeypatch, "rendered output: no-calc")
    res = await eng._check_l1(
        "http://fixture.test/render", "name", (200, "ok", {}), "ok",
        "name=demo", None, False)
    assert res is None, f"复核未命中仍产出: {res}"


@pytest.mark.asyncio
async def test_g2_recheck_hit_still_reported(monkeypatch):
    """正例保护：两次算式都求值（真实模板引擎）⇒ 照常产出 Medium。"""
    eng = _ssti_engine(monkeypatch, "recheck output: 2674")
    res = await eng._check_l1(
        "http://fixture.test/render", "name", (200, "ok", {}), "ok",
        "name=demo", None, False)
    assert res is not None, "复核命中被误杀"
    assert res.get("calc_verified") is True, res
    assert str(res.get("type", "")).startswith("SSTI-L1"), res


# ---------------- G3: 上传表单证据门 ----------------


@pytest.mark.asyncio
async def test_g3_paramname_hit_without_form_not_reported():
    """t08/t40 实证形态：param=file 命名巧合、页面无表单 ⇒ 不产出。"""
    from vulnclaw.engines.input_content_engines import FileUploadEngine
    eng = FileUploadEngine()
    res = await eng.check(
        "http://127.0.0.1:8092", "file",
        (200, '<html><body><a href="/upload">upload</a></body></html>', {}),
        "", None)
    assert res is None, f"纯参数名巧合被误报: {res}"


@pytest.mark.asyncio
async def test_g3_real_upload_form_still_reported():
    """正例保护：页面真有 multipart 表单 ⇒ 照常产出。"""
    from vulnclaw.engines.input_content_engines import FileUploadEngine
    eng = FileUploadEngine()
    res = await eng.check(
        "http://127.0.0.1:8080/upload", "file",
        (200, '<form enctype="multipart/form-data"><input type=file name=file></form>', {}),
        "", None)
    assert res is not None, "真实上传面被误杀"
    assert res.get("type") == "文件上传端点发现", res


# ---------------- G4: 泄露内容取证门 ----------------


def _leak_items(monkeypatch, body):
    from vulnclaw.modules.vuln_scanner import verify_ai as va

    async def fake_get(url, **kwargs):
        return 200, body, {}

    monkeypatch.setattr(va, "async_get", fake_get)
    return [{"template": "codeigniter-env",
             "info": "Codeigniter - .env File Discovery.",
             "matched": "http://t/.env", "severity": "high"}]


@pytest.mark.asyncio
async def test_g4_env_hit_without_credential_content_blocked(monkeypatch):
    """任务验收①：.env 被命中/引用但内容无凭据赋值 ⇒ 不报（blocked）。"""
    from vulnclaw.modules.vuln_scanner import verify_ai as va
    items = _leak_items(monkeypatch, "APP_NAME=CodeIgniter homepage text")
    out = await va.attach_leak_content_evidence(items, "http://t")
    assert va.leak_gate_blocks(out[0]) is True


@pytest.mark.asyncio
async def test_g4_env_fetched_with_secret_passes(monkeypatch):
    """任务验收②：.env 实际取回且含 secret= ⇒ 照常放行。"""
    from vulnclaw.modules.vuln_scanner import verify_ai as va
    items = _leak_items(monkeypatch, "DB_PASSWORD=secret123\nAPI_KEY=ak-xxxx\n")
    out = await va.attach_leak_content_evidence(items, "http://t")
    assert va.leak_gate_blocks(out[0]) is False
    assert "DB_PASSWORD=secret123" in out[0]["leak_content_evidence"]


# ---------------- fixture 回归（benchmark._run_case 真口径） ----------------


def _run_yaml_cases(yaml_name, engine_name, case_ids):
    from vulnclaw.core.scanner import get_engine_by_name
    from benchmark import _run_case

    data = yaml.safe_load(
        (ROOT / "tests" / "fixtures" / "engines" / yaml_name).read_text(encoding="utf-8")) or {}
    eng = get_engine_by_name(engine_name)
    assert eng is not None, f"{engine_name} 未注册"
    loop = asyncio.new_event_loop()
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            results = {}
            for case in data.get("cases") or []:
                if isinstance(case, dict) and case.get("id") in case_ids:
                    one = dict(data)
                    one.update(case)
                    results[case["id"]] = _run_case(one, eng, loop)
    finally:
        loop.close()
    return results


def test_ssti_yaml_l1_positives_survive_recheck_routing():
    """ssti.yaml 4 个 L1 正例：复核响应路由后仍全部检出。"""
    ids = {"jinja_arithmetic_reflected", "freemarker_arithmetic",
           "mako_string_mult", "twig_string_mult"}
    res = _run_yaml_cases("ssti.yaml", "ssti", ids)
    assert set(res) == ids, f"缺 case: {ids - set(res)}"
    for cid, findings in res.items():
        assert findings, f"{cid}: 未检出"
        types = " ".join(str(f.get("type", "")) for f in findings)
        assert "SSTI-L1算术检测" in types, f"{cid}: {types}"


def test_file_upload_yaml_positives_survive_form_gate():
    """file_upload.yaml 5 个正例：表单证据门后仍全部检出。"""
    ids = {"upload_endpoint_candidate", "avatar_upload_endpoint", "import_endpoint",
           "media_gallery_endpoint", "attachment_endpoint"}
    res = _run_yaml_cases("file_upload.yaml", "file_upload", ids)
    assert set(res) == ids, f"缺 case: {ids - set(res)}"
    for cid, findings in res.items():
        assert findings, f"{cid}: 未检出"
        types = " ".join(str(f.get("type", "")) for f in findings)
        assert "文件上传端点发现" in types, f"{cid}: {types}"


def test_file_upload_yaml_negatives_stay_silent():
    """file_upload.yaml 负例（无表单页面）在表单证据门下继续静默。"""
    ids = {"ordinary_endpoint_not_upload", "orders_api_no_upload",
           "login_page_no_upload", "search_page_no_upload", "status_redirect_no_upload"}
    res = _run_yaml_cases("file_upload.yaml", "file_upload", ids)
    for cid in ids:
        assert cid in res, f"缺 case: {cid}"
        assert not res[cid], f"{cid}: 负例被误报 {[f.get('type') for f in res[cid]]}"

# ---------------- fp-gate follow-up: converter "/" attribution narrow ----------------

def _load_holdout_converter():
    """按文件路径导入 scripts/holdout_from_report.py（与 test_holdout_adapters 同法）。"""
    import importlib.util

    p = ROOT / "scripts" / "holdout_from_report.py"
    spec = importlib.util.spec_from_file_location("holdout_from_report", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)  # type: ignore
    return m


def test_converter_root_task_never_eats_deep_paths():
    """"/" 任务不吃深层路径发现：/.env、/upload 的归属必须为 False。

    fp_gate_report.md §6 遗留 1 的收窄：首页负例任务（t08/t40）不得吃到
    深层路径（/.env 等）的发现——/ 端点只归属根路径。
    """
    m = _load_holdout_converter()
    assert m._path_matches("/", "/.env") is False
    assert m._path_matches("/", "/upload") is False
    assert m._path_matches("/", "/pom.xml") is False


def test_converter_prefix_task_still_eats_subpaths():
    """"/login" 仍吃 /login/xxx：收窄只作用于根端点，其余前缀匹配不变。"""
    m = _load_holdout_converter()
    assert m._path_matches("/login", "/login/ok") is True
    assert m._path_matches("/login", "/login") is True
    assert m._path_matches("/logic/vuln/reset", "/logic/vuln/reset") is True


def test_converter_root_path_finding_still_attributed_to_root_task():
    """根路径发现（裸主机名 "127.0.0.1" / "http://127.0.0.1:8092"）仍归属 "/" 任务。

    t08/t40 归档里两条发现的 url 形态就是根路径；收窄不得改变这一归属。
    """
    m = _load_holdout_converter()
    tasks = [{"task_id": "t_root", "endpoint": "/", "target": "http://127.0.0.1:8092"}]
    report = {
        "target": "http://127.0.0.1:8092",
        "vulnerabilities": [
            {"url": "127.0.0.1", "type": "Nuclei: Codeigniter .env file was discovered.",
             "severity": "High",
             "evidence": "template=codeigniter-env; matched=http://127.0.0.1:8092/.env"},
            {"url": "http://127.0.0.1:8092", "type": "文件上传端点发现", "severity": "Info",
             "evidence": "发现文件上传端点: http://127.0.0.1:8092", "parameter": "file"},
        ],
    }
    payload = m.build_from_report(report, tasks)
    t = payload["tasks"]["t_root"]
    assert t["status"] == "completed"
    assert len(t["findings"]) == 2
    assert t["findings"][0]["type"] == "Nuclei: Codeigniter .env file was discovered."


def test_converter_deep_env_finding_not_attributed_to_root_task():
    """t08/t40 实弹形态回归：url 为 http://host/.env 的发现不得进 "/" 任务。"""
    m = _load_holdout_converter()
    tasks = [{"task_id": "t_root", "endpoint": "/", "target": "http://127.0.0.1:8092"}]
    report = {
        "target": "http://127.0.0.1:8092",
        "vulnerabilities": [
            {"url": "http://127.0.0.1:8092/.env", "type": "环境变量泄露", "severity": "Critical",
             "evidence": "APP_KEY=..."},
        ],
    }
    payload = m.build_from_report(report, tasks)
    t = payload["tasks"]["t_root"]
    assert t["status"] == "not_run"
    assert t["findings"] == []
    assert t["probes"] == []


# ---------------- probe caliber: report-processed 信号（2026-12-01） ----------------


def test_converter_processed_signal_marks_zero_finding_tasks_completed():
    """报告 processed_tasks>0 且 target 匹配：零 finding 任务标 probe_sent=true。"""
    m = _load_holdout_converter()
    tasks = [
        {"task_id": "t_a", "endpoint": "/waf_sqli", "target": "http://127.0.0.1:8091"},
        {"task_id": "t_b", "endpoint": "/logic/vuln/charge", "target": "http://127.0.0.1:8091"},
    ]
    report = {"target": "http://127.0.0.1:8091", "processed_tasks": 9, "vulnerabilities": []}
    payload = m.build_from_report(report, tasks)
    for tid in ("t_a", "t_b"):
        t = payload["tasks"][tid]
        assert t["status"] == "completed", (tid, t)
        assert t["probe_sent"] is True, (tid, t)
        assert t["budget_used"] > 0, (tid, t)
        assert t["probe_source"] == "report_processed", (tid, t)
        assert t["probes"] == [] and t["findings"] == [], (tid, t)


def test_converter_without_processed_signal_keeps_not_run():
    """无 processed 信号（缺键或 =0）：零 finding 任务保持 not_run 原样。"""
    m = _load_holdout_converter()
    tasks = [{"task_id": "t_a", "endpoint": "/waf_sqli", "target": "http://127.0.0.1:8091"}]
    for report in ({'target': 'http://127.0.0.1:8091', 'vulnerabilities': []},
                   {'target': 'http://127.0.0.1:8091', 'processed_tasks': 0, 'vulnerabilities': []}):
        payload = m.build_from_report(report, tasks)
        t = payload["tasks"]["t_a"]
        assert t["status"] == "not_run", (report.get("processed_tasks"), t)
        assert t["probe_sent"] is False, t
        assert t["budget_used"] == 0, t
        assert "probe_source" not in t, t


def test_converter_processed_signal_never_crosses_host():
    """host-aware 不回退：报告 target 与任务 target 宿主不一致时零 finding 任务保持 not_run。"""
    m = _load_holdout_converter()
    tasks = [{"task_id": "t_91", "endpoint": "/waf_sqli", "target": "http://127.0.0.1:8091"}]
    payload = m.build_from_report(
        {"target": "http://127.0.0.1:8092", "processed_tasks": 30, "vulnerabilities": []}, tasks)
    t = payload["tasks"]["t_91"]
    assert t["status"] == "not_run", t
    assert t["probe_sent"] is False, t
    assert t["budget_used"] == 0, t
    assert "probe_source" not in t, t


def test_converter_identity_established_passthrough_with_probe_signal():
    """identity_established 传递不受 probe 口径影响：报告顶层布尔原样进任务。"""
    m = _load_holdout_converter()
    tasks = [{"task_id": "t_a", "endpoint": "/waf_sqli", "target": "http://127.0.0.1:8091"}]
    for flag in (True, False):
        payload = m.build_from_report(
            {"target": "http://127.0.0.1:8091", "processed_tasks": 4,
             "identity_established": flag, "vulnerabilities": []}, tasks)
        t = payload["tasks"]["t_a"]
        assert t["identity_established"] is flag, (flag, t)
        assert t["probe_source"] == "report_processed", t

