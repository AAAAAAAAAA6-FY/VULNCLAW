# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""CVE 复现验证 e2e（原始清单 #7 cve-repro 半环）。

进程内私有端口（8091 起）ThreadingHTTPServer(H) 复刻 scripts/local_lab.py 靶面：
**不依赖共享 8090 lab，绝不重启共享 lab**。对私有端口走项目真实模板执行链两条：
  1) 生产主线 ``run_nuclei_async``（thirdparty/nuclei.exe 子进程；-t 子目录 +
     -id 定向与 CVE 复扫生产同路径，覆盖 _select_nuclei_template_dirs 守卫逻辑）；
  2) 进程内 ``core.native_templates`` 原生模板解释器（P3-11，零二进制依赖）。

断言三件套：
  - 漏洞端点模板命中（TP，两条链独立取证）；
  - "已修复产品"实例（_CVE_SAFE_PORTS 登记端口 + 同路径 ?safe=1）零误报（no-FP）；
  - 命中结果结构完整（template/severity/matched/url/info 可归因）。

端点判据与模板 YAML 逐字对齐：
  - jenkins-unauth-script-console (CVE-2024-23897)：POST /cli?remoting=false，
    NUL 分段 + @/etc/passwd ⇒ 200 回显 /etc/passwd 内容；
  - grafana-auth-bypass (CVE-2023-3128)：GET /api/user 无凭据 ⇒ 200 管理员资料。
"""
from __future__ import annotations

import asyncio
import importlib.util
import shutil
import socket
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
LAB_PY = REPO_ROOT / "scripts" / "local_lab.py"
TPL_DIR = REPO_ROOT / "src" / "vulnclaw" / "community_templates" / "templates"
TEMPLATE_NAMES = ("jenkins-unauth-script-console", "grafana-auth-bypass")
JENKINS_BODY = b"\x00help\x00@/etc/passwd"
PASSWD_LINE = "root:x:0:0:root:/root:/bin/bash"


def _load_lab_module(name: str):
    """按文件路径加载 scripts/local_lab.py（scripts/ 不是包）。"""
    spec = importlib.util.spec_from_file_location(name, LAB_PY)
    assert spec and spec.loader, "local_lab.py 无法加载"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _free_port(preferred: int) -> int:
    """从 preferred 起顺序探测可绑定端口（端口抖动即后移重试）。"""
    for port in range(preferred, preferred + 10):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"no free private port from {preferred}")


@pytest.fixture(scope="module")
def lab_ports():
    """进程内两份 lab：正常靶面 vuln + 登记为"已修复产品"的 safe 实例。

    两个 server 共用同一个 H：safe 实例的端口登记进 mod._CVE_SAFE_PORTS，
    同路径同请求在 safe 实例上一律返回非漏洞态（403/401）。
    """
    mod = _load_lab_module("local_lab_cve_repro")
    vuln_port = _free_port(8091)
    safe_port = _free_port(vuln_port + 1)
    mod._CVE_SAFE_PORTS.add(safe_port)
    servers = []
    try:
        for port in (vuln_port, safe_port):
            srv = ThreadingHTTPServer(("127.0.0.1", port), mod.H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            servers.append(srv)
        yield f"http://127.0.0.1:{vuln_port}", f"http://127.0.0.1:{safe_port}"
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()


def _http(method: str, url: str, body: bytes | None = None):
    """极简 HTTP 客户端（urllib，无第三方依赖）：返回 (status, body_text)。"""
    req = urllib.request.Request(url, data=body, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _native_hits(base: str) -> list:
    """进程内原生模板解释器（P3-11）对 base 跑两份社区模板，返回命中列表。"""
    from vulnclaw.core.native_templates import load_template, run_template
    from vulnclaw.core.utils import get_shared_session

    async def _go():
        session = await get_shared_session()
        out = []
        for name in TEMPLATE_NAMES:
            tmpl = load_template(str(TPL_DIR / f"{name}.yaml"))
            assert isinstance(tmpl, dict), f"{name} 模板 YAML 无法解析"
            assert tmpl.get("id") == name, f"{name} 模板 id 与文件名不一致"
            res = await run_template(tmpl, base, session, timeout=20)
            if res:
                out.append(res)
        return out

    return asyncio.new_event_loop().run_until_complete(_go())


@pytest.fixture(scope="module")
def nuclei_chain_hits(lab_ports, tmp_path_factory):
    """真实执行链（生产主线）：临时模板库 + run_nuclei_async 双模板定向。

    模板放进 http/cves/（生产布局），template_ids 走 -id 定向 —— 正是
    test_nuclei_cve_template_loading_guard 守卫的那条 CVE 定向复扫路径。
    """
    base_vuln, base_safe = lab_ports
    from vulnclaw.modules.vuln_scanner import cve_nuclei

    tpl_root = tmp_path_factory.mktemp("nuclei_tpl")
    (tpl_root / "http" / "cves").mkdir(parents=True)
    for name in TEMPLATE_NAMES:
        shutil.copy(TPL_DIR / f"{name}.yaml", tpl_root / "http" / "cves" / f"{name}.yaml")
    old_dir = cve_nuclei.settings.nuclei_template_dir
    cve_nuclei.settings.nuclei_template_dir = str(tpl_root)
    try:
        loop = asyncio.new_event_loop()
        try:
            hits = loop.run_until_complete(cve_nuclei.run_nuclei_async(
                base_vuln, template_ids=list(TEMPLATE_NAMES), timeout=120))
            safe_hits = loop.run_until_complete(cve_nuclei.run_nuclei_async(
                base_safe, template_ids=list(TEMPLATE_NAMES), timeout=120))
        finally:
            loop.close()
    finally:
        cve_nuclei.settings.nuclei_template_dir = old_dir
    return hits, safe_hits


# ---------------------------------------------------------------------------
# 1) 端点行为契约：判据与模板 YAML 逐字对齐（含 ?safe=1 与已修复实例对照）
# ---------------------------------------------------------------------------
def test_vuln_endpoints_expose_template_signatures(lab_ports):
    """漏洞态：/cli 回显 passwd 内容、/api/user 返回管理员资料（模板判据可命中）。"""
    base_vuln, base_safe = lab_ports
    status, body = _http(
        "POST", base_vuln + "/cli?remoting=false", body=JENKINS_BODY)
    assert status == 200 and PASSWD_LINE in body, (status, body[:200])
    status, body = _http("GET", base_vuln + "/api/user")
    assert status == 200 and "isGrafanaAdmin" in body and "Grafana Admin" in body, \
        (status, body[:200])


def test_safe_counterpart_query_param_is_not_vulnerable(lab_ports):
    """安全对照（同路径 ?safe=1）：非漏洞态（403/401），模板判据不可能命中。"""
    base_vuln, _base_safe = lab_ports
    status, body = _http(
        "POST", base_vuln + "/cli?remoting=false&safe=1", body=JENKINS_BODY)
    assert status == 403 and PASSWD_LINE not in body, (status, body[:200])
    status, body = _http("GET", base_vuln + "/api/user?safe=1")
    assert status == 401 and "isGrafanaAdmin" not in body, (status, body[:200])


def test_patched_instance_ports_are_not_vulnerable(lab_ports):
    """"已修复产品"实例（_CVE_SAFE_PORTS 登记端口）：同请求一律非漏洞态。"""
    _base_vuln, base_safe = lab_ports
    status, body = _http(
        "POST", base_safe + "/cli?remoting=false", body=JENKINS_BODY)
    assert status == 403 and PASSWD_LINE not in body, (status, body[:200])
    status, body = _http("GET", base_safe + "/api/user")
    assert status == 401 and "isGrafanaAdmin" not in body, (status, body[:200])


# ---------------------------------------------------------------------------
# 2) 进程内原生模板解释器链（P3-11）：TP + no-FP + 结构完整
# ---------------------------------------------------------------------------
def test_native_template_chain_hits_vuln_not_safe(lab_ports):
    """原生解释器：漏洞实例两模板全命中；已修复实例零误报。"""
    base_vuln, base_safe = lab_ports
    hits = _native_hits(base_vuln)
    ids = {h.get("template_id") for h in hits}
    assert ids == set(TEMPLATE_NAMES), (ids, hits)
    safe_hits = _native_hits(base_safe)
    assert safe_hits == [], f"已修复实例出现误报: {safe_hits}"


def test_native_hit_result_structure_is_attributable(lab_ports):
    """命中结构字段可归因：template_id/severity/url/evidence 齐全且指向私有端口。"""
    base_vuln, _base_safe = lab_ports
    hits = _native_hits(base_vuln)
    assert hits, "原生解释器零命中（执行链或模板判据断链）"
    for h in hits:
        assert h.get("template_id") in TEMPLATE_NAMES, h
        assert str(h.get("severity", "")).lower() == "high", h
        assert (h.get("url") or "").startswith(base_vuln), h
        assert h.get("evidence"), h
        assert h.get("source") == "native_template", h


# ---------------------------------------------------------------------------
# 3) 生产主线链（thirdparty/nuclei.exe）：TP + no-FP + 结构完整
# ---------------------------------------------------------------------------
def test_nuclei_chain_hits_both_templates_on_vuln_instance(nuclei_chain_hits):
    """生产链：两份社区模板在漏洞实例上全部命中（template-id 精确）。"""
    hits, _safe_hits = nuclei_chain_hits
    ids = {h.get("template") for h in hits}
    assert ids == set(TEMPLATE_NAMES), (ids, hits)


def test_nuclei_chain_zero_false_positives_on_patched_instance(nuclei_chain_hits):
    """生产链 no-FP：同样的 -id 定向打到"已修复产品"实例必须零命中。

    前提：test_nuclei_chain_hits_both_templates_on_vuln_instance 已证明该链
    能命中（TP 通道工作正常），因此这里的空结果是有效 no-FP 证据而非断链。
    """
    _hits, safe_hits = nuclei_chain_hits
    assert safe_hits == [], f"已修复实例出现误报: {safe_hits}"


def test_nuclei_hit_result_structure_is_attributable(nuclei_chain_hits, lab_ports):
    """生产链命中结构：template/severity/matched/url/info 齐全且可归因到私有端口。"""
    hits, _safe_hits = nuclei_chain_hits
    base_vuln, _base_safe = lab_ports
    assert hits, "生产链零命中（nuclei 执行链断链，见用例 6 前置）"
    for h in hits:
        assert h.get("template") in TEMPLATE_NAMES, h
        assert str(h.get("severity", "")).lower() == "high", h
        assert h.get("matched", "").startswith(base_vuln), h
        # url 承载 nuclei JSONL 的 host 字段（实测 3.11 输出为裸主机名，
        # 无 scheme/端口——既有链语义）；可归因主键是 matched-at，url 只要求非空。
        assert h.get("url"), h
        assert h.get("info"), h