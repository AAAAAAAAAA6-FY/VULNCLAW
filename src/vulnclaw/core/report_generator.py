# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# report/report_generator.py
"""
报告生成器 - 精简版
修复：JSON 序列化添加 default=str
"""

import asyncio
import datetime
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnclaw.core.finding_schema import (
    apply_schema_inplace,
    classify_finding_kind,
    KIND_ADVISORY,
)
from vulnclaw.core.logger import logger
from vulnclaw.config.settings import settings  # Round84: 执行摘要 AI 超时配置（此前模块级缺失，getattr 域内 NameError 被 fail-soft 吞）
from vulnclaw.core.utils import ensure_scheme

CONFIDENCE_ORDER = {"Critical": 0, "High": 1, "Medium": 3, "Low": 5, "Info": 7}
SEVERITY_COLORS = {
    "Critical": ("#E74856", "🔴 严重"),
    "High": ("#E74856", "🔴 高"),
    "Medium": ("#C19C00", "🟡 中"),
    "Low": ("#2E7D32", "🟢 低"),
    "Info": ("#327FBA", "🔵 信息"),
}

MAX_EVIDENCE_LENGTH = 5000

#
# Will be rendered directly. Only neutralizes HTML meta characters (`<`, `>`, `&`), retains readability of URLs.

_FENCE_RUN = re.compile(r"`+")

def md_fence(text: str, min_len: int = 3) -> str:
    """返回一个**不会出现在 text 内**的围栏串（动态加长，防御围栏逃逸）。"""
    runs = _FENCE_RUN.findall(text or "")
    longest = max((len(r) for r in runs), default=0)
    return "`" * max(min_len, longest + 1)

def md_escape_inline(text) -> str:
    """中和 markdown 行内上下文里的 HTML 元字符，防 raw HTML 注入。

    只处理 `<` `>` `&` 三个字符：足以阻断 `<img onerror=...>` 这类注入，
    又不会把 `https://...` 里的字符弄坏（URL 里本就不含这三个的语义用法）。
    """
    s = str(text if text is not None else "")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def _indent_continuation(text, prefix: str = "    ") -> str:
    """把多行文本的**续行统一缩进**，使其无法伪造出新的顶级条目。

    用于**纯文本报告**：报告是交付物，会被人**逐行阅读**做人工复核。若`evidence`
    含换行（它来自被扫描服务器的响应，可控），就能凭空插出一条
    `- [Critical] ...` 顶级"漏洞"条目 ⇒ 报告被误读，即真实的完整性危害。

    只给**续行**加前缀，**首行与单行内容一字不改**（不做 `repr()`/转义，那会毁掉
    取证可读性——curl 命令、HTTP 报文必须保持原样）。
    换行统一为 `\\n`（`\\r\\n`/`\\r` 同样处理），避免不同平台差异。

    ⚠️实测踩过的坑：最初对**所有**行（含首行与单行值）都加前缀，结果
    `- [High] SQLi: http://t/x` 变成 `- [    High]     SQLi:     http://t/x`
    —— 防注入做到了，却把正常报告的可读性弄坏了。**安全修复不该有可读性代价**。
    """
    s = str(text if text is not None else "")
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    lines = s.split("\n")
    if len(lines) == 1:
        return lines[0]
    return "\n".join([lines[0]] + [prefix + ln for ln in lines[1:]])

def _json_for_script(obj) -> str:
    """把对象序列化成**可安全嵌入 `<script>`** 的 JSON 字面量（OWASP 做法）。

    2026-10-04：交互攻击图数据原先直接 `_json.dumps(...)` 拼进
    `<script>window.__AG_DATA__ = %s;</script>`。**JSON 序列化不等于可安全嵌入 HTML**：
    浏览器解析 `<script>` 时只认 `</script` 作为结束标记，**不处理 JS 字符串语义**，
    所以只要任意字符串字段里出现 `</script><img src=x onerror=...>`，就会**提前闭合
    script 标签**并注入任意 HTML/JS —— 而 JSON 看起来"已经转义过"，极具迷惑性
    （这正是它躲过前面 `html.escape` 全面检查的原因）。

    修法（JSON 原生支持 `\\uXXXX`，JS 解析后完全等价，**数据零损失**）：
      `<` → `<`、`` ` `` → `、`&` → `&`（防 `</script>` 与 HTML 实体提前解析）
    另外一并处理 U+2028/U+2029：它们在 JS **字符串字面量**里是行终止符，
    ES2019 之前会导致语法错误，JSON 却不认为它们需要转义。

    ⚠️ 全局替换是安全的：JSON 的结构字符（`{}[]:,"`）不含上述字符，
    它们只可能出现在字符串值内部。
    """
    import json as _json

    s = _json.dumps(obj, ensure_ascii=False)
    return (s.replace("<", "\\u003c")
             .replace(">", "\\u003e")
             .replace("&", "\\u0026")
             .replace("\u2028", "\\u2028")
             .replace("\u2029", "\\u2029"))

OWASP_REMEDIATION = {
    "sqli": {"cwe": "CWE-89", "owasp": "A03:2021-Injection",
             "fix": "使用参数化查询/预编译语句，禁止拼接 SQL；输入白名单校验；数据库使用最小权限账户"},
    "sql_injection": {"cwe": "CWE-89", "owasp": "A03:2021-Injection",
                      "fix": "使用参数化查询/预编译语句，禁止拼接 SQL；输入白名单校验；数据库使用最小权限账户"},
    "sql": {"cwe": "CWE-89", "owasp": "A03:2021-Injection",
            "fix": "使用参数化查询/预编译语句，禁止拼接 SQL；输入白名单校验；数据库使用最小权限账户"},
    "xss": {"cwe": "CWE-79", "owasp": "A03:2021-Injection",
            "fix": "按上下文输出编码（HTML/JS/URL/属性）；启用 CSP；Cookie 设 HttpOnly+Secure"},
    "ssrf": {"cwe": "CWE-918", "owasp": "A10:2021-SSRF",
             "fix": "服务端 URL 域名/IP 白名单；禁止跟随重定向；拦截回环/私网/链路本地地址（含 169.254.169.254）"},
    "lfi": {"cwe": "CWE-98", "owasp": "A03:2021-Injection",
            "fix": "使用文件路径白名单映射；禁止用户输入直接拼接路径；对 ../ 与编码变体做规范化"},
    "文件": {"cwe": "CWE-98", "owasp": "A03:2021-Injection",
             "fix": "使用文件路径白名单映射；禁止用户输入直接拼接路径；对 ../ 与编码变体做规范化"},
    "rce": {"cwe": "CWE-78", "owasp": "A03:2021-Injection",
            "fix": "避免拼接系统命令；用安全 API 替代 shell 调用；输入白名单校验；沙箱运行"},
    "command_injection": {"cwe": "CWE-78", "owasp": "A03:2021-Injection",
                          "fix": "避免拼接系统命令；用安全 API 替代 shell 调用；输入白名单校验；沙箱运行"},
    "cmdi": {"cwe": "CWE-78", "owasp": "A03:2021-Injection",
             "fix": "避免拼接系统命令；用安全 API 替代 shell 调用；输入白名单校验；沙箱运行"},
    "命令": {"cwe": "CWE-78", "owasp": "A03:2021-Injection",
             "fix": "避免拼接系统命令；用安全 API 替代 shell 调用；输入白名单校验；沙箱运行"},
    "idor": {"cwe": "CWE-639", "owasp": "A01:2021-Broken Access Control",
             "fix": "服务端校验资源属主关系；使用不可预测引用标识；基于会话的访问控制"},
    "越权": {"cwe": "CWE-639", "owasp": "A01:2021-Broken Access Control",
             "fix": "服务端校验资源属主关系；使用不可预测引用标识；基于会话的访问控制"},
    "jwt": {"cwe": "CWE-345", "owasp": "A07:2021-Identification and Authentication Failures",
            "fix": "签名算法白名单校验，禁止 alg:none；kid 仅允许白名单公钥；使用高熵密钥"},
    "oauth": {"cwe": "CWE-346", "owasp": "A07:2021-Identification and Authentication Failures",
              "fix": "授权服务器精确匹配 redirect_uri；强制 state 参数防 CSRF；scope 最小化"},
    "session": {"cwe": "CWE-384", "owasp": "A07:2021-Identification and Authentication Failures",
                "fix": "登录成功重新生成 Session ID；Cookie 设 HttpOnly/Secure/SameSite；合理过期时间；注销后服务端使会话失效"},
    "会话": {"cwe": "CWE-384", "owasp": "A07:2021-Identification and Authentication Failures",
             "fix": "登录成功重新生成 Session ID；Cookie 设 HttpOnly/Secure/SameSite；合理过期时间；注销后服务端使会话失效"},
    "csrf": {"cwe": "CWE-352", "owasp": "A01:2021-Broken Access Control",
             "fix": "使用 CSRF Token；SameSite Cookie；双重提交 Cookie 校验"},
    "xxe": {"cwe": "CWE-611", "owasp": "A05:2021-Security Misconfiguration",
            "fix": "禁用外部实体解析；XML 解析器禁止 DTD/外部实体"},
    "deserialization": {"cwe": "CWE-502", "owasp": "A08:2021-Software and Data Integrity Failures",
                        "fix": "拒绝不可信反序列化输入；使用安全序列化格式；增加完整性校验"},
    "default": {"cwe": "CWE-710", "owasp": "A05:2021-Security Misconfiguration",
                "fix": "参考 OWASP ASVS / WSTG 针对漏洞类型进行加固"}
}

def _build_curl_command(vuln: Dict) -> str:
    """P2-5/B5: 由 finding 字段生成可执行的 curl 复现命令（支持 method/body/headers）。"""
    url = str(vuln.get("url", ""))
    url = ensure_scheme(url)
    param = str(vuln.get("parameter", "") or "")
    payload = str(vuln.get("payload", "") or vuln.get("attack_payload", "") or "")
    method = str(vuln.get("method", "") or "GET").upper()
    parts = ["curl", "-s", "-i"]
    if method and method != "GET":
        parts += ["-X", method]
    headers = vuln.get("headers") or {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            parts.append('-H "{}: {}"'.format(k, v))
    if param and payload:
        from urllib.parse import quote
        sep = "&" if "?" in url else "?"
        target = url + sep + param + "=" + quote(payload, safe="")
    else:
        target = url
    parts.append('"{}"'.format(target))
    data = vuln.get("data")
    if data is not None and method in ("POST", "PUT", "PATCH"):
        parts.append("--data " + _json_body(data))
    return " ".join(parts)

def _json_body(data) -> str:
    """把 data 序列化为可嵌入 curl --data 的字符串。"""
    import json as _json
    if isinstance(data, str):
        if data.strip().startswith(("{", "[")):
            try:
                return _json.dumps(_json.loads(data), ensure_ascii=False, default=str)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                return _json.dumps(data, ensure_ascii=False, default=str)
        return _json.dumps(data, ensure_ascii=False, default=str)
    return _json.dumps(data, ensure_ascii=False, default=str)

def _build_reproduction_steps(vuln: Dict) -> List[str]:
    """P2-5: 生成漏洞复现步骤。"""
    steps = []
    curl_cmd = _build_curl_command(vuln)
    param = str(vuln.get("parameter", "") or "")
    steps.append(f"1. 发送请求：`{curl_cmd}`")
    if param:
        steps.append(f"2. 在参数 `{param}` 中注入恶意载荷，观察响应是否符合漏洞特征（见上方证据）。")
    else:
        steps.append("2. 观察响应是否符合漏洞特征（见上方证据）。")
    steps.append("3. 与正常请求对比响应差异，确认漏洞可复现。")
    steps.append("4. 复现成功后，参考『修复建议』评估加固方案。")
    repro = vuln.get("reproduce_cmd")
    if repro:
        steps.append(f"5. 一键复现（nuclei PoC）：`{repro}`")
    return steps

# ============================================================
# A8.3: False positive rate regression baseline (known target hit rate is continuously monitored)
# ============================================================
def _extract_cve_ids(finding: Dict) -> List[str]:
    """从 finding 抽取包含的 CVE 编号（用于回归基线比对）。"""
    import re as _re
    text = " ".join(str(finding.get(k, "")) for k in
                    ("type", "url", "evidence", "ai_reason", "reproduce_cmd"))
    poc = finding.get("cve_poc")
    if isinstance(poc, dict):
        text += " " + str(poc.get("cve_id", ""))
    return _re.findall(r"CVE-\d{4}-\d+", text, _re.IGNORECASE)

def compute_false_negative(expected: List[Dict], actual: List[Dict]) -> Dict:
    """已知靶场基线 -> 漏报率统计。

    expected: [{cve_id, url?}, ...]；actual: 本次扫描发现列表。
    返回 {total, detected, missed, fn_rate, missed_list}。
    """
    actual_cves = set()
    for f in (actual or []):
        for c in _extract_cve_ids(f):
            actual_cves.add(c.upper())
    detected = 0
    missed = []
    for e in (expected or []):
        cid = str(e.get("cve_id") or e.get("cve") or "").upper()
        if not cid:
            continue
        if cid in actual_cves:
            detected += 1
        else:
            missed.append(e)
    total = len(expected or [])
    fn_rate = round((total - detected) / total, 4) if total else 0.0
    return {
        "total": total, "detected": detected, "missed": len(missed),
        "fn_rate": fn_rate, "missed_list": missed[:50],
    }

def evaluate_regression_baseline(baseline_path: str, findings: List[Dict]) -> Optional[Dict]:
    """读基线文件（JSON: {"expect":[...]}），计算漏报率；失败返回 None。"""
    try:
        import json
        with open(baseline_path, encoding="utf-8") as f:
            data = json.load(f)
        expect = data.get("expect") or data.get("expected") or []
        if not isinstance(expect, list):
            return None
        return compute_false_negative(expect, findings)
    except Exception as e:  # noqa: BLE001
        logger.warning(f"[回归基线] 读取/计算失败: {e}")
        return None

def _regression_block(report_data: Dict) -> str:
    """A8.3：若设置 REGRESSION_BASELINE，返回漏报率 Markdown 段（否则空串）。"""
    path = os.environ.get("REGRESSION_BASELINE", "").strip()
    if not path:
        return ""
    findings = normalize_vulns(report_data.get("vulnerabilities", []) or [])
    metrics = evaluate_regression_baseline(path, findings)
    if not metrics:
        return ""
    return (
        f"\n## 漏报率回归基线（A8.3）\n"
        f"- 基线文件: `{path}`\n"
        f"- 已知漏洞总数: {metrics['total']}\n"
        f"- 本次命中: {metrics['detected']}\n"
        f"- 漏报: {metrics['missed']}（漏报率 {metrics['fn_rate'] * 100:.1f}%）\n"
    )

_AG_D3_CDN = "https://cdn.jsdelivr.net/npm/d3@7"
_AG_D3_BODY = r"""
<script>
var __data = window.__AG_DATA__;
if (__data && __data.nodes && __data.nodes.length) {
    var box = document.getElementById('attackGraphBox');
    var width = Math.max(box ? box.clientWidth : 600, 600);
    var height = 520;
    var nodes = __data.nodes.slice();
    var nodeById = {};
    nodes.forEach(function(n, i){ n.index = i; nodeById[n.id] = i; });
    var links = (__data.edges || []).map(function(l){
        return {source: nodeById[l.source], target: nodeById[l.target], label: l.label || '', prob: l.prob || ''};
    }).filter(function(l){ return l.source !== undefined && l.target !== undefined; });
    var svg = d3.select('#attackGraphSvg').attr('viewBox', [0, 0, width, height]);
    svg.selectAll('*').remove();
    var color = {asset: '#28a745', vuln: '#dc3545', gate: '#fd7e14'};
    var simulation = d3.forceSimulation(nodes)
        .force('link', d3.forceLink(links).distance(75))
        .force('charge', d3.forceManyBody().strength(-280))
        .force('center', d3.forceCenter(width / 2, height / 2))
        .force('collide', d3.forceCollide(35));
    var link = svg.append('g').selectAll('line').data(links).join('line')
        .attr('stroke', '#adb5bd').attr('stroke-width', 1.2);
    var node = svg.append('g').attr('stroke', '#fff').attr('stroke-width', 1.5)
        .selectAll('circle').data(nodes).join('circle')
        .attr('r', 24)
        .attr('fill', function(d){ return color[d.kind] || '#888'; })
        .call(d3.drag().on('start', function(e, d){ if (!e.active) simulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
                       .on('drag', function(e, d){ d.fx = e.x; d.fy = e.y; })
                       .on('end', function(e, d){ if (!e.active) simulation.alphaTarget(0); d.fx = null; d.fy = null; }));
    node.append('title').text(function(d){ return d.kind === 'vuln' ? d.type + ' [' + d.severity + '] p=' + d.prob : d.id; });
    var label = svg.append('g').selectAll('text').data(nodes).join('text')
        .attr('text-anchor', 'middle').attr('dy', '.35em').attr('font-size', 10).attr('fill', '#fff')
        .text(function(d){ var s = d.kind === 'asset' ? d.id : (d.type || d.id || ''); return s && s.length > 14 ? s.slice(0, 14) + '...' : s; });
    simulation.on('tick', function(){
        link.attr('x1', function(d){ return d.source.x; }).attr('y1', function(d){ return d.source.y; })
            .attr('x2', function(d){ return d.target.x; }).attr('y2', function(d){ return d.target.y; });
        node.attr('cx', function(d){ return d.x; }).attr('cy', function(d){ return d.y; });
        label.attr('x', function(d){ return d.x; }).attr('y', function(d){ return d.y; });
    });
} else {
    var fb = document.getElementById('attackGraphFallback');
    if (fb) { fb.style.display = 'block'; fb.textContent = '当前已无攻击图数据（无资产/漏洞节点）'; }
}
</script>
"""

def ensure_attack_graph(report_data) -> None:
    """E1.5 兜底接线：非 AI 路径（scan_runner / code_audit）报告缺攻击图时按需构建。

    - 缺失才构建，已有（AI ``phases_report`` 生产者）则不覆盖；
    - 无资产/漏洞节点时不注入空图；
    - 任何异常静默降级，绝不影响报告主流程。
    """
    try:
        if not isinstance(report_data, dict):
            return
        ag = report_data.get("attack_graph")
        if isinstance(ag, dict) and ag.get("nodes"):
            ensure_risk_propagation(report_data)  # Existing graph (AI path): Only supplement risk propagation
            return
        if not (report_data.get("vulnerabilities") or report_data.get("alive_assets")
                or report_data.get("subdomains")):
            return
        from vulnclaw.core.attack_graph import AttackGraph
        _g = AttackGraph().build_from_report(report_data)
        _data = _g.to_json()
        if not _data.get("nodes"):
            return
        report_data["attack_graph"] = _data
        if not report_data.get("attack_paths"):
            report_data["attack_paths"] = _g.top_attack_paths(top_k=5)
        logger.info(f"   E1.5 攻击图兜底: {len(report_data['attack_paths'])} 条 TOP 攻击路径")
        ensure_risk_propagation(report_data)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"E1.5 攻击图兜底构建失败（忽略）: {exc}")

def ensure_risk_propagation(report_data) -> None:
    """E1.5+ 风险传播兜底：攻击图就绪后在报告上补 ``risk_propagation`` 块（与 E1.5 同模式）。

    - 幂等：已有 ``risk_propagation`` / 报告无攻击图 → 直接返回，绝不覆盖；
    - 只读：从 ``attack_graph``（networkx node_link JSON）还原 DiGraph 后做确定性传播；
    - 异常静默降级，绝不影响报告主流程。
    """
    try:
        if not isinstance(report_data, dict) or report_data.get("risk_propagation"):
            return
        ag = report_data.get("attack_graph")
        if not (isinstance(ag, dict) and ag.get("nodes")):
            return
        from networkx.readwrite import json_graph

        from vulnclaw.core.risk_propagation import propagate_risk

        data = dict(ag)
        data.pop("stats", None)
        # networkx 版本兼容：3.x 的 node_link_graph 用 edges= 关键字且默认读
        # "edges" 键（无 attrs= 参数）；2.x 用 attrs= 且默认读 "link" 键。
        # 先按 3.x 形态恢复（数据统一到 "edges" 键），TypeError 再回退 2.x 形态。
        if "links" in data and "edges" not in data:
            data["edges"] = data.pop("links")
        try:
            nxg = json_graph.node_link_graph(data, directed=True, edges="edges")
        except TypeError:
            _data2 = dict(data)
            if "edges" in _data2 and "links" not in _data2:
                _data2["links"] = _data2.pop("edges")
            _attrs = {"link": "links", "source": "source", "target": "target"}
            nxg = json_graph.node_link_graph(_data2, directed=True, attrs=_attrs)
        result = propagate_risk(nxg)
        if result.get("sources"):
            report_data["risk_propagation"] = result
            logger.info(f"   E1.5+ 风险传播: {len(result['top_assets'])} 个 TOP 资产风险")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"E1.5+ 风险传播构建失败（忽略）: {exc}")

def _build_attack_graph_block(report_data):
    """E1.3: 由报告攻击图生成 HTML 段（交互 D3 图 + 离线可见的 TOP 路径列表）。"""
    import html as html_escape
    ensure_attack_graph(report_data)
    ag = report_data.get("attack_graph") or {}
    paths = report_data.get("attack_paths") or []
    paths_html = ""
    if paths:
        items = []
        for i, p in enumerate(paths, 1):
            chain = html_escape.escape(" -> ".join(p.get("path") or []))
            end = html_escape.escape(str(p.get("end_type", "")))
            prob = float(p.get("probability") or 0)
            items.append(
                '<li><strong>Path %d:</strong> <code>%s</code><br>'
                '<span style="color:#666;">终点: %s, 综合权重: %d, 成功率: %.1f%%</span></li>'
                % (i, chain, end, int(p.get("total_weight") or 0), prob * 100)
            )
        paths_html = (
            '<h3 style="margin-top:16px;">TOP 攻击路径</h3><ol style="line-height:1.8;">%s</ol>'
            % "".join(items)
        )
    nodes = ag.get("nodes") or []
    if not nodes:
        return paths_html, ""
    ag_json = _json_for_script({"nodes": nodes, "edges": ag.get("edges") or []})
    script_html = (
        '<script src="%s" '
        "onerror=\"var _fb=document.getElementById('attackGraphFallback'); if(_fb){_fb.style.display='block';"
        " _fb.textContent='D3 CDN 不可用，交互攻击图渲染失败（TOP 路径列表可见）。';}\"></script>"
        % _AG_D3_CDN
    )
    script_html += '<script>window.__AG_DATA__ = %s;</script>' % ag_json
    script_html += _AG_D3_BODY
    return paths_html, script_html

def _build_risk_block(report_data) -> str:
    """E1.5+：风险传播 TOP 资产表（纯 HTML，无 JS/CDN 依赖，离线必可见）。

    口径与 core/risk_propagation 一致：严重度 × 置信度为种子，沿攻击边 decay=0.6
    取最强路径；资产分为其漏洞分之和（封顶 100）。无数据时返回空串（不注入空表）。
    """
    import html as html_escape

    ensure_risk_propagation(report_data)
    rp = report_data.get("risk_propagation") or {}
    assets = rp.get("top_assets") or []
    if not assets:
        return ""
    rows = []
    for item in assets:
        asset = html_escape.escape(str(item.get("asset", "")))
        score = float(item.get("score") or 0)
        vtype = html_escape.escape(str(item.get("type", "")))
        sev = html_escape.escape(str(item.get("severity", "")))
        path = html_escape.escape(" → ".join(item.get("path") or []))
        color = "#dc3545" if score >= 15 else ("#fd7e14" if score >= 8 else "#6c757d")
        rows.append(
            '<tr><td><code>%s</code></td>'
            '<td style="color:%s; font-weight:bold;">%.2f</td>'
            '<td>%s</td><td>%s</td>'
            '<td style="font-size:12px; color:#666;">%s</td></tr>'
            % (asset, color, score, vtype, sev, path)
        )
    return (
        '<h3 style="margin-top:16px;">🎯 风险传播 TOP 资产</h3>'
        '<table style="width:100%; border-collapse:collapse;" border="1" cellpadding="6">'
        '<thead><tr><th>资产</th><th>风险分</th><th>最高危漏洞</th><th>严重级</th><th>传播路径</th></tr></thead>'
        # Note: This section of style contains bare % (width:100%), cannot be formatted with % for concatenation, use f-string uniformly
        f'<tbody>{"".join(rows)}</tbody></table>'
        '<p style="color:#666; font-size:12px;">'
        '风险分口径：严重度权重 × 置信度概率为种子，沿攻击边以 decay=0.6 衰减取最强路径；'
        '资产分为其漏洞分之和（封顶 100）。</p>'
    )

def generate_html_report(report_data, html_file="report.html", detail: str = 'full', max_findings: int = 50, max_evidence: int = MAX_EVIDENCE_LENGTH):
    """生成 HTML 报告 - 同步版本"""
    try:
        try:
            from vulnclaw.config.settings import settings as _st
            if _st.report_include_poc:
                _base_dir = os.path.dirname(os.path.abspath(html_file)) or "."
                generate_poc_artifacts(report_data, _base_dir)
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"[C1.4] PoC 产物生成失败（忽略）: {exc}")
        ensure_attack_graph(report_data)
        html_content = render_html(report_data, detail=detail, max_findings=max_findings, max_evidence=max_evidence)
        from vulnclaw.core.utils import atomic_write_text as _awt_html  # 2026-10-04 atomic write (prohibit bare open('w') truncation, see test_output_persist_guards.py)
        _awt_html(html_file, html_content)
        # A8.3: Regression baseline rate (only when REGRESSION_BASELINE is set)
        reg = _regression_block(report_data)
        if reg:
            report_data["regression_baseline"] = reg
            logger.info(f"📊 [回归基线] {reg.strip().splitlines()[-1]}")
        logger.info(f"📄 HTML 报告已保存至 {html_file}")
        return True
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        logger.error(f"❌ 生成 HTML 报告失败: {e}")
        try:
            txt_file = Path(html_file).with_suffix(".txt")
            _txt_vulns = normalize_vulns(report_data.get('vulnerabilities', []))
            from vulnclaw.core.utils import atomic_write_text as _awt_txt
            _lines = [f"扫描报告 - {report_data.get('target', 'Unknown')}\n",
                      f"生成时间: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n",
                      f"漏洞总数: {len(_txt_vulns)}\n\n", "漏洞明细:\n"]
            # 2026-10-12: **TXT downgrade must differentiate between 'searched but not found' and 'searched but not discovered'**.
            # It could be 0 engines running successfully. Note that this TXT is exactly when the client crashes during HTML rendering
            _txt_cov = _coverage_evidence(report_data)
            if _txt_cov is not None and _txt_cov.get("clean_claim_allowed"):
                _lines.append("结论: ✅ 未发现安全漏洞（本次扫描完整结束且无覆盖缺口）\n")
            else:
                _lines.append(
                    "结论: ⚠️ 本次未发现漏洞，但覆盖面未经证实"
                    f"（{_unproven_clean_reason(_txt_cov)}）\n"
                    "  ⇒ 本条**不构成「目标无安全问题」的结论**：没有发现可能源于"
                    "检查未执行，而不是目标没有问题。\n"
                    "  完整缺口清单见同目录 coverage.json 的 gaps 段。\n"
                )
            _lines.append("\n")
            for v in _txt_vulns:
                _vtype = _indent_continuation(str(v.get('type', '') or ''))
                _vurl = _indent_continuation(str(v.get('url', '') or ''))
                _vsev = _indent_continuation(str(v.get('severity', 'Unknown') or ''))
                _lines.append(f"- [{_vsev}] {_vtype}: {_vurl}\n")
                if v.get('evidence'):
                    evidence = v.get('evidence', '')
                    if len(evidence) > MAX_EVIDENCE_LENGTH:
                        evidence = evidence[:MAX_EVIDENCE_LENGTH] + "\n... [证据过长，请查看 JSON 报告]"
                    _lines.append(f"  证据: {_indent_continuation(evidence)}\n")
            _awt_txt(txt_file, "".join(_lines))
            logger.info(f"📄 纯文本报告已保存至 {txt_file}")
        except Exception as e2:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.error(f"❌ 降级报告也失败: {e2}")
        return False

SEVERITY_RANK = {
    'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4,
    '严重': 0, '高': 1, '中': 2, '低': 3, '信息': 4,
}

SEVERITY_CANON = {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium',
    'low': 'Low', 'info': 'Info',
    'informational': 'Info', 'none': 'Info', 'unknown': 'Info',
    '严重': 'Critical', '高': 'High', '中': 'Medium',
    '低': 'Low', '信息': 'Info',
}

def normalize_severity(value) -> str:
    """把 severity 归一到标准 5 档（首字母大写）。

    2026-11-02 包 A 统一（三层收敛）：①中文别名（严重/高/中/低/信息）本层
    优先识别；②其余走 interop.normalize_severity（拉丁/数字/SARIF/ZAP 别名的
    全仓唯一口径）；③未识别兜底 Info——报告渲染层有意约定（未知 severity
    不能打断 5 卡片），与 interop 的 fail-closed "" 分工。共享域（拉丁别名）
    的等价性由 tests/test_severity_hygiene.py 对照测试锁死。

    2026-10-03 新增。背景：**同一份报告数据里severity 有多种大小写形式并存**——
    `core/vulnspec/builtin.py`（26+ 处）与 `cross_verify.py:48` 用**全小写**
    `"high"`/`"critical"`，`modules/collectors.py`、`auth_privilege.py` 用
    **首字母大写** `"High"`/`"Critical"`，还有 `"MEDIUM"` 这类全大写。
    而 `render_html` 用 `v.get('severity') == 'Critical'` **精确匹配首字母大写**
    ⇒ 小写/全大写变体的漏洞在 HTML 的严重性卡片与图表里**全部计 0**。

    实测（混合大小写 5 条）：`compact_report.summary.by_severity` 正确给出
    `critical:1, high:2, medium:1, info:1`，而 HTML 图表输出 `0,1,0,0,1`
    ⇒ 报告自相矛盾，且**"严重"漏洞在图上消失**。

    口径统一到首字母大写（与 `phases_verify.py::_SEV_RANK`、`_classify_finding_verdict`
    一致）。未识别的取值归 `Info`——HTML 只有 5 个卡片，若归到桶外会导致
    "卡片合计 ≠ 漏洞总数"。
    """
    # (SARIF/numeric/ZAP riskdesc), still cannot identify fallback Info (this layer contract: report 5 cards cannot be missing).
    from vulnclaw.core.vulnspec.loader import canonical_severity

    hit = canonical_severity(value)
    if hit != "UNKNOWN":
        return hit
    try:
        from vulnclaw.core.interop import normalize_severity as _interop_norm
    except ImportError:  # pragma: no cover - Independent deployment degradation, maintain original behavior
        return "Info"
    n = _interop_norm(value)
    return n.title() if n else "Info"

def _numeric_cvss(v: Dict) -> Optional[float]:
    """取 finding 的**数值型** CVSS 分数；**未知时返回 None**（不是 0.0）。

    为什么不能只看 `cvss`：本仓库的 `cvss` 键**已被重载为向量字符串**
    （多个引擎往里写 `"CVSS:3.1/AV:N/..."`），而 `float("CVSS:3.1/...")` 会抛
    ValueError 并被静默吞掉 ⇒ 次级排序恒为 0、分数对顺序**完全没有影响**。
    2026-10-10 复核实测：两条同为 High、cvss 分别 9.8 与 5.4，过 `normalize_vulns` 顺序不变。

    取值优先级：
      1) `cvss_score`（2026-10-10 新增的**数值**字段，三个引擎已接线）
      2) `cvss` 本身能直接转 float（历史数据里有这种）
      3) `cvss` 是 `CVSS:` 向量串 ⇒ 交给 `parse_cvss_v31_base`（三态解析）
      4) **未知**（字段缺失 / 认不出 / 向量不可解析）⇒ **None**

    ⚠️ 2026-10-10 R3-2：第 4 类此前返回 `0.0` —— 那正是"静默当 0"（提交信息里
    却写着"不静默当 0"）。它把**未知**混进"零风险"档，最常见的实例是
    NVD 向量自带 Temporal 组（`/E:F/RL:O/RC:C`）而本仓只算 Base 组 ⇒ 解析不了
    ⇒ **高危漏洞被排到报告末尾**。现在返回 None，由 `rank()` 放进明确的"未知"档。
    """
    for key in ("cvss_score", "cvss_base_score"):
        raw = v.get(key)
        if raw is None or raw == "":
            continue
        try:
            return float(raw)
        except (TypeError, ValueError):
            logger.debug(f"[报告] {key} 不是数值（{raw!r}），继续看下一个字段")
    raw = v.get("cvss")
    if raw is None or raw == "":
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        pass
    text = str(raw).strip()
    if text.upper().startswith("CVSS:"):
        from vulnclaw.core.cvss import parse_cvss_v31_base
        parsed = parse_cvss_v31_base(text)
        if parsed is None:
            # Use warning instead of debug: this will **change the report order**, a visible impact
            logger.warning(
                f"[报告] cvss 向量串无法解析，分数按**未知**处理（不当作 0 分）：{text!r}"
            )
            return None
        return float(parsed[0])
    logger.debug(f"[报告] cvss 既不是数值也不是向量串：{text!r}")
    return None


def _kev_rank(v: Dict) -> int:
    """KEV 命中返回 0（排最前），否则 1。

    CISA KEV 的含义是"该漏洞**已被真实攻击者利用过**"，这比"严重度高"更能决定
    处置顺序，因此作为排序的**第一优先级**。
    （字段由 `ai/orchestration/phases/phases_report.enrich_findings_with_intel` 回填。）
    """
    raw = v.get("kev_known_exploited")
    if isinstance(raw, str):
        return 0 if raw.strip().lower() in ("1", "true", "yes", "y") else 1
    return 0 if raw else 1


def normalize_vulns(vulns):
    """渲染前统一处理漏洞列表。

    1) 去重：按 (url, type, parameter) 去重，避免多引擎对同一点位重复刷屏；
    2) 排序：**KEV 命中优先** → 严重度（Critical > High > Medium > Low > Info）升序
       → CVSS 降序；**分数未知**的条目排在所有可算分条目之后、坏条目之前；
       脏数据（非 dict）**原样保留**且**恒排最后**。

    ⚠️ KEV 必须在本函数里参与排序：2026-10-10 实测，只在
    `phases_report` 里排序的话，过一遍本函数就被重排掉了（HTML/Markdown 看不到置顶）。

    ⚠️ 本函数**会移动下标**（这正是排序的定义）⇒ 下游请**按内容定位**条目，
    不要按下标取值；脏数据被保留只为"不静默吞掉"，不保证任何下标。
    """
    seen = set()
    unique = []
    for v in vulns or []:
        #
        # ⚠️ This is **preserved as is** rather than discarded: the 'enrich_report' contract is "skip enrich",
        # but keep entries. **Keeping** is to avoid silently swallowing bad data (at least visible in the report)
        if not isinstance(v, dict):
            unique.append(v)
            continue
        key = (
            str(v.get('url', '')),
            str(v.get('type', '')),
            str(v.get('parameter', '') or ''),
        )
        if key in seen:
            continue
        seen.add(key)
        try:
            from vulnclaw.core.models import apply_evidence_schema
            v = apply_evidence_schema(dict(v))
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            v = dict(v)
        if v.get("severity") is not None:
            v["severity"] = normalize_severity(v["severity"])
        unique.append(v)

    def rank(v):
        # `normalize_vulns` preserves dirty data as is (see above comments), so the sort key must
        # handle non-dicts, otherwise `unique.sort(key=rank)` will fail.
        #
        # 0 = KEV hit ("used by real attackers" is more decisive than severity in determining the order of handling).
        if not isinstance(v, dict):
            return (2, 99, 0.0)
        severity = str(v.get('severity', '')).strip().lower()
        cvss = _numeric_cvss(v)
        if cvss is None:
            # Never round down to 0.0 - that's equivalent to mixing "unknown" with "zero risk" into the 0 score category.
            return (_kev_rank(v), 99, 0.0)
        return (_kev_rank(v), SEVERITY_RANK.get(severity, 5), -cvss)

    unique.sort(key=rank)
    return unique

def _truncate_text(value, max_chars: int) -> str:
    """???????????????????????????"""
    if value is None:
        return ""
    text = str(value)
    if len(text) <= max_chars:
        return text
    suffix = f" ... [?????? {len(text)}]"
    if max_chars <= len(suffix):
        return text[:max_chars].rstrip()
    return text[: max_chars - len(suffix)].rstrip() + suffix

# ============================================================
# ============================================================
def _advisory_key(finding: Any) -> str:
    """advisory 去重键：同 (url, type, parameter) 视为同一条建议。"""
    if not isinstance(finding, dict):
        return ""
    return "|".join((
        str(finding.get("url", "")),
        str(finding.get("type", "")),
        str(finding.get("parameter", "") or ""),
    ))


def separate_advisories(report_data: Dict[str, Any]) -> Dict[str, Any]:
    """把"配置建议"类 finding 从 vulnerabilities 里挑出来，单列到 advisories。

    口径（唯一真源在 ``core.finding_schema.classify_finding_kind``）：
      · ``finding_kind == "advisory"`` ⇒ 进 ``report_data["advisories"]``；
      · 其余（含未知类型、非 dict 脏数据）⇒ 留在 ``report_data["vulnerabilities"]``。

    契约（三条，写死是为了不让下一个人改坏）：
      1. **只增不删**：不删任何既有顶层键；``advisories`` / ``advisory_count`` /
         ``vulnerability_count`` 是**新增**键。
      2. **脏数据不丢**：非 dict 条目无法分类 ⇒ 留在 vulnerabilities（fail-safe）。
      3. **幂等**：重复调用结果一致（已挑出的建议不会被二次重复计入）。

    背景（为什么需要这条链路）：真实扫描（testaspnet 70 条 finding）里
    "缺安全头 / 版本泄露 / 目录存在性"这类**加固建议**与 SSRF / 反序列化 /
    XSS 等**真漏洞**混在同一个顶层 vulnerabilities 列表，verdict 大面积
    pending_review ⇒ 真漏洞被淹没。本函数把两类分开记账：顶层 vulnerabilities
    只留真漏洞，建议进 advisories（并附计数）。
    """
    if not isinstance(report_data, dict):
        return report_data
    raw = report_data.get("vulnerabilities")
    vulns = raw if isinstance(raw, list) else []
    existing = report_data.get("advisories")
    advisories = list(existing) if isinstance(existing, list) else []
    seen = set(_advisory_key(a) for a in advisories)
    kept = []
    for v in vulns:
        if isinstance(v, dict) and classify_finding_kind(v) == KIND_ADVISORY:
            key = _advisory_key(v)
            if key in seen:
                continue
            seen.add(key)
            advisories.append(v)
            apply_schema_inplace(v)
            continue
        kept.append(v)
    if isinstance(raw, list):
        report_data["vulnerabilities"] = kept
    report_data["advisories"] = advisories
    report_data["advisory_count"] = len(advisories)
    report_data["vulnerability_count"] = sum(1 for v in kept if isinstance(v, dict))
    return report_data


def compact_report(report_data, detail: str = "summary", max_findings: int = 25, max_evidence: int = MAX_EVIDENCE_LENGTH):
    """???????????? CLI/API ???????

    detail:
      - summary: ??????? N ??????????
      - compact: ???????????? full ??????
      - full: ????????????????
    """
    if detail not in {"summary", "compact", "full"}:
        raise ValueError(f"unsupported detail={detail!r}")

    base = dict(report_data or {})
    # Separate first: suggest not to occupy "vulnerability" slots, nor the display window (otherwise 12
    separate_advisories(base)
    vulns = normalize_vulns(base.get("vulnerabilities", []))
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    type_counts = {}
    for vuln in vulns:
        sev = str(vuln.get("severity", "unknown")).strip().lower() or "unknown"
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        name = str(vuln.get("type", "unknown")) or "unknown"
        type_counts[name] = type_counts.get(name, 0) + 1

    display_limit = max(0, int(max_findings))
    selected = []
    for vuln in vulns[:display_limit]:
        item = dict(vuln)
        if detail != "full":
            for key in ("evidence", "detail", "summary", "description", "response", "request", "raw"):
                if key in item and isinstance(item[key], str):
                    item[key] = _truncate_text(item[key], int(max_evidence))
            # "missing security headers" will be lost), and keep them in summary/compact to avoid losing key evidence.
            safe_keys = [
                "type", "severity", "url", "parameter", "method", "source", "confidence",
                "remediation_tier", "remediation", "evidence", "summary", "title",
                "payload", "oob_evidence", "ai_verdict", "engine_confidence", "verdict", "cwe", "owasp",
                # 2026-11-23: 工具背书四字段透传（模式C落库 → 报告消费端闭环），
                # 否则 summary/full JSON 明细丢失 judged_by / template_id / tool_severity /
                # tool_endorsement_scope，人工复核无法按条回溯工具模板。
                "judged_by", "template_id", "tool_severity", "tool_endorsement_scope",
                # 2026-11-22: manual_review / engine_confidence='待人工验证' 必须透传，
                # 否则 summary/compact JSON 报告丢失降权信号（IDOR 引擎落库带 manual_review=True）。
                "manual_review",
            ]
            if detail == "compact":
                # Only keep the minimum recognizable set + OOB confirmed reproduction fields
                safe_keys = [
                    "type", "severity", "url", "parameter", "method", "source",
                    "confidence", "evidence", "payload", "oob_evidence",
                    # 2026-11-23: compact 档至少保留背书判定与模板回溯键（最小集）
                    "judged_by", "template_id", "tool_severity",
                    # 2026-11-22: 降权信号随行（manual_review=True / engine_confidence=待人工验证）
                    "manual_review", "engine_confidence",
                ]
            item = {k: item.get(k) for k in safe_keys if k in item}
        selected.append(item)

    base["summary"] = {
        "total_vulnerabilities": len(vulns),
        "displayed_vulnerabilities": len(selected),
        "by_severity": severity_counts,
        "by_type": {k: v for k, v in sorted(type_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]},
    }
    base["reporting"] = {
        "detail": detail,
        "max_findings": display_limit,
        "max_evidence": int(max_evidence),
        "truncated": len(vulns) > len(selected),
        "hidden_count": max(0, len(vulns) - len(selected)),
    }
    if detail == "full":
        base["vulnerabilities"] = vulns
        return base

    base["vulnerabilities"] = selected
    return base

# ============================================================
# ============================================================
_REMEDIATION_TIER_TEMPLATES = {
    "critical": "立即修复：漏洞已对系统核心资产构成即时威胁，请立即下线受影响组件/封堵入口并部署直接缓解动作",
    "high": "限期修复：请在近期安排补丁更新或配置动作（参数化查询/访问控制/最小权限等），完成后回归验证",
    "medium": "计划修复：纳入加固计划，逐步落实输入校验、安全配置与纵深防御加固动作",
    "low": "观察项：持续评估该风险，定期复核研判并跟踪处置阈值",
}

def suggest_remediation(severity, existing_remediation=""):
    """SP17.4：按严重级返回分级修复建议文本。

    - 已有 remediation 文本时在其后追加模板（不覆盖，原有内容保留在前）；
    - 否则以分级模板为主。
    """
    sev = str(severity or "").strip().lower()
    template = _REMEDIATION_TIER_TEMPLATES.get(sev, _REMEDIATION_TIER_TEMPLATES["medium"])
    existing = str(existing_remediation or "").strip()
    if existing:
        return existing + "；" + template
    return template

def _target_host(url) -> str:
    """从 URL 提取主机名（用于排名目标统计）；无有效主机返回空串。"""
    u = str(url or "").strip()
    if not u:
        return ""
    u = u.split("://", 1)[-1]
    return (u.split("/", 1)[0] or "").strip()

def build_distribution(findings):
    """SP17.4：按 (type, severity) 交叉统计漏洞分布。

    返回 {"by_type": {type: {severity: count}}, "by_severity": {severity: count},
          "ranked_targets": [{"host":.., "count":n}, ...]}。
    """
    by_type = {}
    by_severity = {}
    target_counter = {}
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        ftype = str(f.get("type") or "unknown")
        sev = str(f.get("severity") or "").strip().lower() or "unknown"
        inner = by_type.setdefault(ftype, {})
        inner[sev] = inner.get(sev, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        host = _target_host(f.get("url"))
        if host:
            target_counter[host] = target_counter.get(host, 0) + 1
    ranked_targets = [
        {"host": h, "count": c}
        for h, c in sorted(target_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return {
        "by_type": by_type,
        "by_severity": by_severity,
        "ranked_targets": ranked_targets,
    }

async def ai_enhance_executive_summary(report_data):
    """Round41b：执行摘要建议话术 LLM 化（可选增益，fail-soft）。

    拿 build_executive_summary 的结构化骨架喂 LLM，重写 advice 为更贴合
    目标上下文的人话建议；成功写回 report_data["_exec_summary_ai_advice"]，
    build_executive_summary 消费该字段。任何失败静默（保持纯函数兜底）。
    """
    try:
        from vulnclaw.ai.orchestration.decision_layers import three_layer_enabled
        if not three_layer_enabled():
            return None
        from vulnclaw.ai.core import get_llm_client
        client = get_llm_client()
        if client is None or not hasattr(client, "ask"):
            return None
        skeleton = build_executive_summary(report_data)
        if not skeleton.get("bullets") and not skeleton.get("advice"):
            return None
        import json as _json
        _sk = {k: skeleton.get(k) for k in ("rating", "headline", "bullets", "advice", "coverage_note")}
        _tgt = str((report_data or {}).get("target") or "未知目标")
        prompt = (
            "你是安全顾问，请基于以下扫描执行摘要骨架，把 advice 重写为 2-4 条更具体、"
            "面向客户的人话处置建议（保留事实，不得夸大或虚构漏洞，不得新增未列出的漏洞；"
            "结合目标上下文与 Top 问题类型给修复优先级理由）。\n"
            + "目标: " + _tgt + "\n"
            + "摘要骨架(JSON): " + _json.dumps(_sk, ensure_ascii=False) + "\n"
            + '仅输出 JSON: {"advice": ["...", ...]}'
        )
        # Round84：LLM 调用加超时保护——挂起会拖死渲染段，被硬墙钟 cancel 后正式五件套缺失
        _ai_timeout_s = float(settings.report_ai_summary_timeout_s or 30.0)  # 显式属性（getattr 兜底守卫）
        raw = await asyncio.wait_for(
            client.ask(prompt, temperature=0.2, max_tokens=600, usage_site="report:exec-summary"),
            timeout=_ai_timeout_s,
        )
        if isinstance(raw, dict):
            raw = raw.get("content") or raw.get("text") or ""
        _txt = str(raw or "").strip()
        _m = re.search(r"\{.*\}", _txt, re.S)
        if not _m:
            return None
        _obj = _json.loads(_m.group(0))
        _advice = _obj.get("advice")
        if not isinstance(_advice, list):
            return None
        _clean = [str(x).strip()[:300] for x in _advice if str(x).strip()][:4]
        if not _clean:
            return None
        report_data["_exec_summary_ai_advice"] = _clean
        return _clean
    except Exception as exc:  # noqa: BLE001 - AI 增强失败不阻断报告渲染
        logger.debug(f"[ExecSummary] AI 建议增强失败（忽略）: {exc}")
        return None

def build_executive_summary(report_data):
    """Round40：客户级执行摘要（人话风险画像）。

    返回 dict：{"rating": 等级词, "headline": 一句话结论, "bullets": [...],
    "advice": [...], "coverage_note": 覆盖诚实声明}。
    纯函数、只读 report_data，不依赖渲染层；Markdown / HTML 各自消费。
    """
    vulns = normalize_vulns(report_data.get("vulnerabilities", []))
    dist = build_distribution(vulns)
    by_sev = dist["by_severity"]
    _crit = int(by_sev.get("critical", 0) or 0)
    _high = int(by_sev.get("high", 0) or 0)
    _med = int(by_sev.get("medium", 0) or 0)
    _low = int(by_sev.get("low", 0) or 0)
    total = len(vulns)
    # 风险评级（红橙黄绿四档）
    if _crit > 0:
        rating, grade = "紧急", "red"
    elif _high > 0:
        rating, grade = "高风险", "orange"
    elif _med > 0:
        rating, grade = "中风险", "yellow"
    elif _low > 0:
        rating, grade = "低风险", "green"
    else:
        rating, grade = "待定", "grey"
    # 一句话结论（诚实双态：没发现≠没问题，按覆盖证据分流）
    verified_n = len([v for v in vulns if v.get("verified") or v.get("reproduced")])
    if total > 0:
        headline = (
            f"本次扫描共发现 {total} 个安全问题"
            + (f"（其中 {verified_n} 个经技术验证复现）" if verified_n else "")
            + f"：严重 {_crit}、高危 {_high}、中危 {_med}、低危 {_low}。"
        )
    else:
        cov = _coverage_evidence(report_data)
        if cov is not None and cov.get("clean_claim_allowed"):
            headline = "本次扫描完整结束且未发现安全漏洞。"
        else:
            headline = (
                "本次扫描未发现漏洞，但覆盖面未经证实（"
                + _unproven_clean_reason(cov)
                + "）⇒ 不构成「目标无安全问题」的结论。"
            )
        rating, grade = ("低风险", "green") if total == 0 and cov is not None and cov.get("clean_claim_allowed") else ("待定", "grey")
    # 人话要点：Top 3 高危问题 + 一句影响
    _IMPACT_HINTS = {
        "sqli": "攻击者可能直接读取或篡改数据库内容",
        "sql注入": "攻击者可能直接读取或篡改数据库内容",
        "xss": "攻击者可在受害者浏览器中执行脚本、窃取会话",
        "跨站脚本": "攻击者可在受害者浏览器中执行脚本、窃取会话",
        "rce": "攻击者可能获得服务器命令执行权限",
        "命令注入": "攻击者可能获得服务器命令执行权限",
        "lfi": "攻击者可能读取服务器任意文件",
        "ssrf": "攻击者可借服务器身份探测内网",
        "文件上传": "攻击者可能上传恶意文件获得服务器控制权",
    }
    bullets = []
    _seen_types = set()
    for v in vulns:
        vt = str(v.get("type") or "").strip()
        if not vt or vt.lower() in _seen_types:
            continue
        _sev_l = str(v.get("severity") or "").strip().lower()
        if _sev_l not in ("critical", "high"):
            continue
        _seen_types.add(vt.lower())
        _impact = ""
        _vt_l = vt.lower()
        for _k, _txt in _IMPACT_HINTS.items():
            if _k in _vt_l:
                _impact = _txt
                break
        _vu = str(v.get("url") or "")
        bullets.append(f"{vt}（{_sev_l}）@ {_vu}" + (f"——{_impact}" if _impact else ""))
        if len(bullets) >= 3:
            break
    # 下一步建议
    advice = []
    if _crit or _high:
        advice.append("优先处置严重/高危项：先复核证据再修复，修复后回归验证。")
    if pending_n := len([v for v in vulns if _is_pending_review(v)]):
        advice.append(f"有 {pending_n} 条待人工复核项，建议安全工程师逐条判别。")
    if dist["ranked_targets"]:
        _t0 = dist["ranked_targets"][0]
        advice.append(f"问题最集中的资产是 {_t0['host']}（{_t0['count']} 项），建议从它开始排查。")
    if not advice:
        advice.append("本轮无高优先级动作；保持定期扫描节奏即可。")
    # Round41b：AI 增益建议（渲染前由 ai_enhance_executive_summary 写回，纯函数只读消费）
    _ai_advice = (report_data or {}).get("_exec_summary_ai_advice")
    if isinstance(_ai_advice, list) and _ai_advice:
        advice = [str(x) for x in _ai_advice if str(x).strip()] or advice
    # Round47：加固建议（advisories）披露——separate_advisories 把「缺安全头/版本
    # 泄露」等配置类 finding 分进 advisory 桶后，摘要只数 vulnerabilities，
    # 客户看不到这批建议被单独记账了（信息丢失）。追加一条 advice + 返回计数，
    # 无 advisory 时零字节变化。
    _adv_n = int((report_data or {}).get("advisory_count") or 0)
    if _adv_n:
        advice.append(f"另有 {_adv_n} 条加固建议（缺安全头、版本泄露等配置类问题）已单独记账，见报告「加固建议」分区。")
    # 覆盖诚实声明（单点收口措辞；账本缺失/不可信同样提示）
    cov_note = ""
    cov = _coverage_evidence(report_data)
    if cov is None or not cov.get("clean_claim_allowed"):
        cov_note = "⚠️ 覆盖声明：" + _unproven_clean_reason(cov)
    return {"rating": rating, "grade": grade, "headline": headline,
            "bullets": bullets, "advice": advice, "coverage_note": cov_note,
            "advisories_count": _adv_n}


def enrich_report(report_data):
    """SP17.4：为报告 dict 注入 distribution 与逐条 remediation_tier。

    仅新增额外字段（report_data["distribution"]、finding["remediation_tier"]），
    不改写任何既有键；幂等可重复调用。返回原 report_data（便于链式/单测）。
    B1：同时就地补写 finding schema v1 附加键（apply_schema_inplace，纯新增，
    非 dict 条目跳过，保证坏 finding 不阻断报告链路）。
    """
    # —— 攻击链候选聚合（R8 接线 / R10 前置）：必须在 separate_advisories 之前跑——
    # advisory 桶的 finding 仍可能充当链的一环（R10 E2E 实测：cred_to_admin_panel
    # 的敏感目录环全被分离进 advisory 桶 ⇒ 后置聚合丢整条链）。报告级关联看全量证据。
    # 聚合层 fail-closed（异常 ⇒ []）+ 零命中不写键 ⇒ 无链报告字节不变。
    # 扫描时（scan_runner 落盘前）的聚合结果为权威：render 侧只在键缺失时补算
    # （R10 E2E 实测：suppress_findings 后的 findings 重聚合会丢掉涉及已抑制
    #  finding 的链 ⇒ 尊重扫描时账本，渲染侧只补空缺，不覆盖）。
    if not report_data.get("attack_chain_candidates"):
        try:
            from vulnclaw.core.chain_orchestrator import aggregate_chains
            _chains = aggregate_chains(report_data)
            if _chains:
                report_data["attack_chain_candidates"] = _chains
        except Exception as _chain_exc:  # noqa: BLE001 - 链聚合故障不得阻断报告链路
            logger.warning("attack chain aggregation failed (chain candidates omitted): %s", _chain_exc)
    # —— 重验证计划挂载（R13）：chain_verifier 第一砖——把 static_only 候选翻译成
    # 机器可读的重验证清单（不改写 verdict，static_only 永不升级）。
    try:
        from vulnclaw.core.chain_verifier_plan import attach_verify_plans
        attach_verify_plans(report_data)
    except Exception as _vp_exc:  # noqa: BLE001 - 计划挂载失败不影响报告链路
        logger.warning("verify plan attach failed (ignored): %s", _vp_exc)
    separate_advisories(report_data)
    vulns = normalize_vulns(report_data.get("vulnerabilities") or [])
    report_data["distribution"] = build_distribution(vulns)
    for f in vulns:
        if not isinstance(f, dict):
            continue
        f["remediation_tier"] = suggest_remediation(
            str(f.get("severity") or "").lower(), f.get("remediation")
        )
        apply_schema_inplace(f)
    # and unenriched data leads to a broken path (this is why CSV/PDF/baseline need separate fixes).
    report_data["vulnerabilities"] = vulns
    # Historical incidents with zero call points), so any new capability must have a consumer.
    report_data["dual_ledger"] = _dual_ledger(report_data)
    report_data["scan_version_diff"] = _scan_diff_vs_baseline(
        report_data, _baseline_report_path())
    # Note: what is written into report_data is the **ledger**, the rendering layer decides whether to print statements based on this.
    report_data["scope_ledger"] = build_scope_exemption_ledger(report_data)
    # Prior individual entries ⇒ Real risk is a single finding marked 'verified' in the same report
    report_data["evidence_scale_ledger"] = build_evidence_scale_ledger(report_data)
    report_data["profile_scope"] = build_profile_scope_ledger(report_data)
    return report_data


def build_evidence_scale_ledger(report_data):
    """两套口径的一致性账（只读，不改写任何 finding）。

    返回::

        {"checked": int, "violations": [...], "by_code": {...},
         "note": str}

    **不改写 status**：`disproven` 在 `finding_schema` 里没有自动否证态，
    应由人工治理流程处理（见 core/evidence_scale.py 三条纪律）。
    本账本的职责只是"让矛盾可见"，不是"自动改判"。
    """
    try:
        from vulnclaw.core.evidence_scale import check_consistency, describe

        vulns = report_data.get("vulnerabilities") or []
        violations = []
        by_code = {}
        for i, f in enumerate(vulns):
            try:
                for v in check_consistency(f):
                    item = {"index": i,
                            "url": str((f or {}).get("url") or "")[:200],
                            "type": str((f or {}).get("type") or "")[:80],
                            **v}
                    violations.append(item)
                    by_code[v["code"]] = by_code.get(v["code"], 0) + 1
            except Exception:  # noqa: BLE001 - Single bad data does not interrupt ledger
                continue
        return {
            "checked": len(vulns),
            "violations": violations,
            "violations_count": len(violations),
            "by_code": by_code,
            "schema": describe(),
            "note": ("两套口径互补：finding_schema 答「检测到哪一级」，"
                     "chain_proof 答「命题是否被证明」。"
                     "本账本只让矛盾可见，不改写 status（disproven 需人工治理）。"),
        }
    except Exception as exc:  # noqa: BLE001 - Account failure never blocks report output
        logger.debug(f"[EvidenceScale] 一致性账构建失败（不影响报告）: {exc}")
        return {"checked": 0, "violations": [], "violations_count": 0,
                "by_code": {}, "note": "一致性账构建失败（不影响报告）"}


def _baseline_report_path() -> str:
    try:
        # Project guardian (test_core_imports::TestNoNewGetattrSettingsFallback) prohibited
        from vulnclaw.core.settings import settings as _st
        return str(_st.scan_diff_baseline or "").strip()
    except Exception:  # noqa: BLE001 - Unavailable configuration leads to no baseline (explicitly stated, not silent)
        return ""

def _pending_md_verdict(v: Dict) -> str:
    """P0-2：待复核条目的判词展示——AI 裁决优先，AI 缺席时显示引擎置信度并标注来源。

    ai_verdict 是 AI 独占字段（引擎不再写），不能拿 engine_confidence 冒充。
    """
    _av = str(v.get("ai_verdict", "") or "").strip()
    if _av:
        return _av
    _ec = str(v.get("engine_confidence", "") or "").strip()
    if _ec:
        return f"{_ec}（引擎置信度，AI 未表态）"
    return str(v.get("confidence", ""))


def _is_pending_review(vuln: Dict) -> bool:
    """判定 finding 是否处于“待人工复核”状态（验证层未能 AI 确认但保留）。

    2026-11-05（实测漏判 11/12）：原实现**只扫文本**，不读 `verdict` 字段。
    而终稿门（`phases_verify.py:3370`）与 OOB 无回调（`orchestrator.py:1761`）
    写入「待复核」用的是**结构化字段** `verdict="pending_review"`，`ai_verdict`
    往往为空 ⇒ 文本判据只能看到那几条恰好写了中文描述的。

    实测同一份报告（testasp 2026-11-05 02:23）：按文本命中 **1 条**，按 `verdict`
    字段命中 **12 条** ⇒ HTML「待人工复核」卡片显示 1、实际 12；Markdown 分组
    （同一判据）同样漏 11 条 —— 而这 11 条**全都在** `pending_review` 台账里
    （按 type 匹配 12/12 全覆盖）。文案说「待人工复核」而页面只列 1 条，比不列更糟。

    两路判据取**并集**：结构化字段优先（权威），文本描述兜底（兼容未写 verdict
    的老报告与外部导入数据）。这是「新增结构化来源」而非「换掉旧判据」，
    所以既有行为不会丢失。
    """
    if str(vuln.get("verdict") or "").strip() == "pending_review":
        return True
    text = " ".join(str(vuln.get(k, "")) for k in
                    ("ai_verdict", "confidence", "verification_method"))
    return any(k in text for k in ("待人工复核", "待复核", "已跳过验证", "预算已满"))




# ============================================================
#
# ① "How many tasks**didn't run** this round" (cancelled / timed out / blocked by policy);
#
# ============================================================

_SCHEDULE_EVENT_KINDS = {
    "enqueued": "enqueued",
    "dispatched": "dispatched",
    "started": "started",
    "finished": "finished",
    "failed": "failed",
    "skipped": "skipped",
    "dropped": "dropped",
}

#: Categorize the detailed reasons for 'didn't run'.
#:   cancelled / deadline_exhausted / d2_out_of_scope / ai_engine_blacklist /
_SCHEDULE_NOT_EXECUTED_TAGS = {
    "cancelled": "cancelled",
    "task_cancelled": "cancelled",
    "task_timeout": "timeout",
    "timeout": "timeout",
    "deadline_exhausted": "deadline_exhausted",
    "d2_out_of_scope": "out_of_scope",
    "ai_engine_blacklist": "engine_blacklist",
    # 2026-11-22 会话过期看门狗：host 判过期后被跳过的任务（报告可统计"N 个参数未测"）
    "session_expired": "session_expired",
    # 2026-12-06 WAF 哨兵：host 降级后非 P0 引擎本轮延后（报告统计"WAF 压制下的覆盖盲区"）
    "waf_deferred": "waf_deferred",
    "sp27_excluded": "excluded",
    "unknown_task_type": "unknown_task_type",
}


def _read_task_ledger_events(ledger_path=None, since_ts=None):
    """读任务账本 JSONL 事件（只读；坏行跳过，绝不抛异常）。

    路径**不硬编码**：优先用调用方入参，其次用 core/task_ledger.ledger_path()
    （它已支持 VULNCLAW_LEDGER_DIR 隔离，测试正是靠它做隔离）。
    """
    path = ledger_path
    if not path:
        try:
            from vulnclaw.core.task_ledger import ledger_path as _lp
            path = _lp()
        except Exception:  # noqa: BLE001 - Ledger module unavailable leads to no ledger data
            path = ""
    if not path or not os.path.exists(path):
        # Round45: 主文件可能已被轮转（本轮早期事件在分片里）——退而扫目录分片
        _shards = _ledger_shard_files(path)
        if not _shards:
            return []
        out = []
        for _sp in _shards:
            out.extend(_read_ledger_file_events(_sp, since_ts))
        return out
    # Round45: 主文件存在也检查同目录分片（轮转后本轮事件可能横跨主文件+分片）
    _shards = _ledger_shard_files(path)
    out = []
    for _sp in _shards:
        out.extend(_read_ledger_file_events(_sp, since_ts))
    return out


def _ledger_shard_files(main_path):
    """Round45: 收集账本主文件+已轮转分片（task_events*.jsonl，按文件名时间戳升序）。
    主文件不存在时只返回分片；目录扫描失败回退 [main_path] 单文件语义。
    """
    try:
        import glob as _glob
        if not main_path:
            return []
        d = os.path.dirname(main_path) or "."
        pat = os.path.join(d, "task_events*.jsonl")
        files = []
        for f in _glob.glob(pat):
            base = os.path.basename(f)
            if base == "task_events.jsonl":
                files.append(f)
                continue
            # 只收机械轮转分片 task_events.<纯数字>.jsonl——人工归档分片
            # (historical/testdata/pre_fix/r32 等命名) 语义上是历史快照，
            # 不属于任何一轮的连续账，混读会把数月前的事件算进本轮窗口。
            stem = base[len("task_events."):-len(".jsonl")]
            if stem.isdigit():
                files.append(f)
        files.sort()
        return files
    except Exception:  # noqa: BLE001
        return [main_path] if main_path and os.path.exists(main_path) else []


def _read_ledger_file_events(path, since_ts=None):
    """Round45: 单文件流式读取账本事件（原 _read_task_ledger_events 读体抽出）。"""
    out = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:  # noqa: BLE001 - Bad line skipped (append-only file may be truncated)
                    continue
                if not isinstance(row, dict):
                    continue
                if since_ts is not None:
                    try:
                        if float(row.get("ts") or 0.0) < float(since_ts):
                            continue
                    except (TypeError, ValueError):
                        pass
                out.append(row)
    except Exception as exc:  # noqa: BLE001 - Read-only path exception leads to empty set
        logger.debug(f"[P2-2] 任务账本读取失败（按无账本处理）: {exc}")
        return []
    return out


def build_schedule_budget_ledger(report_data=None, ledger_path=None, since_ts=None):
    """**调度预算账**：本轮跑了多久、预算烧在哪、哪些任务没跑成。

    数据源：**任务账本** task_events.jsonl（core/task_ledger.py）+ 报告里的
    阶段耗时（phase_timings / elapsed_seconds / phase_timeouts）。

    口径边界（**本账只回答"调度"**）：
      · 阶段耗时与超时阶段（schedule_phase_seconds / schedule_phases_timed_out）
      · 任务去向计数（schedule_task_outcomes）：enqueued/started/finished/…
      · 没跑成的任务归因（schedule_not_executed）：cancelled/timeout/…

    ⚠️ 本账**不含**任何"测到了什么"的量（端点数/finding 数）——
    那是覆盖证据账的事。两账混在一起正是本项要消灭的缺陷。
    """
    rd = report_data if isinstance(report_data, dict) else {}
    events = _read_task_ledger_events(ledger_path=ledger_path, since_ts=since_ts)

    outcomes = {}
    not_executed = {}
    task_ids = set()
    engines = set()
    for ev in events:
        ev_name = str(ev.get("event") or "")
        kind = _SCHEDULE_EVENT_KINDS.get(ev_name)
        if kind:
            outcomes[kind] = outcomes.get(kind, 0) + 1
        tid = ev.get("task_id")
        if tid:
            task_ids.add(str(tid))
        eng = str(ev.get("engine") or "")
        if eng:
            engines.add(eng)
        if ev_name in ("skipped", "dropped", "failed"):
            detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
            reason = str(detail.get("reason") or "").strip()
            kind_tag = str(detail.get("kind") or "").strip()
            tag = (_SCHEDULE_NOT_EXECUTED_TAGS.get(reason)
                   or _SCHEDULE_NOT_EXECUTED_TAGS.get(kind_tag))
            if tag:
                not_executed[tag] = not_executed.get(tag, 0) + 1

    phase_seconds = {}
    raw_phases = rd.get("phase_timings")
    if isinstance(raw_phases, dict):
        for name, val in raw_phases.items():
            try:
                phase_seconds[str(name)] = round(float(val), 3)
            except (TypeError, ValueError):
                continue
    try:
        elapsed = round(float(rd.get("elapsed_seconds") or 0.0), 3)
    except (TypeError, ValueError):
        elapsed = 0.0
    timed_out = [str(x) for x in (rd.get("phase_timeouts") or [])]

    budget_limits = {}
    try:
        from vulnclaw.core.settings import settings as _st
        for key in ("phase_timeout_scan_s", "recon_budget_floor_s"):
            val = getattr(_st, key, None)
            if isinstance(val, (int, float)) and val > 0:
                budget_limits[key] = round(float(val), 3)
    except Exception:  # noqa: BLE001 - Unavailable configuration leads to no upper limit reported
        pass

    budget_usage = {}
    limit = budget_limits.get("phase_timeout_scan_s")
    for phase, spent in phase_seconds.items():
        if limit:
            budget_usage[phase] = {
                "schedule_phase_limit_s": limit,
                "schedule_phase_spent_s": spent,
                "schedule_phase_utilization": round(spent / limit, 4) if limit else None,
            }

    return {
        "schedule_ledger_source": "task_ledger",
        "schedule_ledger_available": bool(events),
        "schedule_event_count": len(events),
        "schedule_task_count": len(task_ids),
        "schedule_task_outcomes": {
            "schedule_enqueued": outcomes.get("enqueued", 0),
            "schedule_dispatched": outcomes.get("dispatched", 0),
            "schedule_started": outcomes.get("started", 0),
            "schedule_finished": outcomes.get("finished", 0),
            "schedule_failed": outcomes.get("failed", 0),
            "schedule_skipped": outcomes.get("skipped", 0),
            "schedule_dropped": outcomes.get("dropped", 0),
        },
        "schedule_not_executed": {
            "schedule_cancelled": not_executed.get("cancelled", 0),
            "schedule_timeout": not_executed.get("timeout", 0),
            "schedule_deadline_exhausted": not_executed.get("deadline_exhausted", 0),
            # 2026-11-22 会话过期：单列一项——它不是"预算耗尽"也不是"取消"，
            # 而是"登录态失效导致这些参数根本没测"，混进 skipped_other 会让人误读为已覆盖。
            "schedule_session_expired": not_executed.get("session_expired", 0),
            # 2026-12-06 WAF 哨兵延后：与 session_expired 同理单列——是"WAF 拦截导致没测"，
            # 不是预算取消；且不计入 skipped_other，避免覆盖数被误读。
            "schedule_waf_deferred": not_executed.get("waf_deferred", 0),
            "schedule_skipped_other": sum(
                n for tag, n in not_executed.items()
                if tag not in ("cancelled", "timeout", "deadline_exhausted", "session_expired", "waf_deferred")
            ),
        },
        "schedule_phase_seconds": phase_seconds,
        "schedule_phases_timed_out": timed_out,
        "schedule_total_elapsed_s": elapsed,
        "schedule_budget_limits_s": budget_limits,
        "schedule_budget_usage": budget_usage,
        "schedule_engines": sorted(engines),
    }


def _coverage_snapshot_safe() -> Optional[Dict]:
    """取本进程覆盖账本快照（只读；账本从未创建 ⇒ None ⇒ "无覆盖证据"）。"""
    try:
        from vulnclaw.core import coverage as _cov
        if getattr(_cov, "_LEDGER", None) is None:
            return None
        return _cov.get_coverage_ledger().snapshot()
    except Exception as exc:  # noqa: BLE001 - Unavailable coverage ledger leads to no coverage evidence
        logger.debug(f"[P2-2] 覆盖账本快照不可用（按无证据处理）: {exc}")
        return None


def build_coverage_evidence_ledger(report_data=None, coverage_snapshot=None):
    """**覆盖证据账**：本轮实际触达了什么、产出了多少 finding。

    数据源：覆盖账本 core/coverage.py（引擎×资产）+ 报告自身的端点池/findings。

    口径边界（**本账只回答"覆盖"**）：
      · 触达资产与引擎（evidence_assets / evidence_engines_ran）
      · 覆盖缺口（evidence_gaps：failed/blocked/never_ran）
      · 端点与**参数**触达（evidence_endpoints_touched / evidence_params_touched）
      · finding **去重前后**计数（evidence_findings_raw / evidence_findings_deduped）

    ⚠️ 本账**不含**任何耗时/预算字段——那是调度预算账的事。
    """
    rd = report_data if isinstance(report_data, dict) else {}
    snap = coverage_snapshot if isinstance(coverage_snapshot, dict) else _coverage_snapshot_safe()

    assets = []
    engines_ran = []
    gaps = []
    if snap:
        asset_set = set()
        engine_set = set()
        for r in (snap.get("rows") or []):
            if not isinstance(r, dict):
                continue
            a = str(r.get("asset") or "")
            if a:
                asset_set.add(a)
            e = str(r.get("engine") or "")
            if e:
                engine_set.add(e)
        assets = sorted(asset_set)
        engines_ran = sorted(engine_set)
        gaps = [g for g in (snap.get("gaps") or []) if isinstance(g, dict)]

    endpoint_urls = set()
    param_names = set()
    raw_endpoints = rd.get("crawled_endpoints")
    if isinstance(raw_endpoints, (list, tuple, set)):
        for item in raw_endpoints:
            if isinstance(item, dict):
                u = str(item.get("url") or "")
                if u:
                    endpoint_urls.add(u)
                for p in (item.get("params") or []):
                    if p:
                        param_names.add(str(p))
            elif isinstance(item, str) and item:
                endpoint_urls.add(item)
    raw_js = rd.get("js_endpoints")
    if isinstance(raw_js, (list, tuple, set)):
        for item in raw_js:
            if isinstance(item, str) and item:
                endpoint_urls.add(item)

    raw_findings = rd.get("vulnerabilities") or []
    raw_count = len([v for v in raw_findings if isinstance(v, dict)])
    deduped = normalize_vulns(raw_findings)
    dedup_count = len([v for v in deduped if isinstance(v, dict)])

    return {
        "coverage_ledger_source": "coverage_ledger",
        "evidence_coverage_available": bool(snap),
        "evidence_assets": assets,
        "evidence_asset_count": len(assets),
        "evidence_engines_ran": engines_ran,
        "evidence_engine_count": len(engines_ran),
        "evidence_gaps": gaps,
        "evidence_gap_count": len(gaps),
        "evidence_endpoints_touched": len(endpoint_urls),
        "evidence_params_touched": len(param_names),
        "evidence_findings_raw": raw_count,
        "evidence_findings_deduped": dedup_count,
        "evidence_findings_merged": max(0, raw_count - dedup_count),
    }


def build_profile_scope_ledger(report_data=None) -> Dict[str, Any]:
    """**profile 覆盖账**：本次扫描用的是哪个预算档，**明确跑了/没跑哪些引擎**。

    为什么必须单独立一段（2026-10-28 靶场实测）：
    `engine_inventory.enabled` 的语义是「已加载可用的引擎总数」（96），
    而 profile 会把引擎集**收窄**：
      · `low-noise` → 8 个   · `oob` → 4 个   · `api` → 12 个   · `fast` → 20 个
    实测后果：用 `oob` profile 扫本地靶场，检出率 32.4%（vs `fast` 的 63.4%），
    漏掉的正是 `/cors` `/redirect` `/cmdi` `/ldap` `/dom-xss` 与全套依赖审计。
    报告里**没有任何一处**说明"这些是因为没扫，而不是没漏洞" ⇒
    读者必然把"没扫"误读成"没发现" —— 这是比误报更危险的静默失真。

    本账本与 `scope_ledger` / `dual_ledger` 同一治理纪律：**真的写进 report_data**。
    """
    out: Dict[str, Any] = {
        "profile": "", "engines_selected": 0, "engines_total": 0,
        "gated": False, "selected_names": [], "not_selected_count": 0,
        "not_selected_sample": [], "note": "",
    }
    try:
        prof_name = str((report_data or {}).get("scan_profile") or "")
        out["profile"] = prof_name
        inv = (report_data or {}).get("engine_inventory") or {}
        total = int(inv.get("enabled") or 0)
        out["engines_total"] = total

        if not prof_name:
            out["note"] = ("未指定 profile ⇒ 全部引擎可用；"
                           "若报告缺某类发现，不能据此外推『无该类漏洞』")
            return out
        try:
            from vulnclaw.core.scan_profiles import PROFILES

            pr = PROFILES.get(prof_name)
        except Exception:  # noqa: BLE001 - profile not registered treated as unknown, coverage written as unknown
            pr = None
        if pr is None:
            out["note"] = "profile %r 未登记 ⇒ 覆盖面未知" % prof_name
            return out
        sel = tuple(str(e) for e in (pr.engines or ()))
        if not sel:
            out["note"] = "profile %r 未收窄引擎集 ⇒ 全部引擎可用" % prof_name
            return out
        names = [str(n) for n in (inv.get("names") or [])]
        not_sel = sorted(set(names) - set(sel)) if names else []
        out.update({
            "engines_selected": len(sel),
            "gated": True,
            "selected_names": sorted(sel),
            "not_selected_count": len(not_sel),
            "not_selected_sample": not_sel[:20],
            "note": ("⚠️ 本报告只用了 profile=%s 的 %d 个引擎（共 %d 个可用）。"
                     "**未选中的 %d 个引擎完全没有执行** ⇒ 本报告缺少其对应类别的"
                     "发现时，应读作『未检测』，**不是**『无该类漏洞』。"
                     % (prof_name, len(sel), total, len(not_sel))),
        })
        return out
    except Exception as exc:  # noqa: BLE001 - Account failure never blocks report output
        logger.debug(f"[ProfileScope] 覆盖账构建失败（不影响报告）: {exc}")
        out["note"] = "覆盖账构建失败（不影响报告）"
        return out


def build_scope_exemption_ledger(report_data=None) -> Dict[str, Any]:
    """**回环豁免账**：本轮有多少目标靠"回环地址豁免"绕过了 allowed_scope。

    为什么必须单独立一段（P3-2，GEN:276-284）：
    `http_client.url_in_scope()` 对 127.0.0.0/8 / ::1 / localhost 一律放行（这是**对的** ——
    回环不可能是第三方资产，拦它只会把本地靶场链路整个废掉）。但豁免一旦无声，
    报告读者会把"在本机靶场上 72 个端点报出 N 个洞"读成"公网目标命中率 N/72"。
    实测病灶（core/http_client.py:113-123 注释里的原始记录）：`.env` 配
    ALLOWED_SCOPE=signup.ticketmaster.com 时 eval_prf 的 72 个真值端点里有 69 个
    探测失败、端点记 ERR，Recall 直接变成假指标。豁免必须**显式标注**而不是静默。

    口径纪律：
      · 只统计**真的发生了豁免**的目标：即"回环 host" 且 "**不在** allowed_scope 白名单里"。
        本来就被 allowed_scope 显式覆盖的回环目标（如把 127.0.0.1 写进白名单）不算豁免
        —— 那是白名单命中，不是豁免，混在一起会把数字吹大。
      · 未配置 allowed_scope 时 `url_in_scope` 对一切放行，此时**不存在"豁免"概念**
        （没有边界就无所谓越界）⇒ exempted=False、reason 说明清楚，绝不硬凑数字。
      · 数据源是报告里真实存在的目标（target / alive_assets / crawled_endpoints /
        js_endpoints / findings.url），缺哪个就少算哪个，**不推断、不补数**。
    """
    rd = report_data if isinstance(report_data, dict) else {}

    def _norm(u: str) -> str:
        return str(u or "").strip()

    # Target pool: Retain duplicates in the order of appearance for easy naming
    urls: List[str] = []
    seen = set()

    def _add(u) -> None:
        s = _norm(u)
        if not s:
            return
        if "://" not in s:
            s = ensure_scheme(s)
        if s in seen:
            return
        seen.add(s)
        urls.append(s)

    _add(rd.get("target"))
    for key in ("alive_assets", "subdomains"):
        raw = rd.get(key)
        if isinstance(raw, (list, tuple, set)):
            for item in raw:
                if isinstance(item, dict):
                    _add(item.get("url") or item.get("host") or item.get("asset"))
                else:
                    _add(item)
    for key in ("crawled_endpoints", "js_endpoints"):
        raw = rd.get(key)
        if isinstance(raw, (list, tuple, set)):
            for item in raw:
                if isinstance(item, dict):
                    _add(item.get("url"))
                else:
                    _add(item)
    for f in (rd.get("vulnerabilities") or []):
        if isinstance(f, dict):
            _add(f.get("url"))

    # Read allowed_scope: Explicit attributes (project guardian prohibits getattr(settings, "<name>", ...) as a fallback)
    scope_entries: List[str] = []
    scope_configured = False
    try:
        from vulnclaw.core.http_client import parse_scope
        scope_entries = parse_scope()
        scope_configured = bool(scope_entries)
    except Exception:  # noqa: BLE001 - Unavailable configuration treated as 'not configured' (no inference)
        scope_entries = []
        scope_configured = False

    loopback_urls: List[str] = []
    exempted_urls: List[str] = []
    if scope_configured:
        try:
            from vulnclaw.core.http_client import _is_loopback_host, url_in_scope
            from urllib.parse import urlparse as _up
        except Exception:  # noqa: BLE001
            _is_loopback_host = None  # type: ignore[assignment]
            url_in_scope = None  # type: ignore[assignment]
        if _is_loopback_host is not None and url_in_scope is not None:
            for u in urls:
                try:
                    host = (_up(u).hostname or "").lower()
                except Exception:  # noqa: BLE001
                    continue
                if not host or not _is_loopback_host(host):
                    continue
                loopback_urls.append(u)
                try:
                    if url_in_scope(u, scope_entries) is True and not _in_scope_by_entry(u, scope_entries):
                        exempted_urls.append(u)
                except Exception:  # noqa: BLE001
                    continue

    count = len(exempted_urls)
    return {
        "scope_ledger_source": "scope_exemption",
        "scope_exemption_count": count,
        "scope_exemption_urls": exempted_urls,
        "scope_loopback_target_count": len(loopback_urls),
        "scope_total_targets": len(urls),
        "scope_configured": scope_configured,
        "scope_entries": list(scope_entries),
        "scope_exempted": bool(count),
        "scope_exemption_note": (
            f"本次扫描有 {count} 个目标是回环地址豁免，检出率不可外推到公网"
            if count else ""
        ),
    }


def _in_scope_by_entry(url: str, scope_entries) -> bool:
    """URL 是否被 allowed_scope **条目本身**命中（不含回环豁免这条旁路）。

    用途：把"白名单命中的回环"从"回环豁免"里摘出来 —— 两者结论相同（都放行），
    但性质完全不同：前者是操作者显式声明的范围，后者是守卫的旁路。
    报告要标注的是后者，混进来就等于虚报豁免数量。
    """
    try:
        import ipaddress as _ia
        from urllib.parse import urlparse
        host = (urlparse(url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return False
    if not host:
        return False
    for entry in (scope_entries or []):
        if not entry:
            continue
        if "/" in entry:
            try:
                return _ia.ip_address(host) in _ia.ip_network(entry, strict=False)
            except ValueError:
                continue
        base = entry[2:] if entry.startswith("*.") else entry
        if host == base or host.endswith("." + base):
            return True
    return False


def _render_scope_exemption_note(report_data) -> str:
    '''P3-2 回环豁免声明块：**有豁免才出现**，没有就完全不出声。

    为什么必须"没豁免就不出现"：这条声明是**风险提示**，不是固定样板。
    每份报告都印一句"检出率不可外推"，读者会当成套话直接略过；
    只在真的测过回环目标时出现，它才有信息量。
    '''
    import html as html_escape

    sl = (report_data or {}).get("scope_ledger") or {}
    if not isinstance(sl, dict) or not sl.get("scope_exempted"):
        return ''
    n = int(sl.get("scope_exemption_count", 0) or 0)
    urls = sl.get("scope_exemption_urls") or []
    _shown = [html_escape.escape(str(u)) for u in urls[:10]]
    _more = f"（另有 {len(urls) - 10} 个未列出）" if len(urls) > 10 else ""
    return (
        '<div style="background:#fff3cd;border:1px solid #ffc107;border-radius:8px;'
        'padding:12px;margin:16px 0;">'
        '<h3 style="margin:0 0 6px;">⚠️ 扫描范围声明（P3-2）：回环地址豁免</h3>'
        f'<p style="margin:0 0 6px;"><strong>本次扫描有 {n} 个目标是回环地址豁免，'
        '检出率不可外推到公网</strong>。回环（127.0.0.0/8 / ::1 / localhost）必然是操作者'
        '本机资产，越界守卫对其放行；但本机靶场上的命中率<strong>不等于</strong>'
        '公网目标的命中率。</p>'
        f'<p style="margin:0;color:#856404;font-size:13px;">豁免目标：'
        + '、'.join(f'<code>{u}</code>' for u in _shown) + _more + '</p></div>'
    )


#: 证据质量四桶 —— (键, 中文标签)，键名必须与 phases_report._noise_breakdown 的产出一致。
_EVIDENCE_BUCKETS = (
    ("confirmed", "确认"),
    ("probe", "疑似"),
    ("info", "信息级"),
    ("other", "未分类"),
)


def _evidence_int(value):
    """把字段值安全转成非负整数；转不了返回 None（**不**拿 0 顶替缺失）。"""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float):
        return max(0, int(value))
    if isinstance(value, str):
        try:
            return max(0, int(value.strip()))
        except (TypeError, ValueError):
            return None
    return None


def _evidence_bucket_counts(report_data):
    """取 noise_breakdown 的四桶计数；字段缺失/结构不对 ⇒ None（调用方据此整块不渲染）。

    为什么不能写 report.get("noise_breakdown", {})：2026-11-19 之前生成的报告
    **没有这个键**，那样写会在页面上印出一排「0 条」，而被读者读成「已核对、干净」；
    事实是这份报告根本没统计过。缺失必须表现为**整块不出现**，不是 0。
    """
    nb = report_data.get("noise_breakdown") if isinstance(report_data, dict) else None
    if not isinstance(nb, dict) or not nb:
        return None
    counts = {}
    for key, _label in _EVIDENCE_BUCKETS:
        if key not in nb:
            continue
        n = _evidence_int(nb.get(key))
        if n is not None:
            counts[key] = n
    if not counts:
        return None          # 有 dict 但四桶没一个整数 ⇒ 不是分桶结构，别假装认识它
    return counts


def _render_evidence_quality_card(report_data) -> str:
    '''「证据质量」小卡：确认 / 疑似 / 信息级 / 未分类 四桶如实上屏。

    为什么必须有这张卡（用户实证）：客户读到「31 条漏洞」时无法区分 27 条确认与
    4 条「疑似（OOB 盲打 / 待确认 / 行为差异）」。只给总数等于让线索冒充结论，
    而报告存在的意义恰恰是把两者分开。拆开数字还不够 ——「疑似」旁边必须跟一句
    告诫，否则读者仍会把疑似当结论用。

    降级纪律：
      · noise_breakdown 缺失（老报告）⇒ 返回 ''（不出空壳卡、不出「0 条」冒充）；
      · 单个桶缺失 ⇒ 显示「—」（未知），不用 0 顶替；
      · total 缺失 ⇒ 不印合计（不自己加总冒充统计口径）。
    '''
    import html as html_escape

    counts = _evidence_bucket_counts(report_data)
    if counts is None:
        return ''
    nb = report_data.get("noise_breakdown") or {}
    total = _evidence_int(nb.get("total"))
    note = str(nb.get("note") or "").strip()
    head_title = ("口径：" + note) if note else (
        "确认=已验证/技术确认；疑似=线索；信息级=安全头/版本类；未分类=需人工判断")

    cells = []
    for key, label in _EVIDENCE_BUCKETS:
        if key in counts:
            txt = "<strong>%s %d 条</strong>" % (label, counts[key])
        else:
            txt = '<span style="color:#999;">%s —</span>' % label   # 未提供 != 0
        if key == "probe" and counts.get("probe", 0) > 0:
            txt += ('<span style="color:#856404;font-size:12px;">'
                    '（属线索，需人工复核；不要当结论）</span>')
        cells.append(txt)

    out = ['<div style="background:#f8f9fa;border:1px solid #e2e6ea;border-radius:8px;'
           'padding:12px;margin:16px 0;">',
           '<h3 style="margin:0 0 6px;" title="%s">🔍 证据质量（确认 / 疑似 / 信息级 / 未分类）'
           % html_escape.escape(head_title)]
    if total is not None:
        out.append('<span style="color:#666;font-size:13px;font-weight:normal;">'
                   ' · 合计 %d 条</span>' % total)
    out.append("</h3>")
    out.append('<p style="margin:0;font-size:14px;">%s</p>' % " / ".join(cells))

    probe_types = nb.get("probe_types")
    if counts.get("probe", 0) > 0 and isinstance(probe_types, dict) and probe_types:
        items = []
        for name, n in list(probe_types.items())[:10]:
            cnt = _evidence_int(n)
            items.append(html_escape.escape(str(name))
                         + (("(%d)" % cnt) if cnt is not None else ""))
        out.append('<p style="margin:6px 0 0;color:#856404;font-size:12px;">'
                   '疑似明细（共 %d 类，列出前 %d 类）：%s</p>'
                   % (len(probe_types), len(items), "、".join(items)))

    out.append("</div>")
    return "".join(out)


def _render_judge_provenance_card(report_data) -> str:
    """渲染「结论出处」卡：本报告有多少条结论是现成工具下的、多少条是自研判据。

    为什么必须上页面：judge_provenance 已在 JSON/SARIF 里，但读者只看 HTML。
    工具复用率如果只对机器可见，那它就是自嗨指标 —— 人看不到就不会有人追问。
    报告里没有该字段（老报告）⇒ 返回空串，不出空壳卡、不伪造 0 条。
    """
    jp = report_data.get("judge_provenance") if isinstance(report_data, dict) else None
    if not isinstance(jp, dict) or not jp.get("total"):
        return ""
    total = int(jp.get("total") or 0)
    tool_n = int(jp.get("tool") or 0)
    builtin_n = int(jp.get("builtin") or 0)
    unknown_n = int(jp.get("unknown") or 0)
    share = float(jp.get("tool_share") or 0.0) * 100.0
    by_tool = jp.get("by_tool") or {}
    from html import escape as _esc
    tool_rows = ''.join(
        f"<li>{_esc(str(k))}: <b>{int(v)}</b></li>"
        for k, v in sorted(by_tool.items(), key=lambda kv: -int(kv[1]))
    ) or "<li>（本轮无工具结论）</li>"
    return f"""
    <div class="card">
        <h2>结论出处（工具 vs 自研判据）</h2>
        <p>共 <b>{total}</b> 条结论：工具下的 <b>{tool_n}</b> 条（{share:.0f}%），
           自研判据 <b>{builtin_n}</b> 条，未标注 <b>{unknown_n}</b> 条。</p>
        <p>口径：<i>tool</i> = 现成工具的模板/规则命中（finding 带 judged_by=tool:&lt;name&gt;，可回溯模板）；
           <i>builtin</i> = 自研判据兜底；<i>unknown</i> = 历史条目或外部注入。
           统计范围是<b>过滤前</b>的结论集，故与本页漏洞条数可能不同。</p>
        <ul>{tool_rows}</ul>
    </div>""" + "\n"


def _render_queue_admission_stop(report_data) -> str:
    '''收尾窗口关闸横幅：queue_admission.closed == true 才出现的一行。

    为什么要它：队列为什么没跑完，此前在报告里只能靠猜。闸门关没关、按什么原因关、
    拒了多少 —— 这三件事必须能被人直接读到（被拒任务已计账本 dropped(queue_reject)，
    不是静默丢弃）。

    降级纪律：字段缺失（老报告）/ closed 为 false / 非真值 ⇒ 返回 ''。
    **不留空壳横幅** —— 关闸提示是「这轮被掐了」的风险信号，平时出现会变成套话。
    '''
    import html as html_escape

    qa = report_data.get("queue_admission") if isinstance(report_data, dict) else None
    if not isinstance(qa, dict) or not qa:
        return ''
    raw_closed = qa.get("closed")
    if isinstance(raw_closed, str):
        closed = raw_closed.strip().lower() in ("1", "true", "yes")
    else:
        closed = raw_closed is True or raw_closed == 1
    if not closed:
        return ''
    reason = str(qa.get("reason") or "").strip() or "未标注"
    rejected = _evidence_int(qa.get("rejected"))
    if rejected is None:
        rejected = 0

    extra = []
    if qa.get("min_priority") is not None:
        extra.append("最低准入优先级=%s" % html_escape.escape(str(qa.get("min_priority"))))
    deduped = _evidence_int(qa.get("deduped"))
    if deduped is not None:
        extra.append("本轮去重=%d" % deduped)
    tail = ('<span style="color:#666;font-size:12px;margin-left:8px;">（%s）</span>'
            % " · ".join(extra)) if extra else ''
    return ('<div style="background:#f8d7da;border-left:4px solid #dc3545;border-radius:6px;'
            'padding:10px 14px;margin:16px 0;color:#721c24;font-size:14px;">'
            '⛔ 本轮在收尾窗口停止接新活：原因=%s，拒收 %d 条（已入账本）%s</div>'
            % (html_escape.escape(reason), rejected, tail))


def _dual_ledger(report_data: Dict) -> Dict[str, Any]:
    """双账制：把**调度预算账**与**覆盖证据账**分开呈现（P2-2，2026-10-25）。

    为什么必须分开：
    调度预算账回答「这轮跑了多久、预算够不够、哪些阶段被掐」；
    覆盖证据账回答「测到了什么、哪些没测到、凭什么说干净」。
    两者混在一个「检出率」里会出现两种典型误读：
      ① 预算没花完被当成「测得少」；
      ② 阶段被掐（不是没漏洞）被当成「没漏洞」。

    口径纪律：
      · **两账的键不许重叠**（守卫：tests/test_report_dual_ledger.py）；
      · **任何一账缺失都不许推断另一账**（预算账没有账本 ⇒ 只说"没账本"，
        绝不据此说"测得少"）；
      · **禁止派生比率**：两账之间不许出现任何"把两边乘起来"的指标
        （如 findings/requests 式的"检出率"）—— 那正是让两账重新污染的入口。
    """
    rd = report_data if isinstance(report_data, dict) else {}
        # Round45 (2026-12-07): 本轮窗口口径——账本是跨轮追加的，不设 since_ts 会把历史轮次的
    # cancelled/deferred 也算进本轮账（数字随历史单调膨胀=调度账撒谎）。以报告 scan_time
    # 为锚，回退 elapsed_seconds+300s 兜底覆盖整个扫描过程；解析失败回退全量（旧报告兼容）。
    _since_ts = None
    try:
        import datetime as _dt
        _st_raw = rd.get("scan_time")
        if _st_raw:
            _st = _dt.datetime.strptime(str(_st_raw), "%Y-%m-%d %H:%M:%S").timestamp()
            _elapsed = float(rd.get("elapsed_seconds") or 0.0)
            _since_ts = max(0.0, _st - _elapsed - 300.0)
    except Exception:  # noqa: BLE001 - 窗口解析失败回退全量口径（诚实但不撒谎）
        _since_ts = None
    budget_ledger = build_schedule_budget_ledger(rd, since_ts=_since_ts)
    coverage_ledger = build_coverage_evidence_ledger(rd)
    try:
        from vulnclaw.core.coverage import get_coverage_ledger
        deg = getattr(get_coverage_ledger(), "_degraded_snapshot", None)
        if isinstance(deg, dict):
            coverage_ledger["degradation"] = deg
    except Exception:  # noqa: BLE001 - Degrade state not accessible does not provide (no inference)
        pass
    return {"budget_ledger": budget_ledger, "coverage_ledger": coverage_ledger}


def _render_dual_ledger_block(report_data) -> str:
    '''P2-2 双账渲染块：**调度预算账**与**覆盖证据账**分两张卡呈现。

    为什么必须分两张卡（而不是一张表塞两栏）：
    两账一旦挤在同一张表里，读的人会自然地把两边的数字相乘/相除
    （「扫了 300 个请求、报了 2 个洞 ⇒ 检出率 0.7%」），
    那正是本项要消灭的「检出率」式混合读数。分卡 = 物理上不给人相乘的机会。
    '''
    import html as html_escape

    dl = (report_data or {}).get('dual_ledger') or {}
    if not isinstance(dl, dict) or not dl:
        return ''
    budget = dl.get('budget_ledger') or {}
    coverage = dl.get('coverage_ledger') or {}
    if not isinstance(budget, dict) or not isinstance(coverage, dict):
        return ''

    def _cell(label, value):
        return ('<tr><td style="padding:6px 10px;border-bottom:1px solid #eee;color:#666;">'
                + html_escape.escape(str(label))
                + '</td><td style="padding:6px 10px;border-bottom:1px solid #eee;font-weight:bold;">'
                + html_escape.escape(str(value)) + '</td></tr>')

    out = ['<div style="background:#f8f9fa;border:1px solid #e2e6ea;border-radius:8px;padding:12px;margin:16px 0;">',
           '<h3 style="margin:0 0 4px;">📒 双账制（P2-2）：调度预算账 / 覆盖证据账</h3>',
           '<p style="margin:0 0 10px;color:#666;font-size:13px;">'
           '两账互不相通：左账回答「跑了多久、预算烧在哪、哪些没跑成」，'
           '右账回答「测到了什么、哪些没测到」。不提供任何跨账比率。',
           '</p>',
           '<div style="display:flex;gap:16px;flex-wrap:wrap;">']

    outcomes = budget.get('schedule_task_outcomes') or {}
    not_exec = budget.get('schedule_not_executed') or {}
    budget_rows = [
        _cell('任务账本事件数', budget.get('schedule_event_count', 0)),
        _cell('任务数（去重 task_id）', budget.get('schedule_task_count', 0)),
        _cell('入队 / 开始 / 完成', '%s / %s / %s' % (
            outcomes.get('schedule_enqueued', 0), outcomes.get('schedule_started', 0),
            outcomes.get('schedule_finished', 0))),
        _cell('失败 / 跳过 / 丢弃', '%s / %s / %s' % (
            outcomes.get('schedule_failed', 0), outcomes.get('schedule_skipped', 0),
            outcomes.get('schedule_dropped', 0))),
        _cell('被取消', not_exec.get('schedule_cancelled', 0)),
        _cell('超时', not_exec.get('schedule_timeout', 0)),
        _cell('预算耗尽未执行', not_exec.get('schedule_deadline_exhausted', 0)),
        _cell('会话过期未测（登录态失效）', not_exec.get('schedule_session_expired', 0)),
        _cell('WAF 延后未测（拦截降级）', not_exec.get('schedule_waf_deferred', 0)),
        _cell('总耗时（秒）', budget.get('schedule_total_elapsed_s', 0)),
    ]
    _ph = budget.get('schedule_phase_seconds') or {}
    for phase, spent in list(_ph.items())[:12]:
        budget_rows.append(_cell('阶段耗时 %s（秒）' % phase, spent))
    _to = budget.get('schedule_phases_timed_out') or []
    if _to:
        budget_rows.append(_cell('被掐断的阶段', '、'.join(str(x) for x in _to)))
    if not budget.get('schedule_ledger_available', False):
        budget_rows.append(_cell('任务账本', '本轮无账本数据（预算账不据此推断覆盖）'))

    coverage_rows = [
        _cell('覆盖账本可用', '是' if coverage.get('evidence_coverage_available') else '否'),
        _cell('触达资产数', coverage.get('evidence_asset_count', 0)),
        _cell('触达引擎数', coverage.get('evidence_engine_count', 0)),
        _cell('触达端点数', coverage.get('evidence_endpoints_touched', 0)),
        _cell('触达参数数', coverage.get('evidence_params_touched', 0)),
        _cell('finding（去重前 / 去重后）', '%s / %s' % (
            coverage.get('evidence_findings_raw', 0),
            coverage.get('evidence_findings_deduped', 0))),
        _cell('覆盖缺口数', coverage.get('evidence_gap_count', 0)),
    ]

    for label, rows in (('调度预算账', budget_rows), ('覆盖证据账', coverage_rows)):
        out.append('<div style="flex:1;min-width:340px;background:#fff;border:1px solid #dee2e6;border-radius:6px;padding:10px;">')
        out.append('<h4 style="margin:0 0 6px;">%s</h4>' % label)
        out.append('<table style="width:100%;border-collapse:collapse;font-size:13px;">')
        out.append(''.join(rows))
        out.append('</table></div>')

    out.append('</div></div>')
    return ''.join(out)


def _render_version_diff_block(report_data) -> str:
    '''P2-2 两版扫描差异段：新增/少了哪些端点与 finding。

    缺基线时**显式印出「无基线可比」** —— 静默跳过会让读者以为「没差异」，
    而「没基线」与「没差异」是两件完全不同的事。
    '''
    import html as html_escape

    d = (report_data or {}).get('scan_version_diff') or {}
    if not isinstance(d, dict) or not d:
        return ''

    if not d.get('available', False):
        reason = str(d.get('reason') or '未提供基线报告')
        return ('<div style="background:#fff8e1;border:1px solid #ffe082;border-radius:8px;padding:12px;margin:16px 0;">'
                '<h3 style="margin:0 0 6px;">🔀 两版扫描差异（P2-2）</h3>'
                '<p style="margin:0;color:#b26a00;"><strong>无基线可比</strong>：'
                + html_escape.escape(reason)
                + ' ⇒ 本次**无法**回答「这轮比上轮多测了什么」；'
                '这不是「没有差异」，而是「没有可比对象」。</p></div>')

    rows = ['<div style="background:#f8f9fa;border:1px solid #e2e6ea;border-radius:8px;padding:12px;margin:16px 0;">',
            '<h3 style="margin:0 0 6px;">🔀 两版扫描差异（P2-2）</h3>',
            '<table style="width:100%;border-collapse:collapse;font-size:13px;">']

    def _r(label, value):
        return ('<tr><td style="padding:5px 10px;border-bottom:1px solid #eee;color:#666;">'
                + html_escape.escape(str(label))
                + '</td><td style="padding:5px 10px;border-bottom:1px solid #eee;font-weight:bold;">'
                + html_escape.escape(str(value)) + '</td></tr>')

    rows.append(_r('新增端点', d.get('endpoints_new', 0)))
    rows.append(_r('减少端点', d.get('endpoints_lost', 0)))
    rows.append(_r('新增 finding', d.get('findings_new', 0)))
    rows.append(_r('减少 finding', d.get('findings_lost', 0)))
    if d.get('baseline_scan_time'):
        rows.append(_r('基线扫描时间', d.get('baseline_scan_time')))
    rows.append('</table>')

    for key, title in (('endpoints_new_list', '新增端点'),
                        ('endpoints_lost_list', '减少端点'),
                        ('findings_new_list', '新增 finding'),
                        ('findings_lost_list', '减少 finding')):
        items = d.get(key) or []
        if not items:
            continue
        rows.append('<h4 style="margin:8px 0 4px;">%s（%d）</h4><ul style="margin:0;padding-left:20px;">'
                    % (title, len(items)))
        for it in items[:30]:
            if isinstance(it, dict):
                label = '%s %s %s' % (it.get('type') or '', it.get('severity') or '', it.get('url') or '')
            else:
                label = str(it)
            rows.append('<li><code>%s</code></li>' % html_escape.escape(label.strip()))
        if len(items) > 30:
            rows.append('<li style="color:#666;">... 其余 %d 条见 JSON 报告</li>' % (len(items) - 30))
        rows.append('</ul>')

    rows.append('</div>')
    return ''.join(rows)



def _scan_diff_vs_baseline(report_data: Dict, baseline_path: str) -> Dict[str, Any]:
    """两版扫描差异：端点级 + finding 级（P2-2 第 3 项）。

    回答「这轮比基线多测了什么、少了什么」。**基线缺失时显式说明**，
    绝不静默跳过（静默会让读者以为「没差异」）。

    口径：
      · 端点差异同时给**清单**（endpoints_new_list / endpoints_lost_list），
        不能只给计数 —— 「多测了什么」要能**点名**。
      · finding 差异按 (url, type) 配对，清单给到 (url, type, severity)。
      · 缺基线时 available=False 且 no_baseline=True，
        报告渲染层据此**显式印出「无基线可比」**，不许静默跳过。
    """
    res: Dict[str, Any] = {
        "available": False,
        "no_baseline": False,
        "reason": "",
        "baseline_path": str(baseline_path or ""),
        "endpoints_new": 0,
        "endpoints_lost": 0,
        "findings_new": 0,
        "findings_lost": 0,
        "endpoints_new_list": [],
        "endpoints_lost_list": [],
        "findings_new_list": [],
        "findings_lost_list": [],
    }
    if not baseline_path:
        res["no_baseline"] = True
        res["reason"] = "未提供基线报告，无法比较（无基线可比）"
        return res
    if not os.path.isfile(baseline_path):
        res["no_baseline"] = True
        res["reason"] = "基线文件不存在：%s（无基线可比）" % baseline_path
        return res
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            base = json.load(f)
    except Exception as exc:  # noqa: BLE001
        res["no_baseline"] = True
        res["reason"] = "基线读取失败：%s（无基线可比）" % exc
        return res
    if not isinstance(base, dict):
        res["no_baseline"] = True
        res["reason"] = "基线内容不是报告结构，无法比较（无基线可比）"
        return res

    def _eps(d):
        out = set()
        for x in (d.get("crawled_endpoints") or []):
            try:
                out.add(str(x.get("url") if isinstance(x, dict) else x))
            except Exception:  # noqa: BLE001
                pass
        for x in (d.get("js_endpoints") or []):
            if isinstance(x, str) and x:
                out.add(x)
        return out

    def _findings(d):
        out = {}
        for x in (d.get("vulnerabilities") or []):
            if not isinstance(x, dict):
                continue
            key = (str(x.get("url") or ""), str(x.get("type") or ""))
            out[key] = x
        return out

    cur_eps, base_eps = _eps(report_data), _eps(base)
    cur_fs, base_fs = _findings(report_data), _findings(base)
    cur_ks, base_ks = set(cur_fs), set(base_fs)

    def _row(v):
        return {
            "url": str(v.get("url") or ""),
            "type": str(v.get("type") or ""),
            "severity": str(v.get("severity") or ""),
        }

    res.update({
        "available": True,
        "no_baseline": False,
        "endpoints_new": len(cur_eps - base_eps),
        "endpoints_lost": len(base_eps - cur_eps),
        "findings_new": len(cur_ks - base_ks),
        "findings_lost": len(base_ks - cur_ks),
        "endpoints_new_list": sorted(cur_eps - base_eps)[:200],
        "endpoints_lost_list": sorted(base_eps - cur_eps)[:200],
        "findings_new_list": [_row(cur_fs[k]) for k in sorted(cur_ks - base_ks)][:200],
        "findings_lost_list": [_row(base_fs[k]) for k in sorted(base_ks - cur_ks)][:200],
        "baseline_scan_time": base.get("scan_time"),
        "current_scan_time": report_data.get("scan_time"),
    })
    return res


def _coverage_evidence(report_data: Optional[Dict] = None) -> Optional[Dict]:
    """取本次进程的覆盖账本判定；**渲染路径专用，零副作用**。

    2026-10-12 新增。报告层此前有三处无条件断言（本文件 :911 / :1335 / :1488），
    它们在「没有覆盖证据」与「真查过且干净」时走**同一分支** ⇒ 把"我们没测"
    渲染成"目标没问题"。本函数是这三处共用的**唯一**证据来源。

    返回 None 的语义 = **本次进程从未记账**（账本未创建）⇒ 同样属于"没有证据"，
    调用方必须按"不可断言干净"处理，不得把 None 当作"干净"。

    为什么不在渲染里捕获异常后放行：渲染必须 fail-safe（不能因取不到证据就
    崩掉出报告），但 fail-safe 的**方向**必须是"少说肯定"而不是"默认干净"。
    """
    try:
        from vulnclaw.core.coverage import coverage_verdict, profile_engine_fullset
        _fullset = []
        if isinstance(report_data, dict):
            _fullset = profile_engine_fullset(str(report_data.get("scan_profile") or ""))
        return coverage_verdict(engine_fullset=(_fullset or None))
    except Exception as exc:  # noqa: BLE001 - Rendering path never interrupted by evidence retrieval
        logger.warning(f"[report] 覆盖账本判定不可用（报告按「未获覆盖证据」处理）: {exc}")
        return None


def _unproven_clean_reason(cov: Optional[Dict]) -> str:
    """把覆盖判定压成一句**人话原因**（单点措辞收口）。

    2026-10-12：本文件此前在 HTML / Markdown / 降级 TXT / reportlab PDF **四处**
    各自内联了一套「为什么不能断言干净」的解释，措辞互不相同；本函数是**唯一**收口。
    存在它的意义是：日后改措辞只改这一处，不会出现「某个格式忘了更新」。

    ⚠️ 2026-10-12 曾经的教训：本文件里还留过一个 `_unproven_clean_note_html()`，
    它被设计出来做统一收口、却**零调用点**（grep 全仓只有定义处）—— 正是本仓库
    头号缺陷族「声明 ≠ 接线」在修复代码自身上的复刻，由审计组员发现。
    它已连同「四处各自内联措辞」的旧写法一起删除（措辞由本函数单点收口），
    而不是留着当「看起来像有防线」的摆设。
    ⇒ 本函数必须真的被调用；任何新增的输出格式都走它。
    """
    if cov is None:
        return "本次进程未产生覆盖账本"
    if not cov.get("available"):
        return "覆盖账本为空（没有任何引擎执行记录）"
    if not cov.get("complete"):
        return "扫描被标记为未完整结束"
    return "覆盖账本存在缺口（未执行/失败/被拦下的引擎，详见 coverage.json 的 gaps 段）"


def render_pending_review_section(vulns: List[Dict], report_data: Optional[Dict] = None) -> str:
    """渲染“待人工复核”分组：把验证层保留但未 AI 确认的漏洞集中列出，便于人工判别。

    2026-10-12：空分支不再无条件断言「所有保留漏洞均已确认或已排除」。
    此前只判 `if not pending`，而 `pending` 为空有两种完全不同的来路：
      ⓐ `vulns` 非空且全部已确认/已排除 ⇒ 该断言**成立**（我们确实拿到过发现，
         并逐条处理过），保持原文；
      ⓑ `vulns` **为空** ⇒ 既可能是"扫了且干净"，也可能是"压根没跑起来"，
         原断言对后者是**虚假安全感**。此时改按覆盖证据分流。
    """
    pending = [v for v in vulns if _is_pending_review(v)]
    if not pending:
        if vulns:
            return "<p>✅ 无待人工复核项（所有保留漏洞均已确认或已排除）。</p>"
        # ⓑ No findings ⇒ Must prove 'actually ran' before saying 'no items pending review'.
        cov = _coverage_evidence(report_data)
        if cov is not None and cov.get("clean_claim_allowed"):
            return "<p>✅ 无待人工复核项（所有保留漏洞均已确认或已排除）。</p>"
        why = _unproven_clean_reason(cov)
        return (
            f"<p>⚠️ <strong>本报告没有任何发现，且无法确认覆盖完整</strong>（{why}）"
            "⇒ <strong>「无待人工复核项」在此不成立</strong>：没有发现可能源于"
            "检查未执行，而不是目标没有问题。</p>"
        )
    import html as html_escape
    parts = [f"<p>共 <strong>{len(pending)}</strong> 条待人工复核（验证层保留但 AI/技术验证未能 100% 确认，需人工判别是否真实漏洞）：</p>", "<ul>"]
    for v in pending:
        vt = html_escape.escape(str(v.get("type", "未知")))
        vu = html_escape.escape(str(v.get("url", "")))
        vp = html_escape.escape(str(v.get("parameter", "") or ""))
        _av = str(v.get("ai_verdict", "") or "").strip()
        _ec = str(v.get("engine_confidence", "") or "").strip()
        if _av:
            verdict = html_escape.escape(_av)
        elif _ec:
            verdict = html_escape.escape(f"{_ec}（引擎置信度，AI 未表态）")
        else:
            verdict = html_escape.escape(str(v.get("confidence", "")))
        ev = str(v.get("evidence", ""))
        if len(ev) > 600:
            ev = ev[:600] + "\n... [证据过长，请查看 JSON 报告]"
        ev = html_escape.escape(ev)
        parts.append(f'''
        <li style="border-left:4px solid #fd7e14; padding-left:10px; margin:8px 0;">
            <div><strong>类型:</strong> {vt} &nbsp; <strong>严重性:</strong> {html_escape.escape(str(v.get('severity', '')))}</div>
            <div><strong>URL:</strong> <a href="{vu}" target="_blank">{vu}</a></div>
            {f'<div><strong>参数:</strong> {vp}</div>' if vp else ''}
            <div><strong>复核原因:</strong> {verdict}</div>
            {f'<div><strong>缺失检查项 (missing_checks):</strong> {html_escape.escape(", ".join(str(_mc) for _mc in (v.get("missing_checks") or [])))}</div>' if v.get("missing_checks") else ''}
            <div><strong>证据:</strong>
                <pre style="background:#f8f9fa; padding:6px; border-radius:4px; overflow-x:auto; white-space:pre-wrap; word-wrap:break-word; max-height:150px; font-size:12px; margin:4px 0;">{ev}</pre>
            </div>
        </li>''')
    parts.append("</ul>")
    return "".join(parts)

def _render_funnel_line(report_data: Dict) -> str:
    """R17e: one-line funnel overview (only rendered when report carries funnel)."""
    import html as _he

    f = (report_data or {}).get("funnel")
    if not isinstance(f, dict):
        return ""

    def _n(key: str) -> int:
        try:
            return int(f.get(key) or 0)
        except Exception:  # noqa: BLE001
            return 0

    drops = [d for d in (f.get("dropped_top") or []) if isinstance(d, dict)]
    drop_txt = ", ".join(
        "%s=%s" % (_he.escape(str(d.get("reason") or "")), _he.escape(str(d.get("count"))))
        for d in drops[:5]) or "无"
    _conf_n = _n("confirmed")
    _act_n = _n("confirmed_actionable")
    _conf_txt = ("已确认 %d（可行动 %d）" % (_conf_n, _act_n)
                 if _act_n and _act_n != _conf_n else "已确认 %d" % _conf_n)
    return (
        '<div id="funnel-line" style="background:#f8f9fa;border:1px solid #e9ecef;'
        'border-radius:6px;padding:10px 14px;margin:16px 0;font-size:13px;color:#333;">'
        '<b>🧾 命中漏斗：</b>任务生成 %d ｜ 执行 %d ｜ 引擎命中 %d ｜ 进验证 %d ｜ '
        '%s ｜ 待复核 %d ｜ 丢弃Top: %s</div>'
        % (_n("tasks_generated"), _n("tasks_executed"), _n("engine_hits"),
           _n("queued_verify"), _conf_txt, _n("pending"), drop_txt)
    )


def _render_confirmed_actionable_section(report_data: Dict) -> str:
    """HCS-3: render the converged confirmed actionable list (ranked, clustered)."""
    import html as _he

    rd = report_data or {}
    rows = [r for r in (((rd.get("sections") or {}).get("confirmed")) or [])
            if isinstance(r, dict)]
    if not rows:
        return ""
    raw_n = rd.get("confirmed_raw_count")
    try:
        raw_n = int(raw_n) if raw_n is not None else len(rows)
    except Exception:  # noqa: BLE001
        raw_n = len(rows)
    rule = rd.get("actionable_rule") if isinstance(rd.get("actionable_rule"), dict) else {}
    note = (
        "排序：严重性 → 确认级别 → 硬证据 → 置信度（同分按 type/url/parameter）；"
        "同 host+类型族+参数 ≥ %s 条折叠为 1 条，cluster_members 保留全部明细。"
        % _he.escape(str(rule.get("min_cluster", 3)))
    )
    trs = []
    for it in rows[:100]:
        rank = _he.escape(str(it.get("action_rank", "")))
        sev = _he.escape(str(it.get("severity") or ""))
        typ = _he.escape(str(it.get("type") or ""))
        url = _he.escape(str(it.get("url") or ""))
        param = _he.escape(str(it.get("parameter") or ""))
        bundle = it.get("evidence_bundle") if isinstance(it.get("evidence_bundle"), dict) else {}
        sha = _he.escape(str(bundle.get("sha256") or "")[:12] or "-")
        cnt = int(it.get("cluster_count") or 1)
        if it.get("cluster_folded") and isinstance(it.get("cluster_members"), list):
            mem = "".join(
                "<li><code>%s</code></li>" % _he.escape(str(m.get("url") or ""))
                for m in it["cluster_members"][:50] if isinstance(m, dict))
            cluster_cell = "<details><summary>%d 条</summary><ul>%s</ul></details>" % (cnt, mem)
        else:
            cluster_cell = str(cnt)
        trs.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td><a href=\"%s\" target=\"_blank\">%s</a>%s</td>"
            "<td><code>%s</code></td><td>%s</td></tr>"
            % (rank, sev, typ, url, url, (" / " + param) if param else "", sha, cluster_cell))
    return (
        '<h2 id="actionable-confirmed">🎯 可行动清单（已确认 %d 条 · 原始确认 %d 条）</h2>'
        '<p style="color:#666;font-size:13px;">%s</p>'
        '<table border="1" cellpadding="6" cellspacing="0" '
        'style="border-collapse:collapse;font-size:13px">'
        '<tr><th>#</th><th>严重性</th><th>类型</th><th>URL / 参数</th>'
        '<th>证据包 sha256</th><th>聚合数</th></tr>%s</table>'
        % (len(rows), raw_n, note, "".join(trs))
    )


def _render_uncovered_section(report_data: Dict) -> str:
    """R17e: uncovered surfaces table (only rendered when rows exist)."""
    import html as _he

    rows = [r for r in (((report_data or {}).get("sections") or {}).get("uncovered") or [])
            if isinstance(r, dict)]
    if not rows:
        return ""
    trs = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            _he.escape(str(r.get("asset") or "")),
            _he.escape(str(r.get("status") if r.get("status") is not None else "")),
            _he.escape(str(r.get("reason") or "")),
        ) for r in rows[:50])
    return (
        '<h2 id="uncovered">🚧 未覆盖面（%d）</h2>'
        '<p style="color:#666;font-size:13px;">以下资产/接口本轮未覆盖成功'
        '（被拒/限流/错误/无响应）；「未测到」不等于「没问题」。</p>'
        '<table border="1" cellpadding="6" cellspacing="0" '
        'style="border-collapse:collapse;font-size:13px">'
        '<tr><th>asset</th><th>status</th><th>reason</th></tr>%s</table>' % (len(rows), trs)
    )


def render_html(enhanced_report, detail: str = 'full', max_findings: int = 50, max_evidence: int = MAX_EVIDENCE_LENGTH):
    """渲染 HTML 报告内容 - 修复：证据截断"""
    import html as html_escape

    report_view = compact_report(enhanced_report, detail=detail, max_findings=max_findings, max_evidence=max_evidence)
    enrich_report(report_view)

    target = report_view.get('target', '')
    vulns = normalize_vulns(report_view.get('vulnerabilities', []))
    vuln_count = len(vulns)
    critical = len([v for v in vulns if v.get('severity') == 'Critical'])
    high = len([v for v in vulns if v.get('severity') == 'High'])
    medium = len([v for v in vulns if v.get('severity') == 'Medium'])
    low = len([v for v in vulns if v.get('severity') == 'Low'])
    info = len([v for v in vulns if v.get('severity') == 'Info'])
    pending_review = len([v for v in vulns if _is_pending_review(v)])
    confirmed_count = len(enhanced_report.get("confirmed_vulnerabilities") or [])
    funnel_html = _render_funnel_line(enhanced_report)
    actionable_html = _render_confirmed_actionable_section(enhanced_report)
    uncovered_html = _render_uncovered_section(enhanced_report)
    # 2026-11-22: manual_review=True 独立计数（引擎降权信号，与待人工复核并排展示）
    manual_review_count = len([v for v in vulns if v.get("manual_review")])

    _alive_raw = enhanced_report.get("alive_assets")
    if _alive_raw is None:
        _alive_raw = enhanced_report.get("alive")
    if isinstance(_alive_raw, (list, tuple, set)):
        alive_count = len(_alive_raw)
    elif isinstance(_alive_raw, (int, float)):
        alive_count = int(_alive_raw)
    else:
        alive_count = 0
    # Not just unilaterally delete cards (whether to delete is a product decision, 'whether to honestly mark it as not enabled' is not).
    high_value_count = enhanced_report.get("high_value") or 0
    _hv_defined = enhanced_report.get("high_value") is not None
    high_value_display = (
        str(high_value_count) if _hv_defined
        else '<span title="本项目未定义「高价值资产」的判定口径，暂不统计">未启用</span>')

    _ep_pool = (enhanced_report.get("crawled_endpoints")
                or enhanced_report.get("js_endpoints") or [])
    endpoint_count = len(_ep_pool) if isinstance(_ep_pool, (list, tuple, set)) else int(_ep_pool or 0)

    import json
    from collections import Counter
    type_counter = Counter(str(v.get('type', '未知')) for v in vulns)
    top_types = type_counter.most_common(8)
    type_labels = [label for label, _ in top_types] or ['暂无数据']
    type_values = [count for _, count in top_types] or [0]

    vuln_items_html = []
    # Note: compact_report has been trimmed by max_findings, directly traverse the display set here, no longer hard-coded 50
    for v in vulns:
        severity = v.get('severity', 'unknown')
        sev_class = severity.lower()
        vuln_type_raw = str(v.get('type', '未知'))
        vuln_type = html_escape.escape(vuln_type_raw)
        vuln_url = html_escape.escape(str(v.get('url', '')))
        vuln_severity = html_escape.escape(str(severity))
        vuln_param = html_escape.escape(str(v.get('parameter', '') or ''))
        vuln_confidence = html_escape.escape(str(v.get('confidence', '') or ''))

        evidence_raw = v.get('evidence', '') or ''
        _ev_max = max(0, int(max_evidence))
        if len(evidence_raw) > _ev_max:
            evidence = html_escape.escape(str(evidence_raw[:_ev_max]))
            evidence += "\n... [证据过长，已截断，请查看 JSON 报告获取完整内容]"
        else:
            evidence = html_escape.escape(str(evidence_raw))

        remediation = OWASP_REMEDIATION.get("default")
        for key, entry in OWASP_REMEDIATION.items():
            if key != "default" and key.lower() in vuln_type_raw.lower():
                remediation = entry
                break
        curl_cmd = html_escape.escape(_build_curl_command(v))
        repro_steps = _build_reproduction_steps(v)
        repro_html = "".join(f"<li>{html_escape.escape(s)}</li>" for s in repro_steps)
        source_badge = _source_badge(v)
        tool_badge_html = _tool_endorsement_badge(v)
        ev_badges_html = ""
        for _flag, _label, _color in (
            ("rule_hit", "规则命中", "#856404"),
            ("response_evidence", "响应证据", "#004085"),
            ("verified", "验证成功", "#155724"),
            ("reproduced", "复现成功", "#0d5c46"),
            ("oob_success", "OOB 回调", "#383d41"),
            # 2026-11-22: manual_review=True（IDOR 等引擎降权信号）渲染为可见徽标，
            # 与「待人工复核」卡片同口径，让复核方在明细里直接看到需人工验证。
            ("manual_review", "🔍待人工验证", "#fd7e14"),
        ):
            if v.get(_flag):
                ev_badges_html += (f'<span style="display:inline-block;background:{_color};'
                                   f'color:#fff;border-radius:3px;padding:1px 6px;'
                                   f'font-size:11px;margin-right:4px;">{_label}</span>')
        poc_link_html = ""
        if v.get('poc_file'):
            _pf = html_escape.escape(str(v.get('poc_file')))
            _po = html_escape.escape(str(v.get('poc_origin', '') or ''))
            poc_link_html = (f'<p style="margin:6px 0;"><strong>PoC 产物 (C1.4):</strong> '
                             f'<a href="{_pf}" download>{_pf}</a> '
                             f'<span style="color:#666;">[{_po}]</span></p>')
        oob_html = ""
        _oob = v.get("oob_evidence")
        if isinstance(_oob, dict) and (_oob.get("ts") or _oob.get("detail")):
            oob_html = (f'<p style="margin:6px 0;"><strong>带外回调证据 (OOB):</strong> '
                        f'通道 {html_escape.escape(str(_oob.get("channel", "dns")))} · '
                        f'时间 {html_escape.escape(str(_oob.get("ts", "")))}'
                        f'{(" · token " + html_escape.escape(str(_oob.get("token", "")))) if _oob.get("token") else ""}</p>')
            if _oob.get("detail"):
                oob_html += (f'<pre style="background:#f8f9fa; padding:8px; border-radius:4px; overflow-x:auto; '
                             f'white-space:pre-wrap; word-wrap:break-word; font-size:12px; margin:4px 0;">'
                             f'{html_escape.escape(str(_oob.get("detail")))}</pre>')
            if _oob.get("curl"):
                oob_html += (f'<pre style="background:#263238; color:#cddc39; padding:8px; border-radius:4px; '
                             f'overflow-x:auto; white-space:pre-wrap; word-wrap:break-word; font-size:12px; '
                             f'margin:4px 0;">{html_escape.escape(str(_oob.get("curl")))}</pre>')

        # R17e: evidence bundle block (only for findings carrying one)
        bundle_html = ""
        _bundle = v.get("evidence_bundle")
        if isinstance(_bundle, dict) and _bundle.get("sha256"):
            _ck = _bundle.get("checks") or {}
            _ck_items = "".join(
                '<span style="display:inline-block;background:#e2e3e5;color:#333;'
                'border-radius:3px;padding:1px 6px;font-size:11px;margin-right:4px;">'
                + html_escape.escape(str(_k)) + '</span>'
                for _k in sorted(_ck.keys()))
            bundle_html = (
                '<details style="margin-top:6px;"><summary style="cursor:pointer; '
                'color:#007bff;">📦 证据包 (evidence_bundle)</summary>'
                + ('<p style="margin:4px 0;"><strong>checks:</strong> ' + _ck_items + '</p>' if _ck_items else '')
                + '<p style="margin:4px 0;"><strong>sha256:</strong> <code>'
                + html_escape.escape(str(_bundle.get("sha256"))) + '</code></p></details>')

        vuln_items_html.append(f'''
        <div class="vuln-item vuln-{sev_class}" data-severity="{sev_class}" data-type="{html_escape.escape(vuln_type_raw.lower())}">
            <strong>🔹 {vuln_type}</strong>
            <br>
            <span style="color:#666;">URL: </span><a href="{vuln_url}" target="_blank">{vuln_url}</a>
            <br>
            <span style="color:#666;">严重性: </span><strong>{vuln_severity}</strong>
            {f'<br><span style="color:#666;">参数: </span>{vuln_param}' if vuln_param else ''}
            {f'<br><span style="color:#666;">置信度: </span><strong>{vuln_confidence}</strong>' if vuln_confidence else ''}
            {source_badge}
            {tool_badge_html}
            {'<br>' + ev_badges_html if ev_badges_html else ''}
            <br>
            <span style="color:#666;">证据: </span>
            <pre style="background:#f8f9fa; padding:8px; border-radius:4px; overflow-x:auto; white-space:pre-wrap; word-wrap:break-word; max-height:300px; font-size:12px; margin:4px 0;">{evidence}</pre>
            <details style="margin-top:6px;">
                <summary style="cursor:pointer; color:#007bff;">🧪 复现步骤 / PoC</summary>
                <p style="margin:6px 0;"><strong>curl 命令:</strong></p>
                <pre style="background:#263238; color:#cddc39; padding:8px; border-radius:4px; overflow-x:auto; white-space:pre-wrap; word-wrap:break-word; font-size:12px; margin:4px 0;">{curl_cmd}</pre>
                <ol style="margin:6px 0;">{repro_html}</ol>
                {poc_link_html}
                {oob_html}
            </details>
            <details style="margin-top:6px;">
                <summary style="cursor:pointer; color:#007bff;">🛡️ 修复建议（{remediation["cwe"]} / {remediation["owasp"]}）</summary>
                <p style="margin:6px 0;">{html_escape.escape(remediation["fix"])}</p>
            </details>
            {bundle_html}
        </div>
        ''')

    vuln_section = ''.join(vuln_items_html)

    attack_paths_html, attack_graph_script = _build_attack_graph_block(enhanced_report)
    risk_html = _build_risk_block(enhanced_report)
    _hidden = (report_view.get("reporting") or {}).get("hidden_count", 0)
    if _hidden > 0:
        vuln_section += (f'<p style="color:#666; font-style:italic;">... 共 {len(vulns) + _hidden} 个漏洞，'
                         f'仅显示前 {len(vulns)} 个。请查看 JSON 报告获取完整列表。</p>')

    # Round40：客户级执行摘要（HTML 消费面）
    try:
        _exec = build_executive_summary(enhanced_report)
        _grade_color = {"red": "#dc3545", "orange": "#fd7e14", "yellow": "#ffc107",
                        "green": "#28a745", "grey": "#6c757d"}.get(_exec["grade"], "#6c757d")
        _exec_parts = []
        _exec_parts.append(
            f"<div style='background:#fff; border:1px solid #e9ecef; "
            f"border-left:6px solid {_grade_color}; border-radius:8px; "
            f"padding:14px 18px; margin:16px 0;'>"
        )
        _exec_parts.append(
            '<h2 style="margin:0 0 8px 0; font-size:20px;">🎯 执行摘要</h2>'
        )
        _exec_parts.append(
            f"<p style=\"margin:4px 0; font-size:15px;\">"
            f"<span style=\"background:{_grade_color}; color:#fff; "
            f"padding:2px 10px; border-radius:12px; font-weight:bold;\">"
            f"{html_escape.escape(_exec['rating'])}</span>&nbsp;&nbsp;"
            f"{html_escape.escape(_exec['headline'])}</p>"
        )
        if _exec["bullets"]:
            _li = "".join(
                f"<li style=\"margin:6px 0;\">{html_escape.escape(_b)}</li>"
                for _b in _exec["bullets"]
            )
            _exec_parts.append(
                f'<ul style="margin:8px 0 4px 0; padding-left:20px;">{_li}</ul>'
            )
        _adv_li = "".join(
            f"<li style=\"margin:6px 0;\">💡 {html_escape.escape(_a)}</li>"
            for _a in (_exec["advice"] or [])
        )
        _exec_parts.append(
            f'<ul style="margin:8px 0 4px 0; padding-left:20px;">{_adv_li}</ul>'
        )
        if _exec["coverage_note"]:
            _exec_parts.append(
                f"<p style=\"color:#856404; margin:8px 0 0 0;\">"
                f"{html_escape.escape(_exec['coverage_note'])}</p>"
            )
        _exec_parts.append("</div>")
        exec_summary_html = "".join(_exec_parts)
    except Exception as _exec_e:  # noqa: BLE001 - 摘要失败不阻断报告主体
        exec_summary_html = ""
        logger.debug(f"执行摘要 HTML 生成失败（忽略）: {_exec_e}")
    lifecycle_block = _render_lifecycle_block(enhanced_report)
    poc_artifacts_html = _render_poc_artifacts_section(enhanced_report)
    source_attribution_html = _render_source_attribution_section(vulns)
    _adv_html = _render_advisories_section(enhanced_report)
    dual_ledger_html = _render_dual_ledger_block(report_view)  # Round44 修复：enrich 写在 report_view（dict 拷贝），enhanced_report 原对象无 dual_ledger 键——双账卡恒空
    version_diff_html = _render_version_diff_block(report_view)  # Round44 修复：enrich 写在 report_view，原对象无键——恒空
    scope_exempt_html = _render_scope_exemption_note(report_view)  # Round44 修复：enrich 写在 report_view，原对象无键——恒空
    # 2026-11-19：noise_breakdown / queue_admission 必须出现在**人看到的** HTML 里，
    # 否则字段只对机器可见（JSON 有、页面无 ⇒ 读者仍把疑似当确认、把关闸当没发生）。
    evidence_quality_html = _render_evidence_quality_card(enhanced_report)
    queue_admission_html = _render_queue_admission_stop(enhanced_report)
    judge_provenance_html = _render_judge_provenance_card(enhanced_report)
    # —— 攻击链候选区（2026-11-24 R10）：static_only 候选的 HTML 渲染消费面。
    # 候选≠漏洞口径随行：区块标题与说明固定写明「需按 chain_verifier 验证」。
    # 报告视图经 enrich_report（R8）已带 attack_chain_candidates；compact 透传（C10 钉死）。
    _chains_for_html = report_view.get("attack_chain_candidates") or []
    if not isinstance(_chains_for_html, list):
        _chains_for_html = []
    chains_html = ""

    def _chain_verify_cell(cand: dict) -> str:
        """重验证状态格：verify_exec 在场 ⇒ staleness 记账；未执行 ⇒ 如实标注。"""
        _vexec = cand.get("verify_exec")
        if isinstance(_vexec, dict):
            _state = "🔴 stale" if cand.get("chain_evidence_stale") else "🟢 fresh"
            return (_state + "<br><small>revalidated=" + str(_vexec.get("revalidated"))
                    + " needs_review=" + str(_vexec.get("needs_review_count") or 0)
                    + " stale=" + str(_vexec.get("stale_count"))
                    + " unreachable=" + str(_vexec.get("unreachable_count")) + "</small>")
        return "<small>verify_plan 已生成，等待执行</small>"

    if _chains_for_html:
        _chain_rows = []
        for _c in _chains_for_html:
            if not isinstance(_c, dict):
                continue
            _inv_n = len(_c.get("involved_findings") or [])
            _chain_rows.append(
                "<tr>"
                + "<td>" + html_escape.escape(str(_c.get("pattern_name") or _c.get("pattern") or "")) + "</td>"
                + "<td>" + html_escape.escape(str(_c.get("chain_risk") or "")) + "</td>"
                + "<td>" + html_escape.escape(str(_c.get("evidence_strength") or "")) + "</td>"
                + "<td>" + html_escape.escape(str(_c.get("verdict") or "")) + "</td>"
                + "<td>" + html_escape.escape(", ".join(str(h) for h in (_c.get("hosts") or []))) + "</td>"
                + "<td>" + str(_inv_n) + "</td>"
                + "<td>" + _chain_verify_cell(_c) + "</td>"
                + "<td>" + html_escape.escape(str(_c.get("rationale") or "")) + "</td>"
                + "</tr>"
            )
        chains_html = (
            '<div class="review-section" id="chain-candidates">'
            '<h2>⛓️ 攻击链候选（static_only · 候选≠漏洞）</h2>'
            '<p>以下为聚合层静态线索，需按 chain_verifier 验证，不构成漏洞结论。</p>'
            '<table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;font-size:13px">'
            '<tr><th>模式</th><th>链风险</th><th>证据强度</th><th>判定</th><th>hosts</th><th>涉及</th><th>重验证</th><th>理由</th></tr>'
            + "".join(_chain_rows)
            + "</table></div>"
        )

    html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>渗透测试报告 - {html_escape.escape(target)}</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; }}
        h1 {{ color: #333; border-bottom: 2px solid #007bff; padding-bottom: 10px; }}
        .summary {{ display: flex; gap: 20px; flex-wrap: wrap; margin: 20px 0; }}
        .summary-card {{ background: #f8f9fa; padding: 15px 25px; border-radius: 8px; flex: 1; min-width: 100px; text-align: center; }}
        .summary-card .number {{ font-size: 28px; font-weight: bold; color: #007bff; }}
        .charts {{ display: flex; gap: 30px; flex-wrap: wrap; margin: 20px 0; }}
        .chart-box {{ flex: 1; min-width: 320px; background: #fff; padding: 15px; border: 1px solid #e9ecef; border-radius: 8px; }}
        .vuln-item {{ padding: 12px 15px; margin: 8px 0; border-radius: 4px; border-left: 4px solid #ffc107; background: #fff8e1; }}
        .vuln-critical {{ border-left-color: #dc3545; background: #f8d7da; }}
        .vuln-high {{ border-left-color: #dc3545; background: #f8d7da; }}
        .vuln-medium {{ border-left-color: #ffc107; background: #fff3cd; }}
        .vuln-low {{ border-left-color: #17a2b8; background: #d1ecf1; }}
        .vuln-info {{ border-left-color: #6c757d; background: #e2e3e5; }}
        .vuln-item pre {{ background: #f8f9fa; padding: 8px; border-radius: 4px; overflow-x: auto; white-space: pre-wrap; word-wrap: break-word; max-height: 300px; font-size: 12px; margin: 4px 0; border: 1px solid #e9ecef; }}
        .vuln-item a {{ color: #007bff; text-decoration: none; word-break: break-all; }}
        .vuln-item a:hover {{ text-decoration: underline; }}
        .filter-bar {{ margin: 12px 0; padding: 10px 14px; background: #f1f3f5; border-radius: 6px; }}
        .filter-bar select {{ margin: 0 8px 0 4px; padding: 4px 6px; border-radius: 4px; border: 1px solid #ced4da; }}
        .review-section {{ margin-top: 30px; }}
        .review-section ul {{ list-style-type: none; padding-left: 0; }}
        .review-section li {{ background: #f8f9fa; margin: 8px 0; padding: 12px; border-radius: 6px; }}
        .review-section details {{ margin-top: 8px; }}
        .review-section summary {{ cursor: pointer; color: #007bff; }}
        .review-section pre {{ background: #f8f9fa; padding: 8px; border-radius: 4px; overflow-x: auto; white-space: pre-wrap; word-wrap: break-word; max-height: 200px; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔎 渗透测试报告 - {html_escape.escape(target)}</h1>
        <p><strong>生成时间:</strong> {enhanced_report.get('scan_time', datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</p>

        <div class="summary">
            <div class="summary-card"><div class="number">{alive_count}</div>存活资产</div>
            <div class="summary-card"><div class="number">{endpoint_count}</div>端点池</div>
            <div class="summary-card"><div class="number" style="font-size:20px">{high_value_display}</div>高价值资产</div>
            <div class="summary-card"><div class="number">{vuln_count}</div>漏洞总数</div>
            <div class="summary-card"><div class="number" style="color:red">{critical}</div>严重</div>
            <div class="summary-card"><div class="number" style="color:red">{high}</div>高</div>
            <div class="summary-card"><div class="number" style="color:#28a745">{confirmed_count}</div>已确认</div>
            <div class="summary-card"><div class="number" style="color:orange">{medium}</div>中</div>
            <div class="summary-card"><div class="number">{low}</div>低</div>
            <div class="summary-card"><div class="number">{info}</div>信息</div>
            <div class="summary-card"><div class="number" style="color:#fd7e14">{pending_review}</div>待人工复核</div>
<div class="summary-card"><div class="number" style="color:#fd7e14">{manual_review_count}</div>待人工验证</div>
        </div>

        {exec_summary_html}

        {evidence_quality_html}
        {judge_provenance_html}
        {queue_admission_html}
        {funnel_html}
        {actionable_html}
        {chains_html}

        {lifecycle_block}
        {dual_ledger_html}
        {scope_exempt_html}
        {version_diff_html}

        <h2>📊 可视化统计</h2>
        <div class="charts">
            <div class="chart-box">
                <h3 style="text-align:center; margin-top:0;">严重性分布</h3>
                <canvas id="severityChart"></canvas>
            </div>
            <div class="chart-box">
                <h3 style="text-align:center; margin-top:0;">漏洞类型 Top {len(type_labels)}</h3>
                <canvas id="typeChart"></canvas>
            </div>
        </div>

        <h2>🕸️ 攻击图（E1）</h2>
        <div id="attackGraphBox" style="background:#fff; border:1px solid #e9ecef; border-radius:8px; padding:12px;">
            <svg id="attackGraphSvg" width="100%" height="520"></svg>
            <p id="attackGraphFallback" style="display:none; color:#fd7e14; font-style:italic;">
                交互图不可用（CDN 离线或数据为空），请参考下方 TOP 攻击路径列表。
            </p>
        </div>
        {attack_paths_html}
        {risk_html}
        {attack_graph_script}
        <h2>📋 漏洞明细</h2>
        <div class="filter-bar">
            <label>严重性筛选:
                <select id="sevFilter" onchange="applyFilter()">
                    <option value="all">全部</option>
                    <option value="critical">严重</option>
                    <option value="high">高</option>
                    <option value="medium">中</option>
                    <option value="low">低</option>
                    <option value="info">信息</option>
                </select>
            </label>
            <label>类型筛选:
                <select id="typeFilter" onchange="applyFilter()">
                    <option value="all">全部类型</option>
                    {render_type_filter_options(vulns)}
                </select>
            </label>
            <span id="filterCount" style="margin-left:12px; color:#666;"></span>
        </div>
        <div id="vulnList">{vuln_section}</div>

        {_adv_html}
        {uncovered_html}
        {poc_artifacts_html}

        {source_attribution_html}

        <h2>🟠 待人工复核漏洞</h2>
        {render_pending_review_section(vulns, enhanced_report)}

        <h2>🧑‍💻 人工审核清单</h2>
        {render_review_section(enhanced_report)}

        {render_owasp_summary(vulns)}
    </div>
    <script>
        const severityLabels = ['严重', '高', '中', '低', '信息'];
        const severityValues = [{critical}, {high}, {medium}, {low}, {info}];
        const severityColors = ['#dc3545', '#E74856', '#ffc107', '#17a2b8', '#6c757d'];
        new Chart(document.getElementById('severityChart'), {{
            type: 'bar',
            data: {{
                labels: severityLabels,
                datasets: [{{
                    label: '漏洞数量',
                    data: severityValues,
                    backgroundColor: severityColors,
                    borderRadius: 4,
                }}],
            }},
            options: {{
                responsive: true,
                plugins: {{ legend: {{ display: false }} }},
                scales: {{ y: {{ beginAtZero: true, ticks: {{ precision: 0 }} }} }},
            }},
        }});

        const typeLabels = {json.dumps(type_labels, ensure_ascii=False)};
        const typeValues = {json.dumps(type_values)};
        const typeColors = ['#4e79a7', '#f28e2b', '#e15759', '#76b7b2', '#59a14f', '#edc948', '#b07aa1', '#ff9da7'];
        new Chart(document.getElementById('typeChart'), {{
            type: 'pie',
            data: {{
                labels: typeLabels,
                datasets: [{{
                    data: typeValues,
                    backgroundColor: typeColors.slice(0, typeLabels.length),
                }}],
            }},
            options: {{
                responsive: true,
                plugins: {{ legend: {{ position: 'right' }} }},
            }},
        }});

        // P2-5: 按严重性 / 类型筛选漏洞明细
        function applyFilter() {{
            const sev = document.getElementById('sevFilter').value;
            const typ = document.getElementById('typeFilter').value;
            const items = document.querySelectorAll('.vuln-item');
            let shown = 0;
            items.forEach(function (item) {{
                const s = item.getAttribute('data-severity');
                const t = item.getAttribute('data-type');
                const okSev = sev === 'all' || s === sev;
                const okTyp = typ === 'all' || t === typ;
                item.style.display = (okSev && okTyp) ? '' : 'none';
                if (okSev && okTyp) shown++;
            }});
            document.getElementById('filterCount').textContent = '当前显示 ' + shown + ' / ' + items.length + ' 个漏洞';
        }}
        applyFilter();
    </script>
</body>
</html>
    """
    return html_content

def render_type_filter_options(vulns):
    """P2-5: 类型筛选下拉选项（按漏洞类型去重）。"""
    seen = []
    for v in vulns:
        t = str(v.get('type', '未知')).lower()
        if t and t not in seen:
            seen.append(t)
    if not seen:
        return ""
    import html as html_escape
    return "".join(
        f'<option value="{html_escape.escape(t)}">{html_escape.escape(t)}</option>'
        for t in seen
    )

def render_owasp_summary(vulns):
    """P2-5: 报告末尾 OWASP 修复建议汇总表（按漏洞类型去重）。"""
    from collections import OrderedDict
    grouped = OrderedDict()
    for v in vulns:
        t = str(v.get('type', '未知')).lower()
        entry = OWASP_REMEDIATION.get("default")
        for key, e in OWASP_REMEDIATION.items():
            if key != "default" and key in t:
                entry = e
                break
        if t and t not in grouped:
            grouped[t] = entry
    if not grouped:
        return ""
    import html as html_escape
    parts = [
        '<h2>🛡️ OWASP 修复建议映射</h2>',
        '<table style="width:100%; border-collapse:collapse; font-size:13px;">',
        '<tr style="background:#f1f3f5;"><th style="padding:8px; text-align:left;">漏洞类型</th>'
        '<th style="padding:8px; text-align:left;">CWE</th>'
        '<th style="padding:8px; text-align:left;">OWASP 2021</th>'
        '<th style="padding:8px; text-align:left;">修复要点</th></tr>',
    ]
    for t, e in grouped.items():
        parts.append(
            f'<tr>'
            f'<td style="padding:8px; border-bottom:1px solid #eee;">{html_escape.escape(t)}</td>'
            f'<td style="padding:8px; border-bottom:1px solid #eee;">{e["cwe"]}</td>'
            f'<td style="padding:8px; border-bottom:1px solid #eee;">{e["owasp"]}</td>'
            f'<td style="padding:8px; border-bottom:1px solid #eee;">{html_escape.escape(e["fix"])}</td>'
            f'</tr>'
        )
    parts.append('</table>')
    return "".join(parts)

def render_review_section(report_data):
    """渲染人工审核清单部分 - 修复：证据截断

    2026-10-12：空分支不再无条件说「无可疑线索」。
    此前 `if not manifest or not manifest.get('clues')` 把两种情况混为一谈：
      ⓐ 真查过、确实没有线索  ⓑ manifest 缺失（含 `_build_review_manifest_safe`
      异常降级为空清单，见 `phases_report.py:425-451`）⇒ 输出同一句
      "✅ 无可疑线索，无需人工审核"，对 ⓑ 是**虚假安全感**。
    现在按覆盖证据分流：只有拿到证据才允许说干净。
    """
    manifest = report_data.get('review_manifest')
    if not manifest or not manifest.get('clues'):
        cov = _coverage_evidence(report_data)
        if cov is not None and cov.get("clean_claim_allowed"):
            return "<p>✅ 无可疑线索，无需人工审核。</p>"
        # No clues but**no coverage evidence** (or evidence shows gaps) ⇒ Do not assert security.
        why = _unproven_clean_reason(cov)
        if cov is not None and cov.get("available") and cov.get("complete"):
            gaps = []
            if cov.get("never_ran"):
                gaps.append(f"未执行 {len(cov['never_ran'])} 个引擎")
            if cov.get("failed"):
                gaps.append(f"失败 {len(cov['failed'])} 个引擎")
            if cov.get("blocked"):
                gaps.append(f"被拦下 {len(cov['blocked'])} 个引擎")
            if gaps:
                why = f"{why}：{'、'.join(gaps)}"
        return (
            f"<p>⚠️ <strong>未发现可疑线索，但覆盖面未经证实</strong>（{why}）"
            "⇒ 本条<strong>不构成「无需人工审核」的结论</strong>。"
            "详见同目录 <code>coverage.json</code> 的 <code>gaps</code> 段。</p>"
        )

    clues = manifest['clues']
    priority_labels = {'high': '🔴 高', 'medium': '🟡 中', 'low': '🟢 低'}
    priority_colors = {'high': '#dc3545', 'medium': '#fd7e14', 'low': '#28a745'}

    html_parts = []
    html_parts.append(f'<h3>共 {len(clues)} 条线索</h3>')

    for priority in ['high', 'medium', 'low']:
        priority_clues = [c for c in clues if c.get('priority') == priority]
        if not priority_clues:
            continue

        label = priority_labels.get(priority, priority)
        color = priority_colors.get(priority, '#6c757d')
        html_parts.append(f'<h4>{label} 优先级（{len(priority_clues)} 条）</h4>')
        html_parts.append('<ul>')

        displayed = priority_clues[:30]
        for clue in displayed:
            clue_url = clue.get('url', '')
            clue_type = clue.get('type', '')
            clue_evidence = clue.get('evidence', '') or ''
            if len(clue_evidence) > MAX_EVIDENCE_LENGTH:
                clue_evidence = clue_evidence[:MAX_EVIDENCE_LENGTH] + "\n... [证据过长，已截断]"
            clue_suggestion = clue.get('suggestion', '') or ''

            html_parts.append(f'''
            <li style="border-left:4px solid {color}; padding-left:10px;">
                <div><strong>URL:</strong> <a href="{clue_url}" target="_blank">{clue_url}</a></div>
                <div><strong>类型:</strong> {clue_type}</div>
                <div><strong>证据:</strong>
                    <pre style="background:#f8f9fa; padding:6px; border-radius:4px; overflow-x:auto; white-space:pre-wrap; word-wrap:break-word; max-height:150px; font-size:12px; margin:4px 0;">{clue_evidence}</pre>
                </div>
                <div><strong>建议:</strong> {clue_suggestion}</div>
                {render_ai_test_guide(clue)}
            </li>
            ''')

        if len(priority_clues) > 30:
            html_parts.append(f'<p style="color:#666; font-style:italic;">... 共 {len(priority_clues)} 条线索，仅显示前 30 条，请查看 JSON 报告获取完整列表。</p>')

        html_parts.append('</ul>')

    return ''.join(html_parts)

def render_ai_test_guide(clue):
    """渲染 AI 测试指南"""
    ai = clue.get('ai_analysis')
    if not ai:
        return ""

    test_steps = ai.get('test_steps', [])
    expected = ai.get('expected_results', [])
    tools = ai.get('tools', [])
    recommendation = ai.get('recommendation', '')
    is_real = ai.get('is_real_vulnerability', '未知')
    reason = ai.get('reason', '')

    return f'''
    <details>
        <summary>🤖 AI 测试指南</summary>
        <p><strong>判断:</strong> {is_real} - {reason}</p>
        <p><strong>测试步骤:</strong></p>
        <ol>{''.join([f'<li>{step}</li>' for step in test_steps])}</ol>
        <p><strong>预期结果:</strong></p>
        <ul>{''.join([f'<li>{exp}</li>' for exp in expected])}</ul>
        <p><strong>推荐工具:</strong> {', '.join(tools) if tools else '无'}</p>
        <p><strong>建议操作:</strong> {recommendation}</p>
    </details>
    '''

def generate_markdown_report(report_data, output_path, detail: str = 'full', max_findings: int = 30, max_evidence: int = MAX_EVIDENCE_LENGTH):
    """生成 Markdown 报告"""
    lines = []
    enrich_report(report_data)
    lines.append(f"# 渗透测试报告 - {md_escape_inline(report_data.get('target', 'Unknown'))}")
    lines.append("")
    lines.append(f"**生成时间**: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"**目标**: {md_escape_inline(report_data.get('target', ''))}")
    lines.append("")
    lines.append("## 概览统计")
    lines.append("")
    lines.append(f"- **子域名总数**: {len(report_data.get('subdomains', []))}")
    _alive_md = report_data.get("alive_assets")
    if _alive_md is None:
        _alive_md = report_data.get("alive")
    _alive_n = (len(_alive_md) if isinstance(_alive_md, (list, tuple, set))
                else int(_alive_md) if isinstance(_alive_md, (int, float)) else 0)
    lines.append(f"- **存活资产**: {_alive_n}")
    _ep_md = report_data.get("crawled_endpoints") or report_data.get("js_endpoints") or []
    _ep_n = (len(_ep_md) if isinstance(_ep_md, (list, tuple, set))
             else int(_ep_md) if isinstance(_ep_md, (int, float)) else 0)
    lines.append(f"- **端点池**: {_ep_n}")
    lines.append(f"- **漏洞总数**: {len(normalize_vulns(report_data.get('vulnerabilities', [])))}")
    lines.append("")
    # One missing here and there ⇒ The customer won't see this risk alert when they get the Markdown version.
    _sl_md = report_data.get("scope_ledger") or {}
    if isinstance(_sl_md, dict) and _sl_md.get("scope_exempted"):
        _n_md = int(_sl_md.get("scope_exemption_count", 0) or 0)
        lines.append(f"> ⚠️ **扫描范围声明（P3-2）**：本次扫描有 {_n_md} 个目标是回环地址豁免，"
                     "检出率不可外推到公网。")
        _urls_md = [str(u) for u in (_sl_md.get("scope_exemption_urls") or [])[:10]]
        if _urls_md:
            lines.append(">")
            lines.append("> 豁免目标：" + "、".join(f"`{md_escape_inline(u)}`" for u in _urls_md))
        lines.append("")

    # Round40：客户级执行摘要（人话风险画像，Markdown 消费面）
    try:
        _exec = build_executive_summary(report_data)
        lines.append("## 执行摘要")
        lines.append("")
        lines.append(f"**整体评级：{_exec['rating']}**　|　{_exec['headline']}")
        lines.append("")
        if _exec["bullets"]:
            lines.append("**需要优先关注的问题**：")
            lines.append("")
            for _b in _exec["bullets"]:
                lines.append(f"- {md_escape_inline(_b)}")
            lines.append("")
        for _a in _exec["advice"]:
            lines.append(f"- 💡 {md_escape_inline(_a)}")
        if _exec["coverage_note"]:
            lines.append("")
            lines.append(f"> {md_escape_inline(_exec['coverage_note'])}")
        lines.append("")
    except Exception as _exec_e:  # noqa: BLE001 - 摘要失败不阻断报告主体
        logger.debug(f"执行摘要生成失败（忽略）: {_exec_e}")
    # —— 攻击链候选区（2026-11-24 R10）：Markdown 消费面（候选≠漏洞随行）。
    _chains_md = report_data.get("attack_chain_candidates") or []
    if isinstance(_chains_md, list) and _chains_md:
        lines.append("## 攻击链候选（static_only · 候选≠漏洞）")
        lines.append("")
        lines.append("> 以下为聚合层静态线索，需按 chain_verifier 验证，不构成漏洞结论。")
        lines.append("")
        for _c_md in _chains_md:
            if not isinstance(_c_md, dict):
                continue
            _pname_md = md_escape_inline(str(_c_md.get("pattern_name") or _c_md.get("pattern") or ""))
            _risk_md = md_escape_inline(str(_c_md.get("chain_risk") or ""))
            _verdict_md = md_escape_inline(str(_c_md.get("verdict") or ""))
            _hosts_md = md_escape_inline(", ".join(str(h) for h in (_c_md.get("hosts") or [])))
            _inv_md = len(_c_md.get("involved_findings") or [])
            lines.append("- **" + _pname_md + "**（chain_risk=" + _risk_md + "，verdict=" + _verdict_md + "）：hosts=" + _hosts_md + "；involved=" + str(_inv_md))
            _vexec_md = _c_md.get("verify_exec")
            if isinstance(_vexec_md, dict):
                _state_md = "🔴 stale" if _c_md.get("chain_evidence_stale") else "🟢 fresh"
                lines.append("  - 重验证：" + _state_md + "（revalidated=" + str(_vexec_md.get("revalidated"))
                             + " stale=" + str(_vexec_md.get("stale_count"))
                             + " unreachable=" + str(_vexec_md.get("unreachable_count")) + "）")
            else:
                lines.append("  - 重验证：verify_plan 已生成，等待执行")
        lines.append("")
    vulns = normalize_vulns(report_data.get("vulnerabilities", []))
    _md_limit = len(vulns) if detail == "full" else max(0, int(max_findings))
    if vulns:
        lines.append("## 漏洞明细")
        for v in vulns[:_md_limit]:
            vuln_type = v.get('type', 'Unknown')
            severity = v.get('severity', 'Low')
            url = v.get('url', '')
            evidence = v.get('evidence', '') or ''
            _ev_max = max(0, int(max_evidence))
            if len(evidence) > _ev_max:
                evidence = evidence[:_ev_max] + "\n... [证据过长，请查看 JSON 报告]"
            lines.append("")
            lines.append(f"### {md_escape_inline(vuln_type)}")
            lines.append(f"- **严重性**: {md_escape_inline(severity)}")
            lines.append(f"- **URL**: {md_escape_inline(url)}")
            _ev_flags = []
            if v.get("rule_hit"):
                _ev_flags.append("规则命中")
            if v.get("response_evidence"):
                _ev_flags.append("响应证据")
            if v.get("verified"):
                _ev_flags.append("验证成功")
            if v.get("reproduced"):
                _ev_flags.append("复现成功")
            if v.get("oob_success"):
                _ev_flags.append("OOB 回调")
            if _ev_flags:
                lines.append(f"- **证据链路**: {' | '.join(_ev_flags)}")
            # 2026-11-23: 工具背书随行（模式C字段 → Markdown 消费端）
            _judged = str(v.get("judged_by") or "").strip()
            if _judged.startswith("tool:"):
                _te_line = _judged[len("tool:"):]
                if v.get("template_id"):
                    _te_line += "（模板 " + str(v.get("template_id")) + "）"
                lines.append(f"- **工具背书**: {md_escape_inline(_te_line)}")
            lines.append("- **证据**:")
            _fence = md_fence(evidence)
            lines.append(_fence)
            lines.append(evidence)
            lines.append(_fence)
            _oob = v.get("oob_evidence")
            if isinstance(_oob, dict) and (_oob.get("ts") or _oob.get("detail")):
                lines.append("")
                lines.append("**带外回调证据 (OOB)**:")
                lines.append(f"- 通道: {md_escape_inline(_oob.get('channel', 'dns'))}")
                lines.append(f"- 时间: {md_escape_inline(_oob.get('ts', ''))}")
                if _oob.get("token"):
                    lines.append(f"- token: {md_escape_inline(_oob.get('token'))}")
                if _oob.get("detail"):
                    _detail = str(_oob.get("detail"))[:MAX_EVIDENCE_LENGTH]
                    lines.append("- detail:")
                    _dfence = md_fence(_detail)
                    lines.append(_dfence)
                    lines.append(_detail)
                    lines.append(_dfence)
            _src = str(v.get("source") or "").strip()
            if _src:
                _label, _ = _source_label(_src)
                lines.append(f"- **溯源来源**: {_label}（`{_src}`）")
            lines.append("---")
        if len(vulns) > _md_limit:
            lines.append(f"\n... 共 {len(vulns)} 个漏洞，仅显示前 {_md_limit} 个。请查看 JSON 报告获取完整列表。")
    else:
        _cov = _coverage_evidence(report_data)
        if _cov is not None and _cov.get("clean_claim_allowed"):
            lines.append("✅ 未发现安全漏洞。")
        else:
            _why = _unproven_clean_reason(_cov)
            if _cov is not None and _cov.get("available") and _cov.get("complete"):
                _parts = []
                if _cov.get("never_ran"):
                    _parts.append(f"未执行引擎 {len(_cov['never_ran'])} 个："
                                  + "、".join(_cov["never_ran"][:10])
                                  + ("…" if len(_cov["never_ran"]) > 10 else ""))
                if _cov.get("failed"):
                    _parts.append(f"失败引擎 {len(_cov['failed'])} 个："
                                  + "、".join(_cov["failed"][:10]))
                if _cov.get("blocked"):
                    _parts.append(f"被拦下引擎 {len(_cov['blocked'])} 个："
                                  + "、".join(_cov["blocked"][:10]))
                if _parts:
                    _why = f"{_why}；" + "；".join(_parts)
            lines.append(f"⚠️ **本次未发现漏洞，但覆盖面未经证实**（{_why}）。")
            lines.append("")
            lines.append("⇒ 本条**不构成「目标无安全问题」的结论**：没有发现可能源于检查"
                         "未执行，而不是目标没有问题。完整缺口清单见同目录 "
                         "`coverage.json` 的 `gaps` 段。")

    pending = [v for v in vulns if _is_pending_review(v)]
    if pending:
        lines.append("")
        lines.append(f"## 🟠 待人工复核漏洞（{len(pending)} 条）")
        lines.append("")
        lines.append("验证层保留但 AI/技术验证未能 100% 确认，需人工判别是否真实漏洞：")
        for v in pending[:30]:
            lines.append(f"- **{md_escape_inline(v.get('type', '未知'))}** @ `{md_escape_inline(v.get('url', ''))}` "
                         f"(参数: {md_escape_inline(v.get('parameter', '') or '-')}) — "
                         f"{md_escape_inline(_pending_md_verdict(v))}")

    _src_counter = {}
    for _v in vulns:
        _s = str((_v or {}).get("source") or "").strip()
        if _s:
            _src_counter[_s] = _src_counter.get(_s, 0) + 1
    if _src_counter:
        _total = sum(_src_counter.values())
        lines.append("")
        lines.append("## 溯源来源分布（S2）")
        lines.append("")
        for _s, _n in sorted(_src_counter.items(), key=lambda kv: (-kv[1], kv[0])):
            _label, _ = _source_label(_s)
            _pct = round(_n / _total * 100, 1) if _total else 0.0
            lines.append(f"- **{_label}**（`{_s}`）：{_n} 条（{_pct}%）")

    arts = report_data.get("poc_artifacts") or []
    if arts:
        lines.append("")
        lines.append(f"## 可运行 PoC 产物（C1.4，共 {len(arts)} 份）")
        lines.append("")
        lines.append("产物位于报告同目录 `poc/` 子目录，可直接 `python poc_xx.py` 运行复现：")
        lines.append("")
        for a in arts[:30]:
            lines.append(f"- `{md_escape_inline(a.get('file', ''))}` — {md_escape_inline(a.get('type', ''))} [{md_escape_inline(a.get('origin', ''))}]")

    # A8.3: Reporting rate baseline segment (only when REGRESSION_BASELINE is set)
    reg = _regression_block(report_data)
    if reg:
        lines.append(reg)
        logger.info(f"📊 [回归基线] {reg.strip().splitlines()[-1]}")

    from vulnclaw.core.utils import atomic_write_text as _awt_md  # 2026-12-08 atomic write (半截 md 会被下游 glob+mtime 误选, 同 test_output_persist_guards 口径)
    _awt_md(output_path, "\n".join(lines))

    logger.info(f"📄 Markdown 报告已保存至 {output_path}")

# ============================================================
# B5: High-risk cross-platform executable PoC script (not dependent on curl, uses built-in python libraries)
# ============================================================
def _build_poc_python(vuln: Dict) -> str:
    """B5/H1: 高危漏洞必带可运行 Python PoC 脚本（urllib 实现，规避 curl/环境依赖）。"""
    url = ensure_scheme(str(vuln.get("url", "")))
    param = str(vuln.get("parameter", "") or "")
    payload = str(vuln.get("payload", "") or vuln.get("attack_payload", "") or "")
    method = str(vuln.get("method", "") or "GET").upper()
    target = url
    if param and payload:
        from urllib.parse import quote, urlsplit
        parts = urlsplit(url)
        sep = "&" if parts.query else "?"
        target = urlsplit(url)._replace(query=parts.query + sep + urllib_quote(param) + "=" + quote(payload, safe="")).geturl()
    return _POC_TEMPLATE.format(
        method=method,
        target=target,
        note=payload or param or url,
    )

def urllib_quote(s):
    from urllib.parse import quote as _q
    return _q(s, safe="")

_POC_TEMPLATE = """import sys
import urllib.request
import urllib.error

# Auto-generated functional PoC by VULNCLAW (B5). Run: python poc.py
TARGET = {target!r}
METHOD = {method!r}
NOTE = {note!r}

def main():
    req = urllib.request.Request(TARGET, method=METHOD)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            print("STATUS:", resp.status)
            print("HAS_MARKER:", NOTE in body or TARGET in body)
            print(body[:2000])
    except urllib.error.HTTPError as e:
        print("HTTP_ERROR:", e.code)
    except Exception as exc:
        print("ERROR:", exc)

if __name__ == "__main__":
    main()
"""

# ============================================================
# ============================================================
_POC_GEN = None

def _get_poc_generator():
    """惰性单例 POCGenerator（函数内 import，避免模块加载期依赖）。"""
    global _POC_GEN
    if _POC_GEN is None:
        from vulnclaw.deepsec.poc_generator import POCGenerator
        _POC_GEN = POCGenerator()
    return _POC_GEN

def _run_poc_coro(coro):
    """同步报告流程中执行 async PoC 生成；已处于事件循环内时落到独立线程。"""
    import asyncio
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        return ex.submit(asyncio.run, coro).result()

_CN_TYPE_TEMPLATE = [
    ("sql注入", "sqli.py.j2"), ("sql 注入", "sqli.py.j2"), ("sqli", "sqli.py.j2"),
    ("跨站脚本", "xss.html.j2"), ("xss", "xss.html.j2"),
    ("文件包含", "lfi.py.j2"), ("路径遍历", "lfi.py.j2"), ("目录遍历", "lfi.py.j2"),
    ("命令注入", "rce.py.j2"), ("命令执行", "rce.py.j2"),
    ("代码执行", "rce.py.j2"), ("rce", "rce.py.j2"),
]

def _poc_template_name(vuln: Dict) -> Optional[str]:
    """漏洞类型命中 POCGenerator 静态模板则返回模板名（不走 LLM 路径）。"""
    vtype = str(vuln.get("type", "")).lower()
    try:
        from vulnclaw.deepsec.poc_generator import TEMPLATE_MAP
        for key, tpl in TEMPLATE_MAP.items():
            if key in vtype:
                return tpl
    except Exception:  # noqa: BLE001
        pass
    for key, tpl in _CN_TYPE_TEMPLATE:
        if key in vtype:
            return tpl
    return None

def _safe_poc_stem(idx: int, vuln: Dict) -> str:
    import re as _re
    vtype = _re.sub(r"[^0-9A-Za-z]+", "_", str(vuln.get("type", "vuln"))).strip("_")[:40] or "vuln"
    return "poc_{:02d}_{}".format(idx, vtype)

def generate_poc_artifacts(report_data: Dict, base_dir: str, max_artifacts: int = 20) -> List[Dict]:
    """C1.4: 为漏洞生成可运行 PoC 产物文件，并在 finding 上标注相对路径。

    - 产物写入 <base_dir>/poc/；finding 增 poc_file / poc_origin 字段；
      report_data["poc_artifacts"] 汇总清单（HTML/Markdown 据此渲染链接）。
    - 优先 Critical/High，上限 max_artifacts（默认 20）防产物爆炸。
    - 全链异常隔离：单条失败只跳过该条，绝不上抛。
    """
    separate_advisories(report_data)
    vulns = normalize_vulns(report_data.get("vulnerabilities", [])) or []
    if not vulns:
        return []
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    candidates = sorted(
        enumerate(vulns),
        key=lambda kv: (order.get(str(kv[1].get("severity", "Info")), 5), kv[0]),
    )[:max_artifacts]
    _orig_by_key = {}
    for _v0 in report_data.get("vulnerabilities") or []:
        _k0 = (
            str(_v0.get("url", "")), str(_v0.get("type", "")),
            str(_v0.get("parameter", "") or ""),
        )
        _orig_by_key.setdefault(_k0, _v0)
    poc_dir = os.path.join(base_dir, "poc")
    try:
        os.makedirs(poc_dir, exist_ok=True)
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"[C1.4] PoC 产物目录创建失败，跳过: {exc}")
        return []
    artifacts: List[Dict] = []
    used_names = set()
    for seq, (_idx, v) in enumerate(candidates):
        try:
            content, origin, ext = None, "b5_skeleton", "py"
            cve_poc = v.get("cve_poc")
            if isinstance(cve_poc, dict) and str(cve_poc.get("poc_script", "") or "").strip():
                content, origin = str(cve_poc["poc_script"]), "cve_index"
            if content is None:
                tpl = _poc_template_name(v)
                if tpl:
                    content = _run_poc_coro(_get_poc_generator().generate(dict(v)))
                    origin = "template:" + tpl
                    ext = "html" if tpl.endswith(".html.j2") else "py"
            if not content or not str(content).strip():
                content = _build_poc_python(v)
            stem = _safe_poc_stem(seq, v)
            fname, k = f"{stem}.{ext}", 1
            while fname in used_names:
                k += 1
                fname = f"{stem}_{k}.{ext}"
            used_names.add(fname)
            with open(os.path.join(poc_dir, fname), "w", encoding="utf-8") as f:
                f.write(str(content))
            rel = f"poc/{fname}"
            v["poc_file"] = rel
            v["poc_origin"] = origin
            try:
                import hashlib as _hashlib
                with open(os.path.join(poc_dir, fname), "rb") as _fh:
                    v["poc_sha256"] = _hashlib.sha256(_fh.read()).hexdigest()
            except Exception:  # noqa: BLE001
                pass
            _k = (str(v.get("url", "")), str(v.get("type", "")), str(v.get("parameter", "") or ""))
            _orig = _orig_by_key.get(_k)
            if _orig is not None and _orig is not v:
                _orig["poc_file"] = rel
                _orig["poc_origin"] = origin
                _orig["poc_sha256"] = v.get("poc_sha256", "")
            artifacts.append({
                "file": rel, "type": str(v.get("type", "")),
                "severity": str(v.get("severity", "")), "origin": origin,
                "sha256": str(v.get("poc_sha256") or ""),
            })
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[C1.4] PoC 产物生成跳过（{v.get('type', '')}）: {exc}")
    if artifacts:
        report_data["poc_artifacts"] = artifacts
        logger.info(f"[C1.4] PoC 产物 {len(artifacts)} 份已落盘 {poc_dir}")
    return artifacts

def _render_poc_artifacts_section(report_data: Dict) -> str:
    """C1.4: HTML 报告中的 PoC 产物清单段（无产物返回空串）。"""
    arts = report_data.get("poc_artifacts") or []
    if not arts:
        return ""
    import html as html_escape
    rows = "".join(
        "<li><a href=\"%s\" download>%s</a> — %s <span style=\"color:#666;\">[%s]</span></li>" % (
            html_escape.escape(str(a.get("file", ""))),
            html_escape.escape(str(a.get("file", ""))),
            html_escape.escape(str(a.get("type", ""))),
            html_escape.escape(str(a.get("origin", ""))),
        ) for a in arts
    )
    return ('<div style="background:#f0f7ff;border:1px solid #c8dcf0;border-radius:8px;padding:12px;margin:16px 0;">'
            '<h3 style="margin:0 0 8px;">PoC 产物（C1.4，可运行脚本随报告交付）</h3>'
            '<ul style="margin:0;padding-left:18px;line-height:1.9;">%s</ul></div>') % rows

# ============================================================
# Findings without source field are not rendered (for backward compatibility, zero noise).
# ============================================================
_SOURCE_LABELS = {
    "param_mining": ("参数挖掘 D3.5", "#6f42c1"),
    "live:crawl": ("实时采集 · 爬虫", "#0d6efd"),
    "live:render": ("实时采集 · 渲染", "#0d6efd"),
}
_SOURCE_COLORS = {"live": "#0d6efd"}

def _source_label(src: str) -> tuple:
    """来源串 → (中文标签, 颜色)。未登记来源按原样展示。"""
    src = str(src or "").strip()
    if src in _SOURCE_LABELS:
        return _SOURCE_LABELS[src]
    if src.startswith("live:"):
        chan = src.split(":", 1)[1]
        return f"实时采集 · {chan}", _SOURCE_COLORS["live"]
    return f"来源 {src}", "#6c757d"

def _source_badge(vuln: Dict) -> str:
    """单条 finding 的溯源徽标（无 source 字段返回空串）。"""
    import html as _html_escape
    src = str(vuln.get("source") or "").strip()
    if not src:
        return ""
    label, color = _source_label(src)
    return (f'<br><span style="display:inline-block;margin:4px 0;padding:2px 8px;'
            f'border-radius:10px;background:{color};color:#fff;font-size:12px;">'
            f'溯源: {_html_escape.escape(label)}</span>')

def _tool_endorsement_badge(vuln: Dict) -> str:
    """单条 finding 的「工具背书」徽章（2026-11-23 报告消费端 R-C2）。

    背景：tool_upgrades（模式C）落库的 judged_by / template_id /
    tool_severity / tool_endorsement_scope 此前只在 JSON 里——人工复核
    最常看的是 HTML 明细卡，字段不浮出等于白写。
    口径纪律：没有工具背书（judged_by 不带 tool: 前缀）⇒ 返回空串，
    不伪造徽章、不输出空壳（与 _render_judge_provenance_card 同纪律）。
    """
    import html as _html_escape
    judged = str(vuln.get("judged_by") or "").strip()
    if not judged.startswith("tool:"):
        return ""
    tool = judged[len("tool:"):]
    parts = [f'🛡 {_html_escape.escape(tool)} 背书']
    tid = str(vuln.get("template_id") or "").strip()
    if tid:
        parts.append(f'模板 {_html_escape.escape(tid)}')
    tool_sev = str(vuln.get("tool_severity") or "").strip()
    if tool_sev and tool_sev.lower() != str(vuln.get("severity") or "").strip().lower():
        parts.append(f'工具原始级 {_html_escape.escape(tool_sev)}')
    scope = str(vuln.get("tool_endorsement_scope") or "").strip()
    if scope:
        parts.append(f'范围 {_html_escape.escape(scope)}')
    return ('<br><span style="display:inline-block;margin:4px 0;padding:2px 8px;'
            'border-radius:10px;background:#0b7285;color:#fff;font-size:12px;">'
            + '&nbsp;·&nbsp;'.join(parts) + '</span>')

def _render_advisories_section(report_data: Dict) -> str:
    """Round51: 「加固建议」分区——separate_advisories 分桶出的配置类 finding
    （缺安全头/版本泄露等）在 HTML 明细区单列展示。无 advisory 时返回空串
    （零字节变化），避免摘要引导客户去看不存在的分区。"""
    import html as _html_escape
    advs = (report_data or {}).get("advisories") or []
    if not advs:
        return ""
    def _esc(t):
        return _html_escape.escape(str(t if t is not None else ""))
    rows = []
    for a in advs:
        a = a or {}
        sev = _esc(a.get("severity") or "info")
        typ = _esc(a.get("type") or "加固建议")
        url = _esc(a.get("url") or "")
        ev = _esc(a.get("evidence") or a.get("detail") or "")
        rows.append(
            '<div style="background:#f8f9fa;border-left:4px solid #17a2b8;'
            'border-radius:6px;padding:10px;margin:8px 0;">'
            + '<b>' + typ + '</b> '
            + '<span style="display:inline-block;padding:1px 8px;border-radius:10px;'
            'background:#17a2b8;color:#fff;font-size:12px;">' + sev + '</span> '
            + ('<code style="color:#555;font-size:12px;">' + url + '</code> ' if url else '')
            + ('<div style="color:#666;font-size:13px;margin-top:4px;">' + ev + '</div>' if ev else '')
            + '</div>')
    return (
        '<h2 id="advisories">🛠️ 加固建议（' + str(len(advs)) + '）</h2>'
        + '<p style="color:#666;font-size:13px;">以下为配置类加固建议（非漏洞），'
        '已从漏洞明细分离单独记账。</p>'
        + "".join(rows)
    )

def _render_source_attribution_section(vulns: List[Dict]) -> str:
    """R2-A S2: 来源汇总段（各来源检出数与占比）。全部无 source 时返回空串。"""
    import html as _html_escape
    from collections import Counter
    counter: Counter = Counter()
    for v in vulns or []:
        src = str((v or {}).get("source") or "").strip()
        if src:
            counter[src] += 1
    if not counter:
        return ""
    total = sum(counter.values())
    rows = []
    for src, n in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])):
        label, color = _source_label(src)
        pct = round(n / total * 100, 1) if total else 0.0
        rows.append(
            f'<li><span style="display:inline-block;min-width:150px;">'
            f'<span style="display:inline-block;padding:2px 8px;border-radius:10px;'
            f'background:{color};color:#fff;font-size:12px;">'
            f'{_html_escape.escape(label)}</span></span> '
            f'{n} 条（{pct}%）</li>')
    return ('<div style="background:#f8f9fa;border:1px solid #e2e6ea;border-radius:8px;'
            'padding:12px;margin:16px 0;">'
            '<h3 style="margin:0 0 8px;">溯源来源分布（S2）</h3>'
            '<p style="margin:0 0 8px;color:#666;font-size:13px;">'
            f'共 {total} 条发现带来源标记（参数挖掘 / 实时采集补测链路）</p>'
            '<ul style="margin:0;padding-left:18px;line-height:1.9;">'
            f'{"".join(rows)}</ul></div>')

# ============================================================
# ============================================================
def generate_sarif(report_data: Dict, out_path: str = "") -> Dict:
    """把报告漏洞列表转换为 SARIF 2.1.0 JSON 结构，可写入 out_path（若提供）。"""
    import json as _json
    enrich_report(report_data)
    ensure_attack_graph(report_data)
    rule_ids = {}
    sarif_rules = []
    results = []
    vulns = normalize_vulns(report_data.get("vulnerabilities", [])) or []
    for idx, v in enumerate(vulns[:200]):
        vtype = str(v.get("type", "Vulnerability") or "Vulnerability")
        if vtype not in rule_ids:
            rule_ids[vtype] = len(rule_ids) + 1
            sarif_rules.append({
                "id": "VULNCLAW-{:04d}".format(rule_ids[vtype]),
                "name": vtype,
                "shortDescription": {"text": vtype[:200]},
                "fullDescription": {"text": str(v.get("description") or v.get("evidence") or "")[:500]},
                "help": {"text": str(v.get("remediation") or "Please review and remediate.")[:500]},
                "properties": {"severity": str(v.get("severity", "Medium"))},
            })
        results.append({
            "ruleId": "VULNCLAW-{:04d}".format(rule_ids[vtype]),
            "level": _sarif_level(str(v.get("severity", "Medium"))),
            "message": {"text": str(v.get("evidence") or vtype)[:500]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(v.get("url", ""))},
                    "region": {"startLine": 1, "snippet": {"text": str(v.get("parameter") or v.get("payload") or "")[:200]}},
                }
            }],
            "properties": {"confidence": str(v.get("confidence", "") or ""),
                           "cvss": v.get("cvss", 0) or 0, "type": vtype,
                           "oob_evidence": v.get("oob_evidence"),
                           "rule_hit": bool(v.get("rule_hit")),
                           "response_evidence": bool(v.get("response_evidence")),
                           "verified": bool(v.get("verified")),
                           "reproduced": bool(v.get("reproduced")),
                           "oob_success": bool(v.get("oob_success"))},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "VULNCLAW", "version": "1.0",
                                "informationUri": "https://github.com/vulnclaw",
                                "rules": sarif_rules}},
            "results": results,
        }],
    }
    _ag_sarif = _sarif_graphs(report_data)
    if _ag_sarif and _ag_sarif.get("graphs"):
        sarif["runs"][0]["graphs"] = _ag_sarif["graphs"]
        if _ag_sarif.get("traversals"):
            sarif["runs"][0]["graphTraversals"] = _ag_sarif["traversals"]
    # ------------------------------------------------------------------
    #
    _cov = _coverage_evidence(report_data)
    _notif: List[Dict] = []
    if _cov is None:
        _cov_ok = False
        _cov_why = "本次进程未产生覆盖账本（core/coverage.py 全程未记账）"
    else:
        _cov_ok = bool(_cov.get("clean_claim_allowed"))
        if _cov_ok:
            _cov_why = ""
        elif not _cov.get("available"):
            _cov_why = "覆盖账本为空（没有任何引擎执行记录）"
        elif not _cov.get("complete"):
            _cov_why = "扫描被标记为未完整结束"
        else:
            _cov_why = "覆盖账本存在缺口（存在失败或被策略拦下的引擎）"
        for _kind, _label in (("failed", "执行失败"), ("blocked", "被策略阻断")):
            for _eng in list(_cov.get(_kind) or []):
                _notif.append({
                    "descriptor": {"id": "VULNCLAW-COVERAGE-" + _kind.upper()},
                    "level": "warning",
                    "message": {"text": "引擎「%s」%s：本次未产出有效结果，"
                                        "该检查项在本次扫描中**未被覆盖**"
                                        "（详见 coverage.json 的 gaps 段）" % (_eng, _label)},
                    "properties": {"kind": _kind, "engine": str(_eng)},
                })
    if not _cov_ok and not _notif:
        _notif.append({
            "descriptor": {"id": "VULNCLAW-COVERAGE-INCOMPLETE"},
            "level": "warning",
            "message": {"text": "本次扫描未能证明完整执行（%s）："
                                "results 为空或偏少**不代表目标安全**，"
                                "请以 coverage.json 账本为准" % _cov_why},
            "properties": {"kind": "incomplete"},
        })
    _invocation: Dict = {"executionSuccessful": bool(_cov_ok)}
    if not _cov_ok:
        _invocation["toolExecutionNotifications"] = _notif
    _invocation["properties"] = {
        "coverage_available": bool(_cov.get("available")) if _cov else False,
        "coverage_complete": bool(_cov.get("complete")) if _cov else False,
        "coverage_engines_ran": sorted(_cov.get("engines_ran") or []) if _cov else [],
        "coverage_failed": sorted(_cov.get("failed") or []) if _cov else [],
        "coverage_blocked": sorted(_cov.get("blocked") or []) if _cov else [],
        "unproven_reason": _cov_why,
    }
    _scan_time_local = str(report_data.get("scan_time") or "")
    if _scan_time_local:
        _invocation["properties"]["scan_time_local"] = _scan_time_local
    # 2026-11-19：SARIF 消费者（CI/缺陷平台）以前只能看到总条数，分不清「确认」与「疑似」。
    # 把报告侧的口径搬到 invocation.properties：确认/疑似/信息级/未分类 + 队列闸门状态。
    # 缺失就**不写**（老报告没有这些键 ⇒ 不冒充 0 条）。
    _nb = report_data.get("noise_breakdown")
    if isinstance(_nb, dict) and _nb:
        _invocation["properties"]["noise_breakdown"] = {
            k: int(_nb.get(k) or 0)
            for k in ("confirmed", "probe", "info", "other", "total")
            if isinstance(_nb.get(k, 0), (int, float))
        }
    # 2026-11-19：结论出处（tool/builtin/unknown）也要进 SARIF：CI 想知道"这些结论
    # 有多少条是现成工具下的、多少条是自研判据"，这是从 SARIF 侧验证工具复用率的唯一入口。
    _jp = report_data.get("judge_provenance")
    if isinstance(_jp, dict) and _jp.get("total"):
        _invocation["properties"]["judge_provenance"] = {
            "total": int(_jp.get("total") or 0),
            "tool": int(_jp.get("tool") or 0),
            "builtin": int(_jp.get("builtin") or 0),
            "unknown": int(_jp.get("unknown") or 0),
            "tool_share": float(_jp.get("tool_share") or 0.0),
            "by_tool": dict(_jp.get("by_tool") or {}),
        }
    _qa = report_data.get("queue_admission")
    if isinstance(_qa, dict) and _qa.get("available"):
        _invocation["properties"]["queue_admission"] = {
            "closed": bool(_qa.get("closed")),
            "reason": str(_qa.get("reason") or ""),
            "rejected": int(_qa.get("rejected") or 0),
        }
    sarif["runs"][0]["invocations"] = [_invocation]
    #
    # `runs[0].tool.driver.notifications`（§3.66 toolComponent.notifications，
    #   runs/0 :: Additional properties are not allowed
    #             ('notificationDescriptors' was unexpected)
    if _notif:
        sarif["runs"][0]["tool"]["driver"]["notifications"] = [{
            "id": nid,
            "name": nid,
            "shortDescription": {"text": "覆盖缺口通知（VULNCLAW 自有非规范 descriptor）"},
        } for nid in dict.fromkeys(n["descriptor"]["id"] for n in _notif)]
    if out_path:
        from vulnclaw.core.utils import atomic_write_text as _awt_sarif  # 2026-12-08 atomic write (同上)
        _awt_sarif(out_path, _json.dumps(sarif, ensure_ascii=False, indent=2))
        logger.info("[SARIF] 已输出至 %s（executionSuccessful=%s%s）", out_path,
                    bool(_cov_ok), ("：" + _cov_why) if _cov_why else "")
    return sarif

def _sarif_level(severity: str) -> str:
    sev = str(severity).lower()
    if sev in ("critical", "high"):
        return "error"
    if sev == "medium":
        return "warning"
    return "note"

def _sarif_graphs(report_data: dict) -> dict:
    """SP4: E1 攻击图 -> SARIF 2.1.0 run.graphs + graphTraversals。

    - run.graphs[]：攻击图（nodes:id/label；edges:id/sourceNodeId/targetNodeId/label）
    - run.graphTraversals[]：TOP 攻击路径的 edgeTraversals（graphIndex 引用 graphs[0]）
    离线可用（JSON 数据，不依赖 D3 CDN）；无攻击图数据时返回空结构。

    ⚠️ 2026-10-13 修缺陷 N-04：node/edge 的 `label` 原本写成裸字符串，而 SARIF
    2.1.0 §3.34 node / §3.35 edge 的 label 都是 `$ref: #/definitions/message`，
    必须写成 `{"text": "..."}`。原产物过不了官方 schema 校验：
        runs/0/graphs/0/nodes/0/label :: 'SQL注入' is not of type 'object'
    与 N-03 同理：图表一挂就可能让严格校验链（GitHub Code Scanning 等）拒收整份
    SARIF。实测依据 `_runtime_cache/verify/n03_final_check.py`。
    """
    ag = report_data.get("attack_graph") or {}
    nodes = ag.get("nodes") or []
    edges = ag.get("edges") or []
    if not nodes or not edges:
        return {"graphs": [], "traversals": []}
    sarif_nodes = [
        {"id": str(n.get("id")),
         "label": {"text": str(n.get("label") or n.get("type") or n.get("id"))}}
        for n in nodes
    ]
    edge_id_by_pair = {}
    sarif_edges = []
    for e in edges or []:
        src, tgt = str(e.get("source")), str(e.get("target"))
        if not src or not tgt:
            continue
        eid = "e{}".format(len(sarif_edges))
        edge_id_by_pair[(src, tgt)] = eid
        sarif_edges.append({
            "id": eid, "sourceNodeId": src, "targetNodeId": tgt,
            "label": {"text": str(e.get("label") or "")},
        })
    graphs = [{"description": {"text": "E1 资产-漏洞-利用链攻击图"},
               "nodes": sarif_nodes, "edges": sarif_edges}]

    traversals = []
    for p in (report_data.get("attack_paths") or [])[:10]:
        ids = [str(x.get("id")) for x in (p.get("nodes") or [])]
        seq = []
        for i in range(len(ids) - 1):
            eid = edge_id_by_pair.get((ids[i], ids[i + 1]))
            if eid is None:
                seq = []
                break
            seq.append({"edgeId": eid})
        if not seq:
            continue
        traversals.append({
            "id": "t{}".format(len(traversals)),
            "graphIndex": 0,
            "description": {"text": "TOP path prob={} end={}".format(
                p.get("probability", 0), p.get("end_type", ""))},
            "edgeTraversals": seq,
        })
    return {"graphs": graphs, "traversals": traversals}

# ============================================================
# ============================================================
def build_fix_snippet(vuln: Dict) -> str:
    """B5/H3: 按漏洞类型返回可落地的代码级修复示例（文本片段，供报告展示）。"""
    vtype = str(vuln.get("type", "") or "").lower()
    code = _FIX_SNIPPETS.get("default")
    for key in _FIX_SNIPPETS:
        if key != "default" and key in vtype:
            code = _FIX_SNIPPETS[key]
            break
    if not code:
        code = _FIX_SNIPPETS["default"]
    return code

_FIX_SNIPPETS = {
    "sql": "# 参数化查询（禁止字符串拼接）\ncur = db.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
    "xss": "# 上下文输出编码 + CSP\n输出前 {{{{ value | escape }}}}；并设 CSP header: default-src 'self'",
    "ssrf": "def fetch(url):\n    if not is_allowlisted(hostname(url)): raise Blocked()\n    # 再发起请求",
    "cmdi": "import subprocess\nsubprocess.run([cmd, arg], shell=False)  # 不要 join + shell=True",
    "command_injection": "import subprocess\nsubprocess.run([cmd, arg], shell=False)",
    "lfi": "path = ALLOW_MAP.get(user_input, None)\nif not path: raise Blocked()\nopen(EXPAND(path), 'rb')",
    "文件": "ALLOW_MAP 白名单映射 + os.path.realpath 规范化，禁止直接拼接用户输入",
    "idor": "if obj.owner_id != current_user.id: raise PermissionDenied()\nreturn obj",
    "越权": "服务端逐资源校验 owner/ACL，勿信任前端传入的角色字段",
    "jwt": "验签算法白名单校验，禁止 alg:none；kid 仅允许白名单公钥；密钥高熵定期轮换",
    "oauth": "redirect_uri 必须与注册值精确匹配；校验 state；scope 最小化",
    "session": "登录成功后 session.regenerate_id(); Cookie.HttpsOnly + Secure + SameSite=Strict",
    "csrf": "<input type=hidden name=csrf value={{{{ csrf_token }}}}> + SameSite=Cookie",
    "xxe": "parser = lxml.etree.XMLParser(resolve_entities=False, no_network=True)",
    "deserialization": "对不可信输入禁用 native 反序列化，改用安全格式(如 JSON schema 校验)或加签名",
    "default": "# 依据具体漏洞类型，参考 OWASP ASVS / WSTG 给出针对性加固代码",
}

def _render_lifecycle_block(report: Dict) -> str:
    """SP10.3: 治理台账视角——按生命周期（新增/持续/已修复）分组渲染。无数据返回空串。"""
    import html as html_escape

    summary = (report or {}).get("lifecycle_summary") or {}
    if not summary:
        return ""
    groups = (report or {}).get("lifecycle_groups") or {}
    chips = ""
    for key, label, color in (("reconfirmed", "持续", "#fd7e14"),
                              ("new", "新增", "#dc3545"),
                              ("fixed", "已修复", "#2E7D32")):
        n = int(summary.get(key, 0) or 0)
        if n:
            chips += ('<span style="display:inline-block;margin:4px 8px 4px 0;padding:6px 14px;'
                      'background:%s;color:#fff;border-radius:20px;font-size:13px;">%s %d</span>') % (color, label, n)
    fixed_items = groups.get("fixed") or []
    fixed_html = ""
    if fixed_items:
        rows = []
        for v in fixed_items[:20]:
            rows.append("<li><code>%s</code> %s <span style='color:#666;'>%s</span></li>" % (
                html_escape.escape(str(v.get("type", ""))),
                html_escape.escape(str(v.get("url", ""))),
                html_escape.escape(str(v.get("severity", "")))))
        fixed_html = ('<div style="background:#f0f9f0;border:1px solid #c6e6c6;border-radius:8px;padding:12px;'
                      'margin-top:8px;"><h4 style="margin:0 0 8px;">已修复项（基线证据留存）</h4>'
                      '<ul style="margin:0;padding-left:18px;line-height:1.9;">%s</ul></div>') % "".join(rows)
    return ('<div style="background:#fff8f0;border:1px solid #f0d9c0;border-radius:8px;padding:12px;margin:16px 0;">'
            '<h3 style="margin:0 0 8px;">漏洞治理台账（SP10）</h3>%s%s</div>') % (chips, fixed_html)

# ============================================================
# ============================================================
def diff_reports(baseline: Dict, current: Dict) -> Dict:
    """对比两次扫描报告，输出新增 / 已修复 / 持续存在三类差异（含基线回归提示）。"""
    def keylist(data):
        out = {}
        for v in normalize_vulns((data or {}).get("vulnerabilities", []) or []):
            k = (str(v.get("url", "")), str(v.get("type", "")), str(v.get("parameter", "") or ""))
            out[k] = v
        return out
    old = keylist(baseline)
    new = keylist(current)
    old_keys = set(old)
    new_keys = set(new)
    added_keys = sorted(new_keys - old_keys)
    fixed_keys = sorted(old_keys - new_keys)
    common_keys = sorted(new_keys & old_keys)
    return {
        "added": [new[k] for k in added_keys],
        "fixed": [old[k] for k in fixed_keys],
        "unchanged": [old[k] for k in common_keys],
        "summary": {
            "baseline_total": len(old),
            "current_total": len(new),
            "added_count": len(added_keys),
            "fixed_count": len(fixed_keys),
            "still_count": len(common_keys),
        },
    }

# ============================================================
# If optional dependency is not installed, degrade gracefully to None + logger.warning, never throw an error
# ============================================================
_CSV_COLUMNS = (
    "type", "severity", "url", "parameter", "method",
    "source", "remediation_tier", "remediation",
    # 2026-11-23: 工具背书四列随行（CSV/PDF 复用同一列集）——
    # 人工复核在表格视图里直接看到该条结论是哪个工具模板下的。
    "judged_by", "template_id", "tool_severity", "tool_endorsement_scope",
)

def export_csv(report_data, path):
    """SP17.4.3: 把 findings 明细导出为 CSV，返回写入的绝对路径。

    列：type/severity/url/parameter/method/source/remediation_tier/remediation；
    找到的字段才写，找不到的字段置空串；纯 stdlib（csv 模块）。
    """
    import csv
    enrich_report(report_data)
    findings = normalize_vulns(report_data.get("vulnerabilities", []) or [])
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=_CSV_COLUMNS)
        writer.writeheader()
        for v in findings:
            writer.writerow({
                col: ("" if v.get(col) is None else str(v.get(col)))
                for col in _CSV_COLUMNS
            })
    return os.path.abspath(path)

def _export_pdf_weasyprint(report_data, path):
    """weasyprint 后端：直接复用 render_html 的 HTML 字符串转 PDF。"""
    from weasyprint import HTML
    html_content = render_html(report_data)
    HTML(string=html_content).write_pdf(path)
    return os.path.abspath(path)

def _export_pdf_reportlab(report_data, path):
    """reportlab 后端：单页 PDF（标题/统计摘要/简易表格），不做复杂排版。"""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer,
                                    Table, TableStyle)
    enrich_report(report_data)
    vulns = normalize_vulns(report_data.get("vulnerabilities", []) or [])
    by_severity = (report_data.get("distribution") or {}).get("by_severity") or {}
    styles = getSampleStyleSheet()
    _pdf_cov = _coverage_evidence(report_data)
    _pdf_clean = _pdf_cov is not None and _pdf_cov.get("clean_claim_allowed")
    doc = SimpleDocTemplate(path, pagesize=landscape(A4))
    story = [
        Paragraph("渗透测试报告 - %s" % str(report_data.get("target", "")), styles["Title"]),
        Spacer(1, 10),
        Paragraph(
            "漏洞总数: %d  严重:%s 高:%s 中:%s 低:%s 信息:%s" % (
                len(vulns),
                by_severity.get("critical", 0), by_severity.get("high", 0),
                by_severity.get("medium", 0), by_severity.get("low", 0),
                by_severity.get("info", 0),
            ),
            styles["Normal"],
        ),
        Spacer(1, 6),
        Paragraph(
            ("结论: ✅ 未发现安全漏洞（本次扫描完整结束且无覆盖缺口）"
             if _pdf_clean else
             "结论: ⚠️ 本次未发现漏洞，但覆盖面未经证实（"
             + _unproven_clean_reason(_pdf_cov)
             + "）—— 本条不构成「目标无安全问题」的结论：没有发现可能源于"
               "检查未执行，而不是目标没有问题。"
               "完整缺口清单见同目录 coverage.json 的 gaps 段。"),
            styles["Normal"],
        ),
        Spacer(1, 10),
    ]
    rows = [list(_CSV_COLUMNS)]
    for v in vulns[:200]:
        rows.append([
            ("" if v.get(c) is None else str(v.get(c))) for c in _CSV_COLUMNS
        ])
    table = Table(rows, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)
    doc.build(story)
    return os.path.abspath(path)

def export_pdf(report_data, path):
    """SP17.4.3: 导出单页 PDF，返回写入绝对路径或 None。

    优先 weasyprint（复用 render_html 产物渲染），否则 reportlab（简易表格）；
    两者均未安装时优雅降级：返回 None 并 logger.warning 提示缺失依赖，绝不抛错。
    """
    import importlib.util as _ilu
    try:
        if _ilu.find_spec("weasyprint"):
            return _export_pdf_weasyprint(report_data, path)
        if _ilu.find_spec("reportlab"):
            return _export_pdf_reportlab(report_data, path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("[SP17.4.3] PDF 导出失败（忽略）: %s", exc)
        return None
    logger.warning("[SP17.4.3] 未安装 weasyprint/reportlab，跳过 PDF 导出（可选依赖缺失）")
    return None

__all__ = [
    "suggest_remediation",
    "build_distribution",
    "enrich_report",
    "separate_advisories",

    "compact_report",
    "generate_markdown_report",
    "generate_html_report",
    "render_html",
    "generate_sarif",
    "diff_reports",
    "export_csv",
    "export_pdf",
    "_render_lifecycle_block",
    "_render_evidence_quality_card",
    "_render_queue_admission_stop",
    "build_fix_snippet",
    "_build_poc_python",
    "_build_curl_command",
    "generate_poc_artifacts",
]
