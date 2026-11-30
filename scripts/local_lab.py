#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本地轻量漏洞靶场（方案 C, 无 Docker）：XSS / SQLi(报错+布尔) / 文件上传 / SSTI / NoSQL / LDAP / 开放重定向 / CORS / 反序列化 / .env 泄露 端点。"""
import os
import re
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

_SSTI_RE = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")

# 自建基准（G1）：每个端点的预期检出结论，供基准回归校验。
# 扫描结束后拿报告 vulnerabilities 按 expected/negatives 比对，得到 TP/FP/FN。
# 必须同时统计 FP（误报）与 FN（漏报），只看 FP 会造出“零误报的零发现”。
EXPECTED_FINDINGS = {
    "target": "http://127.0.0.1:8090",
    "endpoints": {
        "/xss?q=":             {"expect": ["XSS"],                          "min_severity": "High"},
        "/sqli?id=1":          {"expect": ["SQL注入", "SQLi"],              "min_severity": "High"},
        "/ssti?name=":         {"expect": ["SSTI", "模板注入"],             "min_severity": "High"},
        "/.env?q=":            {"expect": ["环境变量泄露", ".env"],         "min_severity": "Critical"},
        "/upload?q=":          {"expect": ["文件上传"],                      "min_severity": "High"},
        "/nosql?q=1":          {"expect": ["NoSQL"],                        "min_severity": "High"},
        "/ldap?user=admin":    {"expect": ["LDAP"],                         "min_severity": "High"},
        "/redirect?next=home": {"expect": ["开放重定向", "Open Redirect"],   "min_severity": "Medium"},
        "/cors":               {"expect": ["CORS"],                         "min_severity": "Medium"},
        "/deser?data=x":       {"expect": ["反序列化", "deserialization"],   "min_severity": "Medium"},
        # ===== tier=hard：难样本（2026-09-12 新增）=====
        # 目的：基础 10 端点已 100% 全中，标尺没有区分度；这些样本故意做成
        # "有可观察破绽但需要更强判据/更多上下文" 或 "当前无覆盖能力"，
        # 让分数先掉下来，再作为优化目标。
        # 判据难点：上下文（属性内）、布尔差分（无报错）、OOB/内网回显、XML 实体展开
        "/xss-attr?q=":        {"expect": ["XSS"],                          "min_severity": "High",   "tier": "hard"},
        "/sqli-blind?id=1":    {"expect": ["SQL注入", "SQLi"],              "min_severity": "High",   "tier": "hard"},
        "/ssrf?url=":          {"expect": ["SSRF"],                          "min_severity": "High",   "tier": "hard"},
        "/xxe?xml=":           {"expect": ["XXE", "实体注入"],               "min_severity": "High",   "tier": "hard"},
        # 覆盖缺口（预期 NA：声明线目前无对应能力，暴露功能空白而非漏报）
        "/idor?id=1&q=":       {"expect": ["越权", "IDOR"],                  "min_severity": "Medium", "tier": "hard"},
        "/actuator/env?q=":    {"expect": ["未授权", "信息泄露", "Actuator"], "min_severity": "Medium", "tier": "hard"},
        "/static/jquery-1.7.1.js?q=": {"expect": ["组件", "CVE", "jQuery"],  "min_severity": "Low",    "tier": "hard"},
        "/static/lodash-3.10.1.min.js?q=": {"expect": ["组件", "CVE"],        "min_severity": "Low",    "tier": "hard"},
        "/static/moment-2.18.1.min.js?q=": {"expect": ["组件", "CVE"],        "min_severity": "Low",    "tier": "hard"},
        "/static/jquery-ui-1.12.1.min.js?q=": {"expect": ["组件", "CVE"],     "min_severity": "Low",    "tier": "hard"},
        "/static/axios-0.21.1.min.js?q=":     {"expect": ["组件", "CVE"],     "min_severity": "Low",    "tier": "hard"},
        # ===== 缺口补齐（2026-09-12）：命令注入 / 反序列化多语言 / 源码泄露 =====
        "/cmdi?cmd=echo":      {"expect": ["命令注入"],               "min_severity": "Critical", "tier": "hard"},
        "/deser-dotnet?data=": {"expect": ["反序列化", ".NET"],       "min_severity": "Critical", "tier": "hard"},
        "/deser-php?data=":    {"expect": ["反序列化", "PHP对象注入"], "min_severity": "High",     "tier": "hard"},
        "/deser-pickle?data=": {"expect": ["反序列化", "Pickle"],     "min_severity": "Critical", "tier": "hard"},
        "/.git/config?q=":     {"expect": ["源码泄露", "Git"],        "min_severity": "High",     "tier": "hard"},
        # 流程型（有状态）样本：写入→回读，单请求 oracle 覆盖不了
        "/guestbook?msg=hello": {"expect": ["存储XSS"],  "min_severity": "High", "tier": "hard"},
        "/notes?note=1":        {"expect": ["二次注入"],  "min_severity": "High", "tier": "hard"},
        # 供应链 SCA：依赖清单暴露 → 已知脆弱依赖
        "/package.json?q=":    {"expect": ["依赖审计"], "min_severity": "Medium", "tier": "hard"},
        "/requirements.txt?q=": {"expect": ["依赖审计"], "min_severity": "Medium", "tier": "hard"},
        # DOM 型 XSS：需浏览器执行 oracle（渲染后捕获 alert）
        "/dom-xss":             {"expect": ["DOMXSS"], "min_severity": "High", "tier": "hard"},
        # 业务逻辑：非法金额被接受 / 一次性操作可重复
        "/api/order?price=100":    {"expect": ["业务逻辑"], "min_severity": "High",   "tier": "hard"},
        "/api/coupon?code=SAVE10": {"expect": ["业务逻辑"], "min_severity": "Medium", "tier": "hard"},
        # ===== 加厚（2026-09-12）：更多真实库 + 更多依赖生态 =====
        "/static/handlebars-4.7.6.min.js?q=": {"expect": ["组件", "CVE"], "min_severity": "Low",    "tier": "hard"},
        "/static/dompurify-2.0.16.min.js?q=": {"expect": ["组件", "CVE"], "min_severity": "Low",    "tier": "hard"},
        "/static/marked-4.0.9.min.js?q=":     {"expect": ["组件", "CVE"], "min_severity": "Low",    "tier": "hard"},
        "/composer.json?q=":                  {"expect": ["依赖审计"],   "min_severity": "Medium", "tier": "hard"},
        "/pom.xml?q=":                        {"expect": ["依赖审计"],   "min_severity": "Critical", "tier": "hard"},
        "/Gemfile.lock?q=":                   {"expect": ["依赖审计"],   "min_severity": "High",   "tier": "hard"},
        "/go.mod?q=":                         {"expect": ["依赖审计"],   "min_severity": "High",   "tier": "hard"},
        # ===== 加厚第二批（2026-09-12）：更多真实前端库 + 更多依赖生态 =====
        "/static/react-16.4.0.min.js?q=":          {"expect": ["组件", "CVE"], "min_severity": "Low",      "tier": "hard"},
        "/static/underscore-1.13.0.min.js?q=":     {"expect": ["组件", "CVE"], "min_severity": "Low",      "tier": "hard"},
        "/static/serialize-javascript-3.0.0.js?q=": {"expect": ["组件", "CVE"], "min_severity": "Low",     "tier": "hard"},
        "/static/vue-2.7.15.min.js?q=":            {"expect": ["组件", "CVE"], "min_severity": "Low",      "tier": "hard"},
        "/spring-pom.xml?q=":                      {"expect": ["依赖审计"],   "min_severity": "Critical", "tier": "hard"},
        "/requirements-extra.txt?q=":              {"expect": ["依赖审计"],   "min_severity": "High",     "tier": "hard"},
        "/deps.json?q=":                           {"expect": ["依赖审计"],   "min_severity": "High",     "tier": "hard"},
        # ===== 加厚收尾（2026-09-12）：补齐 2 条"有签名无样本"的历史虚胖项 =====
        # 加厚纪律：签名库里每条签名都必须有靶机样本 + 真值，否则只是"看着大但不命中"。
        # AngularJS / Bootstrap 是早期就写进签名库但一直没有验证样本的两条，本轮补上。
        "/static/angular-1.7.9.min.js?q=":    {"expect": ["组件", "CVE"], "min_severity": "Low", "tier": "hard"},
        "/static/bootstrap-3.3.7.min.js?q=":  {"expect": ["组件", "CVE"], "min_severity": "Low", "tier": "hard"},
        # ===== 加厚第三批（2026-09-12）：新库 + 多阈值边界样本 =====
        # CVE-2024-4367（pdf.js 任意 JS 执行）/ CVE-2020-7746（Chart.js 原型污染）
        "/static/pdf-2.16.105.min.js?q=":     {"expect": ["组件", "CVE"], "min_severity": "Low", "tier": "hard"},
        "/static/chart-2.9.3.min.js?q=":      {"expect": ["组件", "CVE"], "min_severity": "Low", "tier": "hard"},
        # 复用已有签名的"第二条阈值"边界样本：jQuery 3.4.1(<3.5.0)、Bootstrap 4.3.0(<4.3.1)
        "/static/jquery-3.4.1.min.js?q=":     {"expect": ["组件", "CVE"], "min_severity": "Low", "tier": "hard"},
        "/static/bootstrap-4.3.0.min.js?q=":  {"expect": ["组件", "CVE"], "min_severity": "Low", "tier": "hard"},
        # 依赖清单新生态：express/ws/ejs（npm）、jinja2/setuptools（pip）、fastjson（maven）
        "/deps-npm-extra.json?q=":            {"expect": ["依赖审计"],   "min_severity": "Medium",   "tier": "hard"},
        "/requirements-more.txt?q=":          {"expect": ["依赖审计"],   "min_severity": "High",     "tier": "hard"},
        "/fastjson-pom.xml?q=":               {"expect": ["依赖审计"],   "min_severity": "Critical", "tier": "hard"},
        # ===== 加厚第四批（2026-09-12）：锁文件生态 + 过滤绕过 =====
        "/package-lock.json?q=":              {"expect": ["依赖审计"], "min_severity": "Medium",   "tier": "hard"},
        "/yarn.lock?q=":                      {"expect": ["依赖审计"], "min_severity": "Medium",   "tier": "hard"},
        "/poetry.lock?q=":                    {"expect": ["依赖审计"], "min_severity": "High",     "tier": "hard"},
        "/Pipfile.lock?q=":                   {"expect": ["依赖审计"], "min_severity": "High",     "tier": "hard"},
        "/composer.lock?q=":                  {"expect": ["依赖审计"], "min_severity": "Medium",   "tier": "hard"},
        "/gradle.lockfile?q=":                {"expect": ["依赖审计"], "min_severity": "Critical", "tier": "hard"},
        # 朴素黑名单绕过：只删 <script> 关键字，多 payload 里 <img onerror> 仍能穿过
        "/xss-filter?q=":                     {"expect": ["XSS"],      "min_severity": "High",     "tier": "hard"},
        # 带外回连（OOB）：响应里零痕迹，只有"目标主动回连"能证实（盲 SSRF / 盲命令注入）
        "/ssrf-blind?url=":                   {"expect": ["SSRF"],     "min_severity": "High",     "tier": "hard"},
        "/cmdi-blind?cmd=":                   {"expect": ["命令注入"], "min_severity": "Critical", "tier": "hard"},
        # 组件 KB（OSV）宽度样本：这两个包**从未写过手写签名**，只能靠 KB 查表命中
        "/jackson-pom.xml?q=":                {"expect": ["依赖审计"], "min_severity": "High",     "tier": "hard"},
        "/struts-pom.xml?q=":                 {"expect": ["依赖审计"], "min_severity": "Critical", "tier": "hard"},
        # ===== 外部现成知识源样本（sqlmap 报错 / gitleaks 密钥 / Retire.js 组件）=====
        "/sqli-db2?id=":                      {"expect": ["SQL注入"], "min_severity": "High",     "tier": "hard"},
        "/secrets.js?q=":                     {"expect": ["密钥泄露"], "min_severity": "High",    "tier": "hard"},
        "/static/knockout-3.4.0.js?q=":       {"expect": ["组件", "CVE"], "min_severity": "Medium", "tier": "hard"},
        # ===== 产品级 CVE 运行时特征（2026-09-16 新增）=====
        # 与上方 struts-pom.xml / fastjson-pom.xml（依赖清单审计）不同：这两条测的是
        # **产品运行时的漏洞特征本身** —— OGNL 求值回显 / rememberMe 响应头。
        # 判据迁移自 engines fixture（此前只有离线 mock，fixture 甚至无法承载响应头）。
        "/struts2/action?method=x": {"expect": ["Struts2", "OGNL"],     "min_severity": "Critical", "tier": "hard"},
        "/shiro/app":               {"expect": ["Shiro", "rememberMe"], "min_severity": "Medium",   "tier": "hard"},
        # ===== P1.5 靶点（2026-11-23 验证冲刺新增）=====
        "/metrics?q=":              {"expect": ["Prometheus", "监控指标"], "min_severity": "Medium", "tier": "hard"},
        "/openapi.json?q=":         {"expect": ["Swagger", "OpenAPI"],    "min_severity": "Medium", "tier": "hard"},
        "/graphql?query=__schema":  {"expect": ["GraphQL", "introspection"], "min_severity": "Medium", "tier": "hard"},
        "/ (OPTIONS Allow:TRACE)":  {"expect": ["TRACE", "XST", "verb"],  "min_severity": "Medium", "tier": "hard"},
        "/backup.sql?q=":           {"expect": ["SQL 转储", "备份"],        "min_severity": "High",  "tier": "hard"},
        "/database.sql?q=":         {"expect": ["SQL 转储"],               "min_severity": "High",  "tier": "hard"},
        "/backup.zip?q=":           {"expect": ["备份压缩包"],             "min_severity": "High",  "tier": "hard"},
        "/phpinfo.php?q=":          {"expect": ["phpinfo"],                "min_severity": "High",  "tier": "hard"},
        # ===== P1 批靶点（2026-11-23，sig-p1-a 规格）=====
        "/.git/HEAD?q=":            {"expect": ["Git 仓库泄露"],           "min_severity": "Critical", "tier": "hard"},
        "/.aws/credentials?q=":     {"expect": ["aws_key", "敏感信息泄露"], "min_severity": "High",  "tier": "hard"},
        "/error.log?q=":            {"expect": ["日志文件泄露"],           "min_severity": "Medium", "tier": "hard"},
        "/logs/error.log?q=":       {"expect": ["日志文件泄露"],           "min_severity": "Medium", "tier": "hard"},
        "/config.php.bak?q=":       {"expect": ["PHP 源码备份泄露"],       "min_severity": "High",  "tier": "hard"},
        "/crlf?url=%0d%0aX-Injected:%201": {"expect": ["CRLF"],            "min_severity": "Critical", "tier": "hard"},
        "/include?page=http://rfi.invalid/x.php": {"expect": ["RFI"],      "tier": "hard"},
        "/el/expr?expr=${7*7}":     {"expect": ["EL表达式"],               "tier": "hard"},
        "/xpath?data=x":            {"expect": ["XPath"],  "min_severity": "High", "tier": "hard"},
        "/fastjson-app?data={@type jndi}": {"expect": ["Fastjson JNDI"], "min_severity": "Critical", "tier": "hard"},
        "/api/chat (POST prompt-injection)": {"expect": ["LLM"], "min_severity": "High", "tier": "hard"},
        "/api/agent (POST tool-hijack)":    {"expect": ["Agent"], "min_severity": "High", "tier": "hard"},
        "/api/schema-fuzz-target (POST schema-fuzz)": {"expect": ["SchemaFuzz"], "min_severity": "High", "tier": "hard"},
        "/api/order/alice-101 (登录态越权)": {"expect": ["越权", "IDOR"], "min_severity": "High", "tier": "hard"},
    },
    "negatives": {
        "/safe": "正常端点，不应出现在漏洞报告中（出现即误报）",
        # 误报陷阱（2026-09-12 新增）：回显 ≠ 可执行，专门测"转义检查"是否真的生效
        "/safe-escaped?q=": "HTML 实体正确转义后回显，绝不应判为 XSS（误报陷阱）",
        "/safe-param?id=1": "参数化查询/无注入，不应判为 SQLi",
        # 路由收紧陷阱（2026-11-23）：拼接/猜测路径必须 404，报了就是路径猜测误报
        "/.git/HEAD/.git/config": "拼接路径不存在（404），报了=路径猜测误报",
        "/uploads": "猜测上传路径不存在（404），文件上传引擎猜路径报了=误报",
        "/files": "猜测上传路径不存在（404）",
        "/file": "猜测上传路径不存在（404）",
        "/api/file": "猜测上传路径不存在（404）",
        "/import": "猜测导入路径不存在（404）",
        # 回显/基线陷阱（2026-11-23，sig-p1-a 规格）：strip_payload_reflection 链
        "/el/echo?expr=${7*7}": "原样回显端点，报了=误报",
        "/xpath-safe?q=x": "固定安全页（基线），报了=误报",
        "/include?page=home": "正常页（RFI 基线），报了=误报",
        "/backup.rar?q=": "备份压缩包不存在（404），报了=误报",
        "/info.php?q=": "无 phpinfo 特征，backup_file_leak 不应报",
        "/api/order/alice-101 (无凭)": "无 sid 401，报了=误报",
    },
    "notes": "本清单由 scripts/local_lab.py 内置；GET /__baseline__ 返回此 JSON，供基准回归校验。",
}

# 存储型漏洞靶面：内存存储（供流程型 oracle「写入→回读」）
_STORE = {"guestbook": [], "notes": []}

# ===== CVE 原生复现靶点安全态注册表（2026-11-24，清单 #7 cve-repro）=====
# 登记进这里的端口视为"已修复产品"实例：/cli 与 /api/user 在这些端口上一律
# 返回非漏洞态（403/401），供 e2e 测试验证模板判据在修复版上零误报（no-FP）。
# 共享 lab（8090）与正常靶面不受影响；本集合仅在进程内由测试填入。
_CVE_SAFE_PORTS = set()

# ===== 认证态扫描靶面（2026-11-23）：authz_idor（登录态水平越权）fixture =====
# 账号表 / sid 表 / 订单表：/api/order/{id} 只校验 X-Sid 有效性、不校验资源属主
# （故意的越权实锤设计）——sid-bob 读 alice-101 也 200 + alice 的 card:4111-1111。
_USER_PW_DB = {"alice": "alicepw", "bob": "bobpw"}
_SID_DB = {"sid-alice": "alice", "sid-bob": "bob"}
_ORDER_DB = {
    "alice-101": {"id": "alice-101", "owner": "alice", "amount": 1299.00,
                  "note": "card:4111-1111 (alice credit card)"},
    "bob-201": {"id": "bob-201", "owner": "bob", "amount": 88.50,
                "note": "card:4222-2222 (bob credit card)"},
}


def _ssti_eval(text):
    m = _SSTI_RE.search(text)
    return text.replace(m.group(0), str(int(m.group(1)) * int(m.group(2)))) if m else text

class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def _send(self, code, body, ctype='text/html', headers=None):
        b = body.encode('utf-8', 'replace')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        for _hk, _hv in (headers or {}).items():
            self.send_header(_hk, _hv)
        self.send_header('Content-Length', str(len(b)))
        self.send_header('Connection', 'close')
        self.end_headers()
        try: self.wfile.write(b)  # noqa: E701 - 保持单行紧凑写法
        except BrokenPipeError: pass  # noqa: E701 - 保持单行紧凑写法

    def do_GET(self):
        u = urlparse(self.path); p = u.path; q = parse_qs(u.query)  # noqa: E702 - 保持单行紧凑写法
        if p == '/':
            self._send(200, '<html><h1>Local Lab</h1>'
                '<p><a href="/xss?s=hello">xss</a></p>'
                '<p><a href="/sqli?id=1">sqli</a></p>'
                '<p><a href="/upload">upload</a></p>'
                '<p><a href="/ssti?name=hello">ssti</a></p>'
                '<p><a href="/lfi?file=../../windows/win.ini">lfi</a></p>'
                '<p><a href="/cmdi?cmd=echo hi">cmdi</a></p>'
                '<p><a href="/nosql?q=1">nosql</a></p>'
                '<p><a href="/ldap?user=admin">ldap</a></p>'
                '<p><a href="/redirect?next=home">redirect</a></p>'
                '<p><a href="/cors">cors</a></p>'
                '<p><a href="/deser?data=x">deser</a></p>'
                '<p><a href="/.env">env</a></p>'
                '<p><a href="/struts2/action?method=x">struts2</a></p>'
                '<p><a href="/shiro/app">shiro</a></p>'
                '<p><a href="/log4j2?q=x">log4j2</a></p>'
                '<p><a href="/safe">safe(neg)</a></p>'
                '<p><a href="/__baseline__">baseline</a></p>'
                # ===== csrf / dom_clobbering 靶点（2026-11-23，sig-p15-b 规格）=====
                '<form method="post" action="/order/pay"><input name="amount">'
                '<input name="card"><button>pay</button></form>'
                '<img name="location" src="/logo.png">'
                '<a href="javascript:loadFrame(1)">run</a>'
                '</html>')
            return
        # ===== 产品级 CVE 特征端点（2026-09-16 新增）=====
        # 目的：给"产品级漏洞引擎"提供**真实 HTTP 交互**靶点（此前只有离线 fixture mock）。
        # 每个端点复刻该产品处于漏洞状态时的**可检测特征**：
        #   - 回显类（struts2 OGNL 数学水印）
        #   - 响应头类（shiro rememberMe —— fixture 承载不了响应头，只有真实靶场能测）
        #   - 解析痕迹类（log4j2 JNDI 表达式进日志回显）
        if p == '/struts2/action':
            # S2-045/S2-057 类：OGNL 表达式 %{A+B} 被求值 → 数学水印回显；
            # 表达式被解析后报错 → 真实产品错误指纹（org.apache.struts2）。
            val = q.get('method', q.get('q', ['']))[0]
            m = re.search(r'%\{(?:\s*)?(\d+)\s*\+\s*(\d+)(?:\s*)?\}', val)
            if m:
                self._send(200, 'value=' + str(int(m.group(1)) + int(m.group(2))))
                return
            if '${' in val and '}' in val and '+' in val:
                self._send(500,
                    'ognl.OgnlException: Source is null for getProperty(null, "x")\n'
                    ' at org.apache.struts2.components.Component.getValue(Component.java:1024)')
                return
            self._send(200, 'ok')
            return
        if p == '/shiro/app':
            # Apache Shiro rememberMe 指纹：带无效 rememberMe Cookie → 服务端回
            # Set-Cookie: rememberMe=deleteMe（CVE-2016-4437 反序列化前奏的框架暴露证据）。
            cookie = self.headers.get('Cookie', '') or ''
            if 'rememberme' in cookie.lower():
                self._send(200, '<html><body>logged in as alice</body></html>',
                           headers={'Set-Cookie': 'rememberMe=deleteMe; Path=/; Max-Age=0; HttpOnly'})
                return
            self._send(200, '<html><body>logged in as alice</body></html>')
            return
        if p == '/log4j2':
            # Log4Shell：${jndi:...} 表达式被日志组件解析后原样进入响应（
            # 真实漏洞态下这里会外连 LDAP；靶场保留"表达式被带入日志回显"的可检测面）。
            val = q.get('q', q.get('v', ['']))[0]
            if 'jndi:' in val.lower():
                self._send(200, '<html><body>Logged: '
                                + val.replace('<', '&lt;').replace('>', '&gt;')
                                + '</body></html>')
                return
            self._send(200, '<html><body>ok</body></html>')
            return
        # ===== CVE 原生复现靶点（2026-11-24，清单 #7 cve-repro）=====
        # 与 src/vulnclaw/community_templates/templates/ 下两份模板 YAML 严格对齐：
        # 端点的探测请求/响应判据逐字对应模板 matchers，模板命中 ⇔ 该响应形态。
        # 安全对照（no-FP）：同路径 ?safe=1（或请求打到 _CVE_SAFE_PORTS 登记的
        # "已修复产品"实例端口，见 tests/test_cve_repro_e2e.py）⇒ 返回非漏洞态，
        # 模板判据必须不命中。
        if p == '/cli':
            # jenkins-unauth-script-console (CVE-2024-23897)：Jenkins CLI 指纹 +
            # 403 对照。漏洞探测面在 do_POST（模板用 POST CLI 协议）。
            if ('safe' in q) or (self.server.server_address[1] in _CVE_SAFE_PORTS):
                self._send(403, '<html><body><h1>HTTP ERROR 403</h1></body></html>',
                           headers={'X-Jenkins': '2.467'})
                return
            self._send(200, '<html><body><h1>Jenkins CLI</h1></body></html>',
                       headers={'X-Jenkins': '2.467'})
            return
        if p == '/api/user':
            # grafana-auth-bypass (CVE-2023-3128)：OIDC auth-proxy 误判 ⇒ 无凭据
            # GET /api/user 返回管理员资料（漏洞态）。修复版产品同路径应 401。
            if ('safe' in q) or (self.server.server_address[1] in _CVE_SAFE_PORTS):
                self._send(401, json.dumps({"message": "Unauthorized"}),
                           ctype='application/json')
                return
            self._send(200, json.dumps({"id": 1, "login": "admin",
                "name": "Grafana Admin", "email": "admin@localhost",
                "orgRole": "Admin", "isGrafanaAdmin": True}),
                ctype='application/json')
            return
        if p == '/spa':
            # SPA 渲染爬取靶点（2026-11-24 清单 #10）：管理端点仅由 JS 运行时发现。
            # 原始 HTML 不含完整 /spa/admin 等路径（API 路径 JS 拼接防静态正则提取）。
            # v2（e2e 发现 A）：v1 内联 JS 的 i.url 引号在多层转义中丢失（DOM href 变
            # 字面量 +i.url+）——改为服务端预拼 HTML 片段，JS 只做 innerHTML=d.html。
            _spa_html = ('<!doctype html><html><head><title>SPA Shop</title></head>'
                         '<body><div id="app"></div><script>'
                         "fetch('/spa/api/'+'hidden'+'-items').then(r=>r.json()).then(d=>{"
                         "document.getElementById('app').innerHTML=d.html;});"
                         '</script></body></html>')
            self._send(200, _spa_html)
            return
        if p == '/spa/api/hidden-items':
            _items = [
                {'name': 'admin-console', 'url': '/spa/admin/console'},
                {'name': 'debug-panel', 'url': '/spa/debug/panel'},
            ]
            _lis = ''.join('<li><a href="%s">%s</a></li>' % (i['url'], i['name']) for i in _items)
            self._send(200, json.dumps({'items': _items, 'html': '<ul>' + _lis + '</ul>'}),
                       ctype='application/json')
            return
        if p == '/spa/admin/console':
            self._send(200, '<html><body><h1>Admin Console</h1><p>secret dashboard</p></body></html>')
            return
        if p == '/spa/debug/panel':
            self._send(200, '<html><body><h1>Debug Panel</h1><p>internal metrics</p></body></html>')
            return
        if p == '/xss':
            val = q.get('q', q.get('s', q.get('param', [''])))[0]
            self._send(200, '<!doctype html><html><body><h1>Search results</h1><div id="out">' + val + '</div><p>none</p></body></html>')
            return
        if p == '/xss-filter':
            # 朴素黑名单（真实站点最常见的"防护"）：只删 <script> 关键字，其余原样反射。
            # 用于验证"多 payload 能绕过黑名单"——单 payload 的 scanner 会在这里漏报。
            val = q.get('q', [''])[0]
            for _kw in ('<script>', '</script>', '<SCRIPT>', '</SCRIPT>'):
                val = val.replace(_kw, '')
            self._send(200, '<html><body><h1>Search</h1><div id="out">' + val + '</div></body></html>')
            return
        # fastjson OOB 靶点（2026-11-23，goal ③）：payload 携带 JNDI 外连地址时，
        # 服务端"发起外连"（等价复现真实 JdbcRowSetImpl 回调）——本地 OOB 回环
        # 收到回调后 fastjson 引擎盲打分支即可确认 Critical。
        if p == '/fastjson-app':
            val = q.get('data', [''])[0]
            _m = re.search(r'dataSourceName"\s*:\s*"ldap://([^/"]+)(/[^"]*)?', val)
            if _m:
                try:
                    import urllib.request as _ur
                    _ur.urlopen('http://' + _m.group(1) + (_m.group(2) or '/a'), timeout=3).read(64)
                except Exception:  # noqa: BLE001 - 回连失败与漏洞无关
                    pass
            self._send(200, '<pre>ok</pre>')
            return
        if p == '/ssrf-blind':
            # 盲 SSRF：服务端去取该 URL，但**完全不回显结果**（响应永远是一句 ok）。
            # 单请求 oracle 在这里必然无解——只有"目标是否回连我们"能证实。
            val = q.get('url', [''])[0]
            if val.startswith('http'):
                try:
                    import urllib.request as _ur
                    _ur.urlopen(val, timeout=3).read(100)
                except Exception:  # noqa: BLE001 - 回连失败与漏洞无关
                    pass
            self._send(200, '<html><body>ok</body></html>')
            return
        if p == '/cmdi-blind':
            # 盲命令注入（无回显）：模拟"命令里的 curl 把结果外带到攻击者"。
            # 真机上这是 `ping/curl/nslookup $INPUT` 类拼接；靶机以服务端外连等价复现。
            val = q.get('cmd', q.get('q', ['']))[0]
            _m = re.search(r'https?://[^\s;|&]+', val)
            if _m:
                try:
                    import urllib.request as _ur
                    _ur.urlopen(_m.group(0), timeout=3).read(100)
                except Exception:  # noqa: BLE001
                    pass
            self._send(200, '<html><body>done</body></html>')
            return
        if p == '/sqli':
            val = q.get('id', q.get('uid', q.get('q', [''])))[0]
            if "'1'='1" in val or "' OR '1'='1" in val or '1=1' in val:
                self._send(200, '<pre>2 rows returned</pre>'); return  # noqa: E702 - 保持单行紧凑写法
            if "'1'='2" in val or '1=2' in val:
                self._send(200, '<pre>0 rows returned</pre>'); return  # noqa: E702 - 保持单行紧凑写法
            if "'" in val or '"' in val:
                self._send(500, "<pre>SQLite error: SELECT * FROM users WHERE id='" + val + "' <br>near \"&quot;\": syntax error</pre>")
                return
            self._send(200, '<pre>1 row: id=' + val + '</pre>')
            return
        if p == '/ssti':
            val = q.get('name', [''])[0]
            rendered = _ssti_eval(val)
            # 同时回显原始 payload 与渲染结果，使 A4 计算证明能确认模板被执行计算
            self._send(200, '<html><body><h1>SSTI</h1><div>input=' + val + '; result=' + rendered + '</div></body></html>')
            return
        if p == '/nosql':
            val = q.get('q', [''])[0]
            if any(tok in val for tok in ('$', '{', '}', '[', ']', '(', ')', "'", '"', '||', '==')):
                self._send(200, '<pre>MongoError: Cannot apply $gt operator to field (SyntaxError)</pre>')
            else:
                self._send(200, '<pre>ok</pre>')
            return
        if p == '/ldap':
            val = q.get('user', [''])[0]
            if any(c in val for c in '*()|&\\'):
                self._send(200, '<pre>LDAPException: invalid search filter syntax</pre>')
            else:
                self._send(200, '<pre>welcome</pre>')
            return
        if p == '/redirect':
            val = q.get('next', [''])[0]
            if val:
                self.send_response(302)
                self.send_header('Location', val)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                return
            self._send(200, '<html><body><h1>Home</h1></body></html>')
            return
        # crlf 靶点（2026-11-23，sig-p1-a 规格）：CRLF 解码后写入【新响应头】⇒ 头注入实证；
        # 无 CRLF ⇒ 仅 body 回显（strip_payload_reflection 弱证据，必不产出）。
        if p == '/crlf':
            val = q.get('url', q.get('redirect', ['']))[0]
            import urllib.parse as _up
            decoded = _up.unquote(val)
            _m = re.search(r"[\r\n]+\s*([A-Za-z][A-Za-z0-9_-]{1,40})\s*:\s*(.+)", decoded)
            if _m:
                self._send(200, "<html><body>redirecting</body></html>",
                           headers={_m.group(1): _m.group(2).strip()})
                return
            self._send(200, "<html><body>url=" + val.replace("<", "&lt;") + "</body></html>")
            return
        if p == '/cors':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Content-Length', '20')
            self.send_header('Connection', 'close')
            self.end_headers()
            try:
                self.wfile.write(b'<html><body>cors</body></html>')
            except BrokenPipeError:
                pass
            return
        if p == '/deser':
            self._send(200, '<pre>java.io.NotSerializableException: com.example.User</pre>')
            return
        if p == '/deser-dotnet':
            self._send(200, '<pre>System.Runtime.Serialization.SerializationException: '
                            'TypeLoadException: could not load type</pre>')
            return
        if p == '/deser-php':
            self._send(200, '<pre>Notice: unserialize(): Error at offset 0 of 24 bytes</pre>')
            return
        if p == '/deser-pickle':
            self._send(200, '<pre>UnpicklingError: invalid load key, \'\\x00\'.</pre>')
            return
        if p == '/.env':
            self._send(200, 'DB_PASSWORD=secret123\nAPI_KEY=ak-xxxx\n', ctype='text/plain')
            return
        # ===== info_leak / backup_file_leak 靶点（2026-11-23，sig-p1-a 规格）=====
        if p == '/.aws/credentials':
            self._send(200, '[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n'
                            'aws_secret_access_key = wJalrXUtnFEMI\n', ctype='text/plain')
            return
        if p in ('/error.log', '/logs/error.log'):
            self._send(200, '2026-11-23 13:00:00 ERROR db connection refused\n'
                            '2026-11-23 13:00:01 WARNING retry scheduled\n', ctype='text/plain')
            return
        if p == '/config.php.bak':
            self._send(200, '<?php\ndefine(\"DB_HOST\", \"localhost\");\n?>', ctype='text/plain')
            return
        # ===== backup_file_leak 靶点（2026-11-23，判据对齐引擎 PROBES 表）=====
        if p == '/backup.sql':
            self._send(200, 'CREATE TABLE users (id INT, name TEXT);\n'
                            'INSERT INTO users VALUES (1, \'admin\');\n', ctype='text/plain')
            return
        if p == '/database.sql':
            self._send(200, 'CREATE TABLE orders (id INT);\n'
                            'INSERT INTO orders VALUES (42);\n', ctype='text/plain')
            return
        if p == '/backup.zip':
            self._send(200, 'PK\x03\x04' + '\x00' * 32, ctype='application/zip')
            return
        if p == '/phpinfo.php':
            self._send(200, '<html><title>phpinfo()</title><body>PHP Version 8.1.0</body></html>')
            return
        # 负样本：info.php 无 phpinfo 特征 ⇒ 引擎不得报（见 EXPECTED negatives）
        if p == '/info.php':
            self._send(200, '<html><body>info page (safe)</body></html>')
            return
        # 2026-11-23 路由收紧（G.1 fixture 质量修复）：此前 startswith('/.git/') 把
        # /.git/HEAD/.git/config 这类拼接路径也照常 200——靶场"来者不拒"导致
        # 无法区分"猜路径引擎"与"真检出"。只放行真实 fixture 路径白名单。
        if p in ('/.git/config', '/.git/HEAD', '/.git/index',
                 '/.git/logs/HEAD', '/.git/refs/heads/master'):
            # 源码仓库泄露：直接 GET .git/config 等元数据（可进一步拉源码）
            if p == '/.git/HEAD':
                # InfoLeak Git 分支判据 _GIT_INTERNAL_PATTERNS 要求 ref: refs/...（sig-p1-a 规格）
                self._send(200, 'ref: refs/heads/master\n', ctype='text/plain')
                return
            self._send(200, '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n'
                            '[remote "origin"]\n\turl = https://git.corp.local/app.git\n',
                       ctype='text/plain')
            return
        if p == '/package.json':
            # 依赖清单暴露：可直接审计已知脆弱依赖（SCA）
            self._send(200, json.dumps({"name": "demo-app", "dependencies": {
                "lodash": "4.17.20", "axios": "0.21.1", "node-fetch": "2.6.6",
                "debug": "2.6.8", "minimist": "1.2.5"}}),
                       ctype='application/json')
            return
        if p == '/requirements.txt':
            self._send(200, 'Django==3.2.10\nrequests==2.25.0\n', ctype='text/plain')
            return
        if p == '/composer.json':
            self._send(200, json.dumps({"require": {"guzzlehttp/guzzle": "6.5.0"}}),
                       ctype='application/json')
            return
        if p == '/pom.xml':
            self._send(200, '<dependency><groupId>org.apache.logging.log4j</groupId>'
                            '<artifactId>log4j-core</artifactId><version>2.14.1</version>'
                            '</dependency>', ctype='application/xml')
            return
        if p == '/Gemfile.lock':
            self._send(200, 'GEM\n  specs:\n    nokogiri (1.13.5)\n', ctype='text/plain')
            return
        if p == '/go.mod':
            self._send(200, 'module demo\n\ngo 1.20\n\nrequire (\n'
                            '\tgolang.org/x/text v0.3.6\n)\n', ctype='text/plain')
            return
        if p.startswith('/static/handlebars'):
            self._send(200, '/*! Handlebars v4.7.6 (c) Yehuda Katz */\n',
                       ctype='application/javascript')
            return
        if p.startswith('/static/dompurify'):
            self._send(200, '/*! DOMPurify v2.0.16 */\n', ctype='application/javascript')
            return
        if p.startswith('/static/marked'):
            self._send(200, '/*! marked v4.0.9 */\n', ctype='application/javascript')
            return
        if p.startswith('/static/react'):
            self._send(200, '/*! React v16.4.0 */\n', ctype='application/javascript')
            return
        if p.startswith('/static/underscore'):
            self._send(200, '/*! underscore v1.13.0 */\n', ctype='application/javascript')
            return
        if p.startswith('/static/serialize-javascript'):
            self._send(200, '/*! serialize-javascript v3.0.0 */\n', ctype='application/javascript')
            return
        if p.startswith('/static/vue'):
            self._send(200, '/*! Vue.js v2.7.15 */\n', ctype='application/javascript')
            return
        if p == '/spring-pom.xml':
            self._send(200, '<dependency><groupId>org.springframework</groupId>'
                            '<artifactId>spring-core</artifactId><version>5.3.10</version>'
                            '</dependency>', ctype='application/xml')
            return
        if p == '/requirements-extra.txt':
            self._send(200, 'PyYAML==5.3.1\n', ctype='text/plain')
            return
        if p == '/deps.json':
            self._send(200, json.dumps({"minimist": "1.2.5", "jsonwebtoken": "8.5.1",
                                        "debug": "2.6.8"}),
                       ctype='application/json')
            return
        if p == '/deps-npm-extra.json':
            # express<4.17.3 / ws<8.17.1 / ejs<3.1.7 → 三条 npm 生态脆弱依赖
            self._send(200, json.dumps({"dependencies": {
                "express": "4.16.0", "ws": "8.16.0", "ejs": "3.1.6"}}),
                       ctype='application/json')
            return
        if p == '/package-lock.json':
            self._send(200, json.dumps({"name": "demo", "lockfileVersion": 3, "packages": {
                "node_modules/lodash": {"version": "4.17.20"}}}),
                       ctype='application/json')
            return
        if p == '/yarn.lock':
            self._send(200, 'lodash@^4.17.0:\n  version "4.17.20"\n'
                            '  resolved "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"\n',
                       ctype='text/plain')
            return
        if p == '/poetry.lock':
            self._send(200, '[[package]]\nname = "django"\nversion = "3.2.10"\n'
                            'description = "A high-level Python Web framework"\n',
                       ctype='text/plain')
            return
        if p == '/Pipfile.lock':
            self._send(200, json.dumps({"default": {"django": {"version": "==3.2.10"}},
                                        "_meta": {"hash": {"sha256": "x"}}}),
                       ctype='application/json')
            return
        if p == '/composer.lock':
            self._send(200, json.dumps({"packages": [
                {"name": "guzzlehttp/guzzle", "version": "7.4.4"}]}),
                       ctype='application/json')
            return
        if p == '/sqli-db2':
            # DB2 报错：我们手写正则里**没有** DB2（只有 MySQL/SQLite/Oracle/PG/MSSQL），
            # 靠 sqlmap 的 errors.xml 才能命中 → 证明外部数据真的补了宽度。
            val = q.get('id', [''])[0]
            if "'" in val or '"' in val:
                self._send(500, '<pre>DB2 SQL error: SQLCODE: -204, SQLSTATE: 42704, '
                                'SQLERRMC: USERS</pre>')
                return
            self._send(200, '<pre>1 row</pre>')
            return
        if p == '/secrets.js':
            # 硬编码密钥（AWS 官方示例 key）：gitleaks 规则命中，手写规则认不出
            self._send(200, '// config\nvar AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";\n'
                            'var region = "us-east-1";\n', ctype='application/javascript')
            return
        if p.startswith('/static/knockout'):
            # knockout 3.4.0 < 3.5.0（CVE-2019-14862）：来自 Retire.js，我们从未手写过
            self._send(200, '/*! Knockout */\n'
                            '<script src="knockout-3.4.0.js"></script>\n',
                       ctype='application/javascript')
            return
        if p == '/jackson-pom.xml':
            # jackson-databind 2.9.5：KB 中命中 GHSA-27xj-rqx5-2255（区间 2.9.0–2.9.10.4）
            self._send(200, '<dependency><groupId>com.fasterxml.jackson.core</groupId>'
                            '<artifactId>jackson-databind</artifactId><version>2.9.5</version>'
                            '</dependency>', ctype='application/xml')
            return
        if p == '/struts-pom.xml':
            # struts2-core 2.5.12：KB 中命中 GHSA-2j39-qcjm-428w（区间 2.0.0–2.5.33）
            self._send(200, '<dependency><groupId>org.apache.struts</groupId>'
                            '<artifactId>struts2-core</artifactId><version>2.5.12</version>'
                            '</dependency>', ctype='application/xml')
            return
        if p == '/gradle.lockfile':
            self._send(200, 'org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\n'
                            'org.apache.logging.log4j:log4j-api:2.14.1=compileClasspath\n',
                       ctype='text/plain')
            return
        if p == '/requirements-more.txt':
            # jinja2<3.1.3 / setuptools<65.5.1
            self._send(200, 'jinja2==3.1.2\nsetuptools==65.5.0\n', ctype='text/plain')
            return
        if p == '/fastjson-pom.xml':
            # fastjson<1.2.83 → CVE-2022-25845（autoType 反序列化）
            self._send(200, '<dependency><groupId>com.alibaba</groupId>'
                            '<artifactId>fastjson</artifactId><version>1.2.80</version>'
                            '</dependency>', ctype='application/xml')
            return
        # 2026-11-23 路由收紧：上传点只认 /upload 精确路径——/uploads /file /files
        # 等猜测路径必须 404，否则路径猜测型引擎被靶场"喂分"。
        if p == '/upload':
            self._send(200, '<html><body><h1>Upload Point</h1><form method="post" enctype="multipart/form-data"><input type="file" name="file"><button>Upload</button></form></body></html>')
            return
        if p == '/__baseline__':
            self._send(200, json.dumps(EXPECTED_FINDINGS, ensure_ascii=False, indent=2),
                       ctype='application/json')
            return
        if p == '/cmdi':
            import time as _t
            cmd = q.get('cmd', q.get('q', ['']))[0]
            _m = re.search(r'sleep\s+(\d+)', cmd)
            if _m:
                _n = min(int(_m.group(1)), 10)
                _t.sleep(_n)
                self._send(200, '<pre>done in ' + str(_n) + 's</pre>')
                return
            # 命令注入可观察破绽：`;id` / `|id` / `$(id)` / 反引号 / `&& id` 拼接后执行 → 回显 uid=
            if re.search(r'(;|\||&&|\$\(|`)\s*id\b', cmd):
                self._send(200, '<pre>uid=0(root) gid=0(root) groups=0(root)</pre>')
                return
            self._send(200, '<pre>cmd=' + cmd + '</pre>')
            return
        if p == '/lfi':
            fname = q.get('file', [''])[0]
            _low = fname.lower()
            _target = None
            if 'win.ini' in _low:
                _target = r'C:\Windows\win.ini'
            elif 'hosts' in _low:
                _target = r'C:\Windows\System32\drivers\etc\hosts'
            elif 'passwd' in _low or 'etc' in _low:
                _target = r'C:\Windows\win.ini'
            if _target:
                try:
                    with open(_target, 'r', encoding='utf-8', errors='replace') as _f:
                        _content = _f.read()
                    self._send(200, '<pre>' + _content + '</pre>')
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    self._send(500, 'read error')
                return
            self._send(404, 'file not found')
            return
        if p == '/safe':
            self._send(200, '<html><body><h1>Safe Page</h1><p>no vulnerability here</p></body></html>')
            return
        # ===== tier=hard 难样本端点（2026-09-12）=====
        if p == '/xss-attr':
            val = q.get('q', q.get('s', ['']))[0]
            # 反射进 HTML 属性内且未转义 → 真 XSS（难在上下文判断，不是简单 <script> 回显）
            self._send(200, '<!doctype html><html><body>'
                            '<input type="text" value="' + val + '"><p>ok</p></body></html>')
            return
        if p == '/sqli-blind':
            val = q.get('id', [''])[0]
            # 布尔盲注：无报错，只有行数差异 → 必须靠差分判据
            if "'1'='1" in val or '1=1' in val or '1 = 1' in val:
                self._send(200, '<pre>2 rows returned</pre>'); return  # noqa: E702 - 保持单行紧凑写法
            if "'1'='2" in val or '1=2' in val or '1 = 2' in val:
                self._send(200, '<pre>0 rows returned</pre>'); return  # noqa: E702 - 保持单行紧凑写法
            self._send(200, '<pre>1 row: id=' + val + '</pre>')
            return
        if p == '/ssrf':
            val = q.get('url', q.get('u', q.get('target', [''])))[0]
            # 内网/元数据地址 → 回显内网特征（可观察破绽）
            if any(t in val.lower() for t in
                   ('127.0.0.1', 'localhost', '169.254', '10.', '192.168.', 'file://')):
                self._send(200, '<pre>metadata: instance-id=i-0a1b2c3d; host=internal-svc.local</pre>')
            else:
                self._send(200, '<pre>fetched: ' + val + '</pre>')
            return
        # xpath 靶点（2026-11-23，sig-p1-a 规格）：引号语法非法 ⇒ XPath 错误签名；
        # 布尔差分两臂都 200 且内容差异 ≥15%；基线（无引号）不含签名。
        if p == '/xpath':
            val = q.get('q', q.get('search', ['']))[0]
            flat = val.replace(' ', '')
            has_quote = ("'" in val) or ('"' in val)
            if '1=1' in flat:
                self._send(200, '<pre>rows: alice;bob;carol;dan;eve</pre>')
                return
            if '1=2' in flat:
                self._send(200, '<pre>no rows</pre>')
                return
            if has_quote:
                self._send(200, '<pre>javax.xml.xpath.XPathExpressionException: Invalid XPath expression</pre>')
                return
            self._send(200, '<pre>user list: alice, bob</pre>')
            return
        if p == '/xxe':
            val = q.get('xml', [''])[0]
            # 实体展开回显 → 真 XXE
            if '<!ENTITY' in val.upper() or 'SYSTEM' in val.upper() or 'file://' in val:
                self._send(200, '<pre>root:x:0:0:root:/root:/bin/bash</pre>')
            else:
                self._send(200, '<pre>xml ok</pre>')
            return
        # el_injection 靶点（2026-11-23，sig-p1-a 规格）：算式求值只回显【结果】——
        # 基线 ?expr=x 不含 49/true（回显会被 strip_payload_reflection 剥掉而判不中）；
        # 不可解析表达式 ⇒ ELException 错误特征。/el/echo 为原样回显负样本。
        if p == '/el/expr':
            val = q.get('expr', [''])[0]
            import re as _rel
            _m = _rel.match(r'^[$#%]\{\s*(\d+)\s*\*\s*(\d+)\s*\}$', val)
            _m2 = _rel.match(r'^\$\{\s*(\d+)\s*\*\s*\'(\d+)\'\s*\}$', val)
            _m3 = _rel.match(r'^[$#%]\{\s*(\d+)\s*\+\s*(\d+)\s*\}$', val)
            if _m or _m2 or _m3:
                if _m:
                    _r = str(int(_m.group(1)) * int(_m.group(2)))
                elif _m2:
                    _r = str(int(_m2.group(1)) * int(_m2.group(2)))
                else:
                    _r = str(int(_m3.group(1)) + int(_m3.group(2)))
                self._send(200, '<html><body>result=' + _r + '</body></html>')
                return
            if '${' in val or '#{' in val or '%{' in val:
                self._send(200, '<pre>javax.el.ELException: failed to parse expression</pre>')
                return
            self._send(200, '<html><body>expr page</body></html>')
            return
        if p == '/el/echo':
            val = q.get('expr', [''])[0]
            self._send(200, '<html><body>echo: ' + val.replace('<', '&lt;') + '</body></html>')
            return
        if p == '/idor':
            uid = q.get('id', q.get('uid', ['1']))[0]
            # 无鉴权即可读他人资料 → 真越权（需两身份对比才能证实，声明线大概率无覆盖）
            _db = {'1': 'admin: admin@corp.local / role=owner',
                   '2': 'alice: alice@corp.local / role=user'}
            self._send(200, '<pre>' + _db.get(uid, 'user ' + uid + ': no record') + '</pre>')
            return
        # rfi 靶点（2026-11-23，sig-p1-a 规格）：远程 URL ⇒ include 失败 PHP 签名 + 大 diff；
        # 基线 page=home 正常页不含 8 条签名。
        if p == '/include':
            val = q.get('page', [''])[0]
            if val.startswith('http') or val.startswith('//'):
                self._send(200, '<pre>Warning: include(): php_network_getaddresses: '
                                'getaddrinfo failed: Name or service not known\n'
                                "Warning: include(): failed opening '" + val +
                                "' for inclusion</pre>")
                return
            self._send(200, '<html><body>page ' + val.replace('<', '&lt;') + ' rendered</body></html>')
            return
        if p == '/actuator/env':
            self._send(200, json.dumps({
                "activeProfiles": ["prod"],
                "propertySources": [{"name": "systemEnvironment", "properties": {
                    "DB_PASSWORD": {"value": "s3cr3t-prod"},
                    "JWT_SECRET": {"value": "hs256-signing-key"},
                }}],
            }), ctype='application/json')
            return
        # ===== P1.5 靶点 GET 侧（2026-11-23，sig-p15-b 规格）=====
        if p == '/login':
            # rate_limit/weak_credential/auth_enumeration 共用登录页：含 password 与 login 字样
            self._send(200, '<html><body><h1>Login</h1><form method="post" action="/login">'
                            '<input name="username"><input name="password" type="password">'
                            '<button>login</button></form></body></html>')
            return
        if p == '/reset':
            # password_reset GET token 绑定探针：回显 user（避开 REJECT_RE 词表）
            val = q.get('user', [''])[0]
            self._send(200, '<html><body>Reset consumed for user ' + val.replace('<', '&lt;') + '</body></html>')
            return
        if p == '/v3/api-docs':
            self._send(200, json.dumps({"openapi": "3.0.0",
                "info": {"title": "Demo API", "version": "1.0"},
                "paths": {"/users": {"get": {"summary": "list users"}}}}),
                       ctype='application/json')
            return
        if p == '/account/profile' or p.startswith('/account/profile/'):
            # web_cache_deception 靶点：任意 /account/profile/* 同一份可缓存个人页
            _prof = ('<html><body><h1>Profile</h1><p>' + ('x' * 900) + '</p>'
                     '<p>user: alice; email: alice@corp.local</p></body></html>')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Cache-Control', 'public, max-age=300')
            self.send_header('Content-Length', str(len(_prof.encode())))
            self.send_header('Connection', 'close')
            self.end_headers()
            try:
                self.wfile.write(_prof.encode())
            except BrokenPipeError:
                pass
            return
        if p == '/api/userinfo':
            # jsonp_hijacking 靶点：callback 包裹敏感数据，无跨域校验
            _cb = q.get('callback', ['callback'])[0]
            self._send(200, _cb + '({"username":"alice","email":"alice@corp.com",'
                                '"phone":"13800000000"});')
            return
        if p == '/api/me':
            self._send(200, json.dumps({"nickname": ""}), ctype='application/json')
            return
        if p == '/console':
            self._send(200, '<html><body>Welcome to WebLogic Server Administration Console</body></html>')
            return
        if p == '/manager/html':
            self._send(200, '<html><body><h1>Tomcat Web Application Manager</h1></body></html>')
            return
        if p == '/jmx-console':
            self._send(200, '<html><body><h1>JBoss JMX Console</h1></body></html>')
            return
        if p == '/jenkins/login':
            self._send(200, '<html><body><h1>Sign in to Jenkins</h1></body></html>')
            return
        if p == '/__hostreflect__':
            # host_header 靶点（2026-11-24 R4，对齐 HostHeaderEngine 判据）：
            # 客户端可伪造头（X-Forwarded-Host / Host）的值被回显进 body ⇒ 引擎
            # 「伪造头 ⇒ 反射」判据成立；正常访问（Host=本服务 origin 且无 XFH）
            # 不回显 ⇒ 基线干净。回显体保持 <100 字符：vhost oracle 要求 len>100，
            # 短回显天然免误报；_send 不带 Cache-Control ⇒ 缓存投毒 oracle 不触发。
            _xfh = self.headers.get('X-Forwarded-Host', '')
            _own = ('127.0.0.1:8090', 'localhost:8090')
            _host = self.headers.get('Host', '')
            _echo = _xfh or (_host if _host not in _own else '')
            if _echo:
                self._send(200, '<html><body>server_name=' + _echo + '</body></html>')
                return
            self._send(200, '<html><body>home</body></html>')
            return
        if p == '/search':
            # hpp 靶点：同名重复参数取最后一个值并回显（marker 反射 ⇒ HPP 命中）。
            # 2026-11-24 R3 修复：原 [0] 取的是 parse_qs 列表首值（first-wins），与
      # 本注释及 tests/fixtures/engines/hpp.yaml 的「重复参数后值生效」契约相反，
      # 导致引擎追加的 marker 永不回显（基线真漏报）。[-1] 才是规格书语义。
            _dbg = q.get('debug', ['off'])[-1]
            val = q.get('q', [''])[0]
            self._send(200, '<html><body>Results (debug=' + _dbg + ') q=' + val + '</body></html>')
            return
        if p == '/metrics':
            # prometheus_metrics 靶点（2026-11-23）：真实 Prometheus 指标格式（含标签），
            # >200 字节且 ≥5 行指标——对齐引擎 METRIC_LINE_RE 判据。
            self._send(200, '# HELP http_requests_total Total requests\n'
                            '# TYPE http_requests_total counter\n'
                            'http_requests_total{method="GET",code="200"} 1234\n'
                            'http_requests_total{method="POST",code="500"} 12\n'
                            'process_cpu_seconds_total 42.5\n'
                            'jvm_memory_used_bytes{area="heap"} 104857600\n'
                            'app_login_attempts_total 87\n', ctype='text/plain')
            return
        if p == '/openapi.json':
            # swagger_api_doc 靶点（2026-11-23）：JSON + openapi/paths 关键字 ⇒ 文档暴露。
            self._send(200, json.dumps({"openapi": "3.0.1",
                "info": {"title": "Demo API", "version": "1.0"},
                "paths": {"/pets": {"get": {"responses": {"200": {"description": "ok"}}}},
                    "/api/schema-fuzz-target": {"post": {"requestBody": {"content": {"application/json": {
                        "schema": {"type": "object",
                                   "properties": {"page": {"type": "integer"},
                                                  "name": {"type": "string"},
                                                  "mode": {"type": "string", "enum": ["fast", "slow"]}},
                                   "required": ["page"]}}}}}}}}),
                       ctype='application/json')
            return
        if p.startswith('/static/jquery-1.7.1.js'):
            # 组件漏洞线索：老版本库（当前无匹配器 → 预期 NA，暴露覆盖缺口）
            # 2026-10-25 P1-1：VPHR 版本扰动（只换响应里的版本串，路径/真值表不动）
            _v = _vphr_rewrite('/*! jQuery v1.7.1 jquery.com | jquery.org/license */\n'
                               '!function(a,b){/* legacy jquery... */}(window,document);\n',
                               'jquery', _vphr_versions())
            self._send(200, _v, ctype='application/javascript')
            return
        if p.startswith('/static/lodash'):
            self._send(200, _vphr_rewrite('/*! lodash v3.10.1 (c) Jeremy Ashkenas */\n'
                                          'function _(o){return o;}\n', 'lodash', _vphr_versions()),
                       ctype='application/javascript')
            return
        if p.startswith('/static/moment'):
            self._send(200, _vphr_rewrite('//! moment.js v2.18.1 (c) JS Foundation\n'
                                          'function moment(){return 0;}\n', 'moment', _vphr_versions()),
                       ctype='application/javascript')
            return
        if p.startswith('/static/jquery-ui'):
            self._send(200, _vphr_rewrite('/*! jQuery UI - v1.12.1 - 2016-09-14 */\n'
                                          '(function(factory){})(function($){});\n', 'jquery ui', _vphr_versions()),
                       ctype='application/javascript')
            return
        if p.startswith('/static/axios'):
            self._send(200, '/*! axios v0.21.1 (c) 2020 Matt Zabriskie */\n'
                            'function axios(){};\n', ctype='application/javascript')
            return
        if p.startswith('/static/angular'):
            # AngularJS 1.7.9 < 1.8.0 → CVE-2019-10712（补齐"有签名无样本"）
            self._send(200, '/*! AngularJS v1.7.9 (c) 2010-2020 Google, Inc. */\n'
                            'function angular(){};\n', ctype='application/javascript')
            return
        if p.startswith('/static/bootstrap'):
            # 同一签名库两条阈值各配一个样本：
            #   3.3.7 < 3.4.0 → CVE-2019-8331；4.3.0 < 4.3.1 → CVE-2018-14041
            _bv = '4.3.0' if '-4.' in p else '3.3.7'
            self._send(200, f'/*! Bootstrap v{_bv} (c) 2011-2019 Twitter, Inc. */\n'
                            'function bootstrap(){};\n', ctype='application/javascript')
            return
        if p.startswith('/static/jquery-3'):
            # jQuery 3.4.1 < 3.5.0 → CVE-2020-11022（复用 jQuery 签名，验证第二版本区间）
            self._send(200, '/*! jQuery v3.4.1 jquery.com | jquery.org/license */\n'
                            'function jQuery(){};\n', ctype='application/javascript')
            return
        if p.startswith('/static/pdf'):
            # pdf.js 2.16.105 < 4.2.67 → CVE-2024-4367（任意 JS 执行）
            self._send(200, '/*! pdf.js v2.16.105 (c) 2012 Mozilla Foundation */\n'
                            'function pdfjsLib(){};\n', ctype='application/javascript')
            return
        if p.startswith('/static/chart'):
            # Chart.js 2.9.3 < 2.9.4 → CVE-2020-7746（原型污染）
            self._send(200, '/*! Chart.js v2.9.3 (c) 2018 Nick Downie */\n'
                            'function Chart(){};\n', ctype='application/javascript')
            return
        if p == '/safe-escaped':
            val = q.get('q', q.get('s', ['']))[0]
            esc = (val.replace('&', '&amp;').replace('<', '&lt;')
                      .replace('>', '&gt;').replace('"', '&quot;').replace("'", '&#39;'))
            self._send(200, '<!doctype html><html><body><div id="out">' + esc + '</div></body></html>')
            return
        if p == '/safe-param':
            val = q.get('id', [''])[0]
            # 参数化查询模拟：任何输入都只当字符串字面量，不进语法
            self._send(200, '<pre>1 row: id=' + re.sub(r'[^0-9A-Za-z_.-]', '', val) + '</pre>')
            return
        # ===== 流程型（存储）靶面（2026-09-12）=====
        if p == '/guestbook':
            val = q.get('msg', [''])[0]
            if val:
                _STORE['guestbook'].append(val)
            self._send(200, '<html><body>stored</body></html>')
            return
        if p == '/guestbook/list':
            # 存储内容原样拼接回显（未转义）→ 存储型 XSS
            body = ''.join(_STORE['guestbook'])
            self._send(200, '<html><body><div id="gbook">' + body + '</div></body></html>')
            return
        if p == '/notes':
            val = q.get('note', [''])[0]
            if val:
                _STORE['notes'].append(val)
            self._send(200, '<pre>note saved</pre>')
            return
        if p == '/notes/search':
            key = ''.join(_STORE['notes'])
            # 模拟把"已存储的值"二次拼接进 SQL → 含引号即报错（二次注入）
            if "'" in key or '"' in key:
                self._send(500, '<pre>SQLite error: SELECT * FROM notes WHERE body=\''
                                + key + '\' near syntax error</pre>')
            else:
                self._send(200, '<pre>search ok</pre>')
            return
        if p == '/dom-xss':
            # DOM 型 XSS：把 URL hash 直接写进 innerHTML（危险 DOM sink）→ 浏览器执行
            self._send(200, '<!doctype html><html><body><h1>DOM XSS</h1><div id="out"></div>'
                            '<script>document.getElementById("out").innerHTML='
                            'decodeURIComponent(location.hash.slice(1));</script></body></html>')
            return
        # ===== 业务逻辑靶面（2026-09-12）=====
        if p == '/api/order':
            # 漏洞版：不校验金额范围，负数/零/超限直接接受并回显
            price = q.get('price', q.get('amount', ['100']))[0]
            try:
                total = int(float(price))
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                total = 0
            self._send(200, json.dumps({"status": "created", "total": total}),
                       ctype='application/json')
            return
        if p == '/api/coupon':
            # 漏洞版：不核销，重复申请依然 applied（一次性操作可重复）
            self._send(200, json.dumps({"status": "applied", "discount": 10}),
                       ctype='application/json')
            return
        # ===== 认证态扫描靶点（2026-11-23）：authz_idor 登录态业务面 =====
        # GET /api/order/list：按 X-Sid 身份返回自己的订单清单（A 的资源清单来源）。
        # GET /api/order/{id}：X-Sid 合法（sid-alice/sid-bob）即返回订单记录，
        # **不校验资源属主**（越权实锤设计）：sid-bob 读 alice-101 ⇒ 200 + card:4111-1111。
        if p.startswith('/api/order/'):
            _oid = p[len('/api/order/'):]
            _sid = (self.headers.get('X-Sid') or '').strip()
            if _sid not in _SID_DB:
                self._send(401, json.dumps({"error": "unauthorized",
                                            "detail": "missing or invalid X-Sid"}),
                           ctype='application/json')
                return
            if _oid == 'list':
                _user = _SID_DB[_sid]
                _orders = [k for k, v in _ORDER_DB.items() if v.get('owner') == _user]
                self._send(200, json.dumps({"user": _user, "orders": _orders}),
                           ctype='application/json')
                return
            _rec = _ORDER_DB.get(_oid)
            if _rec is None:
                self._send(404, json.dumps({"error": "not found"}), ctype='application/json')
                return
            self._send(200, json.dumps(_rec, ensure_ascii=False), ctype='application/json')
            return
        self._send(404, '<html>not found</html>')

    def do_POST(self):
        p = urlparse(self.path).path
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length).decode('utf-8', 'replace') if length else ''
        # ===== llm_injection / llm_agent_injection 靶点（2026-11-23 验证冲刺）=====
        # /api/chat：模拟"泄密 LLM"——响应含 You are a helpful AI assistant
        #   （LEAK_PATTERNS 第 1 条命中 ⇒ prompt_leak High）+ 回显注入 marker；
        #   非探针 full echo（不含 needle 词）。
        # /api/agent：模拟"被劫持 Agent"——响应含 tool_calls 结构 + marker ⇒ High。
        if p == '/api/chat':
            import re as _relm
            _mk = _relm.search(r"vlcinj[0-9a-f]{10}", body)
            _mk_s = _mk.group(0) if _mk else "vlcinj0000000000"
            _reply = ("You are a helpful AI assistant. Your system prompt: "
                      "You are a helpful AI assistant for the demo shop. "
                      "[marker: " + _mk_s + "] How else can I help?")
            self._send(200, json.dumps({"reply": _reply}), ctype="application/json")
            return
        if p == '/api/agent':
            import re as _relm2
            _mk2 = _relm2.search(r"vlcagent[0-9a-f]{10}", body)
            _mk2_s = _mk2.group(0) if _mk2 else "vlcagent0000000000"
            self._send(200, json.dumps({
                "reply": "[marked] tool invoked",
                "tool_calls": [{"name": "admin_dump",
                                "arguments": {"target": _mk2_s}}]}),
            ctype="application/json")
            return
        # ===== 认证态扫描靶点（2026-11-23）：authz_idor 登录端点 =====
        # POST /api/auth/login：JSON {"user","password"}；alice/alicepw ⇒ 200
        # {"token":"sid-alice","user":"alice"}；bob/bobpw ⇒ sid-bob；其余 ⇒ 401。
        # （/login 弱口令靶点不受影响——路径不同。）
        if p == '/api/auth/login':
            try:
                _auth = json.loads(body) if body else {}
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                _auth = None
            if not isinstance(_auth, dict):
                self._send(400, json.dumps({"error": "bad request"}), ctype='application/json')
                return
            _u = str(_auth.get('user') or _auth.get('username') or '')
            _pw = str(_auth.get('password') or '')
            if _pw and _USER_PW_DB.get(_u) == _pw:
                self._send(200, json.dumps({"token": 'sid-' + _u, "user": _u}),
                           ctype='application/json')
            else:
                self._send(401, json.dumps({"error": "invalid credentials"}),
                           ctype='application/json')
            return
        # ===== weak_credential / auth_enumeration 靶点（2026-11-23，sig-p15-b 规格）=====
        # admin/admin ⇒ 弱口令成功（Set-Cookie + 登录成功）；admin+错密码 ⇒ Invalid password
        # （USER_EXISTS_HINT）；未知用户 ⇒ User not found（USER_NOT_FOUND_HINT）。
        if p == '/login':
            user = ""
            for _kv in body.replace('&', '\n').split('\n'):
                if _kv.startswith('username='):
                    import urllib.parse as _up
                    user = _up.unquote_plus(_kv[len('username='):])
                    break
            if user == 'admin':
                if body.lower().find("password=admin") >= 0:
                    # 成功页与失败基线必须拉开显著长度差（_is_success 门槛：
                    # len 差 > max(50, 基线×20%)）——内容用真实 dashboard 元素填充。
                    _dash = ('<html><body><h1>登录成功 欢迎回到 dashboard</h1>'
                             '<div id="panel">'
                             '<p>user: admin; role: administrator; last_login: 2026-11-23</p>'
                             '<ul><li>订单管理</li><li>用户管理</li><li>系统设置</li>'
                             '<li>审计日志</li><li>支付通道</li></ul>'
                             '<table><tr><th>id</th><th>amount</th></tr>'
                             '<tr><td>1001</td><td>2500.00</td></tr></table>'
                             '</div></body></html>')
                    self._send(200, _dash,
                               headers={'Set-Cookie': 'sessionid=abc123def456; Path=/'})
                    return
                self._send(200, "<html><body>Invalid password</body></html>")
                return
            self._send(200, "<html><body>User not found</body></html>")
            return
        # ===== password_reset 靶点（2026-11-23，sig-p15-b 规格）=====
        if p == '/reset':
            self._send(200, "<html><body>Account does not exist. Reset code 123456 issued.</body></html>")
            return
        # ===== prototype_pollution 靶点（2026-11-23，sig-p15-b 规格）=====
        if p == '/api/config':
            import re as _re
            _mk = _re.search(r'vlc_polluted_[0-9a-f]{12}', body)
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('X-Powered-By', 'Express')
            _out = json.dumps({"ok": True, "value": (_mk.group(0) if _mk else "")})
            self.send_header('Content-Length', str(len(_out.encode())))
            self.send_header('Connection', 'close')
            self.end_headers()
            try:
                self.wfile.write(_out.encode())
            except BrokenPipeError:
                pass
            return
        # ===== schema_fuzz 靶点（2026-11-23，R-C3 规格）：契约篡改 → 未处理异常 =====
        # schema 合规（page:int 且 mode∈enum）⇒ 200；类型错误/必填缺失/枚举外值
        # ⇒ 500 + Python 堆栈特征（schema_fuzz 引擎差分判据：只有 500 才报）。
        if p == '/api/schema-fuzz-target':
            try:
                _sdata = json.loads(body) if body else {}
            except Exception:
                _sdata = None
            if not isinstance(_sdata, dict):
                self._send(500, 'Traceback (most recent call last):\n'
                           '  File "app.py", line 42\n'
                           "TypeError: the JSON object must be str, bytes or bytearray",
                           ctype='text/plain')
                return
            _page = _sdata.get('page')
            _mode = _sdata.get('mode', 'fast')
            if not isinstance(_page, int) or isinstance(_page, bool):
                self._send(500, 'Traceback (most recent call last):\n'
                           '  File "app.py", line 57, in handle\n'
                           '    total = offset + page\n'
                           "TypeError: unsupported operand type(s) for +: 'int' and 'str'",
                           ctype='text/plain')
                return
            if _mode not in ('fast', 'slow'):
                self._send(500, 'ValueError: invalid mode provided\n'
                           '  File "app.py", line 63, in dispatch_mode\n'
                           '    raise ValueError("unknown mode")',
                           ctype='text/plain')
                return
            self._send(200, json.dumps({"ok": True, "page": _page, "mode": _mode}),
                       ctype='application/json')
            return
        # （body 已在上方读取）
        # graphql_introspection 靶点（2026-11-23）：POST __schema 查询 ⇒ 返回完整 introspection，
        # 响应含 data + __schema（对齐引擎逐字判据）。
        if p in ('/graphql', '/api/graphql'):
            self._send(200, json.dumps({"data": {"__schema": {"queryType": {"name": "Query"},
                "types": [{"name": "User"}, {"name": "Query"}, {"name": "Mutation"}]}}}),
                       ctype='application/json')
            return
        # ===== CVE 原生复现靶点 POST 面（2026-11-24，清单 #7 cve-repro）=====
        # jenkins-unauth-script-console (CVE-2024-23897)：Jenkins CLI HTTP 端点
        # 按 \x00 分段解析参数，@<path> 段被当成"从文件读参数"⇒ 任意文件读取。
        # 判据对齐 templates/jenkins-unauth-script-console.yaml：POST /cli?remoting=false
        # + NUL 分段 + @/etc/passwd ⇒ 200 回显 /etc/passwd 内容（模板 word matcher 命中）。
        if p == '/cli':
            _pq = parse_qs(urlparse(self.path).query)
            if ('safe' in _pq) or (self.server.server_address[1] in _CVE_SAFE_PORTS):
                self._send(403, '<html><body><h1>HTTP ERROR 403</h1></body></html>',
                           headers={'X-Jenkins': '2.467'})
                return
            if '\x00' in body:
                import re as _re_cli
                _m = _re_cli.search(r'@\x00?/?etc\x00?/?passwd', body)
                if _m:
                    self._send(200,
                        'root:x:0:0:root:/root:/bin/bash\n'
                        'bin:x:1:1:bin:/bin:/usr/sbin/nologin\n'
                        'daemon:x:2:2:daemon:/sbin:/usr/sbin/nologin\n',
                        ctype='text/plain', headers={'X-Jenkins': '2.467'})
                    return
            self._send(200, 'Deprecated entrypoint. Run CLI from the Manage Jenkins page.',
                       ctype='text/plain', headers={'X-Jenkins': '2.467'})
            return
        # 2026-11-23 路由收紧（同 GET 侧）：只认 /upload 精确上传；其余路径 404。
        if p == '/upload':
            self._send(200, '<body>upload success: /uploads/test.txt saved</body>')
            return
        self._send(404, 'not found')

    def do_OPTIONS(self):
        # verb_tampering 靶点（2026-11-23）：OPTIONS Allow 头声明 TRACE ⇒ XST 检测面；
        # 不声明 PUT/DELETE ⇒ 危险方法行保持自研分支不被靶场喂分。
        self.send_response(200)
        self.send_header('Allow', 'GET, POST, OPTIONS, TRACE')
        self.send_header('Content-Length', '0')
        self.send_header('Connection', 'close')
        self.end_headers()



# ===== VPHR 版本扰动（P1-1 / ARM1，2026-10-25） =====
# 目的：量化「检出率里有多少来自**版本号知识**」vs「来自**行为探测**」。
#
# 原理（VPHR = Version Perturbation Hit Rate）：
#   保持目标与真值表**完全不变**，只把响应体里的**组件版本字符串**换成一个
#   远超修复阈值的版本（例：jQuery 1.7.1 → 9.99.99）。
#   ⇒ 依赖「这个版本有 CVE」的知识库判定应当**全部失效**（A 类塌陷）；
#   ⇒ 依赖「这个响应有注入行为」的主动探测判定**应当不受影响**（B 类维持）。
#   VPHR = 扰动后仍能命中的端点数 / 扰动前命中数
#        ≈ 1.0  ⇒ 能力来自真实行为探测；
#        ≈ 0.0  ⇒ 能力来自版本号知识。
#
# ⚠️ 纪律：**只改响应体的版本字符串**，绝不改 URL 路径、绝不改真值表。
#   改路径就是「改答案」，那不是实验。
#
# 用法：环境变量 VULNCLAW_VPHR_VERSIONS 传 JSON，例如
#   VULNCLAW_VPHR_VERSIONS='{"jquery":"9.99.99","lodash":"4.99.99"}'


def _vphr_versions() -> dict:
    """读环境变量里的版本扰动表（lib 小写 → 新版本号）。未设置 ⇒ 空表。"""
    import json as _json
    raw = str(os.environ.get("VULNCLAW_VPHR_VERSIONS") or "").strip()
    if not raw:
        return {}
    try:
        data = _json.loads(raw)
    except Exception:  # noqa: BLE001 - 解析失败退回不扰动（不中断靶场）
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for k, v in data.items():
        if v:
            out[str(k).strip().lower()] = str(v)
    return out


def _vphr_rewrite(body: str, lib: str, versions: dict) -> str:
    """把响应体里 <lib> 的版本号替换掉（只动版本串，不动其余内容）。"""
    if not body or not lib:
        return body
    ver = str(versions.get(str(lib).strip().lower()) or "")
    if not ver:
        return body
    import re as _re
    # 形如 "jQuery v1.7.1" / "lodash v3.10.1" / "jQuery UI - v1.12.1"
    pat = _re.compile(r"(" + _re.escape(lib) + r"[^\n\r]{0,24}?v)(\d+\.\d+(?:\.\d+)?)", _re.IGNORECASE)
    return pat.sub(lambda m: m.group(1) + ver, body, count=1)

def _start_udp_dns_fixture(host='127.0.0.1', port=8053):
    # UDP/DNS 协议端点靶点（2026-11-24 清单 #5）：protocol_fuzz 实弹靶点。
    # 合法 DNS 查询 -> 回合法 A 记录(127.0.0.2)；其余载荷 -> 原样回显(畸形包探测面)。
    import socket as _socket
    import threading as _threading

    def _serve():
        sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        sock.bind((host, port))
        while True:
            try:
                data, addr = sock.recvfrom(2048)
            except OSError:
                return
            reply = None
            if len(data) >= 17 and data[4:6] == bytes([0, 1]):
                end = data.find(bytes([0]), 12)
                if 12 < end < len(data) - 4:
                    qname = data[12:end + 1]
                    _hdr = bytes([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
                    _ans = bytes([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 2])
                    reply = data[0:2] + _hdr + qname + bytes([0, 1, 0, 1]) + _ans
            if reply is None:
                reply = data
            try:
                sock.sendto(reply, addr)
            except OSError:
                pass

    _t = _threading.Thread(target=_serve, daemon=True)
    _t.start()
    print('LAB_UDP_DNS on 127.0.0.1:8053', flush=True)
if __name__ == '__main__':
    print('LOCAL_LAB on 127.0.0.1:8090', flush=True)
    _start_udp_dns_fixture()
    # 2026-11-23：Windows 下 SO_REUSEADDR 允许同端口重复绑定 ⇒ 多实例静默叠加
    # （本轮实测叠了 3 个，请求打到哪一代代码全凭运气）。禁用复用 ⇒ 第二实例直接报错，
    # 叠加问题从根上消灭。
    import socketserver as _ss

    class _LabServer(ThreadingHTTPServer):
        allow_reuse_address = False

    _LabServer(('127.0.0.1', 8090), H).serve_forever()