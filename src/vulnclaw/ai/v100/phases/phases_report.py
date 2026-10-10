# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the v100 report phase."""
import time
from typing import Dict, List, Tuple
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

# ============================================================
# 轨道2 2.3: 漏洞类型 → CWE / OWASP Top 10 2021 / 修复建议 静态映射表
# 匹配方式为"包含匹配"，因此 key 需覆盖引擎输出的子类型（如 sqli_error）。
# 每条建议尽量可执行（能直接交给研发落地），而非泛泛而谈。
# ============================================================
VULN_TYPE_CWE_MAP: Dict[str, Tuple[str, str, List[str]]] = {
    "sqli": ("CWE-89", "A03:2021 – Injection", [
        "改用预编译语句（PreparedStatement / 参数化查询），禁止字符串拼接 SQL",
        "对输入做严格类型与白名单校验（如 id 必须为整数、排序字段限定枚举）",
        "数据库账号最小化权限，禁用堆叠查询与 FILE / 写文件权限",
        "统一错误处理，禁止把数据库原始报错回显到前端",
    ]),
    "nosql": ("CWE-943", "A03:2021 – Injection", [
        "禁止把用户输入直接拼进查询对象，使用驱动提供的参数化查询",
        "对输入类型做强校验（字符串不得被解析为对象/操作符）",
        "禁用 $where / $eval / mapReduce 等可执行表达式的能力",
    ]),
    "xss": ("CWE-79", "A03:2021 – Injection", [
        "输出编码：按上下文使用 HTML / 属性 / JS / URL 编码器（勿只过滤关键字）",
        "启用 CSP（Content-Security-Policy）并禁用 unsafe-inline",
        "敏感 Cookie 设置 HttpOnly + Secure + SameSite",
        "富文本场景使用白名单消毒库（如 DOMPurify 服务端版）",
    ]),
    "cmdi": ("CWE-78", "A03:2021 – Injection", [
        "移除命令拼接，改用语言原生 API 或受控的库函数",
        "必须使用子进程数组传参（禁止 shell=True / 字符串命令）",
        "参数走白名单校验，禁止 ; | & $ ` 换行等元字符",
        "执行进程使用低权限账号并置于沙箱/容器中",
    ]),
    "rce": ("CWE-94", "A03:2021 – Injection", [
        "禁止将用户输入传入 eval / exec / 反序列化 / 模板求值等危险函数",
        "升级存在已知 RCE 的组件到官方修复版本",
        "启用最小权限运行与出站网络限制，降低利用后影响",
    ]),
    "lfi": ("CWE-22", "A01:2021 – Broken Access Control", [
        "禁止用用户输入直接拼接文件路径，改为 ID → 路径的映射表",
        "对最终路径做 realpath 规范化并校验必须在根目录内（前缀白名单）",
        "过滤 ../ 及其各种编码变体（%2e%2e%2f、..%2f、..%5c 等）",
        "关闭目录列表，运行账号仅授予必要文件读权限",
    ]),
    "rfi": ("CWE-98", "A03:2021 – Injection", [
        "禁用 allow_url_include / 远程文件包含相关配置",
        "包含路径使用白名单常量，禁止用户可控",
        "限制服务端出网（防远程拉取恶意文件）",
    ]),
    "ssrf": ("CWE-918", "A10:2021 – SSRF", [
        "URL 只允许 http/https，禁用 file:// gopher:// dict:// 等协议",
        "目标地址走白名单（域名/IP 双校验，解析后校验 IP 防 DNS rebinding）",
        "禁止访问 169.254.169.254 等元数据与内网私有网段",
        "统一出网代理，禁止跟随重定向到内网",
    ]),
    "xxe": ("CWE-611", "A05:2021 – Security Misconfiguration", [
        "关闭 XML 外部实体解析（setFeature 禁用 DTD / 外部实体）",
        "改用 JSON 等更安全的数据格式",
        "使用修复版本 XML 解析库并限制出网",
    ]),
    "ssti": ("CWE-1336", "A03:2021 – Injection", [
        "禁止用用户输入拼接模板，改用模板变量传参",
        "使用沙箱环境渲染，移除危险对象与内建函数访问",
        "对模板语法字符做严格转义",
    ]),
    "el_injection": ("CWE-917", "A03:2021 – Injection", [
        "禁止把用户输入作为表达式求值（SpEL / OGNL / EL）",
        "表达式解析使用 SimpleEvaluationContext 等受限上下文",
        "对 ${} #{} 等特殊结构做输入校验",
    ]),
    "deserialization": ("CWE-502", "A08:2021 – Software and Data Integrity Failures", [
        "禁止反序列化不可信数据，改用 JSON 等数据格式",
        "必须使用时启用类白名单校验（JEP 290 filter）",
        "对序列化数据做完整性签名，密钥妥善保管",
    ]),
    "idor": ("CWE-639", "A01:2021 – Broken Access Control", [
        "每个对象访问都做归属校验（当前用户是否有权操作该资源）",
        "资源 ID 使用不可枚举的随机值（UUID）",
        "统一在服务端鉴权，禁止依赖前端隐藏字段",
    ]),
    "jwt": ("CWE-347", "A02:2021 – Cryptographic Failures", [
        "服务端强制校验签名算法（固定 HS256/RS256，禁止 alg=none）",
        "使用高强度密钥并定期轮换，禁止硬编码密钥",
        "校验 exp / nbf / iss / aud 声明，登出时使用黑名单",
    ]),
    "oauth": ("CWE-346", "A01:2021 – Broken Access Control", [
        "redirect_uri 使用精确匹配白名单（禁止前缀/通配匹配）",
        "强制校验 state 参数并绑定一次性会话",
        "授权码一次性使用并短时效，token 绑定客户端",
    ]),
    "graphql": ("CWE-200", "A05:2021 – Security Misconfiguration", [
        "生产环境关闭内省（Introspection）与 GraphiQL",
        "限制查询深度与复杂度，启用请求限流",
        "在 GraphQL 层复用与 REST 一致的鉴权与字段级权限",
    ]),
    "file_upload": ("CWE-434", "A04:2021 – Insecure Design", [
        "校验文件类型（魔数 + 扩展名白名单），禁止仅依赖 Content-Type",
        "存储在非 Web 根目录并随机重命名，禁止保留用户可控路径",
        "存储目录禁止执行权限，图片走二次渲染/压缩",
    ]),
    "session": ("CWE-384", "A02:2021 – Cryptographic Failures", [
        "登录成功后轮换 Session ID（防会话固定）",
        "登出/改密时服务端立即失效会话",
        "Cookie 设置 HttpOnly + Secure + SameSite，设置合理超时",
    ]),
    "cors": ("CWE-942", "A05:2021 – Security Misconfiguration", [
        "Access-Control-Allow-Origin 使用精确白名单，禁止反射任意 Origin",
        "如无需凭证不要同时开启 Allow-Credentials: true",
        "预检请求限制方法与头部，禁止通配",
    ]),
    "csrf": ("CWE-352", "A01:2021 – Broken Access Control", [
        "为状态变更操作加入 CSRF Token 并服务端校验",
        "Cookie 设置 SameSite=Lax/Strict",
        "校验 Origin / Referer 头",
    ]),
    "open_redirect": ("CWE-601", "A01:2021 – Broken Access Control", [
        "跳转目标使用白名单或相对路径，禁止用户可控绝对 URL",
        "必须跳转外网时增加中间确认页",
    ]),
    "crlf": ("CWE-93", "A03:2021 – Injection", [
        "过滤或编码输入中的 CR/LF（%0d%0a）后再写入响应头",
        "使用框架提供的响应头设置 API，避免字符串拼接",
    ]),
    "host_header": ("CWE-644", "A05:2021 – Security Misconfiguration", [
        "服务端校验 Host 头白名单，禁止未知名义访问",
        "生成绝对链接时使用配置的规范域名，而非请求 Host",
        "缓存键不要直接使用 Host 头",
    ]),
    "cache_poison": ("CWE-444", "A05:2021 – Security Misconfiguration", [
        "明确声明缓存键，避免未键控输入（Header/Cookie）影响缓存",
        "正确配置 Vary，对不可缓存内容进行标记",
        "CDN 与源站解析行为保持一致",
    ]),
    "smuggling": ("CWE-444", "A05:2021 – Security Misconfiguration", [
        "统一前后端对 Content-Length / Transfer-Encoding 的解析规则",
        "禁用连接复用歧义，升级中间件到修复版本",
        "在边界网关拒绝含双重长度头的请求",
    ]),
    "race_condition": ("CWE-362", "A04:2021 – Insecure Design", [
        "关键操作加锁或使用数据库事务/乐观锁（版本号）",
        "额度校验与扣减放在同一原子操作中",
        "增加幂等键，防止重复提交",
    ]),
    "business_logic": ("CWE-840", "A04:2021 – Insecure Design", [
        "所有金额/数量/权限校验必须在服务端完成",
        "补充业务规则层校验与异常行为监控告警",
        "关键流程增加二次确认与审计日志",
    ]),
    "info_leak": ("CWE-200", "A01:2021 – Broken Access Control", [
        "关闭调试模式与详细错误回显，使用统一错误页",
        "清理备份文件、源码目录、.git 与示例文件",
        "移除响应中的版本指纹与内部路径信息",
    ]),
    "security_headers": ("CWE-693", "A05:2021 – Security Misconfiguration", [
        "补齐 CSP、X-Content-Type-Options、X-Frame-Options、Referrer-Policy",
        "全站 HTTPS 并启用 HSTS（含 preload）",
        "定期用安全基线扫描校验响应头配置",
    ]),
    "ldap": ("CWE-90", "A03:2021 – Injection", [
        "使用 LDAP 转义函数处理特殊字符（* ( ) \\ NUL）",
        "采用参数化 LDAP 查询（LDAP 过滤器编码）",
        "绑定账号使用最小权限",
    ]),
    "xpath": ("CWE-643", "A03:2021 – Injection", [
        "使用参数化 XPath 表达式（预编译 + 变量绑定）",
        "对用户输入中的 XPath 元字符做转义",
    ]),
    "hpp": ("CWE-235", "A03:2021 – Injection", [
        "显式指定取参数的方式（单值），拒绝同名多参数请求",
        "在网关层规范化 query string",
    ]),
    "cred": ("CWE-1392", "A07:2021 – Identification and Authentication Failures", [
        "立即修改默认/弱口令，接入强密码策略",
        "关键系统启用 MFA 与登录失败锁定",
        "定期做弱口令与撞库检测",
    ]),
    "container_security": ("CWE-250", "A05:2021 – Security Misconfiguration", [
        "容器以非 root 运行，删除不必要的 capabilities",
        "禁止挂载宿主机敏感目录（如 /var/run/docker.sock）",
        "镜像定期扫描并升级基础镜像",
    ]),
    "websocket_security": ("CWE-346", "A01:2021 – Broken Access Control", [
        "WebSocket 握手阶段校验 Origin 与会话身份",
        "消息内容按 HTTP 同等标准做鉴权与输入校验",
        "启用 wss 并设置消息大小与频率限制",
    ]),
    "api_version": ("CWE-1059", "A04:2021 – Insecure Design", [
        "下线旧版本 API 或补齐同等鉴权与限流",
        "统一网关管理版本，避免绕过新版本安全校验",
    ]),
    "path_traversal": ("CWE-22", "A01:2021 – Broken Access Control", [
        "对最终路径做 realpath 规范化并校验必须在根目录内",
        "禁止用户输入直接拼接路径，使用映射表",
    ]),
}

_SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def _match_cwe(vuln_type: str):
    """2.3: 按漏洞类型匹配 (CWE, OWASP, 修复建议列表)。"""
    vtype = str(vuln_type or "").lower()
    for key, val in VULN_TYPE_CWE_MAP.items():
        if key in vtype:
            return val
    return None


def _confidence_rank(vuln: Dict) -> int:
    """2.2: 置信度排序权重（100/高 > 中 > 低）。"""
    conf = vuln.get("confidence")
    if conf == 100:
        return 3
    text = str(conf or "").lower()
    if "high" in text or "高" in text:
        return 3
    if "medium" in text or "中" in text:
        return 2
    if "low" in text or "低" in text:
        return 1
    return 0


def _sigma_score(vuln: Dict) -> 'tuple[int, str]':
    """D3: 证据运营——置信度量化 + 分档。

    权重：实锤类证据 +3/+2，AI 背书 +2，多源证据 +1；降级（pending_review/Info）减分。
    分档：>=5 实锤高优先复核 / 3-4 中（需人工确认）/ <3 低（批量复核）。
    """
    s = 0
    if vuln.get('exploited') or vuln.get('exploit_verified'):
        s += 3
    for _k in ("burp_verified", "cross_confirmed", "cross_tool_confirmed",
               "oob", "oob_verified", "sqlmap_confirmed"):
        if vuln.get(_k):
            s += 2
    _verdict = str(vuln.get("ai_verdict", "")).lower()
    # 审计K1: 评分口径——"真实漏洞（本地规则确认）"是 LLM 降级/失败后的本地规则
    # 兜底，无 AI 实调背书；若按 AI 背书 +2，零调用降级场景会把规则单源证据批量
    # 抬成"高优先复核（实锤）"，淹没人工。规则兜底降为 +1，AI 多模型投票背书维持 +2。
    if "真实" in _verdict and "本地规则确认" in _verdict:
        s += 1
    elif "真实" in _verdict or "高置信" in _verdict or _verdict == "real":
        s += 2
    _sources = [k for k in ("evidence", "nuclei_result", "sqlmap_extracted", "burp_evidence", "oob_evidence")
                 if vuln.get(k)]
    if len(_sources) >= 2:
        s += 1
    if vuln.get('pending_review'):
        s -= 2
    if str(vuln.get("severity", "")).strip().capitalize() == "Info":
        s -= 3
    if s >= 5:
        return s, "★ 高优先复核（实锤）"
    if s >= 3:
        return s, "★ 中（需人工确认）"
    return s, "低（批量复核）"


def _build_evidence_chain(vuln: Dict, cap_len: int = 4000) -> List[str]:
    """D3: 多源证据合并为单一证据链（按来源前缀分段，总长截断）。"""
    parts: List[str] = []
    order = (
        ("evidence", "引擎证据"),
        ("nuclei_result", "Nuclei 原始输出"),
        ("cross_tool_evidence", "开源对照"),
        ("sqlmap_extracted", "sqlmap"),
        ("ai_verdict", "AI 裁决"),
        ("burp_evidence", "Burp"),
        ("oob_evidence", "OOB 回调"),
    )
    for key, label in order:
        raw = vuln.get(key)
        if not raw:
            continue
        text = str(raw).strip()
        if not text or text in ("无", "N/A", "n/a"):
            continue
        parts.append(f"[{label}] {text}"[:cap_len])
        if sum(len(p) for p in parts) >= cap_len:
            break
    total = 0
    out: List[str] = []
    for p in parts:
        total += len(p)
        if total > cap_len:
            p = p[: max(0, cap_len - (total - len(p)))]
            out.append(p)
            break
        out.append(p)
    return out


async def _late_harvest_burp(self) -> None:
    """报告前的 Burp 延迟收割（2026-09-21，Burp 能力最大化）。

    为什么必须在报告前**再收一次**：`BURP_CANCEL_ON_FINISH=0` 之后，等待窗口（默认 240s）
    到点并不会终止 Burp 的 crawl+audit —— 它会在平台继续跑 verify/extras/report 期间**自己跑完**，
    并把 issue 增量写进扩展桥的 `audit_issues.jsonl`。而 extras 阶段那次收割只覆盖等待窗口内
    产出的 issue ⇒ 后台跑完的结果**永远进不了报告**（上一轮 `burp_findings=0` 的一半原因在此）。
    这也正是用户截图里"Burp 任务还在跑、报告里却什么都没有"的机制。

    纯本地增量读：零目标负载、零 Burp 请求。链路 = 桥 JSONL 增量 → 归一化 → scope 过滤
    （桥写的是**整个 Burp 实例**的 issue 流，含用户手动浏览别的站点产生的，必须剔除）
    → 与 extras 阶段同一套 `_merge_burp_findings`（双源去重 + 严重级升级 + burp_confirmed）。
    """
    if not getattr(self, "burp_available", False) or not getattr(self, "burp_client", None):
        return
    # 2026-09-29（修「平台报告漏掉 Burp 的 95% 发现」）：改走 **持久化水位** 收割。
    # 原实现有两个漏点，叠加后 run5 报告的 `burp_findings=0`（桥里本目标实有 584 条）：
    #   ① `get_issues_from_bridge` 走 `_read_new_lines` 的**进程内 offset**（单消费者
    #      语义）——extras 阶段先读走，这里就只能读到 0 条；
    #   ② `since=self._start_time` 时间窗——Burp 后台 crawl+audit 跨轮产出，这些 issue
    #      落在「轮次之间的死区」：上轮已结束（无读取者）、下轮窗口又太新，**没人收**
    #      （实测 584 条里 415 条如此）。
    # 水位文件落在桥目录，跨进程/跨轮次续收；`_merge_burp_findings` 按 url+type 去重
    # ⇒ 与 extras 阶段重复调用也不会重复入库（幂等）。
    self._ingest_burp_bridge(tag="报告前水位收割")


def _collect_unreachable_surfaces(self, cap: int = 50) -> Dict:
    """未覆盖面登记：把"识别到但打不通/进不去"的业务面显式写进报告（2026-09-29 新增）。

    为什么必须有（用户实证）：报告此前只有"引擎×资产"的**调度**覆盖（coverage.json），
    完全没有"这块业务没测到、原因是卡在登录/风控/超时"的登记 —— 复核方会把
    「没测到」误读成「没问题」。赏金实战里最常见的恰恰是**业务无法触发**
    （登录/MFA/邀请制/地区限制/付费墙），这类必须留痕并写清原因。

    数据源＝HTTP 归档（`HTTP_ARCHIVE=1`；默认**只归档候选/异常**：状态 >=400、
    外部跳转、请求失败/无响应、引擎显式标记）⇒ 天然就是"被拒/打不通"的集合。
    纯本地读：不发任何请求、不解压；任何异常返回空结构（绝不影响出报告）。
    分类口径：401/403＝缺会话或权限；429＝被限流；5xx＝服务端错误；0＝无响应（超时/拒连）。
    """
    out: Dict = {"counts": {}, "auth_gated": [], "rate_limited": [],
                 "server_error": [], "no_response": [], "note": "",
                 "source": "http_archive", "window_start_ts": 0.0}
    try:
        import glob as _glob
        import json as _json
        from pathlib import Path as _Path
        from urllib.parse import urlparse as _up

        from vulnclaw.config import PROJECT_CACHE_DIR as _CACHE
    except Exception:  # noqa: BLE001 - 依赖不可用即放弃该字段（不影响报告其余部分）
        return out
    try:
        since = float(getattr(self, "_start_time", 0) or 0)
        out["window_start_ts"] = since
        buckets: Dict[str, Dict[str, Dict]] = {
            "auth_gated": {}, "rate_limited": {}, "server_error": {}, "no_response": {},
            # not_found 只计数不列举（404 在 SPA/catch-all 目标上会刷屏，但"有多少"仍是有用信号）
            "not_found": {},
        }
        pat = str(_Path(str(_CACHE)) / "http_archive" / "*.jsonl")
        for fp in sorted(_glob.glob(pat)):
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = _json.loads(line)
                        except Exception:  # noqa: BLE001 - 单行损坏跳过
                            continue
                        if not isinstance(rec, dict):
                            continue
                        if since and float(rec.get("ts") or 0) < since:
                            continue          # 只登记**本次扫描窗口**内的
                        _url = str(rec.get("url") or "")
                        if not _url.lower().startswith(("http://", "https://")):
                            continue
                        try:
                            _status = int(rec.get("status") or 0)
                        except Exception:  # noqa: BLE001 - 状态异常按"无响应"处理
                            _status = 0
                        _kind = ("auth_gated" if _status in (401, 403)
                                 else "rate_limited" if _status == 429
                                 else "server_error" if _status >= 500
                                 else "not_found" if _status == 404
                                 else "no_response" if _status == 0 else "")
                        if not _kind:
                            continue
                        _p = _up(_url)
                        # 去重键＝方法+主机+路径（忽略 query：同一接口不同参数算一个面）
                        _key = f"{str(rec.get('method') or 'GET').upper()} {_p.scheme}://{_p.netloc}{_p.path}"
                        _b = buckets[_kind]
                        if _key not in _b:
                            _b[_key] = {"endpoint": _key, "url": _url[:300],
                                        "status": _status,
                                        "reason": str(rec.get("candidate_reason") or "")[:160]}
            except Exception:  # noqa: BLE001 - 单个归档文件读失败跳过
                continue
        for _kind, _items in buckets.items():
            out["counts"][_kind] = len(_items)
            # not_found（404）只留计数：SPA / catch-all 目标会刷屏，逐条列举没有信息量
            out[_kind] = [] if _kind == "not_found" else list(_items.values())[:cap]
        out["counts"]["total"] = sum(out["counts"].get(k, 0)
                                     for k in ("auth_gated", "rate_limited",
                                               "server_error", "no_response"))
        if out["counts"]["total"] or out["counts"].get("not_found"):
            out["note"] = (
                "下列业务面/接口本轮**未覆盖成功**（被拒/限流/错误/无响应）：auth_gated 多为"
                "需要登录态或更高权限（含 MFA/邀请制/地区限制），rate_limited 为被目标限流，"
                "server_error/no_response 为服务端错误或网络不可达；not_found 只给**计数**"
                "（404 数量，供 SPA/catch-all 目标参考，不逐条列举）。复核时**不要**把它们"
                "当作『已测且无问题』。数据源＝HTTP 归档（候选/异常请求；不含 200 正常流量）。"
            )
        else:
            out["note"] = ("本次扫描窗口内未观察到被拒/错误类请求"
                           "（或 HTTP_ARCHIVE 未开启、无候选流量）。")
    except Exception:  # noqa: BLE001 - 登记失败绝不影响出报告
        logger.debug("[report] 未覆盖面登记跳过")
    return out


def _build_review_manifest_safe(orch) -> Dict:
    """构建人工审核清单（`review_manifest`），**任何异常都降级为空清单**。

    2026-10-03 新增。此前该字段全仓无人写入 ⇒ HTML 报告永远显示
    "✅ 无可疑线索，无需人工审核"（虚假安全感）。

    纪律：本函数在**报告生成的 dict 字面量里**被调用，属收尾路径——
    线索导出失败（目录无权限、context 缺失、字段异常）**绝不能中断出报告**，
    故全段 fail-safe；失败时返回 `{"total_clues": 0, "clues": []}`（等价于旧行为）。
    """
    empty = {"total_clues": 0, "clues": []}
    try:
        from vulnclaw.core.review_exporter import export_review_manifest
        ctx = getattr(orch, "context", None)
        if ctx is None:
            return empty
        import os

        from vulnclaw.config import PROJECT_CACHE_DIR
        out_dir = os.path.join(PROJECT_CACHE_DIR, "reports", "review_clues")
        target = str(getattr(orch, "target", "") or "")
        manifest = export_review_manifest(ctx, out_dir, target)
        return manifest if isinstance(manifest, dict) else empty
    except Exception as exc:  # noqa: BLE001 - 线索导出绝不影响出报告
        from vulnclaw.core.logger import logger
        logger.warning(f"[report] 人工审核清单构建失败（报告其余部分不受影响）: {exc}")
        return empty


async def enrich_findings_with_intel(findings: List[Dict]) -> Dict:
    """P0-1：按 finding 里的 CVE 号回填 `kev_known_exploited` / `epss_score`。

    **为什么接在这一层**：`_generate_report` 是报告前唯一持有**完整** findings 的时点，
    而既有的 CWE/OWASP 回填就在同一函数内、且发生在排序**之前** ⇒ 回填结果能影响
    展示顺序（KEV 命中置顶）。接在各引擎里则要改三个引擎，且覆盖不到导入/历史源。

    **口径复用**：CVE 号一律用 `core.report_generator._extract_cve_ids` 抽 ——
    那是全仓唯一的 CVE 抽取口径（扫 type/url/evidence/ai_reason/reproduce_cmd 文本
    加 `cve_poc.cve_id`）。**不另发明第二套**，否则两处口径必然漂移。

    **失败处理**：整段包在 try/except 里。情报源不可达时 `fetch_*` 自己返回 `{}`
    并记 SKIPPED；这里只兜"连导入都失败"这类意外 —— **情报缺失绝不能让报告生不出来**。
    """
    stats = {"findings_with_cve": 0, "kev_hits": 0, "epss_hits": 0, "skipped": False}
    try:
        from vulnclaw.core.report_generator import _extract_cve_ids
        from vulnclaw.modules.intelligence import kev_epss

        # 一次拉取、批量比对（不是每条 finding 拉一次）；不可达时返回 {}，不抛
        await kev_epss.fetch_kev()
        await kev_epss.fetch_epss()

        for v in findings or []:
            if not isinstance(v, dict):
                continue
            cves = _extract_cve_ids(v)
            if not cves:
                continue
            stats["findings_with_cve"] += 1
            known = False
            best_epss = 0.0
            for cve in cves:
                info = kev_epss.lookup(cve)
                if info.get("kev_known_exploited"):
                    known = True
                best_epss = max(best_epss, float(info.get("epss_score") or 0.0))
            v["kev_known_exploited"] = bool(known)
            v["epss_score"] = round(best_epss, 6)
            if known:
                stats["kev_hits"] += 1
            if v["epss_score"] > 0:
                stats["epss_hits"] += 1
    except Exception as exc:  # noqa: BLE001 - 情报回填绝不影响出报告
        stats["skipped"] = True
        logger.warning(f"🌐 [KEV/EPSS] 回填跳过（报告其余部分不受影响）: {exc}")

    if stats["findings_with_cve"]:
        logger.info(
            f"🌐 [KEV/EPSS] 回填 {stats['findings_with_cve']} 条带 CVE 的 finding："
            f"KEV 命中 {stats['kev_hits']} 条，EPSS 有分 {stats['epss_hits']} 条"
        )
    return stats


async def collect_host_forensics_for_report(orch) -> Dict:
    """P0-2 接线：报告相位**只读**采集本机主机侧时间线（Windows 事件日志 / Linux 认证日志）。

    为什么接在这一层：与上面的 KEV/EPSS 回填**同一时点** —— 报告生成前是唯一的全局收口，
    这里拿到的时间线随 report.json 一起落盘（键 `host_forensics`），复核方才能把
    "目标侧结果"与"扫描期间主机侧发生了什么（登录/提权/建用户）"对上。
    此前该采集器**包外零生产调用方**（孤岛：能力写好了但生产永远不跑），本条即为接线。

    只读纪律（与 `modules/forensics/host_collector.py` 的红线一致，两处都有守卫）：
      * 一律经 `run_tool('wevtutil')` 的 `qe` 只读查询采集，**不直连 subprocess**；
      * 权限不足 / 工具缺失 / 日志不存在 ⇒ 采集器返回 **SKIPPED + 人话原因**，
        本函数把 status/reason **照实**带进报告并显式记 warning —— 绝不静默消失、
        绝不伪造事件（伪造的时间线比没有时间线更危险）；
      * 任何异常都返回 SKIPPED 结构，**绝不影响出报告**（其余段落照常生成）。
    """
    skipped: Dict = {
        "version": "host-timeline-1",
        "scan_session_id": "",
        "platform": "",
        "status": "SKIPPED",
        "reason": "",
        "counts": {"events": 0},
        "events": [],
    }
    try:
        # 函数内导入：便于测试替换，也避免取证模块影响 report 相位的导入期。
        from vulnclaw.modules.forensics.host_collector import collect_host_timeline
    except Exception as exc:  # noqa: BLE001 - 采集模块不可导入绝不打断出报告
        logger.warning(f"[取证] 主机时间线模块导入失败，本段按 SKIPPED 记录: {exc}")
        skipped["reason"] = f"采集模块导入失败: {exc}"
        return skipped

    # v100 目前没有独立的 scan session id：用 "target@扫描开始时间戳" 作为会话标识，
    # 同一目标多次扫描的时间线因此不会互相混淆（条目字段 `scan_session_id`）。
    _target = str(getattr(orch, "target", "") or "unknown")
    _since = int(float(getattr(orch, "_start_time", 0) or 0))
    session_id = str(getattr(orch, "session_id", "") or "") or f"{_target}@{_since}"
    skipped["scan_session_id"] = session_id

    try:
        timeline = await collect_host_timeline(session_id)
    except Exception as exc:  # noqa: BLE001 - 采集异常绝不打断出报告
        logger.warning(f"[取证] 主机时间线采集异常，本段按 SKIPPED 记录: {exc}")
        skipped["reason"] = f"采集异常: {exc}"
        return skipped

    if not isinstance(timeline, dict):
        logger.warning("[取证] 主机时间线返回非 dict，本段按 SKIPPED 记录")
        skipped["reason"] = "采集器返回类型异常"
        return skipped

    if str(timeline.get("status") or "") == "OK":
        logger.info(
            f"🧾 [取证] 主机时间线已并入报告："
            f"{int((timeline.get('counts') or {}).get('events') or 0)} 条事件"
            f"（platform={timeline.get('platform')}）"
        )
    else:
        # ⚠️ 不可用/无权限/无日志都必须**说出来**（不可用能力不得静默返空），
        # 且 reason 原样进报告：复核方要能看出"这轮没采到、为什么"。
        logger.warning(
            f"🧾 [取证] 主机时间线 SKIPPED（照实并入报告）: {timeline.get('reason')}"
        )
    return timeline


async def _generate_report(self) -> Dict:
    from vulnclaw.core.scanner import get_engine_inventory

    # 2026-09-21（Burp 能力最大化，用户决策）：**报告前延迟收割**。
    # 必须在下面的"合规模式过滤"之前调用：这样晚到的 Burp issue 与 extras 阶段收的
    # issue 走完全相同的后处理（合规清单过滤 / CWE 注入 / 严重级排序 / sigma 分档）。
    try:
        await _late_harvest_burp(self)
    except Exception as _exc:  # noqa: BLE001 - 收割失败绝不影响出报告
        logger.debug(f"[Burp] 报告前延迟收割跳过: {_exc}")

    # ===== HackerOne 合规模式（2026-09-20，**默认开**：COMPLIANCE_MODE=0 可关）=====
    # 依据官方「核心不合格发现」清单，把**不计奖金**的类别移出报告：
    #   TLS/证书/传输加固、安全响应头、SPF/DKIM/DMARC/DNSSEC、Cookie 属性、速率限制类、
    #   版本/指纹披露、错误信息泄露、无影响的 CORS、开放重定向、CSV 注入、自 XSS、
    #   点击劫持/Tabnabbing、内容伪造/文本注入、断链劫持、无敏感操作的 CSRF、robots 类、
    #   以及**需危险测试**类（DoS/社工）。
    #   ⇒ 报告只留"可提交"的漏洞，避免 note 级噪声淹没真结果；原始数据不丢，
    #     被过滤项写入 compliance_filtered 供人工复核（不计奖金≠无害）。
    try:
        from vulnclaw.core.finding_schema import split_core_ineligible

        _kept, _dropped, _by_cat = split_core_ineligible(self.findings)
        if _dropped:
            logger.info(
                f"🛡️ [合规模式] 按 HackerOne 核心不合格清单过滤 {len(_dropped)} 条（不计奖金）: "
                + ", ".join(f"{k}×{v}" for k, v in sorted(_by_cat.items(), key=lambda x: -x[1])[:8])
            )
            self.findings = _kept
            self._compliance_filtered = _dropped
    except Exception as _exc:  # noqa: BLE001 - 合规过滤异常绝不影响报告
        logger.debug(f"[合规模式] 过滤跳过: {_exc}")

    elapsed = int(time.time() - self._start_time)
    severity_count = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for v in self.findings:
        # 归一化：各引擎可能输出 "high"/"HIGH" 等大小写不一致的值
        sev = str(v.get("severity", "Low")).strip().capitalize()
        if sev in severity_count:
            severity_count[sev] += 1

    # 轨道2 2.3: 为每条 finding 注入 CWE / OWASP / 修复建议，并汇总成 Remediation 段
    remediation_index: Dict[str, Dict] = {}
    remediated = 0
    for v in self.findings:
        matched = _match_cwe(v.get("type", ""))
        if not matched:
            continue
        cwe, owasp, suggestions = matched
        v.setdefault("cwe", cwe)
        v.setdefault("owasp", owasp)
        v.setdefault("remediation", list(suggestions))
        remediated += 1
        entry = remediation_index.setdefault(
            cwe,
            {"cwe": cwe, "owasp": owasp, "vuln_types": [], "suggestions": list(suggestions)},
        )
        vtype = str(v.get("type", ""))
        if vtype and vtype not in entry["vuln_types"]:
            entry["vuln_types"].append(vtype)

    # ===== P0-1: KEV / EPSS 在野利用情报回填 =====
    # 必须在下面排序**之前**调用：KEV 命中要参与排序键（置顶），
    # 且与既有的 CWE/OWASP 回填保持同一时点（理由见函数 docstring）。
    intel_stats = await enrich_findings_with_intel(self.findings)
    if intel_stats.get("kev_hits"):
        logger.warning(
            f"🌐 [KEV] {intel_stats['kev_hits']} 条 finding 命中 CISA 已知被利用漏洞，"
            "已在报告内置顶"
        )

    # ===== P0-2 主机侧取证（只读）时间线：与上面的情报回填同一时点收口 =====
    # 采集器模块原本**包外零生产调用方**（孤岛）⇒ 这条调用是它唯一的生产入口；
    # 只读 + 可降级（无权限/无日志 ⇒ SKIPPED + 原因），异常绝不影响出报告。
    # 守卫：tests/test_forensics_collector.py::test_report_phase_is_a_real_production_call_site
    host_forensics = await collect_host_forensics_for_report(self)

    # 轨道2 2.2: 双引擎交叉确认优先展示（严重度 → 交叉确认 → 置信度 → 原始顺序）
    # 轨道2 2.2 + D3: 实锤证据最高优先 → 严重度 → 交叉确认 → sigma → 置信度 → 原始顺序
    # P0-1: KEV 命中**最优先** —— "已被真实攻击者用过"比"本地已证实可利用"更强，
    #       故排在 exploited 之前。该字段由上面的回填写入。
    ordered = sorted(
        enumerate(self.findings),
        key=lambda pair: (
            0 if pair[1].get("kev_known_exploited") else 1,
            0 if (pair[1].get("exploited") or pair[1].get("exploit_verified")) else 1,
            -_SEVERITY_RANK.get(str(pair[1].get("severity", "Low")).strip().capitalize(), 0),
            0 if pair[1].get("cross_confirmed") else 1,
            -int(pair[1].get("sigma_score") or 0),
            -_confidence_rank(pair[1]),
            pair[0],
        ),
    )
    findings_ordered = [v for _i, v in ordered]
    # D3: 证据链合并 + sigma 分档注入（可控开关，默认开）
    sigma_stats: Dict = {}
    if settings.report_sigma_enable:
        for _v in findings_ordered:
            _sc, _bucket = _sigma_score(_v)
            _v["sigma_score"] = _sc
            _v["sigma_bucket"] = _bucket
            _v.setdefault("evidence_chain", _build_evidence_chain(_v))
            sigma_stats[_bucket] = sigma_stats.get(_bucket, 0) + 1
    cross_confirmed_count = sum(1 for v in self.findings if v.get("cross_confirmed"))
    # 2026-09-21：待复核台账总览（用户："难以判定或存疑的统一记录在报告里，方便 AI agent 再次验证"）
    try:
        from vulnclaw.core.pending_review import summarize as _pr_summarize

        _pending_review_summary = _pr_summarize(list(getattr(self, "_pending_review", []) or []))
    except Exception:  # noqa: BLE001 - 总览失败绝不影响出报告
        _pending_review_summary = {}

    rate_stats = await self.get_rate_stats_cached()
    filter_stats = self.local_filter.get_stats()
    batch_stats = self.batch_processor.get_stats()
    queue_stats = self.task_queue.get_stats()
    balancer_stats = self.balancer.get_stats()
    # ⚠️ 2026-10-07（T2-2）**口径更正**：`balancer.*.success` 计的是
    # **引擎检查次数**，**不是 LLM 调用次数**。
    # 证据：`record_success` 唯一实现 `rate_limiter.py:122-124`，全仓唯一调用点
    #   `phases_executor.py:2423/2471/2483/2487` —— **全部在 `_execute_engine_check` 内**；
    #   且与 `self._total_engine_calls`（`:2399` 唯一自增点）同步增长。
    #   实测：success_requests=70 == total_engine_calls=70 == zhipu(43)+glm-4.7(27)
    # ⇒ **`balancer.aliyun = 0` 证明不了备用厂商没参与 AI 调用**。
    #⇒ 这里补口径说明键（**不改变任何既有数值**），
    #   避免复核方把它读成"LLM 调用分布"。
    # ⚠️ 与上面 `ai_token_ledger` 的区别：后者才是**真实计费调用数**。
    balancer_stats = dict(balancer_stats or {})
    balancer_stats["_metric_note"] = (
        "按**引擎检查**计数（唯一自增点=total_engine_calls，"
        "record_success 的全部调用点都在 _execute_engine_check 内），"
        "**不是 LLM 调用数**。⇒ 某厂商计数为 0 不代表它没参与 AI 调用；"
        "真实调用数看 ai_token_ledger。计数字段本身未改动。"
    )
    balancer_stats["_metric_field"] = "success"
    model_stats = await self.get_model_stats_cached()
    # 2026-09-29（成本口径修正）：`model_stats.per_model` 来自 `_select_model` —— 每次
    # **选中模型**就 +1，含重试/降级/被本地预筛拦下的那些，**不是真实计费调用**
    # （实测 run5 报告 1254 次 vs 真实 API 调用 97 次 ⇒ 差 ~13 倍，会让人误判成本）。
    # 这里补 `ai_token_ledger`：**本次扫描窗口内**的真实调用数与 token，
    # 来源＝UsageLedger 台账（埋点单点在 ai/core.py，落盘 metrics/usage.jsonl）。
    ai_token_ledger: Dict = {}
    try:
        from vulnclaw.core_modules.metrics import UsageLedger

        _since = time.strftime('%Y-%m-%dT%H:%M:%S',
                               time.localtime(float(self._start_time)))
        _rows = [r for r in UsageLedger.rows() if str(r.get('ts') or '') >= _since]
        _by_model: Dict = {}
        _by_site: Dict = {}
        _tp = _tc = 0
        for _r in _rows:
            _p = int(_r.get('prompt_tokens') or 0)
            _c = int(_r.get('completion_tokens') or 0)
            _tp += _p
            _tc += _c
            for _bucket, _key in (
                (_by_model, f"{_r.get('provider') or ''}/{_r.get('model') or ''}"),
                (_by_site, str(_r.get('site') or '(unknown)')),
            ):
                _a = _bucket.setdefault(
                    _key, {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0})
                _a["calls"] += 1
                _a["prompt_tokens"] += _p
                _a["completion_tokens"] += _c
        ai_token_ledger = {
            "calls": len(_rows),
            "prompt_tokens": _tp,
            "completion_tokens": _tc,
            "total_tokens": _tp + _tc,
            "by_model": _by_model,
            "by_site": _by_site,
            "note": ("**真实** AI 调用数与 token 台账（metrics/usage.jsonl，本次扫描窗口内）。"
                     "同级的 ai_model_usage/per_model 是**选模型次数**（含重试/降级/被本地预筛"
                     "拦下的），不是计费调用数——估成本请用本字段。"),
        }
    except Exception as _exc:  # noqa: BLE001 - 台账注入失败绝不影响出报告
        logger.debug(f"[report] AI 用量台账注入跳过: {_exc}")
    # 2026-09-29：未覆盖面登记（此前报告完全没有"没测到哪、为什么"的字段）
    unreachable_surfaces = _collect_unreachable_surfaces(self)
    engine_inventory = get_engine_inventory()
    # T12：本次扫描实际用到的 prompt 版本（key+version），落报告顶部元数据，
    # 失败静默降级为空列表，绝不让审计字段缺失打断报告生成。
    try:
        from vulnclaw.ai.prompt_registry import used_versions as _pv
        prompt_versions = _pv()
    except Exception:  # noqa: BLE001 - 审计字段降级
        prompt_versions = []
    report = {
        "target": self.target,
        "scan_time": __import__('datetime').datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "elapsed_seconds": elapsed,
        "total_tasks": queue_stats.get("total_added", 0),
        "processed_tasks": queue_stats.get("total_processed", 0),
        "total_engine_calls": self._total_engine_calls,
        "direct_findings": self._direct_findings,
        "burp_findings": self._burp_findings,
        "nuclei_findings": self._nuclei_findings,
        "idor_findings": self._idor_findings,
        "cred_findings": self._cred_findings,
        "business_findings": self._business_findings,
        "api_version_findings": self._api_version_findings,
        "smuggling_findings": self._smuggling_findings,
        "http2_ws_findings": self._http2_ws_findings,
        "cache_poison_findings": self._cache_poison_findings,
        "verified_findings": len(self.findings),
        "engine_inventory": engine_inventory,
        "prompt_versions": prompt_versions,
        "vulnerabilities": findings_ordered,
        "severity_stats": severity_count,
        "pending_review": list(getattr(self, "_pending_review", []) or []),
        # 2026-09-21 用户需求："难以判定或存疑的统一记录在报告里，方便 AI agent 再次验证"。
        # `pending_review` = 规范化台账明细（原因枚举 + hint + 最小复现上下文）；
        # 这里再给一个**总览**，复核方先看分布再决定读哪条（明细结构见 core/pending_review.py）。
        "pending_review_summary": _pending_review_summary,
        # 2026-09-29：合规过滤台账进报告（此前只落在 `self._compliance_filtered` 未落盘
        # ⇒ 被过滤项在报告里完全无痕，用户侧表现为"看平台说没洞、看 Burp 一堆"）。
        # 该过滤器默认关（REPORT_INELIGIBLE_FILTER=0），开启时才非空；明细瘦身到前 200 条。
        "compliance_filtered_count": len(getattr(self, "_compliance_filtered", []) or []),
        "compliance_filtered": [
            {
                "type": str(_cf.get("type") or ""),
                "url": str(_cf.get("url") or "")[:300],
                "severity": str(_cf.get("severity") or ""),
                "source": str(_cf.get("source") or ""),
                "ineligible_category": str(_cf.get("ineligible_category") or ""),
                "ineligible_reason": str(_cf.get("ineligible_reason") or "")[:200],
            }
            for _cf in (getattr(self, "_compliance_filtered", []) or [])[:200]
            if isinstance(_cf, dict)
        ],
        "needs_review_note": (
            "本报告含扫描器自身判不准的条目：既未确认成洞、也未确认误报（引擎超时/阶段超时/"
            "OOB 无回调/合规拦截/catch-all 抑制/疑似型）。每条带 reason/hint/复现命令，"
            "供人工或 AI agent 二次验证；明细同目录 needs_review_*.md / .jsonl。"
        ),
        # 轨道2 2.2: 双引擎交叉确认统计
        "cross_confirmed_count": cross_confirmed_count,
        # 轨道2 2.3: 按 CWE 去重的修复建议（报告 Remediation 段）
        "remediation": list(remediation_index.values()),
        "tech_stack": self._recon_brief.get("tech_stack", []),
        "subdomains": self._recon_brief.get("subdomains", []),
        "alive_assets": self._recon_brief.get("alive_assets", []),
        "nuclei_results": self._recon_brief.get("nuclei_results", []),
        "js_endpoints": self._recon_brief.get("js_endpoints", []),
        "open_ports": self._recon_brief.get("open_ports", []),
        "found_dirs": self._recon_brief.get("found_dirs", []),
        "burp_params": self._recon_brief.get("burp_params", []),
        "burp_cookies": bool(self._recon_brief.get("burp_cookies")),
        # 2026-10-03接`review_manifest`（此前是**死字段**）。
        # 缺陷：HTML 模板 `core/report_generator.py:1136` 读 `report_data.get('review_manifest')`
        # 渲染"人工审核线索"区块，而**全仓 0 处写入该键** ⇒ 报告**永远**显示
        # "✅ 无可疑线索，无需人工审核"（`report_generator.py:1137-1138`的空分支）
        # ⇒ **虚假安全感**：扫描期间收集的待人工确认线索一条都不会出现在报告里。
        # 数据源一直都在：`core/context.py` 的 `ScanContext.review_clues`
        # （`orchestrator.py:128 self.context = get_scan_context()`），
        # 导出函数 `core/review_exporter.py::export_review_manifest` 也早已修好
        # （2026-09-17 事故：它此前调 async 方法拿到 coroutine，任何接线都会立刻崩），
        # 但**全项目零调用**（`ai/v100/handoff.py:29` 注释亦记录此事实）。
        # 落盘目录用**专用子目录** `reports/review_clues/`，避免 json/html 片段
        # 混进报告根目录（那里会被"按 mtime 找最新报告"的逻辑扫到）。
        "review_manifest": _build_review_manifest_safe(self),
        "burp_tokens": bool(self._recon_brief.get("burp_tokens")),
        "collaborator_domain": self._collaborator_domain,
        "ai_model_usage": model_stats,
        # 2026-09-29：`ai_model_usage` 是**选模型次数**（口径见其 note）；真实成本看下面这个。
        "ai_token_ledger": ai_token_ledger,
        # 2026-09-29：未覆盖面登记——"识别到但打不通/进不去"的业务面（含 401/403 缺会话、
        # 429 限流、5xx、无响应），避免复核方把"没测到"误读成"没问题"。
        "unreachable_business_surfaces": unreachable_surfaces,
        # 2026-10-10（P0-2 接线）：主机侧取证**只读**时间线（本机 = 扫描器所在主机）。
        # 采集走 `run_tool('wevtutil')` 的只读查询，绝不写盘/清日志；无权限/无日志时
        # status=SKIPPED 且 reason 是人话原因（不伪造事件）。见
        # `ai/v100/phases/phases_report.py::collect_host_forensics_for_report`。
        "host_forensics": host_forensics,
        "sigma_stats": sigma_stats,
        # 2026-10-06（P0-3）：把编排层逐阶段耗时**写进报告**。
        # 之前它只落在 metrics_*.json（另一个文件）⇒ scan_runner 的阶段台账
        # 拿不到 ⇒ 非 DAG 路径 recon/verify/report 恒 0。
        # 现在随报告一起落盘 ⇒ 台账可直接折算（零额外计时开销）。
        "phase_timings": dict(getattr(self, "_phase_timings", {}) or {}),
        "performance": {
            "rate_limiter": rate_stats,
            "local_filter": filter_stats,
            "batch_processor": {"enabled": True, **batch_stats},
            "smart_queue": queue_stats,
            "balancer": balancer_stats,
            # 2026-10-06 P0（D2 越界）：越界剔除**必须进报告**。
            # 静默丢弃 ⇒ 复核方读报告时以为"没有这类任务"⇒
            # 与「✅ 已扫描而实际 0」同型（今天一整天在抓的形态）。
            "scope_enforcement": {
                "enabled": bool(getattr(self, "_d2_enabled", None)) or None,
                "dropped": int(getattr(self, "_d2_dropped", 0) or 0),
                "dropped_by_host": dict(getattr(self, "_d2_dropped_hosts", {}) or {}),
                "authorized_targets": [str(x) for x in
                                       (getattr(self, "_d2_authorized", None) or [])],
                "allowed_scope": [str(x) for x in
                                  (getattr(self, "_d2_scope_entries", None) or [])],
                "note": ("ALLOWED_SCOPE 只是**上界**（最多只许碰这些域）；"
                         "实际发包还需命中本轮**显式目标**。"
                         "dropped>0 即表示有任务因越界被剔除（未发任何请求）"),
            },
        },
        "summary": {
            "total_findings": len(self.findings),
            "critical": severity_count.get("Critical", 0),
            "high": severity_count.get("High", 0),
            "medium": severity_count.get("Medium", 0),
            "low": severity_count.get("Low", 0),
            "info": severity_count.get("Info", 0)
        }
    }
    logger.info("=" * 70)
    logger.info("Scan completed")
    logger.info(f"   ⏱️ 耗时: {elapsed}s")
    logger.info(f"   Tasks: {queue_stats.get('total_processed', 0)}")
    logger.info(f"   Engine calls: {self._total_engine_calls}")
    logger.info(f"   Findings: {len(self.findings)}")
    logger.info(f"      Nuclei: {self._nuclei_findings}")
    logger.info(f"      IDOR: {self._idor_findings}")
    logger.info(f"      Default credentials: {self._cred_findings}")
    logger.info(f"      Burp: {self._burp_findings}")
    logger.info(f"      Business logic: {self._business_findings}")
    logger.info(f"      API version: {self._api_version_findings}")
    logger.info(f"      Request smuggling: {self._smuggling_findings}")
    logger.info(f"      HTTP2/WS: {self._http2_ws_findings}")
    logger.info(f"      Cache poisoning: {self._cache_poison_findings}")
    other = len(self.findings) - self._nuclei_findings - self._idor_findings - self._cred_findings - self._burp_findings - self._business_findings - self._api_version_findings - self._smuggling_findings - self._http2_ws_findings - self._cache_poison_findings
    logger.info(f"      Other engines: {other}")
    # 2026-09-29：改标签 —— 原写"AI模型调用统计"会让人把它当真实调用数（实测差 ~13 倍）
    logger.info("   🤖 AI 模型*选中*次数（含重试/降级/被本地预筛拦下；"
                "真实调用与 token 见报告 ai_token_ledger）:")
    for model, count in model_stats.get('per_model', {}).items():
        failures = model_stats.get('failures', {}).get(model, 0)
        logger.info(f"      {model}: {count} 次（失败: {failures}）")
    logger.info(f"   Critical: {severity_count.get('Critical', 0)}")
    logger.info(f"   High: {severity_count.get('High', 0)}")
    # 轨道2 2.2/2.3 交付物概览
    logger.info(f"   🔁 双引擎交叉确认: {cross_confirmed_count} 条")
    logger.info(
        f"   🛠️ 修复建议覆盖: {remediated} 条 / {len(remediation_index)} 类 CWE"
    )
    logger.info("=" * 70)
    # P4-5: 高危漏洞卡片告警（未配置 webhook 时自动跳过）
    try:
        from vulnclaw.core_modules.alerting import alert_findings

        await alert_findings(self.findings, min_severity="high")
    except Exception as e:  # noqa: BLE001
        logger.debug(f"告警发送跳过: {e}")
    # E1.3: 攻击图 + TOP 攻击路径（构建失败不阻塞主报告，降级为跳过）
    try:
        from vulnclaw.core.attack_graph import AttackGraph

        _ag = AttackGraph().build_from_report(report)
        report["attack_graph"] = _ag.to_json()
        report["attack_paths"] = _ag.top_attack_paths(top_k=5)
        logger.info(f"   E1 攻击图: {len(report['attack_paths'])} 条 TOP 攻击路径")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"E1 攻击图构建失败，报告降级跳过: {exc}")
    # P1-6：去重收口——报告生成统一先经 deterministic_dedupe 合并同指纹 findings
    # （每指纹保留强度最高者），消除跨引擎/多路径产生的重复 finding；歧义簇单独留存
    # 供 LLM 裁决，不污染主 findings。这是去重的唯一权威入口，避免 phases_verify /
    # verification_gateway 各自去重导致口径不一致。
    try:
        from vulnclaw.core.dedupe import deterministic_dedupe
        _raw = list(report.get("vulnerabilities") or [])
        _kept, _ambiguous = deterministic_dedupe(_raw)
        report["vulnerabilities"] = _kept
        if _ambiguous:
            report["dedupe_ambiguous"] = _ambiguous
            for _ag in _ambiguous:
                for _c in _ag.get("candidates", []):
                    _c["llm_pending"] = True  # 歧义簇未接入运行时 LLM 裁决，标记留待人工
            logger.warning(
                f"   [去重] 合并 {len(_raw) - len(_kept)} 条重复；{len(_ambiguous)} 簇语义疑似"
                f"（暂未接入 LLM 裁决，全部保留备查，报告命中 dedupe_ambiguous 字段）"
            )
        else:
            logger.info(f"   [去重] 合并 {len(_raw) - len(_kept)} 条重复 finding")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[去重] 失败，跳过（保留原始 findings）: {exc}")
    # SP10: finding 生命周期台账 + 对比分组（失败不阻塞主报告）
    from vulnclaw.core.finding_lifecycle import apply_lifecycle

    report = apply_lifecycle(report)
    return report
__all__ = ['_generate_report']
from typing import Dict  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
