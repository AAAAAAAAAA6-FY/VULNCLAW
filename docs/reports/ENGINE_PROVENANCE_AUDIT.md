# 引擎 ResponseProvenance 接入审计报告

- **日期**：2026-11-02
- **性质**：**只读分析**，未修改任何生产代码
- **范围**：`src/vulnclaw/engines/`（63 个 `.py` 模块，`__init__.py` 导出 98 个引擎名）
- **审计基准**：`http_engines.py` 在审计期间被并发重构（82764B/1944 行 → 84504B/1967 行），
  **本报告全部行号以 `2026-11-02 04:46` 的当前文件为准，并已逐条用工具复核**（106/106 命中，
  复核脚本见 §附录 C）。

---

## 一、结论摘要

### 1.1 最危险的 4 个引擎（会产出 High/Critical 级误报，且**完全没有** provenance 闸门）

| 排名 | 引擎 | 危险点 | 为什么最危险 |
|---|---|---|---|
| 1 | `BusinessLogicEngine`（`input_business_engines.py`） | 6 个检测分支全部是「200 + 关键词」单响应判据，直接给 `Critical` | 严重度最高、判据最弱、**零守卫**（无 `detect_waf`、无 catch-all、无 `is_server_output`） |
| 2 | `CachePoisonEngine`（`http_engines.py:1608`） | 自己拼了第二套「可缓存」子串判据，绕过了 11-01 修好的 `is_shared_cacheable()` | 11-01 的事故**在同一个文件里未修完**：`_test_header_injection` 内 2 处（`:1789-1791`、`:1821-1823`）仍把 `max-age=0 / no-cache / must-revalidate` 当可缓存 |
| 3 | `HostHeaderEngine._test_password_reset_bypass`（`http_engines.py:904`） | `Host` 探针**过闸后**仍可能被边缘页回显主机名，且 `status==200` 时直接报 `Critical` | 与 11-01 事故同一根因，**但守卫没覆盖到这条路径**（`_test_host_reflection` 修了，这条没修） |
| 4 | `APIVersionDiffEngine` / `HTTP2WebSocketEngine`（`auxiliary_engines.py`） | `status == 200 and len(text) > 50` 即报 `High`；`len(body) > 50` 即报 `High` | 判据 = 「响应非空」，任何反代的兜底页/默认页都成立 |

### 1.2 建议接入顺序（Top 5）

| 顺序 | 引擎 | 接入方式 | 理由 |
|---|---|---|---|
| **1** | `HostHeaderEngine`（先把已有守卫**铺满**自身 5 条路径） | `edge → 丢弃` | 守卫已写好、共享层已就绪，只差**接线**。当前自身 5 条判定路径里 **2 条未过闸**（`_test_cache_poisoning` 846-903、`_test_password_reset_bypass` 904-956）—— 边际收益最高、改造成本最低 |
| **2** | `CachePoisonEngine`（`http_engines.py:1608-1967`） | `edge → 丢弃` + `无需`补充 `is_shared_cacheable` | 与 11-01 事故**同文件同根因**，且仍用被废弃的子串判据（`"private" not in cc` 反证逻辑） |
| **3** | `BusinessLogicEngine`（`input_business_engines.py`） | `edge → 丢弃`（低优先 `edge → provenance_conflict`） | 唯一大批量产 `Critical` 且零守卫的引擎族；`_scan_flow_bypass` 对任意反代成功页必中 |
| **4** | `AuxiliaryEngine` 族（`APIVersionDiffEngine` / `HTTP2WebSocketEngine` / `RequestSmugglingEngine`） | `edge → 标记 provenance_conflict`（`High` 分支降 `Medium`） | 判据是「200 + 长度」/「101 状态码」；h2c 101 与反代默认页强相关 |
| **5** | `SQLiEngine` / `XSSEngine` / `CMDIEngine` / `SSRFEngine` / `LFIEngine`（已有守卫，但**闸门漏口**） | 补 `edge → 丢弃` 到 `-疑似`分支 | 这些引擎主判据已接入，但**兜底 `-疑似` 分支（纯 diff + 长度）全部裸奔**，是当前既存的最大漏洞面 |

### 1.3 三个必须写进设计的结论

1. **`WAF` 守卫 ≠ `provenance` 守卫。** 现有 `detect_waf()`（`base.py:876`）只在**攻击响应**里找
   WAF **签名**，它的语义是「我被拦了 → 换 payload 绕过」，**不是**「这份响应不是应用生成的」。
   11-01 的 CF 409 页**被它判成 WAF 命中后继续走了绕过链路**，正是这个语义错位。
2. **`catch-all` 守卫只覆盖「路径猜测」类引擎，对「参数变异」类引擎完全无效。**
   `core/catch_all.py` 用「与随机不存在路径响应同 sha256」判定，只对 `SourceCodeLeak` /
   `SpringActuator` / `OAuth` / `PasswordReset` / `InfoLeak` 生效；对 `?id=1 → ?id=2`
   这类**同路径参数变异**，兜底页 sha256 完全相同 ⇒ 判据恒真但**不会被 catch-all 拦**。
3. **`unknown` 档位的实际行为与契约有偏差，必须显式处理。**
   `http_engines.py:811` 是 `return origin.source != SOURCE_APPLICATION`，即
   `unknown` **也返回 True（视为非应用证据）**。这比契约 §"与现有 finding 的交互"
   里写的 `unknown → 照常判定（不排除、不升级）` 更严格。对 `HostHeader` 是对的
   （fail-closed），但**若照抄给 `SQLi`/`SSRF` 的 OOB 强证据分支，会把真漏洞丢掉**。

---

## 二、High 风险（会产出 High/Critical 级误报）

| # | 文件:行号 | 判据原文 | 风险类型 | 会被什么骗 | 建议接入 |
|---|---|---|---|---|---|
| H1 | `input_business_engines.py:449` | `if any(kw in text.lower() for kw in ["success", "updated", "saved"]):` | `WEAK_EVIDENCE` + `NO_BASELINE` | 任意反代/WAF 的 200 兜底页（含 "success" 的 SPA 壳）；`/success` 类路径本身就是成功页文案 | `edge → 丢弃` |
| H2 | `input_business_engines.py:450` | `if payload in text or payload.lower() in text.lower():` | `WEAK_EVIDENCE` | **自建反代回显查询串**：`?status=paid` 被反代 access-log 页/调试页回显 ⇒ 判 `High` 状态篡改 | `edge → 丢弃` |
| H3 | `input_business_engines.py:412` | `if admin_score >= 2:`（配合 `:403` 的 `admin_indicators`） | `WEAK_EVIDENCE` + `NO_BASELINE` | 任何含 `admin`/`users`/`config` 的管理后台登录页或 CDN 错误页模板：`login` 页天然含 3+ 个该词 | `edge → 丢弃` |
| H4 | `input_business_engines.py:373` | `if status == 200 and len(text) > 100:` | `WEAK_EVIDENCE` | 任意 200 页面（长度 > 100 恒真） | `edge → 丢弃` |
| H5 | `input_business_engines.py:576` | `if status == 200 and len(text) > 100:` + `:577` `if "error" not in text.lower():` | `WEAK_EVIDENCE` | **只检查 `error` 一词的反证**：CF/Akamai 错误页写的是 `Bad request`/`Access denied`，**不含 `error`** ⇒ 反证失效，直接报 `High` 数量溢出 | `edge → 丢弃` |
| H6 | `input_business_engines.py:602` | `if status == 200 and 'pollution_test' in text:` | `WEAK_EVIDENCE` | 反代把**整个 query string 回显**（`?a=1&a=pollution_test` 出现在 404/403 页的 "requested URL" 里） | `edge → 丢弃` |
| H7 | `input_business_engines.py:626` | `if any(kw in text.lower() for kw in success_keywords):`（`:625` 含 `order`/`payment`） | `WEAK_EVIDENCE` + `NO_BASELINE` | **几乎所有电商站反代的兜底页**都含 `order`/`payment`；配合 `:624` `status == 200` 即报 `Critical` 流程绕过 | `edge → 丢弃` |
| H8 | `input_business_engines.py:704` | `if success >= 2:`（配 `:707` `'type': '业务逻辑-竞态条件(库存超卖)'`、`:708` `'severity': 'Critical'`） | `NO_BASELINE` | 只看并发 10 次里 ≥2 次 `status==200`，**不比基线**：本来就允许并发的正常站点（读接口、幂等接口）必中 | `edge → 标记 provenance_conflict` |
| H9 | `auxiliary_engines.py:296` | `if status == 200 and len(text) > 50:`（`:300` `severity: High`） | `WEAK_EVIDENCE` + `NO_BASELINE` | **任意反代兜底页**：`/api/v2/` 命中 SPA catch-all 返回 200+首页 ⇒ 报「API v2 可访问，可能含未修复漏洞」 | `edge → 丢弃` |
| H10 | `auxiliary_engines.py:407` | `if accept and accept != expected_accept:`（`:411` `severity: 'High'`） | `WEAK_EVIDENCE` | **反代/WAF 生成的 403/426 页偶尔带 `Sec-WebSocket-Accept` 垃圾值**；正常 WebSocket 服务端若做 base64 变体（带 padding 差异）也会不同 | `edge → 标记 provenance_conflict` |
| H11 | `auxiliary_engines.py:418` | `if resp.status == 200:` → `:420` `if len(body) > 50:` | `WEAK_EVIDENCE` | `status 200` + 任意 >50B body：**反代把 WS 升级请求当普通 GET 回落**到首页 ⇒ 报 `High` 未授权访问 | `edge → 丢弃` |
| H12 | `auxiliary_engines.py:509` | `if marker in text:`（`:513` `severity: 'Critical'`） | `WEAK_EVIDENCE` | 反代/WAF 回显请求行或 body（`GET /smuggled-xxx` 出现在 400 错误页）⇒ 报 `Critical` 请求走私 | `edge → 丢弃` |
| H13 | `http_engines.py:937` | `if status == 200:` | `EDGE_CONFUSION` | 判定链在 `:942` `if test_host in url:`（`:945` `Host 头注入-密码重置劫持`，`:946` `'severity': 'Critical'`）。**边缘错误页会回显注入的 Host**：`<title>Origin DNS error \| reset-hijack.com \| Cloudflare</title>` 内即含 `https://` 形态 URL；`:937` 只判 `status == 200`，对 **200 状态的自建反代错误页**无效，且**不过 `_looks_like_upstream_error_page` 闸**（见 §6.2） | `edge → 丢弃` |
| H14 | `http_engines.py:1819` | `if status1 != normal_status or abs(len(text1) - len(normal_text)) > 100:` | `WEAK_EVIDENCE` | **长度差 > 100 字节**：CF 错误页 7907B vs 首页 577B，差 7000+ ⇒ 恒真 | `edge → 丢弃` |
| H15 | `http_engines.py:1807` | `if header_value in text2 or header_value in str(resp_headers2.values()):` | `EDGE_CONFUSION` | **CDN 会在响应头里回显请求头值**（`X-Forwarded-Host`/`X-Cache-Key` 出现在 CF 的 `cf-*` 回显头或 409 页正文）⇒ 判 `High` 缓存投毒反射 | `edge → 丢弃` |
| H16 | `http_engines.py:1863` | `if status == 200 and ("html" in content_type.lower() or "json" in content_type.lower()):` + `:1864` `if len(text) > 100 and ("<html" in text.lower() or "{" in text):` | `WEAK_EVIDENCE` + `NO_BASELINE` | **任何 SPA/反代**对 `/test.css` 返回 200 + `text/html` + `{"` ⇒ 报 `High` 缓存欺骗。判据里没有一处比对「基线本身是不是也这样」 | `edge → 丢弃` |
| H17 | `web_injection_engines.py:2424` | `if expected in text and payload not in text:`（`:2429` `'SSTI-L3 RCE验证'`, `:2434` `'rce_confirmed': True`） | `WEAK_EVIDENCE` + `EDGE_CONFUSION` | **WAF 拦截页把被拦 payload 的「关键字片段」回显**（如 `uid=` 出现在 "blocked: uid= ..." 文案里，而完整 payload 因被截断/转义不在 text 中）⇒ 直接 `rce_confirmed=True` | `edge → 丢弃` |
| H18 | `web_injection_engines.py:2186` | `if expected in text and len(text) < 10000:` | `WEAK_EVIDENCE` | **任何 <10000B 的响应**都满足长度条件；`expected='49'`/`'7777777'` 在 WAF 错误页的 request-id/时间戳里天然可命中 | `edge → 丢弃` |
| H19 | `web_xss_engines.py:336` | `if self._has_js_execution(attack_text):`（`:341` `XSS-JS执行`, `:342` `Medium`） | `WEAK_EVIDENCE` + `EDGE_CONFUSION` | `:559-560` 的 pattern 含裸 `'<script>'`/`'onerror='`/`'onclick='` —— **每个反代/WAF 错误页都有内联 `<script>`** 或 `onerror=` 属性 ⇒ 恒中 | `edge → 丢弃` |
| H20 | `auth_token_engines.py:1407` | `if fixed_value in new_set_cookie:`（`:1411` `"severity": "High"`） | `EDGE_CONFUSION` | **反代会无条件下发自己的 `Set-Cookie`**（CF 的 `__cf_bm`/`cf_clearance`、Sucuri 的 `visid_incap`）；`:1408-1415` 认为「下发即沿用攻击者 Session ID」，但边缘 Cookie 与攻击者值无关。`:1416-1425` 的 `elif not new_set_cookie:` 更糟：**反代吞掉 Set-Cookie 时判 `Medium` 会话固定** | `edge → 丢弃` |
| H21 | `middleware_exposure_engines.py:61` | `if users and users[0] == 200 and self._USERS_RE.search(users[1] or ""):`（判 `Critical`，`:63`） | `WEAK_EVIDENCE` + `EDGE_CONFUSION` | `:41` 的指纹 `_HEALTH_RE = r'"UP"\|nacos'` 太宽：**任何含 `"UP"` 或 "nacos" 的 200 页面**（含 CDN 错误页的 JSON `{"status":"UP"}`、或 WAF 的 JSON 错误体）即建指纹；`:43` 的 `"username"\s*:` 在**任何** JSON 登录错误体里都有 ⇒ `Critical` 未授权 | 必须先加 `edge → 丢弃` |
| H22 | `subdomain_takeover.py:141` | `hit = self._match_fingerprint(body)`（`:166` `"severity": "High"`） | `WEAK_EVIDENCE` | `:60` 的 Netlify 指纹是裸 `r"Not Found - Request ID"` —— **任何反代/网关的 404 页**都可能含这句；`:120` 只做 `re.search` 无状态码/基线约束 | `edge → 丢弃` |
| H23 | `web_advanced_engines.py:241` | `if self.UNIX_PASSWD_RE.search(text) and not self.UNIX_PASSWD_RE.search(normal_text):` | `WEAK_EVIDENCE` | 判据本身有基线对比（**好**），但**没有 `edge` 判据**：WAF 拦截页在样本里回显被拦 payload 时，`root:x:0:0:` 会随 payload 一起出现 | `edge → 丢弃` |

> **H8 是本报告认定的「最危险的一条」**，代码见 §五。

---

## 三、Medium 风险（产出 Info/Low 误报，或降级后的 Medium）

| # | 文件:行号 | 判据原文 | 风险类型 | 会被什么骗 | 建议接入 |
|---|---|---|---|---|---|
| M1 | `http_engines.py:889` | `if self._is_shared_cacheable(cache_control1):` | `EDGE_CONFUSION` | `_test_cache_poisoning` **没有过 `_looks_like_upstream_error_page` 闸**（已用工具确认 846-903 区间零命中）。CF 错误页若返回 `public, max-age=60`（部分 CDN 配置确实如此）⇒ `Medium` 缓存投毒 | `edge → 丢弃` |
| M2 | `http_engines.py:1746` | `if is_shared_cacheable(cache_control):` | `EDGE_CONFUSION` | `_analyze_cache_headers` 用的是**基线正常响应**头 —— 若站点在 CDN 后，基线本身就是边缘响应，其 `Cache-Control` 是 **CDN 的**而非应用的 ⇒ 判 `Medium` | `edge → 丢弃`（对基线响应先判 provenance） |
| M3 | `http_engines.py:1789` | `cacheable1 = bool(resp_headers1.get("Expires")) or (` + `:1790` `cache_control1 and "no-store" not in cache_control1 and "private" not in cache_control1` | `WEAK_EVIDENCE` | **绕过 11-01 修复的第二套口径**：只排 `no-store`/`private`，**未排 `no-cache`/`must-revalidate`**，且 `max-age=0` 仍算可缓存 ⇒ `max-age=0, no-cache, must-revalidate` 判可缓存 | `edge → 丢弃` + 改调 `is_shared_cacheable` |
| M4 | `http_engines.py:1821` | `cacheable = bool(resp_headers1.get("Expires")) or (` + `:1822` 同 M3 子串 | `WEAK_EVIDENCE` | 同 M3，第二份重复实现（同一函数里两处） | 同上 |
| M5 | `web_injection_engines.py:2217` | `elif not is_in_normal_response and len(text) < 500:` | `WEAK_EVIDENCE` | `<500B` 的 WAF 拦截页（CF 短错误页 / nginx 400 页）+ `expected='49'` ⇒ `Medium` SSTI | `edge → 丢弃` |
| M6 | `web_injection_engines.py:2264` | `return bool(verify_expected in text and len(text) < 10000)` | `WEAK_EVIDENCE` | **这是 SSTI 的唯一二次复核**，却仍是「子串 + 长度」；复核用的 `2674` 在 WAF request-id 里可命中 ⇒ 把 H18 升级成 `calc_verified` | `edge → 丢弃` |
| M7 | `web_injection_engines.py:2371` | `if expected in text and len(text) < 10000 and (` | `WEAK_EVIDENCE` | `SECRET_KEY`/`config` 在**任何** Flask/Django 默认错误页（DEBUG=on 的 traceback）或 WAF 泄露页里出现 ⇒ `High` 配置泄露（`:2380` 自评 `高`） | `edge → 丢弃` |
| M8 | `web_injection_engines.py:1206` | `if 'UNION' in payload.upper() and attack_status == 200:` | `WEAK_EVIDENCE` | `:1211` 的 `_db_kws` 含 `'mysql'`/`'oracle'`；**CF 错误页含 "Error code: 1101"** 且电商/WAF 页常提 "MySQL" ⇒ `_db_hit` 成立。**注意此处有基线对比（`:1217-1218`），所以只在基线干净时中** | `edge → 丢弃` |
| M9 | `net_ssrf_engines.py:343` | `if self._has_ssrf_indicator(stripped_text):` | `WEAK_EVIDENCE` | `:246-250` 的指标含裸 `'127.0.0.1'`/`'localhost'`/`'220'`/`'SSH'`：**任何反代错误页回显 "127.0.0.1 refused"**、或 WAF 页含 "220" 端口号 ⇒ `High` SSRF。`:342` 只剥了 payload 原文形态 | `edge → 丢弃` |
| M10 | `net_ssrf_engines.py:401` | `if has_diff and len(text) > 100:` | `WEAK_EVIDENCE` + `NO_BASELINE` | 注释（`:381-395`）已声明「长度变化不单独构成 SSRF」并加了 `_ssrf_reply_evidence` 二道闸（**好**），但 `:402` 的 `_ssrf_reply_evidence` 复用了同一张含 `127.0.0.1` 的表 ⇒ 闸门形同虚设 | `edge → 丢弃` |
| M11 | `net_ssrf_engines.py:844` | `if status < 400 and len(text) > 10:` | `WEAK_EVIDENCE` + `NO_BASELINE` | **`scan_internal_ports`**：`status<400 && len>10` 即报「内网服务发现」；对 SSRF-able 端点，反代兜底页 200+577B 会让 11 个端口**全部**报发现。`:846` 的 `_detect_service_by_banner` 还按**端口号**猜服务名 ⇒ 探测结果与响应内容无关 | `edge → 丢弃` |
| M12 | `net_ssrf_engines.py:1091` | `if self._is_base64_content(text):` | `WEAK_EVIDENCE` | `:1171-1179` 只要 >3 行纯 base64 字符集就判 —— **CDN 的 token/签名页、WAF 的 CSP nonce 块**都能命中 ⇒ `High` XXE-Base64 | `edge → 丢弃` |
| M13 | `net_ssrf_engines.py:1108` | `if has_diff and len(text) > 100:` (`XXE-疑似`) | `WEAK_EVIDENCE` | XXE 主判据 `:1071` 有 `_is_safe_xxe_rejection` 反证（**好**），但兜底 diff 分支完全裸奔；`:938-956` 的 `XXE_INDICATORS` 含 `'DOCTYPE'`/`'SYSTEM'`/`'Connection refused'` ⇒ WAF 的 XML 解析错误页必中 | `edge → 丢弃` |
| M14 | `input_injection_engines.py:391` | `if expected in text and len(text) < 10000:` | `WEAK_EVIDENCE` | **`detect_ognl` 全文零调用点**（已用 grep 确认 `src/vulnclaw` 仅 1 处 = 定义本身）。若将来接线，这里 `expected='id'`/`'49'` 是典型弱判据 | `unknown → 保持现状`（现在不可达，先不投工） |
| M15 | `input_injection_engines.py:577` | `if self._has_ldap_error(text):`（报 `High`，`:584`） | `WEAK_EVIDENCE` | `:484` 的 `LDAP_ERROR_INDICATORS` 含裸 `"ldap"`（4 字符，走子串）：**任何反代 4xx 页的 URL 里出现 `/ldap`** 或 CDN 页含 "Active Directory" 文案即中 | `edge → 丢弃` |
| M16 | `input_injection_engines.py:598` | `if len(text) > 500 and len(text) > len(normal_text) * 1.5:` | `WEAK_EVIDENCE` + `NO_BASELINE` | 比值判据，但 `has_diff` 前置（`:591`）在**基线是边缘页**时会通过；1.5× 长度比在 CF(7907B) vs 应用(577B) 上恒真 | `edge → 丢弃` |
| M17 | `input_injection_engines.py:289` | `return True`（`_is_el_target` 的兜底返回值） | `NO_BASELINE` | **门禁恒真**：三条判据（参数名 / Java 指示词）都不中时仍 `return True` ⇒ EL 引擎对**任何**参数全量发包，把 M14 类弱判据的暴露面放大到全站 | `unknown → 保持现状`（这是召回取舍，非误报源头） |
| M18 | `input_header_engines.py:181` | `if acao == origin:`（`:182` 可判 `Critical`） | `EDGE_CONFUSION` | `test_origin_reflection` **零守卫**（整个 `input_header_engines.py` 只在 `:702` 的 CRLF 路径调了 `detect_waf`）。**CDN/WAF 按 `Origin` 头回显 ACAO 是其常见默认行为**（CF 对带 `Origin` 的请求按 CORS 规范回显）⇒ 判 `Critical` 带凭证跨域 | `edge → 丢弃` |
| M19 | `input_header_engines.py:194` | `if origin in acao and acao != origin:` | `WEAK_EVIDENCE` | 子串包含判定：`https://evil-test-123456.com`（`:30` 的攻击者 origin 表）被 CDN 的回显头含子域片段即中 ⇒ `Medium` | `edge → 丢弃` |
| M20 | `input_header_engines.py:206` | `if acao == "null":` | `WEAK_EVIDENCE` | 反代的**默认 CORS 头**（部分 CDN 对预检失败直接回 `null`） | `edge → 丢弃` |
| M21 | `input_header_engines.py:249` | `if status == 200 or status == 204:` | `WEAK_EVIDENCE` | **预检判定只看状态码**：反代对 `OPTIONS` 一律回 200（不回 204 也满足），随后 `:255-259` 若 `Allow-Methods: *` 出现在**CDN 默认头**里即报 | `edge → 丢弃` |
| M22 | `input_content_engines.py:405` | `if status in (500, 400, 403) and len(text) > 100:` | `WEAK_EVIDENCE` + `EDGE_CONFUSION` | **判据本身就是「4xx/5xx」** = 与 `generic_error` 档位高度重合；`:406` 的 `error_keywords` 含裸 `'error'`/`'exception'`：CDN 的 400 页必含 ⇒ `Medium` 上传异常 | `edge → 丢弃` |
| M23 | `input_content_engines.py:1087` | `if status == 200 and len(text) > 10:` | `WEAK_EVIDENCE` | **10 字节**的长度门槛 ≈ 无门槛。`:1102` `.env` 分支的 `['DB_','API_','SECRET','KEY','PASSWORD']` 含裸 `KEY` ⇒ WAF 页写 "api key" 即报 `Critical`（`:1106`）。**注意**：`:1029` 有 `is_catch_all` 闸（**好**），但它只挡「与不存在路径同 sha256」，挡不住「任意 200 页」 | `edge → 丢弃` |
| M24 | `leak_logic_engines.py:101` | `if path in ("actuator", "actuator/env", "env") and self.ENV_HINT_RE.search(text):` | `WEAK_EVIDENCE` | `:75-77` 的 `ENV_HINT_RE` 含裸 `"spring."`：**任何含 "spring." 的 200 页**（含反代错误页的框架版本串）⇒ `High` 环境配置泄露（`:106`） | `edge → 丢弃` |
| M25 | `leak_logic_engines.py:125` | `if "json" in ctype and text_lower.startswith(("{\"", "[")):` | `WEAK_EVIDENCE` | **`{"` 开头的任何 JSON** —— CDN/WAF 的 JSON 错误体（`{"error":"..."}`）完全满足 ⇒ `Medium` Actuator 端点暴露（`:130`） | `edge → 丢弃` |
| M26 | `leak_logic_engines.py:305` | `status_diff = se != sg and se in (200, 401, 403) and sg in (200, 401, 403, 302)` | `NO_BASELINE` | **用户枚举**：只比对「admin」与随机用户的**状态码**，不比提示文案。WAF 对 `admin` 关键字**单独限流/挑战**（CF 对含 admin 的 POST 常回 403 挑战）⇒ `admin` 得 403、随机用户得 401 ⇒ 判枚举 | `edge → 丢弃` |
| M27 | `auth_idor_engines.py:862` | `if status == 200 and len(text) > 100:` (`:876` `High`) | `WEAK_EVIDENCE` + `NO_BASELINE` | **垂直越权**：`:864` 的 `admin_indicators` 含裸 `'users'`/`'config'`/`'system'`。反代把 `/admin` 回落成含这些词的公司首页 ⇒ 判 `High` 低权限可访问管理路径 | `edge → 丢弃` |
| M28 | `api_security_engines.py:336` | `if status1 == status2 and text1 == text2:`（方法定义 `api_security_engines.py:307` `_test_jwt_replay`） | `NO_BASELINE` | **两次相同请求得到相同响应 = 重放风险** —— 这是**恒真**判据（幂等 GET 天然如此）。且只在 `:121` `if token:`（`:120` `kwargs.get("jwt_token")`）提供 token 时才跑 | `unknown → 保持现状`（判据本身恒真，provenance 救不了，需改判据） |
| M29 | `api_security_engines.py:241` | `if status == 200 and elapsed > 3:` | `WEAK_EVIDENCE` | 单个别名查询 >3s 即报 `High` GraphQL DoS：**反代超时重试/冷启动**、CDN 回源 3s+ 都会中 | `edge → 标记 provenance_conflict` |
| M30 | `api_security_engines.py:292` | `if success_rate > 0.7 and 429 not in status_codes:` | `NO_BASELINE` | **限流绕过**：无限流=绕过的判据恒真（未部署限流的站点全部命中）。反代的 503/拒绝页让 `success_rate` 恰好 0.7-1.0 | `unknown → 保持现状`（判据语义错误） |
| M31 | `net_graphql_engines.py:371` | `if status == 200:` → `json.loads(text)` | `EDGE_CONFUSION` | `:372` 对**任意 200 响应**做 `json.loads`：CDN 错误页若是 HTML 会抛异常被 `:392` 吞掉；若是 JSON 错误体则 `'errors' in data` 成立 ⇒ `Medium` 别名碰撞（`:377`） | `edge → 丢弃` |
| M32 | `web_advanced_engines.py:252` | `if self.DATE_LOCAL_RE.search(text) and not self.DATE_LOCAL_RE.search(normal_text):` | `WEAK_EVIDENCE` | `:159-163` 的 `DATE_LOCAL_RE` 匹配 `Wed, 02-Nov-2026 12:34:56` 这种**标准 RFC 日期** —— 任何反代的 `Date:` 页脚/错误页时间戳必中 ⇒ `High` SSI Date 回显（`:255`） | `edge → 丢弃` |
| M33 | `web_advanced_engines.py:263` | `if self.SSI_ERROR_RE.search(text) and not self.SSI_ERROR_RE.search(normal_text):` | `WEAK_EVIDENCE` | 反过来：`[an error occurred while processing this directive]` 出现在**正常 Apache SSI 站**上，若基线是 CDN 页（不含该串）⇒ 基线对比失效 | `edge → 标记 provenance_conflict` |
| M34 | `web_advanced_engines.py:347` | `if marker not in text or marker in normal_text:` | `NO_BASELINE` | 原型污染：`:349` 要 `proto_hint.search(text)`（`:330` 含 `__proto__`/`[object Object]`）。**`[object Object]` 在 React/Vue 的调试输出、以及部分 WAF 页的 JS 里都有** ⇒ 恒真 | `edge → 丢弃` |
| M35 | `web_file_engines.py:293` | `if self._is_file_included(attack_text):`（`Critical`/`High`，`:305`） | `WEAK_EVIDENCE` | `:111-122` 的 `FILE_INCLUDE_INDICATORS` 含裸 `'127.0.0.1'`/`'localhost'`/`'<?xml'`/`'# Apache'`/`'# nginx'`：**CDN/WAF 错误页含 `# nginx` 或 `<?xml` 声明** ⇒ `Critical` LFI | `edge → 丢弃` |
| M36 | `web_file_engines.py:327` | `if self._is_base64_content(attack_text):`（`High`，`:333`） | `WEAK_EVIDENCE` | 同 M12 的 base64 判据（`:442-452`） | `edge → 丢弃` |
| M37 | `web_file_engines.py:344` | `if self._has_directory_listing(attack_text) and not self._has_directory_listing(normal_text):`（`High`，`:350`） | `WEAK_EVIDENCE` | `:150-154` 含 `r'<a href="[^"]+/">'` —— **任何反代错误页的返回链接**都满足 ⇒ `High` 目录列表 | `edge → 丢弃` |
| M38 | `http_engines.py:1008` | `if status == 200 and len(text) > 100:` + `:1011` `if baseline_text and text.strip() == baseline_text.strip():` | `WEAK_EVIDENCE` | **vhost 发现**（`Info`）：`:1011` 的基线对比是**整页精确比对** —— 反代错误页只差 `Ray ID` 一个字符串就绕过，30 条 vhost 全报 `Info` | `edge → 丢弃` |
| M39 | `http_engines.py:1206` | `if status in self.REDIRECT_STATUS_CODES:`（`:1211` `'type': f'开放重定向-疑似({desc})'`，`:1212` `'severity': 'Low'`） | `WEAK_EVIDENCE` | `Location` 为空但状态码是 30x —— **CDN 的 301 规范化重定向**（`http→https`、尾斜杠）天然满足 | `edge → 丢弃` |
| M40 | `http_engines.py:1564` | `if success_count >= threshold:`（`:1570` `'severity': 'High' if success_count >= concurrency * 0.5 else 'Medium'`） | `NO_BASELINE` | **竞争条件**：10 并发里 ≥2 次 `_is_success`（`:1586` 只要 2xx **或** 含 `success`/`ok`/`true`/`200` 等词）—— 任何允许并发的 GET 端点全中。**注意：`test_race_condition` 全项目零调用点**（仅 `:1483` 定义） | `unknown → 保持现状`（当前不可达） |
| M41 | `web_injection_engines.py:1869` | `if indicator not in text:`（`_has_cmd_output`，配 `:1871` 基线 / `:1873` payload 反证） | `WEAK_EVIDENCE` | 三层反证做得**很扎实**（基线+payload），但 `:1334-1353` 的 `CMD_OUTPUT_INDICATORS` 含 `'permission denied'`/`'command not found'` —— **反代 403 页写 "permission denied"**，且基线（若是 CDN 页）不含 ⇒ 判 `High` 命令执行 | `edge → 丢弃` |
| M42 | `auth_token_engines.py:1318` | `if re.match(r'^\d{10}$', cookie_value):`（`High`，`:1322`） | `WEAK_EVIDENCE` | 只凭「Cookie 值像时间戳」报 `High` Session ID 可预测 —— **CDN/WAF 下发的关联 Cookie**（如 `__cf_bm` 是 40+ 字符、但某些自制网关用 `dsec=1234567890`）会中 | `unknown → 保持现状`（这是设计取舍，非 provenance 可解） |
| M43 | `auth_credential_engines.py:280` | `return abs(len(text) - len(base_text)) > max(50, int(len(base_text) * 0.2))` | `WEAK_EVIDENCE` + `EDGE_CONFUSION` | **弱口令成功判定**：`:274` 要求有 session-cookie 或 success 词（**好**），但 `:280` 的长度差判据在**基线是 CDN 页**（577B）而攻击响应是登录页（2000B）时恒真 ⇒ 任意凭据组合都判成功 | `edge → 丢弃` |
| M44 | `http_advanced_engines.py:168` | `confused = conf_status == 200 and isinstance(conf_text, str) and len_ratio < self.CONFUSION_LEN_RATIO` | `WEAK_EVIDENCE` | **长度比 < 0.25**：`:153` 的基线门要求基线 200 + ≥100B。若基线是 CDN 错误页、混淆路径也返回 CDN 错误页 ⇒ 长度比 ≈ 0 ⇒ `confused=True`；再叠 `:176` 的 `cache_evidence_conf` ⇒ `High` | `edge → 丢弃` |
| M45 | `http_advanced_engines.py:234` | `if cf in ("hit", "dynamic"):` | `WEAK_EVIDENCE` | **`cf-cache-status: dynamic` 被当成「缓存证据」** —— `dynamic` 的语义恰恰是**该响应未被缓存**（CF 文档明示），是**反证**。这是 11-01 `max-age=0` 同类错误的翻版（`:231` 的 `x-cache: hit` 同理，`hit` 也可能来自基线而非混淆路径） | `edge → 标记 provenance_conflict` + 改判据 |
| M46 | `http_advanced_engines.py:61` | `if status != 200 or not isinstance(text, str) or "<form" not in text.lower():` | `EDGE_CONFUSION` | `CSRFEngine`：CDN 的**登录挑战页**（CF "Checking your browser" 带表单）含 `<form` ⇒ 对 `POST` 表单报 `Medium` CSRF 缺失。零守卫 | `edge → 丢弃` |

---

## 四、Low 风险（影响排序/噪声，不改变结论）

| # | 文件:行号 | 判据原文 | 风险类型 | 会被什么骗 | 建议接入 |
|---|---|---|---|---|---|
| L1 | `http_engines.py:684` | `if location and malicious_host in location:` | `EDGE_CONFUSION` | `Host 头注入-重定向劫持`（`High`，`:688`）：**边缘 301/302 会把注入 Host 放进 Location**（CF 的 http→https 规范化跳转） | 已在 `:666` 闸内 → `unknown → 保持现状` |
| L2 | `http_engines.py:837` | `if host in text:` | `WEAK_EVIDENCE` | 纯子串（`:836-844`）。这是 11-01 的**原始判据**，靠 `:752` 的上游闸兜住 | `unknown → 保持现状`（判据本身对，闸在上游） |
| L3 | `http_engines.py:1923` | `if param_value in text and param_value not in baseline_text:` | `WEAK_EVIDENCE` | `缓存键污染-参数反射`（`Medium`）：需求值 `cacheprobe7x9q`/`<script>alert(1)</script>` 被**反代回显 query** 即中；`:1898-1906` 有基线（**好**），但基线若是 CDN 页则反证失效 | `edge → 丢弃` |
| L4 | `http_advanced_engines.py:176` | `if cache_evidence_conf:` | `WEAK_EVIDENCE` | 见 M45：`dynamic` 被当缓存证据 | `edge → 标记 provenance_conflict` |
| L5 | `auth_token_engines.py:1014` | `if status in (200, 302) and 'code=' in location and 'error' not in location:` | `WEAK_EVIDENCE` | OAuth Scope 提升（`High`，`:1018`）：`code=` 在**任何** OAuth 反代的调试 Location 里出现 | `edge → 标记 provenance_conflict` |
| L6 | `input_business_engines.py:413` | `abs(len(text) - len(normal_text)) / max(1, len(normal_text))`（孤立表达式，结果被丢弃） | — | **死表达式**：`:412` `if admin_score >= 2:` 命中即 return，`:410` `if status == 200:` 之上无其他路径用到此式，只算不用。记录在此避免误当活判据 | `unknown → 保持现状`（应在代码清理时删除） |
| L7 | `middleware_exposure_engines.py:53` | `if not health or health[0] != 200 or not self._HEALTH_RE.search(health[1] or ""):` | `WEAK_EVIDENCE` | `:41` 的 `"UP"` 太宽，构造成本极低（见 H21 前半） | `edge → 丢弃`（与 H21 同批） |
| L8 | `middleware_exposure_engines.py:43` | `_USERS_RE = re.compile(r'"username"\s*:', re.I)` | `WEAK_EVIDENCE` | 这是 H21 第二段的**判据本体**：`"username":` 在任何 JSON 登录错误体/用户资料 API 里都有 | `edge → 丢弃`（与 H21 同批） |

---

## 五、最危险的一条（H8）

```python
# src/vulnclaw/engines/input_business_engines.py:693-709  (_scan_race_conditions)
async def _scan_race_conditions(self, target: str, session) -> List[Dict]:
    findings = []
    timeout = settings.timeout
    concurrency = 10

    if "order" in target.lower() or "purchase" in target.lower():
        product_id = self._extract_product_id(target) or "1"
        json_data = {"product_id": product_id, "quantity": 1}
        tasks = [async_post(target, json=json_data, session=session, timeout=timeout) for _ in range(concurrency)]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        success = sum(1 for r in responses if not isinstance(r, Exception) and self._parse_response(r)[0] == 200)
        if success >= 2:
            findings.append({
                'url': target,
                'type': '业务逻辑-竞态条件(库存超卖)',
                'severity': 'Critical',
```

**为什么它是本报告认定的最危险一条**（比 H1-H7 更危险）：

1. **判据 = 「10 个并发里有 2 个返回 200」**（`:704`）。这不是竞争条件的证据，而是**「这个端点允许并发」**的证据。任何幂等读接口、任何未加锁但业务正确的下单接口，都是这个形状。
2. **完全没有基线**：不比对「顺序单发 1 次是否也 200」。构造一个 2×2 对照（顺序 1 发 vs 并发 10 发）成本极低，但代码没做。
3. **完全没有 edge 判据**：反代/网关对 10 个并发 POST 的响应若被限流器排队后统一回 200（或对 `product_id=1` 的 `POST` 回落成 GET 首页 200），`success` 直接达标。**CDN 的 200 兜底页在这里是 100% 命中**。
4. **自评 `Critical` + `engine_confidence: '高'`**（`:708-709`），会进最高优先级报告区。
5. **它是在真实站点上第一批会炸的**：`BusinessLogicEngine` 的入口条件只是 `target` 含 `order`/`purchase`（`:244 kwargs` 匹配 `RACE_KEYWORDS`），电商站必满足。

**注意（如实标注）**：该分支的**入口**在 `input_business_engines.py:244`
（`if any(kw in target.lower() for kw in RACE_KEYWORDS)`）才成立，而其父方法 `scan()` 的调用需
`phases_executor.py` 派发。**我未实测该引擎在真实站点上的命中率** —— 上述判断源自代码判据结构，
不是实测结论。

---

## 六、已存在的守卫，以及「写了但判据路径没走到」的绕过

### 6.1 守卫清单与能力边界

| 守卫 | 位置 | 判据 | 覆盖了哪些中间层 | **漏了什么** |
|---|---|---|---|---|
| `BaseEngine.detect_waf()` | `base.py:876` | 24 个厂商 × 2-4 条**子串**（`:890-913`），只扫 `resp_text`（**不看响应头**） | 仅在**攻击响应正文**识别 WAF 品牌：CF/CF-Ray/`__cfduid`/`cf_clearance`、AWS WAF、ModSecurity、Akamai、F5、Imperva、Sucuri、Wordfence、Barracuda、Fortinet、PaloAlto、Radware、Citrix、DDoS-Guard、StackPath、**Fastly**、Azure、GCP、阿里云、腾讯云、CloudFront | **① 只看正文，不看头**：`:892` 的 `cf-ray` 是**响应头名**，在正文里几乎不出现 ⇒ CF 系的头指纹全部失效，只靠正文 "Cloudflare" 字样兜。**② 语义是「我被拦了」不是「谁生成的」**：命中后调 `try_waf_bypass` **继续攻击**（`web_injection_engines.py:880-893`），而不是丢弃该响应。**③ 200 状态的非拦截型 WAF 页**：`_detect_waf_sync` 不判状态码，只看签名；`Server: cloudflare` 在头里但正文无品牌时漏判。**④ 不覆盖自建反代**：nginx/openresty/haproxy/varnish 只在 `:907` 的 `X-Cache`/`X-Served-By` 里间接出现 |
| `BaseEngine._is_waf_block_page()` | `base.py:1355` | 11 条**极宽**正则（`:1357-1369`），含裸 `error` / `security` / `challenge` / `protection` / `invalid request` | —（用于 `try_waf_bypass` 第一阶段判「是否被拦」） | **判据宽到几乎恒真**：任何含 "error" 的页面（`:1366` `r"error"`）都会 True ⇒ `base.py:1143` 认为「经典 payload 被拦」，进而启动完整绕过链路。**这把「应用自己返回的业务错误」误判成「WAF 拦截」**，是绕过链路的假触发源。**只用于 `try_waf_bypass`，不影响 finding 判定**，但是 provenance 接入时**不可复用**为「edge 判据」 |
| `HostHeaderEngine._looks_like_upstream_error_page()` | `http_engines.py:771` | **已重构**：`:807` 委托 `core.response_origin.classify_origin()`；`:811` `return origin.source != SOURCE_APPLICATION`；`:812-829` 保留旧字符串表作 fallback | **已覆盖**（经共享层）：CF/CF-Ray/Ray ID/origin dns error、nginx/Apache 自署名、Akamai、Imperva、Sucuri、CloudFront、Fastly、Varnish、Azure FD、Netlify、`Server:` 头、非标准状态码 520-527/530/598/599、机制句（bad request syntax / unsupported protocol / invalid request header …） | **① 调用点不传 headers**：`:666`、`:752`、`:1005` 三处都是 `(status, text)` 两参 —— `classify_origin` 的 header 类证据（`cf-ray`/`cf-cache-status`/`x-served-by`/`via`，权 0.30-0.50）**在这些路径上全部收不到**，只能靠正文。**② 只覆盖 3/5 条判定路径**（`_test_single_host` `:666`、`_test_host_reflection` `:752`、`_probe_virtual_hosts` `:1005` 过闸；`_test_cache_poisoning`、`_test_password_reset_bypass` 未过，见 §6.2）。**③ `unknown` 被当 edge 用**（`:811`）：契约写 `unknown → 照常判定`，实现是「非 application ⇒ 不当证据」。对 HostHeader 是安全的，但**照抄到别处会致漏报** |
| `core.catch_all.is_catch_all()` | `core/catch_all.py:145`（`_is_catch_all_safe` 壳：`auth_engines_shared.py:16`） | `matches_baseline`（`:123`）：同状态码 + （同 sha256 或 长度差 ≤ max(2, 0.5%)）；只对 HTML 基线生效（`:129`）；根路径永不判（`:158`） | **SPA catch-all / 反代兜底页 / 软 404**：`SourceCodeLeak`、`SpringActuator`、`OAuth`、`PasswordReset`、`InfoLeak`、`Django`（`input_content_engines.py:1029`） | **① 只覆盖「路径猜测」**：对**同路径 + 参数变异**（`?id=1→?id=2`）完全无效 —— 这是**注入类引擎的全部场景**。**② 只对 HTML 生效**：`:129` `if not baseline.get("html"): return False` ⇒ JSON API 的 CDN 错误体（`{"error":...}`）不判。**③ 0.5% 长度容忍太严**：CDN 错误页插一个 Ray ID 就差 30+ 字节 ⇒ 绕过。**④ `is_shared_cacheable()` 谁都不管** |
| `http_engines.is_shared_cacheable()` | `http_engines.py:31` | 否决词优先（`no-store`/`private`/`must-revalidate`/`no-cache`）+ `public` 或 `max-age`/`s-maxage` **取值 > 0** | **缓存语义**（非 provenance） | 它判「这份头语义上允不允许共享缓存」，**不判这份头是谁写的**。CDN 自己发的 `public, max-age=60` 会被判「可缓存」⇒ **语义正确但归属错误**。这正是 provenance 层要补的那一半。**当前有 3 处绕过它**：`http_engines.py:1790`、`:1822`（自有子串）、`http_advanced_engines.py:231-235`（`cf-cache-status: dynamic` 当证据） |
| `is_server_output()` | `base.py:114` | status > 0 且正文非空且不是 `[REQUEST-*]`/`Blocked by egress/` 哨兵（`:47-51`） | **框架控制面自述文本**（去重/熔断/预算/急停/egress 降级） | **只判「是不是我们自己的控制面文本」，不判「是不是中间层的 HTML」**。它是**比 provenance 更低一层**的判据。**当前接入 6 个文件**：`net_ssrf_engines.py:325`、`web_injection_engines.py:1507`、`web_xss_engines.py:290`、`web_file_engines.py:261`、`input_injection_engines.py:208`（`respx`）—— 覆盖注入类引擎，**但不覆盖 `auxiliary` / `input_business` / `api_security` / `auth_idor` / `leak_logic` / `middleware`** |
| `strip_payload_reflection()` | `base.py:528` | 剥离 6 种编码形态的 payload 回显 | **回显型目标**（httpbin 类）的「自证误报」 | **只剥 payload 原文形态**。SSRF/CRLF 各自的 `_strip_payload_refl` 是**第二套实现**（`net_ssrf_engines.py:483`），只剥 4 种形态。且它剥的是「payload 的文本」，**剥不掉「CDN 错误页里的主机名」**（11-01 的 FC 就是这类） |
| `subdomain_takeover._similar()` 泛解析差分 | `subdomain_takeover.py:191` | 长度差 ≤20% + 前 200 字节 90% 相同 ⇒ 判泛解析产物排除 | **泛解析 wildcard**（真正的中间层形态之一） | 是**全仓唯一**做了「随机兄弟子域差分」的引擎（做得比 catch-all 更对）。但 `:198` 的 20% 长度容忍 + `:201` 的 90% 前缀比对对“同模板不同域名”（`:60` Netlify 页差异只在 Request ID）**会放过** |

### 6.2 「守卫写了但判定路径没走到」—— 7 处实证（2 个引擎的方法级扫描）

**用工具已确认（不是推测）**：按方法区间扫描 `_looks_like_upstream_error_page` 的命中情况：

| 方法 | 区间 | 过闸？ | 后果 |
|---|---|---|---|
| `_test_cache_poisoning` | 846-903 | **False** | CF 错误页头的 `Cache-Control` 直接进 `:889` 判定 |
| `_test_password_reset_bypass` | 904-956 | **False** | 边缘页回显的 `https://<injected-host>/...` 直接命 `:942` 报 **Critical** |
| `_probe_virtual_hosts` | 957-1032 | True（`:1005`） | ✅ |
| `CachePoisonEngine._analyze_cache_headers` | 1718-1765 | **False** | `:1746` |
| `CachePoisonEngine._test_header_injection` | 1766-1838 | **False** | `:1807` / `:1819` |
| `CachePoisonEngine._test_cache_deception` | 1839-1879 | **False** | `:1863-1864` |
| `CachePoisonEngine._test_cache_key_pollution` | 1880-1967 | **False** | `:1923` / `:1938` |

即：**`HostHeaderEngine` 自身的 5 条判定路径里，2 条没接闸；`CachePoisonEngine` 的 4 条判定路径，0 条接闸。**

### 6.3 另外 4 处「写了但从没被调用」（grep 实证，`src/vulnclaw` 全域）

| 守卫/能力 | 定义位置 | 调用点 | 结论 |
|---|---|---|---|
| `RaceConditionEngine.test_race_condition` | `http_engines.py:1483` | **0**（另一处 `input_content_engines.py:819` 是那个类自己的） | 整条竞争条件判定**离线** |
| `SSRFEngine.scan_internal_ports` | `net_ssrf_engines.py:809` | **0** | 内网端口发现**离线**（所以 M11 目前不产出，但一旦接线就是最高误报率的一条） |
| `ELInjectionEngine.detect_ognl` | `input_injection_engines.py:362` | **0** | Struts2 OGNL 检测**离线** |
| `core.utils.detect_waf(headers, body)` | `core/utils.py:4357` | **0**（`base.py:876` 是**同名但不同实现**的方法） | **第二套 WAF 判据**：`:4357` 版**吃 headers**（`:4358` `combined = str(headers) + body`），`base.py:876` 版**不吃**。两套口径并存 ⇒ 谁调哪套，结论就不同。**这是 H 级隐患：`base.py` 版漏判 `Server: cloudflare` 头，而 `utils` 版能判到** |

### 6.4 共享层当前的实际接线面（关键事实）

`core/response_origin.py`（879 行）与 `core/response_clustering.py`（22903B）**已落地**，
但**全仓只有 1 处生产调用点**：

```
src/vulnclaw/engines/http_engines.py:807   origin = classify_origin(status, text, headers)
```

即：**共享层已建好，但 96 个引擎里只有 1 个（`HostHeaderEngine` 的 1 条私有方法）在用。**
`tests/test_response_origin.py`（16547B）与 `tests/test_response_clustering.py`（19263B）已存在。
审计期间（02:51 / 04:36）这两个文件与 `http_engines.py` 被并发写入，**说明该层正在施工中** ——
本报告的行号与接线面以 `04:46` 状态为准。

---

## 七、`ResponseProvenance` 接入的实现建议（按契约 §"与现有 finding 的交互"）

1. **先修「守卫没铺满」，再谈「新引擎接入」。**
   把 `provenance_of()` 作为 `_looks_like_upstream_error_page` 的上位替代，在 `HostHeaderEngine`
   与 `CachePoisonEngine` 的**每一个** `async_get` 返回点后统一判一次（不要逐分支加 `if`）。
   收益：把 **6 条**裸奔判定路径一次收口（`HostHeaderEngine` 2 条 + `CachePoisonEngine` 4 条），
且是对 11-01 事故的直接闭环。
2. **`headers` 必须传进 `classify_origin`。**
   `http_engines.py:666/752/1005` 三处都丢掉了 `resp_headers`，白扔了 0.30-0.50 权重的
   头类证据（`cf-ray`/`x-served-by`/`cf-mitigated`）。这是**当前已实现能力未被充分利用**。
3. **区分「弱证据」与「强因果」再决定丢弃。** 契约 §52-64 明确：
   - `edge` + 弱证据 ⇒ **丢弃**
   - `edge` + 强因果（OOB 回连 / 差分复现 / 跨身份）⇒ **产出 + `provenance_conflict=True`**
   `SSRFEngine._test_ssrf_oob`、`framework_zero_day_engines._run_oob_scan`、`JWTEngine._jwt_accepted`
   属于后者，**不可套用 `edge → 丢弃`**，否则把 OOB 真洞丢掉。
4. **`unknown` 的处置必须逐引擎定，不能全局照抄 `:811`。**
   `:811` 的「非 application ⇒ 不当证据」对 HostHeader 正确；但若用于 `SQLi` 的 UNION 分支
   （`web_injection_engines.py:1206`，本就有基线对比）会把「基线取不到 ⇒ unknown」变成「不判定」，
   放大已有 FN。
5. **`generic_error` 与 `edge` 分开处置。** 契约同档，但 `input_content_engines.py:405`
   这类**判据本身就在 4xx/5xx 上**的分支，`generic_error` 识别后应直接不产出（否则
   「4xx ⇒ 上传异常」的语义与「generic_error ⇒ 不当作证据」直接冲突）。
6. **顺手统一 `detect_waf` 的两套实现**（`base.py:876` 不吃 headers vs `core/utils.py:4357` 吃）。
   建议：`base.py` 版改为委托 `classify_origin` 的 `edge_signals`，消灭第二套口径。

---

## 附录 A：审计方法与取证链

1. **批量定位**：`grep` 抓 6 类可疑模式（`if .* in text` / `len(text) >` / `status == 200` /
   裸 `severity: High|Critical` / 无 `baseline` 参与的 finding 块 / `detect_waf` 调用点）。
2. **逐条读上下文**：对每个命中读 ±60 行确认「该判据是否真的在产 finding 的路径上」，
   剔除注释、死分支（已在 §6.3 单列）、以及被上游闸兜住的无害项（§4 L1/L2）。
3. **守卫覆盖度量化**：按方法行区间扫描守卫名（§6.2 表格，脚本化）。
4. **行号复核**：把报告要引用的 **106 个 `文件:行号`** 全部用工具重新读取并断言存在
   （见附录 C）。**审计中途 `http_engines.py` 被并发改动**（82764→84504B，1944→1967 行），
   因此 http_engines 的行号**全部重新推导**，未沿用首次读取时的值。
5. **删除临时脚本**：`_runtime_cache/tmp/cite_verify.txt` 为行号核对产物。

## 附录 B：未验证项与审计局限（如实标注）

1. **未跑真实站点**：本报告全部是**静态判据分析**，没有任何一条是实测命中。11-01 那 1 条 FP
   是实测的；本报告的 H/M/L 条目是**「按判据结构推定的风险」**，需真实站点复测确认。
   这与审计档案 §6 的告诫一致：*「离线 fixture 全绿证明不了真实站点零误报」*。
2. **无法判断**：`http_engines.py` 在审计期间被改写（`:771` 从私有字符串表变成委托共享层），
   **我无法判断这是「已完成的修复」还是「进行中的半成品」** —— `:812-829` 保留了 fallback，
   但 3 个调用点都没传 `headers`，无法排除「作者以为传了」的可能。
3. **无法判断**：`core/response_origin.py` 的阈值（`APP_VETO=0.60` / `APP_FLOOR=0.40` /
   `MANUAL_CONF_FLOOR=0.85`）是否经真实站点校准。`tests/test_response_origin.py` 存在，
   但**测试通过 ≠ 真实站点正确**（同 11-01 教训）。
4. **无法判断**：`middleware_exposure_engines.py` / `subdomain_takeover.py` 的指纹是否真的
   会在反代页上命中。`_HEALTH_RE` 的 `"UP"`（`:41`）与 Netlify 的裸 `Not Found - Request ID`
   （`:60`）**看起来**极易误中，但我没有构造样本实测。
5. **未覆盖**：`api_security_engines.py` 的 `MassAssignmentEngine`、`net_graphql_engines.py`
   除 `:371` 外的分支、`llm_security_engines.py`、`framework_zero_day_engines*.py` 的**非 OOB**
   部分（OOB 部分天然有强证据，不需 provenance）。这些引擎判据结构更复杂，值得单独一轮审计。
6. **未覆盖**：`Docker/Vulhub` 不可用（本机虚拟化未启用），无法构造中间层靶场实测
   「自建反代固定 503 页」「WAF 拦截页」这两类场景。

## 附录 C：行号复核记录

- 复核对象：106 个 `文件:行号`
- 结果：**106 ok / 0 bad**
- 产物：`_runtime_cache/tmp/cite_verify.txt`（每行 `OK|文件|行号|该行原文前 100 字符`）
- 方法：`Get-Content -Encoding UTF8` 逐行索引 + 断言 `null` / 越界，全部通过后才写入本报告

---

## 附录 D：风险等级分布

| 等级 | 条目数 | 说明 |
|---|---|---|
| **High** | **23**（H1–H23） | 会产出 High/Critical 级误报 |
| **Medium** | **46**（M1–M46） | 产出 Info/Low 误报，或已降级但仍错误 |
| **Low** | **8**（L1–L8） | 影响排序/噪声，不改变结论 |
| **合计** | **77** | 其中 **4 条**明确标注为「当前不可达（零调用点）」或「死表达式」：M11、M14、M40、L6 |

**Top 5 接入顺序**（同 §1.2）：`HostHeaderEngine` → `CachePoisonEngine` → `BusinessLogicEngine`
→ `AuxiliaryEngine 族` → 注入类引擎的 `-疑似`兜底分支。
