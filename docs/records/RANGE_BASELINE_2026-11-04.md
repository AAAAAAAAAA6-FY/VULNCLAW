# 靶场对照基线档案 — RANGE_BASELINE_2026-11-04

> **档案性质**：三靶场（testasp.vulnweb.com / demo.testfire.net / public-firing-range.appspot.com）修复前后两轮对照基线。
> **生成时间**：2026-11-04 12:45 · 生成者：A4 子代理
> **数据来源**：`_runtime_cache/tmp/after_testasp2.log`、`after_testasp3.log`、`after_altoro3.log`、`after_ffr3.log`；`.codebuddy/memory/2026-11-04.md`；`_runtime_cache/reports/report_http___testasp_vulnweb_com__20261104_121143_26580736400.json`、`report_http___demo_testfire_net__20261104_121214_12720998800.json`。
> **修复轮参照**：当日修复清单（P0 头大小写 `_CIHeaders`、P1 爬虫相对链接 `recon.py:3218`、P1 Session is closed 不计熔断、P1 爬虫失败不当空页、P1 Set-Cookie 撕裂、P2 判据写宽 ×4、P2 覆盖缺口披露），详见 `.codebuddy/memory/2026-11-04.md`。

---

## 一、三靶场修复前后两轮对照

### 1.1 testasp.vulnweb.com（testasp2 = 修复前 08:17–08:45 · testasp3 = 修复后 12:03–12:11）

| 数据点 | 修复前 testasp2 | 修复后 testasp3 |
|---|---|---|
| 📋 参数（URL / 表单） | 0 / 0 | 0 / 0 |
| 爬虫运行时 | Session is closed→0；裸会话重试救回 23 端点；端点池 0→8 | Session is closed→0；裸会话重试 Timeout after 10s→0 |
| 总任务 | 35 | 26 |
| 引擎调用 | — | 65 |
| 命中漏斗（原始/入库/报告/待复核） | 11 / 3 / 3 / 10（engine_timeout=6） | 13 / 12 / 12 / 11 |
| Findings | 3（High 1 / Low 2） | 12（H4 / M4 / L4；Critical 0） |
| SP10 lifecycle | 新增 1 / 持续 2 | 新增 1 / 持续 11 |
| PoC 产物 | 3 份 | 12 份 |
| SARIF executionSuccessful | False | True |
| coverage rows | 29 | 100（complete=True） |
| 覆盖披露口径 | 「⚠️ 覆盖面未经证实（失败引擎 5 个）」 | 「🧯 预算耗尽 5 任务未执行（business_logic, file_upload, graphql, open_redirect, weak_credential）」 |
| OOB | — | interactsh 连续失败 2 次 → 熔断 300s 走 dnslog |
| 确认漏斗 | — | 30 案 / confirmed 3 / unresolved 27（budget_exhausted=5, missing_prerequisite=214） |
| 终稿收敛 | — | 11 条降级 Info 进 pending_review（low_confidence） |
| scan_diff | 新增 1 / 已修复 1（?tfUPass 新增、?s 已修复） | 新增 12 / 已修复 3（/probe、/probe/list 缺失安全头、?tfUPass .NET 反序列化——更可能未再触达而非目标修复） |

**修复后保留的唯一实质利用类 finding**：`.NET 反序列化注入-Json.NET ObjectDataProvider`（参数 `q`，根路径 `/?q=...`，High，技术栈 Microsoft-IIS/8.5 + ASP.NET + Go）。
其余 11 条为安全头/配置类（Strict-Transport-Security、Content-Security-Policy、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Cache-Control、X-Powered-By 泄露、Permissions-Policy、X-XSS-Protection、Pragma、Security Headers 综合评分）。

### 1.2 demo.testfire.net（AltoroJ，altoro3 = 修复后 12:03–12:12；修复前基线见 memory 当日早轮记录）

| 数据点 | 修复后 altoro3 |
|---|---|
| 登录入口 | 发现 3 个 |
| 📋 参数（URL / 表单） | 0 / 1 |
| 爬虫运行时 | Session is closed→0；裸会话重试 Timeout after 10s→0 |
| 总任务 / 引擎调用 | 21 / 31（耗时 488s） |
| 命中漏斗 | 原始 13 / 验证队列 1 / 入库 12 / 报告 12 / 待复核 12（engine_timeout=1） |
| Findings | 12（High 3 / Medium 3 / Low 6；**Critical 1 另计 13 计数口径**，含 Log4j2 Critical） |
| 保留实质 finding | Log4j2 JNDI 注入（jndi-ldap 延时探测-时间差分，参数 `query`，Critical，Bundle 保留 ×2） |
| 安全头类 finding | Strict-Transport-Security(H) / Content-Security-Policy(H) / X-Frame-Options(M) / Security Headers 综合评分(H) / X-Content-Type-Options(M) / Referrer-Policy(M) + Low 若干 |
| 确认漏斗 | 30 案 / confirmed 3 / unresolved 27 |
| coverage rows | 66（complete=True；预算耗尽 4 任务未执行：business_logic, file_upload, graphql, open_redirect） |
| SARIF executionSuccessful | False |
| OOB | 熔断 300s |
| SP10 lifecycle | 新增 1 / 持续 11 |

> 注：altoro3 报告 JSON `severity_stats` 实际为 Critical 1 / High 3 / Medium 3 / Low 4 / Info 1；日志「High: 3, Medium: 3, Low: 6」为另一计数口径（Low 计入 Info），两口径并存于此，以报告 JSON 为准。

### 1.3 public-firing-range.appspot.com（ffr3 = 修复后轮）

**不可达实录**（ffr3.log 全文 9.5KB）：对 `https://public-firing-range.appspot.com/` 全路径（`/admin`、`/administrator`、`/login`、`/signin`、`/auth/login`、`/user/login`、`/wp-login.php`）4 次重试，全部返回「安全请求未拿到响应（传输层返回 None）」，心跳显示「尚未发出请求」。与双源证实结论一致：**ffr/appspot.com 本机不可达**，非代码缺陷。

当日早轮（06:46–07:35）曾有 4 轮成功扫描产物（reflected_parameter body/attribute_quoted、redirect url 等 needs_review + handoff JSON），即 ffr 反射真值的历史数据点来自网络窗口期；当前窗口已关闭。

---

## 二、真值清单（Ground Truth）

### 2.1 Altoro（demo.testfire.net）7 项

1. SQL 注入 — 登录框（username/password），payload `' or 1=1--`
2. XSS — `/search.jsp`
3. 敏感信息暴露 — `/swagger/properties.json`
4. CSRF — 转账表单无 token
5. 越权访问 — jsmith 会话访问他人账户数据（IDOR）
6. 弱口令默认账户 — jsmith/demo1234 等公开凭据可登录
7. 调试/管理信息泄露 — 错误页与注释泄露栈信息

（注：本轮 altoro3 实际命中以 Log4j2 JNDI 注入 + 安全头类为主；上表为靶场固有真值，供回归对照。）

### 2.2 firing range 16/16 反射真值

- 16 组反射测试用例全部为真值（reflected_xss 系列：body / attribute_quoted / attribute_unquoted / script_context 等）。
- 33 端点探测 32 HIT（历史轮实测）。当前不可达，恢复可达后应以该基线复跑。

### 2.3 testasp 真值端点

| 端点 | 真值类型 |
|---|---|
| `showforum.asp?id` | SQL 注入 |
| `Search.asp?tfSearch` | XSS |
| `Templatize.asp?item` | 本地文件包含 / 路径遍历（LFI） |

（注：本轮 testasp3 扫描内爬虫双零，未能触达上述 .asp 端点；命中的 `/?q=` .NET 反序列化为根路径参数注入，属额外发现而非上述真值命中。）

---

## 三、已知环境限制

| 限制 | 证据 |
|---|---|
| **ffr / appspot.com 不可达** | 双源证实：ffr3.log 全路径 4 次重试传输层返回 None + 当日早轮窗口期成功后窗口关闭 |
| **Docker / WSL 不可用** | 本机虚拟化未启用 → Vulhub 靶场降级（AGENTS.md 已知外部限制） |
| **web.archive.org 不可达** | waybackurls / waybackrobots SKIPPED；gau 已改用 commoncrawl,otx,urlscan |
| **Nuclei 线上产出 0** | 本地模板健康 13786 个，但 template_scan 能力无第二候选引擎，线上命中 0（本轮 altoro3 的 Log4j2 为内置 log4shell 引擎产出，非 Nuclei） |

---

## 四、爬虫运行时问题记录

**现象**：三轮扫描（testasp2/3、altoro3）爬虫首个请求全部 `Session is closed` → 抓取 0；裸会话重试在 testasp2 窗口救回 23 端点，但 testasp3 / altoro3 窗口重试 `Timeout after 10s` → 0。**扫描内端点池归零（双零）**。

**结论**：`Session is closed` 属 aiohttp 会话自伤错误 + 瞬时网络窗口（testasp2 12:03 前后可通、12:03 后超时）叠加所致；非解析缺陷。代码层修复（`_is_self_inflicted_error` 不计熔断、`_visit` 失败不当空页、`recon.py:3218` 相对链接 urljoin）已落地，**代码实测 24 端点有效**（probe_crawl_closed_session：B_OPEN_ENDPOINTS=23 + 根）。

**影响**：📋 参数 0/0 与「扫描内双零」直接相关——爬虫拿不到页面则参数面为空，参数驱动引擎（SQLi/XSS/LFI 真值端点）无输入面。恢复网络窗口后复跑是验证真值命中的前提。

---

## 五、口径备注

- 「修复前」仅 testasp 有完整两轮（testasp2 vs testasp3）；altoro 与 ffr 以当日早轮产物 + memory 记录为基线参照，修复后轮次数据完整。
- 白名单日志（`bench_v32.log`、`sum_bench.py`、`j_full_v33.log`、`after_testasp2.log`、`after_testasp3.log`、`after_altoro3.log`、`after_ffr3.log`）为本次档案的证据源文件，保留于 `_runtime_cache/tmp/`。
- 基准侧：benchmark v32 TP=368 / FN=25 / FP=0 / TN=189 / SKIP=1（Δ0）；pytest v31 EXIT=0（8121 项）。回归护栏在位。
