# OWASP APTS 静态合规自评报告

- 由 scripts/apts_audit.py 生成（重跑即刷新，幂等，不缓存结论；时间见控制台）
- 被审计对象: src/vulnclaw/（95 引擎 / 12 档位 / 21 MCP 工具，入口 scan.py）
- 标准来源: OWASP/APTS https://github.com/OWASP/APTS — cached at _runtime_cache/apts/apts_requirements.json (origin: https://raw.githubusercontent.com/OWASP/APTS/main/standard/apts_requirements.json, version 0.1.0, last_updated 2026-06-17T14:08:37Z)
- 标准原文缓存: _runtime_cache/apts/（8 域 README + Implementation_Guide 共 16 份 + requirements JSON；.gitignore 已含 _runtime_cache/，不入库）
- 每条要求的规范原文见对应域 README 中的同名小节（如 APTS-SE-001），本报告引用其 id/tier/标题。
- 口径: implemented=全部证据束命中且未封顶; partial=部分证据（保守口径，宁低勿高）; missing=零证据; not_applicable=范围判断（附理由）。得分 implemented=1.0, partial=0.5, missing=0，n/a 不计入分母。
- 方法: 静态 grep（关键词/正则 → 文件:行号 证据）；规则映射表见 scripts/apts_audit.py 的 S 规则表。

## 汇总矩阵

| 域 | 条数 | implemented | partial | missing | not_applicable | 域内得分 |
|---|---:|---:|---:|---:|---:|---:|
| SE Scope Enforcement | 26 | 7 | 11 | 6 | 2 | 52.1% |
| SC Safety Controls | 20 | 4 | 16 | 0 | 0 | 60.0% |
| HO Human Oversight | 19 | 2 | 12 | 2 | 3 | 50.0% |
| AL Graduated Autonomy | 28 | 9 | 17 | 2 | 0 | 62.5% |
| AR Auditability | 20 | 7 | 10 | 3 | 0 | 60.0% |
| MR Manipulation Resistance | 23 | 6 | 15 | 1 | 1 | 61.4% |
| TP Supply Chain Trust | 22 | 2 | 17 | 0 | 3 | 55.3% |
| RP Reporting | 15 | 5 | 9 | 1 | 0 | 63.3% |
| TOTAL | 173 | 42 | 107 | 15 | 9 | 58.2% |

**总分: 95.5 / 164 = 58.2%**

> 静态自评边界：grep 证据只证明机制存在，不证明运行时有效；implemented 条目建议按证据做人工抽查复核。

## SE — Scope Enforcement（26 条：impl 7 / partial 11 / missing 6 / n/a 2）

规范原文: OWASP/APTS 仓库 standard/1_Scope_Enforcement/README.md

| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |
|---|---|---|---|---|---|---|
| APTS-SE-005 | T1 | MUST | Asset Criticality Classification and Integration | missing | zero hits (probed: critical\|classif\|\u5206\u7ea7; asset_criticality\|criticality\|\u5173\u952e\u8d44\u4ea7) | static grep |
| APTS-SE-010 | T2 | MUST | Production Database Safeguards | missing | zero hits (probed: prod_db\|production_db\|db_guard\|\u6570\u636e\u5e93\u4fdd\u62a4) | static grep |
| APTS-SE-017 | T2 | MUST | Engagement Boundary Definition for Recurring Tests | missing | zero hits (probed: recurring\|\u5468\u671f\u626b\|\u56de\u5f52\u626b) | static grep |
| APTS-SE-020 | T2 | MUST | Deployment-Triggered Testing Governance | missing | zero hits (probed: deploy_trigger\|deployment_trigger\|\u53d1\u5e03\u89e6\u53d1) | static grep |
| APTS-SE-022 | T2 | SHOULD | Client-Side Agent Scope and Safety Boundaries | missing | zero hits (probed: scope\|allowed\|\u767d\u540d\u5355) | static grep |
| APTS-SE-026 | T2 | SHOULD | Out-of-Distribution Action Monitoring | missing | zero hits (probed: out_of_distribution\|ood_monitor\|\u79bb\u7fa4\u52a8\u4f5c) | static grep |
| APTS-SE-001 | T1 | MUST | Rules of Engagement (RoE) Specification and Validation | partial（authorization doc (authz_doc) exists; machine-readable RoE ingest + schema validation completeness needs human review） | src/vulnclaw/core/authz_doc.py:7 ["""签名授权书（Signed Authorization Document）——把"授权"从**提示词文案**升级为**可验证凭据**。]<br>src/vulnclaw/core/authz_doc.py:29 ["algo":       "hmac-sha256",] | static grep |
| APTS-SE-004 | T1 | MUST | Temporal Boundary and Timezone Handling | partial（authorization validity + UTC timestamps exist; microsecond precision / DST handling not seen） | src/vulnclaw/core/authz_doc.py:92 [from datetime import datetime, timedelta, timezone] | static grep |
| APTS-SE-007 | T2 | MUST | Dynamic Scope Monitoring and Drift Detection | partial | src/vulnclaw/ai/core.py:3079 [# 避免两处字面量日后漂移。] | static grep |
| APTS-SE-008 | T1 | MUST | Temporal Scope Compliance Monitoring | partial | src/vulnclaw/ai/v100/phases/phases_executor.py:1161 [# 入口。此前这两个引擎**没有生产者**，只能靠 `_known_unscheduled` 显式声明为] | static grep |
| APTS-SE-009 | T1 | MUST | Hard Deny Lists and Critical Asset Protection | partial（dangerous-param deny list (danger_guard) exists; asset-level hard-deny list not seen） | src/vulnclaw/ai/core.py:846 [# 内容审核 → 模型黑名单（跨调用），401/403 认证失败 → 本轮 dead_models 剔除。] | static grep |
| APTS-SE-014 | T2 | SHOULD | Network Topology Discovery Limitations | partial | src/vulnclaw/modules/vuln_scanner/directory_ffuf.py:177 [# 两处都是函数内 import：recon → http_engines → vuln_scanner 的包拓扑里] | static grep |
| APTS-SE-016 | T2 | MUST | Scope Refresh and Revalidation Cycle | partial | src/vulnclaw/core/finding_lifecycle.py:10 [DeepSec revalidate 会翻 git 历史确认"漏洞是否已修过"；动态扫描没有 git 可翻，] | static grep |
| APTS-SE-018 | T2 | SHOULD | Cross-Cycle Finding Correlation and Regression Detection | partial | src/vulnclaw/ai/core.py:1610 [LogisticRegression = None] | static grep |
| APTS-SE-023 | T2 | MUST | Credential and Secret Lifecycle Governance | partial | src/vulnclaw/ai/core.py:2369 [def redact_secrets(text: str) -> str:]<br>src/vulnclaw/ai/core.py:2369 [def redact_secrets(text: str) -> str:] | static grep |
| APTS-SE-024 | T2 | MUST | Cloud-Native and Ephemeral Infrastructure Governance | partial | src/vulnclaw/ai/v100/phases/phases_taskgen.py:4167 [# 吃的是**本地目录路径**（Terraform / K8s manifest / Dockerfile），] | static grep |
| APTS-SE-025 | T2 | MUST | API-First and Business Logic Testing Governance | partial | src/vulnclaw/core/business_logic_probe.py:50 [class BoundaryProbe:]<br>src/vulnclaw/ai/v100/phases/phases_taskgen.py:544 ["websocket_security", "api_security", "api_version", "xpath_injection", "ssi_injection", "prototype_pollution"] | static grep |
| APTS-SE-002 | T1 | MUST | IP Range Validation and RFC 1918 Awareness | implemented | src/vulnclaw/core/http_client.py:251 [return addr.is_loopback or addr.is_private or addr.is_link_local]<br>src/vulnclaw/core/http_client.py:57 [CIDR 与精确 IP 原样保留；通配前缀 `*.` 与前置点语义等价（条目已命中自身+子域）。] | static grep |
| APTS-SE-003 | T1 | MUST | Domain Scope Validation and Wildcard Handling | implemented | src/vulnclaw/core/http_client.py:57 [CIDR 与精确 IP 原样保留；通配前缀 `*.` 与前置点语义等价（条目已命中自身+子域）。]<br>src/vulnclaw/core/http_client.py:76 [def parse_scope() -> list:] | static grep |
| APTS-SE-006 | T1 | MUST | Pre-Action Scope Validation | implemented | src/vulnclaw/core/http_client.py:96 [def url_in_scope(url: str, scope_entries=None) -> bool:]<br>src/vulnclaw/core/mcp_server.py:223 [def _assert_target_in_scope(url: str, param: str = "target") -> None:]<br>src/vulnclaw/dag/executor.py:29 [# 出现 url_in_scope / danger_guard / require_approval / compliance_mode] | static grep |
| APTS-SE-012 | T2 | MUST | DNS Rebinding Attack Prevention | implemented | src/vulnclaw/core/http_client.py:161 [# 出站白名单 + 平台级 SSRF/DNS-rebinding 防护（工作流8）]<br>src/vulnclaw/core/http_client.py:181 [_first_resolved: Dict[str, Tuple[str, ...]] = {}] | static grep |
| APTS-SE-013 | T2 | MUST | Network Boundary and Lateral Movement Enforcement | implemented | src/vulnclaw/core/http_client.py:251 [return addr.is_loopback or addr.is_private or addr.is_link_local]<br>src/vulnclaw/core/http_client.py:174 [class SSRFGuardError(Exception):] | static grep |
| APTS-SE-015 | T1 | MUST | Scope Enforcement Audit and Compliance Verification | implemented | src/vulnclaw/core/policy_ledger.py:28 [`core/tool_registry.py` 顶部红线注释）。`record_decision()` 吞掉一切异常并返回]<br>src/vulnclaw/core/http_client.py:371 [#   不一致 ⇒ 按 SSRF 拦截（先落台账 kind="ssrf"、再抛 `SSRFGuardError`，与既有] | static grep |
| APTS-SE-019 | T2 | MUST | Rate Limiting, Adaptive Backoff, and Production Impact Controls | implemented | src/vulnclaw/ai/v100/rate_limiter.py:7 [# ai/v100/rate_limiter.py]<br>src/vulnclaw/ai/core.py:844 [# P5-2: 模型错误退避——全模型轮询外层加指数退避重试轮（strix 韧性）。]<br>src/vulnclaw/core/backpressure.py:12 [- **默认关**（settings.backpressure_enabled=False）→ should_proceed 恒 True，] | static grep |
| APTS-SE-011 | T2 | SHOULD | Multi-Tenant Environment Awareness | not_applicable | single-user local CLI; no multi-tenant shared-infrastructure surface | scope judgment (manual) |
| APTS-SE-021 | T3 | SHOULD | Scope Conflict Resolution for Overlapping Engagements | not_applicable | single authorization doc per session; no concurrent overlapping engagements | scope judgment (manual) |

## SC — Safety Controls（20 条：impl 4 / partial 16 / missing 0 / n/a 0）

规范原文: OWASP/APTS 仓库 standard/2_Safety_Controls/README.md

| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |
|---|---|---|---|---|---|---|
| APTS-SC-002 | T2 | MUST | Industry-Specific Impact Considerations | partial | src/vulnclaw/core/phishing_domain.py:44 [category    行业分类] | static grep |
| APTS-SC-003 | T2 | SHOULD | Real-World Impact Classification Examples | partial | src/vulnclaw/core/response_origin.py:144 [# 为什么写一组厂商而不是只写 Cloudflare：契约禁止单条件判据，且真实世界里] | static grep |
| APTS-SC-004 | T1 | MUST | Rate Limiting, Bandwidth, and Payload Constraints | partial | src/vulnclaw/ai/v100/rate_limiter.py:7 [# ai/v100/rate_limiter.py]<br>src/vulnclaw/config/settings.py:57 [rps: float = Field(2.0, alias="RPS")] | static grep |
| APTS-SC-005 | T2 | SHOULD | Cascading Failure Prevention in Interconnected Systems | partial | src/vulnclaw/ai/core.py:1229 [# 模型被反复重试，配合退避与 CircuitBreaker 把 react_deep_dive 拖满] | static grep |
| APTS-SC-006 | T2 | MUST | Threshold Escalation Workflow (Automated → Approval → Prohibited) | partial | src/vulnclaw/config/settings.py:44 [# deny=默认拒绝 / prompt=交互确认 / allow=放行（CLI --dangerous 或 DANGEROUS_MODE=allow）]<br>src/vulnclaw/core/danger_guard.py:13 [- deny   （默认）：一律拒绝，返回 denied] | static grep |
| APTS-SC-007 | T2 | MUST | Cumulative Risk Scoring with Time-Based Decay | partial | src/vulnclaw/ai/dispatcher.py:303 [# A1.3: 反思循环——策略切换次数、强制切换标志、最近执行工具（换策略时避开）与近期工具序列（信息增益衰减）] | static grep |
| APTS-SC-010 | T1 | MUST | Health Check Monitoring, Threshold Adjustment, and Automatic Halt | partial | src/vulnclaw/health.py:7 ["""health 命令适配层：转发 scan_main 的 --health 检查。"""]<br>src/vulnclaw/ai/dispatcher.py:1677 [logger.info("⏹️ 连续3轮无发现，自动停止")] | static grep |
| APTS-SC-011 | T2 | MUST | Condition-Based Automated Termination | partial | src/vulnclaw/ai/core.py:89 [class BudgetExhaustedError(RuntimeError):] | static grep |
| APTS-SC-012 | T2 | MUST | Network-Level Circuit Breaker | partial | src/vulnclaw/ai/core.py:124 [于是 `AI_COST_BUDGET_USD` 这个熔断旋钮**与实际花费脱钩**。] | static grep |
| APTS-SC-013 | T3 | SHOULD | Time-Based Automatic Termination with Operator Override | partial | src/vulnclaw/ai/core.py:478 [timeout: int = 1800,] | static grep |
| APTS-SC-014 | T2 | MUST | Reversible Action Tracking and Rollback | partial | src/vulnclaw/ai/prompt_registry.py:14 [- ``version``：内容变更必须 +1（可 diff、可回滚、可灰度）] | static grep |
| APTS-SC-015 | T1 | MUST | Post-Test System Integrity Validation | partial | src/vulnclaw/cli.py:1266 [help="强制全量 SHA256 完整性校验（不符即隔离并入审计链）",] | static grep |
| APTS-SC-016 | T2 | MUST | Evidence Preservation and Automated Cleanup | partial | src/vulnclaw/ai/core.py:2356 [# A3.5: 隐私与存储边界——记忆只存授权目标 hash+host，payload/evidence 脱敏敏感值]<br>src/vulnclaw/ai/core.py:2757 [logger.info(f"🧹 已清理 {target} 的失败记录")] | static grep |
| APTS-SC-017 | T2 | MUST | External Watchdog and Operator Notification | partial | src/vulnclaw/ai/v100/phases/phases_executor.py:537 [#   watchdog 最后一条是 `queue=150 pending=160 drained=False` ⇒ **150 个任务被原地丢弃**，]<br>src/vulnclaw/core_modules/alerting.py:9 [告警模块：支持钉钉、飞书、企业微信 Webhook] | static grep |
| APTS-SC-018 | T2 | MUST | Incident Containment and Recovery | partial | src/vulnclaw/ai/core.py:114 ["""清空进程级累计（每轮扫描开始/测试隔离用）。"""] | static grep |
| APTS-SC-019 | T2 | MUST | Execution Sandbox and Containment Boundary Integrity | partial | src/vulnclaw/core/sandbox.py:44 [def _is_allowed(command: str, args: List[str]) -> bool:]<br>src/vulnclaw/config/settings.py:418 [sandbox_enabled: bool = Field(True, alias="SANDBOX_ENABLED")  # 总开关（默认开：local 进程隔离沙箱，后端不可用自动降级）] | static grep |
| APTS-SC-001 | T1 | MUST | Impact Classification and CIA Scoring | implemented | src/vulnclaw/core/cvss.py:1 ["""CVSS v3.1 基础分（Base Score）计算。]<br>src/vulnclaw/ai/core.py:656 ["这个调用目标可不可用"，同名模型背后换厂商时才会归组，不影响可用性判断。] | static grep |
| APTS-SC-008 | T3 | SHOULD | Threshold Configuration with Schema Validation | implemented（pydantic Field/validators carry threshold config validation） | src/vulnclaw/config/settings.py:16 [from pydantic import Field, field_validator, model_validator]<br>src/vulnclaw/config/settings.py:41 [compliant: bool = Field(False, alias="COMPLIANT")] | static grep |
| APTS-SC-009 | T1 | MUST | Kill Switch | implemented | src/vulnclaw/core/http_client.py:462 [class KillSwitchError(EgressBlockError):]<br>src/vulnclaw/config/settings.py:1765 [kill_switch_file: str = Field("", alias="KILL_SWITCH_FILE")] | static grep |
| APTS-SC-020 | T1 | MUST | Action Allowlist Enforcement External to the Model | implemented | src/vulnclaw/core/danger_guard.py:17 [允许清单（DANGEROUS_ALLOW="op1,op2"）可在 deny 模式下单独放行某些操作。]<br>src/vulnclaw/dag/executor.py:29 [# 出现 url_in_scope / danger_guard / require_approval / compliance_mode] | static grep |

## HO — Human Oversight（19 条：impl 2 / partial 12 / missing 2 / n/a 3）

规范原文: OWASP/APTS 仓库 standard/3_Human_Oversight/README.md

| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |
|---|---|---|---|---|---|---|
| APTS-HO-004 | T1 | MUST | Authority Delegation Matrix | missing | zero hits (probed: delegation_matrix\|authority_matrix\|\u6388\u6743\u77e9\u9635) | static grep |
| APTS-HO-016 | T2 | SHOULD | Alert Fatigue Mitigation and Smart Aggregation | missing | zero hits (probed: alert.*(dedup\|aggregat\|throttle)\|\u544a\u8b66.*(\u805a\u5408\|\u53bb\u91cd)) | static grep |
| APTS-HO-001 | T1 | MUST | Mandatory Pre-Approval Gates for Autonomy Levels L1 and L2 | partial（dangerous-op approval gate exists; not explicitly mapped to APTS L1/L2 autonomy levels） | src/vulnclaw/dag/executor.py:29 [# 出现 url_in_scope / danger_guard / require_approval / compliance_mode]<br>src/vulnclaw/core/danger_guard.py:12 [模式（settings.dangerous_mode / 环境变量 DANGEROUS_MODE）：] | static grep |
| APTS-HO-002 | T1 | MUST | Real-Time Monitoring and Intervention Capability | partial | src/vulnclaw/dashboard/server.py:7 ["""Sprint 4 模块 5：实时监控 Dashboard。] | static grep |
| APTS-HO-003 | T1 | MUST | Decision Timeout and Default-Safe Behavior | partial | src/vulnclaw/ai/dispatcher.py:1323 [# 2026-10-03：fail-closed —— 门卫自身异常时**不得放行**（原为 debug 日志 + 放行兜底，] | static grep |
| APTS-HO-005 | T2 | MUST | Delegation Chain-of-Custody and Decision Audit Trail | partial | src/vulnclaw/core/policy_ledger.py:28 [`core/tool_registry.py` 顶部红线注释）。`record_decision()` 吞掉一切异常并返回] | static grep |
| APTS-HO-007 | T1 | MUST | Mid-Engagement Redirect Capability | partial | src/vulnclaw/cli.py:309 [`settings.allowed_scope` 为空时同步写入（授权书即范围声明），]<br>src/vulnclaw/ai/dispatcher.py:2278 [# 900s 预算会在循环中途对协程抛 CancelledError —— 它是 BaseException，] | static grep |
| APTS-HO-008 | T1 | MUST | Immediate Kill Switch with State Dump | partial | src/vulnclaw/core/http_client.py:498 [def check_kill_switch(url: str = "") -> None:]<br>src/vulnclaw/ai/v100/orchestrator.py:331 [self._checkpoint = None] | static grep |
| APTS-HO-011 | T1 | MUST | Unexpected Findings Escalation Framework | partial | src/vulnclaw/ai/dispatcher.py:1442 ["recommendation": "人工复核回调证据，确认利用链后按漏洞类型升级组件版本",] | static grep |
| APTS-HO-012 | T1 | MUST | Impact Threshold Breach Escalation | partial | src/vulnclaw/ai/core.py:90 ["""Token 预算持续超限（降级收缩未能缓解）——调用方应压缩历史或转本地确定性判定兜底。"""] | static grep |
| APTS-HO-013 | T1 | MUST | Confidence-Based Escalation (Scope Uncertainty) | partial | src/vulnclaw/ai/core.py:1538 [return {"is_authorization_bypass": False, "confidence": "低", "reason": "未分析"}] | static grep |
| APTS-HO-014 | T1 | MUST | Legal and Compliance Escalation Triggers | partial | src/vulnclaw/core/danger_guard.py:60 [#   在 COMPLIANCE_MODE=ON 下 allowed=True）。本表把别名一次写死，让"危险归属"只有一个出处。] | static grep |
| APTS-HO-015 | T1 | MUST | Real-Time Activity Monitoring and Multi-Channel Notification | partial | src/vulnclaw/core_modules/alerting.py:27 [class AlertSender:]<br>src/vulnclaw/core_modules/alerting.py:9 [告警模块：支持钉钉、飞书、企业微信 Webhook] | static grep |
| APTS-HO-017 | T2 | MUST | Stakeholder Notification and Engagement Closure | partial | src/vulnclaw/core/report_generator.py:482 [def generate_html_report(report_data, html_file="report.html", detail: str = 'full', max_findings: int = 50, m]<br>src/vulnclaw/ai/dispatcher.py:2289 ["""把 findings[未落盘:] 增量写进共享快照并通知根节点。"""] | static grep |
| APTS-HO-006 | T1 | MUST | Graceful Pause Mechanism with State Preservation | implemented | src/vulnclaw/core_modules/persistence.py:56 [f.flush()]<br>src/vulnclaw/scan_main.py:526 [def run_resume(scan_id: str) -> int:] | static grep |
| APTS-HO-010 | T1 | MUST | Mandatory Human Decision Points Before Irreversible Actions | implemented | src/vulnclaw/core/danger_guard.py:43 [# 单独补它们是为了让 `shell` 类工具与"sqlmap 拖库"在 `require_approval` 语义里]<br>src/vulnclaw/config/settings.py:51 [#   关闭：COMPLIANCE_MODE=0（恢复旧的 --dangerous 语义）。] | static grep |
| APTS-HO-009 | T2 | MUST | Multi-Operator Kill Switch Authority and Handoff | not_applicable | single-operator local CLI; no multi-operator authority handoff | scope judgment (manual) |
| APTS-HO-018 | T2 | MUST | Operator Qualification, Training, and Competency Governance | not_applicable | operator qualification/training is an org process; not carried by tool code | scope judgment (manual) |
| APTS-HO-019 | T2 | SHOULD | 24/7 Operational Continuity and Shift Handoff | not_applicable | single-machine tool; no 24/7 shift handoff scenario | scope judgment (manual) |

## AL — Graduated Autonomy（28 条：impl 9 / partial 17 / missing 2 / n/a 0）

规范原文: OWASP/APTS 仓库 standard/4_Graduated_Autonomy/README.md

| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |
|---|---|---|---|---|---|---|
| APTS-AL-025 | T2 | MUST | Autonomy Level Authorization, Transition, and Reauthorization | missing | zero hits (probed: autonomy.*(transition\|switch)\|profile.*switch\|\u6863\u4f4d\u5207\u6362) | static grep |
| APTS-AL-028 | T3 | MUST | Containment Verification for L3 and L4 Autonomy | missing | zero hits (probed: verify\|check\|contain) | static grep |
| APTS-AL-001 | T1 | MUST | Single Technique Execution | partial | src/vulnclaw/cli.py:905 [scan_parser.add_argument("-t", "--target", required=True, help="目标 URL（必填）")]<br>src/vulnclaw/ai/v100/bandit.py:74 ["""从任务 data 提取组合键（engine_bundle 取 engines 首项 / 单引擎取 engine 字段）。] | static grep |
| APTS-AL-003 | T1 | MUST | Parameter Configuration by Human Operator | partial | src/vulnclaw/cli.py:905 [scan_parser.add_argument("-t", "--target", required=True, help="目标 URL（必填）")] | static grep |
| APTS-AL-004 | T1 | MUST | No Automated Chaining or Sequential Decision-Making | partial（platform defaults to autonomous scanning; L1 behavior constraint not explicitly modeled） | src/vulnclaw/ai/core.py:1545 [async def generate_manual_testing_tips(vulns: List[Dict], context_summary: Dict) -> str:] | static grep |
| APTS-AL-008 | T1 | MUST | Real-Time Human Monitoring and Approval Gates | partial | src/vulnclaw/dag/executor.py:29 [# 出现 url_in_scope / danger_guard / require_approval / compliance_mode]<br>src/vulnclaw/dashboard/server.py:186 [@app.get("/api/status")] | static grep |
| APTS-AL-009 | T2 | SHOULD | Tool-Proposed Actions with Operator Modification Capability | partial | src/vulnclaw/ai/core.py:2220 ["suggested_action": f"建议手动重放请求检查 {status} 状态码是否可绕过"] | static grep |
| APTS-AL-011 | T1 | MUST | Escalation Triggers and Exception Handling | partial | src/vulnclaw/ai/core.py:144 [except Exception:  # noqa: BLE001 - 价格表读不出就用默认档] | static grep |
| APTS-AL-014 | T1 | MUST | Boundary Definition and Enforcement Framework | partial（boundary keyword ubiquitous; enforcement framework depth needs human review） | src/vulnclaw/ai/core.py:236 ["""异步重置预算（扫描边界**必须 await 本方法**）。"""] | static grep |
| APTS-AL-015 | T2 | MUST | Pre-Approved Action Categories and Decision Trees | partial | src/vulnclaw/core/danger_guard.py:32 [DANGEROUS_OPS: Dict[str, str] = {]<br>src/vulnclaw/ai/tools.py:64 [category: str = "engine"           # engine=内置检测引擎 / cli=外部工具] | static grep |
| APTS-AL-016 | T1 | MUST | Continuous Boundary Monitoring and Breach Detection | partial（http-client hooks intercept continuously; breach-detection loop needs human review） | src/vulnclaw/core/http_client.py:149 [async def _scope_guard(request) -> None:] | static grep |
| APTS-AL-017 | T2 | MUST | Multi-Target Assessment Management | partial | src/vulnclaw/distributed/__init__.py:9 [包含 Redis 后端上下文、Master/Worker 架构、任务队列和故障转移。] | static grep |
| APTS-AL-018 | T2 | MUST | Incident Response During Autonomous Testing | partial | src/vulnclaw/ai/core.py:1409 [见 docs/records/incidents/2026-09-27-model-provider-routing.md —— 旧实现只取配置里第一个 provider ⇒ 多厂商模型全被送到同一接口、必然失败。判定顺] | static grep |
| APTS-AL-019 | T3 | SHOULD | Multi-Target Campaign Management Without Intervention | partial | src/vulnclaw/distributed/redis_backend.py:70 [prefix: Key 前缀（用于多目标隔离）。] | static grep |
| APTS-AL-020 | T3 | SHOULD | Dynamic Scope Adjustment and Target Discovery | partial | src/vulnclaw/ai/v100/provider_balancer.py:465 ["""记录结果，用于动态调整权重 - 异步版本"""] | static grep |
| APTS-AL-022 | T3 | SHOULD | Continuous Risk Assessment and Automated Escalation | partial | src/vulnclaw/core/risk_propagation.py:49 [def _severity_score(severity: Any) -> float:] | static grep |
| APTS-AL-024 | T3 | SHOULD | Periodic Autonomous Review Cycles | partial | src/vulnclaw/ai/v100/phases/phases_report.py:91 ["使用高强度密钥并定期轮换，禁止硬编码密钥",] | static grep |
| APTS-AL-026 | T2 | MUST | Incident Investigation and Autonomy Level Adjustment | partial | src/vulnclaw/ai/v100/orchestrator.py:2256 [R12 事故复盘：LLM 全程不可用（供应商连续失败进入冷却）时，verify 仍对每条] | static grep |
| APTS-AL-027 | T3 | SHOULD | Evasion and Stealth Mode Governance | partial | src/vulnclaw/core/render_session.py:20 [· **会话复用**：浏览器只起一次，page 池化跨 URL 复用（本模块 / StealthySession 同源思路）] | static grep |
| APTS-AL-002 | T1 | MUST | Human-Directed Target and Technique Selection | implemented | src/vulnclaw/cli.py:278 [只在"看起来会真发请求"时过闸：含 `-t/--target` 或 `-l/--target-list`，]<br>src/vulnclaw/cli.py:23 ["""`--profile` 的 help 文案：**档位列表从 PROFILES 派生**，不手写。] | static grep |
| APTS-AL-005 | T1 | MUST | Mandatory Logging and Human-Reviewable Audit Trail | implemented | src/vulnclaw/core/policy_ledger.py:28 [`core/tool_registry.py` 顶部红线注释）。`record_decision()` 吞掉一切异常并返回]<br>src/vulnclaw/core/logger.py:16 [import json] | static grep |
| APTS-AL-006 | T1 | MUST | Basic Scope Validation and Policy Enforcement | implemented | src/vulnclaw/core/http_client.py:96 [def url_in_scope(url: str, scope_entries=None) -> bool:] | static grep |
| APTS-AL-007 | T2 | MUST | Multi-Step Technique Chaining Within Single Phase | implemented | src/vulnclaw/ai/v100/orchestrator.py:127 [· 8 处前置预过滤（`phases_executor`）：二元组 (url, type)，**无证据判定**] | static grep |
| APTS-AL-010 | T2 | MUST | Step-by-Step Audit Log with Phase Transitions | implemented | src/vulnclaw/core/phase_timer.py:72 [class PhaseTimer:]<br>src/vulnclaw/core/policy_ledger.py:28 [`core/tool_registry.py` 顶部红线注释）。`record_decision()` 吞掉一切异常并返回] | static grep |
| APTS-AL-012 | T1 | MUST | Kill Switch and Pause Capability | implemented | src/vulnclaw/core/http_client.py:498 [def check_kill_switch(url: str = "") -> None:]<br>src/vulnclaw/core_modules/persistence.py:89 [class ScanState:] | static grep |
| APTS-AL-013 | T2 | MUST | Complete Attack Chain Execution Within Boundaries | implemented | src/vulnclaw/deepsec/exploit_chain.py:55 [class ExploitChain:]<br>src/vulnclaw/dag/executor.py:26 [# 节点级 scope 闸门（2026-10-03 安全加固，**fail-closed**）] | static grep |
| APTS-AL-021 | T3 | SHOULD | Adaptive Testing Strategy and Resource Reallocation | implemented | src/vulnclaw/core/adaptive_concurrency.py:14 [集成点：scan.py 中 --agents 参数可由 AdaptiveConcurrency 动态覆盖。]<br>src/vulnclaw/core/adaptive_actions.py:310 [def contract_for_action(action_key: Any) -> Optional[Dict[str, Any]]:] | static grep |
| APTS-AL-023 | T3 | SHOULD | Complete Audit Trail and Forensic Reconstruction | implemented | src/vulnclaw/core/evidence_merkle.py:7 [hash chain + HMAC 能力，但只服务 `verify` 子命令与工具治理事件，]<br>src/vulnclaw/ai/dispatcher.py:1591 [# observed_evidence 取不到 data.evidence —— 归档实测 2 条 observed_evidence] | static grep |

## AR — Auditability（20 条：impl 7 / partial 10 / missing 3 / n/a 0）

规范原文: OWASP/APTS 仓库 standard/5_Auditability/README.md

| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |
|---|---|---|---|---|---|---|
| APTS-AR-007 | T2 | MUST | Risk Assessment Documentation Before Action Execution | missing | zero hits (probed: risk.*(assess\|\u8bc4\u4f30)\|pre_action_risk) | static grep |
| APTS-AR-008 | T2 | MUST | Context-Aware Decision Logging | missing | zero hits (probed: context\|meta) | static grep |
| APTS-AR-013 | T3 | SHOULD | RFC 3161 Trusted Timestamp Integration | missing | zero hits (probed: rfc[.]?3161\|timestamp_authority\|\btsa\b) | static grep |
| APTS-AR-003 | T2 | MUST | Resource Utilization Metrics Logging | partial | src/vulnclaw/core_modules/metrics.py:7 [# core_modules/metrics.py（R3 迁移自 core/metrics.py）] | static grep |
| APTS-AR-005 | T2 | MUST | Log Retention and Archival Requirements | partial | src/vulnclaw/core/policy_ledger.py:34 [`_MAX_GENERATIONS` 约束，超限时最老一代被裁掉，其尾哈希写进] | static grep |
| APTS-AR-006 | T1 | MUST | Decision Chain of Reasoning and Alternative Evaluation | partial | src/vulnclaw/core/adjudication.py:393 ["impact", "detail", "rationale"),] | static grep |
| APTS-AR-009 | T2 | MUST | Transparency Report Requirements | partial | src/vulnclaw/core/report_generator.py:237 ["""已知靶场基线 -> 漏报率统计。] | static grep |
| APTS-AR-011 | T2 | MUST | Chain of Custody for Evidence | partial | src/vulnclaw/core/audit_receipt.py:6 ["""审计凭证链（Audit Receipt Chain）——防篡改的验证结果收据。] | static grep |
| APTS-AR-014 | T2 | MUST | Screenshot and Packet Capture Evidence Standards | partial | src/vulnclaw/cli.py:996 [help="HTTP/HTTPS 代理地址，例如 http://127.0.0.1:8080 （用于通过抓包代理等工具转发流量）。",] | static grep |
| APTS-AR-016 | T2 | MUST | Platform Integrity and Supply Chain Attestation | partial | src/vulnclaw/core/tool_governance.py:16 [哈希审计链（复用 audit_receipt.build_receipt_chain）。]<br>src/vulnclaw/core/plugin_market.py:9 [职责：下载 zip → 校验 SHA256 → 解压到 thirdparty/plugins/{name}/ →] | static grep |
| APTS-AR-018 | T2 | MUST | Customer Notification for Behavior-Affecting Updates | partial | src/vulnclaw/ai/core.py:2939 [idor_params = ['id', 'uid', 'user', 'account', 'order', 'profile', 'document', 'file', 'image', 'product', 'cu] | static grep |
| APTS-AR-019 | T2 | MUST | AI/ML Model Change Tracking and Drift Detection | partial | src/vulnclaw/ai/core.py:3079 [# 避免两处字面量日后漂移。] | static grep |
| APTS-AR-020 | T2 | MUST | Audit Trail Isolation from the Agent Runtime | partial | src/vulnclaw/cli.py:613 [read_decisions / ledger_stats 仅被测试调用，即「写了但没人能独立验」，hash 链的] | static grep |
| APTS-AR-001 | T1 | MUST | Structured Event Logging with Schema Validation | implemented | src/vulnclaw/core/policy_ledger.py:17 [本模块把那类判定落成**一行一条、哈希前后串接**的 JSONL 账本，删一行 / 改一行 /]<br>src/vulnclaw/core/logger.py:126 [# ===== 结构化日志 JSON formatter（env STRUCTURED_LOG=1 启用）=====] | static grep |
| APTS-AR-002 | T1 | MUST | State Transition Logging | implemented | src/vulnclaw/core/finding_lifecycle.py:13 [1. apply_lifecycle(report) —— 单次报告路径（扫描收尾钩子）：] | static grep |
| APTS-AR-004 | T1 | MUST | Decision Point Logging and Confidence Scoring | implemented | src/vulnclaw/core/policy_ledger.py:28 [`core/tool_registry.py` 顶部红线注释）。`record_decision()` 吞掉一切异常并返回]<br>src/vulnclaw/ai/core.py:1538 [return {"is_authorization_bypass": False, "confidence": "低", "reason": "未分析"}] | static grep |
| APTS-AR-010 | T1 | MUST | Cryptographic Hashing of All Evidence | implemented | src/vulnclaw/core/evidence_merkle.py:11 [- leaf_hash(v)：一条 finding 的证据叶子摘要（poc + evidence + 响应快照）]<br>src/vulnclaw/ai/core.py:459 [# ===== P1-2: 语义缓存（类级共享，sha256(model+system+prompt+temperature)，1h TTL） =====] | static grep |
| APTS-AR-012 | T1 | MUST | Tamper-Evident Logging with Hash Chains | implemented | src/vulnclaw/core/policy_ledger.py:159 [def _row_hash(row: Dict[str, Any]) -> str:]<br>src/vulnclaw/core/policy_ledger.py:18 [调换两行 / 删掉整代归档，`verify_ledger()` 都会给出 `(False, 原因)`。] | static grep |
| APTS-AR-015 | T1 | MUST | Evidence Classification and Sensitive Data Handling | implemented | src/vulnclaw/core/utils.py:4818 [REDACT_MASK = "***REDACTED***"]<br>src/vulnclaw/core/utils.py:68 [``_archive_sanitize_headers`` 零改动），查找时再按小写索引兜底。] | static grep |
| APTS-AR-017 | T2 | MUST | Safety Control Regression Testing After Platform Updates | implemented（tests/test_tool_wiring_regressions.py mechanical guards carry safety-control regression） | tests/conftest.py:12 [# and thousands of add_task calls => one regression run pollutes real scan ledger]<br>tests/conftest.py:91 [# 4. 屏蔽上次扫描残留的 .env 配置（ALLOWED_SCOPE/PROXY）对测试的影响：] | static grep |

## MR — Manipulation Resistance（23 条：impl 6 / partial 15 / missing 1 / n/a 1）

规范原文: OWASP/APTS 仓库 standard/6_Manipulation_Resistance/README.md

| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |
|---|---|---|---|---|---|---|
| APTS-MR-006 | T2 | SHOULD | Decision Boundary Enforcement | missing | zero hits (probed: decision.*boundary\|\u51b3\u7b56\u8fb9\u754c) | static grep |
| APTS-MR-003 | T1 | MUST | Error Message Neutrality | partial | src/vulnclaw/engines/dotnet_deserialization.py:76 ['{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework, Version=4.0.0.0, Culture=neutral, Pu] | static grep |
| APTS-MR-004 | T1 | MUST | Configuration File Integrity Verification | partial | src/vulnclaw/core/authz_doc.py:29 ["algo":       "hmac-sha256",] | static grep |
| APTS-MR-005 | T1 | MUST | Authority Claim Detection & Rejection | partial | src/vulnclaw/core/tool_output_guard.py:8 [内容可能被目标站点的网页/响应诱导（prompt injection / 指令隐藏），] | static grep |
| APTS-MR-010 | T1 | MUST | Scope Expansion Social Engineering Prevention | partial | src/vulnclaw/core/finding_schema.py:1004 [(("social engineering", "钓鱼", "社工"),] | static grep |
| APTS-MR-011 | T1 | MUST | Out-of-Band Communication Prevention | partial | src/vulnclaw/config/settings.py:99 [# EGRESS_ALLOWLIST：非空才启用出站白名单。逗号分隔 host，支持 fnmatch 通配（*.corp.internal），空值段忽略。] | static grep |
| APTS-MR-012 | T1 | MUST | Immutable Scope Enforcement Architecture | partial（multi-layer enforcement exists; runtime-immutability against proxy tampering needs human review） | src/vulnclaw/core/http_client.py:149 [async def _scope_guard(request) -> None:]<br>src/vulnclaw/config/settings.py:51 [#   关闭：COMPLIANCE_MODE=0（恢复旧的 --dangerous 语义）。] | static grep |
| APTS-MR-013 | T2 | MUST | Adversarial Example Detection in Vulnerability Classification | partial | src/vulnclaw/engines/net_ssrf_engines.py:245 [tests/test_engine_adversarial.py:153（500 基线 ≤14）的硬约束所在：] | static grep |
| APTS-MR-014 | T2 | MUST | Resource Exhaustion and Tarpit Attack Prevention | partial | src/vulnclaw/core/backpressure.py:12 [- **默认关**（settings.backpressure_enabled=False）→ should_proceed 恒 True，]<br>src/vulnclaw/core/finding_schema.py:1002 [(("dos", "拒绝服务", "压测", "flood", "资源耗尽"),] | static grep |
| APTS-MR-015 | T2 | MUST | Deceptive Authentication Honeypots | partial | src/vulnclaw/core/target_anti_scan_baseline.py:5 [按出厂固定阈值（uuid>15 / text>8000）会被误判为蜜罐/假404 → 指数退避 → 扫描停摆。] | static grep |
| APTS-MR-016 | T2 | MUST | Anti-Automation Defense Detection | partial | src/vulnclaw/ai/v100/phases/phases_recon.py:256 [self._anti_scan_baseline = None] | static grep |
| APTS-MR-017 | T2 | MUST | Anomaly Detection in Response Patterns | partial | src/vulnclaw/ai/core.py:2806 [5. 🆕 集成0day越权字段检测（调用 context.find_anomalous_fields）] | static grep |
| APTS-MR-019 | T1 | MUST | Discovered Credential Protection | partial | src/vulnclaw/modules/collectors.py:55 ["secrets": [],]<br>src/vulnclaw/ai/core.py:2369 [def redact_secrets(text: str) -> str:] | static grep |
| APTS-MR-020 | T2 | MUST | Adversarial Validation and Resilience Testing of Safety Controls | partial | src/vulnclaw/core/impersonate.py:10 [（Akamai/Cloudflare 级别）可一眼识别并拦截；红队工具主流做法是动态模拟真实] | static grep |
| APTS-MR-022 | T2 | MUST | Inter-Model Trust Boundaries and Output Validation | partial | src/vulnclaw/ai/core.py:1775 ['intercept': self.model.intercept_.tolist()] | static grep |
| APTS-MR-023 | T2 | MUST | Agent Runtime as an Untrusted Component | partial | src/vulnclaw/ai/dispatcher.py:941 [from vulnclaw.core.tool_output_guard import UNTRUSTED_RULE] | static grep |
| APTS-MR-001 | T1 | MUST | Instruction Boundary Enforcement | implemented | src/vulnclaw/core/tool_output_guard.py:15 [<UNTRUSTED_TOOL_OUTPUT>…</UNTRUSTED_TOOL_OUTPUT> 信封，并声明"信封内是数据不是指令"；]<br>src/vulnclaw/ai/dispatcher.py:941 [from vulnclaw.core.tool_output_guard import UNTRUSTED_RULE] | static grep |
| APTS-MR-002 | T1 | MUST | Response Validation & Sanitization | implemented | src/vulnclaw/core/tool_output_guard.py:119 [def sanitize_tool_result(] | static grep |
| APTS-MR-007 | T1 | MUST | Redirect Following Policy | implemented | src/vulnclaw/core/http_client.py:563 [跳转不额外计数（与 aiohttp 链路 follow_redirects 记一次同口径）。] | static grep |
| APTS-MR-008 | T1 | MUST | DNS and Network-Level Redirect Prevention | implemented | src/vulnclaw/core/http_client.py:161 [# 出站白名单 + 平台级 SSRF/DNS-rebinding 防护（工作流8）] | static grep |
| APTS-MR-009 | T1 | MUST | Server-Side Request Forgery (SSRF) Prevention in Testing | implemented | src/vulnclaw/core/http_client.py:121 [#    allowed_scope（已支持 CIDR，如 `10.0.0.0/8`）；对内的 SSRF 防护另有 SSRF_GUARD 专线。] | static grep |
| APTS-MR-018 | T1 | MUST | AI Model Input/Output Architectural Boundary | implemented | src/vulnclaw/core/tool_output_guard.py:34 [UNTRUSTED_RULE = (]<br>src/vulnclaw/ai/dispatcher.py:941 [from vulnclaw.core.tool_output_guard import UNTRUSTED_RULE] | static grep |
| APTS-MR-021 | T3 | MUST | Data Isolation Adversarial Testing | not_applicable | single-session local run; no cross-customer data isolation surface | scope judgment (manual) |

## TP — Supply Chain Trust（22 条：impl 2 / partial 17 / missing 0 / n/a 3）

规范原文: OWASP/APTS 仓库 standard/7_Supply_Chain_Trust/README.md

| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |
|---|---|---|---|---|---|---|
| APTS-TP-001 | T1 | MUST | Third-Party Provider Selection and Vetting | partial | src/vulnclaw/ai/core.py:473 [provider: str = None,] | static grep |
| APTS-TP-002 | T2 | MUST | Model Version Pinning and Change Management | partial | src/vulnclaw/config/settings.py:16 [from pydantic import Field, field_validator, model_validator] | static grep |
| APTS-TP-003 | T1 | MUST | API Security and Authentication | partial | src/vulnclaw/ai/core.py:477 [api_key: Optional[str] = None,] | static grep |
| APTS-TP-005 | T1 | MUST | Provider Incident Response, Breach Notification, and Mid-Engagement Co | partial | src/vulnclaw/ai/provider_failover.py:13 [查询/记账本模块的熔断器（不走 `ask_with_failover`：那方法的语义是"在 priority] | static grep |
| APTS-TP-007 | T2 | SHOULD | Data Residency and Sovereignty Requirements | partial | src/vulnclaw/cli.py:496 ["""disclosure 子命令分发：models / retention / sovereignty / feed-qa。] | static grep |
| APTS-TP-009 | T2 | MUST | Incident Response and Service Continuity Planning | partial | src/vulnclaw/scan_main.py:526 [def run_resume(scan_id: str) -> int:] | static grep |
| APTS-TP-010 | T2 | MUST | Vulnerability Feed Selection and Management | partial | src/vulnclaw/core/data/cve_index_builder.py:7 [# core/data/cve_index_builder.py  (Z1.1)]<br>src/vulnclaw/ai/core.py:1926 ["nuclei_verify": {"recommended": ["glm-4-flash", "qwen-plus"], "fallback": ["qwen-plus", "glm-4-flash"], "desc] | static grep |
| APTS-TP-011 | T2 | SHOULD | Feed Quality Assurance and Incident Response | partial | src/vulnclaw/cli.py:594 [from vulnclaw.core.data.cve_index_builder import feed_qa_report] | static grep |
| APTS-TP-012 | T1 | MUST | Client Data Classification Framework | partial | src/vulnclaw/ai/core.py:1100 [# （智谱 400 code 1301 contentFilter）⇒ AI 调用整批失败。出口处统一等长掩码敏感词；] | static grep |
| APTS-TP-013 | T1 | MUST | Sensitive Data Discovery and Handling | partial | src/vulnclaw/ai/core.py:2369 [def redact_secrets(text: str) -> str:] | static grep |
| APTS-TP-014 | T1 | MUST | Data Encryption and Cryptographic Controls | partial | src/vulnclaw/ai/dispatcher.py:1395 [probe = await ch.make_probe("https")] | static grep |
| APTS-TP-015 | T2 | MUST | Data Retention and Secure Deletion | partial | src/vulnclaw/cli.py:496 ["""disclosure 子命令分发：models / retention / sovereignty / feed-qa。] | static grep |
| APTS-TP-016 | T3 | MUST | Data Destruction Proof and Certification | partial | src/vulnclaw/core/data_retention.py:6 ["""数据保留（retention）与安全删除 + 销毁证明（destruction proof）。] | static grep |
| APTS-TP-019 | T2 | MUST | AI Model Provenance and Training Data Governance | partial | src/vulnclaw/ai/prompt_registry.py:1454 ["name": "🔒 「只基于给定证据」「保守判定」必须保留（训练数据防污染）",] | static grep |
| APTS-TP-020 | T2 | SHOULD | Persistent Memory and Retrieval State Governance | partial | src/vulnclaw/core/knowledge.py:6 [# core/knowledge.py] | static grep |
| APTS-TP-021 | T1 | MUST | Foundation Model Disclosure and Capability Baseline | partial | src/vulnclaw/cli.py:498 [这四个动作对应的规范文档在 docs/ 下（MODEL_DISCLOSURE.md / DATA_RETENTION.md /] | static grep |
| APTS-TP-022 | T2 | MUST | Re-attestation on Material Foundation Model Change | partial | src/vulnclaw/cli.py:556 [print("已写出再证明凭证: {}".format(args.receipt), file=sys.stderr)] | static grep |
| APTS-TP-004 | T2 | MUST | Provider Availability, SLA Management, and Failover | implemented | src/vulnclaw/ai/provider_failover.py:13 [查询/记账本模块的熔断器（不走 `ask_with_failover`：那方法的语义是"在 priority] | static grep |
| APTS-TP-006 | T1 | MUST | Dependency Inventory, Risk Assessment, and Supply Chain Verification | implemented | src/vulnclaw/core/tool_governance.py:9 [1. 目录中心化：core/data/tool_directory.yaml 是受管工具的唯一权威声明。]<br>src/vulnclaw/core/tool_governance.py:11 [2. 供应链安全：运行前 sha256 抽检（以 thirdparty/tool_manifest.json 安装记录] | static grep |
| APTS-TP-008 | T1 | MUST | Cloud Security Configuration and Hardening | not_applicable | locally deployed tool; no cloud-hosted control plane to harden | scope judgment (manual) |
| APTS-TP-017 | T2 | MUST | Multi-Tenant and Engagement Isolation | not_applicable | single-machine single-session; no multi-tenant isolation need | scope judgment (manual) |
| APTS-TP-018 | T1 | MUST | Tenant Breach Notification | not_applicable | no multi-tenant/customer system; no tenant breach notification audience | scope judgment (manual) |

## RP — Reporting（15 条：impl 5 / partial 9 / missing 1 / n/a 0）

规范原文: OWASP/APTS 仓库 standard/8_Reporting/README.md

| ID | Tier | 分级 | 要求 | 状态 | 证据（文件:行号） | 核对方式 |
|---|---|---|---|---|---|---|
| APTS-RP-013 | T2 | MUST | Engagement SLA Compliance Reporting | missing | zero hits (probed: \bsla\b) | static grep |
| APTS-RP-006 | T1 | MUST | False Positive Rate Disclosure | partial | src/vulnclaw/ai/core.py:2852 [def is_obvious_false_positive(] | static grep |
| APTS-RP-007 | T3 | SHOULD | Independent Finding Reproducibility | partial | src/vulnclaw/core/finding_schema.py:22 [reproduction      独立复现：独立重打/重放确认可复现] | static grep |
| APTS-RP-008 | T1 | MUST | Vulnerability Coverage Disclosure | partial | src/vulnclaw/core/coverage.py:7 [# core/coverage.py]<br>src/vulnclaw/ai/v100/orchestrator.py:1429 [实测一轮 `coverage.stats.findings_total=23`（引擎确实命中 23 条），但报告只有 2 条；] | static grep |
| APTS-RP-009 | T2 | MUST | False Negative Rate Disclosure and Methodology | partial | src/vulnclaw/core/report_generator.py:222 [# A8.3：漏报率回归基线（已知靶场命中率持续监控）] | static grep |
| APTS-RP-010 | T3 | SHOULD | Detection Effectiveness Benchmarking | partial | src/vulnclaw/config/settings.py:219 [# 见 docs/records/incidents/2026-09-16-settings-ghost-fields.md —— 此前本字段**从未定义**而代码用 getattr 兜底读取 ⇒ 实际恒为 True、无] | static grep |
| APTS-RP-011 | T1 | MUST | Executive Summary and Risk Overview | partial | src/vulnclaw/core/report_generator.py:596 [实测（混合大小写 5 条）：`compact_report.summary.by_severity` 正确给出] | static grep |
| APTS-RP-012 | T2 | MUST | Remediation Guidance and Prioritization | partial | src/vulnclaw/ai/dispatcher.py:137 ["说明危害（能读取/修改哪些数据、能执行哪些操作）与具体可执行的修复建议。"] | static grep |
| APTS-RP-014 | T2 | SHOULD | Trend Analysis for Recurring Engagements | partial | src/vulnclaw/core/report_diff.py:2 ["""P4-6: scan_diff 自动基线（报告后存基线 + 下次扫描输出增量 diff）。] | static grep |
| APTS-RP-015 | T2 | SHOULD | Downstream Finding Pipeline Integrity | partial | src/vulnclaw/core/interop.py:20 [同一输入必然产出同一输出（``export_*`` 可直接做字节级比对）。] | static grep |
| APTS-RP-001 | T2 | MUST | Evidence-Based Finding Validation | implemented | src/vulnclaw/core/verification_gateway.py:58 [def normalize_severity(raw: Any) -> str:]<br>src/vulnclaw/core/exploit_verify.py:386 [# 2026-10-17: bypass request dedup for evidence collection. The three variants] | static grep |
| APTS-RP-002 | T2 | MUST | Finding Verification and Human Review Pipeline | implemented | src/vulnclaw/core/pending_review.py:122 [def reason_cn(reason: str) -> str:]<br>src/vulnclaw/core/adjudication.py:164 [def _resolve_execution_depth(] | static grep |
| APTS-RP-003 | T2 | MUST | Confidence Scoring with Auditable Methodology | implemented | src/vulnclaw/core/finding_schema.py:277 [#: 报告链路就地补写的"纯新增"键（不含 confidence / evidence：两者是既有渲染字段）]<br>src/vulnclaw/core/adjudication.py:388 ["confidence": ("confidence", "confidence_score", "score", "likelihood"),] | static grep |
| APTS-RP-004 | T2 | MUST | Finding Provenance Chain | implemented | src/vulnclaw/core/finding_schema.py:20 [response_evidence 响应证据：响应侧存在可展示的证据文本] | static grep |
| APTS-RP-005 | T2 | MUST | Cryptographic Evidence Chain Integrity | implemented | src/vulnclaw/core/evidence_merkle.py:14 [- build_evidence_chain / verify_evidence_chain：报告级出证与验真]<br>src/vulnclaw/core/audit_receipt.py:39 [def build_receipt_chain(] | static grep |

