# docs/records/ 分类索引（INDEX）

> **本索引由 AI 生成**（VULNCLAW 扫描器仓库任务执行者 rec-index）。
> **新建理由**：用户五题行动清单第③项「docs/records/ 加 INDEX + 过期归档」的授权交付物。
> **覆盖范围**：`docs/records/**/*.md` 全量 181 条（含本索引自身）（含 `archive/` 历史归档区）；不含 `docs/reports/`、不含 `docs/` 根规范、`docs/design/`、`AGENTS.md`。

## 一、分类依据（可核对口径）

1. **标题 / 日期 / 正文性质**：逐篇读取首个标题、正文日期与开头段落，按「当前仍有效的规范/设计/过程记录」与「按日期的历史诊断/审计/修复/交付/事故/交接旧记录」判别。
2. **AGENTS.md 第一节**：`PROJECT_RECORD.md` 是正式统一过程记录；`TASKLIST_*.md` / 路线图是归档性质、不再逐条维护；脚本生成物在 `docs/reports/`（本索引不动）。
3. **硬引用核验**：移动前用 grep 全量扫描 `tests/` 与 `scripts/` 中的 `docs/records/...md` 路径字面量（含 basename 分类表登记）。**被硬引用的文件一律保留原位**，并在备注列标注「被测试引用，保留」。
4. **重复件判别**：`consult/` 4 份原文经去空白全文比对，100% 被 `consultations/2026-11-02-anti-regression-consultations.md` 合并版包含（该合并版头部明确「四份原文…正文未改动」）⇒ 判 `superseded`，**只移动不删除**至 `archive/`。
5. **归档动作**：`superseded` 旧记录移入 `docs/records/archive/`；关键词「已过期/已归档/已废弃」经上下文复核多为**描述别的注释或报告**，不作为本文档过期依据。

## 二、分类汇总

| 分类 | 条数 | 含义 |
|---|---|---|
| active | 8 | 当前仍有效的规范/设计/过程记录、活账本、活索引、合并版审计出处 |
| historical | 169 | 按日期的旧记录（诊断/审计/修复/交付/事故/交接）+ TASKLIST/路线图 + 既有归档区 |
| superseded | 4 | 本次判别为重复/被替代并移动至 `archive/` 的旧记录 |
| **合计** | **181** | 与磁盘 `docs/records/**/*.md` 全量一一对应 |

## 三、本次归档移动清单（只移动，不删除）

| 原相对路径 | 新相对路径 | 判别依据 |
|---|---|---|
| `docs/records/consult/2026-11-02-glm53-anti-regression.md` | `docs/records/archive/2026-11-02-glm53-anti-regression.md` | 外部模型咨询原文(glm-5.3-flashx 抗回归兜底轮)，全文已并入 consultations 合并版 |
| `docs/records/consult/2026-11-02-gpt6-astra-ai-decision-round2.md` | `docs/records/archive/2026-11-02-gpt6-astra-ai-decision-round2.md` | 外部模型咨询原文(GPT-6 Astra AI 决策轮 2)，全文已并入 consultations 合并版 |
| `docs/records/consult/2026-11-02-gpt6-astra-anti-regression.md` | `docs/records/archive/2026-11-02-gpt6-astra-anti-regression.md` | 外部模型咨询原文(GPT-6 Astra 抗回归轮 3)，全文已并入 consultations 合并版 |
| `docs/records/consult/2026-11-02-gpt6-astra-architecture-round1.md` | `docs/records/archive/2026-11-02-gpt6-astra-architecture-round1.md` | 外部模型咨询原文(GPT-6 Astra 架构轮 1)，全文已并入 consultations 合并版 |

## 四、被硬引用而保留原位的文件（备注列统一标注「被测试引用，保留」）

共 27 条（路径均保持原样）：

- `docs/records/BASELINE_LEDGER.md`
- `docs/records/CODE_SECURITY_REVIEW_20261006.md`
- `docs/records/COMMIT_PENDING_20261107_experiment_loop.md`
- `docs/records/FIXTURE_HEALTH_HISTORY.md`
- `docs/records/PHASE_BREAKDOWN_20261006.md`
- `docs/records/PROJECT_RECORD.md`
- `docs/records/SCAN_TIME_ATTRIBUTION_20261006.md`
- `docs/records/SWALLOW_AUDIT_20261009.md`
- `docs/records/TASK_SCOPED_CONFIG_20261006.md`
- `docs/records/archive/GAP_CLOSURE_PLAN.md`
- `docs/records/archive/TASKLIST_BEYOND_STRIX.md`
- `docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md`
- `docs/records/incidents/2026-09-18-archive-tools-silent-empty.md`
- `docs/records/incidents/2026-09-19-ffuf-unthrottled.md`
- `docs/records/incidents/2026-09-19-global-scan-batch-swallowed.md`
- `docs/records/incidents/2026-09-20-oob-pending-not-verified.md`
- `docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md`
- `docs/records/incidents/2026-10-07-allowed-scope-treated-as-authorization.md`
- `docs/records/incidents/2026-10-07-guards-text-matching-two-failure-modes.md`
- `docs/records/incidents/2026-10-07-recon-floor-inner-timeout-coupling.md`
- `docs/records/incidents/2026-10-07-regression-evidence-recycled.md`
- `docs/records/incidents/2026-10-20-stream-verify-recheck-loop.md`
- `docs/records/incidents/2026-11-01-archive-null-report-member.md`
- `docs/records/incidents/2026-11-01-host-header-engine-cdn-error-page-false-positive.md`
- `docs/records/incidents/2026-11-03-negative-control-live-run-left-mutation-residue.md`
- `docs/records/incidents/INDEX.md`
- `docs/records/incidents/REGRESSION_COVERAGE.md`

## 五、Active 区 —— 当前仍有效的规范/设计/过程记录

| 相对路径 | 分类 | 一句话用途 | 备注 |
|---|---|---|---|
| `docs/records/INDEX.md` | active | docs/records 全量分类索引（AI 生成，五题行动清单③交付物） | 索引自身；随目录增删同步维护 |
| `docs/records/BASELINE_LEDGER.md` | active | 基准变更账本（Baseline Ledger） | 被测试引用，保留 |
| `docs/records/FIXTURE_HEALTH_HISTORY.md` | active | fixture 健康度 —— 历史演进（已合并） | 被测试引用，保留；三份 FIXTURE_HEALTH 快照合并件(趋势曲线), guard 源码注释引用 |
| `docs/records/PROJECT_RECORD.md` | active | VULNCLAW 项目统一记录 | 被测试引用，保留 |
| `docs/records/REGRESSION_CREDENTIALS_INDEX.md` | active | 回归验收凭证 —— 总索引 |  |
| `docs/records/consultations/2026-11-02-anti-regression-consultations.md` | active | 2026-11-02 抗回归治理 · 外部模型咨询原文归档 |  |
| `docs/records/incidents/INDEX.md` | active | 事故档案索引（incidents） | 被测试引用，保留 |
| `docs/records/incidents/REGRESSION_COVERAGE.md` | active | 事故 → 防回归资产覆盖账本（REGRESSION_COVERAGE） | 被测试引用，保留 |

## 六、Historical 区 —— TASKLIST / 旧记录

| 相对路径 | 分类 | 一句话用途 | 备注 |
|---|---|---|---|
| `docs/records/2026-09-22_engine_convergence_assessment.md` | historical | 自研引擎收敛评估（2026-09-22） |  |
| `docs/records/2026-09-22_full_scan_audit.md` | historical | 全流程排查报告（2026-09-22，基于 scan_20260922_014754 真实日志 4125 行） |  |
| `docs/records/2026-10-21-bundle-cap-fix.md` | historical | 2026-10-21 R20 · 端点级 bundle 收口（bundle-cap）+ IDOR 无参端点参数级补派 |  |
| `docs/records/2026-10-21-capgap-capability-gap-fix.md` | historical | R20 引擎层能力缺口修复（2026-10-21，capgap） |  |
| `docs/records/2026-10-21-cors-timeout-fix.md` | historical | 2026-10-21 CORS 引擎 90s 超时导致 /cors 漏报 —— 诊断与修复 |  |
| `docs/records/2026-10-21-cve-dedup-fix.md` | historical | 2026-10-21 前端组件 CVE 重复 finding 去重修复 |  |
| `docs/records/2026-10-21-stored-track-fix.md` | historical | 2026-10-21 存储型 XSS / 二次注入引擎侧可检出化修复 |  |
| `docs/records/2026-10-21-upload-miss-fix.md` | historical | 2026-10-21 /upload 文件上传漏报（R17 FN）诊断与修复记录 |  |
| `docs/records/2026-10-21-verify-unconfirmed-landing.md` | historical | R19 verify 阶段 finding 蒸发修复记录 |  |
| `docs/records/2026-10-21-verify-writeback-fix.md` | historical | 2026-10-21 verify 阶段不产出 ai_verdict（pending_review 恒 100%）—— 根因与修复 |  |
| `docs/records/AD_ATTACK_PATH_DELIVERY_20261011.md` | historical | P1-4 AD 从枚举到攻击路径 —— 交付报告 |  |
| `docs/records/CAPABILITY_LIVENESS_20261006.md` | historical | 能力存活普查报告（Capability Liveness Sweep） |  |
| `docs/records/CODE_SECURITY_REVIEW_20261006.md` | historical | 核对报告：对面「代码安全 / 逆向」分析结论的实测复核 | 被测试引用，保留 |
| `docs/records/COMMIT_PENDING_20261107_experiment_loop.md` | historical | experiment_loop.py 未提交改动说明（2026-11-07） | 被测试引用，保留；tests/test_generated_reports_guard.py C 类分类表登记；2026-11-16 删除 docs/reports/ 同名精确重复（sha256 bfef10dd37f7fe6f94fe08206271383cf7fb49a9bf2a7d972161a2ce3a31b60b），本行为正本指针 |
| `docs/records/DEPTH_MUTATION_20261006.md` | historical | DEPTH 覆盖有效性 —— 变异检查结论 |  |
| `docs/records/DOCS_CLEANUP_20261011.md` | historical | 文档整理报告（2026-10-11） |  |
| `docs/records/ENV_SELFCHECK_20261006.md` | historical | 事故档案：环境自检家族 —— 「装了但项目看不见」 |  |
| `docs/records/HANDOFF_AUDIT_20261011.md` | historical | 交接目录全面排查报告（只读） |  |
| `docs/records/LLM_KB_GATE_DELIVERY_20261011.md` | historical | LLM 知识库写入闸门 —— 交付报告 |  |
| `docs/records/LLM_TOP10_DELIVERY_20261011.md` | historical | LLM 检测能力接线（P1-2）—— 交付报告 |  |
| `docs/records/P1-4-RECON-LANE-AB-20261008.md` | historical | P1-4：三项残留配置的单车道 A/B 结论（2026-10-08） |  |
| `docs/records/P1_STRUCTURAL_20261005.md` | historical | P1 结构债：前提验证与真缺陷查实 |  |
| `docs/records/PHASE_BREAKDOWN_20261006.md` | historical | 阶段耗时台账（phase_breakdown）—— 2026-10-06 | 被测试引用，保留 |
| `docs/records/PHASE_BREAKDOWN_E2E_20261006.md` | historical | 阶段耗时台账：端到端闭合 + 台账自己撒谎（2026-10-06 第二轮） |  |
| `docs/records/RANGE_BASELINE_2026-11-04.md` | historical | 靶场对照基线档案 — RANGE_BASELINE_2026-11-04 |  |
| `docs/records/REAL_SCAN_20261107.md` | historical | 真实引擎扫描结果（hard_lab，2026-11-07 21:22） |  |
| `docs/records/RUNTIME_ARCHIVE_BLOWUP_20261006.md` | historical | 归档撑爆磁盘事故（2026-10-06 P0） |  |
| `docs/records/SCANNER_DIAGNOSIS_20261005.md` | historical | pentest_platform 扫描器全面诊断报告 |  |
| `docs/records/SCANNER_FULL_AUDIT_20261011.md` | historical | 扫描器全量审计报告（2026-10-11） |  |
| `docs/records/SCAN_TIME_ATTRIBUTION_20261006.md` | historical | 扫描耗时归因：AI 节流到底占多少（2026-10-06） | 被测试引用，保留 |
| `docs/records/SESSION_VERIFICATION_20261107.md` | historical | 本会话交付验证记录（2026-11-07） |  |
| `docs/records/SWALLOW_AUDIT_20261009.md` | historical | 「异常被吞成假绿」核查清单（只读核查，2026-10-09） | 被测试引用，保留 |
| `docs/records/T4_T7_T9_HANDOFF_BRIEF.md` | historical | T4/T7/T9 交接简报（留给 kimi-k3）— goal-83993fc6 收口附件 |  |
| `docs/records/TASK_SCOPED_CONFIG_20261006.md` | historical | 结构性问题：一次任务的临时设置静默变成永久默认 | 被测试引用，保留 |
| `docs/records/archive/2026-10-04-audit-handoff.md` | historical | 2026-10-03~04 Deep Audit Handoff | 已在归档区 |
| `docs/records/archive/GAP_CLOSURE_PLAN.md` | historical | GAP_CLOSURE_PLAN — 网安能力覆盖补齐方案 | 已在归档区；被测试引用，保留 |
| `docs/records/archive/OPTIMIZATION_ROADMAP.md` | historical | VULNCLAW 优化任务可视化进度表 | 已在归档区 |
| `docs/records/archive/README.md` | historical | 归档区（docs/records/archive/） | 已在归档区 |
| `docs/records/archive/TASKLIST_2046_ROADMAP.md` | historical | TASKLIST · 2046 路线图执行清单（P0 / P1） | 已在归档区 |
| `docs/records/archive/TASKLIST_BEYOND_STRIX.md` | historical | 超越 STRIX 革新任务清单（v3 合并版） | 已在归档区；被测试引用，保留；scripts/fusion_acceptance.py 引用写作 docs/records/TASKLIST_BEYOND_STRIX.md(未带 archive/) |
| `docs/records/handoff/2026-10-08-trae-probe-fix-handoff.md` | historical | 修法交办：agent_legs.py 的 Trae 腿是硬编码常量冒充探测结果 |  |
| `docs/records/incidents/2026-09-08-spa-baseline-session-mismatch.md` | historical | 2026-09-08 反蜜罐基线用"独立直连会话"采样 ⇒ 全站误判蜜罐 |  |
| `docs/records/incidents/2026-09-08-spa-shell-keyword-false-positives.md` | historical | 2026-09-08 SPA 外壳关键词误判（假 404 / XSS 层 3） |  |
| `docs/records/incidents/2026-09-11-declared-not-wired.md` | historical | 2026-09-11 声明 ≠ 接线：param_discovery: [arjun] 长期空转 |  |
| `docs/records/incidents/2026-09-12-proxy-none-sentinel.md` | historical | 2026-09-12 proxy=None 与"没传 proxy"被写成同一件事 ⇒ 直连重试仍在走坏代理 |  |
| `docs/records/incidents/2026-09-12-vulnspec-external-fp.md` | historical | 2026-09-12 vulnspec 两处"我方载荷被当成对方证据"的误报（外部测试集实测） |  |
| `docs/records/incidents/2026-09-15-stream-reader-short-read.md` | historical | 2026-09-15 StreamReader.read(n) 不保证读满 ⇒ 1MB 响应被静默截成首个 chunk |  |
| `docs/records/incidents/2026-09-16-header-name-case-sensitive.md` | historical | 2026-09-16 / 19 HTTP 头名大小写敏感 ⇒ 判据静默失效 |  |
| `docs/records/incidents/2026-09-16-hpp-missing-severity.md` | historical | 2026-09-16 HPP finding 漏 severity ⇒ 被静默压到最低档 |  |
| `docs/records/incidents/2026-09-16-param-finding-missing-engine.md` | historical | 2026-09-16 参数级 finding 丢失 engine 归属 |  |
| `docs/records/incidents/2026-09-16-settings-ghost-fields.md` | historical | 2026-09-16 / 17 settings 幽灵字段：被读取但从未声明 |  |
| `docs/records/incidents/2026-09-16-ssi-weekday-regex-gap.md` | historical | 2026-09-16 SSI 星期正则漏 Wednesday（漏报） |  |
| `docs/records/incidents/2026-09-16-tls-engine-methods-misplaced.md` | historical | 2026-09-16 TLS 引擎的两个方法被错放到 DNS 引擎类里 |  |
| `docs/records/incidents/2026-09-17-agent-roles-missing.md` | historical | 2026-09-17 chain / report 两阶段「有阶段、无角色」 |  |
| `docs/records/incidents/2026-09-17-ai-skip-engines-not-applied.md` | historical | 2026-09-17 AI 的 skip_engines 从未真正生效（只降分，不删除） |  |
| `docs/records/incidents/2026-09-17-biz-oracle-circular-import.md` | historical | 2026-09-17 core.biz_oracle 循环导入（eager import 把包初始化卡死） |  |
| `docs/records/incidents/2026-09-17-burp-intruder-version-misdiagnosis.md` | historical | 2026-09-17 Burp Intruder「桥未加载」误诊（实为桥版本过低） |  |
| `docs/records/incidents/2026-09-17-danger-param-gate-gap.md` | historical | 2026-09-17 危险工具参数闸门盲区（sqlmap） |  |
| `docs/records/incidents/2026-09-17-postmessage-zero-coverage.md` | historical | 2026-09-17 postMessage 漏洞零覆盖 + origin 校验正则漏判 |  |
| `docs/records/incidents/2026-09-17-review-exporter-never-ran.md` | historical | 2026-09-17 review_exporter 全项目零调用（同步调用 async ⇒ 拿到 coroutine） |  |
| `docs/records/incidents/2026-09-17-sqlmap-context-never-passed.md` | historical | 2026-09-17 sqlmap：74 个 tamper 脚本与 check_waf 全是从未被调用的死代码，recon 指纹也从不传 |  |
| `docs/records/incidents/2026-09-17-tomnomnom-branch-deleted.md` | historical | 2026-09-17 tomnomnom 系 URL 分支被误删（理由是错的） |  |
| `docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md` | historical | 2026-09-17 工具旗标 / 解析与真实 CLI 语义不符（recon 接线修正） | 被测试引用，保留 |
| `docs/records/incidents/2026-09-18-archive-tools-silent-empty.md` | historical | 2026-09-18 公网归档工具"没拿到"被误当"目标没有" | 被测试引用，保留 |
| `docs/records/incidents/2026-09-18-capability-chain-dead-code.md` | historical | 2026-09-18 治理能力链（resolve_capability）全项目零调用 ⇒ 降级靠硬编码 |  |
| `docs/records/incidents/2026-09-18-danger-mode-docker-isolation.md` | historical | 2026-09-18 / 20 危险动作在"零隔离"后端上裸跑（Docker 不可用时不再降级 local） |  |
| `docs/records/incidents/2026-09-18-duplicate-key-and-all-lint-fixes.md` | historical | 2026-09-18 字典键名重复（F601）与 __all__ 误列（F822） |  |
| `docs/records/incidents/2026-09-18-oracle-exception-swallowed.md` | historical | 2026-09-18 oracle 抛异常被静默吞掉 ⇒ 真竞态伪装成 FN |  |
| `docs/records/incidents/2026-09-18-project-root-wrong-level.md` | historical | 2026-09-18 PROJECT_ROOT 只上溯 3 级 ⇒ 实际指向 <项目>/src |  |
| `docs/records/incidents/2026-09-18-ruff-fix-removed-patch-target.md` | historical | 2026-09-18 ruff --fix 按 F401 删掉了测试的 monkeypatch 目标 |  |
| `docs/records/incidents/2026-09-18-trivy-version-no-binary.md` | historical | 2026-09-18 trivy 写死 ver=0.59.1 —— 该 tag 只发布源码包、没有任何二进制资产 |  |
| `docs/records/incidents/2026-09-18-verify-call-failure-counted-as-no.md` | historical | 2026-09-18 AI 验证「调用失败」被当成「判定为否」 |  |
| `docs/records/incidents/2026-09-18-vulnspec-posix-class.md` | historical | 2026-09-18 外部规则集的 POSIX 字符类在 Python re 下静默失配 |  |
| `docs/records/incidents/2026-09-19-bundle-semaphore-global-limit.md` | historical | 2026-09-19 bundle 信号量被缓存成"全扫描闸门" |  |
| `docs/records/incidents/2026-09-19-exception-attribution-provider.md` | historical | 2026-09-19 引擎自身 bug 被记到 LLM 供应商头上 |  |
| `docs/records/incidents/2026-09-19-external-crawler-same-egress.md` | historical | 2026-09-19 / 20 外部爬虫"不同出路"：直连、无 Cookie、超时还丢产出 |  |
| `docs/records/incidents/2026-09-19-ffuf-unthrottled.md` | historical | 2026-09-19 FFUF 是唯一不受平台 RPS / 并发约束的外部工具 | 被测试引用，保留 |
| `docs/records/incidents/2026-09-19-global-scan-batch-swallowed.md` | historical | 2026-09-19 全局扫描"整批结果被吞" | 被测试引用，保留 |
| `docs/records/incidents/2026-09-19-llm-provider-content-filter.md` | historical | 2026-09-19 LLM 供应商内容审核把整批 AI 调用拦下（成人站目标） |  |
| `docs/records/incidents/2026-09-19-n2-5xx-retry-sqli-miss.md` | historical | N2：5xx 被当成瞬时故障重试 ⇒ SQLi 生产链路漏报 |  |
| `docs/records/incidents/2026-09-19-nuclei-missing-template-dir.md` | historical | 2026-09-19 nuclei「恒超时 + 输出 0B」根因：从不传 -t |  |
| `docs/records/incidents/2026-09-19-nuclei-timeout-drop-partial.md` | historical | 2026-09-19 nuclei 超时路径把已写入的命中一起丢掉 |  |
| `docs/records/incidents/2026-09-19-orphan-tool-processes.md` | historical | 2026-09-19 工具孤儿进程：超时只取消等待、扫描被强杀时 finally 根本不执行 |  |
| `docs/records/incidents/2026-09-19-scope-allowlist-normalization.md` | historical | 2026-09-19 E5 白名单条目不归一化 ⇒ fail-closed 把全部请求拦掉（"扫描什么都失败"） |  |
| `docs/records/incidents/2026-09-19-unclosed-client-session.md` | historical | 2026-09-19 自建 aiohttp 会话无统一关闭出口（Unclosed client session） |  |
| `docs/records/incidents/2026-09-20-arjun-timeout-breaker.md` | historical | 2026-09-20 arjun 总超时太短 ⇒ 触发 ToolGov 熔断、全程零产出 |  |
| `docs/records/incidents/2026-09-20-bare-session-bypass-burp.md` | historical | 2026-09-20 裸会话不带代理 ⇒ 流量绕过 Burp（且心跳把"工具在跑"报成"没有请求"） |  |
| `docs/records/incidents/2026-09-20-burp-history-single-consumer-offset.md` | historical | 2026-09-20 Burp 代理历史「单消费者 offset」⇒ 端点池 0 入池 |  |
| `docs/records/incidents/2026-09-20-burp-issue-ingestion-gap.md` | historical | 2026-09-20 / 2026-09-29 Burp issue 收割漏收（burp_findings=0）与外站污染 |  |
| `docs/records/incidents/2026-09-20-burp-scope-redline.md` | historical | 2026-09-20 Burp 提交越界（合规红线） |  |
| `docs/records/incidents/2026-09-20-coverage-ledger-global-scan-gap.md` | historical | 2026-09-20 覆盖度记账缺口：27 个全局引擎被误判 never_ran |  |
| `docs/records/incidents/2026-09-20-crlf-double-encoding.md` | historical | 2026-09-20 / 21 CRLF payload 双重编码 ⇒ 真实 CRLF 从未被测试过 |  |
| `docs/records/incidents/2026-09-20-deep-recon-budget-truncation.md` | historical | 2026-09-20 深度侦察内部墙钟预算（原硬编码 600s）截断 ⇒ 整轮无有效结果 |  |
| `docs/records/incidents/2026-09-20-external-tool-scope-convergence.md` | historical | 2026-09-20 外部爬虫的目标未过 scope ⇒ 越界扫描（合规红线） |  |
| `docs/records/incidents/2026-09-20-finding-url-payload-contamination.md` | historical | 2026-09-20 finding["url"] 被载荷污染 ⇒ 畸形 URL 与二次误报 |  |
| `docs/records/incidents/2026-09-20-heartbeat-and-buffered-log-hang.md` | historical | 2026-09-20 "长静默期"被当成卡死（MemoryHandler 缓冲 + 心跳语义缺失） |  |
| `docs/records/incidents/2026-09-20-ldap-short-indicator-false-positive.md` | historical | 2026-09-20 LDAP 误报源：短泛词 + 子串匹配 ⇒ 客户端解析失败被报成注入 |  |
| `docs/records/incidents/2026-09-20-msf-unavailable-disguised.md` | historical | 2026-09-20 MSF 环境缺失被伪装成"模块执行未成功" |  |
| `docs/records/incidents/2026-09-20-nuclei-template-not-recursive.md` | historical | 2026-09-20 nuclei -t <模板库根目录> 不递归 ⇒ 整轮全灭 |  |
| `docs/records/incidents/2026-09-20-oob-pending-not-verified.md` | historical | 2026-09-20 / 21 "待确认"与"疑似"被措辞顶成 verified，混进"已验证"口径 | 被测试引用，保留 |
| `docs/records/incidents/2026-09-20-protocol-parse-error-retry.md` | historical | 2026-09-20 连接池被污染 ⇒ Bad status line ⇒ 整批请求全灭 |  |
| `docs/records/incidents/2026-09-20-repro-url-missing-payload.md` | historical | 2026-09-20 复现 URL 里不含 payload（证据链断裂） |  |
| `docs/records/incidents/2026-09-21-attack-budget-truncation.md` | historical | 2026-09-21 attack 预算硬截断：150 个任务被原地丢弃 |  |
| `docs/records/incidents/2026-09-21-baseline-ttl-stale.md` | historical | 2026-09-21 坏基线被永久复用 ⇒ diff 类引擎批量产误报 |  |
| `docs/records/incidents/2026-09-21-burp-endpoint-pool-overwrite.md` | historical | 2026-09-21 Burp 端点池被整体覆盖 |  |
| `docs/records/incidents/2026-09-21-capture-group-findall-tuple.md` | historical | 2026-09-21 正则捕获组 ⇒ re.findall 返回元组 ⇒ 整条路径检测被跳过 |  |
| `docs/records/incidents/2026-09-21-cookie-only-no-role-registered.md` | historical | 2026-09-21 纯 Cookie 凭证不注册角色 ⇒ 整条认证态检测线瘫痪 |  |
| `docs/records/incidents/2026-09-21-cross-site-identity-pairing.md` | historical | 2026-09-21 跨站身份配对：拿别的站点的账号当本目标的"第二身份" |  |
| `docs/records/incidents/2026-09-21-engine-task-timeout-hardcoded.md` | historical | 2026-09-21 引擎单任务墙钟硬编码 240s ⇒ 队列跑不完 |  |
| `docs/records/incidents/2026-09-21-info-leak-spa-catch-all.md` | historical | 2026-09-21 info_leak 一轮 9 条全是误报（SPA catch-all） |  |
| `docs/records/incidents/2026-09-21-inner-outer-timeout-contradiction.md` | historical | 2026-09-21 阶段预算「内层 > 外层」矛盾，深度侦察永远用不满 |  |
| `docs/records/incidents/2026-09-21-nuclei-deep-recon-throughput.md` | historical | 2026-09-21 / 25 深度侦察里的 nuclei：吞吐不足 ⇒ 拿满预算仍 0B |  |
| `docs/records/incidents/2026-09-21-oauth-false-positives.md` | historical | 2026-09-21 OAuth 引擎一轮 12 条系统性误报 |  |
| `docs/records/incidents/2026-09-21-oob-provider-order.md` | historical | 2026-09-21 OOB 通道顺序：dnslog.cn 实测不可达，webhook.site 可达 |  |
| `docs/records/incidents/2026-09-21-probe-token-scanner-fingerprint.md` | historical | 2026-09-21 固定参数探针值自带扫描器指纹（429 风暴根因） |  |
| `docs/records/incidents/2026-09-21-tools-glob-startup-regression.md` | historical | 2026-09-21 递归 glob 走进 tools/ ⇒ 每次启动凭空 +100 秒（自己引入的回归） |  |
| `docs/records/incidents/2026-09-22-archive-roll-capacity.md` | historical | 2026-09-22 归档文件跨轮无限膨胀（用户实测清过 70GB） |  |
| `docs/records/incidents/2026-09-22-auth-material-archived.md` | historical | 2026-09-22 认证素材被归档 / 素材薄弱却静默继续 ⇒ 整轮退化为"壳上扫描" |  |
| `docs/records/incidents/2026-09-22-nuclei-content-fold.md` | historical | 2026-09-22 nuclei 对同一份内容重复检测 11 遍（内容折叠） |  |
| `docs/records/incidents/2026-09-22-param-pool-cross-target-contamination.md` | historical | 2026-09-22 参数池文件全局共享（不分目标）⇒ 上一目标的候选回灌进本轮 |  |
| `docs/records/incidents/2026-09-22-streamverify-touched-keys.md` | historical | 2026-09-22 StreamVerify 增量批次从未真正验证 |  |
| `docs/records/incidents/2026-09-24-cookie-reload-source.md` | historical | 2026-09-24 Cookie reload 源收口（不再只依赖 legacy ~/burp_cookies.json） |  |
| `docs/records/incidents/2026-09-24-veteran-digest-waste.md` | historical | 2026-09-24 / 25 老手线两处"恒不产出"：全同页浪费 与 匿名侧带着 Cookie |  |
| `docs/records/incidents/2026-09-25-browser-fingerprint-thin-headers.md` | historical | 2026-09-25 指纹型 WAF：薄请求头被判脚本 ⇒ 恒 429（降速治不了，换身份能逃逸） |  |
| `docs/records/incidents/2026-09-27-ai-verify-truncation.md` | historical | 2026-09-27 AI 验证响应截断硬编码 1500 字符 vs SPA 24 万字符 |  |
| `docs/records/incidents/2026-09-27-hardcoded-caps-env-ized.md` | historical | 2026-09-27 两处硬编码上限：爬虫完整度 / AI 验证截断 |  |
| `docs/records/incidents/2026-09-27-model-provider-routing.md` | historical | 2026-09-27 多厂商模型配置形同虚设（只取第一个 provider） |  |
| `docs/records/incidents/2026-09-27-nuclei-run-timeout-20000.md` | historical | 2026-09-27 NUCLEI_RUN_TIMEOUT 曾为 20000（≈5.5 小时） |  |
| `docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md` | historical | 2026-09-29 nuclei 卡死在 interactsh OOB 注册（「扫描卡死」第二层根因） | 被测试引用，保留 |
| `docs/records/incidents/2026-09-29-oob-webhook-url-false-negative.md` | historical | 2026-09-29 OOB 假阴性根因：webhook 通道域名是 URL 形态，却按 DNS 型模板拼 |  |
| `docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md` | historical | 2026-09-30 超时是「返回 status=0」而非抛异常 ⇒ 时间盲注静默漏检 |  |
| `docs/records/incidents/2026-09-30-backup-file-unreachable-condition.md` | historical | 2026-09-30 备份文件泄露判据恒不可达（High 分支从未产出） |  |
| `docs/records/incidents/2026-09-30-cookie-store-encryption.md` | historical | 2026-09-30 Cookie 落盘：非 Windows 恒为明文 |  |
| `docs/records/incidents/2026-09-30-host-header-dead-branches.md` | historical | 2026-09-30 Host 头注入两个分支恒不可达（是已返回分支的真子集） |  |
| `docs/records/incidents/2026-09-30-js-sandbox-mkstemp-outside-try.md` | historical | 2026-09-30 JS 沙箱：mkstemp 在 try 之外 ⇒ B 路静默降级 C 路 |  |
| `docs/records/incidents/2026-09-30-jwt-missing-evidence.md` | historical | 2026-09-30 JWT 早退分支产出「有 finding 无证据」 |  |
| `docs/records/incidents/2026-09-30-session-id-timestamp-dead-branch.md` | historical | 2026-09-30 Session ID 时间戳判据永远不可达（判据顺序错误） |  |
| `docs/records/incidents/2026-09-30-settings-comment-vs-default.md` | historical | 2026-09-30 settings 注释与 Field 默认值相反 / 引用值过期 |  |
| `docs/records/incidents/2026-09-30-target-fail-breaker-host-key.md` | historical | 2026-09-30 目标失败熔断器：键只到 host（不含端口）+ 4xx 被计失败 ⇒ 扫描器自断粮草 |  |
| `docs/records/incidents/2026-10-05-engine-set-three-calibers.md` | historical | 2026-10-05 引擎集合三套口径（96 / 87 / 86）污染引擎去留决策 |  |
| `docs/records/incidents/2026-10-05-report-archive-consumers-blind.md` | historical | 2026-10-05 报告归档后消费方"只读活目录" ⇒ 命中统计恒零、KEEP 恒 0 |  |
| `docs/records/incidents/2026-10-05-rootcause-audit-silent-zero.md` | historical | 2026-10-05 失败根因审计读不到输入时静默报 0 且 exit 0 |  |
| `docs/records/incidents/2026-10-05-tier-routing-never-worked.md` | historical | 2026-10-05 分档路由从未生效 —— 「验证/计划用大模型」是空声明 |  |
| `docs/records/incidents/2026-10-07-allowed-scope-treated-as-authorization.md` | historical | 授权范围越界：ALLOWED_SCOPE 被当成授权（2026-10-07 P0） | 被测试引用，保留 |
| `docs/records/incidents/2026-10-07-batch3-verified-awaiting-decision.md` | historical | 批次 3（T3-1 ~ T3-4）核实结论 —— 未改任何代码，等用户拍板 |  |
| `docs/records/incidents/2026-10-07-guards-text-matching-two-failure-modes.md` | historical | 2026-10-07 回归暴露的三个「守卫自身」缺陷 —— 铁律「必须 AST 判定」未贯彻 | 被测试引用，保留 |
| `docs/records/incidents/2026-10-07-multi-vendor-redundancy-is-fake.md` | historical | 多厂商 LLM 冗余是「假冗余」（2026-10-07 诊断，未修） |  |
| `docs/records/incidents/2026-10-07-recon-floor-inner-timeout-coupling.md` | historical | RECON_BUDGET_FLOOR_S 与 DEEP_RECON_TIMEOUT_S 耦合 ⇒ 轻档位也降不下来 | 被测试引用，保留 |
| `docs/records/incidents/2026-10-07-regression-evidence-recycled.md` | historical | 事故：回归验收凭证（junitxml）被过程文件归档收走，事后不可复核 | 被测试引用，保留 |
| `docs/records/incidents/2026-10-07-t4-2-archive-candidate-unwired.md` | historical | T4-2 决策项：mark_http_archive_candidate 生产零调用 ⇒ 接线还是标"未接线" |  |
| `docs/records/incidents/2026-10-07-workbuddy-handoff.md` | historical | WorkBuddy 交回报告 · 2026-10-07（执行 WORKBUDDY_TASKS_20261007.md） |  |
| `docs/records/incidents/2026-10-08-nondeterminism-confirmed.md` | historical | 测试套件非确定性：已由"同集合、不同结果"直接证实（2026-10-08） |  |
| `docs/records/incidents/2026-10-11-nondeterminism-bisect.md` | historical | 2026-10-11 回归非确定性 —— 二分定位（R5） |  |
| `docs/records/incidents/2026-10-20-stream-verify-recheck-loop.md` | historical | 2026-10-20 StreamVerify 重验无界 —— R12 空转 36 分钟，5 条 finding 被验 817 次 | 被测试引用，保留 |
| `docs/records/incidents/2026-10-31-nuclei-protocol-dirs-collapse-rps.md` | historical | 事故：nuclei 协议子目录全挂，把单端点 RPS 从 206 压到 26（2026-10-31） |  |
| `docs/records/incidents/2026-10-31-nuclei-rate-limit-starves-scan.md` | historical | 2026-10-31 nuclei 限流值把整轮扫描饿死 |  |
| `docs/records/incidents/2026-11-01-archive-null-report-member.md` | historical | 事故：报告归档里 1 份 null 成员打断整条报告兜底链（2026-11-01） | 被测试引用，保留 |
| `docs/records/incidents/2026-11-01-host-header-engine-cdn-error-page-false-positive.md` | historical | 事故档案：HostHeaderEngine 把 CDN 错误页回显当成 Host 头反射（真实站点首测 FP） | 被测试引用，保留 |
| `docs/records/incidents/2026-11-01-nuclei-coverage-collapse-looks-like-success.md` | historical | 2026-11-01 nuclei 覆盖度归零被记成「扫完无发现」 |  |
| `docs/records/incidents/2026-11-01-nuclei-cves-subdir-dominates-runtime.md` | historical | 事故：nuclei 的 http/cves 子目录独占全部运行时间（2026-11-01） |  |
| `docs/records/incidents/2026-11-01-nuclei-max-host-error-aborts-scan.md` | historical | 2026-11-01 nuclei -max-host-error 静默中止整轮扫描 |  |
| `docs/records/incidents/2026-11-02-model-provider-routing-name-prefix.md` | historical | 事故档案：模型路由只看名称前缀 ⇒ 阿里代售的 deepseek/glm/kimi 全部错路由 |  |
| `docs/records/incidents/2026-11-02-reasoning-model-max-tokens-empty-content.md` | historical | 事故档案：换用推理模型（glm-5.3-flash/flashx）会让 93 处 AI 调用点全数判空失败 |  |
| `docs/records/incidents/2026-11-02-response-origin-shared-fact-layer.md` | historical | 架构改造：响应来源归属层（ResponseOrigin）+ 模板聚类 |  |
| `docs/records/incidents/2026-11-03-mutation-report-batch-overwrite.md` | historical | 分批批跑把正式报告覆盖成单批子集 |  |
| `docs/records/incidents/2026-11-03-negative-control-live-run-left-mutation-residue.md` | historical | 负向对照实弹层把自己的源码写成残骸：外层 timeout 杀掉 finally | 被测试引用，保留 |
| `docs/records/incidents/2026-11-03-predicate-mutation-unparse-polluted-source-tree.md` | historical | 变异器把源码树写成 unparse 版并留下未回滚变异 |  |
| `docs/records/incidents/2026-11-03-pytest-hang-generator-in-process.md` | historical | 2026-11-03 权威全量跑到 39.2% 永久挂住（生成器在 pytest 进程内同步执行） |  |
| `docs/records/incidents/2026-11-04-shadow-ledger-append-not-atomic-on-windows.md` | historical | 归因账本静默丢行 10~35%：Windows 上 open(path, "a") 不是原子追加 |  |

## 七、Superseded 区 —— 本次归档标注

| 相对路径 | 分类 | 一句话用途 | 备注 |
|---|---|---|---|
| `docs/records/archive/2026-11-02-glm53-anti-regression.md` | superseded | 1. 判据从根上错：三个不依赖靶场的机械方法 | 本次移动至 archive/(与 consultations 合并版 100% 重复)；已归档 |
| `docs/records/archive/2026-11-02-gpt6-astra-ai-decision-round2.md` | superseded | 1. 模型应该放在哪一层 | 本次移动至 archive/(与 consultations 合并版 100% 重复)；已归档 |
| `docs/records/archive/2026-11-02-gpt6-astra-anti-regression.md` | superseded | 1. 把声明语义变成可检查的证据契约 | 本次移动至 archive/(与 consultations 合并版 100% 重复)；已归档 |
| `docs/records/archive/2026-11-02-gpt6-astra-architecture-round1.md` | superseded | 1. 跷跷板效应是否必然 | 本次移动至 archive/(与 consultations 合并版 100% 重复)；已归档 |

---

> 维护约定：新增/移动 `docs/records/**` 下 md 时同步更新本表；移动前先跑 `grep -R "docs/records/<name>.md" tests/ scripts/`，命中则保留原位。
> 2026-11-16：`docs/reports/COMMIT_PENDING_20261107_experiment_loop.md` 与本目录同名文件 sha256 完全一致（bfef10dd37f7fe6f94fe08206271383cf7fb49a9bf2a7d972161a2ce3a31b60b），已作为精确重复删除；正本保留于 `docs/records/COMMIT_PENDING_20261107_experiment_loop.md`（Q5 计划 §5 步骤 3）。
