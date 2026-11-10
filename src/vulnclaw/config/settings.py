# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/settings.py
"""
统一配置管理 - 精简版
所有配置项均通过 pydantic-settings 加载，支持类型校验和默认值。
"""
import atexit
import shutil
import tempfile
from typing import Annotated, Any, Optional, List, Dict
from pydantic import Field, field_validator, model_validator
# NoDecode：禁止 pydantic-settings 在 source 层对复杂字段做 JSON 解析（否则
# DANGEROUS_ALLOW="op1,op2" 这类逗号串写法会在 validator 之前就抛 SettingsError 崩溃）。
# 解析交给下方 parse_list（同时兼容 JSON 数组与逗号串）。
from pydantic_settings import BaseSettings, SettingsConfigDict, NoDecode
import json
import os
import re
from pathlib import Path

# src-layout：settings.py 位于 src/vulnclaw/core/，parents[3] 才是项目根
_PKG_ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    # ========== 基础配置 ==========
    target: str = ""
    # ⚠️ 下面两项是**无消费点的死配置**（2026-10-03 逐条复审确认，勿以为配了生效）：
    #   output_dir —— 报告落盘实际用 paths.py:15 REPORT_DIR / runners/scan_runner.py:36，
    #     两者都硬编码 <项目根>/_runtime_cache/reports；
    #   debug —— 日志等级在 core/logger.py:168/187/218/222 全部硬编码（console=INFO、
    #     file=DEBUG）。排障请用各模块的 log_debug()/logger.debug。
    # 证据与处置见 tests/test_core_imports.py::TestSettingsNoGhost._KNOWN_DEAD。
    output_dir: str = "_runtime_cache/reports"
    debug: bool = False
    compliant: bool = Field(False, alias="COMPLIANT")

    # ========== 危险操作权限模型（Danger Guard） ==========
    # deny=默认拒绝 / prompt=交互确认 / allow=放行（CLI --dangerous 或 DANGEROUS_MODE=allow）
    dangerous_mode: str = Field("deny", alias="DANGEROUS_MODE")
    # ========== 合规模式（2026-09-20，**默认开启**） ==========
    # 用户需求：把 `--dangerous` 从"要显式开启的激进开关"**反转**为"默认就安全"的合规模式。
    #   合规模式 ON ⇒ 危险动作（利用执行 / shell 写入 / MSF / 破坏性载荷）**硬拒绝**，
    #   即使传了 `--dangerous` 或 DANGEROUS_MODE=allow 也不放行（硬上限，防"打大了"）；
    #   常规扫描（全部引擎）不受影响，**报告内容完整、不过滤**。
    #   关闭：COMPLIANCE_MODE=0（恢复旧的 --dangerous 语义）。
    compliance_mode: bool = Field(True, alias="COMPLIANCE_MODE")
    # 在 deny 模式下单独放行的操作，逗号分隔（如 DANGEROUS_ALLOW="exploit_verify"）
    dangerous_allow_list: Annotated[List[str], NoDecode] = Field(default_factory=list, alias="DANGEROUS_ALLOW")

    # ========== 网络与性能 ==========
    rps: float = Field(2.0, alias="RPS")
    timeout: int = Field(30, alias="TIMEOUT")
    max_concurrent: int = Field(10, alias="MAX_CONCURRENT")
    # 2026-10-04：TLS 证书校验开关。
    # 本项目面向**自签名证书的靶机**（`http_client.py` 注释明说"与 aiohttp ssl=False 保持一致"），
    # 所以**默认 False**（维持历史行为，改成True 会让大量内网/自签靶机直接连不上）。
    # 但 `verify=False` 意味着**凭证与扫描数据可被中间人截获/篡改**，其中
    # `core/auth/auth_helper.py` 的登录 POST 与 `core/auth/instruction_auth.py` 的
    # 表单登录会**提交用户名密码**——风险最高。
    # ⇒ 提供此开关让用户能按场景收紧：VULNCLAW_TLS_VERIFY=1 即开启严格校验。
    tls_verify: bool = Field(False, alias="VULNCLAW_TLS_VERIFY")
    # _auto_tune 的延迟反馈阈值（2026-09-19）：头部打分只回答"目标是谁"，不回答"现在有多慢"，
    # 弱网/目标过载时照样会给高档位。单次探测请求耗时超过本阈值即强制降档（qps≤2 / tasks≤15），
    # 零额外流量。设 0 表示关闭该降档。
    auto_tune_slow_latency_ms: int = Field(2000, alias="AUTO_TUNE_SLOW_LATENCY_MS")
    # bundle 引擎检查的**全局**并发上限（2026-09-19 显式化）。
    # 见 docs/records/incidents/2026-09-19-bundle-semaphore-global-limit.md —— `Semaphore(2)` 被缓存到 orchestrator 实例 ⇒ 语义从"每 bundle（参数）内部限 2"变成"整个扫描全局限 2"，实测 526 个子协程全卡在 `async with bundle_sem` 一行。默认 4（比原值宽松一档）。
    # 安全性：HTTP 请求仍受 `core/utils._global_rate_limit`（=RPS）二次约束，调大**不会**突破 RPS 口径。
    bundle_engine_concurrency: int = Field(4, alias="BUNDLE_ENGINE_CONCURRENCY")
    proxy: Optional[str] = Field(None, alias="PROXY")
    proxy_list: Annotated[List[str], NoDecode] = Field(default_factory=list, alias="PROXY_LIST")
    # ===== 带外回连（OOB）声明线（2026-09-12）=====
    # 盲漏洞（盲 SSRF / 盲 RCE / 盲 XXE）的证据不在响应里，而在"目标是否回连我们"。
    # 未配置时 oob 型声明一律不探测（fail-closed：宁可漏报不误报）。
    oob_base_url: str = Field("", alias="OOB_BASE_URL")       # 注入到载荷里的回调基址
    oob_hits_file: str = Field("", alias="OOB_HITS_FILE")     # 命中通道：监听器把回调路径逐行写入
    oob_wait_seconds: float = Field(6.0, alias="OOB_WAIT_SECONDS")
    # 组件漏洞知识库（由 scripts/build_component_kb.py 用 OSV 数据生成，产物不入库）。
    # 缺失时 component 判据自动降级为内置手写签名 —— 不会因 KB 不可用而误报。
    component_kb_path: str = Field(os.path.join("thirdparty", "osv", "component_kb.json"),
                                   alias="COMPONENT_KB_PATH")
    # 外部现成知识源生成的声明签名（sqlmap 报错 / gitleaks 密钥 / Retire.js 组件）
    external_sigs_path: str = Field(os.path.join("thirdparty", "rules", "external_sigs.json"),
                                    alias="EXTERNAL_SIGS_PATH")
    max_scan_time: int = Field(3600, alias="MAX_SCAN_TIME")
    # 见 docs/records/incidents/2026-09-30-cookie-store-encryption.md —— 非 Windows 无 DPAPI ⇒ 落盘 cookie 此前恒为明文。置 True 时改用 Fernet，与 DPAPI 复用同一个 `__vulnclaw_encrypted__` 信封 ⇒ 解码侧无需区分平台。代价：密钥文件丢失 = 已加密 cookie 不可恢复；依赖缺失则降级明文，绝不硬失败。
    cookie_store_encrypt: bool = Field(True, alias="COOKIE_STORE_ENCRYPT")
    # E5.1 scope 硬约束白名单（逗号分隔：example.com 匹配自身及子域；*.*.example.com 通配；10.0.0.0/8 CIDR；精确 IP）
    allowed_scope: str = Field("", alias="ALLOWED_SCOPE")

    # ========== 供应链安全：出站白名单 + 平台级 SSRF/DNS-rebinding 防护（工作流8）==========
    # 三者默认均为 off，绝不改变现有扫描行为（内部靶场/本地 lab 靠 SSRF_ALLOW_PRIVATE 放行）。
    # EGRESS_ALLOWLIST：非空才启用出站白名单。逗号分隔 host，支持 fnmatch 通配（*.corp.internal），空值段忽略。
    egress_allowlist: str = Field("", alias="EGRESS_ALLOWLIST")
    # SSRF_GUARD：非 "1" 即关闭平台级 SSRF/DNS-rebinding 防护。"1" 时解析 host，对解析出的每个 IP 做
    # loopback/private/link-local 判定（不在 SSRF_ALLOW_PRIVATE 内即拒绝），并做首次/重解析一致性（防 DNS-rebinding）。
    ssrf_guard: str = Field("0", alias="SSRF_GUARD")
    # SSRF_ALLOW_PRIVATE：SSRF_GUARD=1 时的私网/回环放行白名单（逗号分隔 CIDR/单 IP，如 10.0.0.0/8,127.0.0.1）。
    ssrf_allow_private: str = Field("", alias="SSRF_ALLOW_PRIVATE")

    # ========== HTTP 请求/响应归档（方案 B，2026-09-19）==========
    # 目的：让人/AI 助手拿到扫描期间的**逐请求明细**（现状只有 finding 证据字段与 Burp history），
    # 用于排查"为什么这个 payload 没报/报了"。四个字段默认全关 = 零行为变更、热路径近零开销。
    # 归档落 _runtime_cache/http_archive/<时间戳>_<pid>_<随机>.jsonl（已 gitignore）。
    http_archive: bool = Field(False, alias="HTTP_ARCHIVE")
    # False（默认）＝只归档"候选/异常"请求：状态码 >=400 / 3xx 外跳 / 请求失败 /
    # 引擎显式标记（utils.mark_http_archive_candidate）。True＝全量归档（真实扫描下可达 GB 级）。
    # ⚠️ 2026-10-07（T4-2 定案）：上面第 4 条「引擎显式标记」**当前恒不生效** ——
    #    `mark_http_archive_candidate` 在 src/ 下**零调用**（AST 核实），属"声明≠接线"。
    #    ⇒ 默认模式下，一条"返回 200 但疑似命中"的请求**不会**被归档。
    #    接线与否待拍板；决策文档见
    #    docs/records/incidents/2026-10-07-t4-2-archive-candidate-unwired.md
    http_archive_full: bool = Field(False, alias="HTTP_ARCHIVE_FULL")
    # 单条记录里 req_body/resp_body 的最大长度（KB，超出截断并置 *_truncated=true）。
    http_archive_max_body_kb: int = Field(32, alias="HTTP_ARCHIVE_MAX_BODY_KB")
    # 即便 HTTP_ARCHIVE_FULL=true，敏感头也只落 {name,len,sha256_8}；仅当显式置 1 才写原值（明文凭据落盘，慎用）。
    http_archive_raw_secrets: bool = Field(False, alias="HTTP_ARCHIVE_RAW_SECRETS")

    # ========== OSINT 外发合规（2026-09-08） ==========
    # 默认开启：recon 会把目标域名发往公网 OSINT 源（crt.sh / AlienVault OTX / urlscan.io）。
    # 对敏感目标可设 OSINT_DISABLE=1 关闭全部公网子域枚举，仅保留本地工具。
    osint_disable: bool = Field(False, alias="OSINT_DISABLE")

    # ========== Dashboard 安全（2026-09-08） ==========
    # 非空时 Dashboard 所有 API/WebSocket 需携带 X-Dashboard-Token / ?token= 才能访问。
    dashboard_token: str = Field("", alias="DASHBOARD_TOKEN")

    # ========== 目标请求能力探测（Target Capacity Probe） ==========
    # 扫描早期测出目标安全 QPS/并发，动态应用到爬虫/全局 HTTP/引擎全链路；
    # 探测失败自动回退静态默认值（probed=False，零风险开关）。
    enable_target_probe: bool = Field(True, alias="ENABLE_TARGET_PROBE")
    target_probe_timeout_s: int = Field(45, alias="TARGET_PROBE_TIMEOUT_S")
    target_probe_levels: Annotated[List[float], NoDecode] = Field(
        default_factory=lambda: [2, 4, 8, 16], alias="TARGET_PROBE_LEVELS"
    )
    target_probe_duration_s: float = Field(1.0, alias="TARGET_PROBE_DURATION_S")
    target_probe_burst_multiplier: float = Field(2.5, alias="TARGET_PROBE_BURST_MULTIPLIER")
    target_probe_burst_duration_s: float = Field(0.5, alias="TARGET_PROBE_BURST_DURATION_S")
    target_probe_safety_factor: float = Field(0.7, alias="TARGET_PROBE_SAFETY_FACTOR")
    target_probe_qps_cap: float = Field(50, alias="TARGET_PROBE_QPS_CAP")
    target_probe_concurrency_cap: int = Field(64, alias="TARGET_PROBE_CONCURRENCY_CAP")
    target_probe_ok_ratio: float = Field(0.95, alias="TARGET_PROBE_OK_RATIO")
    target_probe_max_body: int = Field(65536, alias="TARGET_PROBE_MAX_BODY")

    # ========== B 堆新增引擎开关（可选，默认启用） ==========
    password_reset: bool = Field(True, alias="PASSWORD_RESET")
    cloud_container_exposure: bool = Field(True, alias="CLOUD_CONTAINER_EXPOSURE")
    backend_component_cve: bool = Field(True, alias="BACKEND_COMPONENT_CVE")
    # ⚠️ backend_component_cve 是**无消费点的死配置**（2026-10-03 复审）：引擎
    #   BackendComponentFingerprintEngine（engines/logic_leak_engines_2.py:526）的真实
    #   闸门是同文件 :571 的 component_cve_check ⇒ 开关要设就设 COMPONENT_CVE_CHECK。

    # ========== 请求头 ==========
    user_agent: str = Field(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
        alias="USER_AGENT"
    )
    extra_headers: Annotated[Dict[str, str], NoDecode] = Field(default_factory=dict, alias="EXTRA_HEADERS")
    # 单目标 Nuclei 运行超时（秒）：SPA 大站 120s 跑不完 CVE 模板，默认放宽到 240s
    # 见 docs/records/incidents/2026-09-27-nuclei-run-timeout-20000.md —— 此处曾为 20000（≈5.5 小时）⇒ nuclei 单次即吃满整个深度侦察预算，实测"API 端点 0 / 目录 0 / 只剩首页素材"。改回 240s 与注释/测试对齐。
    nuclei_run_timeout: int = Field(240, alias="NUCLEI_RUN_TIMEOUT")

    # ===== C 方案: 通用检测外置到 Nuclei/社区（2026-09-08）=====
    # 总开关。关闭则 _run_nuclei_community_line 不挂载，recon 保持旧行为（仅主域根单发）。
    nuclei_community_line: bool = Field(True, alias="NUCLEI_COMMUNITY_LINE")
    # 模板健康阈值：模板 yaml 计数 < 此值 → 醒目 WARNING + 整线 fail-closed（不产出、不误报）。
    nuclei_line_min_templates: int = Field(300, alias="NUCLEI_LINE_MIN_TEMPLATES")
    # 端点级覆盖预算：每轮最多对多少个存活资产/端点发 nuclei（0=仅主域根，兼容旧行为）。
    nuclei_line_endpoint_budget: int = Field(10, alias="NUCLEI_LINE_ENDPOINT_BUDGET")
    # 社区线 severity 档（默认高优两级，可控时耗；需要覆盖低危再显式放开）。
    nuclei_line_severity: str = Field("critical,high", alias="NUCLEI_LINE_SEVERITY")
    # 单端点 nuclei 超时（秒）。
    nuclei_line_timeout: int = Field(300, alias="NUCLEI_LINE_TIMEOUT")
    # 结果是否走证据增强 AI 验证（升级 prompt）。false 回退旧 4 行文本 prompt。
    nuclei_ai_evidence: bool = Field(True, alias="NUCLEI_AI_EVIDENCE")

    # ===== E 方案: 交叉验证层（开源工具对照，2026-09-08）=====
    # 总开关：对引擎候选用 Commix/Nuclei 定向模板做独立二次判定（双杀），
    # 并把结论写入 cross_tool_confirmed / cross_tool_pending 供审核门消费。
    cross_check_enabled: bool = Field(True, alias="CROSS_CHECK_ENABLED")
    # 单条 Nuclei 对照总超时（秒）；定向 tags+单 URL，通常远小于社区线全量
    cross_check_timeout: int = Field(120, alias="CROSS_CHECK_TIMEOUT")
    # 对照并发上限（Semaphore），避免验证阶段打爆 QPS
    cross_check_batch: int = Field(3, alias="CROSS_CHECK_BATCH")
    # E3 业务逻辑规则化：IDOR/竞态等无开源对照时，强制差分/双源证据，否则标记 pending
    cross_check_biz_rule: bool = Field(True, alias="CROSS_CHECK_BIZ_RULE")

    # ===== D 方案: 调度弹性护栏 + 引擎目标域硬约束 + 报告证据运营（2026-09-08）=====
    # D2: 引擎任务目标域硬约束（fail-closed）。true 时所有引擎任务 target 必须落在
    # 主扫描目标域/子域内（或命中 ALLOWED_SCOPE），外域任务在被消费前剔除，不发请求。
    engine_target_scope_enforce: bool = Field(True, alias="ENGINE_TARGET_SCOPE_ENFORCE")
    # D1: 粘滞剔除阈值——同一 (engine,target,param) 累计超时/失败达到此值即入墓碑黑名单，
    # 后续新生成的同键任务直接跳过，阻止 taskgen 每轮重复生成造成的占位死循环。
    sticky_fail_threshold: int = Field(2, alias="STICKY_FAIL_THRESHOLD")
    # D1: 孤儿协程运行时长阈值（秒）——诊断用，超过即打 WARNING 定位泄漏源。
    orphan_task_age_s: int = Field(180, alias="ORPHAN_TASK_AGE_S")
    # D3: 报告证据运营——每条 finding 附加 evidence_chain + sigma 置信度分档并参与排序。
    report_sigma_enable: bool = Field(True, alias="REPORT_SIGMA_ENABLE")

    # ===== 供应商内容审核规避（2026-09-19，成人站目标的实证问题）=====
    # 现象：目标是成人站时，AI 验证/深度挖掘的 prompt 会带上页面正文，被供应商内容审核
    # 拦下（智谱 `400 code 1301 contentFilter`，实测 23:44 连续 3 组）⇒ AI 调用整批失败、
    # 引擎降级为"保留规则结果"⇒ AI 确认率下降（不漏报但少确认）。
    # 处置：在 LLM 请求的**唯一出口**（`ai/core.LLMClient._call_model_once` 组装 messages 处）
    # 对**等长掩码**敏感词（保留长度/位置信息，安全术语与 payload 不碰）。
    llm_prompt_scrub: bool = Field(True, alias="LLM_PROMPT_SCRUB")
    # 追加词表（逗号分隔），用于补充平台内置词表未覆盖的目标特有词。
    llm_prompt_scrub_terms: str = Field("", alias="LLM_PROMPT_SCRUB_TERMS")

    # ========== AI 配置 ==========
    # AI 探针（"AI 层2"）：为参数生成 2-3 个针对性探针，**前置**于固定 payload 列表
    # （只前置不替代，固定列表完整保留 —— 探针无法证明漏洞不存在，替代即漏报）。
    # 见 docs/records/incidents/2026-09-16-settings-ghost-fields.md —— 此前本字段**从未定义**而代码用 getattr 兜底读取 ⇒ 实际恒为 True、无法关闭，fixture/benchmark 会触发真实 LLM 调用。补为正式字段（默认 True，与历史行为一致）。
    ai_probe_enabled: bool = Field(True, alias="AI_PROBE_ENABLED")
    # AI 跨引擎关联（correlate）：把已验证的发现串成攻击链（危害语义聚合，非新的利用）。
    # 只吃 verdict=="confirm" 的发现、至少 2 个才成链、链 finding 一律 verdict=likely
    # 且不伪造引擎归属；fail-open。
    ai_correlate_enabled: bool = Field(True, alias="AI_CORRELATE_ENABLED")
    # AI 报告叙述（narrate）：为高价值（Critical/High）发现补 impact / remediation_ai /
    # narrative —— 报告原"修复建议"是静态 CWE 映射表套模板，且没有 impact 字段。
    # 纪律：只补不覆盖；**绝不触碰引擎自带的 remediation**（AI 结果写进 remediation_ai
    # 供人决定是否采纳）；只对 Critical/High 做（实测报告 76% 是 Info，写叙述是烧钱）；
    # 严格校验 type 精确命中（防把建议安到别的漏洞上）；fail-open。
    ai_narrate_enabled: bool = Field(True, alias="AI_NARRATE_ENABLED")
    # AI 战术预判允许"真删"的引擎比例上限（2026-09-17）。
    # 原实现把 skip_engines 降级成"只降分不删"，AI 实际无权删引擎；改为真删后
    # 必须有上限：prompt 只给 AI 看前 20 个引擎，若全判 skip 会直接打塌覆盖面。
    # P0 核心引擎由代码硬保护（永不删），不占用本比例。
    ai_skip_max_ratio: float = Field(0.3, alias="AI_SKIP_MAX_RATIO")
    # XSS DOM 型静态特征扫描（2026-09-17 接线 `detect_dom_xss`）。
    # 纯静态 JS 特征匹配 → 产出 severity=Medium/confidence=low 的**线索**（非实锤）；
    # 同一 URL 只分析一次。误报较高，对噪音敏感的场景可关闭。
    xss_dom_static_scan: bool = Field(True, alias="XSS_DOM_STATIC_SCAN")
    # ===== 移交包（handoff，2026-09-17）=====
    # 把扫描器**无法自动确认**的可疑情况（低置信 finding / 未闭合链 / WAF 拦截线索等）
    # 打包成结构化 JSON 交给外部强 AI 判断；单包最多 handoff_max_clues 条线索。
    # ⚠️ **整个 handoff 功能未接线**（2026-10-04 复核）：唯一产出方
    #   `ai/v100/handoff.py::write_handoff()` 全仓零调用点 ⇒ 下列开关设什么都不产生移交包；
    handoff_enabled: bool = Field(True, alias="HANDOFF_ENABLED")  # 不接线是行为决策，非缺陷
    handoff_max_clues: int = Field(30, alias="HANDOFF_MAX_CLUES")
    # ===== 外部指令重放（--replay，2026-09-17）=====
    # **安全敏感**：执行外部 AI 给出的步骤清单。三道闸门（见 ai/v100/replay.py）：
    #   ① 只允许白名单步骤类型（login / http_request / wait / expect），**禁 shell**；
    #   ② 请求目标必须落在扫描目标域内（防被诱导去打第三方）；
    #   ③ 危险动作二次确认（复用现有危险参数黑名单）。
    replay_enabled: bool = Field(True, alias="REPLAY_ENABLED")
    # 单次重放最多执行多少步（防死循环/雪崩）。
    replay_max_steps: int = Field(20, alias="REPLAY_MAX_STEPS")
    # 默认模型池（AI_MODELS 未配置时使用；模型名支持 1/2/4/5 别名或全名，任意数量）
    DEFAULT_AI_MODEL_CODES: List[str] = ["1", "2", "4", "5"]
    # AI 档位（AI_MODE）：0~4 五种模式
    #   0 = 纯引擎模式（不调用任何 AI）
    #   1/2/3/4 = 使用模型池中前 N 个模型
    #   未设置 = 使用 AI_MODELS 全部（默认 4 个，保持原行为）
    ai_mode: Optional[int] = Field(None, alias="AI_MODE")
    ai_provider: str = Field("zhipu", alias="AI_PROVIDER")
    # NoDecode 理由同 proxy_list：pydantic-settings 对 List/Dict 等复杂类型会在
    # field_validator **之前**先用 json.loads 预解码（EnvSettingsSource.prepare_field_value），
    # 于是 AI_MODELS="a,b"（逗号串）/ "a"（单值）会在 parse_ai_models 见到它之前就抛
    # SettingsError，让整个扫描器在导入期直接起不来。加 NoDecode 跳过预解码，
    # 把原始字符串交给 parse_ai_models 统一收口。
    ai_models: Annotated[List[str], NoDecode] = Field(
        default_factory=lambda: ["1", "2", "4", "5"],
        alias="AI_MODELS"
    )
    ai_model_configs: Annotated[Dict[str, Dict[str, str]], NoDecode] = Field(default_factory=dict, alias="AI_MODEL_CONFIGS")
    ai_model_aliases: Annotated[Dict[str, str], NoDecode] = Field(
        default_factory=lambda: {
            "1": "glm-4-flash",
            # 2026-10-21：qwen-plus-2025-07-28 已下架（404 Model not exist），glm-4.7 余额耗尽（429/1113）
            "2": "qwen-plus",
            "4": "deepseek-ai/DeepSeek-V3.1-Terminus",
            "5": "qwen-plus"
        },
        alias="AI_MODEL_ALIASES"
    )
    # 远程 AI Agent 接入（0~N 个，统一抽象；与本地 AI_MODELS 互补）
    # JSON 数组：[{"name":"...","type":"mcp|http|cli","url":"http://...","token":"...","tool":"analyze","model":"...","command":"..."}]
    #   type=mcp  → 平台作为 MCP 客户端连接远程 MCP Server（标准协议，推荐）
    #   type=http → 远程 Agent 的 HTTP / OpenAI 兼容 chat/completions 接口
    #   type=cli  → 外部 Agent CLI 子进程（command 含 {prompt} 占位符，或 stdin 传入）
    # 安全默认：非本机地址(非 127.0.0.1/localhost)必须带 token，否则该 Agent 被忽略；
    #            HTTPS 证书校验默认开启；每次委派有超时+熔断，失败自动回退本地逻辑。
    remote_agents: Annotated[List[Dict[str, Any]], NoDecode] = Field(default_factory=list, alias="REMOTE_AGENTS")
    # 远程 Agent 委派超时（秒，单次调用上限 600）
    remote_agent_timeout: int = Field(60, alias="REMOTE_AGENT_TIMEOUT")
    # 任务委派路由：{"本地工具名": "远程 Agent 名"}，未指定 agent 时走首个可用 Agent
    remote_task_routing: Annotated[Dict[str, str], NoDecode] = Field(default_factory=dict, alias="REMOTE_TASK_ROUTING")
    # 是否启用远程深度渗透（scan.deep_remote 工具）
    remote_deep_enabled: bool = Field(True, alias="REMOTE_DEEP_ENABLED")
    ai_task_allocation: Annotated[Dict[str, Any], NoDecode] = Field(
        default_factory=lambda: {
            # 2026-10-21：下列名单原含两个**已死模型**，实测：
            #   glm-4.7→ HTTP 429 code=1113「余额不足或无可用资源包」（永久失败且会冻全池）；
            #   qwen-plus-2025-07-28→ 404 Model not exist。
            # 改为两个实测可用的活模型（verify/filter 均可路由到）。
            "verify": {
                "recommended": ["glm-4-flash", "qwen-plus"],
                "fallback": ["qwen-plus", "glm-4-flash"],
                "description": "漏洞验证（复杂推理，用大模型）",
            },
            "filter": {
                "recommended": ["glm-4-flash"],
                "fallback": ["qwen-plus", "glm-4-flash"],
                "description": "快速过滤（低延迟，用小模型）",
            },
        },
        alias="AI_TASK_ALLOCATION"
    )
    ai_timeout: int = Field(300, alias="AI_TIMEOUT")

    # ========== A4.4: 任务分层模型路由（便宜粗筛 / 贵验证，复用 AI_MODE 档位 + provider_failover） ==========
    # 见 docs/records/incidents/2026-09-30-settings-comment-vs-default.md —— 本行注释原写「默认关=零行为变更」，与 Field 默认值 True **相反**。现值 True ＝默认开启（粗筛/分类走 cheap，验证/计划走 expensive）；真正关闭需显式设 MODEL_TIER_ROUTING=false（.env 当前未覆盖本项）。
    model_tier_routing: bool = Field(True, alias="MODEL_TIER_ROUTING")
    tier_cheap_codes: Annotated[List[str], NoDecode] = Field(default_factory=lambda: ["1", "2"], alias="TIER_CHEAP_CODES")  # 便宜快模型码（粗筛/分类）
    tier_expensive_codes: Annotated[List[str], NoDecode] = Field(default_factory=lambda: ["4", "5"], alias="TIER_EXPENSIVE_CODES")  # 贵模型码（验证/计划）
    ai_api_base: str = Field("https://open.bigmodel.cn/api/paas/v4/", alias="AI_API_BASE")
    ai_api_key: str = Field("", alias="AI_API_KEY")

    # ========== SP24: 通用硬编码参数 env 化（超时/重试/批大小，原散落各模块的字面量统一收口） ==========
    request_timeout: int = Field(10, alias="REQUEST_TIMEOUT")                    # 单次 HTTP 请求超时（秒，原 async_get/async_post 硬编码 10/30）
    ai_call_timeout: int = Field(300, alias="AI_CALL_TIMEOUT")                   # AI 模型调用超时（verify 档原 300）
    model_call_timeout_long: int = Field(3600, alias="MODEL_CALL_TIMEOUT_LONG")  # 长推理超时（plan/长上下文档原 3600）
    ai_delegate_timeout: int = Field(25, alias="AI_DELEGATE_TIMEOUT")            # 远程/委派分析单次超时（原 25）
    ai_router_timeout: int = Field(90, alias="AI_ROUTER_TIMEOUT")                # 分层路由/候选粗筛超时（原 90）
    ai_batch_size: int = Field(5, alias="AI_BATCH_SIZE")                         # AI 批处理大小（BatchProcessor 原 5）
    subprocess_timeout: int = Field(60, alias="SUBPROCESS_TIMEOUT")  # 2026-09-21: 30→60              # 外部工具子进程超时（原 30）
    chain_flush_timeout: int = Field(900, alias="CHAIN_FLUSH_TIMEOUT")           # 流式落盘最终冲刷超时（原 900）
    # HTTP/2 客户端（httpx）超时/连接池——原硬编码 15/30/30，外置便于受限目标调优
    http_connect_timeout: int = Field(15, alias="HTTP_CONNECT_TIMEOUT")
    http_write_timeout: int = Field(30, alias="HTTP_WRITE_TIMEOUT")
    http_pool_timeout: int = Field(30, alias="HTTP_POOL_TIMEOUT")
    # OOB 盲打"集中长轮询"等待秒数（2026-09-21，用户："给 OOB 盲打补证实链路"）。
    # 背景：SSRF-OOB 引擎先短轮询，未命中就返回 `oob_pending` 的 Medium finding，
    # 等 verify 阶段按 scan_id 配对确认；但 verify 侧只等 3~4s（DNS 外带常需几十秒）
    # ⇒ 永远"未确认"，且 finding 仍带 verdict=confirm/confidence=high 混进报告（复核为误报）。
    # 现在报告前统一做一次长轮询：命中→升 High；无回调→降级进 pending_review。
    # 设为 0 关闭本步（零行为变更）。
    oob_confirm_wait_s: int = Field(60, alias="OOB_CONFIRM_WAIT_S")

    # ========== 硬编码参数改为 env 读取（新增通用字段） ==========
    # 自动成长-方向2 读取端（2026-09-15）：经验账本反哺扫描主链路。
    # 默认 False：吸收端（maybe_absorb_scan）与读取端（误报抑制签名 / 历史 payload 推荐）
    # 全部保持关闭，现有扫描行为零影响；显式开启后才会查账本产生抑制/注入。
    enable_growth_feedback: bool = Field(False, alias="ENABLE_GROWTH_FEEDBACK")
    # 成长飞轮影子模式（growth/bridges，T11）：即使 enable_growth_feedback=False，
    # 也照常**计算**推荐/抑制判定，但**不应用**（不注入 payload、不拦截 finding），
    # 只累计命中率 —— 用真实流量积累"该不该翻转主开关"的数据背书，避免裸开主链路。
    # 默认开（零行为影响，纯统计）；主开关打开后统计照常，以实盘为准。
    growth_shadow_mode: bool = Field(True, alias="GROWTH_SHADOW_MODE")
    enable_waf_bypass: bool = Field(True, alias="ENABLE_WAF_BYPASS")
    agent_max_iterations: int = Field(15, alias="AGENT_MAX_ITERATIONS")
    agent_max_failures_per_param: int = Field(3, alias="AGENT_MAX_FAILURES_PER_PARAM")
    agent_consecutive_failures_threshold: int = Field(6, alias="AGENT_CONSECUTIVE_FAILURES_THRESHOLD")
    # 2026-09-21：150→600（用户要求"别再扫不完整"）
    # 2026-10-03：**已接线**（此前字段零消费 ⇒ 这条改动从未生效）。
    #   消费点：phases_taskgen.py（info_leak global_scan 任务）与
    #   phases_executor.py（执行侧兜底），两处口径已统一。
    # ⚠️ 别再把它当"高风险接线"（曾有此误判并写进审计报告）：实测
    #   InfoLeakEngine.SENSITIVE_PATHS 只有 **99** 项，而引擎侧有
    #   `max_paths = min(max_paths, len(SENSITIVE_PATHS))`
    #   ⇒ 旧的硬编码 150 就已被 99 饱和，接成 600 是**零行为变化**，
    #   不存在"覆盖扩大 4 倍"的风险。想提高覆盖得先往 SENSITIVE_PATHS 加路径。
    max_paths: int = Field(600, alias="MAX_PATHS")
    # ========== S1: ReActAgent 接入 V100 主链路（深挖阶段） ==========
    enable_react_dive: bool = Field(True, alias="ENABLE_REACT_DIVE")  # 默认开（深挖受预算/无AI降级保护）；--deep 或 env 显式控制
    # 验收/调试用：跳过"本地判定模糊"门槛强制深挖（默认关）。
    # 正常扫描下引擎判出高危的参数会被排除，深挖候选常为空 → agent 线零产出、零审计；
    # 需要验收 ReActAgent 链路或排查误报根因时显式开启（会产生真实 LLM 调用）。
    react_dive_force: bool = Field(False, alias="REACT_DIVE_FORCE")
    react_dive_max_params: int = Field(3, alias="REACT_DIVE_MAX_PARAMS")  # 每轮最多深挖参数数
    react_dive_max_iterations: int = Field(5, alias="REACT_DIVE_MAX_ITERATIONS")  # 每参数 ReAct 轮数
    react_dive_budget: float = Field(150.0, alias="REACT_DIVE_BUDGET")  # 每参数总预算（秒）
    # ========== ASTRA①-2: Agent 决策漏斗追踪（2026-11-06） ==========
    # 加性观测开关：开启后 orchestrator 在 ReAct 深挖阶段按漏斗级
    # （candidates/gated/agents/reports/merged）计数并落账日志，
    # 供 scripts/react_funnel_audit.py 静态审计（docs/reports/AGENT_FUNNEL.md）。
    # 纯计数，不改变任何行为；默认开。
    react_funnel_trace: bool = Field(True, alias="REACT_FUNNEL_TRACE")
    # ========== ASTRA③: 参数权限上下文（ParamContext 接线开关） ==========
    # docs/design/ASTRA_NEXT_PHASE_ROADMAP.md 阶段③。默认关闭=任务结构与历史
    # 逐字一致；开启后 param_mining/engine_bundle 任务附带 param_context
    # （ParamContext.to_dict：端点+方法+位置+五分档+身份/归属/业务状态），
    # 执行层据此做负例闸（错误页/公开资源/缓存壳不确认）与"新增且验证有效"计分。
    param_context_enabled: bool = Field(False, alias="PARAM_CONTEXT_ENABLED")
    # ========== T09: 通用 ReAct 工具循环 MVP（走 tool_registry 治理链路） ==========
    # 与 enable_react_dive（扫描深挖 agent）不同：本开关控制通用 think→act→observe 循环，
    # 工具经 CLITool→tool_registry.run_tool 治理执行。默认关闭 = 零行为变更。
    react_tool_loop: bool = Field(False, alias="REACT_TOOL_LOOP")
    react_tool_loop_max_steps: int = Field(6, alias="REACT_TOOL_LOOP_MAX_STEPS")  # 每轮循环硬上限（防 runaway）
    react_tool_loop_max_context_chars: int = Field(4000, alias="REACT_TOOL_LOOP_MAX_CONTEXT_CHARS")  # 上下文长度保护（防爆 token）
    # ========== ASTRA: 证据驱动实验闭环（ExperimentSpec 协议 + 实验循环） ==========
    # docs/design/ASTRA_NEXT_PHASE_ROADMAP.md 阶段②。默认关闭=零行为变更；
    # 开启后 taskgen/executor 把假设转入 ExperimentSpec 受控实验（动作/裁决/反证三注册表，
    # 观测登记仓 raw/derived 分级，台账 core/hypothesis 持久化）。
    experiment_protocol_enabled: bool = Field(False, alias="EXPERIMENT_PROTOCOL_ENABLED")
    experiment_max_specs_per_scan: int = Field(12, alias="EXPERIMENT_MAX_SPECS_PER_SCAN")  # 单扫描实验预算上限（调度层硬边界）
    experiment_fingerprint_dedupe: bool = Field(True, alias="EXPERIMENT_FINGERPRINT_DEDUPE")  # 同指纹实验不重复执行（重复试探守卫）
    # ========== P2: AgentCoordinator 多智能体协调器（strix 式 agent 树，Tier-1 确定性引擎） ==========
    agent_coordinator_enabled: bool = Field(True, alias="AGENT_COORDINATOR_ENABLED")  # 默认开：与 enable_agent_roles 协同深挖（预算软截止保护）
    # ========== DualAgent 双智能体并行（广度=主链路 scan 与 深度=AgentCoordinator 同时执行） ==========
    # 开启后 agent_coordinator 不再串行追加在 scan 之后，而是与 scan 阶段 gather 并行：
    # 副 agent 仍受 phase_timeout_agent_coordinator_s 预算软截止（到点结果照常合并），
    # 总墙钟 = max(主链路, 副通道) 而非相加。
    # 见 docs/records/incidents/2026-09-30-settings-comment-vs-default.md —— 上方原写「默认关闭=零行为变更」，与 Field 实际默认 True **相反**。现值 True ＝默认开启（agent_coordinator 与 scan 并行，不再串行追加）；真正关闭需显式设 DUAL_AGENT_PARALLEL=false（.env 当前未覆盖本项）。
    dual_agent_parallel: bool = Field(True, alias="DUAL_AGENT_PARALLEL")
    # ========== P5: 韧性（LLM 调用指数退避） ==========
    llm_retry_rounds: int = Field(2, alias="LLM_RETRY_ROUNDS")  # 全模型轮询外的额外重试轮数（0=单轮兼容旧行为）
    llm_backoff_base: float = Field(2.0, alias="LLM_BACKOFF_BASE")  # 退避基数秒：2s→4s→8s…（+抖动，封顶 30s）
    # ========== P3/P7: 沙箱执行层（高危动作隔离；exploit_verify 联动） ==========
    # 见 docs/records/incidents/2026-09-16-settings-ghost-fields.md —— 这几个字段此前从未定义，而 P3 的 sandbox_run 用 getattr 默认值读取 ⇒ 沙箱"实现存在但永远关闭"（与 agent_coordinator_enabled 同型陷阱）。
    sandbox_enabled: bool = Field(True, alias="SANDBOX_ENABLED")  # 总开关（默认开：local 进程隔离沙箱，后端不可用自动降级）
    sandbox_backend: str = Field("local", alias="SANDBOX_BACKEND")  # local / docker
    sandbox_image: str = Field("alpine:latest", alias="SANDBOX_IMAGE")
    sandbox_mem_limit: str = Field("512m", alias="SANDBOX_MEM_LIMIT")
    sandbox_require_for_browser: bool = Field(True, alias="SANDBOX_REQUIRE_FOR_BROWSER")  # 浏览器 JS 确认必须隔离
    # ========== S2: 跨引擎攻击链路由（chain_router） ==========
    enable_chain_router: bool = Field(True, alias="ENABLE_CHAIN_ROUTER")  # SSRF->内网/Redis、上传->RCE
    # ========== S2b: 事件驱动能力图（finding 落地 -> 唤醒关联能力，2026-10-18） ==========
    # 第 3 阶段核心：finding 落地的**当刻**唤醒关联能力并投递后续任务（复用 SmartTaskQueue），
    # 与 S2 的 enable_chain_router（阶段末一次性串链）互补，二者互不替代。
    # 默认 **True**（有依据，不是拍脑袋）：
    #   ① 三条硬约束都在代码里闭合 —— 去重键（能力+finding 四元组）、每轮任务预算
    #      capability_trigger_max_tasks、scope 复用 http_client.url_in_scope（越界直接拒）、
    #      队列封板检测（封板后不再投递幽灵任务）；
    #   ② 预算默认 12 条/轮，相对既有 attack 阶段任务量（实测百级）是**有界增量**，
    #      且投递的都是既有引擎（engine_bundle / global_scan），不引入新执行路径；
    #   ③ 同类能力默认开（enable_chain_router / live_intake / rl_bandit 皆默认 True），
    #      关掉它才是"刻意的能力降级"，需要显式 CAPABILITY_TRIGGER_ENABLED=false。
    capability_trigger_enabled: bool = Field(True, alias="CAPABILITY_TRIGGER_ENABLED")
    # 每轮扫描的**触发预算**（防风暴硬上限）。0 = 不投递任何唤醒任务（等价关闭，但保留记账）。
    capability_trigger_max_tasks: int = Field(12, alias="CAPABILITY_TRIGGER_MAX_TASKS")
    # 单条 finding 最多投递几个任务（同一条 finding 命中多条规则 / 能力展开多引擎时防止一次投递过多）
    capability_trigger_max_per_finding: int = Field(3, alias="CAPABILITY_TRIGGER_MAX_PER_FINDING")
    # 投放优先级（既有队列 priority 1-10；触发任务是"由已确认发现派生的后续深挖"，
    # 与 crawl 端点任务同级偏低，避免把静态计划任务挤掉）
    capability_trigger_priority: int = Field(8, alias="CAPABILITY_TRIGGER_PRIORITY")

    # ========== S3: 唤醒闲置资产（VectorMemory/ClueEngine/上下文压缩） ==========
    enable_clue_engine: bool = Field(True, alias="ENABLE_CLUE_ENGINE")  # ReAct 深挖前预生成线索
    # ========== A2: 多 Agent 协作（角色化子 Agent + 共享黑板 + 竞争协作） ==========
    enable_agent_roles: bool = Field(True, alias="ENABLE_AGENT_ROLES")  # 深挖改用多 Agent 编排
    multi_agent_max_params: int = Field(1, alias="MULTI_AGENT_MAX_PARAMS")
    multi_agent_max_iterations: int = Field(4, alias="MULTI_AGENT_MAX_ITERATIONS")
    enable_agent_race: bool = Field(True, alias="ENABLE_AGENT_RACE")  # 竞争协作：取先确认者
    # ========== Z3: AI 生成式 0day（动态 PoC 生成开关） ==========
    enable_llm_poc: bool = Field(True, alias="ENABLE_LLM_POC")  # 无模板漏洞走 LLM 动态生成 PoC
    # ========== A4: 上下文管理（分层/裁剪） ==========
    context_clip_max_chars: int = Field(1500, alias="CONTEXT_CLIP_MAX_CHARS")  # 工具原始输出裁剪阈值


    # ========== 工具路径 ==========
    thirdparty_dir: str = Field(str(_PKG_ROOT_DIR / "thirdparty"), alias="THIRDPARTY_DIR")
    nuclei_template_dir: str = Field(os.path.expanduser("~/nuclei-templates"), alias="NUCLEI_TEMPLATE_DIR")
    # 工具禁用清单（逗号分隔工具名，大小写不敏感）：命中的工具一律按"不可用/未配置"处理。
    # 2026-09-19 新增：用于关掉**在本环境不可达或零收益**的外置工具，避免每轮白等与无谓子进程。
    # 2026-10-15 重排（TOOLS_10_GAP 裁决）；2026-10-16 复测更正 —— 当前清单**只剩 semgrep**
    #   （`.env:298 TOOL_DENYLIST=semgrep`）：
    #   · semgrep —— 二进制装得上也看得见，但每次调用都在启动阶段硬崩
    #     （`ca_certs_iter_on_anchors: CertOpenSystemStore returned NULL`，rc=2，恒零 JSON），
    #     属"假可用"：不禁的话 sast 链会把 trivy 的降级目标指向一个必然零信号的候选。
    #   · interactsh-client —— **2026-10-15 已按实测移出本清单**（旧注释仍写它在清单里，
    #     属注释漂移，2026-10-16 更正）：2026-10-16 复测，oast 公共服务器 TCP/TLS 被重置，
    #     auto 链实际落到 webhook；工具本身仍保留（`core/oob_channel.py` 走
    #     webhook/dnslog/selfhost 降级），故不再禁用。
    # ⚠️ 原文（2026-09-19）曾写 `ehole/fff（缺二进制）`——**该理由对两者都不成立**：
    #   ehole 与 fff 二进制实测都在且都能执行。ehole 已因此**恢复启用**（唯一 fingerprint
    #   候选）；fff 连同 gospider/waybackurls/waybackrobots 已**从治目删除**（冗余/恒零产出），
    #   因此不再出现在本清单。详见 _runtime_cache/verify/acc/TOOLS_10_GAP.md §1-§9。
    # 生效点单一收口在 core/tool_registry.resolve_tool_path（tool_available/run_tool 口径一致）。
    tool_denylist: str = Field("", alias="TOOL_DENYLIST")
    # 方案②：工具体检——缺失第三方工具启动时尽力而为自动安装（默认开，GitHub 不通静默跳过）
    tool_auto_install: bool = Field(True, alias="TOOL_AUTO_INSTALL")
    # 方案②+：下载健壮性——GitHub 直连失败时按序尝试的镜像前缀（逗号分隔，镜像 URL=前缀+原始完整 URL；空=仅直连）
    tool_download_mirrors: str = Field("https://gh-proxy.com/,https://ghproxy.net/", alias="TOOL_DOWNLOAD_MIRRORS")
    # 方案②+：单个工具下载重试轮数（每轮遍历 直连+全部镜像；连接级失败的源本进程内自动跳过）
    tool_download_retries: int = Field(3, alias="TOOL_DOWNLOAD_RETRIES")

    # ========== P4: 外围工具集成 ==========
    # P4-1 情报补全（Shodan / Censys）
    intel_enabled: bool = Field(True, alias="INTEL_ENABLED")
    shodan_api_key: str = Field("", alias="SHODAN_API_KEY")
    censys_api_id: str = Field("", alias="CENSYS_API_ID")
    censys_api_secret: str = Field("", alias="CENSYS_API_SECRET")
    intel_timeout: int = Field(15, alias="INTEL_TIMEOUT")
    # P0-4 FOFA 资产测绘（本项目无账号时**干净跳过**，不抛异常）。
    # 消费点：src/vulnclaw/modules/intelligence/fofa_client.py（FofaClient.__init__ 读这两个）
    # —— 声明与消费必须同时在位，否则 tests/test_core_imports.py:467 的死配置守卫报红。
    fofa_email: str = Field("", alias="FOFA_EMAIL")
    fofa_key: str = Field("", alias="FOFA_KEY")
    # P4-2 Metasploit RPC
    msf_rpc_host: str = Field("127.0.0.1", alias="MSF_RPC_HOST")
    msf_rpc_port: int = Field(55552, alias="MSF_RPC_PORT")
    msf_rpc_user: str = Field("msf", alias="MSF_RPC_USER")
    msf_rpc_password: str = Field("", alias="MSF_RPC_PASSWORD")
    msf_rpc_ssl: bool = Field(False, alias="MSF_RPC_SSL")
    msf_rpc_timeout: int = Field(30, alias="MSF_RPC_TIMEOUT")
    msf_auto_confirm: bool = Field(True, alias="MSF_AUTO_CONFIRM")  # 成功后自动执行 whoami/id
    # P4-3 Nuclei
    nuclei_auto_update: bool = Field(True, alias="NUCLEI_AUTO_UPDATE")
    # P4-3 原默认 True（按技术栈只跑≤6个tags，省时但实战极易扫不出漏洞）。
    # 拉满覆盖改为 False：不限制 tags，扫描 ~/nuclei-templates 全量模板库。
    # 需要提速时设 NUCLEI_TAGS_FROM_STACK=true 恢复按指纹裁剪。
    nuclei_tags_from_stack: bool = Field(False, alias="NUCLEI_TAGS_FROM_STACK")
    # 见 docs/records/incidents/2026-09-29-nuclei-interactsh-hang.md —— nuclei 启动即向境外 interactsh 注册客户端，本环境不通 ⇒ 卡在握手上：进程活着、CPU 不涨、一个目标请求都不发，平台侧表现为"扫描卡死"，这是历史「nuclei 恒超时 + 输出 0B」的根因。置 1 ⇒ 传 `-no-interactsh`（代价：放弃依赖 OOB 的 nuclei 模板）。
    nuclei_no_interactsh: bool = Field(False, alias="NUCLEI_NO_INTERACTSH")
    # P4-4 SQLMap API 守护进程
    sqlmap_api_url: str = Field("http://127.0.0.1:8775", alias="SQLMAP_API_URL")
    sqlmap_api_autostart: bool = Field(True, alias="SQLMAP_API_AUTOSTART")
    # P4-4 补充：SQLi 检出后用 sqlmap 轻量确认（POC 级，不提取数据），把引擎检出升级为实锤
    sqli_sqlmap_confirm: bool = Field(True, alias="SQLI_SQLMAP_CONFIRM")
    # 实锤后是否做最小化数据提取（仅 DBMS banner/当前库名/当前用户，不导出业务数据表）
    sqli_sqlmap_extract: bool = Field(True, alias="SQLI_SQLMAP_EXTRACT")
    # P4-5 告警卡片
    alert_card_enabled: bool = Field(True, alias="ALERT_CARD_ENABLED")
    alert_at_all_on_critical: bool = Field(True, alias="ALERT_AT_ALL_ON_CRITICAL")

    # P4-6 XSS 浏览器执行验证（headless 加载 PoC 确认真正可执行，而非仅反射判定）
    xss_browser_verify: bool = Field(True, alias="XSS_BROWSER_VERIFY")
    xss_browser_timeout: int = Field(15, alias="XSS_BROWSER_TIMEOUT")

    # ========== 性能优化 ==========
    verify_batch_ai: bool = Field(True, alias="VERIFY_BATCH_AI")  # 优化7: 同(url,param)合并 AI 判定
    sqli_fast_fail: bool = Field(True, alias="SQLI_FAST_FAIL")    # 优化3: SQLi 快失败

    # ========== E组 性能优化（增量/分档/早停/复用/分片） ==========
    # E2: Nuclei 模板分档（full=全量 / balanced=中危以上 / fast=仅高危），与 nuclei_tags_from_stack 配合提速
    nuclei_template_tier: str = Field("balanced", alias="NUCLEI_TEMPLATE_TIER")
    # E3: 单参数一旦确认高危/严重，跳过剩余低优先级引擎（早停），减少无效调用
    engine_early_stop_on_confirmed: bool = Field(True, alias="ENGINE_EARLY_STOP_ON_CONFIRMED")
    # E1: 增量扫描——基于上次状态文件跳过已扫端点/参数
    # 默认关：同目标重复扫描默认全量（防静默漏扫参数级任务）；--diff 显式开启时才走增量
    incremental_scan: bool = Field(False, alias="INCREMENTAL_SCAN")
    incremental_state_file: str = Field("", alias="INCREMENTAL_STATE_FILE")
    # 2026-10-09：样本型引擎的输入 —— 本地样本文件路径列表（--artifact 可重复）。
    # 为什么需要它：re_static / mobile_static 标了 requires_artifact=True（只吃本地样本，
    # 对 URL 无意义），此前**没有任何调度路径把样本路径入队** ⇒ 两个引擎"造好但跑不到"。
    # 本字段就是那个生产者链路的配置源：scan_main 收到 --artifact 后写入这里，
    # phases_taskgen 读它发 artifact_scan 任务，phases_executor 的 _execute_artifact_scan 消费。
    # 用 NoDecode 的理由与 proxy_list / common_dirs 相同：pydantic-settings 默认会对复杂类型
    # 做 JSON 解码，而这里要的是"原样收下列表"（CLI 直接赋值 + 环境变量 ARTIFACT_PATHS 两种入口）。
    # 空列表 = 不发任何样本任务（默认行为不变，零回归面）。
    artifact_paths: Annotated[List[str], NoDecode] = Field(
        default_factory=list, alias="ARTIFACT_PATHS"
    )
    # A3.2: 目标画像 TTL（小时）——画像超龄视为过期，全量重扫（防陈旧指纹掩盖真实变化）
    asset_profile_ttl_hours: float = Field(168.0, alias="ASSET_PROFILE_TTL_HOURS")
    # E4: 请求复用（core/utils.get_shared_session）开关
    reuse_shared_session: bool = Field(True, alias="REUSE_SHARED_SESSION")
    # E6: 分布式分片（无 Redis 走 fakeredis 模拟）
    # ⚠️ distributed_scan 是**无消费点的死配置**（2026-10-03 复审）：分布式唯一权威
    #   通道是 CLI 旗标 --distributed（scan_main.py:937 → :1164 → runners/distributed_runner.py）。
    #   刻意不读 env，避免"两个真相"互相覆盖。
    distributed_scan: bool = Field(False, alias="DISTRIBUTED_SCAN")

    # 2026-10-19：check()-only 引擎在全局路径的兜底风暴防护 ——
    # _execute_global_scan 的 check 兜底会遍历 recon 端点 × query 参数逐个调 engine.check，
    # 没有上限 ⇒ 端点多的目标会打爆目标/拖垮扫描。两个上限都在
    # phases_executor._execute_global_scan 的兜底分支被读取（守卫：声明了必须被读）。
    # GLOBAL_CHECK_MAX_ENDPOINTS：兜底最多探测的端点数（按 _global_scan_endpoints 顺序取前 N）。
    global_check_max_endpoints: int = Field(50, alias="GLOBAL_CHECK_MAX_ENDPOINTS")
    # GLOBAL_CHECK_MAX_PARAMS_PER_ENDPOINT：每端点最多探测的 query 参数个数（按 URL 出现顺序）。
    global_check_max_params_per_endpoint: int = Field(4, alias="GLOBAL_CHECK_MAX_PARAMS_PER_ENDPOINT")

    # ========== C组 AI 架构 ==========
    # C3: 成本预算熔断（美元），超预算后自动降级为纯引擎模式（ai_mode=0）
    ai_cost_budget_usd: float = Field(0.5, alias="AI_COST_BUDGET_USD")
    ai_cost_circuit_breaker: bool = Field(True, alias="AI_COST_CIRCUIT_BREAKER")
    # A4.4: 任务分层成本路由——filter 档便宜模型先粗筛，verify 档贵模型只做真验证
    filter_first_verify: bool = Field(True, alias="FILTER_FIRST_VERIFY")
    verify_llm_call_budget: int = Field(120, alias="VERIFY_LLM_CALL_BUDGET")
    # 2026-10-05: AI 调用之间的最小间隔（秒）。
    # 原实现是 `ai/core.py` 里写死的 `await asyncio.sleep(2)` —— 按真实报告口径
    # 一次扫描 1254 次调用 × 2s ≈ **42 分钟人为延迟**（受并发摊薄，但仍是吞吐瓶颈）。
    # 限流本就由 rate limiter 负责，这个固定 sleep 是多余的。
    # **默认 2.0 = 保持原行为**，要提速请在 .env 下调（如 `AI_CALL_MIN_INTERVAL_S=0.2`）。
    ai_call_min_interval_s: float = Field(2.0, alias="AI_CALL_MIN_INTERVAL_S")
    # 2026-10-05: 模型单价表（USD / 1M tokens），JSON。
    # 形如 `{"glm-4-flash": {"in": 0.02, "out": 0.03}, "*": {"in": 0.5, "out": 1.0}}`
    # 原实现写死 `tokens/1000 * 0.01` ⇒ 固定 **$10/百万**，与任何真实单价无关，
    # 使 `AI_COST_BUDGET_USD` 这个熔断旋钮失真（对 flash 档高估约两个数量级）。
    # 留空则用内置默认档（见 `ai/core.py::_model_price_usd`）。
    ai_model_prices: str = Field("", alias="AI_MODEL_PRICES")
    # ===== A 方案: AI 层认知升级——证据包 + 探测前置 =====
    # 关闭则回退旧行为（evidence[:200] + 无 probe 观测），零行为变化
    verify_evidence_pack: bool = Field(True, alias="VERIFY_EVIDENCE_PACK")
    verify_probe_before_ai: bool = Field(True, alias="VERIFY_PROBE_BEFORE_AI")
    # C9: LLM-as-Judge 去重（对疑似重复 finding 用模型二次判定）
    llm_as_judge_dedup: bool = Field(True, alias="LLM_AS_JUDGE_DEDUP")
    # C10: 幻觉抑制（强制 evidence 非空且可复现，否则降级为低置信）
    hallucination_suppression: bool = Field(True, alias="HALLUCINATION_SUPPRESSION")

    # ========== G5 危险操作三级分级 ==========
    # 级别：read(只读) / write(写) / destructive(破坏性)
    # dangerous_mode=deny 时，write/destructive 默认拦截；下列开关可分别放行（需 --dangerous 配合）
    danger_level_write_allow: bool = Field(False, alias="DANGER_LEVEL_WRITE_ALLOW")
    danger_level_destructive_allow: bool = Field(False, alias="DANGER_LEVEL_DESTRUCTIVE_ALLOW")

    # ========== H组 交付 ==========
    # 2026-10-03：`report_sarif` / `report_include_poc` / `crawl_js_sourcemap` /
    #   `extra_headers` 此前是**零消费的死配置**（用户设了以为生效、实际无效），
    #   现已全部接线：scan_runner（SARIF）、report_generator（PoC 产物）、
    #   modules/collectors.js（sourceMap 两处）、core/utils共享会话（自定义头）。
    #   四项声明默认值都与原硬编码行为一致，故接线**零行为变化**。
    report_sarif: bool = Field(True, alias="REPORT_SARIF")               # 输出 SARIF 文件
    report_include_poc: bool = Field(True, alias="REPORT_INCLUDE_POC")   # 高危必带可运行 PoC
    scan_diff: bool = Field(True, alias="SCAN_DIFF")                     # 两次扫描 diff/趋势
    scan_diff_baseline: str = Field("", alias="SCAN_DIFF_BASELINE")      # 基线报告 JSON 路径

    # ========== F组 覆盖增强 ==========
    graphql_max_depth: int = Field(8, alias="GRAPHQL_MAX_DEPTH")         # GraphQL 查询深度上限
    api_bola_test: bool = Field(True, alias="API_BOLA_TEST")             # BOLA/BOPLA 越权测试
    component_cve_check: bool = Field(True, alias="COMPONENT_CVE_CHECK") # 组件指纹→CVE 匹配

    # ========== D组 爬取增强 ==========
    crawl_render_spa: bool = Field(True, alias="CRAWL_RENDER_SPA")       # SPA/渲染爬取（D1 已落地）
    crawl_js_sourcemap: bool = Field(True, alias="CRAWL_JS_SOURCEMAP")   # JS sourceMap 分析
    crawl_authed: bool = Field(False, alias="CRAWL_AUTHED")              # 认证后爬取
    crawl_hash_routing: bool = Field(True, alias="CRAWL_HASH_ROUTING")   # SPA hash 路由爬取（D2）
    crawl_websocket: bool = Field(True, alias="CRAWL_WEBSOCKET")         # WebSocket 端点爬取（D2）
    # 见 docs/records/incidents/2026-09-27-hardcoded-caps-env-ized.md —— 原实现把 max_depth=2 / max_urls=80 硬编码在函数签名里（recon.crawl_same_origin）⇒ 对 SPA 大站（5 万+ 场景页）覆盖率极低、大量端点从未被发现。改为可配置并放大默认值，追求"尽量爬全"。
    crawl_max_depth: int = Field(4, alias="CRAWL_MAX_DEPTH")
    crawl_max_urls: int = Field(1500, alias="CRAWL_MAX_URLS")
    # 纯 HTTP 兜底爬虫（无 katana/rad 等外部工具时）
    crawl_fallback_max_depth: int = Field(3, alias="CRAWL_FALLBACK_MAX_DEPTH")
    crawl_fallback_max_urls: int = Field(300, alias="CRAWL_FALLBACK_MAX_URLS")
    crawl_fallback_subdomains: int = Field(50, alias="CRAWL_FALLBACK_SUBDOMAINS")
    # 见 docs/records/incidents/2026-09-27-hardcoded-caps-env-ized.md —— 原硬编码 请求[:300] / 响应 1500 字符，而 SPA 页面可达 24 万字符 ⇒ AI 只看到约千分之一的片段，"AI 看不出来"由此而来。
    ai_verify_request_chars: int = Field(1500, alias="AI_VERIFY_REQUEST_CHARS")
    ai_verify_response_chars: int = Field(4000, alias="AI_VERIFY_RESPONSE_CHARS")
    ai_verify_batch_request_chars: int = Field(800, alias="AI_VERIFY_BATCH_REQUEST_CHARS")
    ai_verify_batch_response_chars: int = Field(1500, alias="AI_VERIFY_BATCH_RESPONSE_CHARS")
    tci_adaptive_planning: bool = Field(True, alias="TCI_ADAPTIVE_PLANNING")  # TCI 自适应规划总开关（E3）
    business_flow_modeling: bool = Field(True, alias="BUSINESS_FLOW_MODELING")  # 业务流建模/竞争条件总开关（B）

    # ========== 轨道2: 报告可交付化 ==========
    # 2.1: curl 复现命令是否附带会话 Cookie（默认开启以保证可复现；报告外发时可关闭）
    report_include_cookie: bool = Field(True, alias="REPORT_INCLUDE_COOKIE")

    # ========== 其他 ==========
    alert_webhook: str = Field("", alias="ALERT_WEBHOOK")
    enable_metrics: bool = Field(True, alias="ENABLE_METRICS")
    metrics_port: int = Field(9090, alias="METRICS_PORT")
    # 指标端点绑定地址。默认回环：`prometheus_client.start_http_server` 的 addr
    # 默认是 0.0.0.0 且**无任何鉴权**（该库无鉴权能力），若跟着默认走就等于
    # 每次扫描对所有网卡开一个可读的 /metrics。要对外暴露须显式改 0.0.0.0
    # 并自行加反代/网络隔离（消费点 core_modules/metrics.py::start_metrics_server）。
    metrics_bind_addr: str = Field("127.0.0.1", alias="METRICS_BIND_ADDR")
    http2: bool = Field(True, alias="HTTP2")
    # ---- SP27 指令上下文（运行时注入，非 env；--instruction 解析结果，taskgen 消费）----
    instruction_context: object = None
    max_response_size_mb: int = Field(50, alias="MAX_RESPONSE_SIZE_MB")
    # ⚠️ cache_ttl 是**无消费点的死配置**（2026-10-03 复审）：真正被读的是
    #   cache_ttl_seconds（CACHE_TTL_SECONDS，见 core_modules/cache.py:24/43/76/211），
    #   两者默认值同为 7200 ⇒ 设 CACHE_TTL 无效，请设 CACHE_TTL_SECONDS。
    cache_ttl: int = Field(7200, alias="CACHE_TTL")
    cache_backend: str = Field("memory", alias="CACHE_BACKEND")
    # 空串=未配置：DAG 上下文降级内存（原默认 localhost 会让"按需启用"语义失效）；
    # CACHE_BACKEND=redis 时 redis_cache 自行兜底 localhost。
    redis_url: str = Field("", alias="REDIS_URL")
    # K.2 JS 沙箱单次执行超时(s)：原硬编码 10s 在高负载（全量测试/多任务并发）下
    # 会把 node 冷启动+执行挤爆 → B 路误降级 C。加宽默认并允许 env 覆盖。
    js_sandbox_timeout: float = Field(30.0, alias="JS_SANDBOX_TIMEOUT")
    port_scan_tool: str = Field("nmap", alias="PORT_SCAN_TOOL")
    port_scan_ports: str = Field(
        "80,443,8080,8443,3000,5000,7000,8000,9000,3306,5432,6379,9200,27017",
        alias="PORT_SCAN_PORTS"
    )
    port_scan_rate: int = Field(1000, alias="PORT_SCAN_RATE")

    # ========== 扫描覆盖 / 深度（默认最强：不截断） ==========
    # scan_profile: strong（默认，最大覆盖，不截断）/ safe（保守）/ aggressive（同 strong，危险操作需另行开启）
    scan_profile: str = Field("strong", alias="SCAN_PROFILE")
    # 以下上限 0 = 不限制（最强模式）；如需保守可设具体数字（safe 档）。
    max_url_params: int = Field(0, alias="MAX_URL_PARAMS")                 # 参数级引擎测试的总参数数
    max_idor_params: int = Field(0, alias="MAX_IDOR_PARAMS")               # IDOR 测试参数数
    # 2026-10-15（C2-3）：垂直越权探测的 admin 路径条数上限。
    #   病灶：`auth_privilege.py:627` 硬切 `admin_paths[:12]`、`auth_idor_engines.py:640`
    #   硬切 `[:15]`，而 `admin_paths` 共 24 条 ⇒ 垂直越权只覆盖一半且不可配。
    #   0 = 不限（与 max_url_params / max_idor_params 的既有语义一致）。
    #   消费点：`modules/vuln_scanner/auth_privilege.py` 与 `engines/auth_idor_engines.py`。
    max_admin_paths: int = Field(0, alias="MAX_ADMIN_PATHS")
    # ===== B 方案: 双会话差分业务逻辑 oracle（2026-09-08）=====
    # 总开关。关闭则 _scan_idor 回退旧行为（>= 2 角色才跑，无匿名兜底）。
    idor_dual_session: bool = Field(True, alias="IDOR_DUAL_SESSION")
    # 单身份时自动配对"匿名身份"（剥离 Cookie/Authorization）做差分；无真实第二账号也能验证无鉴权越权。
    idor_anon_pair: bool = Field(True, alias="IDOR_ANON_PAIR")
    # 第二账号 Cookie 文件（可选，覆盖匿名兜底）：{"target_domain": {"identity_a": {...}, "identity_b": {...}}}
    idor_role_cookies_file: str = Field("", alias="IDOR_ROLE_COOKIES_FILE")
    # victim ID 池规模（相邻/随机突变数量），直接喂给 IDOREngine._generate_id_mutations
    idor_victim_mutations: int = Field(6, alias="IDOR_VICTIM_MUTATIONS")
    # 多角色 IDOR（2026-09-17）：单次扫描最多对比多少"身份对"。
    # 身份对数随账号数**平方**增长（N 个账号 → C(N,2) 对），而每一对都会实打实发请求
    # （还会做 victim 突变），必须设上限，否则多账号场景既会打爆目标、也会烧光预算。
    # 0 = 不限（不推荐）。仅在 >2 个真实角色时才会真正触发截断。
    idor_max_identity_pairs: int = Field(6, alias="IDOR_MAX_IDENTITY_PAIRS")
    # 2026-10-15（C2-4）：**每个身份对**的探测配额（0 = 沿用旧的"所有对共享总数"语义）。
    #   病灶：`phases_taskgen.py` 里 `idor_max_probes=40` 是所有身份对**共享**的总数
    #   （原注释自陈），6 对 ⇒ 每对平均 6.7 次探测，真正的越权点可能在预算耗尽前
    #   都没被访问到。设为 >0 时，每对至少分到该数量的探测（仍受全局上限约束）。
    #   消费点：`ai/v100/phases/phases_taskgen.py` 的 IDOR 双会话产线。
    idor_probes_per_pair: int = Field(0, alias="IDOR_PROBES_PER_PAIR")
    # 公开资源/SPA 壳排除阈值：A/B 均为 200 且 body_sim>=阈值 且无私有标记 → 丢弃
    idor_shell_sim_threshold: float = Field(0.85, alias="IDOR_SHELL_SIM_THRESHOLD")
    # 本阶段探测预算（每个候选端点的最大请求对数量）
    idor_max_probes: int = Field(40, alias="IDOR_MAX_PROBES")

    # ===== 第二身份自动获取阶梯 L1-L5（2026-10-18）=====
    # 背景：19/19 个 cross_identity 候选全因"拿不到第二身份"而 missing_prerequisite，
    #   conversion_rate_candidate_to_confirmed=0%。本组开关给 core/biz_oracle/identity_matrix.py
    #   里的 _discover_second_identity 阶梯（L1 注册 / L2 受限字典登录 / L3 响应线索 /
    #   L4 会话复用 / L5 配置文档）授权与预算。**阶梯失败不改 fail-closed 语义**：
    #   拿不到可信第二身份仍然返回 None，由调用方如实记 missing_prerequisite。
    idor_ladder_enabled: bool = Field(True, alias="IDOR_LADDER_ENABLED")
    # 每级单独开关（关闭即整级跳过，便于在敏感目标上只允许 L1/L4 这类无副作用的级别）
    idor_ladder_register: bool = Field(True, alias="IDOR_LADDER_REGISTER")      # L1 自动注册
    idor_ladder_login: bool = Field(True, alias="IDOR_LADDER_LOGIN")            # L2 受限字典登录
    idor_ladder_hints: bool = Field(True, alias="IDOR_LADDER_HINTS")            # L3 响应/JS 线索
    idor_ladder_reuse: bool = Field(True, alias="IDOR_LADDER_REUSE")            # L4 既有会话 token 复用
    idor_ladder_docs: bool = Field(True, alias="IDOR_LADDER_DOCS")              # L5 .env/README/swagger
    # 阶梯总探测上限（所有级别共享一个计数器，0 = 不限）。
    idor_ladder_max_probes: int = Field(48, alias="IDOR_LADDER_MAX_PROBES")
    # 登录类尝试硬上限（任务书要求：单账号 <= 3 次、每分钟 <= 10 次；越限立即停手并记 blocked）。
    idor_ladder_max_login_tries: int = Field(3, alias="IDOR_LADDER_MAX_LOGIN_TRIES")
    idor_ladder_login_per_min: int = Field(10, alias="IDOR_LADDER_LOGIN_PER_MIN")
    # ===== 多步序列 / 并发竞态（2026-09-10）=====
    # ⚠️ 竞态探测会真实重复提交业务动作（重复下单/领券/扣减），存在业务副作用；
    #    默认关闭，仅在明确授权且接受副作用时开启。
    # 默认开启：已由"串行预检 + 只测可逆动作"兜底——有防重的正常系统在预检阶段即被判无竞态
    #    并完全不并发；只有疑似无防重时才并发，且只针对可逆动作（领券/加购/收藏，可撤销）。
    # ===== B2: L3 差分不变量引擎（2026-09-11）=====
    # 对动作语义端点跑绑定/金额/一次性/状态跳跃检查器（角色差分走 idor_dual_session 线）
    invariant_diff_enabled: bool = Field(True, alias="INVARIANT_DIFF_ENABLED")
    invariant_diff_max_probes: int = Field(30, alias="INVARIANT_DIFF_MAX_PROBES")

    # ===== B3: L3 剧本生成器（LLM 功能语义标注 + 差分剧本，2026-09-11）=====
    # 从首页/robots/JS 端点提取功能清单 → 领域模板生成结构化剧本 → 逐动作差分
    playbook_enabled: bool = Field(True, alias="PLAYBOOK_ENABLED")
    # 剧本生成上限（LLM 标注可能产生多个功能×端点，保守起见限额）
    playbook_max_playbooks: int = Field(10, alias="PLAYBOOK_MAX_PLAYBOOKS")
    # 单剧本执行预算（秒，所有动作差分合计）
    playbook_budget_s: int = Field(120, alias="PLAYBOOK_BUDGET_S")
    # ===== A1 符号执行复核（2026-09-11，对面落地）=====
    # B3 剧本 -> BusinessIR -> A1 确定性求解；候选默认不入报告（needs_verification）
    symbolic_enabled: bool = Field(True, alias="SYMBOLIC_ENABLED")
    # 候选自动入账开关（默认关：未经验证的推导绝不污染报告，验证层裁决后转真实）
    symbolic_auto_report: bool = Field(False, alias="SYMBOLIC_AUTO_REPORT")
    sequence_chain_enabled: bool = Field(True, alias="SEQUENCE_CHAIN_ENABLED")
    # 单个端点并发请求数（引擎内部再夹到 [2,20]）
    sequence_race_concurrency: int = Field(8, alias="SEQUENCE_RACE_CONCURRENCY")
    # 候选端点预算（写操作端点数）
    sequence_max_probes: int = Field(3, alias="SEQUENCE_MAX_PROBES")
    # 多步序列最大步数
    sequence_max_steps: int = Field(5, alias="SEQUENCE_MAX_STEPS")
    # 资金类端点（pay/transfer/withdraw/支付/转账/提现/退款…）默认排除——竞态成功即真实资金变动，
    # 仅在明确知情并接受资金损失风险时开启。
    sequence_allow_financial: bool = Field(False, alias="SEQUENCE_ALLOW_FINANCIAL")
    # 不可逆动作（order/pay/checkout/settle/buy/下单/支付/结算/购买…）默认排除。
    #    可逆动作（领券/加购/收藏/申请/兑换）即使命中也可撤销；不可逆动作命中即真实业务后果，
    #    仅在明确知情时开启（且资金类还需同时开 sequence_allow_financial）。
    sequence_allow_irreversible: bool = Field(False, alias="SEQUENCE_ALLOW_IRREVERSIBLE")
    # 端点白名单（逗号分隔的 URL 片段）。非空时**只**对这些端点做竞态探测——最安全的用法：
    # 先在靶场/预发确认端点语义，再定点跑，避免自动爬取误伤关键业务。
    sequence_endpoint_allowlist: str = Field("", alias="SEQUENCE_ENDPOINT_ALLOWLIST")
    # ===== 元orphic 不变量探针（2026-09-10）：跨业务通用的逻辑漏洞元规则 =====
    # 总开关。只读元规则（ID 越权候选）零副作用，随本开关默认开启。
    metamorphic_enabled: bool = Field(True, alias="METAMORPHIC_ENABLED")
    # 会改变业务状态的元规则（金额篡改会创建订单、重放会重复提交）需显式授权。
    metamorphic_allow_state_changing: bool = Field(False, alias="METAMORPHIC_ALLOW_STATE_CHANGING")
    # ===== 编排产线开关（2026-09-10）：把声明引擎与元orphic 探针接入 extras =====
    vulnspec_line_enabled: bool = Field(True, alias="VULNSPEC_LINE_ENABLED")
    vulnspec_max_endpoints: int = Field(10, alias="VULNSPEC_MAX_ENDPOINTS")
    metamorphic_line_enabled: bool = Field(True, alias="METAMORPHIC_LINE_ENABLED")
    metamorphic_max_endpoints: int = Field(10, alias="METAMORPHIC_MAX_ENDPOINTS")
    max_forms: int = Field(0, alias="MAX_FORMS")                           # 表单数
    max_js_endpoints: int = Field(0, alias="MAX_JS_ENDPOINTS")             # JS/API 端点数（含静态收割、迭代）
    max_api_endpoints: int = Field(0, alias="MAX_API_ENDPOINTS")           # API 端点任务数
    max_found_dirs: int = Field(0, alias="MAX_FOUND_DIRS")                 # 目录爆破结果
    max_nuclei_results: int = Field(0, alias="MAX_NUCLEI_RESULTS")         # 报告/简报保留的 nuclei 条数（0=全部）
    max_crawl_endpoints: int = Field(0, alias="MAX_CRAWL_ENDPOINTS")       # 爬虫端点喂给引擎的数量（替代原 CRAWL_ENDPOINT_CAP）
    # ---- D3.5 参数挖掘（SP14.1，A 线；探测/消费两侧各自独立开关）----
    # enable_param_mining：挖掘器本体开关（探测侧）；
    # scan_param_mining：挖掘结果入任务生成（消费侧总开关，可与探测侧独立控制）。
    # 见 docs/records/incidents/2026-09-30-settings-comment-vs-default.md —— 上方原写「默认关控成本」，但两个 Field 默认值**都是 True** ⇒ 默认开启。本环境实测：.env 设了 `SCAN_PARAM_MINING=false` ⇒ 消费侧实际关闭；`ENABLE_PARAM_MINING` 未被覆盖 ⇒ 探测侧实际开启（两侧开关确实可独立生效）。
    scan_param_mining: bool = Field(True, alias="SCAN_PARAM_MINING")
    enable_param_mining: bool = Field(True, alias="ENABLE_PARAM_MINING")
    # ---- D4.2 采集→任务实时生成（SP15.3/SP15.5，A 线；默认开，含预算软截止保护）----
    live_intake_enabled: bool = Field(True, alias="LIVE_INTAKE_ENABLED")
    live_intake_min_score: int = Field(8, alias="LIVE_INTAKE_MIN_SCORE")   # >=8 仅带参注入面放行
    live_intake_priority: int = Field(8, alias="LIVE_INTAKE_PRIORITY")
    # ---- SP16.1 RL 决策层：上下文多臂老虎机（A 线；默认开，飞轮反馈 feed 目录为空时不落盘）----
    rl_bandit_enabled: bool = Field(True, alias="RL_BANDIT_ENABLED")
    rl_bandit_influence: int = Field(2, alias="RL_BANDIT_INFLUENCE")            # 浮/降权幅度上限（试验超参）
    rl_bandit_feed_dir: str = Field("", alias="RL_BANDIT_FEED_DIR")             # 空=不落盘；JSONL 反馈飞轮目录
    # ---- SP16.2 TLS 指纹伪装（A 线；curl_cffi 可选后端，默认开，缺库自动降级 aiohttp）----
    http_impersonate: bool = Field(True, alias="HTTP_IMPERSONATE")
    http_impersonate_browser: str = Field("chrome", alias="HTTP_IMPERSONATE_BROWSER")
    # ---- SP17.3 TLS 指纹链（A 线；基于 SP16.2，把"单指纹"升级为"指纹链"；池默认非空+轮换默认开，仅 http2 编排位保持关闭）----
    # 可用的指纹轮换池（兼容 JSON 数组与逗号串，见 parse_list；默认值即出厂默认）
    http_impersonate_pool: Annotated[List[str], NoDecode] = Field(
        default_factory=lambda: ["chrome", "firefox", "safari"],
        alias="HTTP_IMPERSONATE_POOL",
    )
    # 轮换开关：开着时请求按池 round-robin 轮换，命中（连续成功 N 次）保持当前指纹
    http_impersonate_rotate: bool = Field(True, alias="HTTP_IMPERSONATE_ROTATE")
    # ---- SP16.3 调用链上下文（A 线；enrich_findings 入口可达性证据增强）----
    scan_callgraph: bool = Field(True, alias="SCAN_CALLGRAPH")
    # ---- SH17.1 阶段预算：per-phase wall-clock 上限（带默认值启用；单阶段超时只中断本阶段跳过继续）----
    phase_timeout_recon_s: int = Field(900, alias="PHASE_TIMEOUT_RECON_S")  # 2026-09-21: 240→900
    # 见 docs/records/incidents/2026-09-20-deep-recon-budget-truncation.md —— 深度侦察内部墙钟预算（原硬编码 600s），超时会丢弃未完成步骤（nuclei/JS/端口/目录…）⇒ 实测一轮 API 端点 0、目录 0、只剩首页素材，整轮无有效结果。生产公网建议 ≥900，且配合 NUCLEI_RUN_TIMEOUT ≤ 其一半。
    deep_recon_timeout_s: int = Field(600, alias="DEEP_RECON_TIMEOUT_S")
    # 深度侦察里 **nuclei 那一步的独立限时**（秒，2026-09-21）。为什么单独限：
    # 实测（两轮真扫）nuclei 在深度侦察里拿满 600s 仍输出 0B —— `NUCLEI_RATE_LIMIT=2`
    # 配 2.7 万模板，600s 只能发 ~1200 个请求（覆盖率约 4%），物理上扫不完。
    # 现在 severity 收窄 critical,high + 本值限时，省下的时间让给端点素材采集
    # （端点数量才是检出率瓶颈：本轮只有 2 个唯一端点）。
    # 2026-09-25 实测：240s 对 13,742 模板连**元数据加载**都不够，本步直接超时 0B ⇒ 上调 600。
    # 600 是安全的：phases_recon 里 _nuc_to = min(NUCLEI_RUN_TIMEOUT, 剩余预算×0.5, 本值)，
    # "剩余×0.5" 已保证同组 JS/FFUF 步骤留 ≥90s ⇒ 本值只是天花板，实际由剩余预算钳制。
    deep_recon_nuclei_timeout_s: int = Field(600, alias="DEEP_RECON_NUCLEI_TIMEOUT_S")
    # 见 docs/records/incidents/2026-09-21-baseline-ttl-stale.md —— `_normal_responses` 原为"一次缓存整个扫描周期" ⇒ 早期限流/WAF 页被永久复用，之后所有 diff 类引擎都在跟错基线比、批量产误报（实测真基线 3496B 且逐字节稳定，引擎却报 diff 0.9857）。超过本 TTL 即重新拉取。
    normal_baseline_ttl_s: int = Field(300, alias="NORMAL_BASELINE_TTL_S")
    # 2026-10-20（D2）：**坏基线负缓存**的存活期。原来「基线不可用（非 200 / 空正文）」只打一条
    # ⚠️ 然后什么都不写 ⇒ 下一轮同 target 判定仍是"没有基线"⇒ 又重拉一次；R12 standard 实测同一
    # target http://127.0.0.1:8090/lfi 打出 366 次「⚠️ 基线不可用（status=404…）」，每次都真的
    # 发了一个请求。本项让"这个 target 刚给过非 200"这个结论短暂有效（只存时间戳，不存响应体，
    # 因为 engines/base.py::has_response_diff 没有非 200 分支，存正文会凭空造出 length_diff 误报）。
    normal_baseline_unusable_ttl_s: int = Field(120, alias="NORMAL_BASELINE_UNUSABLE_TTL_S")
    # 见 docs/records/incidents/2026-10-20-stream-verify-recheck-loop.md —— Fix-3a 让「AI 未表态/降级」的 finding 不写 `_stream_touched_keys`（本意：别让它永远不再被重验）。但 LLM 长时间不可用时 `_ai_degraded` **恒**为真（无回显证据），touched 永不回写 ⇒ 同一批 finding 被下一轮 flush 反复捞出重验：2026-10-20 R12 standard 实测 verify 空转 36 分钟，95 个增量批次里 #93/#94/#95 连续三批都是同样 64 条（间隔 10s），去重后仅 5 个唯一 finding 却被验证 817 次，同期 LLM 连续失败 781 次。本项给「重验」加**硬上界**：同一去重 key 重验达到本次次数仍未确证即强制写回 touched 并打 WARNING（明说放弃哪些 key、重验几次），不再静默空转。
    stream_verify_max_recheck: int = Field(3, alias="STREAM_VERIFY_MAX_RECHECK")
    # 见 docs/records/incidents/2026-09-21-engine-task-timeout-hardcoded.md —— 原**硬编码 240s**：实测被限流时 13 个任务各卡满 240s，队列积压到 109 个直接跑不完。收紧到 90s 先保"整轮跑完"，需要更久可设 ENGINE_TASK_TIMEOUT_S。
    engine_task_timeout_s: int = Field(90, alias="ENGINE_TASK_TIMEOUT_S")
    # 见 docs/records/incidents/2026-09-21-engine-task-timeout-hardcoded.md —— 完整性优先模式下实际值＝min(本值, 剩余预算÷剩余任务×3)：队列长时收敛保跑完、队列短时放宽保做透（用户"不想再扫不完整"）。
    engine_task_timeout_max_s: int = Field(240, alias="ENGINE_TASK_TIMEOUT_MAX_S")
    # 2026-10-06：依赖扫描超时，此前**硬编码 120s**（DependencyScanner.__init__）。
    # 实测 pip-audit 对 43 个已知漏洞的查询**超过 120s** ⇒ 触发 TimeoutError
    # ⇒ 被吞成 `return []` ⇒ 报告上「依赖 CVE: 0」与"扫过没发现"无法区分。
    # 与上面 ENGINE_TASK_TIMEOUT_S 同型（硬编码超时 ⇒ 静默截断结果）。
    dependency_scan_timeout_s: int = Field(300, alias="DEPENDENCY_SCAN_TIMEOUT_S")
    # **完整性优先**总开关（2026-09-21）：开启后 ①scan 阶段预算按"全局剩余时间"兜底，
    # 不再被启动时的 pending 采样低估；②探测类阶段（extras/verify/agent_coordinator…）
    # 至少给 PHASE_TIMEOUT_MIN_S；③单任务超时自适应。目标：**一次跑完整个队列**。
    scan_completeness_mode: bool = Field(True, alias="SCAN_COMPLETENESS_MODE")
    phase_timeout_min_s: int = Field(900, alias="PHASE_TIMEOUT_MIN_S")
    # attack 预算放宽时给**后续阶段**预留的时间（秒）。完整性模式下 attack 上限 =
    # 「全局剩余(max_scan_time − 已耗时) − 本值」：verify/extras/agent_coordinator/report
    # 各有 900s 地板 ⇒ 默认 3600 刚好留满。attack 队列 drain 会自行退出，故上限放宽零成本。
    attack_budget_reserve_s: int = Field(3600, alias="ATTACK_BUDGET_RESERVE_S")
    # ===== 过程文件**无损合并**（2026-09-21 第三版，用户："我要完整的过程，只是把这些文件合并就行了"）=====
    # 语义：**不删内容**，同类多个小文件合并成单归档（logs→all.log，metrics→all.jsonl…），
    #       PoC/报告/DB/ir 等按文件名读回的目录打成 archive.zip。历史每轮固定新增
    #       3 报告 + N PoC + 1 metrics + 1 http_archive + 2 日志 ⇒ 十几轮就几十个文件。
    runtime_junk_max_age_h: int = Field(2, alias="RUNTIME_JUNK_MAX_AGE_H")   # 根目录杂项/临时件几小时后归档
    runtime_keep_persistence: int = Field(3, alias="RUNTIME_KEEP_PERSISTENCE")  # persistence 冷文件保留个数
    runtime_keep_cookies: int = Field(4, alias="RUNTIME_KEEP_COOKIES")      # cookies 冷 jar 保留个数
    # **活文件保护窗口**：mtime 在新窗口内的文件一律不动 —— 运行中的轮次正在读写
    # 当前轮 checkpoint DB / cookie jar / ffuf 缓存等运行时产物，误删会打断扫描。
    runtime_live_grace_s: int = Field(3600, alias="RUNTIME_LIVE_GRACE_S")
    # 目标 429 自适应档位（2026-09-21，AIMD）：乘性降（减半）+ 加性回升。
    # 地板默认 1.0：实测地面 0.5 QPS 会让一轮的请求量（~600-1200）在 attack 预算内跑不完；
    # 而真凶其实是**固定探针值 `vulnclaw_p0` 触发的 WAF 规则**（已改为随机值），降速只是兜底。
    target_429_qps_floor: float = Field(1.0, alias="TARGET_429_QPS_FLOOR")
    target_429_recover_s: int = Field(60, alias="TARGET_429_RECOVER_S")      # 无 429 多久后开始回升
    target_429_recover_step: float = Field(0.25, alias="TARGET_429_RECOVER_STEP")  # 每次回升比例
    # recon 阶段预算**地板**（秒）。原为 orchestrator._recompute_phase_budget 内硬编码 480：
    # 单目标即用该值，多目标按 240×N 放大（封顶 1920s），不低于本值。
    # 2026-09-19 改为可配：公网生产目标实测**必然被截断**——recon 内层含 nuclei(默认 240s) +
    # 静态收割 wait_for(300s) + 子域/OSINT(100s+) + katana 多波，任一组合即超 480s，
    # 5 站实测 3 站命中 `⏱️ [SH17.1] 阶段超时: recon`（侦察被砍 ⇒ 后续阶段少料）。
    # 生产公网建议 ≥900；本地靶场可维持 480。
    # 见 docs/records/incidents/2026-09-30-settings-comment-vs-default.md —— 此处原写 ".env: RECON_BUDGET_FLOOR_S=900" 已过期（.env 实际是 1500，值更严、无风险），故删掉过期引用值。Field 默认值仍是 480（本地靶场口径）。
    recon_budget_floor_s: int = Field(480, alias="RECON_BUDGET_FLOOR_S")
    phase_timeout_taskgen_s: int = Field(300, alias="PHASE_TIMEOUT_TASKGEN_S")  # 2026-09-21: 60→300
    # 引擎任务并发（= attack 阶段的 worker 数）。
    # 见 docs/records/incidents/2026-09-16-settings-ghost-fields.md —— 代码里已有两处引用它
    # （phases_executor.py::_execute_with_limiting、target_capacity_probe.py::compute_adaptive_budget），
    # 均为 `getattr(settings, "orchestrator_max_concurrent", 10)`，但本文件**从未定义该字段**
    # ⇒ 实际永远落到硬编码兜底 10，用户无法通过环境变量调整。现补为正式字段。
    #   实际生效的优先级链（phases_executor.py:268）：
    #     --concurrency 显式指定 > --adaptive 探测推荐 > 容量探测 get_safe_concurrency() > 本默认值
    orchestrator_max_concurrent: int = Field(10, alias="ORCHESTRATOR_MAX_CONCURRENT")
    phase_timeout_scan_s: int = Field(600, alias="PHASE_TIMEOUT_SCAN_S")
    phase_timeout_chain_router_s: int = Field(900, alias="PHASE_TIMEOUT_CHAIN_ROUTER_S")
    phase_timeout_react_deep_dive_s: int = Field(180, alias="PHASE_TIMEOUT_REACT_DEEP_DIVE_S")
    # ---- attack 阶段内部预算（P0 预算口径统一：原 getattr 兜底 130s 硬编码收口为正式字段）----
    # attack_node_budget 必须小于 phase_timeout_scan_s（外层 wait_for 兜底），
    # 默认 500s：给 10 worker×多任务留足执行窗口，同时保留 100s 余量给宽限/收尾。
    attack_node_budget: float = Field(500.0, alias="ATTACK_NODE_BUDGET")
    # 超时工作量自适应：无容量探测时的单任务经验耗时(秒，含引擎执行+AI验证)，有探测RT时按真实RT缩放
    attack_per_task_s: float = Field(4.0, alias="ATTACK_PER_TASK_S")
    # SP21.2 动态补测任务（param_mining / live:*）宽限窗口（原 getattr 兜底 45s 收口为正式字段）
    attack_dynamic_grace_s: float = Field(120.0, alias="ATTACK_DYNAMIC_GRACE_S")  # 2026-09-21: 45→120
    phase_timeout_agent_coordinator_s: int = Field(900, alias="PHASE_TIMEOUT_AGENT_COORDINATOR_S")  # 120→900
    phase_timeout_extras_s: int = Field(900, alias="PHASE_TIMEOUT_EXTRAS_S")
    phase_timeout_verify_s: int = Field(900, alias="PHASE_TIMEOUT_VERIFY_S")
    phase_timeout_report_s: int = Field(900, alias="PHASE_TIMEOUT_REPORT_S")
    # 2026-10-04：**未接线**（勿以为配了生效）。阶段预算在
    # `orchestrator.py:270` 用 `getattr(settings, f"phase_timeout_{name}_s")` 动态读取，
    # 遍历的是 `orchestrator._STAGES = [recon, taskgen, scan, chain_router,
    # react_deep_dive, agent_coordinator, extras, verify, report]` —— **不含 fallback**，
    # 故本项无任何消费点（全仓精确引用 0）。`orchestrator.py:1868` 的 `_per` 权重表里
    # 虽有 `"fallback": 1.0`，但那条路径同样以 `_STAGES` 为准。
    # 要启用需先把 fallback 纳入阶段预算表，属行为变更 ⇒ 待决策，勿擅自接线。
    phase_timeout_fallback_s: int = Field(180, alias="PHASE_TIMEOUT_FALLBACK_S")

    # ---- B4 资产面枚举端（道3，2026-09-11）----
    # 总开关与预算：默认 90s 总硬超时（各面并发+独立限流+超时降级，绝不影响主流程）
    asset_surface_enabled: bool = Field(True, alias="ASSET_SURFACE_ENABLED")
    asset_surface_budget_s: int = Field(90, alias="ASSET_SURFACE_BUDGET_S")
    # 公开仓库线索开关（受 osint_disable 总闸约束；无 GitHub token 时按公共 API 限流静默降级）
    asset_surface_repos: bool = Field(True, alias="ASSET_SURFACE_REPOS")
    # 可选的 GitHub Token（授予仓库搜索一定配额；空=匿名公共搜索）
    github_token: str = Field("", alias="GITHUB_TOKEN")

    max_param_mining: int = Field(0, alias="MAX_PARAM_MINING")                   # 参数挖掘条目喂给引擎的上限（0=不限制）
    max_crawl_seed_urls: int = Field(0, alias="MAX_CRAWL_SEED_URLS")       # 迭代爬虫种子 URL
    max_crawl_batch: int = Field(0, alias="MAX_CRAWL_BATCH")               # 每轮爬虫批处理 URL
    max_crawl_rounds: int = Field(8, alias="MAX_CRAWL_ROUNDS")             # 迭代爬虫轮数（原固定 3）
    max_crawl_concurrency: int = Field(16, alias="MAX_CRAWL_CONCURRENCY")  # 爬虫并发数（同源爬虫+迭代探索器共用，默认16）
    max_iterative_urls: int = Field(0, alias="MAX_ITERATIVE_URLS")         # 迭代发现 URL 上限
    max_js_files: int = Field(0, alias="MAX_JS_FILES")                     # 深度分析的 JS 文件数
    max_intranet_addrs: int = Field(0, alias="MAX_INTRANET_ADDRS")         # SSRF 内网探测地址数
    max_upload_urls: int = Field(0, alias="MAX_UPLOAD_URLS")               # 上传产物验证 URL 数
    max_url_pool: int = Field(0, alias="MAX_URL_POOL")                     # 深挖线索 URL 池
    max_engines_per_param: int = Field(0, alias="MAX_ENGINES_PER_PARAM")   # 单参数选用的引擎数
    max_total_tasks: int = Field(300, alias="MAX_TOTAL_TASKS")              # 任务生成总上限（控制膨胀：关增量后端点级bundle爆炸；0=不限制）
    # 覆盖兜底：为参数循环未覆盖到的引擎补任务，避免尾部引擎长期 never_ran（8766 实测 67/81）。
    # 2026-10-21：默认 20 → 40。实测 1 轮流产 85~114 个任务、攻击预算只够 ~27 次 pick，
    # 而兜底任务原先排全队尾 ⇒ 21 个引擎 ran=0。按 sorted() 字典序裁剪时，恰好把
    # p-w 段的 9 个引擎（password_reset/phishing_domain/request_smuggling/sequence_chain/
    # solr_exposure/stored_tracker/subdomain_takeover/tls_security/weak_credential）整段丢掉，
    # 它们只剩目标级 priority=6 这一条被预算挤掉的路径。候选池约 29 个 ⇒ 40 实际等于不裁剪；
    # 想保守可设 0（不限，等于全补齐）或显式调小。safe 档仍单独收紧为 8（见 _apply_profile）。
    coverage_fallback_max: int = Field(40, alias="COVERAGE_FALLBACK_MAX")     # 最多补多少引擎（0=不限）
    coverage_fallback_chunk: int = Field(4, alias="COVERAGE_FALLBACK_CHUNK")  # 每个兜底 bundle 的引擎数
    # 2026-10-21 R20：端点级（source='crawl'）engine_bundle 的引擎数上限，默认 6。
    # 背景：max_engines_per_param=0 的语义是"不限"，而 cap(seq,limit) 对 limit<=0 也不限
    # ⇒ 端点级 bundle 实际装了全部 59 个引擎。executor 侧 bundle 墙钟已封顶 240s
    # （phases_executor.py:1215-1220）+ 并发 4 个一批 ⇒ 只跑得完前 8-12 个，
    # 排在 20-25 位的 ldap / struts2_ognl 从未启动（R19 实证 /ldap 零条引擎执行日志）。
    # 取 6 而非 3：tests/test_engine_allowlist_empty_guard.py:171-180 只约束**参数级**
    # bundle（>=3 且含 xss/sqli）；端点级 6 个可覆盖 hint 专项 + top3 + 1 轮换 + 1 余量。
    # 0=沿用 max_engines_per_param 的旧口径（不限）。safe 档在 _apply_profile 收紧为 4。
    crawl_bundle_max_engines: int = Field(6, alias="CRAWL_BUNDLE_MAX_ENGINES")    # 端点级 bundle 引擎数上限（0=沿用 max_engines_per_param）
    queue_dedup_enable: int = Field(1, alias="QUEUE_DEDUP_ENABLE")            # 入队去重：同 (target,param,engine) 已在队/待执行则不再入队（1=开，0=关）
    # 2026-09-22：运行时归档**轮转上限**（根治"扫一次涨几十 GB"）。compact_runtime_artifacts
    # 会把每轮的 metrics/http_archive jsonl **无上限追加**进 all.jsonl（目标 429/失败响应全归档，
    # 每轮数万条 × 单条上限 32KB ⇒ GB 级），且各种 *_archive.zip 只增不减 ⇒ 用户实测清过 70GB。
    # 超过上限即打包成 <name>.<时间戳>.zip 续写，并只保留最近 RUNTIME_ROLL_KEEP 个轮转包。
    runtime_roll_max_mb: int = Field(256, alias="RUNTIME_ROLL_MAX_MB")        # 归档单文件上限(MB)，0=不轮转
    runtime_roll_keep: int = Field(2, alias="RUNTIME_ROLL_KEEP")              # 轮转包保留个数
    # 2026-09-22：**同内容端点折叠**（根治"对同一份内容重复检测"）——爬虫/端点池只有 URL
    # 级去重，同内容（body sha256 相同）的不同 URL 会各自生成任务、各自进 nuclei 目标
    # （实测 11 目标 × 13786 模板匹配 = 同一内容重复跑 11 遍）。保守规则：只归并
    # sha256 完全一致的，代表端点仍跑全量，非代表端点降级到"与 body 无关"的检查。
    content_fold_enable: int = Field(1, alias="CONTENT_FOLD_ENABLE")           # 1=开，0=关（旧行为）
    content_fold_probe_max: int = Field(48, alias="CONTENT_FOLD_PROBE_MAX")    # 单轮最多探测多少个 URL 取指纹
    nuclei_content_fold_probe: int = Field(16, alias="NUCLEI_CONTENT_FOLD_PROBE")  # nuclei 目标折叠探测上限
    negative_endpoints: str = Field("", alias="NEGATIVE_ENDPOINTS")          # 已知负样本端点（逗号分隔，如 /safe）；命中则落库前判误报丢弃
    max_test_params_per_endpoint: int = Field(0, alias="MAX_TEST_PARAMS_PER_ENDPOINT")  # 单端点测试参数数
    max_subdomains: int = Field(0, alias="MAX_SUBDOMAINS")                  # 子域收集上限（0=不限制）
    # 子域资产级任务（2026-09-07）：让 recon 发现的子域进入引擎任务池，弥合大站"子域零消费"漏洞
    enable_subdomain_taskgen: bool = Field(True, alias="ENABLE_SUBDOMAIN_TASKGEN")
    max_subdomain_targets: int = Field(50, alias="MAX_SUBDOMAIN_TARGETS")   # 2026-09-21：10→50（每轮最多测多少子域；0=不限制）
    # ========== 能力总开关（2026-09-23）：固定 scope / 纯 Web 黑盒场景可关闭，砍重复流量与无效任务 ==========
    # 默认 True = 保持既有行为完全不变（灰度开关）；关闭只跳过对应阶段，不影响其它链路。
    enable_subdomain_enum: bool = Field(True, alias="ENABLE_SUBDOMAIN_ENUM")  # 子域枚举（subfinder+DNS爆破+crt.sh+OTX+Urlscan）
    enable_port_scan: bool = Field(True, alias="ENABLE_PORT_SCAN")            # 端口扫描（rustscan/nmap/内置 socket）
    enable_sast: bool = Field(True, alias="ENABLE_SAST")                      # 源码审计（semgrep/codeql 适配器）
    # ---- AntiScan 反制判定阈值（2026-09-07 配置化；默认值=原硬编码值，行为不变）----
    anti_scan_uuid_threshold: int = Field(15, alias="ANTI_SCAN_UUID_THRESHOLD")              # 蜜罐：动态UUID数量阈值
    anti_scan_honeypot_min_text: int = Field(8000, alias="ANTI_SCAN_HONEYPOT_MIN_TEXT")      # 蜜罐：配合UUID的正文长度阈值
    anti_scan_placeholder_threshold: int = Field(10, alias="ANTI_SCAN_PLACEHOLDER_THRESHOLD")  # 蜜罐：随机占位符数量阈值
    anti_scan_fake404_min_text: int = Field(5000, alias="ANTI_SCAN_FAKE404_MIN_TEXT")        # 假404：正文长度阈值
    anti_scan_rate_limit_keywords: Annotated[List[str], NoDecode] = Field(
        default_factory=lambda: ["rate limit", "too many requests", "429", "slow down", "try again later"],
        alias="ANTI_SCAN_RATE_LIMIT_KEYWORDS",
    )  # 限流：响应体命中词（基线量级过滤在 AntiScanDetector.is_rate_limited 内实现）
    anti_scan_blocked_keywords: Annotated[List[str], NoDecode] = Field(
        default_factory=lambda: ["blocked", "banned", "blacklisted", "denied", "forbidden", "unauthorized"],
        alias="ANTI_SCAN_BLOCKED_KEYWORDS",
    )  # 封禁：响应体命中词
    anti_scan_backoff_base: float = Field(3.0, alias="ANTI_SCAN_BACKOFF_BASE")                # 退避：wait=min(base*2^retry, max)
    anti_scan_backoff_max: float = Field(30.0, alias="ANTI_SCAN_BACKOFF_MAX")
    anti_scan_honeypot_consecutive: int = Field(3, alias="ANTI_SCAN_HONEYPOT_CONSECUTIVE")      # 蜜罐消极区：同主机连续 N 条蜜罐/假404 后放弃其请求（大站防拖死）
    # 2026-10-05 补声明：engines/auxiliary_engines.py:79/144/183 一直经 _afn()/_resolve_anti()
    #   读本项，但本文件从未声明 ⇒ extra="ignore" 下 ANTI_SCAN_HONEYPOT_BIG_PAGE 配了也不生效，
    #   三个读取点恒取兜底值 512000。默认值与兜底值一致 ⇒ 声明后行为零变化，仅旋钮变为可配。
    anti_scan_honeypot_big_page: int = Field(512000, alias="ANTI_SCAN_HONEYPOT_BIG_PAGE")      # 蜜罐：正文 >= 本值视为完整 SPA 外壳（大页），跳过后续正文类判定
    # ---- 目标反检测基线（2026-09-07 自动校准蜜罐/假404 阈值；Audible 类 SPA 大站免误判）----
    enable_anti_scan_baseline: bool = Field(True, alias="ENABLE_ANTI_SCAN_BASELINE")
    anti_scan_baseline_samples: int = Field(6, alias="ANTI_SCAN_BASELINE_SAMPLES")        # 采样页面数（含随机路径）
    anti_scan_baseline_factor: float = Field(1.5, alias="ANTI_SCAN_BASELINE_FACTOR")      # 阈值 = 峰值 x 系数（宁钝勿误）


    # Nuclei 扫描参数（原硬编码）改为可调
    # 见 docs/records/incidents/2026-10-31-nuclei-rate-limit-starves-scan.md ——
    # `-rl 5` 与「每端点约 1 万次请求」在物理上不可兼容：单端点 critical,high
    # 命中 4252 个模板 ⇒ 10205 次请求；实测 RPS 恒在 6~7（被 `-rl` 卡死），
    # 走完全量需 ~25 分钟 > 任何超时上限 ⇒ 204 条 "Timeout after 120s" 的真因
    # 不是模板加载慢、也不是网速，是**限流值把扫描饿死**。
    # 150 = nuclei 上游默认值（projectdiscovery 官方默认 -rl 150）。
    nuclei_rate_limit: int = Field(150, alias="NUCLEI_RATE_LIMIT")                     # -rl
    # 实测（同一端点、-severity critical,high、-rl 150）：并发 25 ⇒ RPS 38（288s）；
    # 并发 50 ⇒ RPS 47（218s）；并发 150 + -rl 300 ⇒ RPS 95（109s）。
    # ⇒ 除限流外，**并发才是第二道瓶颈**；原代码从不传 `-c`，只能吃 nuclei 默认 25。
    nuclei_concurrency: int = Field(100, alias="NUCLEI_CONCURRENCY")                   # -c
    # 2026-10-31：nuclei 模板库按协议子目录分挂，原来**8 个全挂**。对 http(s) 目标
    # 无关协议的模板会空转到超时，把整轮 RPS 从 206 压到 26（实测，端点不变）。
    # 现按目标 scheme 自动选（http 恒选；https 加 ssl；裸主机名加 dns/network）；
    # 需要 file/cloud/headless/javascript 等特殊协议时用本项显式追加（逗号分隔）。
    # 见 docs/records/incidents/2026-10-31-nuclei-protocol-dirs-collapse-rps.md。
    nuclei_extra_protocol_dirs: str = Field("", alias="NUCLEI_EXTRA_PROTOCOL_DIRS")
    # 见 docs/records/incidents/2026-11-01-nuclei-cves-subdir-dominates-runtime.md ——
    # `http/cves` 一个子目录独占 4320 条模板，是整轮耗时的全部来源。同一端点
    # （-severity critical,high / -nmhe / -rl 150 / -c 100 / percent=100）实测：
    #   http 全 17 子目录（含 cves）        ⇒ 398.7s（平台路径实测，超 120s cap 三倍）
    #   http/cves 单独（critical,high）     ⇒ 362.9s / 6726 请求
    #   http/cves 单独（critical）          ⇒  33.4s / 3218 请求
    #   http 其余 16 子目录（critical,high）⇒  17.7s / 3532 请求
    # ⇒ 默认把 cves 从同步路径移出（保留全部非 CVE 的 critical+high），
    # CVE 走 `-id` 定向复扫（recon 已知组件/版本时精确命中，见 template_ids 通道）；
    # 需要裸扫全量 CVE 模板时置 True，并自行放宽 NUCLEI_COMMUNITY_TIMEOUT_CAP。
    nuclei_include_cve_templates: bool = Field(
        False, alias="NUCLEI_INCLUDE_CVE_TEMPLATES"
    )
    # 见 docs/records/incidents/2026-11-01-nuclei-max-host-error-aborts-scan.md ——
    # nuclei 默认 `-mhe 30`：同一主机累计 30 个请求错误后**整台主机被跳过**，
    # 进程仍以 exit 0 正常退出、`-o` 为空 ⇒ 平台把它当成"扫完无发现"，实际只跑了
    # 4%~5% 的模板。实测同一端点（critical,high / 4252 模板 / 10205 请求）：
    #   默认 -mhe 30 ⇒ 3.1s，percent=4，requests=440（静默丢 95% 覆盖）
    #   -mhe 5000    ⇒ 3.1s，percent=4（阈值抬到 5000 也不够，靶场错误就上万）
    #   -nmhe        ⇒ 51.4s，percent=100，requests=10250，RPS 208
    # 故默认强制 -nmhe；确需 nuclei 自带主机熔断时置 False。
    nuclei_disable_max_host_error: bool = Field(True, alias="NUCLEI_DISABLE_MAX_HOST_ERROR")
    nuclei_retries: int = Field(1, alias="NUCLEI_RETRIES")                             # -retries
    nuclei_per_host_timeout: int = Field(120, alias="NUCLEI_PER_HOST_TIMEOUT")         # -timeout
    # 2026-09-19 新增：多目标批量扫描。nuclei 每次启动都要加载 2.7 万模板的元数据（Windows 上
    # 数十秒），逐目标起进程会把这份**固定开销重复付 N 次**；开启后社区线把多个端点合并成
    # 一次 `-l targets.txt` 调用（nuclei 内部并发），启动开销只付一次。默认 False=零行为变更。
    nuclei_batch_targets: bool = Field(False, alias="NUCLEI_BATCH_TARGETS")

    # FFUF 目录爆破参数（2026-09-19：外部工具并入统一限流治理）
    # 背景：run_ffuf_async 的调用方此前硬编码 `-c 20`，完全绕过平台 RPS/并发约束——
    # 对生产授权目标是唯一可能被厂商判定为「大流量/暴力破解」的动作（也只有它不受 E5 之外的限流管）。
    ffuf_concurrency: int = Field(10, alias="FFUF_CONCURRENCY")   # -c 硬上限（调用方传值再取 min）
    ffuf_rate: int = Field(0, alias="FFUF_RATE")                  # -rate；0 = 继承全局 RPS
    ffuf_cache_ttl_s: int = Field(600, alias="FFUF_CACHE_TTL_S") # ffuf 结果缓存 TTL（2026-10-19：原硬编码 86400 钉死旧结果；先降 3600 再降 600——目录爆破 563 条 @2rps≈280s，24h 内换字典/换目标必拿旧结果，600s 覆盖单轮扫描窗口又不至于每步全跑）
    ffuf_cache_key_include_params: bool = Field(True, alias="FFUF_CACHE_KEY_INCLUDE_PARAMS") # True: 缓存 key 含 concurrency/rate/扩展名/target-aware 补充路径；False: 仅 target+字典内容哈希（兼容旧 key 生成口径）

    @model_validator(mode="after")
    def _apply_profile(self):
        # ⚠️ 2026-10-07：本函数属于 **SCAN_PROFILE 轴（strong/safe/aggressive）**，
        # 与 CLI `--profile` 预算档（fast/standard/deep/low-noise/oob/api/budget，
        # 见 core/scan_profiles.py::PROFILES）**是两条同名不同物的轴**。
        # ⇒ **`--profile safe` 不存在**（曾两次让人绕路）：本处的 "safe" 只能通过 env
        #    `SCAN_PROFILE=safe` 达成。同名导致长期混淆，引用档位时务必先确认是哪条轴。
        # scan_profile=safe 时套用保守上限；strong/aggressive 保持默认（0=不限制=最强）
        if self.scan_profile == "safe":
            self.max_url_params = 30
            self.max_idor_params = 10
            self.max_forms = 30
            self.max_js_endpoints = 100
            self.max_api_endpoints = 100
            self.max_found_dirs = 50
            self.max_nuclei_results = 50
            self.max_crawl_endpoints = 60
            self.max_param_mining = 40
            self.max_crawl_seed_urls = 15
            self.max_crawl_batch = 30
            self.max_crawl_rounds = 3
            self.max_crawl_concurrency = 16
            self.max_iterative_urls = 100
            self.max_js_files = 5
            self.max_intranet_addrs = 3
            self.max_upload_urls = 3
            self.max_url_pool = 3
            self.max_engines_per_param = 3
            self.crawl_bundle_max_engines = 4
            self.max_test_params_per_endpoint = 5
            self.max_total_tasks = 200  # safe 模式更保守（控制任务膨胀）
            self.coverage_fallback_max = 8  # safe 档兜底更保守：只补最缺的少数引擎
            self.max_subdomains = 50
            self.enable_target_probe = True  # safe 档保留探测——动态测容量反而降低压力
            # 2026-10-06：safe 档**必须同时关掉「会改变对目标请求足迹」的车道**。
            #
            # 背景：`_apply_profile` 此前只调「上限类」参数（max_*），
            # ⇒ 单次任务若把ENABLE_PORT_SCAN / ENABLE_SUBDOMAIN_ENUM 在 .env 里
            # 设成 false（历史上为压预算这么做过），
            #    **safe 档也救不回来** —— 端口扫描/子域名枚举直接整条 lane 消失，
            #    报告上却看不出任何差别（✅ 型静默失能）。
            #
            # ⇒ safe 的语义应当是「保守」，而关掉侦察车道**正是**保守的一部分。
            #    这也让「临时设置残留」有了兜底：safe 档下无论 .env 写了什么，
            #    这两条都不会执行。
            self.enable_port_scan = False
            self.enable_subdomain_enum = False
        return self

    # 目录爆破字典（200+ 条，按 OWASP 常见路径分类）
    # 也支持通过环境变量 COMMON_DIRS="/path/to/dict.txt" 指定外部文件
    common_dirs: Annotated[List[str], NoDecode] = Field(
        default_factory=lambda: [
            # ===== 登录/后台 =====
            "admin", "admin.php", "admin.asp", "admin.aspx", "admin/login",
            "administrator", "admin_login", "admincp", "adminpanel", "backoffice",
            "backend", "login", "login.html", "login.php", "login.aspx", "login.asp",
            "signin", "signin.html", "auth", "auth/login", "account/login",
            "user/login", "users/login", "member/login", "mod", "moderator",
            "manager", "webadmin", "wp-admin", "wp-admin/admin-ajax.php",
            "wp-login.php", "admin_console", "controlpanel", "cpanel",
            # ===== API/接口 =====
            "api", "api/v1", "api/v2", "api/v3", "api/rest", "api/graphql",
            "graphql", "graphiql", "swagger", "swagger-ui.html", "swagger.json",
            "swagger-resources", "docs", "docs/swagger", "apidoc", "api-docs",
            "openapi.json", "v1", "v2", "v3", "internal", "debug",
            # ===== 文件/目录遍历 =====
            ".env", ".env.local", ".env.prod", ".env.development", ".htaccess",
            ".htpasswd", ".git", ".git/HEAD", ".git/config", ".svn", ".hg",
            ".DS_Store", "composer.json", "composer.lock", "package.json",
            "package-lock.json", "yarn.lock", "requirements.txt", "setup.py",
            "pyproject.toml", "Gemfile", "Gemfile.lock", "go.mod", "go.sum",
            "pom.xml", "build.gradle", "Dockerfile", "docker-compose.yml",
            ".dockerignore", "Makefile", "README.md", "CHANGELOG.md",
            "robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",
            "web.config", "app.config", "config.json", "config.php",
            "configuration.php", "settings.py", "settings.php", "application.yml",
            "application.properties", "database.yml", "database.properties",
            # ===== 备份/老版本 =====
            "backup", "backup.sql", "backup.zip", "backup.tar.gz", "backup.db",
            "db.sql", "dump.sql", "database.sql", "mysql.sql", "backup.sql.gz",
            "old", "old_site", "legacy", "archive", "archives", "bak",
            "site.bak", "index.php.bak", "index.php~", "index.bak", "tmp",
            "temp", ".tmp", "tempfile", "storage", "upload_tmp",
            # ===== 上传/资源 =====
            "upload", "uploads", "uploaded", "files", "file", "media",
            "images", "img", "assets", "static", "public", "public_html",
            "html", "data", "contents", "download", "downloads", "attachments",
            # ===== 管理面板 =====
            "phpmyadmin", "phpmyadmin/index.php", "pma", "mysql", "adminer",
            "adminer.php", "dbadmin", "sqlbuddy", "mongo-express",
            "console", "manage", "management", "setup", "install",
            "install.php", "installer", "update", "upgrade", "migrate",
            # ===== 常见功能 =====
            "register", "signup", "forgot", "forgot-password", "reset",
            "search", "search.php", "contact", "contact.php", "feedback",
            "profile", "user", "users", "account", "member", "members",
            "home", "index", "main", "portal", "homepage", "news",
            "news.php", "article", "articles", "blog", "forum", "forums",
            "board", "topic", "topics", "thread", "threads",
            # ===== 目录索引/敏感文件 =====
            ".bash_history", ".ssh", ".ssh/id_rsa", ".aws", ".aws/credentials",
            "id_rsa", "id_rsa.pub", "server-status", "server-info",
            "cgi-bin", "cgi", "bin", "logs", "log", "error.log", "access.log",
            "phpinfo.php", "info.php", "test.php", "check.php", "ping.php",
            "actuator", "actuator/health", "actuator/env", "actuator/beans",
            "actuator/heapdump", "actuator/trace", "metrics", "health",
            "monitor", "monitoring", "status", "info", "trace", "heapdump",
            # ===== 扩展：目录列表 & 深层 =====
            "admin/backup", "admin/upload", "admin/config", "admin/user",
            "api/admin", "private", "protected", "restricted", "confidential",
            "dev", "develop", "development", "staging", "pre", "prod",
            "production", "uat", "qa", "test1", "test2", "demo", "stage",
            "cache", "caches", "session", "sessions", "cookie", "cookies",
            "graphql/console",
            "graphql/schema",
            "graphql/playground",
            "graphql/explorer",
            "api/v3",
            "api/v4",
            "api/v1/users",
            "api/v1/admin",
            "api/v2/auth",
            "api/internal",
            "api/private",
            "api/debug",
            "oauth2/token",
            "oauth2/authorize",
            "oauth/token",
            "oauth/authorize",
            "auth/token",
            "auth/refresh",
            "auth/oauth",
            "actuator/prometheus",
            "actuator/metrics",
            "actuator/loggers",
            "actuator/threaddump",
            "actuator/httptrace",
            "actuator/mappings",
            "swagger-ui/index.html",
            "swagger-ui.html",
            "swagger-ui/",
            "api/swagger-ui",
            "api/swagger-ui.html",
            "redoc",
            "redoc.html",
            "api/redoc",
            "openapi.json",
            "openapi.yaml",
            "openapi.yml",
            "api/openapi.json",
            "api/openapi.yaml",
            "v1/api-docs",
            "v2/api-docs",
            "v3/api-docs",
            "webpack",
            "webpack.config.js",
            "_next",
            "_next/static",
            "__next",
            "next",
            "next/static",
            "static/js",
            "static/css",
            "static/images",
            "static/assets",
            "assets/js",
            "assets/css",
            "assets/images",
            "dist",
            "dist/js",
            "dist/css",
            "build",
            "build/static",
            "public/static",
            "public/js",
            "public/css",
            ".next",
            ".nuxt",
            "nuxt",
            "nuxt/static",
            "vue",
            "react",
            "angular",
            "svelte",
            "_nuxt",
            "actuator",
            "actuator/info",
            "actuator/health",
            "actuator/env",
            "actuator/beans",
            "actuator/heapdump",
            "actuator/trace",
            "actuator/metrics",
            "actuator/loggers",
            "actuator/threaddump",
            "actuator/httptrace",
            "actuator/mappings",
            "actuator/scheduledtasks",
            "actuator/configprops",
            "actuator/conditions",
            "actuator/flyway",
            "actuator/liquibase",
            "actuator/shutdown",
            "actuator/refresh",
            "actuator/restart",
            "actuator/features",
            "actuator/pause",
            "actuator/resume",
            "admin/login",
            "admin/logout",
            "admin/password_change",
            "admin/auth",
            "admin/auth/user",
            "admin/auth/group",
            "static/admin",
            "media",
            "media/uploads",
            "media/files",
            "storage/app",
            "storage/logs",
            "storage/framework",
            "bootstrap/cache",
            "config/app.php",
            "config/database.php",
            "routes/web.php",
            "routes/api.php",
            "artisan",
            "vendor",
            "composer.lock",
            "node_modules",
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "npm-debug.log",
            "yarn-error.log",
            "pm2.json",
            "ecosystem.config.js",
            "server.js",
            "app.js",
            "index.js",
            "routes",
            "controllers",
            "models",
            "middleware",
            "views",
            "public",
            "config/routes.rb",
            "config/database.yml",
            "config/secrets.yml",
            "config/credentials.yml.enc",
            "db/schema.rb",
            "db/seeds.rb",
            "Gemfile",
            "Gemfile.lock",
            "Rakefile",
            "app/controllers",
            "app/models",
            "app/views",
            "log/development.log",
            "log/production.log",
            "tmp/cache",
            "Dockerfile",
            "docker-compose.yml",
            "docker-compose.yaml",
            ".dockerignore",
            "k8s",
            "kubernetes",
            "helm",
            "charts",
            "deployment.yaml",
            "service.yaml",
            "ingress.yaml",
            "configmap.yaml",
            "secret.yaml",
            ".kube",
            ".kube/config",
            ".github",
            ".github/workflows",
            ".gitlab-ci.yml",
            ".travis.yml",
            "Jenkinsfile",
            "azure-pipelines.yml",
            "bitbucket-pipelines.yml",
            "circle.yml",
            ".circleci",
            ".circleci/config.yml",
            "vite.config.js",
            "vite.config.ts",
            "tsconfig.json",
            "jsconfig.json",
            ".babelrc",
            "babel.config.js",
            "postcss.config.js",
            "tailwind.config.js",
            "next.config.js",
            "next.config.mjs",
            "nuxt.config.js",
            "nuxt.config.ts",
            "svelte.config.js",
            "astro.config.mjs",
            "remix.config.js",
            "gatsby-config.js",
            ".eslintrc",
            ".eslintrc.js",
            ".prettierrc",
            ".prettierrc.js",
            "jest.config.js",
            "vitest.config.ts",
            "cypress.json",
            "playwright.config.ts",
            # ===== 扩充：中间件/管控面/SSO/云原生（2026-09-13） =====
            # SSO / 身份
            "sso", "saml", "saml/login", "saml/acs", "simplesaml", "simplesamlphp",
            "adfs", "adfs/ls", "openid", ".well-known/openid-configuration",
            ".well-known/webfinger", ".well-known/security.txt",
            # CMS / 框架
            "wp-json", "wp-json/wp/v2", "wp-content", "wp-includes", "xmlrpc.php",
            "wp-trackback.php", "wp-admin/setup-config.php", "wp-admin/install.php",
            "drupal", "joomla/administrator", "moodle", "moodle/login",
            # 运维/监控管控面
            "grafana", "grafana/login", "prometheus", "prometheus/api/v1", "alertmanager",
            "kibana", "elasticsearch", "_cat", "_cluster/health", "_nodes",
            "consul", "consul/ui", "vault", "vault/ui", "etcd/v2", "etcd/v3",
            "traefik", "traefik/api", "caddy", "caddy/api", "portainer", "portainer/api",
            "minio", "minio/login", "minio/health", "nacos", "nacos/v1",
            "druid", "druid/index.html", "druid/webview", "sonarqube", "sonar", "sonar/login",
            "nexus", "nexus/#/", "artifactory", "jenkins", "jenkins/login",
            "j_acegi_security_check", "hudson", "cacti", "cacti/index.php",
            "zabbix", "zabbix/index.php", "nagios", "nagios/cgi-bin",
            "manager/html", "host-manager/html", "activemq", "activemq/web", "activemq/admin",
            "spark", "spark/master", "flink", "jolokia", "jolokia/list", "jmx", "jmxrmi",
            # K8s / 云原生
            "api/v1", "apis", "healthz", "readyz", "livez", "kube-public", "kubernetes",
            "metrics/cadvisor", ".kube/config",
            # 其他常见暴露面
            "phpinfo", "phpinfo.php", "info.php", "phpMyAdmin", "pma/index.php",
            "webmail", "roundcube", "owa", "ecp", "exchange", "rpc",
            "socket.io", "socket.io/?EIO=4",
        ],
        alias="COMMON_DIRS"
    )
    # 可选：外部目录字典文件路径（如果存在，会与上面的默认字典合并去重）
    directory_dict_path: Optional[str] = Field(None, alias="DIRECTORY_DICT_PATH")

    # ========== Sprint 1: Provider 故障转移 ==========
    provider_priority: Annotated[List[str], NoDecode] = Field(
        # 2026-11-10: keep zhipu only; aliyun/dashscope is exhausted (HTTP400 Arrearage).
        #   ProviderFailover uses this default; a dead provider in the list causes repeated timeouts
        #   whenever the primary fails. Add providers via .env PROVIDER_PRIORITY / AI_MODEL_CONFIGS.
        default_factory=lambda: ["zhipu"],
        alias="PROVIDER_PRIORITY"
    )
    # 2026-10-05 补声明：熔断器阈值/超时。此前 `ai/provider_failover.py` 用
    #   `getattr(settings, f"{provider}_failure_threshold", 3)` **动态拼名**读取，
    #   而本文件从未声明任何 `<provider>_failure_threshold` / `<provider>_timeout_seconds`
    #   ⇒ `extra="ignore"` 下恒取兜底 3/60，用户在 .env 配 `ZHIPU_FAILURE_THRESHOLD=5`
    #   **不生效**（已实测：设了 env 仍返回兜底 3）。
    #
    # 为什么用**字典**而不是像 `chain_planner_*` 那样补一组固定字段：
    #   `provider_priority` 本身可配（用户可填任意 provider 名），固定字段必然漏掉
    #   新增/自定义的 provider ⇒ 又变成"配了不生效"的假旋钮。
    #   字典按 provider 名取值，天然覆盖任意 provider。
    # 格式：`{"<provider>": {"failure_threshold": 3, "timeout_seconds": 60}}`；
    #   缺项回落 `ai/provider_failover.py::DEFAULT_FAILURE_THRESHOLD/_TIMEOUT_SECONDS`
    #   （3 / 60），与原兜底值逐一相同 ⇒ 声明后运行时行为零变化。
    # ⚠️ 该动态 f-string 读取形态**逃过了 `TestSettingsNoGhost` 守卫**（守卫只匹配
    #   字面量 `getattr(settings, "xxx", ...)`，拼名匹配不到）—— 属守卫已知盲区。
    provider_circuit_breaker: Annotated[Dict[str, Dict[str, int]], NoDecode] = Field(
        default_factory=dict, alias="PROVIDER_CIRCUIT_BREAKER"
    )

    # ========== Sprint 1: 插件市场 ==========
    plugin_market_repo: str = Field("vulnclaw/plugins", alias="PLUGIN_MARKET_REPO")

    # ========== Sprint 1: 自适应并发 ==========
    adaptive_concurrency_initial: int = Field(3, alias="ADAPTIVE_CONCURRENCY_INITIAL")
    # H.3: 本地/私网目标的并发起步倍率（initial×boost，封顶 max）；
    # 外部目标不受影响。1 = 关闭动态起步（行为退回原状）。
    adaptive_concurrency_local_boost: int = Field(3, alias="ADAPTIVE_CONCURRENCY_LOCAL_BOOST")
    adaptive_concurrency_min: int = Field(1, alias="ADAPTIVE_CONCURRENCY_MIN")
    adaptive_concurrency_max: int = Field(20, alias="ADAPTIVE_CONCURRENCY_MAX")

    # ========== P3 能力开关（2026-09-15：此前消费端全靠 getattr 默认关，未声明=写了不生效）==========
    # 扫描队列背压闸门（core/backpressure.py）：pending ≥ 高水位阻塞新任务、< 低水位放行。
    backpressure_enabled: bool = Field(False, alias="BACKPRESSURE_ENABLED")
    # 多智能体辩论复核（verification_gateway.multi_agent_verify_batch）：
    # 3 视角多数票（≥2）判误报，与单模型粗筛互斥替代；不可用时自动回退粗筛。
    multi_agent_verify: bool = Field(False, alias="MULTI_AGENT_VERIFY")
    # 三层 AI 决策（ai/v100/decision_layers.py）：战略/战术层规划以 strategic_priority 注入任务生成。
    ai_three_layer: bool = Field(False, alias="AI_THREE_LAYER")
    # RL bandit 状态持久化路径（ai/v100/bandit.py）：非空才落盘（tmp+os.replace 原子写）。
    # 2026-09-18 默认行为收敛：此前为空 ⇒ rl_bandit_enabled=True 却每进程冷启动，
    # 跨扫描经验永不累积（RL 策略学习实际未闭环）。改默认落 _runtime_cache（运行时不入库）。
    rl_bandit_state_path: str = Field("_runtime_cache/rl_bandit_state.json", alias="RL_BANDIT_STATE_PATH")
    # 自动成长：OSV 情报增量摄入 → 组件声明草稿台账（growth/component_osv_ingest.py）。
    # 2026-09-18 默认行为收敛：此前默认关 ⇒ 数据飞轮"只靠一次性回灌、日常不转"。
    # 该路径读本地 cve_index（无网络调用），失败静默，仅产草稿台账供人审，不改主结果。
    enable_growth_ingest: bool = Field(True, alias="ENABLE_GROWTH_INGEST")
    # 2026-10-05 补声明：growth/bridges.py:25 定义键、:101 经 _flag() 读取后传入
    #   CveIngest.ingest_batch(enable_llm=...)，但本文件从未声明 ⇒ extra="ignore" 下
    #   ENABLE_GROWTH_INGEST_LLM 配了也不生效，恒为 False（LLM 草稿增强实际不可用）。
    #   默认 False 与原兜底一致 ⇒ 声明后行为零变化，仅旋钮变为可配。
    enable_growth_ingest_llm: bool = Field(False, alias="ENABLE_GROWTH_INGEST_LLM")
    # Redis 断连 fail-stop（distributed/redis_backend，P0-8）：开启后 Redis 不可用
    # 直接抛错，禁止降级到节点本地内存（默认关，保持无 Redis 单机可用性）。
    redis_fail_stop: bool = Field(False, alias="REDIS_FAIL_STOP")
    # Redis 降级 WAL（distributed/redis_backend，P0-8 补）：Redis 不可用降级到节点
    # 本地内存期间的写入追加落盘，Redis 恢复后回放，避免"降级期写入永久丢失"
    # （此前降级写入只活在本进程内存，进程一退就丢，且从不回灌 Redis）。
    # 默认开（数据正确性优先）；仅降级路径触发，Redis 正常时不产生磁盘开销。
    redis_wal_enabled: bool = Field(True, alias="REDIS_WAL_ENABLED")
    # WAL 落盘路径；留空=默认 `_runtime_cache/redis_ctx_wal.jsonl`。
    redis_wal_path: str = Field("", alias="REDIS_WAL_PATH")
    # 代码审计批准根目录（code/repo_manager 本地目录边界，P0-2）：
    # 逗号分隔的 realpath 前缀；**为空=不强制**（保持旧可用性，仅日志），
    # 生产/MCP 暴露场景务必配置，拒绝批准根之外的本地目录。
    code_audit_allowed_roots: str = Field("", alias="CODE_AUDIT_ALLOWED_ROOTS")
    # 沙箱网络命令出口防护（core/sandbox.py，P0-3）：开启后拒绝指向
    # loopback/link-local/RFC1918/ULA/云元数据 的网络命令目标，只放行授权外部目标。
    sandbox_egress_guard: bool = Field(True, alias="SANDBOX_EGRESS_GUARD")
    # 原生 YAML 模板解释器一致性审计（cve_nuclei._native_template_audit）：
    # nuclei 跑完后用纯 Python 解释器对同目标双跑单请求模板子集，按 template-id
    # 对比一致/差异（只审计不改主结果）。
    native_templates_compare: bool = Field(False, alias="NATIVE_TEMPLATES_COMPARE")
    # WAF 绕过有界预算（engines/base.try_waf_bypass，P1-15b）：
    # 单参数单轮绕过的最大请求数 / 最长墙钟秒数。绕过链是四段式
    # （签名确认→静态绕过→本地变异→AI 生成），对"一律 403"的硬拦截目标
    # 会退化为无界放大；设 0/负值=不启用绕过。AI 段额外受墙钟限制。
    waf_bypass_max_requests: int = Field(8, alias="WAF_BYPASS_MAX_REQUESTS")
    waf_bypass_max_seconds: float = Field(15.0, alias="WAF_BYPASS_MAX_SECONDS")

    # ========== Sprint 1: Slack 通知插件 ==========

    # ========== Sprint 1: Jira 集成插件 ==========

    # ========== Sprint 1: 插件目录 ==========
    PLUGIN_DIR: str = Field(str(_PKG_ROOT_DIR / "thirdparty" / "plugins"))

    @field_validator("*", mode="before")
    @classmethod
    def _blank_bool_env_is_unset(cls, v, info):
        """**空字符串环境变量 = 未设置**，而不是"非法值"（**仅限 bool 字段**）。

        2026-10-04：新增 `tls_verify` 后实测发现——bool 型环境变量被设为空串时
        （`VULNCLAW_TLS_VERIFY=`、CI 里 `export DEBUG=`、docker `-e X` 不给值、
        Helm/K8s 里 `value: ""`），pydantic 抛
        `ValidationError: Input should be a valid boolean, input_value=''`
        ⇒ **整个应用启动即崩**，且报错完全指不到"是哪个环境变量"。

        空 env 是**极常见**的写法（不是用户的错），把"没给值"解释成"非法值"是错误语义。

        ⚠️ **两个实测踩过的坑**：
        1. 最初写成对 `"*"` 无条件 `return None`，导致 `int`/`str`/`Dict` 字段（值为空串时）
           收到 `None` ⇒ **93 个测试文件全部 error**。故必须先判`annotation is bool`。
        2. 收窄后仍报错——`return None` 不行：bool 字段非 Optional，收到 None 依旧
           `Input should be a valid boolean [input_value=None]`。必须回落到**字段默认值**
           （`fld.default`），这样 `COMPLIANCE_MODE=""` 也能正确回落到True。

        非空值原样透传，**不改变任何既有解析行为**。
        """
        if isinstance(v, str) and v.strip() == "":
            fld = cls.model_fields.get(getattr(info, "field_name", "") or "")
            if fld is not None and fld.annotation is bool:
                return fld.default
        return v

    @field_validator("ai_models", mode="before")
    @classmethod
    def parse_ai_models(cls, v):
        """统一收口 AI_MODELS 的三种写法（字段已 NoDecode，此处才真正收到原始串）。

        原生行为（2026-10-18 修复前）：字段是 List[str] ⇒ pydantic-settings 在
        source 层先 json.loads 预解码，非 JSON 值直接 SettingsError，**本函数永远跑不到**，
        扫描器在仓库根目录导入即崩（`.env` 恰好写成合法 JSON 才掩盖了症状）。

        接受的输入与结果（全部不抛异常）：
          - '["a","b"]'（JSON 数组）      → ["a", "b"]
          - 'a,b'（逗号分隔）             → ["a", "b"]
          - 'a'（单值）                   → ["a"]
          - 'a, b ,c'（带空格）           → ["a", "b", "c"]   （逐项 strip，空项丢弃）
          - ''（空串）                    → []
            空串**不**在此注入默认池，理由：模型池的兜底是**单一收口点**
            `ai/core.py:378-379`（`if not raw: raw = list(settings.DEFAULT_AI_MODEL_CODES)`，
            即 ["1","2","4","5"]），其 docstring 明确要求「所有读 AI 模型池的地方都应
            统一走这里，避免兜底默认值不一致」。validator 再兜一次会造出第二个默认值来源。
        """
        if isinstance(v, str):
            try:
                v_clean = re.sub(r',\s*\]', ']', v)
                parsed = json.loads(v_clean)
                if isinstance(parsed, list):
                    return parsed
            except Exception:  # noqa: BLE001
                pass
            items = [m.strip() for m in v.split(",") if m.strip()]
            return items
        return v

    @field_validator("remote_agents", mode="before")
    @classmethod
    def parse_remote_agents(cls, v):
        if isinstance(v, str):
            v_clean = re.sub(r',\s*([}\]])', r'\1', v)
            try:
                parsed = json.loads(v_clean)
                if isinstance(parsed, list):
                    return parsed
            except Exception:  # noqa: BLE001
                pass
            return []
        return v

    @field_validator("ai_model_configs", "ai_model_aliases", "ai_task_allocation", "remote_task_routing", "provider_circuit_breaker", mode="before")
    @classmethod
    def parse_json_dict(cls, v):
        if isinstance(v, str):
            v_clean = re.sub(r',\s*([}\]])', r'\1', v)
            v_clean = re.sub(r',\s*\}', '}', v_clean)
            v_clean = re.sub(r',\s*\]', ']', v_clean)
            try:
                return json.loads(v_clean)
            except json.JSONDecodeError:
                v_clean = re.sub(r',\s*,', ',', v_clean)
                v_clean = re.sub(r',\s*([}\]])', r'\1', v_clean)
                try:
                    return json.loads(v_clean)
                except Exception:  # noqa: BLE001
                    return {}
        return v

    @field_validator("extra_headers", mode="before")
    @classmethod
    def parse_extra_headers(cls, v):
        if isinstance(v, str):
            v_clean = re.sub(r',\s*([}\]])', r'\1', v)
            try:
                return json.loads(v_clean)
            except Exception:  # noqa: BLE001
                return {}
        return v

    @field_validator("proxy_list", "common_dirs", "dangerous_allow_list", "http_impersonate_pool",
                     "tier_cheap_codes", "tier_expensive_codes", "provider_priority", mode="before")
    @classmethod
    def parse_list(cls, v):
        # 兼容两种写法：JSON 数组 '["a","b"]'（旧 .env 格式）与 逗号串 'a,b'
        # （danger_guard 文档即逗号串）。NoDecode 已禁止 source 层 JSON 预解析，
        # 此处统一收口，避免两种写法任取其一导致另一种崩溃。
        # 空串 → []（不回落字段默认值）。对 http_impersonate_pool / common_dirs /
        # tier_*_codes / provider_priority 这些默认非空的成员，语义是"显式置空"，
        # 与它们加入本组之前 parse_list 既有成员的既有语义一致（非本次改动引入）。
        if isinstance(v, str):
            s = v.strip()
            if not s:
                return []
            if s.startswith("["):
                try:
                    data = json.loads(s)
                except Exception:  # noqa: BLE001
                    data = None
                if isinstance(data, list):
                    return [str(x).strip() for x in data if str(x).strip()]
            return [item.strip() for item in s.split(",") if item.strip()]
        return v

    # ============================================================
    # 幽灵配置收口（2026-09-17 全量审计补录）
    # ------------------------------------------------------------
    # 背景：下列字段早就被代码以 `getattr(settings, "<name>", <默认>)` 读取，
    #       但本文件**从未声明**它们 —— pydantic extra="ignore" 下读取端永远
    #       拿到 getattr 的兜底值，**用户/环境变量配了也不生效**；
    #       其中 no_passive 更严重：`settings.no_passive = True` 的赋值方式
    #       会直接抛 ValueError("object has no field")，属崩溃级。
    # 原则：默认值**逐字对齐调用点 getattr 的兜底值** ⇒ 补齐后**零行为变化**，
    #       只是让这批开关/阈值第一次真正可配置。
    # 纪律：新增配置必须同时在本文件声明，禁止只写 getattr 兜底（守卫断言见
    #       tests/test_core_imports.py::TestSettingsNoGhost）。
    # ============================================================
    # ---- Agent 监控护栏（ai/dispatcher.py::AgentMonitor）----
    agent_monitor_same_tool_limit: int = Field(5, alias="AGENT_MONITOR_SAME_TOOL_LIMIT")
    agent_monitor_total_tool_limit: int = Field(100, alias="AGENT_MONITOR_TOTAL_TOOL_LIMIT")
    agent_repeat_block_limit: int = Field(3, alias="AGENT_REPEAT_BLOCK_LIMIT")
    # 2026-10-18 补 PentAGI 分级硬上限：受限 agent（Searcher/Enricher/Reporter/Adviser/
    # Reflector/Planner）总调用上限更低，避免辅助角色也烧满通用档预算。
    agent_monitor_total_tool_limit_limited: int = Field(20, alias="AGENT_MONITOR_TOTAL_TOOL_LIMIT_LIMITED")
    # PentAGI 的「10 次」是导师介入阈值而非硬上限；本项目原先只有 100 一个梯度，
    # 打转要烧到 100 次才被发现。两级分开：介入阈值早提示，硬上限才终止。
    agent_monitor_intervene_total: int = Field(10, alias="AGENT_MONITOR_INTERVENE_TOTAL")
    agent_race_max_targets: int = Field(2, alias="AGENT_RACE_MAX_TARGETS")
    # ---- Agent 规则预算（ai/core.py 规则引擎四件套）----
    rule_max_calls_per_tool: int = Field(3, alias="RULE_MAX_CALLS_PER_TOOL")
    rule_max_consecutive_no_find: int = Field(3, alias="RULE_MAX_CONSECUTIVE_NO_FIND")
    rule_think_time_seconds: float = Field(3.0, alias="RULE_THINK_TIME_SECONDS")
    rule_tool_timeout_seconds: int = Field(120, alias="RULE_TOOL_TIMEOUT_SECONDS")
    # ---- AI 决策层开关 ----
    ai_reshuffle_enabled: bool = Field(True, alias="AI_RESHUFFLE_ENABLED")
    ai_tactical_assessment: bool = Field(True, alias="AI_TACTICAL_ASSESSMENT")
    scan_memory_enabled: bool = Field(True, alias="SCAN_MEMORY_ENABLED")
    memory_recall_topk: int = Field(8, alias="MEMORY_RECALL_TOPK")
    max_extra_engines_per_param: int = Field(3, alias="MAX_EXTRA_ENGINES_PER_PARAM")
    # 2026-10-19：参数级 hint 定向补派（P0-RECALL 修复；phases_taskgen 参数循环消费）
    hint_directed_dispatch: bool = Field(True, alias="HINT_DIRECTED_DISPATCH")  # 路径/参数名命中 hint ⇒ 专项引擎强制并入该参数引擎集（绕过 top-3）
    hint_extra_engines_per_param: int = Field(2, alias="HINT_EXTRA_ENGINES_PER_PARAM")  # 每参数最多补派几个定向引擎（防风暴预算）
    browser_headless: bool = Field(True, alias="BROWSER_HEADLESS")
    business_ir_enabled: bool = Field(True, alias="BUSINESS_IR_ENABLED")
    # ---- 利用链规划（ai/v100/planning/line.py::run_chain_planner_line，消费 business_ir）----
    # 2026-10-05 补声明：这 5 个名字此前只在 line.py:30 的 _flag() 里被 getattr 读取，
    # 本文件从未声明 ⇒ extra="ignore" 下 env 配了永不生效（旋钮永久不可配）。
    # 该产线已在 phases 中接线，故不是"死代码"而是"假旋钮"——配了不生效比没有更误导。
    # 默认值与 _flag() 的兜底值逐一相同 ⇒ 声明后运行时行为零变化，仅旋钮变为可配。
    chain_planner_enabled: bool = Field(True, alias="CHAIN_PLANNER_ENABLED")            # 链规划产线总开关
    chain_planner_allow_side_effect: bool = Field(False, alias="CHAIN_PLANNER_ALLOW_SIDE_EFFECT")  # 允许规划含副作用的链（默认严守）
    chain_planner_max_chains: int = Field(5, alias="CHAIN_PLANNER_MAX_CHAINS")           # 单轮最多规划多少条链
    chain_planner_max_depth: int = Field(8, alias="CHAIN_PLANNER_MAX_DEPTH")            # 单条链最大步数
    # 2026-10-16（P0-③ 回滚）：默认**改回 False** —— 旧注释「改默认值即让链真正入报告」
    #   是**错的**：它让链**绕过**验证层，而不是**接通**验证层。
    #   为什么默认不入报告：`planning/line.py` 的 auto 分支只经过
    #   `chain_verifier.dry_run()`，而 dry_run 自述「只做谓词回放（**不发任何请求**）」
    #   ⇒ "闭合"只证明按 IR 谓词推演这条链理论可达，**不是漏洞证据**；
    #   `chains_to_findings()` 产出的候选恒带 `needs_verification=True`，而全仓
    #   **没有任何 `needs_verification` 消费者**（`core/report_generator.py` /
    #   `core/finding_lifecycle.py` / `runners/scan_runner.py` 都不读它）
    #   ⇒ 一条从未被真实执行、纯谓词回放出来的"利用链"会以普通 finding 直接进报告，
    #   且没有任何下游把它当"待验证"。这是"测试全绿但功能语义错了"的典型。
    #   正确通道：auto=False 时链不再静默消失，改走统一待复核台账
    #   （`orchestrator._pending_review_add(reason="chain_dry_run_only")`，只记录、
    #   **绝不** `_add_finding`），由验证层/人工确认后再升级为 finding。
    #   旋钮仍在：env `CHAIN_PLANNER_AUTO_REPORT=1` 可显式打开（等于自担"未验证即入报告"）。
    #   守卫：`tests/test_chain_planner.py::test_default_config_does_not_report_chains`
    #   钉住默认为 False；`...::test_auto_off_chains_go_to_pending_review_not_findings`
    #   钉住 auto=False 时链**必须**出现在 `_pending_review` 台账。
    chain_planner_auto_report: bool = Field(False, alias="CHAIN_PLANNER_AUTO_REPORT")   # 干跑闭合后是否直接入账（默认 False：干跑是谓词回放，不是证据）
    # 2026-10-27 新增：链**真执行**开关。`chain_verifier.execute_chain` 此前零生产调用点
    # （只被 planning/__init__.py 再导出）⇒ 真执行通路从未跑过。
    # 三重闸（缺一不可，任一不过即不执行）：
    #   ① 链必须 pre/post 闭合（chain_verifier.verify_chain）
    #   ② 本开关必须为 True（**默认 False** ⇒ 行为与接线前逐字一致）
    #   ③ danger_guard.require_approval("exploit_chain") 必须放行（默认 deny，
    #      需 --dangerous；合规模式硬上限一律拒绝）
    # 真执行产出的观测仍须经 `core/chain_proof` 裁决：**只有 proven 才入报告**，
    # inconclusive/disproven 一律走待复核台账 —— 执行过 ≠ 证明成立。
    chain_planner_allow_real: bool = Field(False, alias="CHAIN_PLANNER_ALLOW_REAL")
    # ------------------------------------------------------------------
    # 阶段⑤ 调度权分级（ASTRA_NEXT_PHASE_ROADMAP.md §5）
    # ------------------------------------------------------------------
    # 三组对照的档位唯一开关。**默认 deterministic** ⇒ 行为与接线前逐字一致
    # （所有任务仍由确定性流程完成，`classify_task_autonomy` 只做判定、不改派发）。
    #
    # ⚠️ 为什么默认不开 llm / hybrid（路线图 §5 原话）：
    #   『只有在留出集和代表性任务上稳定获益，才扩大主导范围。』
    #   没有对照数据的开闸 = 拿误报率换噱头。
    #   本会话实测基线（引擎线，无 LLM 参与）：confirmed=1 / FP=2 / missed=2，
    #   还远未证明「LLM 主导能带来 +20% 新增确认」。
    #
    # 合法值：deterministic（默认）/ llm / hybrid。非法值按 deterministic 处理
    # （fail-closed 到"少用模型"，不静默走 LLM）。
    scheduling_tier: str = Field("deterministic", alias="SCHEDULING_TIER")
    #: 档位判定结果是否写进报告（三组对照需要分母；默认 True，零行为变更）
    scheduling_tier_report: bool = Field(True, alias="SCHEDULING_TIER_REPORT")
    # 2026-10-28：假设台账（core/hypothesis.py，"福尔摩斯"推理层）接线开关。
    # **默认 False** ⇒ IDOR 四腿判定仍以 `idor_four_leg.evaluate_four_legs` 为唯一权威，
    # 行为与接线前逐字一致。打开后只是在四腿结论上**附加**一份可重放的假设评估
    # （新增 `hypothesis` 键），**不**改变 `reportable` 的取值来源。
    # 为什么默认关：台账是新代码，先让它作为**并行影子**跑一段，
    # 观察它与既有判定是否一致（分歧要能看见），再谈接管。
    hypothesis_ledger_enabled: bool = Field(False, alias="HYPOTHESIS_LEDGER_ENABLED")
    # ---- Playwright 自动登录选择器（core/auth/auto_login.py；env 可覆盖，默认硬编码兜底）----
    # 三级优先级：函数显式参数 > 此处 env 配置 > 硬编码默认值（见 auto_login.py）。
    # 此前这 4 个名字仅在 auto_login.py 被 getattr(_st, ...) 读取却无 Field 声明，
    # 导致 env 旋钮实际无效（声明≠接线残留）；现补齐声明让配置真正生效。
    login_username_selector: str = Field("#username", alias="LOGIN_USERNAME_SELECTOR")
    login_password_selector: str = Field("#password", alias="LOGIN_PASSWORD_SELECTOR")
    login_submit_selector: str = Field("#login-btn", alias="LOGIN_SUBMIT_SELECTOR")
    login_success_indicator: str = Field("dashboard", alias="LOGIN_SUCCESS_INDICATOR")
    # ---- 验证/收敛层 ----
    final_review_gate: bool = Field(True, alias="FINAL_REVIEW_GATE")
    verify_fallback_qps_threshold: float = Field(2.5, alias="VERIFY_FALLBACK_QPS_THRESHOLD")
    # 2026-10-20（P0，R12 复盘）：「AI 不可用」显式降级出口阈值。
    # verify 侧连续 N 次**真实** LLM 调用失败（网络异常 / 总超时 / 零有效票）之后，
    # 后续 finding 直接转静态降级判定（HTTP 技术验证 + OOB + 本地规则），不再逐条等满模型超时。
    # WHY（真实事故读数）：AI_API_BASE 端点死透（curl 000 / Recv failure）时，
    # _verify_cross 每次都真发出去、真失败，但调用侧没有任何计数器把
    # "AI 已经不可用"这件事说出来 ⇒ 5 个 finding 被验 817 次、空转 36 分钟。
    # 读点见 phases_verify._ai_fail_streak_limit()；静态路径（零网络往返）
    # 不计失败，单次抖动也不计 —— 必须出现连续 N 次真实失败才降级。
    verify_ai_fail_streak_limit: int = Field(3, alias="VERIFY_AI_FAIL_STREAK_LIMIT")
    # XSS 独立复检（core/exploit_verify.py）：默认 False，需显式打开且已装 playwright
    verify_xss_browser: bool = Field(False, alias="VERIFY_XSS_BROWSER")
    filter_min_interval: int = Field(10, alias="FILTER_MIN_INTERVAL")
    filter_skip_threshold: int = Field(50, alias="FILTER_SKIP_THRESHOLD")
    # ---- 引擎/工具预算 ----
    engine_cache_max_size: int = Field(100, alias="ENGINE_CACHE_MAX_SIZE")
    nuclei_community_max_fail: int = Field(3, alias="NUCLEI_COMMUNITY_MAX_FAIL")
    # 单端点安全阀（调用点可调低、不可调高；治目 timeout_s=599 才是上限）。
    # WHY 仍留 120 而不是直接对齐治目 599：cves 子目录剔除前，nuclei 光同步路径就要
    # 398.7s（http/cves 4320 条独占 91% 时间），120s 是硬需求下的取舍。
    # 2026-11-01 修完 cves 拆分后实测平台路径 18.6s（nuclei_platform_probe4.txt），
    # 120s 已从「压制治目」变成「够用的安全阀」——见
    # docs/records/incidents/2026-11-01-nuclei-cves-subdir-dominates-runtime.md。
    # 真正吃慢目标的防线是下面的 nuclei_community_max_fail 熔断，不是这个数字。
    nuclei_community_timeout_cap: int = Field(120, alias="NUCLEI_COMMUNITY_TIMEOUT_CAP")
    stored_tracker_max_consumers: int = Field(6, alias="STORED_TRACKER_MAX_CONSUMERS")
    stored_tracker_crawl_timeout: float = Field(25.0, alias="STORED_TRACKER_CRAWL_TIMEOUT")
    vulnspec_request_budget: int = Field(60, alias="VULNSPEC_REQUEST_BUDGET")
    # 2026-09-27：单目标 HTTP 请求总预算（0/负 = 不限）。多目标扫描时防止请求数
    # 随目标数线性爆炸；超预算后该目标的请求直接短路，把时间让给下一个目标。
    http_max_requests_per_target: int = Field(0, alias="HTTP_MAX_REQUESTS_PER_TARGET")
    #: 全局急停开关：该文件存在即中止所有进行中的扫描/工具调用（kill switch）。
    #: 空 = 不启用。设计为"文件哨兵"而非 env，因为急停必须在**运行中**生效，
    #: 而 env 只在进程启动时读一次。
    kill_switch_file: str = Field("", alias="KILL_SWITCH_FILE")
    #: 签名授权书路径（JSON）。非空时由 core/authz_doc.py 加载验签。
    #: 2026-10-16（外部评审缺口 ④）：此前全仓**没有**任何可验证的授权凭据，
    #: 只有提示词层文案（ai/core.py:726 / ai/prompt_registry.py:1785 的
    #: 「已获得目标属主书面授权」）—— 那是给模型看的声明，不是可校验的凭据。
    #: 本字段把"授权"接到真实执行点（cli.py 的 authz 子命令与 scan 前置闸门）。
    authz_doc_file: str = Field("", alias="AUTHZ_DOC_FILE")
    #: 是否**强制**要求有效授权书才能发起扫描（fail-closed）。
    #: 默认 False = 不改变现有行为（零行为变化）；置 1 时缺授权书/验签失败 ⇒ 拒绝启动扫描。
    #: 验签密钥走环境变量 AUTHZ_HMAC_KEY（**不入库**；见 core/authz_doc.py 的信任根声明）。
    authz_require: bool = Field(False, alias="AUTHZ_REQUIRE")

    # ---- 执行控制平面（2026-10-16 第三轮：把“写好但没人用”的能力接进生产链路）----
    #: RCE 确认后是否自动跑提权面枚举（deepsec/priv_esc_planner.py，此前零生产调用点）。
    #: 枚举命令只读（sudo -l / find SUID / docker group / world-writable），每步仍过
    #: danger_guard.require_approval("privilege_escalation") ⇒ 合规模式下默认只出计划不执行。
    priv_esc_on_rce: bool = Field(True, alias="PRIV_ESC_ON_RCE")
    #: AI 成本熔断的**降档**模型池（JSON 数组，元素同 AI_MODEL_CONFIGS 顶级 key）。
    #: 空 = 旧行为（超预算 ⇒ ai_mode=0，AI 全层消失）；非空 = 降档到该池继续跑。
    #: 推荐 ["1"]（glm-4-flash，最便宜）—— 验证层退到便宜模型，而不是退到“没有 AI”。
    ai_cost_degrade_models: Annotated[List[str], NoDecode] = Field(default_factory=list, alias="AI_COST_DEGRADE_MODELS")
    #: MCP http.probe 工具开关：允许外部 agent 发**任意** HTTP 请求（经全部出站闸门）。
    #: 默认关 —— 这是原始请求原语，必须显式打开；打开后仍受 kill switch / egress /
    #: ssrf / scope / budget 五道闸约束，且只允许 http/https。
    http_probe_enabled: bool = Field(False, alias="HTTP_PROBE_ENABLED")
    #: MCP hypothesis.create 工具开关：允许外部 agent 提交漏洞假设（进待复核台账，
    #: 走与本地 finding 相同的验证层，绝不直接进报告）。
    mcp_hypothesis_enabled: bool = Field(True, alias="MCP_HYPOTHESIS_ENABLED")

    # ---- 第四轮（2026-10-16）：把"候选 → 验证"闭环补上（gpt-6-astra + claude-opus-5-5 共识）----
    #: 深挖推理的**触发口径**：False = 旧行为（仅当该参数无高/中危 finding 时才深挖）；
    #: True = 新口径（**候选级信号也触发深挖**）。两模型一致指出旧口径是"反向激励"：
    #: 有可疑信号反而不深挖，等于把最该解释的信号排除在解释机制之外。
    react_dive_on_candidates: bool = Field(True, alias="REACT_DIVE_ON_CANDIDATES")
    #: 新口径下"候选级"的判定：severity 落在这一档且带 candidate/待确认标记的 finding 也纳入深挖。
    #: 逗号分隔，大小写不敏感。
    react_dive_candidate_severities: str = Field("medium,low,中,低", alias="REACT_DIVE_CANDIDATE_SEVERITIES")
    #: 三个"卡住的候选族"的专门验证开关（SSRF-OOB / IDOR / 竞争条件）。
    #: 每族有独立证据契约（见 core/exploit_verify.py 的 *_EVIDENCE_CONTRACT 常量）。
    candidate_family_verification: bool = Field(True, alias="CANDIDATE_FAMILY_VERIFICATION")
    #: OOB 回调的**持久监听窗口**（秒）：确认窗口太短是 36 条 SSRF 盲打全部未确认的头号嫌疑。
    #: 旧的 oob_confirm_wait_s=60 是"扫描内的等待"，这个是"跨任务的延迟投递容忍"。
    oob_persistent_window_s: int = Field(900, alias="OOB_PERSISTENT_WINDOW_S")
    #: 确认转化路径的插桩开关：记录 candidate → eligible → attempted → evidence_sufficient → confirmed
    #: 每一次状态迁移与失败原因（astra：先插桩再谈优化，否则分不清"推理不行"与"管道没跑完"）。
    confirmation_funnel: bool = Field(True, alias="CONFIRMATION_FUNNEL")
    # 2026-09-27：按**目标规模自动分档**给请求预算。tiers 为 JSON 数组，按 max_assets
    # 升序；取第一个满足 assets <= max_assets 的档；max_assets=-1 表示"之上全部"兜底档。
    # 解析失败/未配置 ⇒ 回落 http_max_requests_per_target（绝不因配置问题中断扫描）。
    http_budget_auto_enabled: bool = Field(False, alias="HTTP_BUDGET_AUTO_ENABLED")
    http_budget_tiers: str = Field("", alias="HTTP_BUDGET_TIERS")
    # 2026-09-27：请求节流三件套。注意 Settings 为 extra="ignore"，**未在此声明的
    # 环境变量不会被 getattr(settings, ...) 读到**（实测返回 None ⇒ 开关静默失效）。
    # URL 去重：默认关（IDOR 换身份比对有风险），去重键含 Cookie。
    http_dedup_enabled: bool = Field(False, alias="HTTP_DEDUP_ENABLED")
    http_dedup_ttl_s: float = Field(600.0, alias="HTTP_DEDUP_TTL_S")
    # 失败熔断：连续失败达阈值 ⇒ 该 host 冷却，避免空转重试
    http_breaker_fail_threshold: int = Field(25, alias="HTTP_BREAKER_FAIL_THRESHOLD")
    http_breaker_cooldown_s: float = Field(60.0, alias="HTTP_BREAKER_COOLDOWN_S")
    # ---- JS 逆向（ai/js_retriever）----
    js_signer_audit_dir: str = Field("_runtime_cache/js_signer", alias="JS_SIGNER_AUDIT_DIR")
    js_signer_max_gen_per_target: int = Field(20, alias="JS_SIGNER_MAX_GEN_PER_TARGET")
    js_triage_audit_dir: str = Field("_runtime_cache/js_triage", alias="JS_TRIAGE_AUDIT_DIR")
    # ---- 编排/限流 ----
    backpressure_high: int = Field(500, alias="BACKPRESSURE_HIGH")
    backpressure_low: int = Field(200, alias="BACKPRESSURE_LOW")
    rate_limiter_cooldown_base: float = Field(30.0, alias="RATE_LIMITER_COOLDOWN_BASE")
    rate_limiter_max_wait: float = Field(60.0, alias="RATE_LIMITER_MAX_WAIT")
    orchestrator_initial_qps: int = Field(0, alias="ORCHESTRATOR_INITIAL_QPS")
    orchestrator_max_tasks: int = Field(0, alias="ORCHESTRATOR_MAX_TASKS")
    # ---- 会话/登录/仪表盘 ----
    auth_login_timeout: int = Field(15, alias="AUTH_LOGIN_TIMEOUT")
    cookie_reload_interval: int = Field(15, alias="COOKIE_RELOAD_INTERVAL")
    dashboard_ws_queue_size: int = Field(256, alias="DASHBOARD_WS_QUEUE_SIZE")
    # 禁用浏览器被动爬虫（scan_main.py --no-passive 赋值写入此字段）
    no_passive: bool = Field(False, alias="NO_PASSIVE")
    # gau 的数据源（`gau -h` 实测支持 wayback,commoncrawl,otx,urlscan）。
    # 默认**排除 wayback**：本机/多数环境 `web.archive.org` 不可达（实测 WinError 10060），
    # 而 gau 不带 --providers 时会全源查询 → 卡在不可达源上，且返回空结果看起来像
    # "目标没有历史 URL"（静默失败）。保留 commoncrawl/otx/urlscan 仍能拿到真实历史数据。
    # 归档服务可达时可用 GAU_PROVIDERS=wayback,commoncrawl,otx,urlscan 显式开回。
    gau_providers: str = Field("commoncrawl,otx,urlscan", alias="GAU_PROVIDERS")

    # ========== 运行时魔法数字（统一外置，2026-09-24） ==========
    # 背景：下列原散落在 utils.py / cache.py 等中央热路径的字面量，现集中声明为可配置项；
    #       默认值**逐字对齐代码现状** ⇒ 零行为变化。
    # 纪律：新增配置必须在此声明（tests/test_core_imports.py::TestSettingsNoGhost 守卫）。
    # ---- HTTP 客户端连接池 ----
    http_pool_limit: int = Field(200, alias="HTTP_POOL_LIMIT")
    http_pool_limit_per_host: int = Field(40, alias="HTTP_POOL_LIMIT_PER_HOST")
    http_dns_cache_ttl: int = Field(300, alias="HTTP_DNS_CACHE_TTL")
    http_keepalive_timeout: int = Field(60, alias="HTTP_KEEPALIVE_TIMEOUT")
    http_connect_timeout: int = Field(15, alias="HTTP_CONNECT_TIMEOUT")
    # ---- HTTP 重试退避 ----
    http_retry_timeout_growth: float = Field(0.5, alias="HTTP_RETRY_TIMEOUT_GROWTH")
    http_retry_backoff_base: float = Field(2.0, alias="HTTP_RETRY_BACKOFF_BASE")
    http_retry_backoff_jitter: float = Field(2.0, alias="HTTP_RETRY_BACKOFF_JITTER")
    # ---- 工具下载 / 外部进程 ----
    # 2026-10-04：**未接线**（勿以为配了生效）。全仓精确引用 0 处；
    # 工具下载重试间隔取自同组其它项或模块内常量，不读本项。
    tool_download_retry_sleep_base: float = Field(0.5, alias="TOOL_DOWNLOAD_RETRY_SLEEP_BASE")
    external_tool_timeout: int = Field(600, alias="EXTERNAL_TOOL_TIMEOUT")
    # ---- 缓存 ----
    cache_ttl_seconds: int = Field(7200, alias="CACHE_TTL_SECONDS")
    cache_sqlite_default_ttl: int = Field(86400, alias="CACHE_SQLITE_DEFAULT_TTL")
    lru_cache_maxsize: int = Field(1000, alias="LRU_CACHE_MAXSIZE")
    # ---- Recon 侦察（modules/recon.py 模块级常量 / 各数据源硬超时外置）----
    recon_httpx_timeout: int = Field(15, alias="RECON_HTTPX_TIMEOUT")
    recon_dns_timeout: int = Field(5, alias="RECON_DNS_TIMEOUT")
    # 2026-10-24 路2 通用化：是否把「靶场命名来源」的隐藏路径候选并入探测列表。
    # True（默认）= 与历史行为完全一致（含 /dom-xss、/sqli-blind 等 21 条 lab-hinted 路径）；
    # False = 只保留通用安全常识路径，用于测「不带靶场知识时的真实触点发现能力」。
    # 把「过拟合」从论断变成可测量量；默认不改变任何现有行为。
    lab_hinted_paths_enabled: bool = Field(True, alias="LAB_HINTED_PATHS_ENABLED")
    recon_subdomain_timeout: int = Field(120, alias="RECON_SUBDOMAIN_TIMEOUT")
    # 历史 URL 归档工具（gau）整体墙钟（秒）。背景：gau 不带统一超时时，单个归档源
    # （commoncrawl/otx/urlscan）不可达会让整次查询挂死，而空返回看起来像"目标没有历史
    # URL"（静默失败）—— 事故见
    # docs/records/incidents/2026-09-18-archive-tools-silent-empty.md。
    # 对齐 RECON_SUBDOMAIN_TIMEOUT 的 120：归档源慢且偶发不可达，宁慢勿误判空。
    recon_gau_timeout: int = Field(120, alias="RECON_GAU_TIMEOUT")
    recon_dns_sleep_min: float = Field(0.3, alias="RECON_DNS_SLEEP_MIN")
    recon_dns_sleep_max: float = Field(0.8, alias="RECON_DNS_SLEEP_MAX")
    recon_brute_limit: int = Field(500, alias="RECON_BRUTE_LIMIT")
    compliant_delay: float = Field(0.5, alias="COMPLIANT_DELAY")
    recon_subfinder_wait_s: float = Field(100.0, alias="RECON_SUBFINDER_WAIT_S")
    recon_dns_brute_wait_s: float = Field(100.0, alias="RECON_DNS_BRUTE_WAIT_S")
    recon_crtsh_wait_s: float = Field(45.0, alias="RECON_CRTSH_WAIT_S")
    recon_otx_wait_s: float = Field(60.0, alias="RECON_OTX_WAIT_S")
    recon_urlscan_wait_s: float = Field(20.0, alias="RECON_URLSCAN_WAIT_S")
    recon_urlscan_http_timeout: int = Field(15, alias="RECON_URLSCAN_HTTP_TIMEOUT")
    recon_port_scan_semaphore: int = Field(200, alias="RECON_PORT_SCAN_SEMAPHORE")
    recon_port_probe_timeout: float = Field(1.0, alias="RECON_PORT_PROBE_TIMEOUT")
    recon_ping_wait_s: float = Field(2.5, alias="RECON_PING_WAIT_S")
    recon_crawl_semaphore: int = Field(5, alias="RECON_CRAWL_SEMAPHORE")
    recon_rad_semaphore: int = Field(3, alias="RECON_RAD_SEMAPHORE")
    bug_bounty_tag: str = Field("lyk20080208", alias="BUG_BOUNTY_TAG")
    # ---- 老手模拟器（core/veteran_digest，2026-09-24）----
    # 读请求→出假设→单变量差分实验；fail-closed（匿名与登录态同内容=公开资源=非洞）
    veteran_lane: bool = Field(True, alias="VETERAN_LANE")
    veteran_max_cards: int = Field(30, alias="VETERAN_MAX_CARDS")
    # 覆盖扫描模式自带墙钟（秒；0=不覆盖）。背景：历史上某档 1800s 把 scan 阶段压到
    # 1213s，实测 9 个已排队任务被"预算耗尽直接判败出队"（2026-09-24 13:07）。
    profile_scan_timeout_override: int = Field(0, alias="PROFILE_SCAN_TIMEOUT_S")

    # ========== 魔法数字外置（SP：散落各模块的字面量收口为 env 可调，默认=原值零行为变化） ==========
    verify_retry_expire_s: int = Field(600, alias="VERIFY_RETRY_EXPIRE_S")
    verify_max_retry_attempts: int = Field(3, alias="VERIFY_MAX_RETRY_ATTEMPTS")
    verify_poll_interval_s: float = Field(0.3, alias="VERIFY_POLL_INTERVAL_S")
    verify_max_tokens: int = Field(800, alias="VERIFY_MAX_TOKENS")
    replay_max_wait_s: float = Field(60.0, alias="REPLAY_MAX_WAIT_S")
    engine_bundle_cooldown_s: int = Field(30, alias="ENGINE_BUNDLE_COOLDOWN_S")
    engine_backoff_sleep_s: int = Field(15, alias="ENGINE_BACKOFF_SLEEP_S")
    backpressure_poll_interval_s: float = Field(0.05, alias="BACKPRESSURE_POLL_INTERVAL_S")
    verify_max_concurrent_ai: int = Field(80, alias="VERIFY_MAX_CONCURRENT_AI")
    verify_max_low_info_ai: int = Field(30, alias="VERIFY_MAX_LOW_INFO_AI")
    verify_cross_timeout_s: float = Field(60.0, alias="VERIFY_CROSS_TIMEOUT_S")  # 2026-11-05：20s 闸掐死 2048 放大重试（glm 思考耗尽三连根因），单票含 400 截断调用 + 2048 重试两次串行 HTTP 需 35-70s ⇒ 60s
    verify_cross_max_tokens: int = Field(2048, alias="VERIFY_CROSS_MAX_TOKENS")  # 2026-11-05：400 对推理模型必截断（core.py:430-452 docstring 实测思考长度随机），2048 = core.py:1035 _reasoning_retry_cap 实测稳定档
    recon_template_timeout_s: int = Field(120, alias="RECON_TEMPLATE_TIMEOUT_S")
    recon_enum_timeout_s: int = Field(180, alias="RECON_ENUM_TIMEOUT_S")
    recon_ffuf_concurrency: int = Field(20, alias="RECON_FFUF_CONCURRENCY")
    recon_ffuf_timeout_s: int = Field(600, alias="RECON_FFUF_TIMEOUT_S")   # 2026-10-19：目录爆破 532 条字典 @2/s 需 ~280s，原硬编码 120s wait_for 必然截断
    taskgen_max_attempts: int = Field(20, alias="TASKGEN_MAX_ATTEMPTS")
    scan_concurrency: int = Field(7, alias="SCAN_CONCURRENCY")
    narrate_max_type_clusters: int = Field(12, alias="NARRATE_MAX_TYPE_CLUSTERS")
    correlate_max_findings_to_llm: int = Field(40, alias="CORRELATE_MAX_FINDINGS_TO_LLM")
    dns_max_ns: int = Field(4, alias="DNS_MAX_NS")
    dns_concurrency: int = Field(10, alias="DNS_CONCURRENCY")
    race_min_interval_s: float = Field(0.5, alias="RACE_MIN_INTERVAL_S")
    auth_max_endpoints: int = Field(3, alias="AUTH_MAX_ENDPOINTS")
    api_rate_limit_concurrency: int = Field(30, alias="API_RATE_LIMIT_CONCURRENCY")
    api_security_max_endpoints: int = Field(6, alias="API_SECURITY_MAX_ENDPOINTS")
    jwt_replay_interval_s: int = Field(2, alias="JWT_REPLAY_INTERVAL_S")

    # ---- 魔法数字外置·第二轮补余（默认=原字面量零行为变化）----
    http_advanced_max_findings: int = Field(5, alias="HTTP_ADVANCED_MAX_FINDINGS")
    http_body_parse_max_bytes: int = Field(65536, alias="HTTP_BODY_PARSE_MAX_BYTES")
    collector_max_recursion_depth: int = Field(100, alias="COLLECTOR_MAX_RECURSION_DEPTH")
    intel_max_ips: int = Field(3, alias="INTEL_MAX_IPS")
    worker_heartbeat_interval_s: int = Field(15, alias="WORKER_HEARTBEAT_INTERVAL_S")
    worker_task_poll_interval_s: int = Field(2, alias="WORKER_TASK_POLL_INTERVAL_S")
    master_heartbeat_timeout_s: int = Field(30, alias="MASTER_HEARTBEAT_TIMEOUT_S")
    master_heartbeat_check_interval_s: int = Field(10, alias="MASTER_HEARTBEAT_CHECK_INTERVAL_S")
    logic_leak_max_attempts: int = Field(5, alias="LOGIC_LEAK_MAX_ATTEMPTS")
    scan_max_retries: int = Field(3, alias="SCAN_MAX_RETRIES")
    sqlmap_poll_max: int = Field(24, alias="SQLMAP_POLL_MAX")
    recon_retry_backoff_base_s: int = Field(2, alias="RECON_RETRY_BACKOFF_BASE_S")
    alerting_max_retries: int = Field(3, alias="ALERTING_MAX_RETRIES")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()

# ===== P3-2: 注册到 DI 容器（供测试注入 mock，避免依赖真实 .env）=====
try:
    from vulnclaw.core.container import get_container
    get_container().register("settings", settings)
except Exception:  # noqa: BLE001
    pass

# ============================================================
# ===== 运行时临时目录管理 =====
# ============================================================

from vulnclaw.paths import PROJECT_ROOT as _PKG_PROJECT_ROOT  # noqa: E402
PROJECT_ROOT = str(_PKG_PROJECT_ROOT)
PROJECT_CACHE_DIR = os.path.join(PROJECT_ROOT, "_runtime_cache")
os.makedirs(PROJECT_CACHE_DIR, exist_ok=True)

# 2026-10-15 修复（工具子进程污染仓库根 ⇒ test_layout_guard::test_root_is_clean 变红）：
# 原先 `tempfile.mkdtemp(prefix="pentest_scan_")` **不带 `dir=`**，跟随 `tempfile.gettempdir()`。
# 本机 `%TEMP%` 对 Python 子进程**不可写**（实测 `PermissionError [Errno 13] Permission denied`；
# 同一目录从 pwsh 可写 ⇒ 是该子进程令牌的属性，不是目录 ACL）⇒ tempfile 逐个候选目录探测
# 失败后**回退到 CWD**，而 CWD 就是仓库根 ⇒ 每次 `import vulnclaw.config.settings` 都在根目录
# 新建 `pentest_scan_*`。同一机制让全仓 `tempfile.mkstemp/NamedTemporaryFile`（nikto 输出、
# oob_hits、ffuf 字典、sqlmap 工作目录…）都把仓库根当临时目录，而这些路径又常被当作
# 工具子进程的 `-o` 目标 ⇒ **工具子进程把产物直接写进仓库根**（实测 `result.json`）。
# 这里两处一起钉死，而不是逐个改 ~25 个调用点：
#   ① `TMP_DIR` 显式落在 `_runtime_cache/tmp/`；
#   ② 进程级 `tempfile.tempdir` 指向同一目录（一个赋值覆盖所有 `tempfile.*` 调用点）。
# 同源问题与既有处理见 `code/engines/trivy_adapter.py:40`（子进程必须拿到可写 TEMP/TMP/TMPDIR）。
_RUNTIME_TMP_ROOT = os.path.join(PROJECT_CACHE_DIR, "tmp")
os.makedirs(_RUNTIME_TMP_ROOT, exist_ok=True)
tempfile.tempdir = _RUNTIME_TMP_ROOT

_RUNTIME_TEMP = tempfile.mkdtemp(prefix="pentest_scan_")
TMP_DIR = _RUNTIME_TEMP


def _cleanup_runtime():
    shutil.rmtree(_RUNTIME_TEMP, ignore_errors=True)


atexit.register(_cleanup_runtime)

__all__ = ['settings', 'Settings', 'TMP_DIR', 'PROJECT_CACHE_DIR']
