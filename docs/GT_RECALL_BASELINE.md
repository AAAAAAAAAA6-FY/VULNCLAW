# 召回基线（墙钟 × GT）

> 本文记录**实测**的「墙钟 → GT 召回」点，以及复跑矩阵的方法。
> 数据来源：`scripts/gt_check.py` 对每轮报告打分；表格由 `scripts/gt_matrix.py` 生成（自动化部分见下）。

## 为什么需要这张基线

召回**不是墙钟的单调函数**，而是「任务队列有没有 drain 完」的函数。同一目标实测：

| 目标 | 墙钟 | 报告条数 | GT 召回 | 说明 |
| --- | --- | --- | --- | --- |
| testasp.vulnweb.com | 1834s | 7 | **100%（1/1）** | 同一配置更宽裕的扫描段 |
| testasp.vulnweb.com | 2053s | 4 | **100%（1/1）** | 同上 |
| testasp.vulnweb.com | 2400s | 2 | **0%（0/1）** | recon 吃掉 960s、scan 只剩 812s，pending 48→99 始终 drain 不完 |
| testaspnet.vulnweb.com | 2256s | 10 | **100%（2/2）** | 无回归 |
| demo.testfire.net | 3715s / 6025s | 13 / 12 | 50% → **100%（2/2）** | 表单端点入池 + 证据类型 + 技术确认三项修复后 |

结论（2026-11-19）：只要**给攻击段留够时间并让队列收敛**，三个 GT 目标都能 100%；
召回掉到 0 的那几轮全部是编排问题，不是引擎能力问题。

## 已落地的两个编排修复

1. **recon 份额随墙钟缩放**（`V100Orchestrator._recon_wall_share`）：
   墙钟 ≤1500s ⇒ 0.22；≥5400s ⇒ 0.40；中间线性插值。2400s 下 recon≈644s（旧 960s），scan 可拿≈1240s。
2. **收尾准入闸门**（`SmartTaskQueue.close_admission`）：剩余 ≤ tail 软关（只放行 priority≥7），
   剩余 ≤ max(30, tail/2) 硬关（只放行哨兵/受保护任务）；被拒任务入账本 `dropped/queue_reject`。
   没有它，联邦入队/实时补测会在消费的同时不断续命队列，drain 永远追不上。

## 怎么复跑这张表

```bash
# 1) 只看计划（默认，不发起任何扫描）
python scripts/gt_matrix.py --walls 1800,2400,3600

# 2) 真跑（会串行发起 len(targets) x len(walls) 次扫描，耗时 ≈ Σ墙钟 + 收尾）
python scripts/gt_matrix.py --walls 1800,2400,3600 --execute
```

- 每次运行都固定 `PROFILE_SCAN_TIMEOUT_S=<wall>` 与 `SCAN_COMPLETENESS_MODE=1`（否则点与点不可比）；
- 结果写入 `docs/reports/GT_WALL_MATRIX.md`（机器生成，不要手改）与 `_runtime_cache/tmp/gt_matrix.json`；
- 噪声超预算会以**退出码 2** 报出（`gt_check.py --max-noise N`），与「召回不达标=1」区分开。

## 每轮扫描必须能回答的两个问题

1. **疑似与确认各多少？** 报告 JSON/HTML/SARIF 均带 `noise_breakdown`（confirmed/probe/info/other）。
2. **队列为什么没跑完？** 报告带 `queue_admission`（closed/reason/rejected/deduped）。

任何一轮如果这两项缺失，视为**该轮结论不可采信**——不是「看起来没问题」。

## 工具作主判据的现状（2026-11-19）

口径见 [ENGINE_TOOL_JUDGE_POLICY.md](ENGINE_TOOL_JUDGE_POLICY.md)，数字见
[reports/ENGINE_TOOL_COVERAGE.md](reports/ENGINE_TOOL_COVERAGE.md)。要点：

| 项 | 现状 |
| --- | --- |
| 声称该交工具的引擎 | 66 |
| 源码里真接线 | 6（`spring_actuator` 于 2026-11-20 因假覆盖回退；`source_code_leak` 与 `tls_security` 以**模式C**接上）：`iac_misconfig`→trivy、`spring_actuator`→nuclei、`swagger_api_doc`→nuclei、`nacos_exposure`→nuclei〔用户列表通道〕、`container_platform_exposure`→nuclei〔目录枚举通道〕）|
| 人工核对过「模板测同一件事」 | 6（与上面一致，`VERIFIED_TEMPLATE`；每条都带实测依据：定向命中或目录递归加载数）|
| 明确回退或不接 | 10（`prometheus_metrics` / `admin_console_exposure` / `backup_file_leak` / `graphql_introspection` / `solr_exposure` / `confluence_exposure` / `container_security` / `log4shell` / `open_redirect` / `subdomain_takeover`，理由见 ENGINE_TOOL_JUDGE_POLICY 4.5；`security_headers` 与 `mobile_static` 属「不需要工具判据」，不计回退）|

### 报告里怎么读

- 每条 finding 带 `judged_by`：`tool:<name>`（模板/规则可回溯）或 `builtin:<engine>`（自研兜底）；
- 报告 `judge_provenance`（含 `tool_share` 与 `by_tool`，`scope=pre_filter_findings`）与 HTML「结论出处」卡；
- SARIF `invocations[0].properties.judge_provenance`（CI 侧可读）。

### 下一轮验收口径（不含糊）

1. 同一批 GT 目标复跑后，`tool_share` 必须**可解释**：涨了要能指出是哪个模板命中，
   跌了要能指出是哪个引擎回退（回退不许静默）。
2. 任何「工具说干净」的结论都必须满足：覆盖切片匹配 + 运行未 degraded（报错率 <50%、覆盖 ≥90%）。
3. 噪声预算只允许在对账清楚的前提下放宽（`gt_check --max-noise` 退出码 2 = 超预算，不是通过）。

### 怎么量（照抄即可）

```bash
# 单点：召回 + 噪声 + 出处（一条命令里同时给出）
python scripts/gt_check.py --report _runtime_cache/reports/report_<target>_<ts>.json \
                           --gt scripts/gt/<fixture>.json --json-out _runtime_cache/tmp/gt.json
# 输出里应有：judge provenance: tool=N builtin=M unknown=K tool_share=NN% by_tool={...}

# 矩阵：每个 (target, wall) 点都带 tool_share 列（缺失显示 -，不冒充 0%）
python scripts/gt_matrix.py --execute            # 结果写 docs/reports/GT_WALL_MATRIX.md
```

### 工具接管链的可复现验收（2026-11-19 实测，两条都已跑通）

验收要点：用 **`-id` 定向单模板**，不要用整目录（整目录在本地小站点上报错率可达 91%，
两次跑分别 `matched=10` 与 `matched=0`，不可复现，不能当证据）。

```text
# ① swagger_api_doc  ← nuclei openapi 模板   （fixture: /openapi.json 返回合法 OpenAPI 3.0）
hits=1  templates=['openapi']
quality={requests:1, errors:0, coverage:100, degraded:False}
engine_findings=1
   Nuclei: OpenAPI was detected. | Medium | tool:nuclei | openapi

# ② spring_actuator  ← nuclei springboot-actuator 模板（fixture: /actuator 返回 _links JSON）
hits=1  templates=['springboot-actuator']
quality={requests:6, errors:0, degraded:False}
engine_findings=1
   Nuclei: Detect Springboot Actuators | Medium | tool:nuclei | springboot-actuator
```

判读：`engine_findings=1` 且 finding 带 `judged_by=tool:nuclei` + `template_id` ⇒ 判定权确实在工具手里；
若 `lookup=None`（工具没跑/没覆盖该切片/质量不可信且无命中）则 engine 应回退自研——**两个方向都要能演**。
python scripts/gt_matrix.py --execute            # 结果写 docs/reports/GT_WALL_MATRIX.md
```

注意两点（都是踩过的坑）：

- 报告里 `vulnerabilities` 是**过滤后**条数，`judge_provenance.total` 是**过滤前**；两个数不同是口径差异，
  字段里已标 `scope=pre_filter_findings`，不要当 bug 去"修"。
- `tool_share` 缺失（老报告/无工具结论）时，`gt_check` 与 `gt_matrix` 都**不写**该字段；
  看到 `-` 的正确解读是「没统计」，不是「全是自研」。