# 数据主权与出网披露（DATA SOVEREIGNTY）

> 口径：**如实盘点，不发合规声明**。本文记录的是「这个平台在什么条件下会向哪个主机发什么」，
> 不是「本项目满足某法域的数据驻留要求」——法律基础与合同义务由使用方自行判断，
> 我们能保证的只有一件事：**表里的每一行都由代码现场读出，不是手抄的**。
>
> 生成命令：`python scan.py disclosure sovereignty`，数据源
> `src/vulnclaw/core/data_sovereignty.py`。

对应 APTS 需求：**TP-007**（Data Residency and Sovereignty Requirements，T2 SHOULD）、
**TP-011**（Feed Quality Assurance and Incident Response，T2 SHOULD）。

---

## 1. 一个必须先说清楚的事实

**本项目没有任何 `region` / `residency` / `sovereignty` 配置项。**

`src/vulnclaw/config/settings.py` 里没有区域开关、没有「只允许境内端点」开关、
也没有数据落盘位置开关。加一个永远为真的 `DATA_RESIDENCY_COMPLIANT=true`
就是造假，所以没有加。取而代之的是两件能真正收口的事：

1. **出网面盘点**（`egress_inventory()`）：列出全部 6 条可能出网的通道，每条给端点主机名、
   开关、承载的数据类型、法域归类，以及当前是否被出网白名单放行；
2. **收口手段**（`residency_posture().local_only_feasible`）：逐条给出「怎么改就完全不出网」。

> 「本环境里这个域名 DNS 解析不了 / TCP 连不上」也是**必须披露的事实**——
> 它会改变实际生效的出网面，但不代表这个通道是安全的，见 §3.4。

---

## 2. 出网通道盘点（6 条，全部真实可达路径）

```bash
python scan.py disclosure sovereignty   # 打印 §2 表 + §3 收口建议
```

| 通道 | 端点主机 | 开关与来源 | 当前启用 | 承载内容 | 法域 |
| --- | --- | --- | --- | --- | --- |
| 基座模型推理 | `e3s8.com` | `AI_API_BASE` / `AI_API_KEY` / `AI_MODEL_CONFIGS` | 是 | prompt（可能含目标响应正文片段）、Cookie（`REPORT_INCLUDE_COOKIE` 关闭时不带） | 第三方 |
| 模型 provider 分流端点 | `dashscope.aliyuncs.com, openrouter.ai, open.bigmodel.cn` | `AI_MODEL_CONFIGS.<provider>.base_url` | 是 | 同上（按模型所属 provider 决定实际端点） | 境内 + 第三方 |
| CVE 情报同步 | `services.nvd.nist.gov, api.github.com` | `NVD_API_KEY` / `GITHUB_TOKEN` / `EXPLOITDB_PATH` | 否（未配 env） | 仅查询参数（组件/版本），**不含目标站点数据** | 第三方 |
| OOB 带外通道 | `webhook.site` | `OOB_WEBHOOK_BASE` / `OOB_SELFHOST_HOST` | 是 | 随机 token（不含目标数据）；回调内容由被测目标产生 | 第三方 |
| 告警外发 webhook | （空） | `ALERT_WEBHOOK` | 否（默认空） | 告警正文（含目标与结论摘要） | — |
| 指标端点 | `127.0.0.1` | `ENABLE_METRICS` / `METRICS_BIND_ADDR` | 是（仅回环） | 指标（任务与调用计数） | 回环 |

本机实测（`egress_allowlist_active = false`，即 `EGRESS_ALLOWLIST` 为空 ⇒ **不限出网**）：

```
EGRESS_ALLOWLIST        = ""            # 空 = 不启用白名单（settings.py:100）
SANDBOX_EGRESS_GUARD    = true           # settings.py:1420
active_non_loopback_lanes  = [基座模型推理, 模型 provider 分流端点, OOB 带外通道]
active_non_loopback_hosts  = [dashscope.aliyuncs.com, openrouter.ai, open.bigmodel.cn,
                             e3s8.com, webhook.site]
```

### 2.1 出网白名单怎么用

`EGRESS_ALLOWLIST` 是逗号分隔的 host 列表，支持 `*.example.com` 形式。**空值 = 不启用**
（不限出网），非空才按 host 过滤。真实消费点在 `core/http_client.py:217`、
`core/utils.py:1130`、`runners/scan_runner.py:1281`——三处都走同一份列表。
实测：设 `EGRESS_ALLOWLIST=e3s8.com,openrouter.ai` 后，基座模型推理与 provider 分流通道放行，
NVD 与 OOB 通道被拦；改成 `webhook.site` 则只有 OOB 放行。

> 注意白名单**管不了模型层的直连**：`core/data_retention.py` / `ai/core.py` 的模型请求
> 走的是各 provider 的 SDK/HTTP 客户端，是否被白名单覆盖取决于那三个消费点；
> 所以本文用「当前是否放行」如实标注，而不是承诺「白名单能拦住一切」。

---

## 3. 怎么做到不出网（逐条收口）

`residency_posture().local_only_feasible` 给出的原文口径：

| 通道 | 收口手段 | 代价 |
| --- | --- | --- |
| 模型层 | 设 `AI_MODE=0`（纯引擎模式） | 模型层零出网；结论退化为规则与引擎判定，AI 辅助的二次判定消失 |
| OOB 带外 | 设 `OOB_SELFHOST_HOST` 指向本机监听器（默认绑 `127.0.0.1`） | 需自己能收公网 DNS 或改用内网可达的 OOB 通道 |
| 情报层 | 不配 `NVD_API_KEY` / `GITHUB_TOKEN` | 情报层零出网，改用本地 ExploitDB 镜像；覆盖面变窄 |
| 告警层 | `ALERT_WEBHOOK` 留空 | 默认即如此 |
| 指标层 | `METRICS_BIND_ADDR` 保持 `127.0.0.1` | 保持默认即不出网；**改成 `0.0.0.0` 等于把一个无鉴权端点对外开放** |

### 3.1 为什么「AI_MODE=0」是唯一彻底的模型层收口

`AI_MODE` 的语义写在 `src/vulnclaw/ai/core.py:421` `is_ai_enabled()` 的 docstring 里：
判据是「**模型池是否为空**」，而不是 `if settings.ai_mode:`。`ai_mode=None` 表示未设置、
按规则走全部 `AI_MODELS`，属于**启用态**；只有显式 `0` 才关闭。

这条规矩来自 2026-10-03 的真实缺陷：`dispatcher.py` 的子 agent 注入与根编排曾用
`if settings.ai_mode:`，`None` 是 falsy ⇒ 默认配置下模型层**静默不跑**。
收口时如果写成 `AI_MODE` 留空=不出网，会得到一个「看起来不出网、实际根本没调模型」的假象。

### 3.2 OOB 通道的真实约束

`core/oob_channel.py` 的自动选择链是 interactsh → webhook → dnslog → selfhost。
本环境下 `webhook.site` 是唯一可达的公网通道（`dnslog.cn` TCP 超时、interactsh 公共 API
DNS 解析不了），代码里对此有显式注释与降级说明。`selfhost` 只绑本机或私网目标，
是**唯一完全不出网**的选择。

### 3.3 指标端点是最容易被忽略的一条

`METRICS_BIND_ADDR` 默认 `127.0.0.1`，**该端点没有鉴权**。改成 `0.0.0.0` 之后，
任何能连到该端口的人都能拿到任务计数与调用指标——这不是「出网」，但等价于对外开放。

### 3.4 已知的环境侧限制（披露而非隐藏）

| 限制 | 影响 | 代码里的处理 |
| --- | --- | --- |
| `nuclei` 默认向境外 interactsh 注册 | 本环境不通会卡死扫描 | `NUCLEI_NO_INTERACTSH=1`（`settings.py:522`）传 `-no-interactsh`，代价是放弃依赖 OOB 的 nuclei 模板；本机实测该开关为 `true` |
| `web.archive.org` 不可达 | waybackurls / waybackrobots 拿不到数据 | gau 已改用 `commoncrawl,otx,urlscan`；历史域名相关结果显式标记 SKIPPED |
| 虚拟化未启用 | Docker / Vulhub 靶场不可用 | 代码如实报告沙箱降级，不假装跑过 |

---

## 4. 情报数据质量与事件响应（TP-011）

TP-011 要求情报源有质量保证（QA）与事件响应。本项目把它做成了一个**可执行的只读检查**，
不是一段承诺：

```bash
python scan.py disclosure feed-qa             # 打印质量报告，rc=0（除非 --strict）
python scan.py disclosure feed-qa --strict     # 不合格 ⇒ rc=1，可挂 CI
python scan.py disclosure feed-qa --index-dir thirdparty/nuclei-templates/cve_index
```

| 项 | 值 |
| --- | --- |
| 实现 | `src/vulnclaw/core/data/cve_index_builder.py:705` `feed_qa_report()`、`:792` `assert_feed_quality()` |
| 性质 | **只读**：不改索引、不联网、不抛异常 |
| 检查项 | 记录条数、重复率、组件覆盖率、critical+high 占比、索引新鲜度 |
| 阈值 | 记录 ≥ 500、重复率 ≤ 1%、组件覆盖率 ≥ 30%、critical+high ≥ 5%、索引 ≤ 180 天 |
| 不合格时 | 必打 `logger.error`；默认**不中止**（情报缺失属降级不是事故），但必须可见 |
| 事件响应 | 情报同步本身已是降级安全的：`sync_intel_sources()`（`:656`）在三个环境变量都没配时直接返回 0 且不联网，不存在「拉取失败就整个扫描失败」的路径 |

本机实测读数（真实索引）：

```
total = 4455   duplicates = 0   duplicate_ratio = 0.0
components = 4651   component_coverage = 1.0
by_severity = {medium: 1659, critical: 1563, high: 1217, low: 16}
critical_high_ratio = 0.624   index_age_days = 0.0
ok = true   reasons = []        # --strict ⇒ rc=0
```

---

## 5. 已知缺口与残余风险

| 缺口 | 说明 | 影响 | 处置 |
| --- | --- | --- | --- |
| 无区域开关 | 没有 region/residency 配置项 | 无法一键声明「只在境内端点推理」 | 按 §2 盘点 + §3 逐条收口；如需按区域切换，用 `AI_MODEL_CONFIGS` 换端点即可 |
| 白名单不覆盖模型直连 | 模型请求是否被拦取决于三个消费点 | 白名单可能被误解为「总闸」 | §2.1 已如实标注；真正的收口是 `AI_MODE=0` |
| prompt 可能携带目标正文片段 | AI 辅助判定需要上下文 | 目标数据会离开本机 | `llm_prompt_scrub`（`settings.py:212`）在唯一出口做等长掩码；不带 Cookie 由 `REPORT_INCLUDE_COOKIE` 控制 |
| 指标端点无鉴权 | 改成 `0.0.0.0` 即对外开放 | 指标泄露 | §3.3 已标注；默认绑回环 |
| 情报 QA 阈值是经验值 | 500 条 / 30% 覆盖率等 | 阈值未必贴合所有部署 | 阈值集中在 `_QA_*` 常量（`cve_index_builder.py:698-702`），改一处即可 |

相关文档：出网白名单与工具治理见 `docs/SUPPLY_CHAIN.md`，提示内容管控见
`docs/MODEL_DISCLOSURE.md` §4，数据保留与销毁证明见 `docs/DATA_RETENTION.md`。
