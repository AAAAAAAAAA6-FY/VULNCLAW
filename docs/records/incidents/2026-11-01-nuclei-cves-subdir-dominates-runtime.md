# 事故：`nuclei` 的 `http/cves` 子目录独占全部运行时间（2026-11-01）

## 症状

`-nmhe` 修好「提前退出」之后，nuclei 在平台路径下**真的开始全量扫描**，但耗时
从假成功的 9.3s 变成 **398.7s**（`_runtime_cache/metrics/tool_usage.jsonl`
`duration_ms=398647`），远超 `nuclei_community_timeout_cap=120` ⇒ 每一轮都撞
`⏰ [Tool] nuclei 超时 (120s)`。

## 定位过程

1. **先确认不是网速、不是并发**。`-rl 150 -c 100` 且只挂 `http` 一个协议子目录时，
   实测 **RPS 206 / 53.7s / 10205 请求** 跑完 —— 机器和靶场都不是瓶颈。
2. **再按模板子目录切分**（`_runtime_cache/tmp/nuclei_subset_matrix.py`）。同一端点
   `http://127.0.0.1:8791/api/safe`、`-severity critical,high`、`-nmhe`：

   | 用例 | 模板目录 | 耗时 | 请求 |
   |---|---|---|---|
   | A | `http` 全部，`-severity critical` | 32.2s | 3794/3763 |
   | B | `http/cves` | **362.9s** | 6726/6682 |
   | C | `http/vulnerabilities` | 7.5s | 1690/1689 |
   | D | `http/misconfiguration` | 4.5s | 669/669 |
   | E | `http/exposures` | 2.9s | 402/402 |

3. **再验证「去掉 cves 就够」**（`nuclei_subset_matrix2.py`）：`http` 下 16 个子目录
   （除 `cves`）合计 **17.7s / 3532 请求 / percent=100**。

## 根因

`http/cves` 一个目录就有 **4320** 条模板（`http/misconfiguration` 981、
`http/vulnerabilities` 961、`http/technologies` 917、`http/exposures` 707，其余都在
300 以下）。**占总模板量的 55%，且占全部扫描时间的 91%（362.9 / 398.7）**。
CVE 模板天生「一版一模板」，与子目录里其它「一类一模板」的语义模板是两种成本结构；
把它们塞进同一次同步扫描，等于让少数派撑爆预算。

## 修复

- 新增 `settings.nuclei_include_cve_templates`（默认 `False`，alias
  `NUCLEI_INCLUDE_CVE_TEMPLATES`）。
- `cve_nuclei.run_nuclei_async` 在展开 `http` 子目录时，默认剔除 `cves`，并把每个
  剩余子目录单独 `-t` 传入（日志 `🧬 [Nuclei] 模板按子目录细化加载 N 个（含 cves=False）`）。
- **`-nmhe` 必须先于这个改动生效**：不先修「30 个 host error 就跳过整台主机」，
  剔除 `cves` 只会让「假成功」来得更快，而不是让扫描变快。

## 验证

`_runtime_cache/tmp/nuclei_platform_probe4.py`（平台真实路径
`run_nuclei_async(..., timeout=120)`）：settings 实读
`rl=150 c=100 cap=120 per_host=120 tier=fast no_interactsh=True nmhe=True inc_cve=False`
⇒ **elapsed=18.6s / results=0 / `执行成功 exit=0 size=0B`**（此前 398.7s 超时）。

## 教训

- **「跑得慢」和「跑不全」是两个 bug，必须分别证明**。这一轮先修 `-mhe 30`（跑不全），
  再修 `cves` 目录（跑得慢）；只修其中任何一个，指标都会给出**反向的好看数字**。
- **按模板子目录拆开测**是唯一能把「慢」归因到具体内容的办法。看总耗时只能得到
  「很慢」，看不出是 4320 条 CVE 模板在拖。
- 默认值改动必须能一句话说清范围代价：现在默认覆盖 `critical,high` 的语义模板全量，
  CVE 需要显式开启或走 `-id` 定向复扫 —— 这个取舍要写进配置注释，否则下一个人
  会以为「默认就该扫全部」。

## 后续（未做）

1. CVE 定向复扫通道：拿到组件指纹后按 `-id CVE-xxxx-yyyy` 只跑相关模板，
   把 4320 条压到个位数 —— 这是「既要覆盖又不超时」的正解，本轮只做了剔除。
2. 把 `-stats` 的 `percent/requests/errors` 落进 `tool_usage.jsonl`，
   让「覆盖 4% 但 success=true」这种形态在指标层就暴露。
