# 数据保留与安全删除（DATA RETENTION）

> 口径：**「保留期」= 冷文件被合并/淘汰的触发条件，不是数据 N 天后自动蒸发**。
> 本项目的设计目标是「**不丢任何过程内容**」——冷文件被合并进归档而不是直接删掉，
> 只有三类东西会被删：工具缓存（可重建）、cookie jar 的超额部分、以及超过保留个数的滚动包。
> 说清这一点比给一个假的「30 天自动删」承诺更重要。
>
> 本文表格由 `python scan.py disclosure retention` 现场打印（数据源
> `src/vulnclaw/core/data_retention.py`），读数以命令为准。

对应 APTS 需求：**TP-015**（Data Retention and Secure Deletion，T2 MUST）、
**TP-016**（Data Destruction Proof and Certification，T3 MUST）。

---

## 1. 生成方式

```bash
python scan.py disclosure retention                      # 打印保留策略（参数 + 14 类产物 + 清理入口）
python scan.py disclosure retention --inventory           # 追加只读盘点：各目录冷/活文件数
python scan.py disclosure retention --compact             # **实际删除**，先建销毁凭证再删
python scan.py disclosure retention --compact --dry-run   # 只报不删（默认行为）
python scan.py disclosure retention --compact --receipt _runtime_cache/destruction.json
```

| 环节 | 代码位置 | 作用 |
| --- | --- | --- |
| 策略表 | `src/vulnclaw/core/data_retention.py:149` `retention_policy()` | 活读 6 个参数 + 14 类产物 + 清理入口 |
| 盘点 | 同文件 `:238` `runtime_inventory()` | 只读统计冷/活文件，不改任何文件 |
| 销毁凭证 | 同文件 `:286` `compact_with_receipt()` | **先建链再删**，删完回验 |
| 唯一删除实现 | `src/vulnclaw/core/utils.py:1652` `compact_runtime_artifacts()` | 全仓唯一真正 `os.remove` 的清理函数 |
| 旧名别名 | `core/utils.py:2217` `prune_runtime_artifacts` | 历史名，等价于上面那个 |

---

## 2. 六个保留参数（出厂默认 → 实测值）

| 参数 | 环境变量 | 默认 | 含义 |
| --- | --- | --- | --- |
| `runtime_junk_max_age_h` | `RUNTIME_JUNK_MAX_AGE_H` | 2 | 根目录杂项与临时件几小时后进入归档（扫描内实际用 0.5 小时更激进） |
| `runtime_keep_persistence` | `RUNTIME_KEEP_PERSISTENCE` | 3 | `persistence/` 保留的热文件个数，其余并入 `archive.zip` |
| `runtime_keep_cookies` | `RUNTIME_KEEP_COOKIES` | 4 | cookie jar 保留的热文件个数 |
| `runtime_live_grace_s` | `RUNTIME_LIVE_GRACE_S` | 3600 | 活文件保护窗口：mtime 在窗口内的文件一律不动 |
| `runtime_roll_max_mb` | `RUNTIME_ROLL_MAX_MB` | 256 | 单个归档体积上限（MB），超过即滚动打包；`0` = 不轮转 |
| `runtime_roll_keep` | `RUNTIME_ROLL_KEEP` | 2 | 滚动包保留个数 |

字段声明位置：`src/vulnclaw/config/settings.py:852-857`（前四个）与 `:939-940`（后两个）。
`runtime_roll_max_mb` 的存在原因写在字段注释里——`metrics/http_archive` 的 jsonl 曾无上限追加，
单文件涨到 70 GB 量级；`runtime_roll_max_mb=0` 可以彻底关掉轮转（不推荐）。

### 2.1 归档保留策略的三个关键设计

1. **先写后删**：归档写入并 flush 校验成功后才删源，中途异常保留源文件（`core/utils.py:1743` `_append_text`）。
2. **活文件保护**：mtime 新于 `live_grace_s` 的文件一律不动——运行中的轮次正在读写 Burp 桥、
   当前轮 DB、cookie jar 与缓存（`_is_live`，`core/utils.py:1705`）。
3. **超预算只告警不删**：`_prune_rolls_by_budget()`（`core/utils.py:1952`）保留最近 `keep` 个滚动包，
   其余**只 logger.warning**。这是 2026-10-06 起明确写入代码的取舍——「**不丢数据**优先于「不超预算」」。
   理解成本更高，但与项目的核心承诺一致，故保留。

---

## 3. 产物保留分类（14 类，全部有真实代码对应）

> `class` 列的语义：`merged-on-cold` = 冷文件并入归档后删源；`hot-kept` = 留 N 个热文件其余归档；
> `count-capped` = 只按数量上限删最旧；`rolled-by-size` = 体积超阈滚动；
> `rebuilt-cache` = 可重建缓存直接删；`read-only` = 禁止触碰。

| 产物 | class | 归档目标 | 形式 |
| --- | --- | --- | --- |
| `logs/scan_*` | merged-on-cold | `logs/all.log` | 文本顺序追加（0 字节壳直接删） |
| `metrics/metrics_*.json` | merged-on-cold | `metrics/all.jsonl` | 每文件一行 JSON |
| `http_archive/*.jsonl` | merged-on-cold | `http_archive/all.jsonl` | 原生行追加 |
| `agent_decisions/*.jsonl` | merged-on-cold | `agent_decisions/archive.zip` | zip（按名可读回） |
| `dag_dead_letter/*.jsonl` | merged-on-cold | `dag_dead_letter/archive.zip` | zip（按名可读回） |
| `baseline/*.json` | hot-kept | `baseline/archive.zip` | zip（保留最新 1 个热文件） |
| `ir/*.json` | hot-kept | `ir/archive.zip` | zip（保留最新 1 个热文件） |
| `persistence/*` | hot-kept | `persistence/archive.zip` | zip |
| `cookies/*.json`（认证素材） | count-capped | **（永不 zip）** | 平台按域名读回 jar 决定本轮认证态，归档包不是读取路径 |
| `reports/poc/*` | merged-on-cold | `reports/poc_archive.zip` | zip |
| `reports/report_*` | merged-on-cold | `reports/reports_archive.zip` | zip（滚动归档，dashboard 读归档） |
| 根目录杂项 + `*.tmp/.bak/.old/*.lock` | merged-on-cold | `misc_archive.zip` | zip |
| `ruff/` 与 `pytest/` | rebuilt-cache | （直接删除） | 可随时重建的工具缓存，非过程记录 |
| `tools/`（nuclei 模板库等 1.4 万+ 文件） | read-only | （禁止触碰） | 能力本体，不是过程产物 |

### 3.1 cookie jar 为什么永不归档（重要例外）

这是 2026-09-22 事故的直接修复：`cookies/archive.zip` + 删源后，归档包**不是读取路径**，
下一轮只能对着 zip 里的壳扫描（只剩 1 键 `boxsessid`，`GET /` 返回 3496 B 兜底壳），
扫描静默退化为「壳上扫描」。真实代码见 `core/utils.py:2118-2125`；事故记录见
`docs/records/incidents/2026-09-22-auth-material-archived.md`。
所以 cookie jar 只做数量上限（默认保 4 个），**超出部分直接删最旧的**，不产生归档包。

> 本文写作过程中还发现 `compact_runtime_artifacts` 的 docstring 合并表仍写着旧的 zip 行为，
> 与真实代码矛盾——已定点修正（`core/utils.py:1672`），并由 `tests/test_disclosure_retention.py` 守卫。

---

## 4. 清理入口（5 个，全部真实存在）

| 入口 | 种类 | 做什么 | 代码 |
| --- | --- | --- | --- |
| `vulnclaw disclosure retention --compact` | CLI | 手动触发无损合并；**默认 dry-run 只报不删**，加 `--compact` 才落盘 | `core/data_retention.py::compact_with_receipt` |
| 扫描启动时自动调用 | 程序入口 | `compact_runtime_artifacts(junk_max_age_h=0.5, live_grace_s=60)` | `scan_main.py:755-757`（在 `_run_scan_with_exit_cleanup` 内） |
| 扫描收尾时自动调用 | 程序入口 | 同一次合并，扫描结束再跑一遍 | `scan_main.py:1055-1060`（在 `main` 内） |
| `compact_runtime_artifacts()` | 程序入口 | 唯一真正执行删除的函数 | `core/utils.py:1652` |
| `count_runtime_files()` | 只读盘点 | 统计过程文件数（豁免 `tools/`），瘦身后自证收敛 | `core/utils.py:2220` |

> **没有独立的 `cleanup` 子命令**。真实入口只有上表这五个——`compact_with_receipt` 是本次新增的
> CLI 包装，但删除逻辑仍然复用 `compact_runtime_artifacts`，不造第二套删除实现。
> 造第二套就等于造一条「静默失能」的分叉路径（历史事故模式）。

---

## 5. 销毁证明（TP-016）

TP-016 要求「销毁可证明」。本项目用**先建链再删 + 删后回验**实现：

```
compact_with_receipt(receipt_path=..., dry_run=..., secret=...)
  ├─ _collect_doomed_files()   # 逐条对照 utils 真实 pattern，sha256 + size 全部待删文件
  ├─ build_receipt_chain()     # core/audit_receipt.py:39 链式收据
  ├─ compact_runtime_artifacts()  # 真正删除
  └─ verify_receipt_chain()    # core/audit_receipt.py:79 回验，逐条 record_hash + chain_root
```

**凭证结构**（`core/audit_receipt.py`）：`entry_i.receipt_hash = sha256(entry_{i-1}.receipt_hash ‖ sha256(record_i))`；
`chain_root` 是最后一条的 `receipt_hash`。删改收据里任何一条记录，重算后 `chain_root` 都对不上。
配 `--secret` 时附带 HMAC，收据具备「来源可证」属性。落盘用「先写 `.tmp` 再 `os.replace`」，
避免读到半截文件被误判成篡改。

实测（真实 CLI 调用）：

```
python scan.py disclosure retention --compact --dry-run
  doomed_file_count = 0     # 本机确实无待合并冷文件（logs 下是 *.err，reports 下是 code_audit_*）
  verified = true, verify_reason = 'ok'
  receipt.meta.kind = 'data_destruction'
```

> `doomed_file_count = 0` 是**正确行为**，不是静默空转：`_collect_doomed_files()` 逐条对照
> `compact_runtime_artifacts` 的真实 pattern（`logs/scan_*`、`metrics/metrics_*.json`、
> `http_archive/*.jsonl`、`reports/report_*` …），本机这些 pattern 一个都不匹配。
> 非空路径已用临时 fixture 验证过（见 §5.1）。

### 5.1 待删清单匹配规则

`_collect_doomed_files()` 必须与 `compact_runtime_artifacts` 的 pattern **完全一致**，
否则凭证里会出现「声称要删但其实没删」或「删了但凭证里没记」的偏差。已修一个真实 bug：
排除归档目标自身时原来写 `fp in exclude`（拿全路径比裸文件名，永不相等），
导致 `http_archive/all.jsonl` 被列进待删清单；已改为 `os.path.basename(fp) in exclude`。

---

## 6. 已知缺口与残余风险

| 缺口 | 说明 | 影响 | 处置 |
| --- | --- | --- | --- |
| 无按时间的强制删除 | 没有「7 天后删」这种时间型策略，只有冷热 + 数量 + 体积三种触发 | `_runtime_cache` 会持续增长直到体积轮转触发 | 体积轮转 + 数量上限兜底；真需要时间型策略的部署方应把 `_runtime_cache` 放到有配额/生命周期策略的卷上 |
| 归档无过期 | `archive.zip` 与滚动包不会因为「旧」而被删 | 长期运行仍会涨 | `_prune_rolls_by_budget` 只淘汰滚动包，不动单个 `archive.zip`；已知缺口 |
| 滚动包超预算只告警 | 磁盘紧张时可能超出 `runtime_roll_keep × runtime_roll_max_mb` | 极端情况下磁盘写满 | 明确取舍（§2.1 第 3 条）；告警已修复为能真正打出（2026-10-14 F821 静默失能修复） |
| 销毁证明只覆盖本次 | 凭证证明的是「这一次删了哪些文件」，不追溯历史 | 无法回答「三个月前那次删了什么」 | 凭证落盘路径由调用方指定（`--receipt`），归档策略属使用方职责 |

相关文档：基座模型披露 `docs/MODEL_DISCLOSURE.md`、出网与数据主权 `docs/DATA_SOVEREIGNTY.md`、
第三方来源 `docs/SUPPLY_CHAIN.md`。
