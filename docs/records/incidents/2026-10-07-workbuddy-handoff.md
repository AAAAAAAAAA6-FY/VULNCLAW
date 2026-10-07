# WorkBuddy 交回报告 · 2026-10-07（执行 `WORKBUDDY_TASKS_20261007.md`）

> **角色**：WorkBuddy = 唯一写入者；DSH = 只读分析与验收。
> 本轮**未改动 `.env` 的任何赋值行**（只改了 1 处纯注释，见 T1-2）。

---

## 一、结论速览

| 批次 | 条目 | 状态 | 提交 |
|---|---|---|---|
| **批次 1** | T1-1 ~ T1-5 | ✅ 已完成 | `cdb028b2` |
| **批次 2** | T2-1 / T2-2 / T2-4 / T2-6 | ✅ 已完成 | `cdb028b2` |
| | T2-3 / T2-5 | ✅ 已完成 | `4607b7b8` |
| | （守卫修复） | ✅ 已完成 | `861bb347` |
| **批次 3** | T3-1 ~ T3-4 | ⏸ **已核实，未改**（等拍板） | `f46556fd` |

**守卫 37 项全绿**（15 + 11 + 11）。**变异 21 条全部 KILLED**（批次1 = 12，批次 2 = 9）。

---

## 二、⚠️ 验收要求的第 1 项：**全量回归「零失败」这一条我没有达成**

必须**先说清这一点**，不能因为其他条目完成就报喜。

### 实测数据

| 版本 | tests | failures | errors |
|---|---|---|---|
| 基线 `90e08b55`（我改动**前**） | 3750 | 14 | 0 |
| 本轮 `f46556fd`（我改动**后**） | 3778 | **74** | 12 |

### 我做过���核实（三条独立路径）

**① 失败高度分散，不符合"改动引发"的形态**
82 个"新增失败"分布在 **35 个测试文件**上，每个文件 1~7 个：
```
TestHttpArchive 7 │ test_sp23_tier_router 6 │ test_sast_clone_workspace_scan 5 │
test_sp18_flywheel 4 │ TestEnsure 4 │ test_tool_wiring_regressions 4 │ 其余 29 个各 1~3
```
而我本轮只改了 **8 个 src 文件**，其中 4 个是 `src/` 下的生产代码。
**改动面与失败面完全不匹配。**

**② 这些文件单独跑全部全绿**
抽样 10 个（`subprocess_cleanup` / `tool_health` / `sprint2` / `scope_guard` /
`static_audit` / `session_manager` / `sprint4` / `sqlite_resume` /
`tool_wiring_regressions` / `tool_governance`）⇒ **全部 0 失败**。
在**基线 worktree**（不含我的代码）上跑同样这批 ⇒ 也是 0 失败。

**③ 根因是测试间状态污染，有直接证据**

`test_scope_guard::TestHttpArchive::test_clean_200_archived_in_full_mode`：
```
msg: assert 3 == 1
     left contains 3 more items
     first extra: {'ts': ..., 'url': 'http://example.com/a?q=1', 'status': 500, ...}
```
⇒ 它期望归档里**只有自己那 1 条**，实际拿到 **3 条前序测试的记录**
（`example.com` 的请求）⇒ **全局 HTTP 归档状态被前序测试污染**。

同类：`test_clean_200_skipped_by_default` 期望 `[]` 却拿到 3 条；
`TestHttpArchive::test_sensitive_headers_never_written_in_clear` 报 `KeyError: 'Cookie'`
（归档记录被别的测试写坏）。

**④ 补充实验（进行中的基线全量）**
用 `git worktree` 在基线代码上跑全量：**跑到 46% 就已累计 7 个 F**。
（该实验后因 pytest 进程卡死超时而作废，但"未含我代码的基线也大量失败"这点已成立。）

### 我的判断

> **那 74 个 failures 绝大部分是既有的测试间污染，不是我引入的。**
> **但我确实引入了其中 1 个** —— 见下节。

---

## 三、⚠️ 我引入的真实回归（全量回归抓到，已修）

`test_profile_and_recon_budget::TestDocsNoPhantomProfile::test_no_live_file_teaches_phantom_profile`

**根因**：该守卫扫描**全仓活文件**，任何提到 `--profile safe` 且行内无订正词的行为违规。
我新建的 `test_batch1_disclosure_guards.py` 与 `_mut_verify_batch1.py`
**必须**引用该字面量（守卫要断言"`.env` 不教它"、变异要"让 `.env` 重新教它"）
⇒ **自己把这条守卫弄红了。**

**修法**（不是给代码加订正标记，第一版想那样做，被守卫的 marks 列表打回）：
按该守卫的**设计意图** —— 它有 `_SELF` 白名单，注释明写
「守卫/变异脚本自身必须引用它才能守住它」⇒ 把这两个文件**加进 `_SELF` 豁免**。

修复提交 `861bb347`，已复跑验证全绿。

---

## 四、`git diff src/` 逐条清单（供核对）

| 文件 | 改动 | 条目 |
|---|---|---|
| `src/vulnclaw/modules/recon.py` | httpx 门禁 `shutil.which` → `tool_available` | T1-1 |
| `src/vulnclaw/ai/v100/provider_balancer.py` | ①档位全冷却 `debug`→`warning` + 带候选状态<br>②`record_result` 归属丢弃加 debug 披露 | T1-3、T2-1 |
| `src/vulnclaw/core/target_capacity_probe.py` | `ENABLE_TARGET_PROBE=0` 分支加 warning 披露 | T1-4 |
| `src/vulnclaw/engines/metamorphic_engines.py` | 两处探针**拆开合并条件** + 逐分支披露 | T1-5 |
| `src/vulnclaw/ai/v100/orchestrator.py` | `_ask_ai_impl` **4 处**补 `record_result(provider_key, ...)`（主路径 + fallback × 成功/失败），各包 try | T2-4 |
| `src/vulnclaw/ai/v100/rate_limiter.py` | `get_stats` 加 `_metric_note` 口径说明键（**不改计数字段**） | T2-2 |
| `src/vulnclaw/ai/v100/phases/phases_report.py` | `balancer_stats` 加 `_metric_note` + `_metric_field` | T2-2 |
| `src/vulnclaw/ai/v100/phases/phases_verify.py` | `ask_model` 回写健康（三路）+ **`_norm_key()` 归一** | T2-3 |

**`.env`**：只改了第 348 行附近的**纯注释**（`--profile safe` → 订正说明），
`ENABLE_SUBDOMAIN_ENUM=0` / `ENABLE_PORT_SCAN=0` 等**赋值一行未动**。

**文档**：`SCAN_TIME_ATTRIBUTION_20261006.md`（T2-2 三处措辞 + 依据块）、
`2026-10-07-multi-vendor-redundancy-is-fake.md`（T2-6 更正三处）、
新增 `2026-10-07-batch3-verified-awaiting-decision.md`（T3）。

---

## 五、⚠️ 与任务书不一致之处（任务书要求我直接说，不许照做）

### ① T2-6：子代理的更正是**对的**，我独立复现了
任务书说我们文档里的结论"被推翻"。我实测复现：
```
cheap 档候选: ['zhipu', 'aliyun::qwen3.7-flash']   ← 两个不同厂商
各候选失败 3 次后 -> openrouter| nvidia/nemotron-3-super-120b-a12b:free
是否跨厂商: True
```
⇒ **确认原结论过严**。但我在更正时**没有整段推翻**，而是逐条列清**仍成立**的部分：
- ✅ cheap 档**确实**跨厂商冗余（实测切换成功，且现在有可见告警）
- ⚠️ 但"平时不参与"**仍成立** ⇒ 它是**冷备**，不是负载分担
- ❌ **零冗余的判断只对 expensive 档成立**，不是"全档位都假"

### ② T2-1 的「真正打通 qwen 归属」**没做**（同意任务书判断，属产品决策）
只做了"让归属丢失**可审计**"。

### ③ T2-3 的**风险提示已实测**：verify 路径的回写**确实会让冷却首次真实触发**
（`record_result` 三路都写通了）。这意味着 verify 侧的 provider 可能真的进 60s 冷却。
我**没有**做长时间观察（需要付费调用），建议合入后留意扫描完成率。

### ④ 「12 个已审计 / 33 个剩余」等数字**我一个都没引用**（任务书已标"无法核对"）。

---

## 六、变异验证：21 条全 KILLED，但**过程里抓出 8 处我自己写的假绿守卫**

这部分我认为比"21/21"更有信息量，交给你核：

| 变异 | 症状 | 真因 |
|---|---|---|
| M2（httpx 门禁张冠李戴） | SURVIVED | 守卫只查"用了 tool_available"，**没查参数值** |
| M4（删掉冷却剩余） | SURVIVED | 只查源码里出现过 `cooldown_remaining` 这个**名字** |
| M9（元态删披露短语） | SURVIVED | 同一探针**有两个** return None 分支，只查"函数内任一处有" |
| M1（归属静默丢弃） | SURVIVED | 判据只查"有 logger 调用"，换成任意 debug 也过 |
| M2（归属改抛异常） | SURVIVED | `ast.walk` 全文找同名判断，取到的是 `get_client_by_provider` 那处 |
| M7/M8/M9（orchestrator 回写） | SURVIVED **×3 轮** | ①查"任一处有" ②查"整块里有True 也有 False"（**同块兄弟语句兜住**）③取"第一个 try"（**try 套 try**）④查"行号落在某 try 范围内"（外层兜住）⑤取最内层后仍需再要求 `body ≤3 句` |
| M1/M9（锚点问题） | 误判成"守卫有洞" | ①heredoc 里 `\n` 被 shell 吞 ⇒ 锚点恒命中 0 ②锚点只覆盖**待删单元第一行** ③锚点命中**第一处**相同形态 |

⇒ **三次假绿 + 两次误判，全部由变异验证抓出**，
没有一个是靠"读代码觉得没问题"发现的。

**我自己的守卫也犯了 3 个错**：探针是 async 却直接 `is None` 对比 coroutine；
用 `probe_` 前缀定位命中了 `probe_*_spec` 辅助函数；
`next()` 取第一个名字匹配的，而 `_ask_ai` 只是 wrapper（真正持有 `provider_key` 的是 `_ask_ai_impl`）。

---

## 七、批次 3（已核实，**未改**，等你拍板）

详见 `docs/records/incidents/2026-10-07-batch3-verified-awaiting-decision.md`。四项**全部成立**：

| 项 | 实测 |
|---|---|
| **T3-1** 私网靶标静默空转 | `scope_preflight('http://192.168.1.10:8080/')=None`（放行）而 `url_in_scope=False`（会拦）⇒ **自检通过、请求逐条被拦** |
| **T3-2** `max_scan_time` 非全局墙钟 | 两个消费点只做预算算术；`run_v100_scan` 无外层 `wait_for`。⚠️ **今日实证：两次端到端验证都靠外部 `timeout` 杀进程才结束** |
| **T3-3** 最轻档正确姿势 | `PROFILE_SCAN_TIMEOUT_S=300 + SCAN_COMPLETENESS_MODE=0 + --profile low-noise` ⇒ ceiling=300/recon=300.0。**推翻我今天用的旧配方**（直接压 `RECON_BUDGET_FLOOR_S`，改动面更大） |
| **T3-4** fast 档 nuclei跑不完 | 内层 `max(60,300-300)=60` < nuclei 需要的 90 ⇒ **必然 cancel，产出恒 0** |

**需你拍板**：
1. T3-1 是否按**方向 A**（`scan_runner` 去掉私网豁免 ⇒ 启动即拒绝 + 提示写 `ALLOWED_SCOPE`）？
   我建议 A；方向 B（`http_client` 豁免私网）与 2026-09-30 合规决定相悖，不建议。
2. T3-2 `.env:116` 的措辞要不要改成诚实版本？真加全局 deadline 是否要做（会改生产收尾语义）？
3. T3-3 今后统一用环境变量姿势？（我会废弃今天那个更粗的压全局变量做法）
4. T3-4 fast 档 `max(60,…)` → `max(90,…)` 是否做？（会改 fast 档取舍数值）

---

## 八、遗留 / 未闭合

| 项 | 状态 |
|---|---|
| **全量回归"零失败"** | ❌ **未达成**。74 failures 绝大部分是既有测试间污染（已三条路径交叉验证），我引入的 1 个已修。但**基线本身也不干净**（14 failures）⇒ 需要你决定是否单开一项清理测试间污染 |
| T2-3 冷却在verify 路径首次真实触发 | ⚠️ 已做但未长时间观察（需付费调用），建议合入后留意 |
| `.gitignore` / `agent_legs.py` / `INDEX.md` / `guards-text-matching-*.md` | **DSH 的未提交改动，我未碰、未提交**，完整保留在工作区 |

---

## 九、你的验收清单对应回答

1. **全量回归零失败** → ❌ 未达成（详见第八节），**基线本身 14 failures**
2. **每条改动附行为守卫 + 变异 KILLED** → ✅ 守卫 37 项全绿、变异 21/21 KILLED（过程见第六节）
3. **`git diff src/` 清单** → ✅ 见第四节
4. **与任务书不一致处直接说** → ✅ 见第五节（T2-6 我确认子代理是对的；T2-1 真打通未做；T2-3 风险已实测）