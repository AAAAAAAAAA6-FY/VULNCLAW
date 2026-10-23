# P1-4 AD 从枚举到攻击路径 —— 交付报告

> 执行对象：`_runtime_cache/handoffs/CODEBUDDY_P1_AD_PATH.md`（61,792 B / 1,126 行 / sha256 `0a110e7a…1ed2da`）
> 批次：B（批次 A 的两单已先串行完成）
> 执行时间：2026-10-11 · 仓库根 `C:\Users\39624\Desktop\pentest_platform`

## 0 提交

- **提交哈希**：**未提交**（遵守 AGENTS.md 铁律：只有用户明确要求才 `git commit`）
- **基线 HEAD**：`50c0d57`

⚠️ **工作区同时含有批次 A 两单的未提交改动**（`llm_security_engines.py` / `test_p3_batch2.py` /
两份夹具 / 两份交付报告 / `test_llm_top10_coverage.py`）。本单对**那些文件一字未改**。

**本单改动范围**：

| 文件 | 动作 |
|---|---|
| `src/vulnclaw/engines/ad_attack_path.py` | **新建**（纯计算模块，只 import `typing`/`__future__`） |
| `src/vulnclaw/engines/ad_enum_engine.py` | 改 5 处（R1/R2/R3.1-R3.5） |
| `src/vulnclaw/core/scan_profiles.py` | R6：新增 `ad-assessment` 档位 |
| `tests/test_ad_enum_guard.py` | R7：新增 **19** 条测试 |
| `tests/test_profile_and_recon_budget.py` | R6 触发：只改**比较集合**（见 §4） |
| `docs/reports/TEST_GAP.md` | 重生成（新增测试函数） |

## 1 §1.7 基线数字（动手前实跑留存）

| 项 | 任务书撰写值 | **我的实测** | 差异说明 |
|---|---|---|---|
| `tests/test_ad_enum_guard.py` 行数 | 816 | **816** ✅ | 一致 |
| `ad_enum_engine.py` 行数 | 450 | **450** ✅ | 一致 |
| 用例收集数 | 42 | **54** | ⚠️ 实际 42 个 `def test_`（非任务书说的 30），2 个 parametrize 展开 +12 |
| `ENGINE_REGISTRY` 引擎数 | 90 | **91** | ⚠️ `295c478`（2026-10-10，早于 HEAD）加了 `phishing_domain`；**本单不新增引擎** ⇒ 应保持 91 不变 |
| `UAC_DANGEROUS_BITS` | 7 条 | 7 条 ✅ | 一致 |

⇒ 两处差异**都不是回归**，是撰写方计数口径与当前时点的差异。已如实登记。

## 2 缺陷证据链（全部逐行核实，与任务书一致）

1. `computers` 查询**不请求** `userAccountControl` ⇒ 计算机账户委派位永远取不回来
   （真实域里无约束委派主要配在**计算机**上）
2. 委派判定只在 `users` 分支；`computers` 分支**只报操作系统名**
3. 判定只报"位被置了"，不判**账户是否禁用**、不判 `NOT_DELEGATED` 覆盖、
   缺 `TRUSTED_TO_AUTH_FOR_DELEGATION` 的"同现才算高危"区分
4. 未授权时 `logger.debug` + `return []` ⇒ **既不 warning 也不记账本**，
   计划书要求的"未授权 = BLOCKED"没有接线

## 3 各 R 条目的落地

| 条目 | 内容 | 验证 |
|---|---|---|
| **R1** | `computers` 查询补 `userAccountControl` / `servicePrincipalName` / `sAMAccountName` | `test_computers_query_requests_uac` + **零新增请求反向证明** |
| **R2** | 新增 `_UAC_NOT_DELEGATED`(0x00100000)、`_UAC_TRUSTED_TO_AUTH_FOR_DELEGATION`(0x01000000) | 5 个位值与 `ad_attack_path` 逐位相等 |
| **R4** | 新建 `ad_attack_path.py`（先写，因 R3 调用它） | AST 实测 `imports = ['__future__', 'typing']` ✅ |
| **R3.1** | import `analyze_ad_attack_paths` | 导入 OK |
| **R3.2** | `computers` 分支补委派判定 | `test_unconstrained_delegation_on_computer` |
| **R3.3** | `users` 分支加 `NOT_DELEGATED` 覆盖 | 行为变更，配反向对照 |
| **R3.4** | `_collect_principal` + 循环内收集 + 末尾调用分析 | 全绿 |
| **R3.5** | 未授权记 `record_blocked` | `test_unauthorized_scan_records_blocked` |
| **R5** | `tool_directory.yaml` **零新增** | 未声明 `kerbrute`/`nxc`/`netexec` ✅ |
| **R6** | 新增 `ad-assessment` 档位 | `test_profile_ad_assessment_exists` |
| **R7** | 新增 19 条测试 | 见 §4 |

**执行顺序**：R4（新建模块）→ R1/R2 → R3 → R6 → R7。
⚠️ 任务书警告的"先接 R1.3 再补 R2/R3 会 `NameError` 被 `except` 静默吞掉"
⇒ **已按"常量先落齐"规避**，落地后立即验证 `缺失: 无 —— 全部就位`。

## 4 验收（逐条真实输出）

### 验收 1：定向测试

```
python -m pytest tests/test_ad_enum_guard.py -p no:randomly
→ 73 passed in 14.88s
junitxml: {'tests': '73', 'failures': '0', 'errors': '0', 'skipped': '0'}
```

**54（改动前基线）+ 19（新增）= 73** ✅

```
python -m pytest tests/test_ad_enum_guard.py tests/test_profile_and_recon_budget.py -p no:randomly -q
→ 109 passed
```

### 验收 2：零新增流量（R1 的反向证明）

`test_search_call_count_unchanged`：一次 `scan()` 的 `search()` 次数 = **5**
（4 条 `_DEFAULT_QUERIES` + 1 次 machine-account-quota）。
⇒ 补**属性**没有补**查询**。

### 验收 3：`FIXTURE_BRANCH_GAP.md` 本轮不变

⚠️ **本单未改任何 finding type 字面量**，也未动 `tests/fixtures/engines/*.yaml`
⇒ 该报告不受影响（与批次 A 的 TOP10 单同理）。

### 验收 4：`TEST_GAP.md` 重生成 + 新鲜度守卫

```
python scripts/test_coverage_audit.py
→ TEST_FILES=252 TEST_FUNCS=3941 ENGINES=91 GAP=0 DEPTH=87
python -m pytest tests/test_generated_reports_guard.py -p no:randomly
→ {'tests': '14', 'failures': '0', 'errors': '0'}
```

### 验收 5：变异测试（铁律 12）—— **8/8 KILLED**

| 变异 | 被哪条测试抓住 |
|---|---|
| M-AD1 AS-REP 不看账户是否禁用 | `test_asrep_path_suppressed_when_account_disabled` |
| M-AD2 无约束委派不看 NOT_DELEGATED | `test_not_delegated_suppresses_delegation_path` |
| M-AD3 协议转换单独置位也报 | `test_protocol_transition_alone_is_not_reported` |
| M-AD4 特权成员不再升级 severity | `test_privileged_member_upgrades_severity` |
| M-AD5 adminCount 孤儿不看特权组 | `test_admincount_orphan_requires_not_privileged` |
| M-AD6 evidence 去掉诚实声明 | `test_evidence_carries_honesty_disclaimer` |
| M-AD7 R1 回退（去掉 userAccountControl） | `test_computers_query_requests_uac` |
| M-AD8 R3.5 回退（不记 blocked） | `test_unauthorized_scan_records_blocked` |

变异全部还原，逐字节核实：`ad_attack_path.py 还原干净 = True`、`ad_enum_engine.py 还原干净 = True`。

## 5 未完成 / 有疑问

1. **未提交**（遵守铁律）。
2. ⚠️ **R6 触发了 `test_profile_and_recon_budget.py` 的红灯** —— 任务书已预警。
   **处理（按 §R6 指示：只改比较集合，不改测试语义）**：
   - 改了 `tests/test_profile_and_recon_budget.py:106` 附近的 **预算比较集合**
     与 **并发比较集合**，各自排除 `_SPECIALIZED = {"ad-assessment"}`。
   - **理由**：`ad-assessment` 是 **专用单引擎档位**（`engines=("ad_enum",)`、
     `budget_requests=50`、`concurrency=1`），它只发 LDAP 查询，
     与"**通用**扫描档位里谁最轻"不是同一条比较轴。
   - **语义未变**：「`low-noise` 必须是**通用**档位里请求预算/并发最低的」仍被断言。
   - 代码里已写明：将来有第二个专用档位时一并加进 `_SPECIALIZED` 并说明。
3. 🔴 **我踩了一个坑（自己发现并修正）**：`_DEFAULT_QUERIES` 的顺序是
   **users / groups / computers / trusts**，我第一版按字面猜成
   `users/computers/groups` ⇒ 4 条测试假红。已修正并加注释"不要按字面猜下标"。
4. **残余（任务书已声明的已知边界）**：base64 编码场景不适用；本模块不做图数据库，
   `attack_path` 字段当前**零图消费者**（见 §6 边界）。

## 6 边界（**如实登记，不许拔高**）

- ✅ 做：**纯计算**的跨查询关联。输入是 `ADEnumEngine` 已在内存里的目录条目。
- ❌ 不做：任何利用动作。不请求票据、不做认证尝试、不跑 `kerbrute`/`nxc`、
  不导出 BloodHound 数据。**已有 `:415`/`:419` 的 SMB 空会话保持原样未动**
  （那是历史待裁决项，本单绝不新增同类动作）。
- ❌ 不做：真正的图数据库 / 图可视化。**产出的 `attack_path` 字段当前全仓零消费者**
  ⇒ **不许**把"节点结构"说成"攻击图已建成"。
- ❌ 未实现 `--allow-ad-exploit`（属利用层，本单零新增流量，没有利用动作可授权）。
- ❌ 未声明 `kerbrute`/`nxc`/`netexec`/`bloodhound` 到 `tool_directory.yaml`
  （§R5 理由：声明一个不调用的工具正是本项目的形式主义）。
- **未对任何真实域控执行过验证**（全部用 `_FakeConn` 记录型假连接）。

## 7 待裁决

1. 🔴 **承接批次 A**：`FIXTURE_HEALTH.md` 的 `BAD=0 → BAD=1`
   （`llm_agent_injection::kb_unauth_write_accepted` 因 KB 闸门默认关而"未检出"）。
2. 🔴 **承接批次 A**：`_probe_tool_hijack` 是否上闸门。
3. 🔴 **承接批次 A**：`is_danger_allowed` 不覆盖 `compliance_mode`。
4. **本单遗留**：`ad_enum_engine.py:415/:419` 的 **SMB 空会话**（`conn.login("", "")`）
   **会在目标上产生认证日志**。历史裁决原文：「在目标上产生认证日志/域控留下票据请求即攻击」。
   ⇒ 本单**绝未新增**同类动作，但既有这条仍是**待裁决项**。
5. **`ad-assessment` 档位是否要进 `PRIORITY_P0/P1`**：本单按任务书只设 `engines=("ad_enum",)`，
   未定级 ⇒ 一旦有人显式选其它档位，它不参与调度。是否要定级请裁决。

## 8 交付状态

- 代码改动：**完成**（R1/R2/R3/R4/R5/R6/R7 全部落地）
- 验收：**全部通过**；变异 **8/8 KILLED**；变异全部还原（逐字节核实）
- **未提交** —— 等待验收方独立复核
- 未跑全量回归（遵守工作单纪律）
