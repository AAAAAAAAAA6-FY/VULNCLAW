# IDOR / 业务逻辑深化开发计划单（v1，2026-12-05）

> 目标：把扫描器从"注入面自动化机器"升级为"越权/逻辑类发现机器"，对齐赏金大盘 50%+ 的收入段。
> 原则：不重造已有轮子（IDOREngine 961 行 / IDOR_LADDER L1-L5 / biz_oracle 已在），只补真实缺口。
> 验收锚点：studio.arc.io 双会话（acctA/acctB cookie 已就绪）实测出 ≥1 条可复核发现，或如实记录"靶面干净"。

## 现状盘点（不返工的部分）

| 资产 | 状态 | 说明 |
| --- | --- | --- |
| `engines/auth_idor_engines.py` (961 行) | ✅ 复用 | ID 值识别/变异生成/diff 打分/AI 复核/角色扫描/垂直越权/路径段邻接 |
| IDOR_LADDER L1-L5 (settings 461-475) | ✅ 复用 | 第二身份自动获取：注册/受限字典登录/响应线索/会话复用/配置文档 |
| `core/biz_oracle/{identity_matrix,diff_oracle}.py` | ✅ 复用 | 身份矩阵 + 差分 oracle |
| `engines/business_logic_engine.py` (567 行) | ⚠️ 扩展 | 只有幂等+不变量；缺 race/workflow/负向测试 |
| 双会话 cookie 管线 | ✅ 已验证 | CDP 收割 (harvest_acct{a,b}_cookies.py, 9223/9224) → JSON → 注入 |
| `idor_role_cookies_file` 配置 | ✅ 存在 | settings.py:452——但**未打通 studio 双会话文件格式** |

## 缺口清单（要做的部分）

### G1 双会话 cookie 文件 → 扫描器直连（P0，0.5 天）
现状：IDOREngine 支持第二身份，但身份来源靠 LADDER 自动发现或手写 cookies 文件；
studio 实测证明 CDP 收割是最可靠来源，两者没接上。
做：`scripts/export_cdp_identity.py`（收割脚本产品化）→ 输出符合 `IDOR_ROLE_COOKIES_FILE`
契约的 identity_b JSON（domain/cookies/subject 标记）→ `identity_matrix` 接受文件身份作为 L0 优先来源。
验收：resolve_dual_identities 用 studio acctA/acctB 文件返回 IDENTITIES_AVAILABLE=2。

### G2 端点发现 → IDOR 候选管道（P0，0.5 天）
现状：/api/* 端点清单靠 JS 手工挖（Chat.client-*.js），26 端点清单已被磁盘清理。
做：`modules/recon.py` 增加 API 端点提取器：下载 JS bundles → 正则抽取 /api/ 路径 →
按"返回资源 ID 的端点优先"排序 → 喂给 IDOREngine 的 _extract_id_params。
验收：studio 重建 ≥20 端点清单并落盘为产物（不再被清理：放 docs/reports/ 而非 _runtime_cache/）。

### G3 双会话对照矩阵执行器（P0，1 天，核心新增）
现状：scan_with_roles/scan_vertical_privilege 存在但按 URL 逐点扫，没有"端点 × 会话对 × 资源 ID"矩阵编排。
做：新模块 `core/idor_matrix.py`：输入 = 端点清单 + identity 对（A/B/anon）+ 资源 ID 池（从各自会话 /api/apps 等收集）；
执行 = A 的会话读 B 的资源 ID（水平）+ B 读 A 的（双向对称验证，排除误报）+ anon 读两者（未授权）；
判据 = diff_score + 身份标记命中（_identity_markers）+ 双向一致性；
产物 = 每对端点一行矩阵结果，落 docs/reports/idor_matrix_<target>.md。
验收：studio 全矩阵跑完，结果落盘，发现/无发现均如实记录。

### G4 资源 ID 池自动收集（P0.5，0.5 天）
现状：studio 两账号都是空账号（data:[]）——没有资源就没有 IDOR 实体。
做：matrix 执行器启动时先以各自会话创建/收集资源（能自动创建的端点 POST 最小资源；
不能创建的记录 missing_entity 如实跳过）→ ID 池喂给 G3。
验收：acctA/acctB 各获得 ≥1 个资源 ID，或端点级"无法创建实体"台账。

### G5 业务逻辑引擎扩展（P1，1-2 天）
现状：幂等+不变量已覆盖；缺三类高频赏金逻辑洞。
做（按 ROI 排序）：
1. **负向测试**（amount<0 / count 超限 / 状态机逆序）：check_negative_values()，
   对写操作端点注入非法值对比响应语义（400 拒绝 vs 200 接受）。
2. **工作流跳步**（check_workflow_skip）：多步流程（注册→验证→激活）跳中间步直达终点，比对是否放行。
3. **并发竞态**（check_race）：同请求 N=5 并发重放（限速豁免：单靶 ≤10 请求，符合 H1 排除 DoS 条款），
   比对资源双花/重复创建。gate 在 idor_max_probes 同类预算闸下。
验收：三检查器单测 + 本地 lab 靶场（scripts/local_lab.py）各出 1 条模拟发现。

### G6 ReAct deep_dive 逻辑升级（P1，中期）
现状：deep_dive.py 只到参数级深挖，docstring 夸口 business logic 但无实现。
做：DeepDiveBackend 增加 logic 模式——把 G3 矩阵结果 + G5 检查器证据喂给 LLM 做二次研判
（缩小误报 + 发现矩阵扫不出的组合逻辑洞）。
验收：对 studio 矩阵结果跑一轮 AI 研判，产出研判记录。

## 排期与依赖

| 序 | 事项 | 依赖 | 工作量 |
| --- | --- | --- | --- |
| 1 | G1 cookie 文件直连 | 无 | 0.5d |
| 2 | G2 端点提取器 | 无（可与1并行） | 0.5d |
| 3 | G4 资源 ID 池 | G1 | 0.5d |
| 4 | G3 对照矩阵执行器 | G1+G2+G4 | 1d |
| 5 | G5 逻辑扩展 | 无（与3并行） | 1-2d |
| 6 | G6 ReAct 逻辑研判 | G3+G5 | 中期 |
| 7 | **studio 实测验收** | 1-4 | 全链路 |

总计 P0（1-4）≈ 2.5 天；P1（5）≈ 1-2 天可与 P0 尾段并行。

## 不做什么（防返工边界）

- 不重写 IDOREngine——已有 961 行能力只在编排层复用。
- 不做 DoS/速率类探测（H1 arc-bbp 项目规则明确排除）。
- 不做 token 暴力枚举（无影响类，H1 排除）。
- 不动注入面引擎（已饱和，且非本次目标）。
- 全部新配置走 settings.py 既有 IDOR 块风格（alias 大写环境变量），守卫补 tests/test_idor_matrix.py。

## 守卫与验收纪律（按 AGENTS.md）

- 每个新模块配 pytest 守卫：接线必须经公共入口（2026-10-18 教训：打桩测接线测不到接线）。
- 真实 HTTP 实测暴露的缺陷逐条记录进 memory（urlsplit/端口/配额/字段名 四缺陷模式复用检查）。
- 靶面干净=合法结论：0 发现也要落盘矩阵台账，禁止为出发现放宽判据（fail-closed 硬约束 A）。
