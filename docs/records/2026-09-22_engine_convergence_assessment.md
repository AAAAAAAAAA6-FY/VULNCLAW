# 自研引擎收敛评估（2026-09-22）

> 结论先行：85 个自研引擎里只有 10 个在真目标上出过货。收敛方向不是"全删"，
> 而是 **① 重叠区让位（nuclei/Burp 主打，自研退出常驻池）、② 深度区加强（Burp 做不了的）、
> ③ 常驻池改"指纹驱动条件启用"**。

## 1. 数据事实（coverage.json 多轮累计）

| 指标 | 数值 |
|---|---|
| 注册引擎总数 | **85** |
| 真目标出货引擎（findings>0） | **10（12%）** |
| 零产出引擎 | **75（88%）** |
| 零产出但高消耗（ran≥100） | xxe ran=**115**、sqli ran=**102** —— 两个最贵的常驻引擎从未出货 |

### 出货榜（findings 降序）

| 引擎 | findings | 备注 |
|---|---|---|
| info_leak | 13 | 多数后来被 catch_all 闸门判为兜底壳误报（真出货更少） |
| security_headers | 8 | 静态检查，成本低，保留 |
| xss | 3 | ran=117，出货率 2.6%（且多轮在壳上扫） |
| ssrf | 3 | 均为 OOB 通道型 |
| cache_poison | 2 | |
| websocket_security / idor / open_redirect / dns_security / mobile_api | 各 1 | |

**口径 caveat**：多轮累计含认证修复前的"兜底壳"轮次（2026-09-22 定案：壳上扫描必零产出+误报），
零产出引擎部分归因于素材为 0 而非引擎本身无效。但即便打七折，88% 零产出仍然成立 ——
因为其中大部分引擎的检测逻辑与 nuclei 13786 模板 / Burp Scanner 高度重叠。

## 2. 四级分类

### A 级 —— 重叠区，退出常驻池（~35 个）

判据：nuclei 模板库/Burp Scanner 对同类检测的覆盖质量显著更高（特征库 + 维护投入），
自研实现只有"泛化 payload 打一遍"的水平，且实测零产出或低产出。

注入类（nuclei 强项）：`sqli` `xxe` `lfi` `rfi` `cmdi` `ssti` `nosql` `ldap` `xpath_injection`
`ssi_injection` `el_injection` `log4shell` `deserialization` `fastjson_deserialization`
`dotnet_deserialization` `shiro_rememberme` `struts2_ognl` `spring4shell` `view_state`

指纹暴露类（nuclei `technologies/exposures` 全覆盖）：`spring_actuator` `prometheus_metrics`
`container_platform_exposure` `container_security` `admin_console_exposure` `backup_file_leak`
`source_code_leak` `swagger_api_doc` `spring_cloud_gateway`

处置：**不删代码**（作为 nuclei 的 fallback 保留在注册表），但任务生成时默认不入池；
仅当 `nuclei 连续失败/不可用`（已有降级日志判据）时作为 fallback 启用。

### B 级 —— 保留（~15 个）

判据：Burp/nuclei 弱项或需要响应语义判断，成本低、有出货。

`security_headers` `cors` `host_header` `open_redirect` `cache_poison` `csrf` `jsonp_hijacking`
`hpp` `verb_tampering` `api_version` `api_security` `session` `auth_enumeration` `websocket_security` `dns_security`

### C 级 —— 深度区，加强投入（~10 个 + 配套层）

判据：Burp 与 nuclei **都做不了**（需要业务上下文/多步状态/双会话），这是平台的差异化价值，
资源应该从这里砍出来投到这里。

- `idor` / `idor_dual_session`（双会话对比 —— Burp Scanner 无此能力）
- `state_chain` / `sequence_chain` / `chain_planner`（多步业务链）
- `invariant_diff` / `metamorphic` / `deep_chimera`（差异不变量 + 去误报，直击"18 条 low_confidence"痛点）
- `race_condition`（需精确并发控制）
- `oauth` / `jwt`（业务逻辑态判断）
- 配套层：`param_mining`（参数挖掘+宿主闸门）、Burp 桥集成（素材/执行/OOB）、catch_all 抑制、
  `--resume-scan` 断点恢复、报告/去重管线

### D 级 —— 环境不匹配，条件启用（~15 个）

`mobile_api`（出货 1 但目标非移动端）、`graphql`（目标无 /graphql）、`file_upload`（无上传面）、
`websocket_security`（无 WS 时空跑）等 —— 全部改为**资产驱动条件启用**：
brief 里出现对应资产（WS 端点/graphql 端点/上传表单）才生成任务。零成本消灭空跑。

### 特殊处置

- `xss`（ran=117 出货 3）：**保留但降频**。反射型 XSS 与 nuclei headless/xss 模板重叠度中，
  自研价值在"DOM 静态分析"分支 —— 收敛到 DOM 型（Burp 的 DOM 扫描需 Pro 且对 SPA 弱），
  放弃泛化反射 payload 轰炸。
- `ssrf`：保留。OOB 通道（webhook）刚打通，是该引擎首次真正具备盲打闭环能力。

## 3. 行动项（按优先级）

1. **指纹驱动入池**（收益最大、零风险）：`engine_priority` 已按 tech_stack 分优先级，
   再进一步 —— A 级引擎在 `tech_lower` 不含对应栈时 priority=0（不生成任务），
   替代现在的"低优先级照跑"（本轮 1010 任务里大量打在不匹配栈上）。
2. **D 级资产驱动**：graphql/websocket/file_upload/mobile 由 brief 资产门控。
3. **A 级 fallback 化**：nuclei 不可用降级日志作为 A 级引擎启用信号（已有判据，接线即可）。
4. **C 级加强**：认证态全 Cookie 已修（本轮产出翻倍的直接原因），下一步把预算向
   idor_dual_session / invariant_diff 倾斜（这两个是最接近"赏金可提交"的产出形态）。
5. **xss 收敛到 DOM 分支**：反射分支与 nuclei 重叠，DOM 静态分析是差异化。

## 4. 预期收益（以本轮 1010 任务为基线）

- A 级不入池 + D 级门控 ⇒ 预计砍掉 **30~40% 任务量**（本轮 xxe/sqli 系 217 次 ran 全是零产出纯烧），
  省下的预算给 C 级深挖 → 同样 2 小时墙钟，有效覆盖密度提升而非下降。
- 队列去重 + 参数闸门（本轮已修）再叠一层去虚高。

## 5. 与"Burp 能力最大化"的关系

本评估是该战略的落地清单：广度检测交 nuclei（13786 模板）+ Burp Scanner；
平台只保留编排 + Burp 做不到的业务上下文深度；自研引擎池从 85 收敛到常驻 ~25 +
条件启用 ~35 + fallback ~25。
