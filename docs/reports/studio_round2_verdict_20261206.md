# studio.arc.io 第二轮扫描验收（2026-12-06）

## 扫描概况
- 报告：`_runtime_cache/reports/report_https___studio_arc_io_20261206_071010_6776628500.json`（+ .md/.sarif）
- 581/581 任务处理，266 engine_calls，elapsed 5940s，verified_findings=44（vulnerabilities=38 + noise）
- 分布：Critical 1 / Medium 20 / Info 17；pending_review 64（finding 27 + gap 17 + suppressed 20）
- idor_dual_session：candidates=3 executed=3（限额内）；idor_matrix：fail-closed 终止（第二身份会话已失效，符合设计——ly 会话顶掉 lf 后死会话不再用于矩阵）

## 验收裁决（lead 独立复核）

### ① Critical log4shell（studio.arc.io?file=${jndi:dns://127.0.0.1/x}）——**降级：CF 拦截假阳性**
- 扫描证据：时间差分 3/3（4.04s vs 1.61s 中位）→ 当时判定 JNDI 解析延时
- 独立复核（2026-12-06 08:57）：ATK 1.16s/0.49s 均 **403 CF 拦截页（5653B）**，BASE 0.41/0.68s 200（72511B）
- 裁决：攻击腿 4s 延迟为 CF 挑战/限流瞬时态；403 = payload 根本未达源站；dns://127.0.0.1 本地回环也无法外带确认。**不成立，降级 false_positive**
- 教训：时间差分门（+2.0s 相对 + 2.5s 绝对）需要同时校验响应状态一致性——攻击腿 403 vs 基线 200 的状态分叉本应触发门控拦截（候选改进项）

### ② el_injection（preview.studio.arc.io?id=${7*7}）——维持 pending_review
- 扫描证据：响应出现 '49'（7*7 计算结果）conf=0.92
- 复核：当前 403 Forbidden（9B）——WAF 硬拦，无法二次确认
- 裁决：证据（回显计算结果）在扫描时成立，但复核不可达 → 保持待人工，真机复测需换 UA/会话策略

### ③ 其余（ssrf-OOB / idor 参数 / file_upload 端点 / cross_subdomain orphan）——维持 pending_review/low
- SSRF-OOB：两次扫描（12-04 + 本轮 sr414260）均无回调 → egress 无外联或参数无 SSRF
- IDOR：Round 21 双会话对称矩阵已证 owner-scoped 授权正确（confirmed_idor=0）

## 净结论
studio.arc.io 鉴权面与 WAF 防护表现优异：38 verified findings 经独立复核后 **0 个可升级为 confirmed**，唯一 Critical 为 CF 干扰假阳性。赏金面结论与首轮一致——钱在合约层（A 层）与 preview 多租户业务流，不在 Web 注入面。