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
## 附录：el_injection 第三次复核（2026-12-06 14:34）

- preview.studio.arc.io 当前状态：CF 边缘返回 error code 1016（Origin DNS error）——CF 边缘节点都解析不到该子域源站记录，系统 DNS 与 8.8.8.8 同样无 A 记录。子域已从 DNS 撤下（扫描时 12-06 07:10 仍存活）。
- 结论：el_injection 复核通道永久关闭（目标下线），维持 pending_review 终态，无法升级亦无法证伪。
- 主域 studio.arc.io 200 正常（72530B 渲染页），?id=${7*7} 直连探测无模板回显——主域无 el 注入面。
- 本轮判定方法：CF IP 直连（curl --resolve）绕本地 DNS + SNI 保持原域名；1016 是 CF 自己的错误码，证明请求已到达 CF 边缘但源站记录缺失。

## 附录 2：SSRF-OOB 复核（RV-0004，2026-12-06 14:35）

- 同 payload 重发（q=http://sr414260...oast.pro/）：主域 200 正常渲染页 72530B，与基线无差异回显——注入点未见行为变化。
- OOB 通道验证：oast.pro 本机不可达（interactsh 服务被墙），本机无自建外带服务器，长轮询复核在本机环境无法闭环。
- 结论：维持 pending_review（oob_no_callback），需外部 OOB 基建（Interactsh 自建/VPS）才能完成真复核。若未来有 VPS：重发 payload + tcpdump/HTTP 日志监听 120s+ 即可终判。

## 附录 3：suppressed SPA 兜底项沙盒子域复核（RV-0029 等 20 项，2026-12-06 14:37）

- 沙盒子域 i9mtkjjppxye46kwxaojm.preview.studio.arc.io：CF 边缘 403 Forbidden (9B) 稳定复现，全浏览器头（UA/Accept/Accept-Language）不变——CF WAF/Access 层硬拒，非 UA 指纹问题。
- 与 preview.studio.arc.io 主子域 CF 1016（Origin DNS 下线）合并结论：全部 preview 沙盒环境已关闭外部复核通道。
- studio round2 可本地复核项全部收口：el_injection=子域下线 / SSRF-OOB=本机缺外带基建 / suppressed 沙盒=CF 403。64 项 pending 中无一项可在当前环境升级 confirmed。后续动作需：VPS（OOB 基建）或等待目标方开放沙盒。
