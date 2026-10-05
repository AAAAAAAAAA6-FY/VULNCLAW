# 全流程排查报告（2026-09-22，基于 scan_20260922_014754 真实日志 4125 行）

> 方法：不改代码先诊断。全部结论来自本轮日志实证，按扫描阶段组织，标注严重级别。

## 阶段 0：启动/precheck（01:48）

✅ 无异常：认证 15 键 Cookie 注入、桥增量同步（3+4 域）、三供应商负载均衡均正常。

## 阶段 1：recon（01:48–01:59）

- 🟡 **01:53 就开始 429 降速（全程 84 次），反制限流触发 120 次** —— recon 爬虫对目标压力过大。
  目标（Cloudflare 防护强站）在 recon 阶段就已进入限流态，attack 阶段全程顶着限流跑。
- 🟡 进度行 QPS 恒 `20.0` —— 显示的是配置值而非实测值，限流环境下有误导性。

## 阶段 2：taskgen（01:59:48，9 秒完成）

- 🔴 **第三来源垃圾参数实证**（本轮已修，下轮生效）：`<%- name %>`×11、`<%- year %>`×11、
  `<%- period.value %>`×11、`<%- month.getName() %>`×7 —— 每个烧满 90s 超时。
- 🟡 **端点级任务截断 ×25**（"额度 N，保留前序端点"）—— 端点级额度不够，尾部端点整批没被测到（覆盖缺口）。
- 🟡 **越界域任务入队**：`fonts.googleapis.com/css?family=` 生成任务后由执行层 [D2] 才剔除
  （task_1012 等）—— taskgen 侧应先按 scope 过滤，省队列位。

## 阶段 3：attack（01:59–02:56，57 分钟，1010 任务）

- 🔴 **最重问题：305/1010（30%）任务 90s 超时判败不重试，全部是 engine_bundle 型**
  （`task.get('engine','unknown')` ⇒ unknown）。bundle 是 gather 并发多引擎 + 内部限流 2，
  在 429 降速环境下 90s（ENGINE_TASK_TIMEOUT_S）不够；且超时路径 `complete_task(success=False)`
  返回 None —— **bundle 内已跑出的部分结果一并丢弃**，一个 bundle 约 5 引擎 ⇒ 约 1500 次引擎检测机会系统性丢失。
- 🔴 **深度线候选枯竭**：IDOR-双会话 3 对身份×2 候选→0 发现；INVARIANT 差分 2 候选→0；
  PLAYBOOK 2 剧本→0。认证态 Cookie 已注入（产出翻倍的原因），但**候选提取层仍然太薄**
  —— 深挖引擎空转，这是"挖不到真洞"在 attack 层的剩余根因。
- 🟡 进度行"发现"数字抖动（110→49、63→29）：口径 = `len(findings)+len(_pending_verify)`，
  StreamVerify 批次摘取待验证队列瞬间骤降 —— **非数据丢失**（最终 138 为验证后口径），但日志严重误导。
- 🟡 **孤儿协程监控报警 200+ 次**（`[D1.1]`，age 最长 2598s）：栈集中 `aio.py:235`、
  `session_manager.py:596`、`phases_executor.py` —— 需甄别是真泄漏还是把常驻心跳协程误判为孤儿。
- 🟡 `Unclosed client session` ×1 —— 会话收口仍有漏网（`register_session` 覆盖不全）。

## 阶段 4：agent_coordinator（900s 预算）

- 🔴 **02:14:57 阶段超时跳过** —— AI 智能体协同深挖没跑完就被掐。attack 预算 10031s 很富裕，
  但该阶段固定 900s。与 305 个 bundle 超时叠加 ⇒ "深度"能力基本没兑现。

## 阶段 5：S1 深挖 + Burp 延迟收割（02:57+）

- 🔴 **Burp 候选提交路径没过 URL 闸门**（新发现的第四个垃圾漏点）：
  `content-removal/abuse?content_id=%3C%25-+content.getContentId%28%29+%25%3E`（模板片段直接提交）、
  `?utm_source=box&amp%3Butm_medium=...`（`&amp;` 实体双重编码）。`looks_like_template_url`
  只接了 `merge_endpoints`（端点池），`_collect_burp_candidates` 的提交路径没接。
- 🟡 提交 Burp 主动扫描的 19 个 URL 里含 `PB-1.0.0.dmg`（大文件）与 `reset-password`、
  `resend-activation-link`（敏感操作页）—— 浪费扫描预算且有合规风险（生产目标禁大流量/爆破）。

## 修复优先级

1. **bundle 超时预算**：`bundle 超时 = max(90, 引擎数 × ENGINE_TASK_TIMEOUT_S)`，
   且超时时返回已完成的子结果而非 None（止血 30% 任务报废）。
2. **Burp 候选提交闸门**：`_collect_burp_candidates`/`send_to_scanner` 前过
   `looks_like_template_url` + query 实体归一化。
3. **taskgen 侧 scope 预过滤**：非授权域端点不生成任务。
4. **深度候选层加强**：IDOR/INVARIANT 的候选提取从"端点池直取"扩展到带认证态的
   实际页面/JS/API 响应（本轮 0 发现的直接原因）。
5. **孤儿协程甄别**：监控先排除已登记常驻任务再报警。
6. **进度行口径**：验证摘取期间改显示 `findings + pending + in-flight`，避免数字跳水误导。
