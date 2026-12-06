# IDOR Matrix — studio.arc.io（完整版：双会话对称腿已补）

- generated: 2026-12-05T15:35:40.159Z
- session: acctA + acctB 双活会话，身份已核验 distinct（/api/apps 互异）
- confirmed IDOR: **0**

## 双会话对称腿（本轮补齐）

| 方向 | 探测 | 结果 | 判定 |
| --- | --- | --- | --- |
| A→B | GET /api/threads?appId=<B 的 4 个 appId> | 200 `data:[]`（owner 域内空集） | no_leak |
| A→B | GET /api/messages?threadId=<B thread> | 404 Thread not found（scope 内不可见） | no_leak |
| B→A | GET /api/threads?appId=<A 的 2 个 appId> | 200 `data:[]` | no_leak |
| B→A | GET /api/messages?threadId=<A thread x2> | 404 | no_leak |
| 正控 | B 读自有 app / A 读自有 app | 200 返回真实线程数据 | 探测有效 |

## 单会话腿（round 4-5）

- reads 5 端点 authed=200/anon=401；writes ghost sandbox 403/409；sandbox-file-write 路径守卫先触发（400），7 种穿越形态被 WAF/守卫拦。
- 幂等/不变量/负向/跳步四面全绿；ghost appId 静默无操作（info 级）。

## 结论

- **studio.arc.io 未发现可提交的 IDOR/越权/业务逻辑漏洞（confirmed_idor=0）**。
- 资源授权模型：owner-scoped，对侧读取=空集/404，UUID4 不可枚举。
- app-share 需已部署 App；sandbox 面以 sandboxId 存在性检查为门。
- 静默成功语义（update/delete ghost → success:true）为唯一 info 级观察，无危害链。