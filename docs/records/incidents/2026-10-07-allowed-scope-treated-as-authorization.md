# 授权范围越界：ALLOWED_SCOPE 被当成授权（2026-10-07 P0）

> 严重度：**P0（法律风险）**
> 状态：**已修 + 端到端验收通过**
> 相关提交：`2c4179e`
> 上游：`PHASE_BREAKDOWN_E2E_20261006.md`（本事故在闭合阶段台账时被实测抓到）

---

## 一、事故现象（实测，非推断）

跑最小端到端验证时，**靶标是本地回环**，日志出现：

```
[22:50:33] [INFO] [D2] 引擎目标域硬约束 ON: 主域=127.0.0.1 scope=['signup.ticketmaster.com']
[22:51:19] HTTP Request: GET https://signup.ticketmaster.com/_next/image "HTTP/2 400"
[22:51:21] HTTP Request: GET
     https://signup.ticketmaster.com/_next/image?q=%27+OR+%271%27%3D%271-- "HTTP/2 403"
```

- **35 条请求**打向 `signup.ticketmaster.com`（**第三方生产站**）
- 且**携带 SQL 注入 payload**（`' OR '1'='1--`、`AND '1'='2` 等）

⚠️ **为什么这是 P0 而不是功能缺陷**：
对未授权的第三方生产站发送注入 payload，可能构成
**刑法 285/286（非法侵入计算机信息系统 / 破坏计算机信息系统）** 的追责事由。
这是"声明≠执行"家族里**后果最恶性**的一例。

---

## 二、根因：上界被当成了授权

**阳性对照（可复现，三行）**：

```python
parse_scope()                            = ['signup.ticketmaster.com']
url_in_scope(越界URL, entries)           = True
_engine_task_target_allowed(self, task)  = (True, 'allowed_scope 白名单')   # ← 放行！
```

原实现（`phases_executor._engine_task_target_allowed`）：

```python
if main and (host == main or host.endswith("." + main)):
    return True, "主域/子域"          # ← 语义正确
entries = parse_scope()
if entries and url_in_scope(target, entries):
    return True, "allowed_scope 白名单"   # ⛔⛔ 根因
```

**语义错在哪**：

| | `ALLOWED_SCOPE` 的真实语义 | 代码误用的语义 |
|---|---|---|
| 是什么 | "**最多只许碰**这些域"（**上界**） | "**授权去扫**这些域"（**充分授权**） |
| 回答的问题 | 能不能碰？ | **该不该**碰？ |
| 后果 | —— | 白名单里**任何**域都能被发包 |

⇒ `.env` 里为了某次公网任务留下的 `ALLOWED_SCOPE=signup.ticketmaster.com`，
在**所有**后续扫描里都变成了"这张站可以被主动攻击"。

>🔑 **通用判据**：
> **"允许"和"被授权"是两件事。**
> 上界/白名单只能回答"能不能碰"，回答不了"该不该碰"。
> **把上界当授权 = 越权。**

⚠️ 附带说明：`[D2] 引擎目标域硬约束` 那个日志名有误导性——
它当时**只是打印** scope，并不真的约束任务。而真正的门
（`_run_one_task` 里的 `_engine_task_target_allowed` 调用）**是存在的**，
只是判定语义错了。所以"声明≠执行"在这一处表现为
**"门在那里，但门判错了"**。

---

## 三、修法：授权 = 上界 ∧ 显式目标（缺一不可）

```
① 上界：url_in_scope() 必须通过        （不得越出 ALLOWED_SCOPE）
② 授权：host 必须命中用户显式指定的目标  （self.target / 多目标集合，含子域）
```

⇒ `ALLOWED_SCOPE` 仍是**必要的**（防越出授权上限），但**不再充分**。

**fail-closed**：判定抛异常时一律拒绝（原有行为保持）。

### 保留原有能力（不能为了修P0 把正常功能弄坏）

| 能力 | 处理 |
|---|---|
| 多目标扫描（`--target` / `--target-list`） | 每个显式目标都进授权集合 ⇒ **不受影响** |
| 授权 apex 的子域 | 仍放行 ⇒ 子域枚举不受影响 |
| **同主机端口隔离** | **保留**（本地多靶场 8791 vs 8090 不串扫） |
| `ALLOWED_SCOPE` 未配置 | 不放行外域（fail-closed） |

⚠️ **修复过程中我自己引入过两处回归，由阳性对照矩阵当场抓出**：
1. 第一版把端口改成"必须一致" ⇒ `http://127.0.0.1/x`（默认端口）
   被 `target=http://127.0.0.1:18997/` **误拒**（原实现不拒）
   ⇒ 改为**与原实现同口径**：仅当两侧端口都**显式给出**时才比对
2. 改写时漏掉了 `_host_of` 辅助函数 ⇒ fail-closed 把所有用例变成"拒绝"
   ⇒ **假阴性**：测试"全红"其实是"全拒"。
   矩阵里主域用例仍 `expected=True` 却 `FAIL`，才暴露出来。

---

## 四、验收（三条判据全过）

| 判据 | 结果 |
|---|---|
| ①靶标 `127.0.0.1` + `.env` **保持原样** ⇒ 越界请求数 = 0 | ✅ **实测 0**（事故时 35） |
| ② 越界被剔除时有**可见计数**（非静默丢弃） | ✅ `_d2_dropped` / `_d2_dropped_hosts` + 累计数进日志 |
| ③ 合法 scope 内的扫描**不受影响** | ✅ 守卫 18 项全绿（含多目标/子域/端口/相对路径） |

### 可见性（防止"静默丢弃"）

- 日志：`[D2] 越界目标剔除（累计 N）: ...`
- 报告：`performance.scope_enforcement`

```json
{
  "enabled": true,
  "dropped": 7,
  "dropped_by_host": {"signup.ticketmaster.com": 7},
  "authorized_targets": ["http://127.0.0.1:18997/"],
  "allowed_scope": ["signup.ticketmaster.com"],
  "note": "ALLOWED_SCOPE 只是**上界**（最多只许碰这些域）；实际发包还需命中本轮**显式目标**。dropped>0 即表示有任务因越界被剔除（未发任何请求）"
}
```

---

## 五、守卫与变异

`tests/test_scope_enforcement.py` —— **18 项全绿**

⚠️ 阳性对照用**真实事故 URL**（原样含 payload），**不用自造样本**
（自造样本 = 拿 fixture 冒充端到端）。

变异 **M1~M11：11/11 KILLED**。

### ⚠️ 首轮变异 **M4 / M8 SURVIVED** —— 这才是本轮最有价值的部分

| 变异 | 改了什么 | 为什么旧守卫抓不到 | 补法 |
|---|---|---|---|
| **M4** | 移除上界判定（`if False and ...`） | 所有用例都**先被授权判定拒掉** ⇒ **永远走不到**上界那条分支 | 构造"**既命中授权、又越出上界**"的用例 |
| **M8** | `_d2_dropped = ...+1` 改成 `= 0` | 守卫只查 `_d2_dropped` 这个**名字出现过** ⇒ 计数恒为 0（= 静默丢弃）仍全绿 | 真跑 `_run_one_task`，断言计数**递增到 3** |

⇒ **新判据（已入MEMORY）**：
> **断言必须落在"值"上，不能停在"名字出现过"。**

这两条与今天早些时候的"跨文件守卫未执行"、"e2e 守卫路径写错导致一直 skip"
是同一族的**假绿**：*看起来在查，实际没查到*。

---

## 六、遗留（如实记录）

1. **`.env:348` 仍有 `--profile safe`** —— 按纪律未改 `.env`。
   ⚠️ 见 `2026-10-07-recon-floor-inner-timeout-coupling.md`：
   **`SCAN_PROFILE=safe` 是真的**（另一条轴），`--profile safe` 不存在。
   ⇒ 这是最后一条会误导人的活文档，**待用户决定**。
2. **webhook.site OOB 通道**：平台自身基础设施会向境外服务注册 token。
   它**不是被扫目标**，但确实出了境外请求，且不受 `ALLOWED_SCOPE` 约束
   ⇒ 是否纳入管控，**建议单独评估**。
3. **`.env` 的 `ALLOWED_SCOPE=signup.ticketmaster.com` 本身是否该改成别的**，
   属于授权配置决策，**留给你**。