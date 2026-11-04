> ⚠️ **命名变更（2026-11-02）**：本层原名 `ResponseProvenance`，因项目里 `provenance` 一词
> 已被占用为**证据出处**（`core/app_model.py` 的 observed/inferred/operator_asserted/unresolved、
> `core/hypothesis.py` 的 `provenance_kind`、`core/adjudication.py` 的
> `external_agent_provenance`）以及 **OOB 来源一致性**（`core/oob_channel.py:_same_provenance`），
> 为避免第三种语义混淆，统一改名为 **`ResponseOrigin` / `response_origin`**。
> 语义明确：**这份 HTTP 响应是谁生成的**（应用 / 边缘中间层 / 通用错误页 / 未知）。
# ResponseOrigin 接口契约（冻结版）

> 2026-11-02 制定。**所有实现方必须严格遵守本文件的字段名、取值、语义**，
> 不得自行改名或增加必填字段。契约变更须先改本文件并通知全部实现方。

## 为什么有这一层

2026-11-01 真实站点实测暴露的根因不是"某条规则写错了"，而是
**多个引擎各自从同一份低质量观测独立下结论，没有共享的"这份响应是谁生成的"这一事实**：

- `HostHeaderEngine` 把 Cloudflare 边缘错误页回显的 Host 名判成 High「Host 头反射」
- 同一批 `Cache-Control: private, max-age=0, no-store` 被四处缓存判据判出互相矛盾的结论
- `_probe_virtual_hosts` 对"任意 Host 返同一页"的目标 30 条全误报

Astra（GPT-6）的技术判断原文：**"跷跷板"不是规则数量问题，而是规则放在了错误的层级——
规则应该解释实验结果，而不是凭一个响应形态制造实验结果。**
它给的核心解法是：把 `response_origin` / `baseline_class` / `content_cluster` 变成
**显式共享事实，引擎读事实而不是各自猜**。

本契约就是那个"共享事实"的类型定义。

## 数据契约

### `ResponseOrigin`

```python
@dataclass(frozen=True)
class ResponseOrigin:
    source: str                    # 必填，见 Source 取值
    confidence: float              # 必填，0.0~1.0
    evidence: tuple[str, ...]      # 必填，人类可读的判据理由，≤8 条，每条 ≤120 字
    needs_manual_confirmation: bool  # 必填
    template_id: str               # 可选，模板簇指纹；空串表示未聚类
    decider: str                   # 必填，谁判的："deterministic" / "llm" / "unknown"
```

### `Source` 取值（**封闭枚举，不得扩展**）

| 值 | 语义 | 能否作为应用层漏洞证据 |
|---|---|---|
| `application` | 目标应用自身代码/框架生成 | **能** |
| `edge` | CDN / WAF / 反向代理 / 负载均衡等**上网链路中间层**生成 | **不能** |
| `generic_error` | 无法归因的通用错误页（如裸 404 模板、空 body） | **不能**（除非另有应用层证据） |
| `unknown` | 证据不足，判不了 | **不能**（保持不确定，不自动排除） |

**⚠️ 关键设计约束（来自 Astra 的判断，也是本契约的核心）**：

1. `unknown` **不等于** `application`。判不了就保持 `unknown`，**不得默认放行**。
2. `edge` **只用于降级/排除**，**不得**用来"确认漏洞"。
3. 有强因果证据时，`edge` **不得静默删除**该结论 —— 只能标记 provenance 冲突（见下）。

### 与现有 finding 的交互（**不改变 finding schema**）

引擎拿到 `provenance` 后按此规则处置：

```
provenance.source == "application"       → 照常判定（不额外限制）
provenance.source == "edge"              → 
    若该 finding 只有「弱证据」（子串命中/长度差异/纯回显）⇒ 丢弃，不产出
    若该 finding 有「强因果证据」（差分/多次请求复现/OOB 回连/跨身份）⇒ 产出，
        但必须带 finding["origin_conflict"] = True 与 evidence 说明
provenance.source == "generic_error"     → 同 edge
provenance.source == "unknown"           → 照常判定（不排除、不升级）
```

**"强因果证据"的判定不归本层管**，由各引擎自己声明（finding 里带
`confirmed` / `is_candidate` / `rce_confirmed` / `oob_confirmed` / `exploit_verified`）。

## 模块边界（防止三个实现方互相踩）

| 模块 | 归属 | 职责 |
|---|---|---|
| `core/response_origin.py` | **子代理 A** | 产出 `ResponseOrigin`（确定性判据，**不调 LLM**） |
| `core/response_clustering.py` | **子代理 B** | 产出 `template_id`（响应模板聚类），供 A 复用 |
| `engines/base.py` | 集成方（我自己） | 提供 `engine.provenance_of(status, text, headers)` 便捷入口 |
| 各引擎 | 子代理 C 产出清单，我落地 | 按上面「与现有 finding 的交互」规则处置 |

**A 与 B 的依赖方向**：A **可以**调用 B（`template_id` 由 B 算），B **不得**依赖 A。
若 B 尚未就绪，A 必须能用 `template_id=""` 正常工作（**不得因 B 缺失而崩**）。

## 确定性要求（可回归）

`ResponseOrigin` 的产出**必须是纯函数式、可复现的**：
- 同一 `(status, text, headers)` 输入 ⇒ **必产出相同结果**（无随机、无时间依赖）
- 不得发起任何网络请求
- 不得读写全局可变状态（模板缓存的读写须线程安全且有界）
- **不调 LLM**（LLM triage 是后续独立层，仅可覆盖 `decider="llm"`，且只允许把
  `application` 降级为 `unknown`/`edge`，**不允许反向升级**）

这样才能保证：`benchmark.py` 的 368 TP / 25 FN / 0 FP 基线可复现。

## 已知必须覆盖的 FP 场景（验收用例）

以下三条是 2026-11-01 真实实测踩到的，**实现必须能正确分类**：

### 场景 1：Cloudflare 边缘错误页回显 Host

```
status = 409
text   = <html><head><title>Error | reflection-test-123456.com | Cloudflare</title></head>
         <body><h1>Bad request syntax</h1><p>Cloudflare Ray ID: 8a1b2c3d4e5f</p></body></html>
期望：source="edge", confidence >= 0.9, needs_manual_confirmation=False
```

### 场景 2：Cloudflare 530 Origin DNS error

```
status = 530
text   = <title>Origin DNS error | admin.example.com | Cloudflare</title>  (8248 bytes)
期望：source="edge", confidence >= 0.95
```

### 场景 3：真正的应用层回显（**不得**被判成 edge）

```
status = 200
text   = <html><body>Requested host: evil.com</body></html>
期望：source="application" 或 "unknown"（**绝不能**是 "edge"）
```

场景 3 是**反向对照** —— 没有它，"全部判 edge"这种退化实现也能通过场景 1/2。

## 禁止事项

- ❌ 不得把 `source` 扩成自由字符串（必须用封闭枚举）
- ❌ 不得让 `confidence` 参与"是否报漏洞"的布尔决策（只用于排序/展示）
- ❌ 不得在判据里引入"目标是不是 example.com"这类**按域名硬编码**的旁路
- ❌ 不得为了通过验收用例而写"文本里含 Cloudflare 就判 edge"这种单条件判据
  —— 那样自建反代/自定义错误页会全失效，等于把问题挪了个位置
