# 架构改造：响应来源归属层（ResponseOrigin）+ 模板聚类

- **日期**：2026-11-02
- **起因**：2026-11-01 真实站点实测出的 FP 修完后，用户提出根本性质疑
- **状态**：已落地（2 个新模块 + 67 项测试 + 引擎接入）

---

## 1. 要解决的问题（用户原话结构）

> 修好一个新问题之后，1、2、3 能被识别但 4 坏了；修 1 之后 2 又坏了。
> 这种"跷跷板"是不是架构问题？规则类不可能做到完美，我先利用 AI 介入分辨。

我此前已经认同这个判断。这次是通过外部模型（GPT-6 Astra）获取独立技术意见，
它给出的判断比我的更准确。

**它的核心结论（原文要点）**：

> "修一个坏另一个"不是架构必然，但通常说明**当前检测器把"响应里出现某个字符串"
> 误当成了"漏洞成立"**。
>
> 跷跷板通常不是"人工规则这种方法必然失败"，而是：**多个检测器各自从同一份
> 低质量观测中独立下结论，且没有统一的响应分类、基线和证据等级。**
>
> 规则应该**解释实验结果**，而不是凭一个响应形态**制造实验结果**。

它给的具体解法：把 `response_origin` / `baseline_class` / `content_cluster`
变成**显式共享事实**，引擎读事实而不是各自猜。

**本次改造就是落地这条建议的前两层。**

## 2. 交付物

| 文件 | 职责 | 测试 |
|---|---|---|
| `src/vulnclaw/core/response_origin.py` | 判断「这份响应是谁生成的」（确定性纯函数，不调 LLM） | `tests/test_response_origin.py` 29 项 |
| `src/vulnclaw/core/response_clustering.py` | 模板指纹与聚类（把量压下来，AI 只处理真正不同的样本） | `tests/test_response_clustering.py` 38 项 |
| `src/vulnclaw/engines/http_engines.py` | `_looks_like_upstream_error_page` 改为委托共享层 | `test_engine_adversarial.py` 3 项 |
| `docs/design/RESPONSE_PROVENANCE_CONTRACT.md` | 接口契约（冻结版） | — |

合计 **67 项测试全绿**。

## 3. 设计要点（为什么这样做）

### 3.1 契约先行，冻结字段

开工前先写 `docs/design/RESPONSE_PROVENANCE_CONTRACT.md`，固定：

- `source` 是**封闭枚举**：`application` / `edge` / `generic_error` / `unknown`
- `confidence` 只用于排序，**不得参与"是否报漏洞"的布尔决策**
- 只有 `application` 允许作为应用层漏洞证据（`EVIDENCE_CAPABLE_SOURCES`）
- **`unknown` 不等于 `application`** —— 判不了就保持不确定，不得默认放行
- `edge` 只能用于**降级/排除**，不能用来确认漏洞

为什么会踩坑后特别强调最后一条：如果 `unknown` 被当成放行，那么"判不出来"
会退化成"照常报"，降噪层等于没做。

### 3.2 命名冲突（重要）

本层最初叫 `ResponseProvenance`，落地时发现项目里 `provenance` 一词**已被两个
语义占用**：

1. **证据出处**：`core/app_model.py` 的 `provenance`（observed/inferred/
   operator_asserted/unresolved）、`core/hypothesis.py` 的 `provenance_kind`
2. **OOB 来源一致性**：`core/oob_channel.py:815 _same_provenance`

再加第三种"响应由谁生成"会让维护者读错上下文 ⇒ 统一改名为
**`ResponseOrigin` / `response_origin`**。契约文件名保留历史命名（避免断链），
内文全部改名并在开头标注变更原因。

### 3.3 判据设计：多信号加权 + 反向信号压制

**明令禁止单条件判据**（契约原文）：不得写"文本含 Cloudflare 就判 edge"
—— 那样自建反代/自定义错误页会全失效，只是把问题挪了个位置。

实际实现用**五个维度**加权：

1. **状态码档位**：`>=500` 倾向网关；`449/530/529` 是基础设施专用码
   （应用框架不会产出这些码，故本身即硬证据）
2. **响应头指纹**：23 条跨厂商指纹（`cf-ray` / `x-amz-cf-id` / `x-served-by` /
   `x-iinfo` / `x-sucuri-id` / `x-varnish` / `x-azure-ref` …）
3. **错误页模板特征**：跨厂商的模板句 + 反代机制短语（`upstream prematurely
   closed connection` 这类）
4. **软件自我署名**：`nginx` / `Apache/2.4.x` / `Server at <host> Port <port>`
   出现在 4xx/5xx 正文里
5. **⭐ 应用层反向信号（反向否决）**：框架栈回溯 / 业务 JSON / 表单 / 会话
   Cookie / 实质正文量 ⇒ **硬否决 edge**

第 5 条是整套设计的核心防线：没有它，一个"4xx 就判 edge"的退化实现也能通过
全部正例（测试里专门用反向对照锁死这点）。

### 3.4 门控：≥2 个独立证据类别

`_edge_gate` 的三条放行路径：

| 路径 | 条件 | 覆盖形态 |
|---|---|---|
| 跨模态 | ≥2 类且至少一类不在正文，raw ≥ 0.50 | 头 + 状态码 / 头 + 模板 |
| 仅正文含署名 | ≥2 类且含 `signature`，raw ≥ 0.70 | Apache/nginx 默认错误页 |
| 仅正文无署名 | raw ≥ 1.00（至少 3 处独立命中） | CF 409 那种多句命中的模板 |
| 非标准码 | 非标准码 + 任一佐证，raw ≥ 0.60 | 530 这类 |

"单条品牌名 / 单条短语永远过不了门" —— 这是"不用单条件判据"的机械保证。

### 3.5 模板聚类：两个被测试抓出来的真 bug

`response_clustering.py` 的归一化只能抹**实例变量**，不能抹**模板骨架**。

**bug 1**：`host:port` 原替换成 `<host>:<port>` ⇒ 同一份 CF 错误页「回显 `x.com`」
与「回显 `x.com:8443`」被拆成两簇。改为统一替换 `<host>`。

**bug 2**：小数规则尾界用 `\b`，而 `0.0123s` 的 `s` 是单词字符、`\b` 在 `3` 与
`s` 之间不存在边界 ⇒ 整条匹配失败、耗时原样残留成实例变量。且
`\b\d+\.\d{2,}\b` 会把 `1.18.0` 切成 `<num>.0` 造成半抹。改为
`\b\d+\.\d{2,}(?!\d)(?!\.\d)`。

**顺序有硬约束**：日期必须先于数字（否则 `2026-11-01` 的年先被吃掉、日期规则
认不出整段）；域名必须先于数字（否则 `reflection-test-123456.com` 变成
`reflection-test-<num>.com`，域名规则失效、30-vhost 场景整条失效）。

**文件名豁免**：`index.php` / `style.css` 等 40+ 扩展名白名单不抹。否则
`Not Found: /index.php` 与 `/admin.php` 会被错并 —— 那正好是历史误报源。

**加密力度不对称**（刻意接受的取舍）：**漏聚只多花一次判断的钱，错聚会把
"这份响应是谁生成的"结论错误复用，直接产生误报。** 所以拿不准的一律保留为
分簇依据。

## 4. 验证

| 项 | 结果 |
|---|---|
| `response_origin.py` 测试 | 29 passed |
| `response_clustering.py` 测试 | 38 passed |
| `test_engine_adversarial.py` host_header 3 项 | 全绿 |
| `test_engines_core.py` | 全绿 |
| **benchmark 回归** | **368 TP / 25 FN / 0 FP / 189 TN / 1 SKIP**（与改造前**逐项一致**） |
| `FIXTURE_DETECTION_RATE` | 0.9364（未变） |

**benchmark 逐项未变是本次最关键的验收**：说明引入共享层**没有放宽也没有收紧**
任何既有判定的净效果（这是"改造架构不能悄悄改变结论"的底线）。

## 5. 与旧判据的对比（`_looks_like_upstream_error_page`）

| 形态 | 旧判据 | 新共享层 | 说明 |
|---|---|---|---|
| CF 409 RayID | edge | edge 0.96 | 一致 |
| CF 530 | edge | edge 0.98 | 一致 |
| 裸 500 空体 | **edge** | generic_error 0.85 | 旧：误判（空体凭空归因） |
| Apache 403 默认页 | **漏判** | edge 0.88 | 旧只认 CF 措辞 |
| Sucuri 403 仅头 | **漏判** | edge 0.76 | 新增 23 条头指纹 |
| 应用自产 500 栈回溯 | **edge** | application | 旧：误判（会把应用崩溃误报成基础设施问题） |
| 正常应用 200 | 不判 | unknown 0.30 | 一致（都不当证据） |

**旧实现"任何 `>=500` 一律 True"是有意去掉的**：应用自身崩溃同样返回 500，
一票定论正是契约点名的失败模式。

## 6. 已知薄弱点（如实记录）

1. **权重与档位是定性判断，未用真实语料做 ROC/PR 校准**。
   benchmark 基线只验证了"净效果不变"，没有验证"真实站点上的判别力"。
   若后续真实站点测试暴露偏差，需要重校准的是常数，不是判据结构。
2. **厂商品牌/指纹表是穷举式的，必然不完备**。新 CDN 或企业自研网关会落到
   `unknown`（然后按 unknown 处理 = 不排除、不升级，退化到旧行为，不会变坏）。
3. **域名一律抹** ⇒「仿冒 CF 页只改厂商域名」（`cloudflare.com`→`cloudflare.net`）
   会被**并簇**。文本层无法区分"回显的 host"与"模板里的厂商常量"；要保住
   30-vhost 复用就只能接受这个。方向是"错并"（会导致结论错误复用），是已知
   风险点中最需要真实语料验证的一处。
4. **`unknown` 占比无数据**。若真实流量里大量应用错误页落到 unknown，
   本层的降噪价值会打折。这一点只能靠真实语料统计才知道。
5. **20 万/512K 字符截断**：正文尾部特征会漏检（用固定前缀截断保确定性）。

## 7. 未做的事（明确边界）

- **LLM triage 层未接**。Astra 强烈建议「LLM 只做解释和排序证据，不做最终裁判」，
  且「只能把 application 降级为 unknown/edge，不允许反向升级」。
  本次只做了确定性层（①②），LLM 层是独立后续项。
- **只接入 `HostHeaderEngine` 一个引擎**。其余 95 个引擎的接入点清单由审计
  产出（`docs/reports/ENGINE_ORIGIN_AUDIT.md`），尚未逐个落地。
- **未做真实站点复测**。改造后的判别力需要在真实目标上验证（尤其薄弱点 3）。

## 8. 教训

1. **先写契约再写代码**。这次因为先冻结了字段/枚举/语义，三个并行实现
   （我 + 两个子代理）才能在命名冲突后仍然可合并 —— 各自实现细节不同但接口一致。
2. **命名冲突要在落地前查一遍**。`provenance` 在项目里已用两种语义，`origin`
   才准确。改名成本远低于"两个含义混在一起后每次读代码都要猜"。
3. **"反向对照"是判据类测试的必需品**。只有正例的测试集，无法区分
   "真的在分类"和"无脑排除"。
4. **benchmark 逐项不变是架构改造的最低验收线**。改造可以让代码更清晰，
   但**不允许悄悄改变既有结论** —— 否则你永远不知道下一轮红是改造引入的还是
   本来就有。
5. **子代理能抓到主代理漏掉的 bug**。`host:port` 与小数边界这两个真 bug
   是两个并行实现各自抓出来的，我单人做时没发现。

---

## 9. ⚠️ 追加事故：共享层"看着绿实际空转"（本档案最重要的教训）

### 症状

架构改造完成后：`py_compile` 通过、**67 项测试全绿**、benchmark 逐项不变
⇒ 我一度宣布"共享层已落地"。

**实际上共享层一次都没被调用。**

### 根因（两层）

**第一层：import 名字写错**

```python
from vulnclaw.core.response_origin import SOURCE_EDGE, SOURCE_GENERIC_ERROR
#                                          ^^^^^^^^^^^ 该模块**不导出**这两个常量
```

`response_origin` 导出的是 `SOURCES` **元组**（`("application", "edge", ...)`），
所以那行是 `ImportError`。

**第二层（真正的杀手）：`except Exception` 把它静默吞掉**

```python
try:
    from ... import SOURCE_EDGE      # ImportError
    ...
except Exception:                     # ← 吞掉，走 fallback 旧字符串表
    logger.debug("...回退保守判据")
    # 旧字符串表逻辑
```

于是**永久走 fallback**，而 fallback 的输出与改造前一模一样 ⇒ 测试全绿。

### 为什么这种失败比崩溃危险得多

| | 崩溃 | 静默降级（本例） |
|---|---|---|
| 何时暴露 | 立刻 | **永不** |
| 测试表现 | 红 | **绿** |
| 结论可信度 | "有问题" | **"已修好"是假象** |
| 排查成本 | 看 traceback | 需要**行为差异样本**才能发现 |

**发现方式**（这是唯一可靠的发现方式）：
构造**只有共享层能判对、旧 fallback 必判错**的样本，比对两者的结论：

| 样本 | 旧 fallback | 共享层 | 实测结果 |
|---|---|---|---|
| 应用自产 500 + 框架栈回溯 | `True`（误判为 edge） | `False` | 改造后仍是 `True` ⇒ **暴露空转** |
| Apache 403 默认错误页 | `False`（漏判） | `True` | 改造后仍是 `False` ⇒ **暴露空转** |

**"测试全绿"本身无法发现这个问题 —— 只有行为差异才能。**

### 修法

1. **import 改为从元组取值**：`from ... import SOURCES, classify_origin` +
   `_APPLICATION, _EDGE, _GENERIC_ERROR, _UNKNOWN = SOURCES`
2. **fallback 的 except 收窄**：`ImportError` / `AttributeError` **必须响亮抛出**
   （这类是"接线错误"，不可能是环境问题，静默掩盖等于掩盖 bug）：
   ```python
   except (ImportError, AttributeError) as _wire_err:
       logger.error(f"❌ response_origin 接线错误（不得静默降级）: {_wire_err}")
       raise
   except Exception:      # 只有真·运行时异常才回退
       ...
   ```
3. **新增守卫** `tests/test_origin_wiring_guard.py`（8 项）：
   - AST 检查：不得 import `response_origin` 未导出的名字
   - AST 检查：`try` 块里 import 了 `response_origin`/`response_clustering` 时，
     `except` 必须显式处理 `ImportError`/`AttributeError`
   - **行为差异证明**：用上面那两个样本断言共享层真的在起作用
     （空转时必红）
   - `unknown` 不得被当 edge 排除（契约要求）

### 守卫设计的踩坑（顺带）

首版守卫写成"凡 `try` 块含 import 就必须处理 ImportError" ⇒ 抓到 **7 处
合法的可选依赖懒加载**（`from vulnclaw.core.utils import x` 放 try 里、
导入失败就降级 —— 那是**正确设计**）。

⇒ 判据必须收窄：只盯 **本仓自己的接线模块**（`response_origin` /
`response_clustering`）。它们存在与否不取决于运行时环境，**只取决于 import
名字写对没有** ⇒ 一旦 ImportError 就是 100% 接线错误，必须响亮。

这正是本项目 2026-10-07 事故
`guards-text-matching-two-failure-modes.md` 记录的同型问题：
**守卫太宽会逼人改正确代码来迁就守卫（假阳性）。**

### 铁律（沉淀）

> **接线错误必须响亮，运行时异常才可降级。**
>
> 判据："这个模块在正常情况下是否一定可导入？"
> - 是（本仓自己的模块）⇒ ImportError = 接线错误 ⇒ **必须抛出**
> - 否（可选依赖 / 外部工具）⇒ ImportError = 环境差异 ⇒ 可以降级

> **"测试全绿"证明不了"新代码生效"。**
> 任何"委托/重构/接入"类改动，都必须配一个**只有新实现才能通过的行为差异样本**。

## 10. 审计报告带来的另两处修正

### 10.1 `unknown` 语义与契约冲突（已修）

首版实现 `return origin.source != SOURCE_APPLICATION` ⇒ `unknown` 也被排除。
契约明确写 `unknown → 照常判定（不排除、不升级）`。

**为什么契约是对的**（审计发现的真实后果）：
- 对 HostHeader 这种**弱证据**（纯子串回显），`unknown` 时保守丢弃是安全的
- 但对 **SSRF / OOB / RCE** 这类**强因果证据**（差分复现 / DNS 回连带回 /
  命令执行回显），`unknown` 时丢弃会**丢掉真漏洞** —— OOB 回连是**目标自己**
  发起的连接，与 CDN 无关

⇒ 修法：`_looks_like_upstream_error_page` 只回答"是不是 edge/generic_error"，
不再回答"是否允许上报"；`unknown` 返回 `False`（不排除）。

### 10.2 `cf-cache-status: dynamic` 被当成缓存证据（已修）

`http_advanced_engines.py:234` 原为 `if cf in ("hit", "dynamic")`。
**`dynamic` 的语义恰恰是"该响应未被 Cloudflare 缓存"** —— 把它当缓存证据，
与 2026-11-01 修掉的 `'max-age' in cc ⇒ 可缓存`（把 `max-age=0` 当可缓存）
是**完全同型**的错误：只看了字段出现过、没看字段的语义值。

修法：只认真正命中缓存的档位（`hit` / `hit-stale` / `hit-revalidated` /
`revalidated`）。

### 10.3 `input_business_engines.py:704` 最危险的一条（已修）

原判据 `if success >= 2:` ⇒ `severity=Critical`「业务逻辑-竞态条件(库存超卖)」。

**它判的是"该端点允许并发"，不是"存在库存超卖"**：
任何正常的无并发保护 REST 端点，10 个并发 POST 拿到 ≥2 个 200 是**完全正常**的
（电商下单接口本来就该接受订单）。只有「多个并发请求都成功**且总量超过库存上限**」
才叫超卖。而原实现**根本不检查库存总量**，也无任何基线对照。

**为什么比 2026-11-01 那个 Host 头 FP 更严重**：Host 头那条是 High，这条自评
**Critical** —— Critical 会直接排在报告最前面，一条假 Critical 会让整份报告的
可信度崩掉。且**反代的 200 兜底页会 100% 命中**这条。

修法（三层，缺一不可）：
1. **排除边缘/通用错误页**（共享事实层）—— 反代兜底 200 页是最常见触发源
2. **必须有库存语义证据**：响应里出现 `stock`/`库存`/`quantity`/`inventory`/
   `available`/`remaining`/`left` 字段
3. **必须超过库存上限**：成功次数 > 解析出的库存量，或库存降到负数

三层任一不满足 ⇒ 不产出 Critical（只记 debug 日志，不产出观测线索）。
`confirmed: True` 只在前两层都过之后才设。

## 11. 审计未完成的部分（如实记录）

子代理 C 的审计报告 `docs/reports/ENGINE_PROVENANCE_AUDIT.md`（48KB，77 条：
High 23 / Medium 46 / Low 8）**全部是静态判据推定，零实测命中**。

它的核心判断（我已认同并部分落地）：
> 真正该优先动手的是把**已有守卫铺满**，接入新引擎不是最优先的事。
> `HostHeaderEngine` 有 2 条、`CachePoisonEngine` 有 4 条判定路径完全没过
> `_looks_like_upstream_error_page` 闸 —— 11-01 修的是 `_test_host_reflection`，
> 同一个类里另外两个方法没修，`CachePoisonEngine` 整个类一个都没修。

**本次只修了 3 处（10.1/10.2/10.3），剩余的 High 条目未逐个落地。**
`CachePoisonEngine` 的 4 条判定路径仍未接入 —— 这是明确的待办项。