# 2026-09-30 settings 注释与 Field 默认值相反 / 引用值过期

本文件合并**同一型问题**的四处注释：`config/settings.py:299`、`:367`、`:674`、`:760`。

- **原始位置**：`src/vulnclaw/config/settings.py:299`、`:367`、`:674`、`:760`
- **结论（半句"为什么"）**：多处字段注释写「默认关 = 零行为变更」，而 `Field` 默认值**实际是 `True`**（含义完全相反）⇒ 读注释做配置决策的人会得到**反向结论**；另有一处引用 `.env` 里已过期的值。

## 现象（逐条核实）

| 行 | 字段 | 注释原写 | Field 实际默认 | 真实语义 |
|---|---|---|---|---|
| 299 | `model_tier_routing` | 「默认关 = 零行为变更」 | `True` | **默认开启**：粗筛/分类走 cheap 档，验证/计划走 expensive 档 |
| 367 | `dual_agent_parallel` | 「默认关闭 = 零行为变更」 | `True` | **默认开启**：`agent_coordinator` 与 scan **并行**，不再串行追加 |
| 674 | `scan_param_mining` / `enable_param_mining` | 「默认关控成本」 | **两个都是 `True`** | **默认开启**。本环境实测：`.env` 设了 `SCAN_PARAM_MINING=false` ⇒ 消费侧实际关闭；`ENABLE_PARAM_MINING` 未被覆盖 ⇒ 探测侧实际开启（两侧开关确实可独立生效） |
| 760 | `recon_budget_floor_s` | 「`.env`: `RECON_BUDGET_FLOOR_S=900`」 | `480`（本地靶场口径） | `.env` 实际是 **1500**（值更严、无风险），原引用值已过期 ⇒ 删掉 |

## 根因

注释与默认值是**两处独立书写**的事实，没有一致性校验；而"默认关=零行为变更"是**模板化套话**
（新增开关时顺手复制），并不反映该字段的真实默认值。

⇒ 模板化套话 + 无校验 = 系统性反向文档。

## 反例 / 不这么做会怎样

- 只删掉错误注释：读者失去"默认值是什么"的说明，只能去看 `Field(...)`，可读性下降。
- 写成"默认值随 Field"这类同义反复：等于没写，也挡不住下次再错。
- 靠 code review 记着：新增字段是高频动作，人不可靠 ⇒ 必须**每次都对照 `Field` 实际默认值**写。

## 修法

逐条核实后**改写注释**，使之与 `Field` 默认值一致，并补上"若要真正关闭需显式设 `X=false`"
（`.env` 当前未覆盖本项这类**当前事实**）；过期引用值**直接删掉**，不留猜测值。

## 为什么这样修

- 注释的价值在**增量信息**（后果、如何关闭、当前 .env 状态），不在复述默认值；
  复述就会分叉，分叉就会反向。
- 明确写出"如何真正关闭"：这些开关的**默认开**是新行为，运维需要一条明确的关闭路径。
- 过期引用值宁删不改：`.env` 是会变的，注释里写死一个值必然过期；不写反而是对的。

## 原文摘录（迁移前逐字）

`src/vulnclaw/config/settings.py:299`：

```python
    # 2026-09-30 更正：本行注释原写「默认关=零行为变更」，与原 Field 默认值 True **相反**（经核实）。
    # 现值 True ＝**默认开启**：粗筛/分类走 cheap 档，验证/计划走 expensive 档。
    # 若要真正关闭需显式设 MODEL_TIER_ROUTING=false（.env 当前未覆盖本项）。
    model_tier_routing: bool = Field(True, alias="MODEL_TIER_ROUTING")
```

`src/vulnclaw/config/settings.py:367`：

```python
    # 2026-09-30 更正：上方原写「默认关闭=零行为变更」，与 Field 实际默认 True **相反**（经核实）
    # ⇒ 现值 True ＝**默认开启**（agent_coordinator 与 scan 并行，不再串行追加）。
    # 若要真正关闭需显式设 DUAL_AGENT_PARALLEL=false（.env 当前未覆盖本项）。
    dual_agent_parallel: bool = Field(True, alias="DUAL_AGENT_PARALLEL")
```

`src/vulnclaw/config/settings.py:674`：

```python
    # 2026-09-30 更正：上方原写「默认关控成本」，但两个 Field 的默认值**都是 True**（经核实）
    # ⇒ 默认开启。**本环境实测**：.env:305 设了 `SCAN_PARAM_MINING=false` ⇒ 消费侧实际**关闭**；
    # `ENABLE_PARAM_MINING` 未被 .env 覆盖 ⇒ 探测侧实际**开启**（两侧开关确实可独立生效）。
    scan_param_mining: bool = Field(True, alias="SCAN_PARAM_MINING")
    enable_param_mining: bool = Field(True, alias="ENABLE_PARAM_MINING")
```

`src/vulnclaw/config/settings.py:760`：

```python
    # ⚠️ 2026-09-30 更正：此处原写".env: RECON_BUDGET_FLOOR_S=900"已过期 —— `.env` 实际是
    #    **1500**（值更严、无风险），故删掉过期的引用值。Field 默认值仍是 480（本地靶场口径）。
    recon_budget_floor_s: int = Field(480, alias="RECON_BUDGET_FLOOR_S")
```
