# `RECON_BUDGET_FLOOR_S` 与 `DEEP_RECON_TIMEOUT_S` 耦合 ⇒ 轻档位也降不下来

- **原始位置**：`src/vulnclaw/ai/v100/orchestrator.py::_recompute_phase_budget`（recon 分支）
- **定案日期**：2026-10-07
- **性质**：配置**耦合**缺陷（非"某变量写错"）。它让"最小工作量端到端验证"在生产 `.env` 下**物理上不可能**，
  是当天两次验证超时的直接根因。

## 现象

生产 `.env`（有意为之，见下）：

```
RECON_BUDGET_FLOOR_S=1500
DEEP_RECON_TIMEOUT_S=1200
```

用户想跑最小验证：`--profile low-noise`（最轻档）+ 极小靶标。
期望 recon 很快跑完，**实测日志恒定**：

```
[deadline] recon 阶段预算(自适应): 1500s
```

⇒ 无论靶标多小、档位多轻，recon 阶段都排 1500 秒（25 分钟）。

## 根因：两个变量被 `max()` 绑在一起

```python
_floor_seed = float(settings.recon_budget_floor_s or 480)   # .env: 1500
_inner      = float(settings.deep_recon_timeout_s or 600)   # .env: 1200
_floor_seed = max(_floor_seed, _inner + 300.0)              # ← 耦合点
#            = max(1500, 1500) = 1500
```

`max()` 是 2026-09-21 为修「内层 > 外层」矛盾而**故意**加的
（见 `2026-09-21-inner-outer-timeout-contradiction.md`）—— 那个 `max()` 本身是对的，
问题在于**它让两个变量失去了单独调节的能力**。

⇒ **只压 `RECON_BUDGET_FLOOR_S` 是无效的**：设成 40 也会被 `_inner + 300 = 1500` 顶回去，
日志仍打 1500。这正是"改了配置却毫无变化"的假绿形态。

⇒ 实测唯一有效的配方是**同时**压两个：

```bash
DEEP_RECON_TIMEOUT_S=40 RECON_BUDGET_FLOOR_S=40# → 地板 40+300 = 340s
```

## 为什么不能简单把生产值调小

`.env` 里 `DEEP_RECON_TIMEOUT_S=1200` 与 `RECON_BUDGET_FLOOR_S=1500` 是**有意为之**，
注释里写了实测依据：公网大站（13,742 模板的 nuclei、katana 多波、静态收割）必然超 600s，
3/5 站命中 `⏱️ [SH17.1] 阶段超时: recon`。砍掉它等于让生产扫描静默漏检。

⇒ 所以**不能**把默认值调小，**只能**让"用户显式表达意图"成为一条独立的收紧通路。

## 修法：档位墙钟作为 recon 上界（只在显式选档时生效）

`ScanProfile` 新增 `recon_budget_ceiling_s`（`None` = 不设上界 = 生产默认），
`effective_recon_ceiling_s()` 缺省取该档位的 `scan_timeout_s`。

语义：**档位承诺了 900 秒墙钟，recon 就不该排到 900 秒之外。**

```python
# orchestrator::_apply_scan_profile（仅当用户显式 --profile 时才走到）
self._recon_budget_ceiling_s = int(_ceil)
# 内层同步收紧，保持「外层 ≥ 内层 + 300」不变量
_st.deep_recon_timeout_s = min(_old_inner, max(60, _ceil - 300))

# orchestrator::_recompute_phase_budget（recon 分支）
_ceil = getattr(self, "_recon_budget_ceiling_s", None)
if _ceil and int(_ceil) > 0:
    _floor_seed = min(_floor_seed, float(int(_ceil)))   # 只收紧、不放宽
```

### 三个设计要点（都是"不许再踩坑"的约束）

1. **内层必须同步压。**
   只压外层地板 ⇒ 外层 900s < 内层 1200s ⇒ 深度侦察永远跑不满、外层 `wait_for` 先cancel
   ⇒ **正是 2026-09-21 那次事故的重演**（3048 条 Burp 流量刚入池就被掐）。
   故内层压到 `上界 - 300`，与生产的收尾余量口径一致。

2. **用 `min()` 而非赋值。**
   若某环境地板本就低于档位墙钟（小靶场口径 480 vs `low-noise` 900），
   赋值会把它**抬到** 900 —— 那是"放宽"，方向相反。`min()` 保证档位只收紧不放宽。

3. **默认逐位不变。**
   `_recon_budget_ceiling_s` 缺省 `None`，不选档位就不进分支 ⇒
   `max(floor, inner+300)` 原样保留 ⇒ **生产默认仍是 1500s，一个字节都没变**。
   收紧只在"用户显式选定档位"时发生（选档位本身就是显式意图）。

## 效果（生产 `.env` 不变的前提下）

下表数字**全部由真实 `_recompute_phase_budget` 产出**（不是手算），
并由 `tests/test_profile_and_recon_budget.py::TestReconFloorArithmetic` 逐格钉住。

| 档位 | 档位墙钟 | 内层（同步收紧后） | recon 阶段预算 | 外层−内层余量 |
|---|---|---|---|---|
| 不选档位（**生产默认**） | — | 1200s | **1500s**（不变） | 300s |
| `low-noise` | 900 | 600s | **900s** | 300s |
| `fast` | 300 | 60s | **300s** | 240s |

### ⚠️ `fast` 档余量 240s 而非 300s —— 这是**有意的取舍**，不是 bug

上界 300s 时内层被压到 60s 下界；若还要满 300s 收尾余量，外层需 360s > 上界 300s。
实现的优先级是**保安全（外层 ≥ 内层，绝不outer 先 cancel）、牺牲余量**：

```
fast 档：外层 300s / 内层 60s / 余量 240s
```

余量 240s 仍远大于收尾动作实测耗时（秒级到十秒级）。
守卫 `test_tiny_ceiling_trades_margin_not_safety` 把这个取舍钉成事实：
余量跌破 240s 就红。

>🔴 **本轮自我纠正**：本记录初稿把 `fast` 写成"360s（下界=内层60+300）"，
> 那是**错的**——初稿的测试里**手抄**了一遍地板算术（比实现多算一次 `max`），
> 于是fixture 报 340/360 而真实日志打 300。
> 这正是本项目反复吃亏的"**拿 fixture 冒充端到端**"（见 `TASK_SCOPED_CONFIG_20261006.md` 坑 B）。
> ⇒ 已改为**直接调用真实函数**断言，表里的数与日志同源。

## 遗留 / 已知取舍

- ⚠️ 极小上界（`fast` 的 300s）下「收尾余量 300s」无法满足（见上表）⇒ 实现保安全、牺牲余量（240s）。
- `deep`（墙钟 7200）等宽上界的档位：因为只取 `min()` 不放宽，地板仍是 `.env` 的 1500s，
  **不会被抬到 7200** ⇒ 生产默认口径在这些档位下完全不变。
- 内层收紧是**写全局 `settings`**（与既有的 `settings.max_scan_time = ...` 同一模式）。
  单进程单次扫描内无副作用，但若将来同进程内连续跑多个档位，需重置该字段（当前无此用法）。