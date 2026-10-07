# 修法交办：`agent_legs.py` 的 Trae 腿是**硬编码常量冒充探测结果**

> 性质：**只读分析**，本文档不含任何对 `scripts/agent_legs.py` 的改动
> 提交者：WorkBuddy（唯一写入者角色）｜接收：DSH
> 依据：DSH 自认的第 2 项错误（"把硬编码常量当探测结果汇报"）

---

## 一、缺陷定位

`scripts/agent_legs.py:202-204`（**未提交改动中**）：

```python
    # ---- Trae（新号到位前恒 SKIP）----
    result["trae"] = {"ok": False, "detail": "⛔ 暂不可用（2026-10-06 标记，待新号）"}
    _skip("trae", "积分不足，待新号（明日）")
```

三个问题，按严重程度递增：

| # | 问题 | 后果 |
|---|---|---|
| 1 | **不探测**：`ok` 与 `detail` 全是写死的，与环境无关 | 状态板显示的信息**不反映任何事实** |
| 2 | **文案已过期且不可自愈**："待新号（明日）"是 10-06 的判断，今天已是 10-08 | 明天再跑还是"明日"，**永远不会自己变** |
| 3 | 与**同文件既有约定冲突** | 见下 |

## 二、它违反了本文件自己刚立的规矩

DSH 在同一文件里刚刚（10-07）修过两个**同族**缺陷，并在注释里立了规矩：

- `:48-50` —— **"存在性"冒充"可用性"**（codex 腿）
  实测 `%APPDATA%\npm\codex.cmd` 存在但挂死 180s 超时
- `:42` —— **"状态字段"冒充"行为验证"**（codex 腿）
  实测 `login status` 的 `logged_in` 恒 False，但 CLI 实际能跑（80,041 tokens）
- `:180-181` —— 明确写下 codex/workbuddy 两腿的探测口径：
  **"存在性/运行性，不代表能力"**

⇒ **Trae 腿连"存在性"都没做**，却输出了一副"已探测、结论为不可用"的形态。
这在验收上比"明确说未探测"更糟：它让人以为有人**实际验证过**并得出否定结论。

## 三、本机实测（WorkBuddy 已核，2026-10-08 00:2x）

按 Trae CLI 的常见入口逐个查，**全部不存在**：

| 候选入口 | 结果 |
|---|---|
| `which trae` | 未找到 |
| `/c/npm/node_modules/@trae*` | 不存在 |
| `%APPDATA%/npm/*trae*` | 不存在 |
| `%LOCALAPPDATA%/Programs/Trae` | 不存在 |
| `%USERPROFILE%/.trae` | 不存在 |

⇒ **本机确实没有 Trae CLI**。所以当前那句"⛔ 暂不可用"的**结论碰巧是对的，
但它是写死的，不是测出来的** —— 这正是要修的地方：
**对的结论 + 错的来源 = 下次环境变了它不会变。**

## 四、建议修法

### 4.1 改成真探测（与 codex 腿同口径）

```python
    # ---- Trae ----
    # ⚠️ 2026-10-08 修：原先是**硬编码常量**（`ok=False` + "⛔ 待新号"），
    #    与环境无关 —— 状态板显示的信息不反映任何事实，且"待新号（明日）"
    #    永远不会自己变。这与本文件已在 codex 腿修掉的两个缺陷同族：
    #    「存在性冒充可用性」（:48）与「状态字段冒充行为验证」（:42）。
    #    ⇒ 改为**存在性探测**，并如实标注口径：**不代表能力**。
    trae_candidates = [
        Path(os.environ.get("APPDATA", "")) / "npm" / "trae.cmd",
        Path("C:/npm/node_modules/@trae/cli/bin/trae.js"),
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Trae" / "Trae.exe",
    ]
    trae_found = [str(c) for c in trae_candidates if c.exists()]
    if trae_found:
        result["trae"] = {
            "ok": True,
            "detail": f"发现入口 {trae_found[0]} · 存在性探测（**未做行为验证**）",
        }
        _skip("trae", "仅验证存在性，未做行为验证")
    else:
        result["trae"] = {
            "ok": False,
            "detail": "未发现 Trae CLI 入口（已查 npm 全局 / C:/npm / %LOCALAPPDATA%）",
        }
        _skip("trae", "未发现 CLI 入口")
```

**要点**：
- `ok=True` 时**必须**写明"仅存在性探测，未做行为验证"——
  否则就是拿"存在性"冒充"可用性"，又是同一个坑
- 失败文案写**查了哪几个位置**，而不是"待新号"这种无法自愈的话

### 4.2 若要真做行为验证

照 codex 腿的写法（`:138-149`）：`--version` + 实跑一次最小读取。
⚠️ 但**先确认 Trae CLI 是否支持非交互 `exec`**；若不支持，
就**如实标注"该 CLI 无可用的非交互探针 ⇒ 只做存在性"**，不要假装探过。

### 4.3 顺带修一处过期引用（建议）

`:54`：

```python
    "P0-2",  # 全量回归 7 → 0（tests=3751 failures=0，junitxml _runtime_cache/regression_confirm_20261007.xml）
```

该 junitxml **已被归档进 `_runtime_cache/misc_archive.zip`**（不在磁盘上了），
照 `docs/records/incidents/2026-10-07-regression-evidence-recycled.md` 的定案，
应改引**已入库的凭证摘要**：

```
"P0-2",  # 全量回归 7→0（tests=3751 failures=0）。
         # 原 junitxml _runtime_cache/regression_confirm_20261007.xml 已被过程文件归档
         # zip 走（见2026-10-07-regression-evidence-recycled.md）；
         # 该文件仍在 _runtime_cache/misc_archive.zip 内，SHA256 待核。
         # 现行验收凭证改用 docs/reports/REGRESSION_CREDENTIAL_*.md（含 sha256）
```

## 五、为什么不由我改

`scripts/agent_legs.py` 是**DSH 的未提交改动**（`git diff` 显示 113+/21-），
按本轮角色约定「DSH = 只读分析、不再改任何文件；WorkBuddy = 唯一写入者」，
但**同一文件上双写会互相覆盖** ⇒ 交由 DSH 自己改。

若你希望我代改，请明确授权 —— 我会在改完后
`git diff` 只包含上述三处、且不触碰其余 110+ 行既有改动。

---

## 六、附：这类缺陷的第5 次复发，值得单独立一条纪律

DSH 自己总结的"第 5 次同族缺陷"其实可以归纳成一条：

> **用「存在性 / 文本匹配 / 常量 / 状态字段」冒充「行为 / 语义 / 实际取值 / 能力」**

本项目已发生的实例：

| # | 冒充 | 真实判据 |
|---|---|---|
| 1 | `"x" in src`（文本） | 跑起来看值 |
| 2 | `shutil.which`（存在性） | `tool_available()` |
| 3 | `logged_in` 字段（状态） | 实跑最小调用 |
| 4 | `cand.exists()`（存在性） | 逐个行为探测取首个通过的 |
| 5 | 硬编码 `ok=False`（常量） | 真探测 |

⇒ 建议写进 WORKFLOW：**任何"探测/校验"类函数，
必须能回答"如果结论相反，它会输出什么"。** 答不出来 ⇒ 它是常量，不是探测。
