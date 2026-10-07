# 事故：回归验收凭证（junitxml）被过程文件归档收走，事后不可复核

> 定案：2026-10-07｜发现者：DSH｜核实：WorkBuddy（独立复现，铁证在zip 内）
> 影响面：**所有历史"零失败"声明**，含本项目自身多份验收报告
> 状态：**已修**（`scripts/regression_credential.py` + 约定）

---

## 一、症状

DSH 要核实一份回归结果，搜 `_runtime_cache` 下的 `*regression*.xml` ⇒ **一个都没有**。
⇒ 历史上所有"零失败 / 3751 tests"的口头或文档声明，**都无法事后复核**。

本项目此前至少 4 次验收凭证已消失（见下方铁证）。

---

## 二、根因（`core/utils.py` 过程文件归档）

`_cleanup_process_files()` 有一条规则：

| 来源 | 去向 | 方式 |
|---|---|---|
| **`_runtime_cache` 根目录散落文件**（冷却 > `RUNTIME_JUNK_MAX_AGE_H`，默认 2h） | `_runtime_cache/misc_archive.zip` | **zip 后删源** |

关键在`_zip_into` 的语义是**"先写后删"**（防归档失败丢数据）：
归档成功 ⇒ 源文件被删。而 `misc_archive.zip` 本身在 `.gitignore` 里（`_runtime_cache/`）。

⇒ **凭证不是"没生成过"，而是被压缩进了一个不入库、且不可搜索的 zip。**
裸搜磁盘当然搜不到——这是本事故最迷惑人的地方。

### 铁证（实测 `_runtime_cache/misc_archive.zip` 内容）

```
条目总数 = 251，其中 xml = 4
    regression_20261007.xml
    regression_final_20261007.xml
    regression_confirm_20261007.xml
    regression_wb_20261007.xml
```

这 4 个正是本项目 10-07 前后那几轮验收的凭证。
`scripts/agent_legs.py:54` 还记着其中一份的名字与数字：
`P0-2  # 全量回归 7 → 0（tests=3751 failures=0，junitxml _runtime_cache/regression_confirm_20261007.xml）`
——**名字写进了状态板，文件本身已经没了。**

---

## 三、一个容易误判的细节：为什么"有的还在"

写在本轮的 6 个 junitxml（`verify/t4_*.xml`）**确实还在**，
因为归档规则扫的是**根目录**散落文件（`_glob.glob(os.path.join(base, "*"))`），
而它们在 **`verify/` 子目录**里，不在扫描范围。

⇒ **子目录是"侥幸安全"，不是"设计安全"。**
若当初把xml 直接写在 `_runtime_cache/` 根目录（很多脚本习惯如此），
2 小时后同样会被 zip 走。本事故因此**看起来时灵时不灵**，极难定位。

---

## 四、修复（P-a + P-b）

新增 `scripts/regression_credential.py`，把"跑回归"和"留凭证"合成一条命令：

```bash
# 跑回归 + 留凭证
python scripts/regression_credential.py --label "T4-1 修复后"

# 已有 xml 补凭证（不重跑）
python scripts/regression_credential.py --from-existing _runtime_cache/verify/r.xml --label "..."
```

分工：

| 产物 | 位置 | 入 git | 理由 |
|---|---|---|---|
| junitxml **原件** | `_runtime_cache/verify/`（**子目录**） | ❌ | 456KB~530KB，全量 xml 过大 |
| **凭证摘要** | `docs/reports/REGRESSION_CREDENTIAL_<stamp>.md` | ✅ | 永久可复核、体积小 |

摘要含：`tests/failures/errors/skipped` 计数、**逐条失败项清单**、
**junitxml 的 sha256**、生成命令、commit 号与工作区是否干净。

⇒ 只要 sha256 还在，就能回答"这份 xml 是不是后来被改过/换过"。

---

## 五、约定（后续所有验收必须遵守）

1. **junitxml 只写 `_runtime_cache` 的子目录**，绝不写根目录
   （根目录 ⇒ 2h 后被 zip 走；子目录不在归档扫描范围）
2. **每次验收必须生成凭证摘要**并入 git，否则数字不可复核
3. 引用回归数字时，**同时给出凭证文件名 + sha256**；
   无凭证的数字按铁律只能标"曾观测到，不可复核"
4. 复核方式：`sha256sum <xml>` 应等于摘要里的值

---

## 六、遗留

* `_runtime_cache/misc_archive.zip` 里那 4 个 xml **可以解开救回**（zip 未损坏）。
  是否救回并补建摘要 ⇒ 等拍板（它们对应的代码状态已远，数字可能已失真）
* 归档规则本身**不改**：它的设计目的是"过程文件不无限膨胀"，是对的。
  问题出在**把验收凭证当成了过程文件** ⇒ 用位置约定区分，不改核心逻辑。
