# 事故档案：环境自检家族 —— 「装了但项目看不见」

> 日期：2026-10-06
> 触发：对面验收 `58bebae`（SAST P0）时提出的一行证据要求
> 严重度：**P0 未闭环**（原以为已修，实测仍恒为 0）

---

## 一句话结论

> **`58bebae` 只关掉了三重关闭中的第三重。**
> 生产路径实测（不注入 PATH、不改 `.env`）：
>
> ```
> settings.enable_sast          = False← ① 配置层仍关闭
> get_tool_path('semgrep')      = None   ← ② 工具层仍找不到
> get_tool_path('codeql')       = None
> get_tool_path('pip-audit')    = None
> ```
>
> ⇒ SAST **仍然恒为 0**，只是原因从「gitignore 覆盖」换成了
> 「配置关闭 + 工具不可见」。**能力名义存在、实际不可用。**

---

## 一、三重关闭的实测证据

| 层 | 状态 | 证据 |
|---|---|---|
| ① 配置层 | ❌ 关闭 | `settings.enable_sast = False`（`.env:346` `ENABLE_SAST=0`） |
| ② 工具层 | ❌ 不可见 | `get_tool_path('semgrep') = None`（本机 semgrep 1.175.0 **确实装了**，在 `AppData\Local\Python\pythoncore-3.14-64\Scripts`） |
| ③ gitignore | ✅ **本轮已修** | `58bebae` 加了 `--no-git-ignore` |

⚠️ ①②在 ③**之上**：即使 gitignore 问题修好，①② 任一成立时
`SemgrepAdapter.scan()` 会在第76-78 行直接 `return []`，
**根本走不到 semgrep 命令** ⇒ 我上一轮的修复在生产路径上观察不到效果。

---

## 二、家族全貌（AST 实测，非估计）

`scripts/_probe_env_selfcheck.py` 扫出 43 个第三方顶层 import，分类：

| 分类 | 数量 | 含义 | 处置 |
|---|---|---|---|
| OK | 18 | 已声明且能 import | 无动作 |
| DECLARED_NOT_INSTALLED | 6 | 已声明、本机没装 | 允许（可选依赖） |
| **IMPLICIT_INSTALLED** | 6 | **能 import 但没声明** | ⛔ 换环境/CI 必炸 |
| **MIRRORED** | 4 | **只装在系统 Python** | 🔴 `get_tool_path` 判 None |
| MISSING | 9 | 缺依赖 | 逐个确认是否被 guard |

高风险族共 **10 个**（`IMPLICIT_INSTALLED` + `MIRRORED`）：
`h2` `jinja2` `llama_cpp` `playwright` `prometheus_client` `yarl`
`esprima` `msgpack` `reportlab` `scrapling`

---

## 三、⚠️ 守卫设计上的关键取舍：**不写「缺就fail」**

派工单要求"断言可用 **或** 明确报告不可用"。但直接写成
"缺依赖/缺工具就红"会**在任何开发机上永红**：

| 本机已知降级 | 原因 |
|---|---|
| Docker / Vulhub 不可用 | 虚拟化未启用 |
| `web.archive.org` 不可达 | 网络限制 |
| 无 NVIDIA GPU | 硬件缺失 |
| `TOOL_DENYLIST` 6 项 | **有意禁用**（MEMORY 铁律：有意禁用 ≠ 可补齐的缺口） |

⇒ 守卫若永红，必然被绕过，**比没有守卫更糟**。
最终落地为**三条契约**（都只锁"必须说出来"，不锁"必须能用"）：

| 契约 | 内容 | 为什么不是"缺就 fail" |
|---|---|---|
| **1能力暴露** | `except ImportError` 不得只有一条裸 `return`/`pass` | 只要求"不可用时必须告警" |
| **2 依赖声明（严级）** | **模块级裸import** 的第三方包必须被声明 | 函数内 + guard 的是惰性可选，不算缺口 |
| **2 依赖声明（宽级）** | 覆盖函数内 import，但按分级豁免 | 惰性可选清单 `LAZY_OPTIONAL` 附理由 |
| **3 开关可观测** | `settings.enable_sast` 必须能被外部读出 | 不要求它为 True，只要求"可断言" |

---

## 四、本轮修的两个真缺口

### 4.1 `yarl` 未声明（模块级裸 import）

`core/utils.py:29` 与 `core/auth/session_manager.py:28` 是**模块级裸 import**
⇒ import 到这两个模块就会 `ImportError` 崩溃。

虽由 `aiohttp` 传递依赖带入（实测 `aiohttp 3.14.3` 的
`Requires-Dist: yarl<2.0,>=1.17.0`），但**直接 import 就必须直接声明** ——
同型事故：PyJWT 未声明 ⇒ 弱密钥爆破静默关闭（而 `httpx` 不会帮你声明 `h2`）。

**修**：`pyproject.toml [project.dependencies]` 加 `yarl>=1.17.0` + 理由注释。

### 4.2 E5 scope 约束静默失效（安全问题）

`core/target_capacity_probe.py:208` 原来是 `except ImportError: pass`。
后果**不是"少一项能力"，而是 E5 scope 硬约束整体消失** ——
容量探测会继续对 `allowed_scope` 之外的目标发请求，
且**没有任何地方报告**。

**修**：保留放行行为（兼容旧行为），但加 `logger.warning` 显式告警，
并写明"约束未生效"。这也是契约 1 在真实代码里唯一命中的点。

---

## 五、守卫与变异验证

`tests/test_env_selfcheck.py`（6 项）：
契约 1（静默 return）、契约 2 严级/宽级、豁免清单须有理由、
`jwt`/`semgrep` 不得被豁免、`enable_sast` 可读。

`scripts/_mut_verify_env_selfcheck.py`：
```
M1_silent_importerror_return         还原成静默 pass              KILLED ✅
M2_remove_yarl_declaration           注释掉 yarl 声明               KILLED ✅
M3_guard_selfcheck_invert_col_offset 守卫自检：模块级判据反向      KILLED ✅
M4_guard_selfcheck_empty_exempt      守卫自检：EXEMPT 理由被掏空   KILLED ✅
M5_sast_switch_not_discoverable      让 enable_sast 不可读        KILLED ✅
                              5/5 + 还原自检双绿，退出码 0
```

**M2 独立性已单独验证**：只注释 yarl 声明 ⇒ 精确报红 `core\utils.py:29`，
不是被其他变异的残留状态"连坐"杀掉。

---

## 六、本轮工具侧翻车记录（都是脚本的错，不是守卫的错）

| 现象 | 真因 | 修法 |
|---|---|---|
| M2报 `cannot assign to expression` |拿 `ast.parse` 去校验 **TOML** | 语法检查**按文件类型分流**：`.toml`→`tomllib`，其余→`ast` |
| M3 SURVIVED | 变异写成 `!= 99999` ⇒ 判据**依然成立**，变异无效 | 改为**判据反向**（`== 0`），让函数内 import 也被当模块级 |
| M4 SURVIVED + `落地=False` | 锚点文本与改过后的 EXEMPT 不符 | 锚点对齐真实文本 |
| M5 后脚本 `IndexError` | `new=""` ⇒ `splitlines()[0]` 越界 | `next((x for x in ... if x.strip()), "")` |

⇒ 🔑 **变异脚本自身的失败必须与"守卫失效"严格区分**：
`INVALID` / `SKIP` / 脚本崩溃**都不算 KILLED**，也不代表守卫生效。

---

## 七、待产品决策（不宜由 AI 单方面定）

semgrep 到底算**依赖**还是**外部工具**？

| 定法 | 后果 |
|---|---|
| 依赖 ⇒ 进 `[project].dependencies` 或 `full` 段 | CI 与所有开发机自动装上，能力真正可用 |
| 外部工具 ⇒ 进 `core/data/tool_directory.yaml` | 保持"可选外部依赖"，但需明确"缺了要报告" |

现状是**两边都没接**：装了但项目看不见。
本守卫只能保证"不可用时会说出来"，**不能替代这个决策**。

---

## 八、复现

```bash
# 家族定性（43 个 import 分类）
./venv/Scripts/python.exe scripts/_probe_env_selfcheck.py

# import 保护情况（区分模块级裸import / 惰性可选）
./venv/Scripts/python.exe scripts/_probe_import_guard.py

# 守卫 + 变异验证
./venv/Scripts/python.exe -m pytest tests/test_env_selfcheck.py -q
./venv/Scripts/python.exe scripts/_mut_verify_env_selfcheck.py
```

变异脚本退出码：`0` = 5/5 KILLED 且源码已还原；`2` = 源码被污染，结论不可信。