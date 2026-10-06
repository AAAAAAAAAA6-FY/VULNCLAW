# 结构性问题：一次任务的临时设置静默变成永久默认

> 日期：2026-10-06
> 触发：SAST P0 事故系列的根因反思
> 性质：**机制层修复**（不是又补一个洞）

---

## 一句话结论

> 今天所有事故的共同形状不是"某个洞没堵"，
> 而是**一次任务的临时设置留在了会长期生效的地方**，
> 之后**每一次运行都在静默承受它的后果**。

| 实例 | 临时设置 | 后果 |
|---|---|---|
| `.env` 的 `ENABLE_*=False` | 2026-09-24 burp-led「skip lanes」 | **此后每次扫描都在静默漏检** |
| `.env.example` 缺收录 | —— | 新环境只能复制旧 `.env`，**把残留一并带走** |
| `TOOL_DENYLIST` 6 项 | 有意，但**没写清"为什么"** | 被当成"可补齐的缺口"，2026-09-29 差点引入事故 |

---

## 一、`.env` 侧：只改了该改的那一项

`.env` 里四项同源配置的**代码默认值全是 `True`**，而 `.env` 全设成 `False`。

| 配置 | 本轮处置 | 理由 |
|---|---|---|
| `ENABLE_SAST` | ✅ **0 → 1** | 只影响代码审计（MCP `code.audit` / DAG `code_scan`），**不碰 Web 扫描主链路** ⇒ 无授权范围问题；semgrep 已实测可用（1.179.0，venv 内）；runner 无论开关都如实报"未执行" ⇒ **风险接近零** |
| `ENABLE_SUBDOMAIN_ENUM`<br>`ENABLE_PORT_SCAN`<br>`SCAN_PARAM_MINING` | ⚠️ **保持 0，未动** | **直接改变对目标的请求量与请求足迹** ⇒ 属授权范围问题。应拿有明确授权的靶场做开/关对比（比 finding 数 / 耗时 / 请求数）后再定 |

⚠️ 记录一次自我纠正：最初我**同时**把三项都改成了 1，
随后意识到后两项牵涉「对目标的请求足迹」⇒ 立即还原为 0。
**授权范围相关的开关不能因为"看起来是同类"就一起改。**

---

## 二、机制修复：让 `safe` 档真正管住这些开关

**问题**：`_apply_profile` 此前**只调「上限类」参数**（`max_*`），
不碰「开关类」（`enable_*`）⇒
单次任务把 `ENABLE_PORT_SCAN` 在 `.env` 设成 0 后，**连 `--profile safe` 都救不回来**
（整条 lane 静默消失，报告上无任何差别）。

**修法**：`safe` 档额外关掉两条**改变对目标的请求足迹**的车道：

```python
# config/settings.py :: _apply_profile
if self.scan_profile == "safe":
    ...                                   # 原有 max_* 上限
    self.enable_port_scan = False         # 新增：侦察车道属于"保守"的一部分
    self.enable_subdomain_enum = False    # 新增
```

`strong` / `aggressive` 档**不受影响**（保持 `.env` 的值）。

**为什么不动 `enable_sast`**：
代码审计**不接触目标**（读的是本地仓库），无授权范围问题；
safe 档关掉它只是无谓的能力损失。守卫已把这条钉住。

⇒ 这样一来，即使将来又有人往 `.env` 塞残留，
**至少 `SCAN_PROFILE=safe` 是可靠的兜底**。

>🔴🔴 **2026-10-07 订正（原文保留，不抹除）**
>
> 本节三处把 SCAN_PROFILE 轴的 `safe` 档写成了 CLI 形式 `--profile safe`（第 42/62/72 行）。
> **`--profile safe` 这个档位从来不存在。** 本节描述的代码修复**本身是完全正确的**——
> 错的只是把它记成了 CLI flag，导致后续排查两次误以为"有个叫 safe 的轻量档"而绕路。
>
> 根因：**仓库里有两条同名不同物的 "profile" 轴**，此前无人明确区分：
>
> | 轴 | 入口 | 合法值 | 管什么 |
> |---|---|---|---|
> | 扫描预算档 | CLI `--profile` → `core/scan_profiles.py::PROFILES` | fast / standard / deep / **low-noise** / oob / api / budget / burp-led | 引擎集合 / payload 深度 / 并发 / 请求预算 / 报告详细度 |
> | 请求足迹档 | env `SCAN_PROFILE` → `settings._apply_profile` | strong（默认）/ **safe** / aggressive | `max_*` 上限类+ `enable_*` 开关类 |
>
> ⇒ 本节的"safe 档"**一律指 `SCAN_PROFILE=safe`**（第二轴），
> 而 **`--profile` 的最轻档是 `low-noise`**（`budget_requests=400`, `concurrency=2`, `scan_timeout_s=900`）。
>
> ⚠️ 另注：第二轴的 `safe` **方向是"关小"**（强制关闭 port_scan/subdomain_enum），
> 所以它**不能**用来"恢复"被`.env` 残留关掉的车道 —— 那是本节原措辞的另一处误导。

---

## 三、模板侧：`.env.example` 补录 + 写清「何时设为什么」

### 3.1 补录 `ENABLE_*`（此前**从未**收录）

新增段落写明：
- 每个开关的**影响面**（哪些碰目标、哪些不碰）；
- **正确用法是按次传入**（env 临时覆盖；原文写的 `--profile safe` 见上方订正），**不要写进 `.env`**；
- 判据：任何 `ENABLE_*` 写成与代码默认值不同，
  **必须在模板里写清「为什么」和「什么时候恢复」**。

### 3.2 补录 `TOOL_DENYLIST`（此前**从未**收录）

逐项写明**为什么禁用**与**何时可恢复**，其中 `interactsh-client` 特别标注：

> 启动即向境外 interactsh 注册，本环境不可达 ⇒ 核会卡死、一个目标请求都不发。
> 项目**自建** OOB 通道（`core/oob_channel.py` + webhook），不依赖它。

并附上事故档案指针，避免再有人提议"补装"。

---

## 四、守卫（4 条，变异验证锁死）

| 守卫 | 锁什么 |
|---|---|
| `test_env_example_documents_task_scoped_switches` | 四个任务级开关必须在模板里有说明（含 alias 名） |
| `test_env_example_mentions_how_to_disable_per_run` | 模板必须说明「怎么临时关」—— 否则用户只会去改 `.env` |
| `test_safe_profile_disables_request_footprint_lanes` | `safe` 档必须关掉 port_scan / subdomain_enum，**且不得波及 `enable_sast`** |
| `test_tool_denylist_documented_in_env_example` + `test_each_denied_tool_has_stated_reason` + `test_interactsh_must_stay_denied` | 禁用清单必须收录 + 逐项有原因 + `interactsh-client` 必须保持禁用 |

### 🔴🔴 写守卫时踩的**两个**坑（第二个是本轮最严重）

#### 坑 A：运行期口径在 pytest 里稳定假红

`test_interactsh_must_stay_denied` 最初写成运行期口径
（`from vulnclaw.core.settings import settings` 读 `tool_denylist`）：

```
python -c 下：is_tool_denied('interactsh-client') = True   ✅
pytest 里：  is_tool_denied('interactsh-client') = False  ❌ 稳定假红
```

根因：`settings` 单例在**首次 import 时**固化 `.env` 解析结果，
而 pytest 的模块导入顺序与 `python -c` 不同
（`core/settings.py` 只是转发到 `config/settings.py`，单例仍是同一个，
但**构造时机**受导入顺序影响）。

⇒ 改为**配置层事实断言**（直接读 `.env` 原文）。
本守卫要锁的是「配置里写没写这一项」，而非「某个进程里单例解析成什么」。

> 🔑 一般化：**断言配置时优先断言「配置源文件」，
> 而不是「运行期解析结果」** —— 后者会引入与被测无关的时序脆弱性。

#### 坑 B：验证「配置加载期行为」时**污染了其他测试**（连修两次才找到真因）

`test_safe_profile_disables_request_footprint_lanes` 需要验证
「`SCAN_PROFILE=safe` 时 `_apply_profile` 是否关掉了 port_scan」。
这是**配置加载期**的行为，测试进程里已有一个 `settings` 单例 ⇒ 必须干预环境。

| 版本 | 做法 | 后果 |
|---|---|---|
| v1 | `os.environ.clear()` + `importlib.reload(settings)` | **清空整个环境变量表**后 reload ⇒ 后续测试拿到「无 .env」的 settings ⇒ **连带 `test_core_imports` 3 条无关测试失败** |
| v2 | 改为「只恢复本条改过的键」 | **仍失败** —— 实测 `importlib.reload` 会**重建 `Settings` 类**（`class id` 变化）⇒ 其他模块持有的旧类引用失效 |
| **v3** | **独立子进程里跑** | ✅ 无副作用 |

```python
# v3 做法：子进程 + JSON 回传，断言全在子进程外做
proc = subprocess.run([sys.executable, "-c", script], env=env, ...)
got = json.loads(next(x for x in proc.stdout.splitlines() if x.startswith("@@"))[2:])
```

> 🔑 **铁律：验证「配置加载期 / 模块导入期」的行为，一律用独立子进程。**
> 在测试进程里 `reload` +改环境变量是不可逆的全局副作用 ——
> 它不会让本条测试失败，而是**让毫不相关的其他测试失败**，
> 排查成本极高（本轮为此花了三轮才定位到`class id` 变化）。
>
> 🔑 附带一条通用判据：**「单独跑绿、同跑红」⇒ 必有全局状态污染**。
> 本轮 3 条 `test_core_imports` 失败就是这样定位到的：
> 单独跑该文件 92 项全过，组合跑就红 ⇒ 不是功能问题，是污染。

---

## 五、变异验证：11 条

```
M1  E5 scope 静默 pass                     KILLED
M2  删 yarl 声明                           KILLED
M3  守卫自检：模块级判据反向                KILLED
M4  守卫自检：EXEMPT 清空                   KILLED
M5  让 enable_sast 不可读                  KILLED
M6  runner 不再 errors.append              KILLED
M7  降级告警 warning→debug                KILLED
M8  删 global 声明                         KILLED
M9  safe 档不再关请求足迹车道              KILLED（线②）
M10 .env.example 删 ENABLE_* 说明          KILLED（线②）
M11 .env.example 删 TOOL_DENYLIST 说明      KILLED（线③）
```

### 🔴 又一次变异残留（本轮第三次）

后台跑变异验证时**超时被中断**（`safe` 档测试较慢），
⇒ `finally` 没跑到 ⇒ `http_client.py` 的 `global` 那行留在被删状态。

发现方式：`git status` 显示已提交的 `http_client.py` 竟然"被修改"。
⇒ **每次跑完变异验证必须 `git status` 复核**，
不能只看脚本自己打的"还原自检 ✅"（它同样会被中断绕过）。

⇒ 归位后 M8 从 SKIP 变 KILLED —— **SKIP 有时正是上一次中断的残留**，
不是锚点写错。**遇到 SKIP 先 `git status`，别急着调锚点。**

---

## 六、复现

```bash
# 生产路径事实
./venv/Scripts/python.exe -c "import sys;sys.path.insert(0,'src')
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import get_tool_path
print(settings.enable_sast, settings.enable_port_scan, get_tool_path('semgrep'))"
# => True False ...\venv\Scripts\semgrep.exe

# safe 档兜底
SCAN_PROFILE=safe ./venv/Scripts/python.exe -c "..."

# 守卫 + 变异
./venv/Scripts/python.exe -m pytest tests/test_env_selfcheck.py -q
./venv/Scripts/python.exe scripts/_mut_verify_env_selfcheck.py
# 退出码 0 = 全部 KILLED 且源码已还原；2 = 源码被污染，结论不可信
```

变异脚本约需 **2~3 分钟**（`safe` 档那条会重载 settings 模块），
请用 `run_in_background`，**不要让它超时中断** —— 中断会留下变异残留。
