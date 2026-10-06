# 核对报告：对面「代码安全 / 逆向」分析结论的实测复核

> 日期：2026-10-06
> 性质：**独立实测复核**，不采信任何一方口径（含本方此前结论）
> 方法：三条独立路径交叉 —— ① 目录/行数实测 ② 项目权威解析器
> `get_tool_path` ③ 真实样例端到端跑适配器 + CLI 阳性对照

---

## 一句话结论

> **对面"代码安全是零"的纠正方向对了一半，但"纠正"本身停在了半路。**
>
> -✅ **对**：代码安全**确实有代码**（`code/` 目录 1812 行），且已接入 DAG 主链路。
> - ✅ **对**：逆向确实是零（全仓无任何逆向工具依赖）。
> - ❌ **但漏了最关键的一层**：这些 SAST 代码**在本环境默认全静默失效**，
>   且我实测抓到一条**真实缺陷**：gitignore 内的目标会被扫成 0 条**却打印 ✅**。
>
> ⇒ **「有代码」≠「有可用能力」。** 对面的分析停在了文件是否存在，
> 没往下追一步到能力是否真在跑。

---

## 一、逐条核对对面结论

| 对面断言 | 实测结果 | 判定 |
|---|---|---|
| `code/` 有 7 个文件 1812 行 | **8 个文件** 1812 行（对面漏了两个 `__init__.py`，7 行 + 7 行） | ⚠️ 数字略错，结论方向对 |
| `dag/executor.py:718-757` 调用 SAST | 确认存在，实际范围 **718-769**，含 `SemgrepAdapter`/`CodeQLAdapter`/`DependencyScanner` | ✅ 对 |
| 有 `runners/code_audit_runner.py` | 存在 | ✅ 对 |
| 代码安全是 10-04/10-05 刚写的 | `semgrep_adapter.py` / `codeql_adapter.py` 时间戳确为 10-04 23:54-23:55 | ✅ 对 |
| 引擎数 86 而非 87 | 需复核（见下） | ⚠️ 待确认 |
| **逆向是零** | **成立**，但对面的搜索口径有严重缺陷（见 §三） | ✅ 结论对，⚠️ 方法错 |
| 网络类引擎只有 tls/dns/dns_rebinding | 未逐条核 | 未验证 |
| 移动端只有 `mobile_api` | 未逐条核 | 未验证 |

---

## 二、⭐ 反面发现：SAST 能力在本环境**默认全关闭**（对面完全没提）

这是本次复核最重要的产出—— **它比"代码安全是不是零"更影响实际能力**。

### 2.1 三重关闭

| 层 | 实测 | 证据 |
|---|---|---|
| **配置层** | `ENABLE_SAST=0` | `.env:346` |
| **工具层（项目 venv）** | `semgrep`/`codeql`/`pip-audit`/`govulncheck`/`osv-scanner` **全部 `None`** | `get_tool_path()` 权威解析器 |
| **适配器行为** | 喂真实 SQL 注入样例 → 两个适配器**均返回 0 条** | 端到端实测 |

日志只有一行：`[~] SAST 已关闭（ENABLE_SAST=0），跳过 Semgrep 扫描`

### 2.2 ⭐ 但 semgrep **其实装了**（镜像型缺陷）

系统 Python 里真实存在：
```
AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe   (1.175.0)
AppData\Local\Python\pythoncore-3.14-64\Scripts\pip-audit.exe (2.10.1)
```

⇒ **能力存在，但接线断了**：`get_tool_path()` 只查 PATH + `thirdparty/`，
venv 里没有、PATH 里没有 ⇒ 判定"未安装"。
**这与 JWT 那次 PyJWT事故是镜像型**：都是"东西装了/有代码，但项目认为它没有"。

---

## 三、⚠️ 对面「零逆向」结论虽对，但**搜索口径有严重缺陷**

对面称"只有两处命中，都在子域名字典里"。实测按同样思路（未排除 `venv/`）：

| 关键词 | 对面口径 | 实测 | 真实性质 |
|---|---|---|---|
| `ida` | 2 处 | **1244 个文件** | 全是子串（如 `validate`） |
| `frida` | 0 | **13 个文件** | `venv/` 里 dateutil 的 `Friday` 缩写 |
| `angr` | 0 | **13 个文件** | networkx 的 `k-components` 等子串 |
| `rizin` | 0 | **35 个文件** | venv 库子串 |
| `unicorn` | 0 | 7 个文件 | aiohttp/fastapi 子串 |

**排除 `venv/` 后**（项目自有代码）：
```
ghidra 0   radare2 0   angr 0   rizin 0   binary_revers 0
frida   0 （唯一命中是 subdomains_top5000.txt 里的域名）
unicorn 1 （同一子域名字典）
ida     1 （\bida\b 精确匹配，同一子域名字典）
```

⇒ **结论成立，但对面的搜索没排除 `venv/`**，
导致"命中数"虚高 3~4 个数量级。**若有人照对面口径复现，会得到完全不同的数字。**

> 🔑 这正是本项目记忆里已有的铁律：
> **凡涉及"某能力是否存在"的结论，必须排除第三方目录并用权威解析器交叉验证。**

---

## 四、🔴 本次实测抓到的**真实缺陷**（新，非对面所列）

### 4.1 现象：扫描 gitignore 内的目标 ⇒ 0 条，却打印 ✅

**阳性对照设计**（同一目录、同一规则、同一工具，唯一变量）：

| 执行方式 | 目标 | 结果 |
|---|---|---|
| CLI 直连 | `/tmp/sa_test`（无 git 上下文） | **1 条** ✅ |
| 适配器 | `_runtime_cache/...`（被 gitignore） | **0 条** ❌ |
| CLI 直连 + `--no-git-ignore` | 同一被ignore 目录 | **1 条** ✅ |

**semgrep 自己给出的真相**：
```
Scanning 0 files tracked by git with 1 Code rule:
Nothing to scan.
 • Targets scanned: 0
 • Scan was limited to files tracked by git
```

### 4.2 根因

`SemgrepAdapter.scan()` 拼的命令（`semgrep_adapter.py:83-86`）是：
```python
cmd = [semgrep, "scan", "--json", "--output", output_file]
...
cmd.append(path)
```
**缺 `--no-git-ignore`** ⇒ semgrep 只扫 git 跟踪的文件；
目标若在 gitignore 内（`vendor/`、`node_modules/`、CI 临时 workspace、
本项目自己的 `_runtime_cache/`）⇒ **扫到 0 个文件**。

### 4.3 为什么这条比 JWT 那次更危险

| | JWT 弱密钥 | 本缺陷 |
|---|---|---|
| 缺依赖时日志 | `⚠️warning` | `✅ 扫描完成: 0 个发现` |
| 用户感知 | 至少知道"没装" | **以为扫过了、结果就是 0** |
| 影响面 | 单能力 | **整个 SAST 静默漏报** |

`semgrep_adapter.py:109` 打的是 `✅ ... 0 个发现`，
`_normalize` 对空 `results` 不会报错 ⇒ **完全静默**。

### 4.4 修法

**已实施**，见第七节（含日志口径配套修复 + 5 项行为守卫 + 5/5 变异验证）。

```python
# semgrep_adapter.py:83 附近
cmd = [semgrep, "scan", "--json", "--output", output_file,
       "--no-git-ignore"]          # ← 补这一项
```

> **CodeQL 已核验无此缺陷**（用 `--source-root` 传目录，不做 git 索引筛选），
> 无需同款修复。详见 §7.3。

---

## 七、修复实施记录（2026-10-06 定级 P0，已完成）

### 7.1 ⭐ 严重度升级：P1 → **P0-行为级**

对面派工单要求先查的一件事，**实测确认成立且比预想更严重**：

```
RepoManager().workspace = C:\...\_runtime_cache\code_workspace
$ git check-ignore -v  _runtime_cache/code_workspace/app.py
.gitignore:2:_runtime_cache/   ← 整目录覆盖
退出码 0
```

⚠️对面猜的是 `.gitignore` 里有 `_runtime_cache/target_repos/`，
**实际是第 2 行 `_runtime_cache/` 整目录**——`code_workspace` 同样在覆盖范围内。

**两条主链路都 100% 命中**（不是"有时漏"）：

| 调用点 | 链路 |
|---|---|
| `dag/executor.py:713` → **718** | `clone_repo` → `SemgrepAdapter().scan(repo_path)`（同一 repo_path） |
| `runners/code_audit_runner.py:190` → **234/238** | `clone_repo` → `SemgrepAdapter(config="auto")` |

⇒ MCP `code.audit` / DAG `code_scan` **名义存在、实际恒为 0**。
**P0-行为级**（不是 P1）。

### 7.2 三件套实施

**① 修代码**（`src/vulnclaw/code/engines/semgrep_adapter.py`）
- `cmd` 加 `--no-git-ignore`，附完整根因注释
- **配套日志口径修复**（对面方法论 ①）：用 `paths.scanned` 区分
  「扫了 0 个文件」与「扫了 N 个文件但 0 发现」：
  - 0 文件 ⇒ 打 `⚠️ 扫描了 0 个文件` + 列出 4 个常见原因，**不再打 ✅**
  - 有文件但有 error ⇒ 打 `⚠️ 结果可能不完整`
  - 正常 ⇒ 打 `✅ ... （已扫 N 个文件）`

**② 行为守卫**（`tests/test_sast_clone_workspace_scan.py`，5 项）
| 项 | 锁什么 |
|---|---|
| `test_clone_workspace_is_gitignored` | 落点必须被 ignore（**守卫自身失效检测**，无外部依赖永远执行） |
| `test_semgrep_detects_vuln_in_clone_workspace` | ⭐主用例：clone 真实落点里的 SQLi 必须检出（**行为口径**，非 flag 存在性） |
| `test_semgrep_normalized_fields_are_populated` | file/line/engine 不得为空 |
| `test_zero_files_scanned_does_not_log_success` | 0 文件不得打 ✅ |
| `test_real_scan_logs_success_with_file_count` | ✅ 必须带「已扫 N 个文件」计数（对照项，防"一律不打 ✅"） |

**③ 变异验证**（`scripts/_mut_verify_sast_gitignore.py`）
```
M1_remove_no_git_ignore          去掉 --no-git-ignore          KILLED ✅
M2_restore_success_log           恢复「✅ 0 个发现」            KILLED ✅
M3_workspace_outside_gitignore   落点移出 gitignore             KILLED ✅
M4_normalize_drops_fields        _normalize 丢 file 字段        KILLED ✅
M5_no_file_count_in_log          ✅ 不带文件计数                 KILLED ✅
                              有效变异 5/5 + 还原自检双绿
```

### 7.3 CodeQL 核验：**无同类缺陷**

`codeql_adapter.py:113` 用 `--source-root=<dir>` 传目录，
不做 git 索引筛选（`index` 命中 0）⇒ **不受本缺陷影响，无需同款修复**。

---

## 八、本轮方法论教训（三条，都是自己踩的）

### 8.1 ⭐ 变异脚本会污染源码，且"还原自检"也可能骗人

**两次**实测踩坑：
1. 只靠外层 `finally` 还原 ⇒ 中途 `continue` 导致源码停在污染态
   ⇒ 表现是「后续基线莫名变红」，白查一轮。
2. 逐个变异后 `write_text(originals[...])` 仍不够——
   连续变异不同文件时快照与写入交错，
   **`# MUTATION: 不带文件计数` 竟留在源码里，而自检报绿**。

⇒ 修法：① 每个变异后**立刻**还原，不依赖外层 `finally`；
　　 ② 收尾做**文本还原 + 字节级比对**两轮；
　　　 ③ 不一致时以**退出码 2** 收场，结论直接判不可信。

### 8.2 `settings` 在导入期锁定，测试里改环境变量无效

守卫初版用 `monkeypatch.setenv("ENABLE_SAST","1")`，
日志却是 `[~] SAST 已关闭（ENABLE_SAST=0）` ⇒ **SAST 根本没跑**，
4 项守卫全红。若当时不查日志，会误判成"修复无效"。

⇒ 必须在 fixture 里**直接改 `settings.enable_sast` 属性**并还原。
（与探针脚本 `_probe_sast_silent_loss.py` 踩的是同一个坑，两次都踩。）

### 8.3 caplog 的 logger 名要用常量引用

项目 logger 名实测为 `pentest_agent`（不是模块名，也不是 `vulnclaw`）。
传错 ⇒ `caplog.records` 为空 ⇒ **「日志守卫」本身变成永远绿的假守卫**。

⇒ `logger=PROJECT_LOGGER_NAME`（从 `vulnclaw.core.logger` 导入 `.name`），
**不要硬编码字符串**。

> 🔑 三条都指向同一件事：
> **测试基础设施和被测代码一样会静默失能，必须自己也被断言。**


---

## 五、对面"建议补移动端"这条评述

方向我**部分同意**，但要修正它的前提：

-✅ **同意**：APK 静态分析（Manifest 权限、证书校验、硬编码密钥提取）
  确实是**投入产出比最高**的补齐方向，且能复用 `code/` 现有架构。
- ⚠️ **但**：如果按本报告 §2.1 的现状，**先修SAST 的接线问题**成本更低、
  收益更直接 —— 已有1812 行代码 + 已装 semgrep，只差"让它能被找到"。
  **先接线、再扩域**，否则新写的移动端模块会重演同样的静默失能。

> **2026-10-06 更新**：SAST 主链路缺陷（§4）已修复并定为 **P0**（§7），
> 现已可正常检出。移动端仍可作为下一域，但优先级可下调——
> 建议先做**环境自检守卫**（见 §六第2 条建议），
> 把"工具装了但项目认为它没有"这个家族一次性堵住，再扩新域。

---

## 六、给对面的回执

1. **"代码安全不是零"—— 接受**，但补一条更强的：
   **有代码 ≠ 有能力**，本环境下 SAST 默认三重关闭（§2.1）。
2. **"零逆向"—— 结论接受，方法需修正**：搜索须排除 `venv/`，
   否则命中数虚高 3~4 个数量级（§三）。
3. **文件数 7→ 8**（两个 `__init__.py`）。
4. **新发现一条真实缺陷**：gitignore 目标被扫成 0 条却打印 ✅（§四），
   **已定为 P0 并修复**（§七）：`clone_repo` 默认落点被整目录覆盖，
   两条主链路 100% 恒为 0。
5. **优先级建议调整**：先修 SAST 接线（低成本、已有代码），
   再扩移动端（新领域）。理由见 §五。

---

## 九、对面两条方法论建议的落实情况

### 9.1 「✅ 型静默失能」比「⚠️ 型」危险一个量级 —— **已落进代码**

采纳，并按建议实现了「产出计数」判据（§7.2 ①）：

| 场景 | 修复前 | 修复后 |
|---|---|---|
| 扫了 0 个文件 | `✅ 扫描完成: 0 个发现` | `⚠️ **扫描了 0 个文件**（skipped=N, errors=M）⇒ 结果不可信` + 4 个常见原因 |
| 有文件但有解析错误 | 无任何提示 | `⚠️ 扫描完成但有 N 个文件报错 ⇒ 结果可能不完整` |
| 正常 0 发现 | `✅ 0 个发现`（与上者混淆） | `✅ 0 个发现（已扫 N 个文件）` |

判据用 semgrep 的 `paths.scanned` / `paths.skipped` / `errors`，
并配M2/M5 两个变异确保**不会回退成"一律不打 ✅"**或"回到自相矛盾口径"。

### 9.2 「环境自检」守卫 —— **建议采纳，但本轮未做，理由如下**

对面建议：断言"声明了可选能力的工具/依赖，要么可用、要么**明确报告不可用**"，
一次性堵住整个家族（PyJWT / semgrep / pip-audit 都属此类）。

**同意方向，但要注意一个陷阱**：若写成"缺工具就 fail"，
则**本机（Docker/Vulhub 不可用、web.archive.org 不可达、无 GPU）
与所有开发机都会红** ⇒ 守卫会变成噪声而被忽略，
这正是 `TOOL_DENYLIST` 那类"有意降级"被误当成缺口的后果。

建议的落地形态（**待派工**）：
1. 只对**「已声明为可选能力 + 被主链路引用」**的工具做断言
   （如 semgrep/codeql），不管DENYLIST 里那些有意禁用的；
2. 判定分三档并**显式落档**：
   - 可用 ⇒ 正常执行
   - 不可用 ⇒ **必须在扫描报告里列出"因缺 X 未执行的检查项"**
     （关键不是让测试红，而是让**报告**说清）
3. 本机已确认 semgrep 装在系统 Python 而项目 venv/PATH 没有 ——
   若要真正启用，需先决定它是**依赖**（进 `full` 段）还是**外部工具**
   （进 `tool_directory.yaml`）。这是**产品决策**，不宜由AI单方面定。

> 🔑 这一点也呼应MEMORY 里的既有铁律：
> **「有意禁用」与「可补齐的缺口」必须分开判**，
> 否则就会造出一个永红的守卫逼人绕过它。