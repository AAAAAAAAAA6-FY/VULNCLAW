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

### 4.4 修法（未实施，待派工）

```python
# semgrep_adapter.py:83 附近
cmd = [semgrep, "scan", "--json", "--output", output_file,
       "--no-git-ignore"]          # ← 补这一项
```
并补一条守卫（用被 gitignore 的目录当fixture，断言能检出），
否则下次重构又会把它删掉。

> 顺带：`codeql_adapter.py` 需同样核验（CodeQL 对非 git 目录的行为不同），
> 以及 `dependency_scanner.py` 的 `pip-audit` 是否也有接线问题
> （本机 `pip-audit` 同样在系统 Python 里、venv 里没有）。

---

## 五、对面"建议补移动端"这条评述

方向我**部分同意**，但要修正它的前提：

-✅ **同意**：APK 静态分析（Manifest 权限、证书校验、硬编码密钥提取）
  确实是**投入产出比最高**的补齐方向，且能复用 `code/` 现有架构。
- ⚠️ **但**：如果按本报告 §2.1 的现状，**先补SAST 的接线问题**成本更低、
  收益更直接 —— 已有1812 行代码 + 已装 semgrep，只差"让它能被找到"。
  **先接线、再扩域**，否则新写的移动端模块会重演同样的静默失能。

---

## 六、给对面的回执

1. **"代码安全不是零"—— 接受**，但补一条更强的：
   **有代码 ≠ 有能力**，本环境下 SAST 默认三重关闭（§2.1）。
2. **"零逆向"—— 结论接受，方法需修正**：搜索须排除 `venv/`，
   否则命中数虚高 3~4 个数量级（§三）。
3. **文件数 7→ 8**（两个 `__init__.py`）。
4. **新发现一条真实缺陷**：gitignore 目标被扫成 0 条却打印 ✅（§四），
   建议列为 P1 —— 它让整个 SAST 在常见路径下静默漏报。
5. **优先级建议调整**：先修 SAST 接线（低成本、已有代码），
   再扩移动端（新领域）。理由见 §五。