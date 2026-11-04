# 2026-11-03 权威全量跑到 39.2% 永久挂住（生成器在 pytest 进程内同步执行）

## 1. 症状

跑 `pytest tests/ -q` 时日志停在 `[ 38%]`，此后近 5 小时无任何新增输出，进程仍在、
CPU 不再增长。杀进程前无法判断卡在哪条用例：`-q` 的进度点只在
`pytest_runtest_logreport` 里写（`venv/Lib/site-packages/_pytest/terminal.py:653-655`），
`[ NN%]` 每满 72 字符才刷（`:662-663`），所以**日志尾巴是「已报告到第 N 个」，
不是「正在跑第 N 个」**，最多还有 72 个已跑过但没落日志。

## 2. 定位方法（不靠日志，靠文件系统）

`tests/conftest.py:195-200` 有 `@pytest.fixture(autouse=True) def _isolate_funnel_ledger(tmp_path)`，
每个测试都会建 `<basetemp>/<testname>0` 目录 ⇒ **目录条数 = 已跑到第几条，目录名 = 是哪条**。

v18 会话的 `_runtime_cache/tmp/pytest-of-39624/pytest-492` 共 3093 个子目录，按 mtime
排序最后 30 个在 `06:43:28.109 → 06:43:28.780` 一次性建成，最后一条是
`test_reproducible_reports_matc0`，之后该目录再无写入。全仓 mtime 扫描 06:43:20–08:00
只有 3 个文件（都是同一批 forensics/fscan 产物）。

⇒ 真凶：`tests/test_generated_reports_guard.py::TestReproducibleReportsAreFresh::test_reproducible_reports_match_their_generator`，
绝对序号 ~3093（**39.2%**）。

旁证：`_runtime_cache/pytest/v/cache/nodeids` 该次从未写过 ⇒ 进程是异常终止/被杀，
不是正常退出（正常退出时 pytest 会落 nodeids）。

**顺带排除了一个假嫌疑**：`[ 38%]` 那片（`test_mock_seam*` / `test_fofa*` / `test_forensics*` /
`test_fscan_*`）当前逐条单跑 31/31 rc=0，最慢 39.94s；#3025–#3100 切片
`76 passed in 107.73s`。它们只是"刚好排在挂住点前面"，不是原因。

## 3. 根因

`tests/test_generated_reports_guard.py` 的 `_run_generator()` 用
`importlib.import_module()` + `mod.main()` **在 pytest 进程内同步执行生成器脚本**，
外面只包了 `contextlib.redirect_stdout/redirect_stderr`：

```python
mod = importlib.import_module(spec["module"])      # :268
with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):   # :281
    mod.main()                                      # :283
```

没有 timeout、没有 signal、没有子进程隔离。任何生成器只要阻塞（等锁、等网络、
死循环、等一个永远不会来的 asyncio 事件），pytest 本体就永久挂住，且**自己无法自救** ——
因为能救它的东西就在它自己线程里。

反向对照实验（把同样的结构搬进子进程，生成器换成 `time.sleep(600)`，外层
`subprocess.run(timeout=25)`）：wall=25.01s 被强杀，stdout 无 `RETURNED` ⇒ 结构上
确实无上限，不是"跑得慢"。

## 4. 修法

**第一道（真护栏）：`_run_generator` 改子进程隔离**

- 新增模块级 `_BOOTSTRAP`（raw string 源码）：子进程里插入 `scripts/` 与 `src/` 到
  `sys.path`，`importlib.import_module`，按需 `setattr(mod, out_global, dst)`，
  拼 `sys.argv` 后调 `mod.main()`，`SystemExit` 吞掉。
- `subprocess.run(cmd, cwd=_ROOT, capture_output=True, text=True, encoding="utf-8",
  errors="replace", timeout=limit)`；`TimeoutExpired` → `pytest.fail("... 超过 {limit}s
  仍未结束 ⇒ 生成器阻塞")`；非零退出 → `pytest.fail` 带上 stderr/stdout 末 2000 字
  （不能静默跳过）。
- `_GENERATOR_TIMEOUT = 120.0`：按**单个生成器**定预算，最慢的 `fixture_health_check`
  实测 44.5–45.9s，留 2.6 倍余量。

**第二道（兜底）：`pyproject.toml` 全局超时**

```toml
timeout = 180
timeout_method = "thread"
```

并在 `[project.optional-dependencies].dev` 补 `pytest-timeout>=2.4.0` ——
`timeout` 是**插件的 ini 键**，不是 pytest 内置；不装插件只会得到
`PytestConfigWarning: Unknown config option: timeout`，**静默不设防**。

**为什么 `timeout_method = "thread"` 不是 `"signal"`**：`signal` 方案在 Windows 上
不是 no-op，是**直接崩** —— `--timeout-method=signal` 实测得到
`AttributeError: module 'signal' has no attribute 'SIGALRM'` → INTERNALERROR，退出码 3。

**为什么不能写 `timeout_func_only = true`**：实测 true 时 call 阶段的 40s sleep 在 8s
预算下被杀（9.10s），但 **teardown 阶段的 40s sleep 完全不 fire（40.96s，rc=0）**。
本仓最危险的挂起恰在 teardown（线程 join、session 关闭），所以必须保持默认 false。

## 5. 验证

- **产物等价**：7 个生成器「进程内 vs 子进程 bootstrap」逐字节一致，`BAD=0`：
  `engine_registry_matrix.md` 15003B / `TEST_GAP.md` 20871B / `FIXTURE_BRANCH_GAP.md` 4206B /
  `FIXTURE_HEALTH.md` 8926B / `APTS_AUDIT.md` 47431B / `MCP_TOOL_EXPORT.md` 38115B /
  `MCP_TOOL_EXPORT.json` 50519B。
- **耗时**：同一条用例从 `call 140.77s + setup 3.90s`（wall 146.57s）降到
  `call 67.61s + setup 4.12s`（wall 73.36s，rc=0）。
- **全局超时真 fire**：临时用例 `time.sleep(900)` 在 `--timeout=3` 下被中断成失败
  （`+++ Timeout +++`），不是被跳过。
- **新增 3 条守卫**（`TestGeneratorIsolationHasTeeth`）：超时真 fire、非零退出必须
  浮现、**用 AST 断言 `_run_generator` 内没有 `importlib` / 没有 `xxx.main()` 调用**。
- **实弹负向对照**：按字节把 `_run_generator` 换回旧实现（`import importlib` + `mod.main()`）→
  三条守卫全红、`NEGCTL_RC=1`、恢复后 sha256 一致、复跑全绿。

## 6. 一个必须写下来的边界

**`timeout = 180` 拦不住旧实现。** 旧实现正常只要 ~140s，140 < 180，超时根本不会触发。
真正拦住挂起的是**子进程隔离 + 120s**；全局 180s 只是防止"还有别的用例也挂住"的兜底。
把这个顺序搞反，会得到一个看起来有防护、实际不设防的配置。

## 7. 同批发现的两类同型风险（已修 + 已加守卫）

全量挂住的根因只有一条，但静态扫描 `tests/` 又找出两类"错了以后没人知道"的形状：

1. **`aiohttp.ClientSession()` 不写 `timeout=`**（18 处 / 16 个文件）—— 吃 aiohttp 默认
   `total=300s`。测试都指向本地 fixture 服务器，那台没起来时一条用例挂 5 分钟才抛，
   挂住期间没有任何输出。
2. **`Thread.join()` 不写 `timeout=`**（2 处）—— 这两条用例本身就在验证并发加锁，
   一旦锁上死锁，pytest 永久挂住、连"失败"都不会给，只给一个卡住的终端。

修法是 `timeout=ClientTimeout(total=30)` 与 `join(timeout=30)` + `assert not hung`
（死锁时抛一句能读的失败，而不是挂住）。守卫落在 `tests/test_hang_risk_guard.py`：
AST 判定、扫描文件数门槛（`MIN_FILES=400`）、6 条负向对照，并做了实弹验证
（真塞一个无 timeout 的 `ClientSession` 进 `tests/test_parsing_shadow.py` → 守卫红 →
字节级恢复 sha 一致 → 复跑绿）。

## 8. 教训

- **判据要用「进程还在推进吗」而不是「日志最后一行是什么」。** mtime + CPU 是判据，
  日志尾巴不是。
- **`-q` 的进度是抽样输出，不是实时位置。** 把它当断点会定位到相邻的文件。
- **在 pytest 进程内执行外部脚本 = 把自己的人质交给对方。** 任何"跑一个会阻塞的东西"
  的测试都必须子进程 + 超时，别指望调用方救你。
- **超时配置要落到"最坏那条用例"的量级，并说明拦不住什么。** 180s 写在那里很好看，
  但它拦不住 140s 的正常实现 —— 这种"看起来有防护"比没有防护更危险。
