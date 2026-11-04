# 负向对照实弹层把自己的源码写成残骸：外层 timeout 杀掉 `finally`

- **日期**：2026-11-03
- **影响面**：`scripts/predicate_mutation.py`（生产脚本，非测试）
- **严重度**：P1（数据损坏级，只是恰好被当场发现）
- **发现方式**：跑完实弹层后复核 14 个受保护文件的 sha256，`scripts/predicate_mutation.py` 对不上

---

## 一、症状

把 19 条实弹负向对照从 `_runtime_cache/tmp/negctl_*.py` 迁进 `tests/test_negative_controls.py`
后，第一次跑实弹层：

```
$env:RUN_NEGATIVE_CONTROLS='1'
pytest tests/test_negative_controls.py -q -k "ActuallyFire"
```

**`LIVE_EXIT=1`**，日志尾部：

```
+++++++++++++++++++++++++++++++++++ Timeout +++++++++++++++++++++++++++++++++++
...
File "C:\...\venv\Lib\site-packages\_pytest\timeout.py", line 375, in timeout_method
File "C:\...\subprocess.py", line 1662, in _communicate
  self.stdout_thread.join(self._remaining_time(endtime))
```

跑到第 3 条就被全局超时掐断。**更严重的是掐断之后源码没回来**：

| 文件 | 事故前 SHA | 事故后 SHA | 事故前体积 | 事故后体积 |
|---|---|---|---|---|
| `scripts/predicate_mutation.py` | `fc4d669d` | `5cd39620` | 39846B | 39827B |

全仓扫变异标记命中一处：

```
scripts/predicate_mutation.py:628:            if True:  # NEGATIVE CONTROL
```

正是注册表里 `pm_clause3_kill_attribution` 这条 case 的 `broken` 形态。
其余 13 个受保护文件 sha 全部完好。

---

## 二、根因

**一句话**：一个「会改源码的测试」的内层预算比它自己被杀的预算还大，
所以「中途被杀」是必然事件，而不是意外；而 `finally` 在 thread 方法中断下不保证跑完。

具体三层，全部是设计错误，不是环境问题：

1. **`run_case(case, timeout=600)` 的内层 600s > `pyproject.toml` 全局 `timeout = 180`。**
   外层永远先杀。而 `timeout_method = "thread"` 的中断实现是「先试着抛异常，超时没响应才
   `os._exit`」——`_communicate()` 里 `stdout_thread.join()` 会先把时间用光，
   于是 `run_case` 的 `finally`（唯一负责写回原字节的地方）根本没有执行窗口。

   > 讽刺的是，我自己在同一天给 mutator 写过一句警告：
   > 「扫描（跑测试）过程中改写 `src/`，靠 `finally` 恢复，SIGKILL 时 `finally` 不执行
   > 就留下未回滚变异。」——然后自己踩了同一个坑。

2. **判据只问「红没红」，不问「为什么红」。** `red = rc != 0` 把
   「守卫真的发现了变异」（rc=1）和「pytest 用法错、一条都没跑」（rc=4）混成一类。
   第一版实弹层里 `target_lab_stop_on_failure` 少了类名前缀 `TestTargetLabLifecycle::`，
   干净源码上就 rc=4，却因为 `rc != 0` 被当成「守卫被打红了」通过。

3. **没有「全仓干净」这条断言。** 每条 case 只校验自己那一个文件的 sha，
   但中断发生在**某一条** case 的 `finally` 里，而中断之后 pytest 直接就结束了——
   没有任何用例负责「整套跑完之后整个仓库是干净的」。

---

## 三、修法

### 3.1 内层预算必须显著小于外层

```python
def run_case(case: dict, timeout: int = 150) -> dict:
    """单条 case 的 timeout 必须显著小于 pytest 全局 `timeout = 180`。

    2026-11-03 事故：这里原来是 600，外层 180 先杀，thread 方法中断时
    `finally` 来不及跑完，`scripts/predicate_mutation.py` 带着
    `# NEGATIVE CONTROL` 活了下来。
    """
```

`finally` 里不再只是「写回」，而是「写回 + 当场重算 sha256 比对，不匹配就 raise」：

```python
finally:
    target.write_bytes(original)
    if hashlib.sha256(target.read_bytes()).hexdigest() != sha_before:
        raise AssertionError(
            f"恢复失败，{case['target']} 没有回到原字节。"
            "这是数据损坏级问题，立刻手工 git diff 该文件。"
        )
```

### 3.2 失败信号必须分级

```python
def classify_rc(rc: int | None) -> str:
    """只有 rc==1 才算「守卫被打红了」。"""
    if rc is None:
        return "TIMEOUT"
    return {
        0: "GREEN",
        1: "RED",
        2: "INTERRUPTED",
        3: "INTERNAL_ERROR",
        4: "USAGE_ERROR",
        5: "NO_TESTS",
    }.get(rc, f"UNEXPECTED_RC_{rc}")
```

`red = verdict == "RED"`。`subprocess.TimeoutExpired` 在 `run_case` 内部捕获，
不往外抛——否则外层把它记成 error（一条用例报错），而不是一条可读的结论。

配套 5 条负向对照（`TestVerdictClassification`，默认层跑）钉住这个函数：
只有 `1` 是 RED，`(0,2,3,4,5,None,99)` 全部不是。

### 3.3 扫尾层：整套跑完之后全仓必须干净

`TestLiveRunLeavesNoResidue::test_no_mutation_markers_left_behind`（同一开关下跑）：
扫 `src` / `tests` / `scripts` / `docs` × 常见后缀，跳过 `_runtime_cache` / `venv` / `thirdparty`，
`assert scanned > 800`（防判据自己坏掉被当成"没有残留"），
`assert not offenders`（报文写「这比测试红严重得多，因为这些标记会被当成正常源码提交」）。

`.py` 文件不能纯文本扫——注册表自己的 `CASES[...]["broken"]` 字段里就故意含标记。
用 `tokenize.generate_tokens` 只认 `COMMENT` / `NAME` token，`STRING` 里是数据：

```python
def find_residue_in_py(text: str) -> list[tuple[int, str]]:
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type not in (tokenize.COMMENT, tokenize.NAME):
            continue
        ...
```

这一条又引出两个子坑（都是判据写错）：
- `RESIDUE_MARKERS` 必须用拼接写法 `("NEGATIVE" + " CONTROL", "_negctl" + "_")`，
  否则本文件被自己扫中。
- 注释里写 `# NEGATIVE CONTROL` 会被 tokenize 判成 COMMENT ⇒ 必须改写成
  「NEGATIVE CONTROL」这种转义描述。

---

## 四、验证

| 检查 | 命令 | 结果 |
|---|---|---|
| 静态层 | `pytest tests/test_negative_controls.py -q` | **EXIT=0**，91 passed / 21 skipped |
| 实弹层 19 条 | `RUN_NEGATIVE_CONTROLS=1 pytest ... -k ActuallyFire` | **EXIT=0**，19/19 全红，`ELAPSED=856s` |
| 扫尾层 | `RUN_NEGATIVE_CONTROLS=1 pytest ... -k Residue` | **EXIT=0** |
| 14 文件 sha256 | 逐一核对 | **`MISMATCH NONE`** |

`ELAPSED=856s` 本身就是一条结论：**19 条实弹 case 塞不进一次 180s 预算，必须单独批次跑**。
把它写在这里，是为了下一个人不要再用「一次 `pytest tests/`」去验证它。

---

## 五、口径边界（这份修法拦不住什么）

- **拦不住 `os._exit` / SIGKILL / 机器断电。** thread 方法的中断是「尽力」，
  进程被强杀时任何 `finally` 都不执行。真正的最后防线是 3.3 的扫尾层在**下一次**跑时发现残留，
  以及「不要在有他人并发写同一文件的窗口里跑实弹层」。
- **扫尾层只在 `RUN_NEGATIVE_CONTROLS=1` 时跑。** 它和实弹层同一个开关，因为默认层要秒级。
  代价是：如果有人跑完实弹层再跑默认层，扫尾不会执行。这是有意的取舍——
  替代方案（每次默认层都扫全仓 1000+ 文件）会让默认层从秒级变成分钟级。
- **14 个受保护文件的清单是手写的。** 新增实弹 case 必须同时把 `target` 加进核对清单，
  否则新文件的残留不会被发现。

---

## 六、教训

1. **一个「会改源码的测试」的预算，必须显著小于它自己被杀的预算。** 否则「中途被杀」是必然，不是意外。
2. **`finally` 不是事务。** 它只在进程还活着、且拿到了执行窗口时才跑。任何依赖 `finally`
   恢复现场的设计，都必须配一条「事后全仓校验」，并且校验必须在**同一批次**里跑。
3. **失败信号不能只有「红/不红」。** `rc != 0` 会把「工具用错了」和「守卫发现了问题」
   混成一件事，而前者恰好是最常见的（少一个类名前缀就 rc=4）。
4. **全仓扫描类守卫要区分「代码」与「数据」。** 文本匹配做不到这件事，只有 tokenize / AST 能做到；
   而这两者自己也会写错——所以判据本身也要配负向对照。
