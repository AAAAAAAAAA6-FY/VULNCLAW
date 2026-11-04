# 变异器把源码树写成 unparse 版并留下未回滚变异

- **日期**：2026-11-03
- **组件**：`scripts/predicate_mutation.py`（T4 判据级变异分析）、`src/vulnclaw/engines/http_engines.py`
- **影响面**：`http_engines.py` 被整文件重写，**丢失约 39 行注释与模块 docstring 位置**；一个 `escape_literal_membership` 变异未回滚
- **是否影响线上**：否（脚本不进生产链路，只在本机分析时运行）

## 1. 症状

`scripts/predicate_mutation.py --run` 对 171 个候选逐个跑 kill 测试。跑到第 2 个候选时被判超预算，`job_kill` 中止。之后发现：

```
src/vulnclaw/engines/http_engines.py   1004 行 / 67029B / comment_only=2   （事故当场）
                      同文件修完三处污染后   1007 行 / 67023B                （现盘）
git show   :src/vulnclaw/engines/http_engines.py   1696 行 / 66409B   （index 版 reference）
git show HEAD:src/vulnclaw/engines/http_engines.py   1696 行 / 66409B   （HEAD 版，与 index 同）
```

> **数字口径更正（2026-11-03 复核）**：本节最初把 index 版写成「1696 行 / 126292B」，
> 那组数字**任何版本都对不上**（当时未核对）。实测三版：
> - index（`git show :path`）：1696 行 / 66409B
> - HEAD（`git show HEAD:path`）：1696 行 / 66409B —— 与本文件第 29 行「`git show :path` 拿到的是
>   HEAD 旧版」一致（该文件未 staged，index 内容 = HEAD 内容）
> - 现盘：1007 行 / 67023B（比事故当场多 3 行 / 少 6B，是修三处污染后的结果）
>
> 「1004 行」是**事故当场快照**，不是现盘值；引用时别混。

三处可见破坏：

1. 第 1 行多出 `import html`（变异器为了生成 `html.escape(...)` 自己插的）；
2. 第 2 行模块 docstring 被降级成普通字符串字面量 `'\n合并 HTTP 安全引擎模块…'`——因为 import 被插到了最前，docstring 不再是模块首语句；
3. 第 125 行残留未回滚的变异 `html.escape(f.get('severity')) in ['Critical', 'High']`（原文是 `f.get('severity') in ['Critical','High']`）。

## 2. 根因（三层）

**第一层：整文件重写。** `apply_mutation()` 的实现是 `ast.parse(src)` → `NodeTransformer` → `ast.unparse(tree)`。`ast.unparse` 只保证**语义等价**，不保证**文本等价**：所有注释消失、模块 docstring 变成裸字符串表达式、`import` 顺序重排、引号与空行风格统一。用 1696 行的真实源文件做输入，重写出来只剩 1004 行。

**第二层：恢复放在 `finally` 里，而 SIGKILL 不给 `finally` 机会。** `_run_one()` 先 `original = src_path.read_text()`，写完变异后靠 `finally: src_path.write_text(original)` 复原。`job_kill` / `Stop-Process -Force` 是信号级强杀，`finally` 不执行 ⇒ 源文件停在 unparse 版 + 那一个变异上。

**第三层：没有可用的回滚源。** 该文件当天刚做完 T1 emitter 迁移、共享缓存判据统一、D 包来源闸门三批改动，**全部未提交**；`git show :path` 拿到的是 HEAD 旧版（`_emit_finding` / `is_shared_cacheable` / `_looks_like_upstream_error_page` 计数全是 0），用它恢复会丢掉当天全部工作。仓库另有 5 处 broken link（`git fsck` EXIT=-1），stash 不可用。

## 3. 修法（五处）

1. **`PredicateMutator` 记录锚点**：`__init__` 增加 `self.result_node`，三个 `visit_*` 在 `self.applied = True` 时一并存下变异后的节点。
2. **`apply_mutation` 改为字节级切片**：`_find_anchor()` 按 `(lineno, col_offset)` + 算子允许的节点类型定位原节点；`_splice()` 按 `(lineno,col_offset,end_lineno,end_col_offset)` **只替换这一段字节**，其余字节原样保留。注释、docstring 位置、import 顺序、空行全部不受影响。
3. **不再往文件头插 import**：`escape_literal_membership` 生成 `__import__('html').escape(...)` 内联调用，从机制上消除「插 import 把 docstring 挤掉」这一类破坏。
4. **磁盘备份 + sha256 断言**：`_run_one()` 在写变异前 `_write_backup()` 把原始字节落到 `_runtime_cache/mutation_backups/<rel>.orig`；恢复后 `_restore_bytes()` 断言 sha256 与原始一致，不一致直接 `RuntimeError`。SIGKILL 之后可以 `--restore` 一键救回。
5. **启动/退出全目标快照校验**：`main()` 启动先 `restore_from_backups()` 清上次遗留，再对所有目标取 sha256 快照；`finally` 里逐个复核，漂移就打印 `SOURCE_DRIFT=<rel>` 并返回 1。同时新增 `--limit N` 支持分批跑。

## 4. 验证

| 项目 | 结果 |
| --- | --- |
| `pytest tests/test_predicate_mutation.py` | 17 passed EXIT=0 |
| 源树保真实证（4 个真实目标各一次变异） | `SPLICE_PROOF=OK bad=0`；注释行数 2/98/55/59 全不变，docstring 不变，行数不变，差异恰 1 行 |
| `import html` 注入 | 0 处 |
| `html.escape` 残留 | 0 处 |
| `__non_baseline_sentinel__` 残留 | 0 处 |
| 定向测试（engine_adversarial / execution_witness / engines_core / severity_hygiene / core_imports） | 290 进度点 [100%] 无 F/E，EXIT=0 |
| 6 候选实跑 | 6 个 `SURVIVED`，`SOURCE_DRIFT_COUNT=0`，48s |

## 5. 无法恢复的部分（如实披露）

`http_engines.py` 丢失的**约 39 行注释**（块注释与行内注释）没有可恢复来源：没有 `.bak`、没有 stash、git 对象库有 broken link、index 版是 HEAD 旧版。函数语义经 identity-unparse 探针验证未被改变（baseline rc=0 / identity rc=0 / `VERDICT=SAME`，除第 125 行外），但注释是不可重建的。后续若要补，只能按 HEAD 版注释人工回填对应区块——那属于可选的美化工作，不是正确性缺口。

## 6. 等价变异的连带发现

修好切片以后发现 **171 个候选里有 35 个是等价变异**：`escape_literal_membership` 打在 `"payload" in text` 这类**不含 `&<>"'` 的纯字面量**上时，`html.escape` 是恒等函数，跑了只会得到假的 SURVIVED。已在 `candidates()` 里标记 `Mutation.equivalent=True`，`--run` 不写盘、不跑测试，但**保留在报告里**（状态 `EQUIVALENT`）——把等价变异从分母里删掉会把存活率悄悄美化。

修完后真实可执行候选 **136 个**（117 escape − 35 等价 + 31 existence_to_all + 20 boundary_strict + 3 remove_baseline）。

## 7. 教训

1. **改写源码的工具，绝不能整文件 unparse。** 变异测试、自动修复、格式化都在改写源码；语义等价不等于文本等价，注释与 docstring 位置有独立价值（AST 解析能看见 docstring，看不见注释；`inspect` 与文档工具都依赖 docstring 位置）。
2. **恢复不能只靠 `finally`。** 任何「写盘 → 做事 → 恢复」的流程，恢复动作必须有两个通道：进程内的 `finally` + 进程外的持久备份。被强杀是常态，不是异常。
3. **危险操作前先建快照并校验。** 这次能证明「只有第 125 行被改、其余语义等价」，靠的是事后补的 identity-unparse 探针。若启动时就取全目标 sha256 快照（现在已实现），发现污染只需一条 `SOURCE_DRIFT` 日志，不必再回头做取证。
4. **未提交的大改动是脆弱资产。** 当天三批改动全在工作区，任一工具写坏都无法回滚。长任务应分段形成可回滚点，哪怕不 push。
5. **别把「杀掉一个变异」当成唯一产出。** 171 个候选里 35 个天生杀不掉。报告若只给存活率不给等价变异数，读者无法判断测试是真的弱还是变异本身是空的。
