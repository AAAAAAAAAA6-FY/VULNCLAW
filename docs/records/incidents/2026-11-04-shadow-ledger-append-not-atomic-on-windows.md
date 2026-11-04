# 归因账本静默丢行 10~35%：Windows 上 `open(path, "a")` 不是原子追加

- **日期**：2026-11-04
- **位置**：`src/vulnclaw/core/shadow_predicate.py`（`_append_jsonl`）
- **影响面**：影子判据 L1 归因账本 `_runtime_cache/attribution/predicate_attribution.jsonl`
- **发现方式**：自造探针（不是用户报告，也不是测试红）

---

## 一、现象

我为影子判据写了一段「单次 `write` 完整行，减小多进程交错撕裂的概率」的追加函数，
并在 docstring 里承诺它足够安全。随后写探针去实测自己的承诺（A/B/C/D/E 五组），B 组
（8 线程 × 400 行）返回：

```
B_intact false   expected 3200   lines 2874   corrupt 1
```

**丢了 326 行（10.2%）**，还有 1 行撕裂成半截 JSON。三次复跑分别是 2874 / 2850 / 2838。
而且 `errors: []` —— 一个异常都没有，因为下面这行把一切都吞了：

```python
except Exception:  # noqa: BLE001
    return
```

## 二、根因

原实现（`03cfe95` 之前的版本）：

```python
with open(path, "a", encoding="utf-8", newline="\n") as fh:
    fh.write(line)
    fh.flush()
```

**`"a"` 在 Windows 上不是原子追加。** CPython 把它翻成 CRT 的 `O_APPEND`，而 CRT 对
`O_APPEND` 的实现是**先 `lseek` 到文件末尾、再 `write`**，两步之间没有互斥。两个句柄
同时 seek 到同一偏移，后写的那个覆盖先写的那个 —— 于是行就消失了。

这解释了三件事：

1. 为什么是**丢行**而不是**乱序**：覆盖发生在同一偏移上。
2. 为什么有 1 行撕裂：两行长度不同时，短的那行只覆盖掉长的那行前半截。
3. 为什么 `except` 没抓到任何异常：覆盖是「成功写入」，没有任何错误码。

**为什么这比直接报错危险**：归因账本是「分歧率」这个结论的唯一数据源。丢了 15% 的
行之后，离线聚合算出来的 `divergence_rate` 会偏低，而**偏低的分歧率恰好是「候选判据
没问题、可以写回」的证据**。也就是说，这个缺陷会主动伪造「可以改生产判据」的许可。

`docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md` 的 T10 节里我自己写过「L3 只有在
benchmark Δ0 时才写回」——如果账本丢行，连 L3 的输入都是假的。

## 三、修法

两道锁，**各自负责不同的事**（这一点最初被我写错，见第五节）：

```python
_APPEND_LOCK = threading.Lock()          # 同进程
_LOCK_SUFFIX = ".lock"                   # 跨进程：账本旁边的锁文件
_LOCK_TIMEOUT_S = 5.0

with _APPEND_LOCK:
    lock_fh = open(lock_path, "a+b")
    lock_fh.seek(0)
    ... 非阻塞轮询 _lock_fd(lock_fh.fileno()) 到 deadline ...
    fh = open(path, "ab")                # 拿到锁之后才 open
    fh.write(data); fh.flush(); os.fsync(fh.fileno())
```

`_lock_fd` 在 Windows 上是 `msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)`，POSIX 上是
`fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)`。

**为什么「拿到锁之后才 open」**：偏移在 `open` 的那一刻就定了。先 open 再抢锁，
拿到的偏移可能已经被别人用掉了，等于没抢。

**为什么不改成「一条记录一个文件」**：账本是 append-only 事件流，改成目录会让离线聚合
从「读一个文件」变成「扫一个目录 + 排序」，而排序键 `ts` 在多进程下本身也不单调。
加锁只多两次系统调用。

## 四、验证（四象限，不是推测）

同一批用例跑四遍，每次只拆一道锁（`_runtime_cache/tmp/probe_append_matrix.py`）：

| 配置 | 同进程 8×800 行 | 跨进程 6×400 行 |
|---|---|---|
| 两道都在 | 6400/6400 撕裂 0 | 2400/2400 撕裂 0 |
| 只拆线程锁 | 6400/6400 撕裂 0 | 2400/2400 撕裂 0 |
| 只拆文件锁 | 6400/6400 撕裂 0 | **1545/2400 撕裂 3** |
| 两道都拆 | **4192/6400 撕裂 1** | **1551/2400 撕裂 0** |

修复后直接调真 `_append_jsonl`（不是复刻逻辑）：
线程 `EXPECTED=3200 LINES=3200 CORRUPT=0`、跨进程 `EXPECTED=1200 LINES=1200 CORRUPT=0`。

## 五、这张表推翻了我自己的归因

修复时我在 docstring 里写过「实测 8 线程 × 400 行 = 期望 3200 行、实际落 2850 行 + 5 行
撕裂」——**那个数字来自跨进程混合场景，不是线程场景**。四象限数据说明的是：

- **正确性靠文件锁**。Windows 的 `LockFile` 是**按句柄**生效的，同进程里两个不同句柄
  也会互相阻塞，所以文件锁顺带把同进程的线程也串起来了。
- **线程锁不是正确性，是成本**。只拆它一行不丢（走的是 2ms 轮询文件锁的慢路径）。

所以「线程锁」这一条**没有行为用例**，只有 `test_append_takes_both_locks` 这条 AST
结构断言兜着。**给不存在的现象编一条行为用例，比没有这条用例更糟** —— 它会让后来的
人以为这里有人盯着。

## 六、口径边界

1. 拦不住 `os._exit`、SIGKILL、断电：锁在，但写入没落盘。要更强只能上 WAL。
2. 锁文件本身成为共享状态：账本目录必须可写，否则一次都写不进去（已有降级：静默放弃）。
3. 轮询上限 `_LOCK_TIMEOUT_S = 5.0`：超时后放弃这一条，不阻塞扫描。这条**也有代价**
   ——高竞争下会丢记录，只是从「随机丢」变成「有上限地丢」。
4. 只覆盖单机多进程。跨机器共享目录（NFS/SMB）上的 `flock` 语义不在验证范围内。
5. 顺带查清的**系统性成因**：本机 `tempfile._candidate_tempdir_list()` 全部候选都不可写
   （`AppData\Local\Temp` / `Windows\Temp` / `c:\tmp` / `\\tmp` 全 `PermissionError`），
   只有 cwd 可写 ⇒ `gettempdir()` 回落到仓库根。这是根目录出现 `nul` 魔法文件、
   `tests/test_layout_guard.py` 三条守卫存在、以及各种探针临时目录建在仓库根的统一原因。
   与本缺陷无因果关系，但同一晚一起查清。

## 七、教训

1. **注释里写「减小概率」= 承认没解决。** 原注释「单次 write 完整行，减小多进程交错
   撕裂的概率」读起来像已经处理好了，实际只是把「一定丢」降成「大概率丢」。判据措辞
   必须和它真正能证明的东西对齐。
2. **静默吞异常的代价是延迟暴露**：`except Exception: return` 让 826 条探针记录全部
   写进真实账本而无人知晓（`SIZE=293583 LINES=825 REASON_PROBE=817`）。
3. **docstring 里的承诺就是待验证断言**。「绝不抛异常」「足够安全」写下来的那一刻，
   就该有一条探针去试它 —— `attribute()` 的 `AttributeError` 也是这样被抓到的。
