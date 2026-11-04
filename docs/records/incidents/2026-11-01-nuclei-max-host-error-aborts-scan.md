# 2026-11-01 nuclei `-max-host-error` 静默中止整轮扫描

**状态**：已修复（`-nmhe` + 限流/并发/协议子目录三处联动）
**发现时间**：2026-11-01 00:41–00:47
**影响**：nuclei 模板扫描通道**静默损失 95% 覆盖**，且平台侧看不到任何失败信号
**严重级别**：P0（能力通道假成功）

---

## 一、表象

平台日志长期出现下面这条「成功」记录：

```
🧬 [Nuclei] 启动: target=http://127.0.0.1:8791/api/safe severity=critical,high timeout=120s
🧬 [Nuclei] 执行成功 exit=0，输出文件 ...\tmpnzpnnect.json size=0B
🧬 [Nuclei] 解析完成，共 0 条结果
```

`exit=0`、`success=true`、`duration_ms=9243`、`_runtime_cache/metrics/tool_usage.jsonl`
记的是成功。看上去是「扫完了，这个端点确实没有 critical/high 漏洞」。

**实际是：只跑了 4% 的模板，剩下 96% 被 nuclei 自己跳过了。**

---

## 二、定位过程（四步，每步都有反例）

### 步骤 1：先怀疑「慢」，把它否掉

`thirdparty/nuclei.exe` 裸跑（继承父进程 TEMP）：

```
[FTL] Could not initialize protocols: could not create dialer:
mkdir C:\Users\39624\AppData\Local\Temp\nuclei963910751: Access is denied.
```

**1 秒 FTL 退出**——不是慢，是起不来（受限 TEMP 无法建 dialer 目录）。
但平台侧 `_tool_child_env`（`src/vulnclaw/core/tool_registry.py:1432`）已经无条件覆盖
`TEMP`/`TMP`/`TMPDIR`，平台路径**并没有**这个 FTL。⇒ 此线索只解释裸跑，不解释平台超时。

### 步骤 2：怀疑「限流」，真凶之一

加 `-stats` 观察：

```
Templates: 4371 | Requests: 4181/10556 (39%) | RPS: 6 | Errors: 51
```

11 分钟只到 44%，线性外推 **~29 分钟**。RPS 恒 6~7，恰好等于 `-rl 5`。

**这是第一道瓶颈**：`-rl 5` 把 10205 个请求压到 29 分钟，而调用方 cap 是 120s。

### 步骤 3：怀疑「协议子目录」，第二、三道瓶颈

| 参数 | 请求数 | RPS | 耗时 |
|---|---|---|---|
| `-rl 150`，默认并发 25，8 子目录 | 10556 | 38 | 287.9s |
| `-rl 150 -c 50`，仅 http | 10205 | 47 | 218.1s |
| `-rl 150 -c 100`，8 子目录 | 10556 | 26 | 401.4s |
| `-rl 150 -c 100`，仅 http | 10205 | **206** | **53.7s** |
| `-rl 150 -c 100`，http + ssl | 10250 | 28 | **370.9s** |

**第二道**：不显式传 `-c` 时吃默认并发 25。
**第三道且最致命**：`ssl` 子目录对 `http://` 目标逐个 TLS 握手 + 超时重试，
把 53.7s 拖到 370.9s（+317s）。8 个协议子目录全挂 ⇒ 401.4s。

### 步骤 4：走进死胡同后回头——真正的根因

修完上面三处后，平台路径报「成功」，但我用**平台完整 args** 直接跑 `nuclei.exe`：

```
ELAPSED=5.3s RC=0 outsize=0
{"requests":"440","percent":"4","errors":"253","templates":"4252","total":"10205"}
```

**5.3 秒就退出，只跑 4%。** 这不是慢，是**提前中止**。

bisect `default_args`（`-silent -jsonl -duc -nc`）：

| 变体 | 耗时 |
|---|---|
| `-silent` | 6.2s |
| `-jsonl` | 6.2s |
| `-duc` | 6.2s |
| `-nc` | 12.2s |
| 四个全开 | 2.1s |

单项都不超 12.2s——**没有哪个 default_arg 是元凶**。所有跑法都在极早阶段退出。

最后测 `-max-host-error`（`nuclei -h` 里有，此前一直被忽略）：

| 参数 | 耗时 | 完成度 |
|---|---|---|
| 默认（`-mhe 30`） | 3.1–5.3s | **4–5%**（440/10205 请求） |
| `-mhe 5000` | 3.1s | 4%（抬到 5000 也不够） |
| **`-nmhe`** | **51.4s** | **100%（10250/10205 请求，RPS 208）** |

**根因**：nuclei 默认 `-mhe 30`——同一主机累计 30 个请求错误后**整台主机被跳过**。
靶场/带 WAF 的目标错误量上千（实测 `errors: 11153`），30 个错误在头 1~2 秒内就攒满，
于是 nuclei 立刻放弃主机、**以 exit 0 正常退出**、`-o` 写空文件。

平台把它读成「扫完了、没有发现」，而 `metrics/tool_usage.jsonl` 记 `success:true`。
**这是本项目最危险的一类缺陷：失败被伪装成成功。**

---

## 三、修复

### 代码

1. `src/vulnclaw/config/settings.py` 新增
   `nuclei_disable_max_host_error: bool = Field(True, alias="NUCLEI_DISABLE_MAX_HOST_ERROR")`
2. `src/vulnclaw/config/settings.py` `nuclei_rate_limit` 5 → **150**（`-rl`）
3. `src/vulnclaw/config/settings.py` 新增 `nuclei_concurrency = Field(100, ...)`（`-c`）
4. `src/vulnclaw/config/settings.py` 新增 `nuclei_extra_protocol_dirs = Field("", ...)`
5. `src/vulnclaw/modules/vuln_scanner/cve_nuclei.py` args 追加 `-c <nuclei_concurrency>`
6. `src/vulnclaw/modules/vuln_scanner/cve_nuclei.py` 协议子目录按目标 scheme 选
   （http 恒选；https 追加 ssl；裸主机名追加 dns/network；其余靠显式配置追加）
7. `src/vulnclaw/modules/vuln_scanner/cve_nuclei.py` args 追加 `-nmhe`
8. `.env` 字节级替换 `NUCLEI_RATE_LIMIT=5` → `150` + `NUCLEI_CONCURRENCY=100`

> ⚠️ 第 8 条是关键：`.env` 里原有一行 `NUCLEI_RATE_LIMIT=5` **覆盖了** settings 默认值。
> 只改 settings 不生效，必须同时改 `.env`。（`.env` 为 UTF-8 且 CRLF/LF 混合，
> `split('\r\n')` 匹配不到，需字节级 `replace`。）

### 验证

| 层次 | 证据 |
|---|---|
| 裸跑 | `-nmhe` ⇒ 51.4s / percent=100 / requests=10250 / RPS 208 |
| 平台路径 | `run_nuclei_async("http://127.0.0.1:8791/api/safe", severity="critical,high", timeout=400)` ⇒ **elapsed=50.1s**（修复前 120.2s 超时） |
| 输出管道正向对照 | 自制 `lab-safe-positive-control` 模板 ⇒ **1 match / 1963B JSON**，证明 `-o` 落盘 + `-jsonl` 解析链路完好 |

---

## 四、连带发现（比 bug 本身更重要）

做正向对照时，靶场进程已经全部退出（8090/8091/8092/8791 全 DOWN，`Get-Process python` 为空）。
此时 `run_nuclei_async` 依然返回 `success=true`、`results=0`。

**⇒ 「results=0」有两种完全不同的含义：**
1. 扫完了，确实没有漏洞；
2. 目标根本连不上，所有请求都失败，nuclei 照样 exit 0。

平台目前**无法区分这两种情况**，报告都会写「未发现 CVE/模板命中」。
这是同类的第二个假成功源，已记录为待修（见「后续」）。

---

## 五、教训

1. **`exit=0` + 空输出 ≠ 扫描成功。** nuclei 有一整套「静默降级」行为
   （`-mhe` 跳过主机、`-no-interactsh` 放弃 OOB、模板缺失 fail-closed），
   每一个都能产出「正常退出 + 空结果」。判成功必须看 `percent`/`requests` 覆盖度，
   不能只看 `rc` 和 `-o` 大小。
2. **别在第一个看起来合理的假设上收工。** `-rl 5` 确实是真瓶颈，修完也确实变快了，
   但「变快」掩盖了「变快只是因为更早放弃」。**性能修复要先证明覆盖度没掉。**
3. **`-stats` 是本项目 nuclei 观测的唯一窗口。** 没它时 `percent=4` 完全不可见。
   建议在平台侧总是带上 `-stats` 并把 stats 落进 metrics。
4. **正向对照不可省。** 只测「无发现」时，管道断了和没漏洞无法区分。
   必须有一条「必然命中」的模板来证明输出链路活着。

---

## 六、后续（未完成）

- [ ] 平台侧解析 nuclei `-stats` 输出，把 `percent`/`requests`/`errors` 落进
      `tool_usage.jsonl`，覆盖度不足（<90%）时判「部分失败」而非成功。
- [ ] `results=0` 且 `-o` 为空时，区分「扫完无发现」与「目标不可达」：
      比对 stats 的 `requests` 是否为 0。
- [ ] `settings.py:1674 nuclei_community_timeout_cap=120` 与
      `tool_directory.yaml:22 timeout_s: 599` 的矛盾收口（当前 120 cap 压过治目 599）。
- [ ] `-stats` 在 `-silent` 下仍能输出到 stderr，可作为稳定的覆盖度探针。
