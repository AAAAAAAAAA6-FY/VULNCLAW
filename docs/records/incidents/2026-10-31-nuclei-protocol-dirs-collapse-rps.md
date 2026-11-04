# 事故：nuclei 协议子目录全挂，把单端点 RPS 从 206 压到 26（2026-10-31）

## 症状

单端点 nuclei 模板扫描（`-severity critical,high`）在平台上**永远跑不完**：

- `nuclei` 工具 `duration_ms` 顶到调用方给的 120s 上限，`exit=-1`、`stdout_len=0`；
- 平台日志打 `Timeout after 120s`，扫描报告里这一项没有任何 finding；
- 但目标其实**没有任何 critical/high 漏洞** —— 也就是说「超时」和「无漏洞」在报告里长得一模一样。

同期另有一个更大的坑（`-mhe 30` 静默丢 95% 覆盖）见
`2026-11-01-nuclei-max-host-error-aborts-scan.md`；限流值把扫描饿死见
`2026-10-31-nuclei-rate-limit-starves-scan.md`。**三者是三个独立 bug，必须分别证明**——
只修一个，剩下的仍会让「超时」回来。

## 定位过程

先把变量一个个钉住（同一端点 `http://127.0.0.1:8791/api/safe`，模板库
`C:/Users/39624/nuclei-templates`，子进程 env 显式钉可写 `TEMP/TMP/TMPDIR` +
`HOME/USERPROFILE/NUCLEI_CONFIG_DIR`）：

| 参数 | 请求数 | RPS | 耗时 |
|---|---:|---:|---:|
| `-rl 5`，8 个协议子目录 | 10556 | 6 | ~29 分钟（线性外推） |
| `-rl 150`，不传 `-c`（吃默认 25），8 子目录 | 10556 | 38 | 287.9s |
| `-rl 150 -c 50`，**仅 http** | 10205 | 47 | 218.1s |
| `-rl 300 -c 150`，仅 http，`-timeout 30 -retries 0` | 10205 | 95 | 109.2s |
| `-rl 150 -c 100`，8 子目录 | 10556 | 26 | 401.4s |
| `-rl 150 -c 100`，**仅 http** | 10205 | **206** | **53.7s** |
| `-rl 150 -c 100`，**http + ssl** | 10250 | 28 | **370.9s** |

读法：

1. RPS 恒在 6~7 ⇒ 限流值 `-rl 5` 是第一道瓶颈（不是模板加载、不是网速、不是挂死）。
2. 不显式给 `-c` 时 nuclei 吃默认 25 ⇒ 第二道瓶颈（38 RPS）。
3. `-c 100` 下**只挂 http** ⇒ RPS 206 / 53.7s；**多挂一个 ssl** ⇒ RPS 28 / 370.9s，
   凭空多出 317 秒；8 个子目录全挂 ⇒ RPS 26 / 401.4s。

⇒ 协议子目录是**第三道且最致命**的瓶颈：无关协议的模板在 http 目标上**空转到超时**，
它们各自把连接耗在等待上，把整轮吞吐拖垮。

## 根因

`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py` 原本对每个协议子目录
（`http/dns/network/ssl/cloud/headless/javascript/file`）都无条件追加一个 `-t <dir>`。
模板库是按协议分挂的，于是**给 http 目标跑的扫描里，86% 的模板在等一个永远不会来的协议**。

## 修复

1. `src/vulnclaw/config/settings.py` 新增 `nuclei_extra_protocol_dirs: str = Field("", alias="NUCLEI_EXTRA_PROTOCOL_DIRS")`
   —— 需要 file/cloud/headless/javascript 等特殊协议时显式追加（逗号分隔）。
2. `src/vulnclaw/modules/vuln_scanner/cve_nuclei.py` 协议子目录改为**按目标 scheme 选**：
   - `_want = ["http"]`
   - 目标以 `https://` 开头 ⇒ 追加 `ssl`
   - 目标不带 scheme（裸主机名）⇒ 追加 `dns`、`network`
   - 再按 `nuclei_extra_protocol_dirs` 逗号分隔追加
   - 最终 `_tpl_subs = [d for d in _want if os.path.isdir(os.path.join(_tdir_abs, d))]`

## 验证

- 平台路径实测：`run_nuclei_async("http://127.0.0.1:8791/api/safe", severity="critical,high", timeout=400)`
  ⇒ 模板子目录加载数从 8 降到 **1**（日志 `🧬 [Nuclei] 模板按协议子目录显式加载 1 个: http`）。
- 与另两处修复合并后的单端点耗时：**18.6s**（在 120s cap 内）。
- `tests/test_tool_wiring_regressions.py`、`tests/test_community_nuclei.py`、
  `tests/test_defect_c_e_guard.py` 全绿。

## 教训

1. **「慢」要按维度拆开测**：限流 / 并发 / 模板集合是三个**独立**瓶颈，
   混在一起只看总耗时永远定位不到。方法：对同一端点只改一个变量，各测一轮。
2. **子目录粒度比目录粒度有信息量**：`http` vs `http+cves` vs `http` 的 16 个非 CVE 子目录，
   三组实测（398.7s / 362.9s / 17.7s）才把「模板集合」这一维钉死。
3. **退出码 0 与「跑完」不是一回事**：nuclei 进程正常退出但可能只跑了 4%（见
   `-mhe` 那篇）。平台必须读 `-sj` 的 stats 才能知道覆盖率。

## 后续

- 协议维度若要放开，须先测「http+ssl」「http+dns」各自的代价，而不是一次全挂。
- 需要 file/cloud/headless/javascript 协议时，走独立扫描路径，不要混进 http 主线。
