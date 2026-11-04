# 2026-11-01 nuclei 覆盖度归零被记成「扫完无发现」

## 症状

`nuclei` 在 120s 内 exit 0、`-o` 输出文件 0 字节，平台把这次调用记成
`success: true / results: 0`，报告里读起来就是「这台主机没有 CVE / 没有模板命中」。
实际上同一个靶场，nuclei 的统计快照写着 `requests: 3532 / percent: 100 /
errors: 3513` —— 3532 个请求里有 3513 个失败，命中数 0 的原因不是没漏洞，
而是几乎没有一次请求成功。

更早一次（`-mhe` 修复前）同一端点 3.1~5.3s 就退出，`percent: 4`、
`requests: 440`、`errors: 253` —— 覆盖只剩 4%，同样被记成成功。

## 定位过程

1. **先证伪「慢」**：手动跑 `-rl 5`，日志 `Requests: 4181/10556 (39%)`、RPS 恒 6~7
   ⇒ 慢是真，但那次手动跑最终能到 100%，与平台的 5.3s 退出不是同一现象。
2. **隔离 default_args**：平台 `default_args: "-silent -jsonl -duc -nc"` 逐个去掉跑，
   单项 6.2~12.2s、全组合 2.1s、平台路径 9.3s —— **都不报错、都 exit 0、都只跑 4%**。
   能跑完 10205 请求的那次是 53.7s。差异不在某个 flag 的语法错误，而在「为什么提前停」。
3. **读 `-h` 找到 `-mhe / -max-host-error`（默认 30）**。构造对照：默认 3.1s/4%、
   `-mhe 5000` 3.1s/4%、`-nmhe` **51.4s/100%（10250 请求，errors=11153）**
   ⇒ 元凶是「30 个 host error 就跳过整台主机」，靶场/WAF 的头 1~2 秒就攒满 30。
4. **再证「不可达也能报 percent=100」**：自定义正向对照模板（id
   `lab-safe-positive-control`，匹配正文里的 `SAFE`）。靶场 DOWN 时 `No results found`、
   OUT=0；靶场 UP 后 `1 matches found`、OUT=1963B ⇒ 输出管道本身是好的，
   所以「OUT=0」不能用来判断管道坏，而 `percent=100` 也不能用来判断目标活着。

## 根因（两层）

- **假成功源 1**：nuclei 默认 `-mhe 30` 会在错误数攒满后**跳过整台主机并 exit 0**，
  正常写完空输出文件。平台只看 `returncode == 0` 就当成功。
- **假成功源 2**：目标完全不可达时，nuclei 依旧 `exit 0`、`percent 100`、
  `errors >= requests`、`matched 0`。平台没有读 stats，无法区分
  「扫完确实无发现」与「一次都没连上」。

## 修复

1. `src/vulnclaw/config/settings.py` 新增
   `nuclei_disable_max_host_error: bool = Field(True, alias="NUCLEI_DISABLE_MAX_HOST_ERROR")`；
   `cve_nuclei.py` 在 args 里追加 `-nmhe`。（配套 `nuclei_rate_limit` 5→150、
   新增 `nuclei_concurrency=100`、新增 `nuclei_include_cve_templates=False`，
   见各自事故记录。）
2. `cve_nuclei.py` args 追加 `-sj -si 5`，新增
   `_parse_nuclei_stats()` / `_nuclei_stats_usage()`，把
   `coverage_percent / requests / request_total / request_errors / matched /
   templates_loaded / coverage_verdict` 写进 `tool_usage.jsonl`。
3. `src/vulnclaw/core/tool_registry.py` `run_tool(..., usage_extra=)` +
   `tool_governance.py` `record_result(..., extra=)`：只**补新键**、绝不覆盖
   `success/duration_ms/error/target_*` 七个核心字段（否则工具能用一行 stderr
   JSON 伪造自己的成功状态）。
4. `run_tool` 返回体加 `stderr_tail`（末 2000 字符）。`_STDERR_LIMIT=500` 砍的是
   头部，而 `-sj` 每 `-si` 秒追加一行、终态永远在尾部 —— 实测同一目标一次读不到
   stats、一次只读到 75% 的中间快照，两者都不是终态。
5. 裁决：`coverage_verdict` ∈ {`unknown`, `unreachable`, `partial`, `complete`}；
   `unreachable` 与 `partial` 都走 `_nuclei_degrade()`，日志明写
   「与『扫完无发现』不是一回事，报告不得据此断言无 CVE/无模板命中」。

## 验证

`_runtime_cache/tmp/coverage_verify.py` 打两个目标（活口 8791、死口 59999）：

```
活口: success=true duration_ms=20051 coverage_percent=100 requests=3532
      request_errors=3513 matched=0 coverage_verdict=complete
死口: success=true duration_ms=18926 coverage_percent=100 requests=3532
      request_errors=3972 matched=0 coverage_verdict=unreachable
```

死口日志：`🧬 [Nuclei] 降级：目标不可达：3532 个请求全部失败（errors=3972，matched=0）
⇒ 与「扫完无发现」不是一回事`。

## 教训

1. **`returncode == 0` 不等于「扫完了」**。任何自己决定提前退出的工具，都必须
   把「完成度」当独立信号采集，不能只看退出码。
2. **`0 结果` 至少有三种含义**：扫完无发现 / 没扫完 / 根本没连上。三者必须可区分，
   否则报告里的「无漏洞」是假陈述。
3. **终态在尾部**。凡是周期性打点（stats / 进度）的工具，截断 stderr 头部会把
   终态整段丢掉；要么保留尾部，要么按行取最后一条。
4. **`percent=100` 可能是假的**。死目标也报 100 —— 判可达性只能靠
   `errors >= requests` 这类结构性证据，不能靠进度百分比。

## 后续

- `http/cves`（4320 模板）默认不进同步路径，需要 CVE 时走 `-id` 定向复扫。
- 真实站点尚未测 FP（本机无法闭环），对外交付时必须如实标注。
