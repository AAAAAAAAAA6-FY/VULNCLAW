# 2026-10-31 nuclei 限流值把整轮扫描饿死

## 症状

单端点 nuclei 扫描跑满 120s 仍不结束，`-o` 输出文件 0 字节，平台侧记成
`Timeout after 120s`、exit=-1、stdout_len=0。手动加 `-stats` 复跑，统计行写着：

```
Templates: 4371 | Hosts: 1 | RPS: 6 | Matched: 0 | Errors: 51
Requests: 4181/10556 (39%)
```

11 分钟只走到 44%，线性外推要 **约 29 分钟**。

## 定位

先排除「不是模板加载、不是网速、不是目标慢」：

- 模板目录 13742 个 yaml，critical,high 命中 4371 —— 加载是一次性的，不解释 29 分钟。
- `Get-Process nuclei` 显示进程活着（pid 26600，CPU 9.65s），**不是挂死**。
- RPS 恒定在 **6~7**，与 nuclei 默认 `-rl 5` 几乎一致 ⇒ 限流值就是天花板。

`.env` 里写着 `NUCLEI_RATE_LIMIT=5`，而 `src/vulnclaw/config/settings.py` 的默认值
也被写成 5。**`.env` 会覆盖 settings 默认值**，所以只改 settings 不生效 —— 这是
本条事故真正咬人的地方。

## 修复

- `src/vulnclaw/config/settings.py`：`nuclei_rate_limit` 5 → **150**
  （nuclei 上游默认值）。
- `.env`：`NUCLEI_RATE_LIMIT=5` → `NUCLEI_RATE_LIMIT=150`，
  并补 `NUCLEI_CONCURRENCY=100`。
- 同一批还补了 `-c`（并发）：不传 `-c` 时 nuclei 吃默认 25，实测 `-c 50`⇒RPS 47、
  `-c 100`⇒RPS 206。

> `.env` 是 UTF-8 且 **CRLF(247) 与 LF(434) 混合**，按 `split('\r\n')` 逐行匹配会
> 把整块当成一行 ⇒ 必须用字节级 `raw.replace(b'NUCLEI_RATE_LIMIT=5', ...)`。

## 验证（同端点 `http://127.0.0.1:8791/api/safe`）

| 参数 | 请求数 | RPS | 耗时 |
|---|---|---|---|
| `-rl 5`（原默认，8 子目录） | 10556 | 6 | ~29 分钟（外推） |
| `-rl 150`，默认并发 25，8 子目录 | 10556 | 38 | 287.9s |
| `-rl 150 -c 50`，仅 http | 10205 | 47 | 218.1s |
| `-rl 300 -c 150`，仅 http | `-timeout 30 -retries 0` | 95 | 109.2s |
| `-rl 150 -c 100`，8 子目录 | 10556 | 26 | 401.4s |
| `-rl 150 -c 100`，仅 http | 10205 | **206** | **53.7s** |
| `-rl 150 -c 100`，http+ssl | 10250 | 28 | 370.9s |

## 教训

1. **`.env` 优先级高于 settings 默认值**。改 settings 而没同步 `.env`，等于没改 ——
   症状是「代码明明改了却不生效」，极难自查。
2. **RPS 恒定是限流的指纹**。看到 RPS 稳定在个位数，先看限流参数，再怀疑别的。
3. 限流、并发、模板集合是**三个独立瓶颈**，必须分别做对照才能定位 ——
   本案里 `-rl` 是首要、`-c` 是第二、协议子目录是第三（见
   `2026-10-31-nuclei-protocol-dirs-collapse-rps.md`）。

## 后续

- `docs/reports/TIMEOUT_SUGGESTIONS.md` 治目给 nuclei 的 `timeout_s: 599` 被
  `settings.nuclei_community_timeout_cap=120` 压住，已在 2026-11-01 用注释收口
  （安全阀语义，可调低不可调高）。
- 平台侧改为读 `-sj` 的 `percent/requests/errors` 判覆盖度，不再靠退出码推断。
