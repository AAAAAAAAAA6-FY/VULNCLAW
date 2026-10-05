# 2026-09-19 FFUF 是唯一不受平台 RPS / 并发约束的外部工具

- **原始位置**：`src/vulnclaw/modules/vuln_scanner/directory_ffuf.py:46`（`run_ffuf_async` 限流治理）
- **结论（半句"为什么"）**：调用方把并发硬编码成 `-c 20` 且从不传 `-rate` ⇒ ffuf 成为**唯一**绕过平台 RPS / 并发治理的外部工具；对生产授权目标而言这就是"大流量 / 爆破"嫌疑动作。

## 现象

平台内部 HTTP 全走全局 RPS 限流，外部工具也大多接了治理 —— 唯独 ffuf 由调用方直接给 `-c 20`，平台侧的速率旋钮对它完全无效。

## 根因

限流治理是"按工具逐个接线"的，而 ffuf 这条线的并发参数写在调用点，不在治理层。

## 反例 / 不这么做会怎样

- 只在文档里写"请自行调小 `-c`" ⇒ 调用方一多必然有人忘记（事实上就是全都忘了）；
- 直接把 `-c` 钉死成一个小值 ⇒ 本地靶场 / 自建环境扫描被无谓拖慢，且无法按目标授权级别调档。

## 修法

在 `run_ffuf_async` 内部按 settings 收敛，调用方传什么都不越界：

- `-c`：取 `min(调用方值, ffuf_concurrency 上限)`；
- `-rate`：取 `ffuf_rate`，为 0 时继承全局 `rps` ⇒ 显式把 ffuf 并入平台速率口径。

## 为什么这样修

- 收敛点放在**执行入口**而不是调用点 ⇒ 无论多少调用方都不会漏（与"治理网只挂在 `run_tool` 上"同型思路）；
- 保留"调用方可以给更小值"的能力，不给"更大值"的能力 —— 上限在平台侧。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/vuln_scanner/directory_ffuf.py`：

```python
    # 统一限流治理（2026-09-19）：FFUF 此前是唯一不受平台 RPS/并发约束的外部工具
    # （调用方硬编码 `-c 20`），对生产授权目标即为"大流量/爆破"嫌疑动作。这里按 settings 收敛：
    #   -c   ：取 min(调用方值, FFUF_CONCURRENCY 上限)
    #   -rate：FFUF_RATE（0 = 继承全局 RPS），显式把 ffuf 并入平台速率口径
    _conc_cap = int(getattr(settings, "ffuf_concurrency", 0) or 0)
    if _conc_cap > 0:
        concurrency = max(1, min(int(concurrency or _conc_cap), _conc_cap))
    _rate = int(getattr(settings, "ffuf_rate", 0) or 0)
    if _rate <= 0:
        _rate = int(getattr(settings, "rps", 0) or 0)
```
