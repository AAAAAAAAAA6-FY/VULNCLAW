# THREE_ARM_STATS（P5 三臂统计显著性，脚本生成勿手改）

- 输入：_runtime_cache/three_arm_result.json
- 方法：Mann-Whitney U（端点 confirmed 序列）+ McNemar 配对 + Bootstrap 95% CI（B=10000, seed=20261203）

## 各臂 confirmed 率 Bootstrap 95% CI

| 臂 | k/n | rate | 95% CI |
|---|---|---|---|
| A | 7/14 | 0.500 | [0.214, 0.786] |
| B | 5/14 | 0.357 | [0.143, 0.643] |
| C | 7/14 | 0.500 | [0.214, 0.786] |

## 两两比较

| 对 | U | p(MWU) | discordant(0→1/1→0) | p(McNemar) |
|---|---|---|---|---|
| A vs B | 84 | 0.4695 (holm 1.0000) | 0/2 | 0.5000 |
| A vs C | 98 | 0.9788 (holm 1.0000) | 0/0 | 1.0000 |
| B vs C | 84 | 0.4695 (holm 1.0000) | 2/0 | 0.5000 |

## 结论模板（按数据回填）

- 最优臂：A（rate=0.500）
- A vs B：不显著（p_mw=0.4695, p_mc=0.5000）
- A vs C：不显著（p_mw=0.9788, p_mc=1.0000）
- 路线图口径：『只有在留出集上稳定获益，才扩大主导范围』——显著性不足即维持确定性主导，不扩 LLM 调度权。