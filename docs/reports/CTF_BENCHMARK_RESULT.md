# CTF 真实检测率基准 · 结果

> 由 scripts/ctf_benchmark.py 生成于 2026-10-18 12:04:32；勿手改。
> 在线探测预算已用 0/30（<=30，官方环境限定）。

## 总览

- 可判分题数：2 ｜ 宽松命中：0（0.0%）｜ 严格命中：0（0.0%）
- 平均用时：1501.3s ｜ 总 finding：19 ｜ confirm(>=0.8)：0
- 跳过：SKIPPED_NO_AUTH 0 ｜ SKIPPED_FIXTURE_FAIL 0 ｜ ERROR 0

## 分漏洞类型

| 类型 | 题数 | 宽松 | 严格 | 平均用时 |
|---|---|---|---|---|
| info_leak | 2 | 0 | 0 | 1501s |

## 逐题明细

| 题号 | 平台 | 类型 | 状态 | finding | 用时 | 报告 |
|---|---|---|---|---|---|---|
| pico-inspect-html | picoctf-local | info_leak | MISS | 0 | 1501s | - |
| pico-where-robots | picoctf-local | info_leak | MISS | 19 | 1501s | report_http___127_0_0_1_18102__20261018_114524_225496955500.json |

## 覆盖缺口（MISS / 宽松未严格）

- pico-inspect-html（info_leak）：MISS；{"matched": [], "types_seen": []}
- pico-where-robots（info_leak）：MISS；{"matched": [], "types_seen": ["crlf注入-响应拆分(注入location)", "命令注入-疑似(分号注入-id)", "缺少安全头: strict-transport-security", "缺少安全头: content-security-policy", "security headers 综合评分", "命令注入-疑似(sh执行)", "缺少安全头: x-frame-options", "缺少安
