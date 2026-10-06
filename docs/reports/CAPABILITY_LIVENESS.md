| 能力 | L1 配置 | L2 工具 | 内置兜底 | 结论 |
|---|---|---|---|---|
| `cross_check` | N/A | ALL_MISSING | `none` | 🟢 有 fail-open 证据（非静默） |
| `dir_brute` | N/A | OK 1/1 | `none` | 🟢 工具层健康 |
| `endpoint_discovery` | N/A | OK 3/5 | `crawler_bfs` | 🟢 工具层健康 |
| `fingerprint` | N/A | ALL_MISSING | `builtin_fingerprints` | 🟡 降级：靠 builtin_fingerprints |
| `liveness` | N/A | OK 1/1 | `builtin_probe` | 🟢 工具层健康 |
| `oob` | N/A | ALL_MISSING | `builtin_dnslog` | 🟡 降级：靠 builtin_dnslog |
| `param_discovery` | N/A | OK 1/1 | `none` | 🟢 工具层健康 |
| `port_scan` | OFF | OK 3/3 | `builtin_socket_scan` | 🔴 配置关闭 |
| `sast` | ON | OK 2/3 | `none` | 🟢 工具层健康 |
| `secret_scan` | ON | OK 2/2 | `none` | 🟢 工具层健康 |
| `sqli_deep` | N/A | OK 1/1 | `none` | 🟢 工具层健康 |
| `subdomain_enum` | OFF | OK 2/2 | `none` | 🔴 配置关闭 |
| `template_scan` | N/A | OK 1/1 | `none` | 🟢 工具层健康 |
| `web_probe` | N/A | OK 2/2 | `none` | 🟢 工具层健康 |
| `xss_deep` | N/A | OK 1/1 | `builtin_xss_engine` | 🟢 工具层健康 |

汇总（capabilities 共 15 项）
  · 🔴 致命（工具全缺 + 无兜底）: 0
[13:51:50] [INFO] 💡 工具 'commix' 未在系统 PATH 或 thirdparty/ 中找到。如需补齐，运行：运行  python scan.py setup --download-thirdparty  自动下载补齐
[13:51:50] [INFO] 💡 工具 'codeql' 未在系统 PATH 或 thirdparty/ 中找到。如需补齐，运行：运行  python scan.py setup --download-thirdparty  自动下载补齐
====================================================================================================
能力存活普查 —— L1 配置 / L2 工具（权威口径）
====================================================================================================
能力                        L1     L2            兜底                    结论
----------------------------------------------------------------------------------------------------
cross_check               N/A    ALL_MISSING   none                  🟢 有 fail-open 证据（非静默）
dir_brute                 N/A    OK 1/1        none                  🟢 工具层健康
endpoint_discovery        N/A    OK 3/5        crawler_bfs           🟢 工具层健康
fingerprint               N/A    ALL_MISSING   builtin_fingerprints  🟡 降级：靠 builtin_fingerprints
liveness                  N/A    OK 1/1        builtin_probe         🟢 工具层健康
oob                       N/A    ALL_MISSING   builtin_dnslog        🟡 降级：靠 builtin_dnslog
param_discovery           N/A    OK 1/1        none                  🟢 工具层健康
port_scan                 OFF    OK 3/3        builtin_socket_scan   🔴 配置关闭
sast                      ON     OK 2/3        none                  🟢 工具层健康
secret_scan               ON     OK 2/2        none                  🟢 工具层健康
sqli_deep                 N/A    OK 1/1        none                  🟢 工具层健康
subdomain_enum            OFF    OK 2/2        none                  🔴 配置关闭
template_scan             N/A    OK 1/1        none                  🟢 工具层健康
web_probe                 N/A    OK 2/2        none                  🟢 工具层健康
xss_deep                  N/A    OK 1/1        builtin_xss_engine    🟢 工具层健康
====================================================================================================

汇总（capabilities 共 15 项）
  · 🔴 致命（工具全缺 + 无兜底）: 0
  · 🟡 降级（工具全缺但有兜底）: 2
  · 🔴 配置关闭（L1=OFF）      : 2

L3（端到端）本脚本**刻意不做**
--------------------------------
自己造样本极易造出「假阳性探针」—— 把「探针坏了」误报成「能力全活」，
那比不测更坏。L3 复用项目自己的 fixture（`scripts/fixture_health_check.py`，
583 case，声明了「期望检出」），不会造假。⇒ L3 需单独派工。

另有一项**独立发现**（不在本表范围）
------------------------------------
87 个引擎里只有 **10 个**的类 docstring 有完整「能力边界声明」
（can_detect / cannot_detect / 前置条件），**77 个缺失**；
且**0 个**在 docstring 里声明所依赖的工具名。
⇒ 引擎层根本没有可机器化的能力描述，
   「按能力清单逐项审计」目前只能依赖 `capabilities` 这 15 项 + fixture。

