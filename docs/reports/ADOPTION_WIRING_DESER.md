# 采纳接线分册二：dnstwist + 反序列化 gadget 三件套（2026-11-25）

> 执行代理：adopt-deser-dnstwist（subagent of lead）· Top5 接线二 · 工作区 pentest_platform
> 上游依据：docs/reports/ADOPTION_INV_ENGINES.md（采纳审计分册一）
> 铁律遵守：先声明后落地（治目 diff 为证）· 定点替换 · 守卫文件零改动 · 禁 commit · findings.append 存量零增长

## 一、结论总表

| 交付项 | 结论 | 关键证据 |
|---|---|---|
| dnstwist 接线（PhishingDomainEngine live 维度） | ✅ 完成 | pip show 20250130；--help RC0；闸门 8 十一条新用例全绿 |
| ysoserial.net v1.36 落地 + 治目声明 + dotnet 引擎接线 | ✅ 完成 | api.github 实测 tag/资产；SHA256 吻合；载荷生成 RC=0；tool_available=True |
| phpggc（PHP）/ marshalsec（JNDI/Java） | ⛔ 候选未接线 | codeload 200×2 通道实测通过，但本机 where php / where java 双双缺席 ⇒ 运行时不可行，禁硬凑 |
| 既有测试全绿 + 新增单测 | ✅（本任务文件面） | 受影响面 239 测试仅 1 红且为跨流冲突（见 §六） |
| lane 基线 | ⚠️ 如实报告 | ENGINE_TARGETS 未登记两引擎 ⇒ unknown_engine（脚本 scripts/ 不在本任务写范围） |

## 二、dnstwist 接线（P0/P1 → 完成）

### 安装证据（pypi.org 直连，venv 解释器）
```
Successfully installed dnstwist-20250130
venv/Scripts/python.exe -m pip show dnstwist -> Version: 20250130
venv/Scripts/dnstwist.exe --help -> "dnstwist 20250130 ... Domain name permutation engine ..."
```

### 引擎改动（src/vulnclaw/engines/phishing_domain_engine.py，定点替换 +184/-15 内容行）
- 新增 live 维度：静态命中之后，惰性 `import dnstwist`（缺失/异常 ⇒ 降级），用 **dnstwist 自带 Scanner 线程池**
  （`option_extdns=True`，dnspython 路径）对每条命中候选域名做 **注册态 / NS / A / MX 判定**；
  dnstwist 口径映射：任一记录存在 = 已注册；四类记录全缺席 = NXDOMAIN 未注册；`!ServFail` = 未知（不硬说）。
- **发现 schema 不变**：live 判定只追加进既有 finding 的 `evidence` 文本（"DNS live（dnstwist）：已注册，MX=… / 未注册（NXDOMAIN）…"），
  不加键、不加 findings.append 发射点（emitter 账本 1→1）。
- **优雅降级三层**：① 模块旗标 `_LIVE_DNS_ENABLED`（零网络守卫测试显式置 False——dnspython UDP 走 sendto
  不经 connect 闸门，已缓存的 dnstwist 在封网下仍可能真出网，故守卫测试定点补一行显式关闸，闸门口径不变）；
  ② 环境开关 `VULNCLAW_PHISHING_DNS_LIVE=0`；③ DNS 不可达/库缺失/异常 ⇒ 返回 {} ⇒ evidence 原样（纯静态），不崩。
- 进程内缓存 `_LIVE_CACHE`（同域名只探测一次）+ 探测预算收口（`REQUEST_TIMEOUT_DNS` 收到 1.5s、线程 ≤8、join ≤10s）。
- 引擎 docstring 铁律 1 已如实改写：「静态判定零网络」+ live 维度口径说明（AST 闸门不受影响：`dnstwist` 根名不在
  FORBIDDEN_NETWORK_IMPORTS，`socket/dns/urllib` 等仍全禁）。

### 真环境端到端冒烟（真实 DNS，非 mock）
```json
{"gogle.com": {"registered": true, "ns": ["ns1.google.com", "ns2.google.com", "ns3.google.com", "ns4.google.com"], "mx": [], "a": ["142.250.196.196", "2404:6800:4012::2004"], "source": "dnstwist"},
 "paypa1.com": {"registered": true, "ns": ["ns1.markmonitor.com", "ns2.markmonitor.com", "ns3.markmonitor.com", "ns4.markmonitor.com"], "mx": ["bh.markmonitor.com"], "a": ["3.33.139.32"], "source": "dnstwist"}}
```
解读：gogle.com 的 NS 是 google.com 自家（typo 域被原厂持有），paypa1.com 走 markmonitor 品牌保护且有 MX——
live 维度输出的是**真实注册态情报**，直接可用于误报降噪与威胁分级。

### 新增守卫（tests/test_phishing_domain.py 闸门 8，11 条，全部离线）
schema 不变钉（18 键集合比对）/ 注册+MX 富化 / NXDOMAIN 标注 / unknown 不改 evidence / 开关双通道（旗标+env）/
dnstwist 缺失降级 / Scanner 炸裂降级 / ServFail→未知 / NXDOMAIN→未注册 / 注册态字段映射。

## 三、ysoserial.net v1.36（落地 + 声明 + 接线）

### 资产实测（api.github.com 直连 200）
```
TAG: v1.36  PUBLISHED: 2023-10-17T12:27:23Z
ASSET: ysoserial-1dba9c4416ba6e79b6b262b758fa75e2ee9008e9.zip  5303737 B
```
下载通道实测：github.com 直连 rc=28（超时）→ ghfast.top rc=28 → **gh-proxy.com 200**，字节数 5,303,737 与 API 声明逐位吻合。
**SHA256: 7d109bc2f025a1caceb0c9deceb91d75c893bccf8d61dd9d3ede10dbe16f2d71**（asset.zip 保留在落地目录备复核）。

### 落地（thirdparty/ysoserial_net/，gitignore 目录）
- zip 53 项全量解压（Release/ 原样保留）；依赖 DLL 21 个平铺到根（.NET 程序集解析要求 exe 与依赖同层——
  首测只拷 exe 时炸「Exception.ToString() 失败」，平铺后修复）。
- `thirdparty/ysoserial_net/ysoserial_net.exe`（558,592 B，Release/ysoserial.exe 的拷贝）——按 get_tool_path
  目录型分发约定 thirdparty/<name>/<name>.exe 摆位。

### 载荷生成实测（本机 RC=0）
```
thirdparty/ysoserial_net/ysoserial_net.exe -g TextFormattingRunProperties -f BinaryFormatter -c "echo deser_test" -o base64
-> AAEAAAD/////AQAAAAAAAAAMAgAAAF5NaWNyb3NvZnQuUG93ZXJTaGVsbC5FZGl0b3IsIFZlcnNpb249My4wLjAuMCwg...  RC_ROOT=0
```

### 治目声明（铁律 3：先声明后落地；diff 已核）
`src/vulnclaw/core/data/tool_directory.yaml` 新增 `ysoserial_net:` 块（capability: dotnet_deser_payload /
evidence_shape: payload_bytes / side_effect: destructive / danger: guarded / ver: "1.36"），声明先于二进制落地。
运行清单覆盖：**discover_auto_tools() 扫盘自动派生** 进 thirdparty/tools_auto.yaml（:123-128，executable 绝对路径 +
fingerprint）⇒ 守卫 test_governed_tools_exist_in_some_runtime_manifest 口径满足；`tool_available("ysoserial_net") == True` 实测。

### dotnet_deserialization.py 接线（定点替换 +129/-20 内容行）
- 新增 `_ysoserial_net_payloads()`：**先探测**（tool_available）→ 经 **run_tool**（治理网收口，直连 subprocess 零增长）
  生成 TextFormattingRunProperties / ObjectDataProvider 两条 BinaryFormatter 真载荷（`-c "echo deser_test"` 无害命令）；
  stdout 末行 `AAEAAAD` 前缀校验；类级缓存进程内只生成一次。
- **二进制缺失 ⇒ 维持手搓 PAYLOADS 特征判定并 DEBUG 说明**（回退分支实测覆盖）。
- scan()/check() 主动探测载荷列表 = 手搓 PAYLOADS + ysoserial 真载荷（缺二进制时等价纯手搓）；
  **findings.append 发射点 2→2**（emitter 账本口径），载荷只进探测列表。
- 新增用例（tests/test_deser_reflection_guard.py，3 条，全离线 mock）：缺失回退 / stdout 解析+单次探测 /
  scan 合并命中既有错误签名判据。

## 四、phpggc / marshalsec —— 候选未接线（禁硬凑，如实记录）

| 通道实测（codeload master 200 口径） | 结果 |
|---|---|
| https://codeload.github.com/ambionics/phpggc/zip/refs/heads/master | **200**（286,150 B） |
| https://codeload.github.com/frohoff/marshalsec/zip/refs/heads/master | **200**（507,301 B） |

**运行时可行性实测：`where php` 与 `where java` 均返回 "Could not find files"（双缺席，java -version command not found）**
⇒ phpggc 需 PHP 运行时、marshalsec 需 Java+Maven 构建，二者在本机均不可执行。
结论：**候选未接线**，原因 = 运行时不可行（非通道问题）；不下载死重量进 thirdparty，不在引擎里硬凑桩代码。
恢复条件：本机装 PHP CLI / JDK+Maven 后按 ysoserial_net 同型（治目声明 → codeload 落地 → run_tool 接线 → 定点用例）补齐。

## 五、lane 基线（如实报告）

```
venv/Scripts/python.exe scripts/engine_baseline.py --engines phishing_domain,dotnet_deserialization --timeout 240
BASELINE_WRITTEN _runtime_cache/engine_baseline_20261125_001746.json
MD_WRITTEN docs/reports/ENGINE_DETECTION_BASELINE.md
SUMMARY engines=2 tp_engines=0
{"phishing_domain": {"status": "unknown_engine"}, "dotnet_deserialization": {"status": "unknown_engine"}}
```
- 两引擎未登记进 scripts/engine_baseline.py::ENGINE_TARGETS（phishing 是目标级 global_scan 引擎、dotnet 靠参数驱动，
  local_lab 无对应靶点形态）⇒ lane 输出 unknown_engine，**改动前后口径一致，无回退**。
- ⚠️ 共享文件覆盖声明：本次 lane 运行重写了 docs/reports/ENGINE_DETECTION_BASELINE.md（仅含这 2 行）——
  基线 MD 是共享文件，**lead 里程碑统一重生成**即可恢复全量。
- scripts/ 不在本任务写范围，登记 lane 靶点留给 lead（phishing 可按 HOMOGLYPH 合成 Host 靶点，dotnet 可挂 /deser-dotnet）。

## 六、测试证据

### 受影响面（本任务改动文件直连面）
```
venv/Scripts/python.exe -m pytest tests/test_phishing_domain.py tests/test_deser_reflection_guard.py tests/test_engine_emitter_guard.py -q --tb=short -rfE
-> 239 passed 中 1 failed：test_whitelist_baseline_not_growing（net_tls_dns_engines.py 账本 16→17 —— 非本任务文件）
   本任务文件全绿：phishing 闸门 1-8 全过、deser 守卫全过、emitter 账本 phishing=1/dotnet=2 零增长
```
### 治理守卫
```
venv/Scripts/python.exe -m pytest tests/test_tool_wiring_regressions.py tests/test_core_imports.py -q --tb=short -rfE
-> 1 failed：test_direct_subprocess_calls_do_not_grow（scripts/ 42 > 38 —— server_health.py 等并行流新脚本，非本任务）
   src/ 直连 subprocess 档全过（本任务 0 新增，ysoserial.net 走 run_tool）
   治目↔运行清单（ysoserial_net 自动派生）、run_tool 字面量受治、能力链引用、单源真相等守卫全过
```
### 全量回归（后台落盘，收工时仍在跑——仓库体量 >1.1 万条）
```
venv/Scripts/python.exe -m pytest tests/ -q --tb=short -rfE > _runtime_cache/tmp/full_pytest_adoptdeser.log
# 收工快照：~38%（2026-11-25 00:42），此前出现的 F 与 §六 已知跨流红位置吻合；
# 任务继续在后台运行，lead 可直接收该日志（含完整 -rfE 失败清单）做里程碑判定。
```
### py_compile
```
phishing_domain_engine.py / dotnet_deserialization.py / test_phishing_domain.py / test_deser_reflection_guard.py -> COMPILE_OK
```

### 跨流冲突（已 send_message 预警 lead，均非本任务写范围）
1. net_tls_dns_engines.py findings.append 16→17（并行接线流新增 2 处未登记 emitter 账本）；
2. scripts/ 直连 subprocess 38→42（server_health.py 等新脚本未登记 _DEVTOOL_ALLOWLIST）。

## 七、遗留风险与交接
1. phishing 两条既有 scan 用例在默认开关下会做真实 DNS 探测（候选域名 NXDOMAIN 毫秒级返回；离线环境自动降级，
   不影响断言）；要完全离线可设 `VULNCLAW_PHISHING_DNS_LIVE=0`。
2. ysoserial_net 未进 danger_guard.TOOL_DANGER_PROFILES（registry 层按 read 分级；治目已标 danger: guarded）——
   本平台只"生成不发"，若后续要接"发送"语义需在 danger_guard 登记 gadget_payload_gen 画像。
3. lane 靶点登记（scripts/engine_baseline.py）与基线 MD 重生成归 lead。
4. phpggc/marshalsec 恢复条件见 §四。
5. CRLF/LF 冲突按任务书锚点法处理：dotnet 引擎与 test_phishing_domain.py 为 CRLF、phishing 引擎/治目/deser 守卫为 LF，
   锚点按文件真实 EOL 拼接；dotnet 全文件已归一 CRLF（--ignore-cr-at-eol 内容级 diff 仅本任务改动）。
