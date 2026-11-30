# 工具舰队版本批量升级 + 治目漂移修复（2026-11-25）

执行者：tool-version-batch（子代理，任务方 lead 已批准）
输入矩阵：inv-knowledge 分册三 §2
SOP：先验资产再钉 ver（trivy 0.59.1 事故同款）——api.github 列 assets → 确认 windows
资产名与存在 → 下载 → sha256 与上游对照 → 落 thirdparty/<name>/ → 改治目 ver → 冒烟。

---

## 1. 下载通道实录

- `api.github.com/repos/<owner>/<repo>/releases/tags/<tag>` 9/9 全部 HTTP 200，windows
  资产名与存在性逐一确认（**先验资产**，无"只有源码包"的 trivy 0.59.1 型陷阱）。
- GitHub API 新版 assets 自带 `digest: sha256:...`，作为上游锚点 #1；各 release 的
  checksums.txt（httpx/katana/naabu/trivy/trufflehog/cdncheck/fscan）与 dalfox 的
  `dalfox-v3.3.0-windows-x86_64.zip.sha256` sidecar 作为锚点 #2，逐一 grep 比对一致
  （feroxbuster v2.14.0 无 checksums 资产，仅 API digest 单锚点，已在治目注释注明）。
- 直连下载：checksums 全部成功；主载荷 httpx/katana 直连成功，naabu/trivy 直连被重置后
  gh-proxy.com 兜底成功，trufflehog 首轮 gh-proxy 产物哈希不符 → 重试轮换直连成功，
  dalfox/cdncheck/feroxbuster/fscan 重试第 1 轮直连成功。全程 9/9 资产哈希与上游一致。
- pip 通道：semgrep 首次安装遇 PyPI 连接重置（ConnectionResetError 10054），重试成功。

## 2. A 类 · 治目漂移修复（盘上已比治目新，改 ver 对齐盘上实测 + 冒烟）

| 工具 | 治目 ver 变更 | 盘上 --version 实测 | sha256 钉定（盘上二进制） | 冒烟 |
|---|---|---|---|---|
| subfinder | 2.6.6 → **2.16.0** | `Current Version: v2.16.0` | 90ad4f7d81d5c43e...（与 tools_integrity.json 一致） | rc=0 |
| interactsh-client | 1.1.10 → **1.3.1** | `Current Version: 1.3.1` | f3bc61e2206efb8b...（与 tools_integrity.json 一致） | rc=0 |
| ffuf | 2.1.0 → **2.2.1** | `Fuzz Faster U Fool - v2.2.1` | 7236ae1544e2ec38...（与 tools_integrity.json 一致） | rc=0 |

说明：盘上二进制未替换，故升级前后 --version 同值；sha256 为本次新增钉定（此前这三条
连哈希都没钉，运行期供应链抽检是空的）。

## 3. B 类 · 落后升级（github release / pip 通道）

### 3.1 二进制 9 项

| 工具 | ver 变更（治目 diff） | --version 前 → 后 | release 资产（windows amd64/x86_64） | 资产 sha256（双锚点对照） | 新 exe sha256（钉进治目） | 冒烟 |
|---|---|---|---|---|---|---|
| httpx | 1.6.9 → **1.12.0** | v1.6.9 → v1.12.0 | httpx_1.12.0_windows_amd64.zip | 14d8ccaa...ae021 = API digest = checksums.txt | 95129b2771ad...fbeb | rc=0 |
| katana | （无 ver 首钉）**1.8.0** | v1.7.0 → v1.8.0 | katana_1.8.0_windows_amd64.zip | 8013253e...7f907 = 双锚点一致 | e3be8ccbddb7...0f89 | rc=0 |
| naabu | （无 ver 首钉）**2.7.0** | 2.1.9 → 2.7.0 | naabu_2.7.0_windows_amd64.zip | 57f01488...5639a = 双锚点一致 | 5febb30edd48...a81e | rc=0 |
| trivy | 0.74.0 → **0.76.2** | 0.74.0 → 0.76.2 | trivy_0.76.2_windows-64bit.zip | 691f737a...dddb6 = 双锚点一致 | dd07adf881a7...e617 | rc=0 + §4 双口径 |
| trufflehog | （无 ver 首钉）**3.100.1** | 3.99.8 → 3.100.1 | trufflehog_3.100.1_windows_amd64.tar.gz | c09bf466...016ea = 双锚点一致 | 86a0554d1eae...308b | rc=0 |
| dalfox | （无 ver 首钉）**3.3.0** | v2.9.0 → v3.3.0 | dalfox-v3.3.0-windows-x86_64.zip | b0f2b260...dbff4 = API digest = 上游 .sha256 sidecar | 9f95d11da635...7b072 | 见 §5 专章 |
| cdncheck | 1.3.1 → **1.4.0** | v1.3.1 → v1.4.0 | cdncheck_1.4.0_windows_amd64.zip | b1ad3184...9d76c = 双锚点一致 | 75fa3bc6d9e4...4629 | rc=0 |
| feroxbuster | （无 ver 首钉）**2.14.0** | 2.13.1 → 2.14.0 | x86_64-windows-feroxbuster.exe.zip（**真仓 epi052/feroxbuster**） | a0619fee...36120a = API digest（上游无 checksums 资产） | 6802985849bd...5a492 | rc=0 |
| fscan | 2.2.0 → **2.2.2** | `Fscan 2.2.0 (bf036fd ...)` → `Fscan 2.2.2 (2ede41d 2026-10-01)` | fscan_2.2.2_windows_x64.exe（裸 exe 资产） | 34973a25...3114a = 双锚点一致 | 同左（直拷） | banner rc=0 |

落地路径：全部沿用既有 thirdparty/<name>.exe 摆位，旧二进制备份于 _runtime_cache/tvb/backup/（临时区，随清理删除；回滚 = 按 §1 资产清单重下旧版 release）。

### 3.2 pip 通道 2 项 + sqlmap 跳过

| 工具 | ver 变更 | 证据 | 备注 |
|---|---|---|---|
| mitmdump | 12.3.0 → **12.3.1** | `pip install mitmproxy==12.3.1` 成功；`mitmdump --version` ⇒ `Mitmproxy: 12.3.1 / Python 3.14.6` | 联动拉入 cryptography 50.0.2，pip 报 sslyze 6.3.1 声明 `cryptography<47` 的依赖冲突告警（告警级，未阻断；sslyze 在本仓无调用点，遗留观察项） |
| semgrep | 1.181.0 → **1.186.0** | pip 安装成功（首次 PyPI 连接重置，重试成功）；`pysemgrep --version` ⇒ `1.186.0`（需可写 profile：沙箱内 C:\Users\39624\.semgrep\semgrep.log 拒绝写入会崩，用户真实环境下可写无此问题） | ver 首钉；pip 分发不设 sha256（与 mitmdump 同型） |
| sqlmap | **跳过** | 实测 `sqlmap.py --version` ⇒ `1.10.7.154#dev`（快照） | 按矩阵如实记录：快照小幅落后，升级风险大于收益 |

## 4. trivy 升级红线 · iac 双口径回归（0.74.0 → 0.76.2 = iac 引擎行为变更）

1. **engine baseline**：`venv/Scripts/python.exe scripts/engine_baseline.py --engines iac_misconfig`
   - `SUMMARY engines=1 tp_engines=1`
   - 基线明细：iac_misconfig status=ok **tp=1 fp=0 fn=0，findings=26**；
     产出 kinds = CM-0001 / CM-0006 / CM-0007（**CM compose 通道=自有规则资产**）+
     DS-0001 / DS-0002 / DS-0026 / DS-0031 + KSV-0001 —— **DS-* 族规则 ID 在 0.76.2
     下全部仍在产出，未观测到规则 ID 漂移**。
   - 基线落盘 _runtime_cache/engine_baseline_20261125_125934.json。
2. **corpus 双口径**：`python scripts/corpus_vulhub_eval.py`（30 案例，日志明确标注
   `iac_misconfig / trivy Version: 0.76.2`）
   - `[total] TP=75 FP=0 FN=0 P=1.000 R=1.000 F1=1.000 empty=0/30`
   - compose 通道（自有资产）不受 trivy 影响 ✓；脚本自带 `trivy config vs fs
     --scanners misconfig` 对照实验：compose 类候选在两口径下均 0 文件识别（等价，
     属 trivy 既有能力边界，非 0.76.2 行为漂移）；Dockerfile 类两口径均正常识别。
   - 报告由脚本重生成：docs/reports/CORPUS_VULHUB_DEPTH.md。

## 5. dalfox 大版本专章（v2.9.0 → v3.3.0）

1. **--version 冒烟**：`dalfox version` ⇒ `Dalfox v3.3.0`，rc=0。
2. **旗标兼容性**：平台既有运行参数 `--silence --format json --timeout 30 --delay 100`
   （thirdparty/tools.yaml default_args）在 v3.3.0 下全部存在（`dalfox url -h` 实测：
   -S/--silence、-f/--format json、--timeout、--delay 均在），**无旗标不兼容，
   无需回退旧版**。注意 v3 新增 `--scan-timeout`（总扫描墙钟帽）可作后续调参抓手。
3. **实弹小调用（既有路径）**：本地反射 fixture（127.0.0.1，标准库 ThreadingHTTPServer，
   x 参数原样回显），经 run_tool 同款旗标直调 thirdparty/dalfox.exe v3.3.0：
   - **产出真实 POC**：rc=1（dalfox "发现漏洞"语义）+ JSON findings：CWE-79、
     confidence=high、detection_method=reflection、evidence="DOM verification
     successful for param x"、payload `<svg onload=alert(1) class=dlxc431d751>`。
4. **⚠️ 升级过程中挖出的既有治理缺陷（如实记录）**：run_tool("dalfox") 的既有路径
   实测**恒超时**（90s/120s 两口径，tool_usage.jsonl 两条 Timeout 记录）。根因链：
   - get_tool_path 解析序为 **PATH 优先**（utils.py:4137，"尊重用户显式指定"）⇒
     resolve_tool_path("dalfox") 命中 **C:\Users\39624\go\bin\dalfox.EXE v2.13.0**
     （2025-08-01 的 Go 全局安装旧二进制），thirdparty/dalfox.exe v3.3.0 被遮蔽；
   - RAW spawn 双口径（stdin DEVNULL / PIPE+EOF）复现：go/bin v2.13.0 在 stdout=PIPE
     捕获下恒挂死（75s 无输出）；thirdparty v3.3.0 同口径秒级完成；
   - run_tool 还会按 tools.yaml default_args **前置拼接**默认旗标（cmd 实证旗标出现两次，
     Go flag 重复旗标取末值，非超时根因）。
   - **处置**：治目 dalfox 条目 ver 已钉 3.3.0（= thirdparty 受管资产的实测版本），但
     **sha256 故意不钉**——run_tool 完整性抽检按 resolve 路径取哈希，钉了会拿 go/bin
     v2.13.0 的哈希（bfb649ca...）对照 thirdparty v3.3.0 的钉值（9f95d11d...）错位。
     实测确认过该错位后果：钉定期间产生 2 条 integrity_mismatch 事件（13:02:27 /
     13:06:48，action=mismatch_quarantine_failed，**go/bin 文件未被改动**）；移除钉定后
     复跑无新增 mismatch 事件。thirdparty/dalfox.exe 的哈希仍由 tools_integrity.json
     （9f95d11d...，verify_tools.py --update 落盘）按文件路径精确覆盖。
   - **恢复钉定前置条件（建议，另开任务）**：① 卸载/升级 Go 侧 dalfox（`go install
     github.com/hahwul/dalfox/v3@latest` 或删除 go/bin/dalfox.exe，owner 决策）；
     或 ② 调用点显式钉 thirdparty 路径；或 ③ get_tool_path 解析序调整（src 改动）。
     完成后补 sha256: 9f95d11da63594f4ed4ce45b8008574ac8dd805a7eb143c05ad10ea9c517b072。
   - 同型观察：gau 同样解析到 go/bin/gau.EXE（本次未动，仅记录）。

## 5'. 供应链同步（thirdparty/ 侧）

- thirdparty/tool_manifest.json（运行期完整性基准，优先级高于治目钉定）：
  trivy → {ver 0.76.2, sha dd07adf8...}、cdncheck → {ver 1.4.0, sha 75fa3bc6...}。
- thirdparty/tools_integrity.json：`verify_tools.py --update` 重刷 ⇒
  **通过 18 / 不符 0 / 未登记 0 / 跳过 5**；httpx/katana/naabu/dalfox 新哈希已入册
  （与治目钉定逐字一致）。
- 终态治理探针（scripts/tool_governance_audit.py --probe）：
  `GOVERNANCE={"managed": 38, "unpinned": 13, "pin_rate": 0.658, "verify_on_use": true, "score": 89}`
  （升级前 unpinned=19 / score=82 ⇒ 本次净改善 -6 unpinned / +7 分）；本次触达的
  12 个工具探针全部 EXECUTABLE；UNEXECUTABLE=2 为 semgrep(osemgrep 证书存储，既有已记)
  与 zap(home 目录锁，既有)，与本次升级无关。

## 6. C 类 · 明确跳过并记录（--version 取证齐全）

| 工具 | 取证结果 | 处置 |
|---|---|---|
| amass | `amass -version` ⇒ v4.2.0（EXECUTABLE） | policy 已判死声明（沙箱外写 APPDATA 等），不升级不接线 |
| codeql | thirdparty/codeql/ 存在；探针 MISSING | policy 已判不可用 + 资产巨大，跳过 |
| nmap | `Nmap version 7.99`（i686-pc-windows） | 接近最新，跳过 |
| arjun | pip 元数据 2.2.7；thirdparty/arjun.exe --version 仅回 usage（不可自证） | 取证后维持现状 |
| EHole | `-v`/`--version` 均报 unknown flag（不可自证） | 取证后维持现状 |
| nikto | nikto/ 目录无 nikto.pl（有 nikto.py 包装）；perl 不在 PATH（不可自证） | 取证后维持现状 |

## 7. 机械守卫回归（pytest，venv/Scripts/python.exe）

`pytest tests/test_core_imports.py tests/test_tool_wiring_regressions.py -q --tb=short -rfE`
⇒ 213 passed, **1 failed**：

- `test_installed_fallback_candidates_stay_last_and_unpinned`（tests/test_tool_wiring_regressions.py:731）
  断言 trufflehog/feroxbuster 必须保持 unpinned。该守卫冻结口径为 2026-11-15
  （"本次只做声明一致性修复，不扩为版本钉定变更"）；本次任务**明确批准**对这两个工具
  做"先验资产→双锚点校验→--version 取证→钉 ver+sha256"的版本钉定变更，守卫前提
  （"未核验的期望版本会污染供应链口径"）已被本次证据链满足，守卫事实性过时。
  **按治理纪律未改测试**（评分资产变更需 owner gate），建议后续把该测试的
  `fallbacks` 集合语义更新为"已双锚点核验后可钉定"或从集合移除这两项，并同步其
  unpinned 计数注释（19→13）。在守卫更新合入前，该项红灯是**任务指令与守卫冻结的
  已知冲突**，不是升级引入的缺陷（升级前该守卫为绿仅因无 ver 字段可断言）。
- 其余 213 项全绿：配置幽灵引用/死配置、phases 绑定、主链路 taskgen 冒烟、
  工具声明↔调用点对齐、直连 subprocess 不增长、nmap/rustscan/cdncheck 解析契约等
  守卫均通过 —— 治目批量编辑未破坏任何机械不变量。

## 8. 本次写盘清单（写范围严格对齐任务分配）

| 文件 | 变更 |
|---|---|
| src/vulnclaw/core/data/tool_directory.yaml | ver 变更 8 条（subfinder/interactsh-client/ffuf/httpx/trivy/cdncheck/fscan/mitmdump）+ 首钉 ver 6 条（katana/naabu/trufflehog/feroxbuster/dalfox/semgrep）+ 新增 sha256 钉定 12 条 + 2026-11-25 决策注释 |
| thirdparty/*.exe | 9 个二进制显式重装（httpx/katana/naabu/trivy/trufflehog/dalfox/cdncheck/feroxbuster/fscan） |
| thirdparty/tool_manifest.json | trivy/cdncheck 两条 {ver, sha256} 同步 |
| thirdparty/tools_integrity.json | verify_tools.py --update 重刷（18 通过/0 不符） |
| docs/reports/TOOL_VERSION_BATCH_20261125.md | 本报告 |
| docs/reports/CORPUS_VULHUB_DEPTH.md | 由任务红线指定运行的 corpus_vulhub_eval.py 脚本自行重生成 |

只读未动：src/ 其余、tests/、.codebuddy/、~/.pua/、go/bin/（未发生任何文件改动）、
git 未 commit/push。临时脚本/下载/备份集中于 _runtime_cache/tvb/（已按约定清理）。

## 9. 遗留风险与后续抓手

1. **go/bin 遮蔽族**（dalfox v2.13.0 / gau）：PATH 优先解析序会让 Go 全局安装的旧
   二进制压过 thirdparty 受管资产；dalfox 已实锤（run_tool 恒超时→fallback 兜底），
   建议按 §5 处置项三选一收敛。
2. **sslyze/cryptography 依赖冲突告警**：mitmproxy 12.3.1 拉入 cryptography 50.0.2，
   sslyze 6.3.1 声明 <47；本仓无 sslyze 调用点，仅 pip 告警级，观察即可。
3. **semgrep 沙箱内 --version 需可写 profile**：生产环境（用户真实 profile 可写）无此
   问题；若未来在只读 HOME 的运行环境跑 semgrep，需先设 SEMGREP 日志目录到可写盘。
4. **feroxbuster 无上游 checksums 资产**：本次以 GitHub API assets digest 为唯一上游
   锚点（已注明）；后续版本若补 checksums 文件应恢复双锚点。
5. **守卫冲突（§7）**：等 owner 更新 test_installed_fallback_candidates_stay_last_and_unpinned
   后，本次钉定即全绿。
