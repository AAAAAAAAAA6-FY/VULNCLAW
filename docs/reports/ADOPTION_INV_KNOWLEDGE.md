# 采纳审计分册三：知识与语料面（inv-knowledge · 2026-11-24 22:26–23:35 实测）

> 方法：33 个数据点全部本机实测（curl 状态码 / redirect_url / 二进制 --version），零记忆断言。
> 网络通道总览：api.github/codeload/gitee API+raw/osv GCS/NVD/pypi.org/gh-proxy 全部 200 实测可用；github releases/latest 间歇重置（三路兜底：tags API→codeload→gh-proxy）；raw.githubusercontent 本轮 000×3（不稳定，与历史口径冲突以本轮为准）；f-droid/apkpure 000；gitee web 405 反爬（API 不受影响）。

## §1 主审计表（模板/字典语料/CVE 数据源）

| 组件/能力 | 现状 | 专业替代 | 状态 | 通道实测 | 优先级 |
|---|---|---|---|---|---|
| 手搓社区模板 | 索引 5 条、磁盘仅 2 文件（3 条有索引无文件） | 官方同 CVE 模板（spring4shell/log4shell/kibana 均有官方版） | 已采用+缺口 | 本地 glob 实测 | P2 |
| **官方 nuclei-templates 整包** | 本地未持久化（NUCLEI_CONFIG_DIR 无 templates/；nuclei-tmp-* ×7 更新器中断残留） | 官方 v10.5.2（13,397 stars，pushed 2026-11-24） | **可立即抄 P0** | tags API 200 + codeload master zip 200 | P0 |
| 引擎模板消费面 | 仅消费 http/exposures + http/misconfiguration 两切片；官方 14,224 模板中引擎只触达 2 个子目录 | 全目录 | **需改造 P0**（扩切片=纯配置级收益） | TEMPLATES-STATS.json contents API 200 | P0 |
| cve_index | 自建索引 | 官方自带 cves.json + checksum | 已采用（可换官方） | 官方树 grep 实测 | P2 |
| fuzz 目录字典 | ffuf -w 用 563 条内置词现场生成 | SecLists common.txt 4,752 行 | **可立即抄 P0** | gitee raw -L 200，38,536B 验真（mirror updated 2026-11-21） | P0 |
| DNS 子域字典 | subdomains_top5000.txt 内置 | SecLists DNS/recon 族 | 需改造 P1 | gitee contents API 200 已证 | P1 |
| API 端点字典 | 无外部字典 | SecLists Discovery/Web-Content/api/（12 文件） | **可立即抄 P1** | api-endpoints.txt raw -L 200，295 行验真 | P1 |
| IaC 语料 | vulhub gitee 镜像已采用（117MB） | 上游 vulhub 官方 | 已采用 P2 | ⚠️ gitee 镜像滞后上游约 1.5 年（updated 2025-06-16），季度巡检记录口径 | P2 |
| 移动语料（真实 APK） | 纯静态只吃本地文件，无下载通道 | gitee 搜索 5 组查询全部 []；f-droid/apkpure 000 | 需改造 P2 | 替代路径：定向仓库 release 附件 / gh-proxy（已证 200） | P2 |
| OSV 离线 KB | component_kb.json 当日重生 + 4 生态 dumps（滞后 2.5 月） | OSV GCS dumps | 已采用 P2 | GCS 4×200（大小写敏感矩阵实测） | P2 |
| OSV 在线查询 | 无在线接线 | OSV /v1/query POST + /v1/vulns/{id} | **需改造 P1** | POST 200（lodash→4 GHSA）+ GET 200（log4shell 61KB）实测 | P1 |
| NVD API | cve_index_builder 无 key 直接返回 []（静默零产出风险） | NVD 2.0 API | 已采用 P2 | 匿名 GET 200（87KB，totalResults=1）实测 | P2 |
| js_library_cve 知识库 | 硬编码 10 库正则+7 区间+9 CVE | retire.js jsrepository.json（数百库持续维护） | **可立即抄 P1** | gh-proxy.com 镜像 200，628,849B 落盘验真（JSONC 需宽松解析=唯一改造点） | P1 |
| dependency_manifest 危险包判定 | 自研 DANGEROUS_PACKAGES 表 | **osv-scanner v2.7.1**（google 官方，15+ lockfile 格式） | **可立即抄 P1** | releases/latest 302 实测；引擎保暴露检测，版本判定外包 | P1 |
| 工具舰队版本治理 | 治目 ver 钉定+人工升级；无自动巡检 | 季度探针脚本 | **需改造 P1** | 本轮即发现 3 处治目↔磁盘漂移 | P1 |

## §2 版本落后矩阵（29 工具实测）

🔴 落后 9：httpx 1.6.9→1.12.0 / katana 1.7.0→1.8.0 / naabu 2.1.9→2.7.0 / trivy 0.74.0→0.76.2 / trufflehog 3.99.8→3.100.1 / dalfox 2.9.0→3.3.0（大版本）/ amass 4.2.0→5.1.3（大版本，且 policy 已判死声明）/ codeql 本机缺失→v2.27.6 / （trivy 含 compose 盲区修复动机）
🟠 治目漂移 3：subfinder（治目 2.6.6 ≠ 盘上 2.16.0）/ interactsh-client（治目 1.1.10 ≠ 盘上 1.3.1）/ ffuf（治目 2.1.0 ≠ 盘上 2.2.1）
🟡 小幅 7：cdncheck 1.4.0 / feroxbuster 2.14.0（真仓 epi052/feroxbuster，ehsandeep 404 纠错）/ fscan 2.2.2 / mitmdump 12.3.1 / sqlmap 1.10.11 / nmap 7.99x / semgrep 1.186.0 / dotnet 10.0.404
✅ 最新 9：nuclei 3.11.1 / gitleaks 8.30.1 / rustscan / zap 2.17.0 / ysoserial 0.0.6（上游停更）/ rad / anew / unfurl / slither
⚠️ 不可自证 4：gau / arjun / EHole / nikto（无版本旗标，待补取证）

## §3 官方模板目录 → 引擎缺口清单（v10.5.2 实测：http 11,835 / cloud 663 / network 287 / …；cve 4,706 / kev 588 / misconfig 1,019 / default-login 350 / panel 1,644）

| 缺口 | 官方规模 | 动作 |
|---|---|---|
| http/cves | ~4,706（含 vkev 2,099/kev 588） | cve_nuclei 已具备运行器，差本地模板落盘（P0） |
| http/default-logins + exposed-panels | 350+1,644 | 新增两切片即得（P1） |
| http/vulnerabilities | 千级 | 与自研引擎交叉验证非替代（P1） |
| dns/network/ssl/file/code/dast/workflows/javascript/cloud | 31+287+39+447+305+251+207+133+663 | 对应引擎面逐面接切片（P1–P2） |
| workflows 编排模型 | 207 | 自研暂无，登记无替代（P2） |

## §4 Top5 立即可抄清单

1. **官方 nuclei-templates v10.5.2 整包 codeload 落盘**（P0）——本地模板目录实测为空+7 个失败残留；解锁 14,224 模板与 CVE 族切片，是一切模板面收益的前置
2. **SecLists gitee 镜像字典落地**（P0）——common.txt 4,752 行 + api-endpoints.txt 295 行字节级验真；dir_brute/参数发现覆盖提升一个数量级
3. **retire.js jsrepository.json 经 gh-proxy 接入**（P1）——js_library_cve 从 7 条硬编码变数百库数据驱动；JSONC 宽松解析为唯一改造点
4. **osv-scanner v2.7.1 接管 dependency_manifest 版本级判定**（P1）——引擎保暴露检测，fail-closed 语义不变
5. **治目漂移修复（ffuf/subfinder/interactsh 3 处）+ 9 个🔴滞后项批量升级**（P1）——版本钉定流程「改 ver→显式重装→复核 SHA256」，本轮数据即输入

## §5 风险与未核项（穷尽声明）

- gitee web 405 反爬（API/raw 不受影响）；gitee 匿名仓库搜索 5 组全空 → 移动语料通道判「需改造」，未找到已验证 APK 仓库（未瞎猜充数）
- osv-scanner Windows release 资产存在性未逐资产验证（tag 级 302）——落地按 trivy 0.59.1 事故同款流程先验资产再钉 ver
- rad/arjun/EHole/nikto 本地版本不可自证，已标注待补
- 4 轮探测全走 _runtime_cache，已删净（leftover=0）；未改 src/；无 git 操作
