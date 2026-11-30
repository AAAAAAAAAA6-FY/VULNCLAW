# 官方 nuclei-templates 获取与对照报告（OFFICIAL_TEMPLATES_ADOPTION）

- 日期：2026-11-24
- 执行：pro-templates-official（lead 派发子任务）
- 任务：官方 projectdiscovery/nuclei-templates 获取与对照，替换手搓 CVE 模板盲区
- 写范围：thirdparty/nuclei-templates-official/** + 本报告 + _runtime_cache/ 临时脚本（用后已删）
- **引擎接线未做**（按任务约束，第 8 节列裁决要点供 lead 决策）
- 数据来源声明：本报告为手写报告（非脚本生成），全部状态码/字节数/命中结果均来自 2026-11-24 22:12–23:30 实跑命令输出，可复现命令见附录 A。

---

## 1. 结论速览（TL;DR）

| # | 结论 | 证据强度 |
|---|------|---------|
| 1 | 官方包已落地：`thirdparty/nuclei-templates-official/nuclei-templates-10.5.2/`（15,526 条目，zip CRC 全过，19,619,377 字节与 codeload Content-Length 逐字节一致） | 直接证据 |
| 2 | **CVE-2024-23897 官方模板真实路径是 `javascript/cves/2024/CVE-2024-23897.yaml`（JS 引擎模板）**；任务背景假设的 http/cves/2024/ 路径在官方 v10.5.2 中不存在 | zip namelist 全检索 |
| 3 | **CVE-2023-3128（Grafana OIDC 认证绕过）在官方 v10.5.2 全包中彻底缺失**（namelist 0 命中；http/cves 全库无 *grafana* 模板） | zip namelist 全检索 |
| 4 | raw.githubusercontent 对 .yaml 是**假 404**（`http/cves/2021/CVE-2021-44228.yaml` 官方包内确认存在、raw 回 404）；且通道整体不稳定（复测 HTTP=000） | 磁盘存在性 × 状态码交叉 |
| 5 | codeload master zip 是**陈旧快照陷阱**（2023-03 快照，5,600 条目，无 http/ 重构）——URL 可达不等于内容新鲜；codeload tag URL 才是本机可靠通道 | zip 内容验尸 |
| 6 | 对照实验：官方 JS 模板在 lab 8091 **0 命中**（模板已加载执行，Templates loaded: 1）；手搓模板 **TP 2/2 + no-FP 2/2** | 8 组矩阵实跑 |
| 7 | 采纳建议：CVE-2024-23897 真实扫描线换官方（双轨过渡）；CVE-2023-3128 **保留手搓**（官方无覆盖，手搓是唯一模板） | 第 7 节 |

---

## 2. 获取通道决断（按序尝试，逐通道证据）

### 2a. raw.githubusercontent.com — 判定：假 404 + 通道不稳定，**不可用**

| 探测（22:29–22:30） | 状态码 | 事后判定 |
|---|---|---|
| …/projectdiscovery/nuclei-templates/master/README.md | **200** | 通道对 .md 放行 |
| …/master/http/cves/2024/CVE-2024-23897.yaml | **404** | 真 404（该路径在 v10.5.2 不存在，官方在 javascript/） |
| …/master/http/cves/2023/CVE-2023-3128.yaml | **404** | 真 404（官方全库无此文件） |
| …/master/LICENSE.md | **200** | 通道对 .md 放行 |
| …/master/http/cves/2021/CVE-2021-44228.yaml | **404** | **假 404 实锤**：log4shell 模板在 v10.5.2 包内确认存在（http/cves/2021/CVE-2021-44228.yaml，见落盘目录），raw 却回 404 ⇒ 按路径/扩展名过滤 |
| …/master/javascript/cves/2024/CVE-2024-23897.yaml（23:30 复测） | **HTTP=000** | 连接失败 ⇒ 通道整体不稳定 |

**判定**：raw 对 .yaml 存在路径级假 404（有磁盘存在性证据），且 23:30 后整通道不可达。不可作为获取通道。

### 2b. codeload.github.com — 判定：**tag URL 成功**（本机最优通道），master URL 有陈旧缓存陷阱

| 探测 | 结果 | 结论 |
|---|---|---|
| HEAD zip/refs/heads/master | 200，content-disposition: attachment; filename=nuclei-templates-master.zip | 通道可达 |
| 下载 master zip | 4,784,188 B，PK 头有效，testzip 无损，**5,600 条目** | — |
| master zip 验尸 | README 内嵌日期 **2023-03-21**；has_http_dir=False、has_javascript_dir=False、cves/2024=0、cves/2021=352、顶层 cves/（旧布局） | **陈旧快照陷阱**：目标 CVE 双双缺失 |
| Range 探测（tag URL） | HTTP 200（非 206），Content-Length: 19619377 | codeload 不支持断点续传 ⇒ 必须单连接拉完 |
| 下载 zip/refs/tags/v10.5.2（首次 --max-time 420） | exit 28（超时截断），得 10,246,224 B 半包 | 速率约 25–34 KB/s |
| 下载 zip/refs/tags/v10.5.2（后台 --max-time 1500） | **exit 0，19,619,377 B = Content-Length 逐字节一致** | ✅ 成功 |

**判定**：codeload tag URL（新缓存键）是本机可靠通道；master URL 命中陈旧缓存（疑似中间缓存按 URL 键控）。

### 2c. gitee 镜像 — 判定：无可用镜像

| 探测 | 结果 |
|---|---|
| GET /api/v5/search/repositories?q=nuclei-templates（带 UA） | [] |
| GET /api/v5/search/repositories?q=nuclei&sort=updated（带 UA） | [] |
| 直接 repo 探测 projectdiscovery/nuclei-templates、mirrors/…、nuclei-templates/… | Not Found Project ×3 |

### 2d. nuclei 二进制 -update-templates — 判定：版本情报有效，下载静默失败，**不可用**

| 步骤 | 结果 |
|---|---|
| 第一次（env 重定向用 MSYS POSIX 路径） | mkdir /c: Access is denied（Go 把 /c/... 当字面路径）⇒ Windows 进程必须喂 Windows 路径 |
| 第二次（HOME/USERPROFILE/APPDATA/LOCALAPPDATA/NUCLEI_CONFIG_DIR 全改 Windows 路径） | 走到 Could not initialize protocols: could not create dialer（用户 Temp 目录 mkdir 被拒）⇒ 还需钉 TMP/TEMP |
| 第三次（+ TMP/TEMP 重定向到 _runtime_cache/nuclei_tmp） | 版本检查成功：[INF] Your current nuclei-templates are outdated. Latest is v10.5.2（与 api.github 实时数据交叉一致）；随后**静默失败**：完整日志 _runtime_cache/nuclei_update_full.log 仅 banner + 版本行，模板落盘目录 yaml 计数 = **0** |

**判定**：nuclei 自更新通道在本机网络下下载阶段静默失败（与裸 curl 打 releases/download 被重置同因）；版本情报（v10.5.2）与 api.github 交叉验证有效。

### 2e. 其余旁证通道（供 SOP 参考）

| 通道 | 结果 |
|---|---|
| api.github.com repo meta / releases/latest | **实时可用**：repo id 253044228；tag_name = v10.5.2（权威版本锚点）。但 contents API 对 .yaml 路径同样假 404（与 raw 同型过滤） |
| github.com release 资产 releases/download/v10.5.2/nuclei-templates.zip | curl exit 56（连接重置） |
| cdn.jsdelivr.net/gh/… | HTTP=000 |
| cdn.statically.io/gh/… | HTTP=000 |
| ghfast.top 代理 | HTTP=000 |
| git clone --depth 1 --branch v10.5.2 | Failed to connect to github.com:443 after 21120 ms（codeload/api.github 可达不等于 github.com 主站可达） |
| 本机代理 | 无 proxy 环境变量、无常见本地代理端口监听（7890/7897/1080/8118 等） |

### 2f. 通道决策表

| 优先级 | 通道 | 本机状态 |
|---|---|---|
| 1 | **codeload tag URL**（zip/refs/tags/版本号，后台长跑） | ✅ 唯一完整成功 |
| 2 | api.github releases/latest 定 tag（不下载、只定锚点） | ✅ 实时可用 |
| 3 | nuclei -update-templates（兜底） | ⚠️ 版本检查可用、下载静默失败 |
| ✗ | raw / jsdelivr / statically / ghfast / gitee / git clone / release 资产 | 全部不可用或不稳定 |

---

## 3. 官方包落位与目标 CVE 存在性

- 落位：`thirdparty/nuclei-templates-official/nuclei-templates-10.5.2/`（zip 根目录原样解压）
- 完整性：15,526 条目；zipfile.testzip() = None（全 CRC 通过）；字节数 19,619,377 与响应头一致
- **CVE-2024-23897**：`javascript/cves/2024/CVE-2024-23897.yaml`（3,391 B）✅ 存在（JS 引擎模板）；`http/cves/2024/` 下**无**该文件
- **CVE-2023-3128**：官方包 namelist 全检索 **0 命中**；http/cves/2023 下无 *grafana*；http/cves 全库无 *grafana* 模板 ⇒ **官方 v10.5.2 无该 CVE 模板**
- 交叉印证：本机 `thirdparty/nuclei-templates/cves.json`（4,455 行，真实 nuclei 元数据索引）对 CVE-2024-23897 声明的 file_path 恰为 javascript/cves/2024/CVE-2024-23897.yaml，与官方 v10.5.2 布局完全一致 ⇒ **索引声明没说谎，缺的是模板文件本体**（这正是社区索引“声明存在但取不到文件”盲区的根因）
- 版本布局备注：官方库部分 CVE 在 http/cves/、部分已迁移/新增到 javascript/cves/（JS 引擎）；按 CVE 编号检索时必须跨两个目录

---

## 4. 逐字段对照：CVE-2024-23897（官方 JS vs 手搓 HTTP）

对照对象：
- 官方：`thirdparty/nuclei-templates-official/nuclei-templates-10.5.2/javascript/cves/2024/CVE-2024-23897.yaml`
- 手搓：`src/vulnclaw/community_templates/templates/jenkins-unauth-script-console.yaml`（42 行）

| 字段 | 官方 v10.5.2 | 手搓 community | 差异评估 |
|---|---|---|---|
| id | `CVE-2024-23897` | `jenkins-unauth-script-console` | **id 不同**：-id CVE-2024-23897 定向复扫只对官方模板生效；生产链按 id 定向时两者不能互替 |
| author | iamnoooob,rootxharsh,pdresearch | community | — |
| severity | high | high | 一致 |
| classification.cvss | **7.5**，AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N | **9.8**，C:H/I:H/A:H | **手搓虚高**：本 CVE 是任意文件读（机密性），官方口径（I:N/A:N）才对 NVD；手搓把完整性和可用性也拉满 |
| classification 其他 | epss-score 0.99999 / cpe jenkins lts | cwe-id CWE-284 | 官方附 EPSS（0.99999，被在野高频利用） |
| tags | cve,cve2024,lfi,rce,jenkins,js,kev,vkev,vuln | cve,cve2024,jenkins,file-read,unauth | 官方带 kev/vkev（CISA KEV 收录标记） |
| 引擎 | **javascript:**（裸 TCP，nuclei/net） | **http:**（单 POST） | 引擎族不同，见下 |
| 请求构造 | 双工 Jenkins CLI：连接 1 POST /cli?remoting=false（Side: download、Content-Length: 0）+ 连接 2 同路径（Side: upload、application/octet-stream、body 为 hex CLI 帧，connect-node 命令内嵌 @/etc/passwd、UTF-8/en_AE 帧） | 单连接 POST {{BaseURL}}/cli?remoting=false，body=\x00help\x00@/etc/passwd | 官方还原真实 CLI 双工协议（download 收结果/upload 发命令）；手搓是简化单发（借 help 命令的 @file 展开） |
| pre-condition | isPortOpen(Host,Port) | 无 | — |
| args | Port: 80,443（URL 未带端口时的默认）、exclude-ports: "0" | — | JS 模板端口语义需注意（URL 带端口时用实际端口） |
| **matcher** | dsl: contains(response, "No such agent \"")（CLI 错误回显里嵌入文件内容） | status == 200 AND body contains "root:x:0:0:root:/root:/bin/bash" | **判据本质不同**：官方匹配“文件内容被回显进 CLI 错误”这一协议行为，对**任意**被读文件内容鲁棒；手搓硬编码 lab 假 passwd 的一行 ⇒ 真实目标 passwd 内容不同即**漏报** |
| extractor | regex \b([a-z_][a-z0-9_-]{0,31})\:x\: group 1（从泄漏内容提取首个用户名） | 无 | 官方附取证增强 |
| metadata | verified: true / max-request: 1 | verified: true / max-request: 1 | — |

### 误报/漏报风险面

| 模板 | 漏报（FN）风险 | 误报（FP）风险 |
|---|---|---|
| 官方 JS | 对**非标准 CLI 回显**的目标不敏感（如中间层吞掉错误回显）；依赖 nuclei JS 引擎（本项目 v3.11.1 实测可加载，见 §5）；Port: 80,443 默认值在无端口 URL 场景需注意 | 极低（协议行为判据 + 错误回显强特征） |
| 手搓 HTTP | **高**：判据硬编码 root:x:0:0:… 一行——真实目标（非容器标准 passwd、Windows、alpine、自定义 passwd）直接漏报；CLI 版本差异导致 help 命令回显格式变化也会漏 | 低（word 精确串），但语义上“回显 passwd 一行”与“@file 展开成功”不等价 |

---

## 5. 命中对照实验（lab 私有端口，共享 8090 未触碰）

### 方法

- 临时脚本 `_runtime_cache/tmp_compare_lab.py`（用后已删）：进程内 ThreadingHTTPServer(mod.H) 复刻 scripts/local_lab.py 靶面，_free_port(8091) 起 vuln 实例 + vuln+1 safe 实例（mod._CVE_SAFE_PORTS.add(safe)）——与 `tests/test_cve_repro_e2e.py:68-89` fixture 同构；**绝不触碰共享 8090**（实验日志输出 LAB_STARTED vuln=http://127.0.0.1:8091 safe=http://127.0.0.1:8092）
- 执行引擎：`thirdparty/nuclei.exe`（v3.11.1）子进程，-t 单模板 + -jsonl -nc -no-interactsh -disable-update-check；env 全量重定向到 _runtime_cache/nuclei_exp_home（不污染用户真实配置）
- 8 组矩阵：{官方 JS Jenkins, 手搓 Jenkins, 官方 Grafana(不存在), 手搓 Grafana} × {vuln 8091, safe 8092}

### 结果矩阵（实跑输出）

| 用例 | 模板 | 靶点 | rc | hits | 备注 |
|---|---|---|---|---|---|
| 1 | official_JS_CVE-2024-23897 | vuln 8091 | 0 | **0** | 模板已加载执行（见下） |
| 2 | handcrafted_jenkins-unauth-script-console | vuln 8091 | 0 | **1 ✅ TP** | matched: http://127.0.0.1:8091/cli?remoting=false，severity high |
| 3 | official_CVE-2023-3128（不存在） | vuln 8091 | — | TPL_MISSING | 官方无此模板（§3） |
| 4 | handcrafted_grafana-auth-bypass | vuln 8091 | 0 | **1 ✅ TP** | matched: http://127.0.0.1:8091/api/user |
| 5 | official_JS_CVE-2024-23897 | safe 8092 | 0 | 0 ✅ no-FP | — |
| 6 | handcrafted_jenkins-unauth-script-console | safe 8092 | 0 | **0 ✅ no-FP** | — |
| 7 | official_CVE-2023-3128（不存在） | safe 8092 | — | TPL_MISSING | — |
| 8 | handcrafted_grafana-auth-bypass | safe 8092 | 0 | **0 ✅ no-FP** | — |

### 官方 JS 模板“0 命中”的定性（重要，不是“官方模板失效”）

1. **模板确实被加载并执行**：单独 verbose 复跑输出 [INF] Templates loaded for current scan: 1、[INF] Targets loaded for current scan: 1，rc=0、无模板解析错误 ⇒ nuclei v3.11.1 的 JS 引擎对本模板可用；lab 侧同步出现裸 TCP 连接痕迹（nuclei 主动断开导致的 ConnectionResetError traceback）⇒ 双工 CLI 真实发起
2. **lab 靶面保真度**：`scripts/local_lab.py:1183-1206` 的 POST /cli 是“简化单发”语义（收一个含 NUL 加 @/etc/passwd 的 body 就直接回显 passwd），**没有**实现官方模板要求的 Jenkins CLI 双工协议语义（download 侧收结果）
3. **判据错位**：官方 matcher 找 "No such agent"（CLI 错误回显嵌文件内容），lab 回的是裸 passwd 文本 ⇒ 即便 lab 把内容回到 download 连接，官方判据也不会命中

**一句话**：官方模板与手搓模板对应**两套不同真实度的靶面语义**；本 lab 是按手搓判据（`tests/test_cve_repro_e2e.py:20-23`“端点判据与模板 YAML 逐字对齐”）造的，命中手搓、不命中官方是**预期且正确**的结果。

---

## 6. CVE-2023-3128 对照要点（官方缺失 ⇒ 手搓是唯一覆盖）

- 官方 v10.5.2：无模板（§3）
- 手搓 `grafana-auth-bypass.yaml`：GET /api/user + X-Grafana-Org-Id: 1，matcher 200 AND isGrafanaAdmin AND Grafana Admin；实验 TP 1/1 + no-FP 1/1（§5）
- `templates_index.yaml:32` 该条目 tested: false —— e2e（test_cve_repro_e2e.py）与本次实验均已实跑验证，建议 lead 裁决是否翻为 tested: true
- 风险备注：官方从未收录该 CVE 的检测模板（截至 v10.5.2），社区模板维持是补盲区的正解

---

## 7. 采纳建议（供 lead 裁决）

| CVE/模板 | 建议 | 理由 |
|---|---|---|
| CVE-2024-23897（Jenkins 任意文件读） | **真实扫描线换官方**（javascript/cves/2024/CVE-2024-23897.yaml，id=CVE-2024-23897），**lab/e2e 线保留手搓**（双轨过渡） | 官方：协议级判据、任意文件内容鲁棒、EPSS/KEV 元数据、CVSS 口径正确、自带用户名提取器；手搓：判据与 lab 靶面 + e2e 断言逐字耦合（PASSWD_LINE），换掉会破坏 test_cve_repro_e2e.py 的 TP 通道。长期可考虑把 lab POST /cli 升级为双工 CLI 语义后再全量切官方（另立任务） |
| CVE-2023-3128（Grafana OIDC 绕过） | **保留手搓** | 官方无模板；手搓是唯一覆盖且有 TP/no-FP 实证 |
| 官方包本体 | **保留落盘** `thirdparty/nuclei-templates-official/nuclei-templates-10.5.2/` | 15,526 条官方模板（http/dns/network/file/javascript/… 全目录），可作为后续模板对照/补盲的本地权威参考（thirdparty/ 不进 git，符合仓库现状） |
| 陈旧 master zip（_runtime_cache/nuclei-templates-master.zip） | 仅作通道证据保留在 _runtime_cache/（gitignored） | 记录“master URL 陈旧缓存陷阱”的第一手证据 |

## 8. 引擎接线裁决要点（本任务**未做**，约束如下）

1. **目录接线钩子**：`settings.nuclei_template_dir`（`src/vulnclaw/config/settings.py:306`，alias NUCLEI_TEMPLATE_DIR，默认 ~/nuclei-templates；入口 bootstrap 重定向 HOME 后落在项目 tools home）。指向官方包需新增配置或复用现有字段，**不能**在代码里硬编码 thirdparty/ 路径。
2. **JS 目录纳入**：`run_nuclei_async` 的 _want 逻辑（`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py:912-927`）只自动加 http/ssl/dns/network + NUCLEI_EXTRA_PROTOCOL_DIRS（`settings.py:642`）。官方 JS 模板在 javascript/ 顶层目录 ⇒ 零代码改动可先试 NUCLEI_EXTRA_PROTOCOL_DIRS=javascript；但**注意**：-id CVE 定向时 needs_cve_dir 分支只保证 http/cves 进集合（guard 测试明文约束），javascript/cves 不会被该分支自动带上 ⇒ 纯 env 方案对 CVE 定向复扫**不闭环**，需要代码把 needs_cve_dir 扩展为“http/cves + javascript/cves”。
3. **守卫硬约束**（`tests/test_nuclei_cve_template_loading_guard.py`，接线改动必须保持全绿）：
   - 有 -id ⇒ http/cves 必须在 -t 集合；无 -id ⇒ 必须不在（性能事故 398.7s 回归线）
   - NUCLEI_INCLUDE_CVE_TEMPLATES=1 开关优先；集合不得重复
   - test_production_uses_the_pure_function：_select_nuclei_template_dirs( 在源码出现 ≥2 次（定义+调用）
   - needs_cve_dir 调用行不得引用尚未定义的 _wf（行序守卫）
   ⇒ **若把官方库设为生产模板库**，上述断言里的“4320 条 cves 模板”等注释口径与 docs/records/incidents/2026-11-01-nuclei-cves-subdir-dominates-runtime.md 的性能基线都要同步复核（官方 v10.5.2 的 http/cves 规模与本地旧索引不同）。
4. **JS 引擎运行时**：nuclei v3.11.1 已实测可加载执行官方 JS 模板（§5 verbose 证据），无引擎升级前置。
5. **社区索引对齐**：`src/vulnclaw/community_templates/templates_index.yaml` 的两条目（jenkins/grafana）tested: false 与实际 e2e/实验结果不符，建议随本报告一并裁决更新。

---

## 附录 A：可复现命令（关键步骤）

`bash
# 1) 定 tag（api.github 实时可用）
curl -s -H 'User-Agent: vulnclaw-lab' https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest
# 2) codeload tag 整包（后台长跑；codeload 不支持 Range，勿分段）
curl -sL --max-time 1500 -o _runtime_cache/nuclei-templates-v10.5.2.zip https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/tags/v10.5.2
# 3) 解压（venv python，stdlib）
./venv/Scripts/python.exe -c "import zipfile,pathlib; z=zipfile.ZipFile(r'_runtime_cache/nuclei-templates-v10.5.2.zip'); z.extractall(pathlib.Path(r'thirdparty/nuclei-templates-official'))"
# 4) 对照实验（临时脚本，用后已删）
./venv/Scripts/python.exe _runtime_cache/tmp_compare_lab.py thirdparty/nuclei-templates-official/nuclei-templates-10.5.2
`

## 附录 B：本次落盘产物清单

| 产物 | 位置 | 说明 |
|---|---|---|
| 官方模板库 | thirdparty/nuclei-templates-official/nuclei-templates-10.5.2/ | 15,526 条目，官方 v10.5.2 原样 |
| 本报告 | docs/reports/OFFICIAL_TEMPLATES_ADOPTION.md | 手写，数据来源全部实跑 |
| 通道证据 | _runtime_cache/nuclei-templates-master.zip（陈旧快照）、nuclei-templates-v10.5.2.zip（正式包）、nuclei_update_full.log（nuclei 自更新静默失败日志）、verbose_js.log（Templates loaded: 1）、nuclei_out_*.jsonl（实验命中输出） | _runtime_cache/（gitignored） |
| 临时脚本 | _runtime_cache/tmp_compare_lab.py、tmp_verbose_js.py | **已删除**（用完即删约束） |

（完）
