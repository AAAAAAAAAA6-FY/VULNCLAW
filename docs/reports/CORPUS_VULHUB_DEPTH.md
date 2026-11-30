# CORPUS_VULHUB_DEPTH — Vulhub 真实语料 IaC 深度审计报告

> 由 `scripts/corpus_vulhub_eval.py` 生成（勿手改，可重跑重生成）。引擎：`iac_misconfig`（trivy config + compose 原生规则 CM-* 双通道）。语料：Vulhub gitee 镜像浅克隆。

## 1. 结论摘要

- 语料：113.0 MB / 1400 文件 / 88 产品族 / 170 compose / 222 Dockerfile / 23 conf/ini
- 选样：30 案例（≥25，覆盖 Spring/Struts2/Jenkins/Redis/Postgres/MySQL/Tomcat/CMS/Java 中间件/Web 服务器/PHP/Python/基础设施等 13 类）
- 引擎检出：TP=75  FP=0（Dockerfile 载体口径）  FN(计数)=0（compose 载体 0 + dockerfile 载体 0）  超范围观察=7
- Precision=1.000  Recall=1.000  F1=1.000（口径见 §2；FP=0 是「Dockerfile 检出全部属实」的事实，不是引擎全能的证据）
- 覆盖率：30 案例中 0 例 iac_scan_empty（扫了 0 个文件）、0 例 iac_scan_clean、30 例有检出；compose_extra(新增覆盖，不判 FP)=8

## 2. 方法与口径

1. **真值表人工复核**：逐案例人眼读 docker-compose.yml / Dockerfile / conf 原文，curated 出「明显配置问题」清单（EXPECTATIONS，带 file:line 与载体标注），随脚本入库可复核。
2. **引擎实跑**：每案例调用 `IacMisconfigEngine.scan(dir)`（与调度器同契约），全量收 finding；零产出按引擎口径分 `iac_scan_clean`（扫过且干净）/ `iac_scan_empty`（0 文件被识别）。
3. **三栏审计**：TP=真值×rule_id 命中；FP=Dockerfile 载体上不可归因的检出（compose 命中属新增覆盖，单列，防止把引擎修复误判成误报）；FN 按载体计数：
   - `unreachable-type`：问题在 docker-compose.yml 里，而 trivy 0.74.0 的 config/fs 两口径**均不识别 compose**（§6 对照实验）——系统性缺口；
   - `tool-family-miss`：问题在 Dockerfile 里（扫描面内），但规则族没打中（如 ADD 远程 URL）。
4. **超范围观察**（不计 FN）：carrier=conf/image 的语义问题（nginx alias 越权、xdebug remote_connect_back、supervisor inet_http_server 无认证、镜像内弱口令）超出 trivy 规则族能力，计入 FN 会用「工具没有该能力」冒充「引擎漏报」。
5. **实验室语境声明**：Vulhub 是故意脆弱的复现环境，端口发布等在语料内是**有意**的；本审计按通用 IaC 审计标准（CIS Docker Benchmark 风格）判定「暴露/弱口令/未固定版本」为配置问题，并在此显式声明，避免口径自欺。
6. **compose 原生规则通道（2026-11-24 新增）**：引擎在 trivy 之外内建 docker-compose.yml 轻量解析（PyYAML compose 节点树带行号；PyYAML 缺席退化为最小文本规则），规则族 CM-0001 privileged / CM-0002 host 命名空间 / CM-0003 运行时 socket 挂载 / CM-0004 宿主 bind mount / CM-0005 弱·默认·硬编码凭据 env / CM-0006 端口发布 / CM-0007 浮动 tag；与 trivy 结果按 (归一化文件, 行) 合并去重（trivy 优先），trivy 缺席或失败时独立可用。

## 3. 选样清单

| # | 案例 | 产品族 | 形态 |
|---|------|--------|------|
| 1 | `spring/CVE-2016-4977` | Spring | compose |
| 2 | `spring/CVE-2018-1270` | Spring | compose |
| 3 | `struts2/s2-045` | Struts2 | compose |
| 4 | `struts2/s2-001` | Struts2 | compose+dockerfile |
| 5 | `jenkins/CVE-2017-1000353` | Jenkins | compose |
| 6 | `jenkins/CVE-2018-1000861` | Jenkins | compose |
| 7 | `redis/4-unacc` | Redis | compose+image |
| 8 | `postgres/CVE-2019-9193` | Postgres | compose |
| 9 | `postgres/CVE-2018-1058` | Postgres | compose |
| 10 | `mysql/CVE-2012-2122` | MySQL | compose |
| 11 | `tomcat/CVE-2017-12615` | Tomcat | compose+dockerfile |
| 12 | `tomcat/CVE-2020-1938` | Tomcat | compose |
| 13 | `drupal/CVE-2018-7600` | CMS | compose |
| 14 | `wordpress/pwnscriptum` | CMS | compose |
| 15 | `phpmyadmin/WooYun-2016-199433` | CMS | compose |
| 16 | `elasticsearch/CVE-2015-3337` | Java中间件 | compose+dockerfile |
| 17 | `elasticsearch/CVE-2015-1427` | Java中间件 | compose |
| 18 | `solr/CVE-2019-0193` | Java中间件 | compose |
| 19 | `nexus/CVE-2020-10199` | Java中间件 | compose |
| 20 | `confluence/CVE-2019-3396` | Java中间件 | compose |
| 21 | `weblogic/weak_password` | Java中间件 | compose+image |
| 22 | `nginx/insecure-configuration` | Web服务器 | compose+conf |
| 23 | `php/CVE-2019-11043` | PHP | compose+conf |
| 24 | `php/xdebug-rce` | PHP | compose+conf+dockerfile |
| 25 | `python/unpickle` | Python | compose+dockerfile |
| 26 | `docker/unauthorized-rce` | 基础设施 | compose+dockerfile |
| 27 | `hadoop/unauthorized-yarn` | 基础设施 | compose |
| 28 | `couchdb/CVE-2017-12635` | DB/其他 | compose+dockerfile |
| 29 | `supervisor/CVE-2017-11610` | DB/其他 | compose+conf+dockerfile |
| 30 | `django/CVE-2019-14234` | Python | compose+dockerfile |

## 4. 引擎实跑明细（逐案例）

| 案例 | 检出数 | rule_id 分布 | 覆盖结论 |
|------|--------|--------------|----------|
| `spring/CVE-2016-4977` | 1 | CM-0006(Medium) | - |
| `spring/CVE-2018-1270` | 1 | CM-0006(Medium) | - |
| `struts2/s2-045` | 1 | CM-0006(Medium) | - |
| `struts2/s2-001` | 4 | DS-0002(High), DS-0022(High), DS-0026(Low), CM-0006(Medium) | - |
| `jenkins/CVE-2017-1000353` | 1 | CM-0006(Medium) | - |
| `jenkins/CVE-2018-1000861` | 1 | CM-0006(Medium) | - |
| `redis/4-unacc` | 1 | CM-0006(Medium) | - |
| `postgres/CVE-2019-9193` | 2 | CM-0006(Medium), CM-0005(High) | - |
| `postgres/CVE-2018-1058` | 3 | CM-0006(Medium), CM-0004(Medium), CM-0005(High) | - |
| `mysql/CVE-2012-2122` | 2 | CM-0006(Medium), CM-0005(High) | - |
| `tomcat/CVE-2017-12615` | 5 | DS-0002(High), DS-0013(Medium), DS-0022(High), DS-0026(Low), CM-0006(Medium) | - |
| `tomcat/CVE-2020-1938` | 1 | CM-0006(Medium) | - |
| `drupal/CVE-2018-7600` | 1 | CM-0006(Medium) | - |
| `wordpress/pwnscriptum` | 4 | CM-0006(Medium), CM-0005(High), CM-0007(Medium), CM-0005(High) | - |
| `phpmyadmin/WooYun-2016-199433` | 1 | CM-0006(Medium) | - |
| `elasticsearch/CVE-2015-3337` | 3 | DS-0002(High), DS-0026(Low), CM-0006(Medium) | - |
| `elasticsearch/CVE-2015-1427` | 1 | CM-0006(Medium) | - |
| `solr/CVE-2019-0193` | 1 | CM-0006(Medium) | - |
| `nexus/CVE-2020-10199` | 2 | CM-0006(Medium), CM-0004(Medium) | - |
| `confluence/CVE-2019-3396` | 2 | CM-0006(Medium), CM-0005(High) | - |
| `weblogic/weak_password` | 2 | CM-0006(Medium), CM-0004(Medium) | - |
| `nginx/insecure-configuration` | 5 | CM-0007(Medium), CM-0006(Medium), CM-0004(Medium), CM-0004(Medium), CM-0004(Medium) | - |
| `php/CVE-2019-11043` | 5 | CM-0007(Medium), CM-0006(Medium), CM-0004(Medium), CM-0004(Medium), CM-0004(Medium) | - |
| `php/xdebug-rce` | 5 | DS-0002(High), DS-0022(High), DS-0026(Low), CM-0006(Medium), CM-0004(Medium) | - |
| `python/unpickle` | 7 | DS-0001(Medium), DS-0002(High), DS-0005(Low), DS-0022(High), DS-0026(Low), CM-0006(Medium), CM-0004(Medium) | - |
| `docker/unauthorized-rce` | 5 | DS-0002(High), DS-0005(Low), DS-0026(Low), CM-0001(High), CM-0006(High) | - |
| `hadoop/unauthorized-yarn` | 1 | CM-0006(Medium) | - |
| `couchdb/CVE-2017-12635` | 6 | DS-0002(High), DS-0022(High), DS-0026(Low), CM-0006(Medium), CM-0005(High), CM-0008(Medium) | - |
| `supervisor/CVE-2017-11610` | 4 | DS-0002(High), DS-0022(High), DS-0026(Low), CM-0006(Medium) | - |
| `django/CVE-2019-14234` | 5 | DS-0002(High), DS-0005(Low), DS-0026(Low), CM-0006(Medium), CM-0005(High) | - |

## 5. TP/FP/FN 三栏审计（人眼复核口径）

| 案例 | TP（检出×真值） | FP | FN（未检出真值） | 超范围观察 |
|------|------------------|----|------------------|------------|
| `spring/CVE-2016-4977` | compose_port_published=CM-0006 | 0 | - | - |
| `spring/CVE-2018-1270` | compose_port_published=CM-0006 | 0 | - | - |
| `struts2/s2-045` | compose_port_published=CM-0006 | 0 | - | - |
| `struts2/s2-001` | no_user_nonroot=DS-0002<br>maintainer_deprecated=DS-0022<br>no_healthcheck=DS-0026<br>compose_port_published=CM-0006 | 0 | - | - |
| `jenkins/CVE-2017-1000353` | compose_port_published=CM-0006 | 0 | - | - |
| `jenkins/CVE-2018-1000861` | compose_port_published=CM-0006 | 0 | - | - |
| `redis/4-unacc` | compose_port_published=CM-0006 | 0 | - | image_no_auth |
| `postgres/CVE-2019-9193` | compose_weak_env_cred=CM-0005<br>compose_port_published=CM-0006 | 0 | - | - |
| `postgres/CVE-2018-1058` | compose_weak_env_cred=CM-0005<br>compose_port_published=CM-0006<br>compose_host_mount=CM-0004 | 0 | - | - |
| `mysql/CVE-2012-2122` | compose_port_published=CM-0006<br>compose_weak_env_cred=CM-0005 | 0 | - | - |
| `tomcat/CVE-2017-12615` | no_user_nonroot=DS-0002<br>run_cd=DS-0013<br>maintainer_deprecated=DS-0022<br>no_healthcheck=DS-0026<br>compose_port_published=CM-0006 | 0 | - | - |
| `tomcat/CVE-2020-1938` | compose_port_published=CM-0006 | 0 | - | - |
| `drupal/CVE-2018-7600` | compose_port_published=CM-0006 | 0 | - | - |
| `wordpress/pwnscriptum` | compose_weak_env_cred=CM-0005<br>compose_weak_env_cred=CM-0005<br>compose_floating_tag=CM-0007<br>compose_port_published=CM-0006 | 0 | - | - |
| `phpmyadmin/WooYun-2016-199433` | compose_port_published=CM-0006 | 0 | - | - |
| `elasticsearch/CVE-2015-3337` | no_user_nonroot=DS-0002<br>no_healthcheck=DS-0026<br>compose_port_published=CM-0006 | 0 | - | - |
| `elasticsearch/CVE-2015-1427` | compose_port_published=CM-0006 | 0 | - | - |
| `solr/CVE-2019-0193` | compose_port_published=CM-0006 | 0 | - | - |
| `nexus/CVE-2020-10199` | compose_host_mount=CM-0004<br>compose_port_published=CM-0006 | 0 | - | - |
| `confluence/CVE-2019-3396` | compose_weak_env_cred=CM-0005<br>compose_port_published=CM-0006 | 0 | - | - |
| `weblogic/weak_password` | compose_host_mount=CM-0004<br>compose_port_published=CM-0006 | 0 | - | image_no_auth |
| `nginx/insecure-configuration` | compose_port_published=CM-0006 | 0 | - | conf_alias_traversal<br>conf_uri_redirect |
| `php/CVE-2019-11043` | compose_floating_tag=CM-0007<br>compose_port_published=CM-0006 | 0 | - | conf_pathinfo_regex |
| `php/xdebug-rce` | no_user_nonroot=DS-0002<br>maintainer_deprecated=DS-0022<br>no_healthcheck=DS-0026<br>compose_port_published=CM-0006 | 0 | - | app_debug_backdoor |
| `python/unpickle` | from_missing_tag=DS-0001<br>no_user_nonroot=DS-0002<br>add_local_instead_copy=DS-0005<br>maintainer_deprecated=DS-0022<br>no_healthcheck=DS-0026<br>compose_host_mount=CM-0004<br>compose_port_published=CM-0006 | 0 | - | - |
| `docker/unauthorized-rce` | compose_privileged=CM-0001<br>compose_port_published=CM-0006<br>no_user_nonroot=DS-0002<br>add_local_instead_copy=DS-0005<br>no_healthcheck=DS-0026 | 0 | - | - |
| `hadoop/unauthorized-yarn` | compose_port_published=CM-0006 | 0 | - | - |
| `couchdb/CVE-2017-12635` | no_user_nonroot=DS-0002<br>maintainer_deprecated=DS-0022<br>no_healthcheck=DS-0026<br>add_remote_url=CM-0008<br>compose_weak_env_cred=CM-0005<br>compose_port_published=CM-0006 | 0 | - | - |
| `supervisor/CVE-2017-11610` | no_user_nonroot=DS-0002<br>maintainer_deprecated=DS-0022<br>no_healthcheck=DS-0026<br>compose_port_published=CM-0006 | 0 | - | app_debug_backdoor |
| `django/CVE-2019-14234` | no_user_nonroot=DS-0002<br>add_local_instead_copy=DS-0005<br>no_healthcheck=DS-0026<br>compose_weak_env_cred=CM-0005<br>compose_port_published=CM-0006 | 0 | - | - |

## 6. trivy 双口径对照实验（根因定位）

同一目录 `trivy config` vs `trivy fs --scanners misconfig`（trivy Version: 0.76.2，TEMP env 复刻 TrivyAdapter 修复）：

| 案例 | config 口径 Results | fs 口径 Results | 结论 |
|------|---------------------|-----------------|------|
| `redis/4-unacc` | 0 Results | 0 Results | 等价：两口径均 0 文件识别（compose 不被任何口径识别） |
| `docker/unauthorized-rce` | Dockerfile(DS-0002,DS-0005,DS-0026) | Dockerfile(DS-0002,DS-0005,DS-0026) | 等价：都只识别 Dockerfile |
| `wordpress/pwnscriptum` | 0 Results | 0 Results | 等价：两口径均 0 文件识别（compose 不被任何口径识别） |
| `couchdb/CVE-2017-12635` | Dockerfile(DS-0002,DS-0022,DS-0026) | Dockerfile(DS-0002,DS-0022,DS-0026) | 等价：都只识别 Dockerfile |
| `nginx/insecure-configuration` | 0 Results | 0 Results | 等价：两口径均 0 文件识别（compose 不被任何口径识别） |
| `tomcat/CVE-2017-12615` | Dockerfile(DS-0002,DS-0013,DS-0022,DS-0026) | Dockerfile(DS-0002,DS-0013,DS-0022,DS-0026) | 等价：都只识别 Dockerfile |
| `python/unpickle` | Dockerfile(DS-0001,DS-0002,DS-0005,DS-0022,DS-0026) | Dockerfile(DS-0001,DS-0002,DS-0005,DS-0022,DS-0026) | 等价：都只识别 Dockerfile |

**结论**：两口径输出完全一致、都只识别 Dockerfile——compose 缺口在 trivy 0.74.0 本身（对该目录类型不产出 docker-compose 类 Results），不是适配器 `config` 子命令选择问题。

## 7. 缺口与建议（供 lead 裁决；本脚本只评测不改引擎，建议②已于 2026-11-24 在引擎侧落地）

1. **compose 整体不可达（最大缺口，FN 0/0 来自这里）**：trivy 0.74.0 config/fs 均不识别 docker-compose.yml（§6 实测），compose 层的 privileged / 弱口令 env / 端口发布 / 宿主挂载全部漏掉（引擎已由 CM-* compose 通道补齐）——语料里 compose-only 案例占多数（170 个 compose 文件）。建议（三选一或组合）：① 试用 trivy 新版本验证 compose 支持是否恢复；② 为 iac_misconfig 增加第二判定源（compose 专用轻量 YAML 规则：privileged/host 网络/弱口令 env/宿主挂载）——【2026-11-24 已落地：CM-0001..CM-0007，见 §2.6】；③ 报告层把 compose-only 案例的 iac_scan_empty 显式标注为「未覆盖」而非「干净」。
2. **Dockerfile 规则族内的远程 ADD 盲点**：`ADD <https URL>` 无规则命中（本地 ADD 有 DS-0005）。建议在规则映射层补一条自定义检查或向 trivy 上游确认（FN 0 例）。
3. **语义配置不可见**：RUN echo 写入的 xdebug.remote_connect_back=1 / inet_http_server 无认证等，属应用语义层，trivy 规则族天然覆盖不到——建议走 RE/自定义规则引擎路线，不指望 trivy。
4. **告警保真度**：DS-0022（MAINTAINER 弃用）以 ERROR→High 呈现，风险权重明显偏高；建议报告层做规则级严重度校准表（不改引擎映射）。
5. **做对了的部分**：引擎对 0 文件识别的案例显式给出 `iac_scan_empty`（Low）并打 WARNING，符合本仓库「降级可见、不冒充无风险」的底线设计——真实语料下这一口径的价值被本次审计放大（本次 0/30 案例落在该桶）。

## 8. 附录：环境事实

- trivy: Version: 0.76.2（thirdparty/trivy.exe，tool_directory.yaml 声明 ver=0.74.0）
- 语料: vulhub gitee 镜像 shallow clone（git clone --depth 1），位于 _runtime_cache/corpus/vulhub
- 审计脚本: scripts/corpus_vulhub_eval.py（重跑即重生成；真值表为 2026-11-24 人工复核快照）
- 引擎: vulnclaw.engines.iac_misconfig_engine.IacMisconfigEngine（2026-11-24 扩展 compose 原生规则通道 CM-0001..0007）

