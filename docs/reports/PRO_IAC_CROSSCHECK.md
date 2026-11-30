# PRO_IAC_CROSSCHECK — 专业 IaC 扫描器三方对照审计报告

> 由 `scripts/pro_iac_crosscheck.py` 生成（勿手改，可重跑重生成）。真值表单一来源：`scripts/corpus_vulhub_eval.py`::EXPECTATIONS（未改一字）。引擎零改动 —— 本报告只做对照与采用建议，接线由 lead 裁决。

## 1. 结论摘要

- 计数真值条目：75（另 7 条 carrier=conf/image 属三家静态 IaC 规则族覆盖外，单列不计漏报）
- 引擎（CM/DS）命中 74/75；Checkov 3.4.9 命中 29/75；KICS 2.1.20 命中 35/75
- **CM 盲区（专业工具抓到而 CM 漏掉）**：1 条；Checkov 盲区 46 条；KICS 盲区 40 条；三家全漏 0 条
- 工具独有检出（映射外）：273 条 （聚合 13 个 id，见 §5）—— 候选真值扩展/噪声，逐条人眼裁决后才可入库

## 2. 方法与口径

1. **真值单一来源**：EXPECTATIONS 30 案例（compose/dockerfile/conf/image 四类载体），本脚本不新增不改写真值。
2. **三方实跑**：引擎逐案例 `IacMisconfigEngine.scan(dir)`（与调度器同契约）；checkov 逐案例 `-d <case> -o json`；kics 按批次多 `-p` 扫描 + results.json。阶段缓存 `_runtime_cache/pro_iac_crosscheck/`，重跑只补缺失。
3. **命中判定**：映射表（§6）命中 且 目标文件 basename 对齐；同一检查服务多个 cat 时（CKV_DOCKER_4→ADD 两 cat）按 exp 逐条独立判定。
4. **盲区三分类**：CM 盲区 = ≥1 家专业工具命中而引擎未命中；工具盲区 = 引擎命中而该工具未命中；覆盖外 = conf/image 载体（三家都不覆盖）。
5. **checkov compose 失明是版本事实**：3.4.9 合法框架名单无 docker_compose （报错原文：`python.exe -m checkov.main: error: Invalid frameworks specified: docker_compose. Valid values are: ansible, argo_workflows, arm, ... dockerfile, ... (no docker_compose)`），compose 载体行 Checkov 列恒为 "-"。
6. **KICS 命中键是 queryName**（UUID query_id 稳定性差）；dockerCompose 21 条/dockerfile 48 条查询名全集见 §6 来源说明。

## 3. 三方对照矩阵（逐真值条目）

| 案例 | 真值 cat | 载体 | file | CM 命中 | Checkov 命中 | KICS 命中 | 分类 |
|------|----------|------|------|---------|--------------|-----------|------|
| `spring/CVE-2016-4977` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `spring/CVE-2018-1270` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `struts2/s2-045` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `struts2/s2-001` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `struts2/s2-001` | maintainer_deprecated | dockerfile | Dockerfile:3 | DS-0022 | CKV_DOCKER_6 | MAINTAINER Instruction Being Used | - |
| `struts2/s2-001` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `struts2/s2-001` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `jenkins/CVE-2017-1000353` | compose_port_published | compose | docker-compose.yml:6 | CM-0006 | - | - | KICS盲区 |
| `jenkins/CVE-2018-1000861` | compose_port_published | compose | docker-compose.yml:6 | CM-0006 | - | - | KICS盲区 |
| `redis/4-unacc` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `redis/4-unacc` | image_no_auth | image | (image):0 | - | - | - | 覆盖外 |
| `postgres/CVE-2019-9193` | compose_weak_env_cred | compose | docker-compose.yml:8 | CM-0005 | - | - | KICS盲区 |
| `postgres/CVE-2019-9193` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `postgres/CVE-2018-1058` | compose_weak_env_cred | compose | docker-compose.yml:8 | CM-0005 | - | - | KICS盲区 |
| `postgres/CVE-2018-1058` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `postgres/CVE-2018-1058` | compose_host_mount | compose | docker-compose.yml:9 | CM-0004 | - | - | KICS盲区 |
| `mysql/CVE-2012-2122` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `mysql/CVE-2012-2122` | compose_weak_env_cred | compose | docker-compose.yml:4 | CM-0005 | - | - | KICS盲区 |
| `tomcat/CVE-2017-12615` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `tomcat/CVE-2017-12615` | run_cd | dockerfile | Dockerfile:5 | DS-0013 | - | - | KICS盲区 |
| `tomcat/CVE-2017-12615` | maintainer_deprecated | dockerfile | Dockerfile:3 | DS-0022 | CKV_DOCKER_6 | MAINTAINER Instruction Being Used | - |
| `tomcat/CVE-2017-12615` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `tomcat/CVE-2017-12615` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `tomcat/CVE-2020-1938` | compose_port_published | compose | docker-compose.yml:6 | CM-0006 | - | - | KICS盲区 |
| `drupal/CVE-2018-7600` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | Privileged Ports Mapped In Container | Checkov盲区 |
| `wordpress/pwnscriptum` | compose_weak_env_cred | compose | docker-compose.yml:16 | CM-0005 | - | - | KICS盲区 |
| `wordpress/pwnscriptum` | compose_weak_env_cred | compose | docker-compose.yml:11 | CM-0005 | - | - | KICS盲区 |
| `wordpress/pwnscriptum` | compose_floating_tag | compose | docker-compose.yml:15 | CM-0007 | - | - | KICS盲区 |
| `wordpress/pwnscriptum` | compose_port_published | compose | docker-compose.yml:13 | CM-0006 | - | Privileged Ports Mapped In Container | Checkov盲区 |
| `phpmyadmin/WooYun-2016-199433` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | Privileged Ports Mapped In Container | Checkov盲区 |
| `elasticsearch/CVE-2015-3337` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `elasticsearch/CVE-2015-3337` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `elasticsearch/CVE-2015-3337` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `elasticsearch/CVE-2015-1427` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `solr/CVE-2019-0193` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `nexus/CVE-2020-10199` | compose_host_mount | compose | docker-compose.yml:7 | CM-0004 | - | - | KICS盲区 |
| `nexus/CVE-2020-10199` | compose_port_published | compose | docker-compose.yml:6 | CM-0006 | - | - | KICS盲区 |
| `confluence/CVE-2019-3396` | compose_weak_env_cred | compose | docker-compose.yml:12 | CM-0005 | - | - | KICS盲区 |
| `confluence/CVE-2019-3396` | compose_port_published | compose | docker-compose.yml:6 | CM-0006 | - | - | KICS盲区 |
| `weblogic/weak_password` | compose_host_mount | compose | docker-compose.yml:6 | CM-0004 | - | - | KICS盲区 |
| `weblogic/weak_password` | compose_port_published | compose | docker-compose.yml:8 | CM-0006 | - | - | KICS盲区 |
| `weblogic/weak_password` | image_no_auth | image | (image):0 | - | - | - | 覆盖外 |
| `nginx/insecure-configuration` | compose_port_published | compose | docker-compose.yml:8 | CM-0006 | - | - | KICS盲区 |
| `nginx/insecure-configuration` | conf_alias_traversal | conf | configuration/error2.conf:10 | - | - | - | 覆盖外 |
| `nginx/insecure-configuration` | conf_uri_redirect | conf | configuration/error1.conf:11 | - | - | - | 覆盖外 |
| `php/CVE-2019-11043` | compose_floating_tag | compose | docker-compose.yml:4 | CM-0007 | - | - | KICS盲区 |
| `php/CVE-2019-11043` | compose_port_published | compose | docker-compose.yml:9 | CM-0006 | - | Privileged Ports Mapped In Container | Checkov盲区 |
| `php/CVE-2019-11043` | conf_pathinfo_regex | conf | default.conf:8 | - | - | - | 覆盖外 |
| `php/xdebug-rce` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `php/xdebug-rce` | maintainer_deprecated | dockerfile | Dockerfile:3 | DS-0022 | CKV_DOCKER_6 | MAINTAINER Instruction Being Used | - |
| `php/xdebug-rce` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `php/xdebug-rce` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | Privileged Ports Mapped In Container | Checkov盲区 |
| `php/xdebug-rce` | app_debug_backdoor | conf | Dockerfile:8 | - | - | - | 覆盖外 |
| `python/unpickle` | from_missing_tag | dockerfile | Dockerfile:1 | DS-0001 | CKV_DOCKER_7 | Image Version Using 'latest' | - |
| `python/unpickle` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `python/unpickle` | add_local_instead_copy | dockerfile | Dockerfile:5 | DS-0005 | CKV_DOCKER_4 | Add Instead of Copy | - |
| `python/unpickle` | maintainer_deprecated | dockerfile | Dockerfile:3 | DS-0022 | CKV_DOCKER_6 | MAINTAINER Instruction Being Used | - |
| `python/unpickle` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `python/unpickle` | compose_host_mount | compose | docker-compose.yml:7 | CM-0004 | - | - | KICS盲区 |
| `python/unpickle` | compose_port_published | compose | docker-compose.yml:8 | CM-0006 | - | - | KICS盲区 |
| `docker/unauthorized-rce` | compose_privileged | compose | docker-compose.yml:6 | CM-0001 | - | Privileged Containers Enabled | Checkov盲区 |
| `docker/unauthorized-rce` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `docker/unauthorized-rce` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `docker/unauthorized-rce` | add_local_instead_copy | dockerfile | Dockerfile:5 | DS-0005 | CKV_DOCKER_4 | Add Instead of Copy | - |
| `docker/unauthorized-rce` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `hadoop/unauthorized-yarn` | compose_port_published | compose | docker-compose.yml:22 | CM-0006 | - | - | KICS盲区 |
| `couchdb/CVE-2017-12635` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `couchdb/CVE-2017-12635` | maintainer_deprecated | dockerfile | Dockerfile:3 | DS-0022 | CKV_DOCKER_6 | MAINTAINER Instruction Being Used | - |
| `couchdb/CVE-2017-12635` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `couchdb/CVE-2017-12635` | add_remote_url | dockerfile | Dockerfile:5 | - | CKV_DOCKER_4 | Add Instead of Copy | CM盲区 |
| `couchdb/CVE-2017-12635` | compose_weak_env_cred | compose | docker-compose.yml:9 | CM-0005 | - | - | KICS盲区 |
| `couchdb/CVE-2017-12635` | compose_port_published | compose | docker-compose.yml:6 | CM-0006 | - | - | KICS盲区 |
| `supervisor/CVE-2017-11610` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `supervisor/CVE-2017-11610` | maintainer_deprecated | dockerfile | Dockerfile:3 | DS-0022 | CKV_DOCKER_6 | MAINTAINER Instruction Being Used | - |
| `supervisor/CVE-2017-11610` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `supervisor/CVE-2017-11610` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |
| `supervisor/CVE-2017-11610` | app_debug_backdoor | conf | Dockerfile:12 | - | - | - | 覆盖外 |
| `django/CVE-2019-14234` | no_user_nonroot | dockerfile | Dockerfile:0 | DS-0002 | CKV_DOCKER_3 | Missing User Instruction | - |
| `django/CVE-2019-14234` | add_local_instead_copy | dockerfile | Dockerfile:6 | DS-0005 | CKV_DOCKER_4 | Add Instead of Copy | - |
| `django/CVE-2019-14234` | no_healthcheck | dockerfile | Dockerfile:0 | DS-0026 | CKV_DOCKER_2 | Healthcheck Instruction Missing | - |
| `django/CVE-2019-14234` | compose_weak_env_cred | compose | docker-compose.yml:11 | CM-0005 | - | - | KICS盲区 |
| `django/CVE-2019-14234` | compose_port_published | compose | docker-compose.yml:5 | CM-0006 | - | - | KICS盲区 |

## 4. 盲区分析（供 lead 裁决）

### 4.1 CM 盲区 —— 专业工具抓到而 CM 漏掉

| 案例 | cat | 载体 | Checkov | KICS | 采纳建议方向 |
|------|-----|------|---------|------|--------------|
| `couchdb/CVE-2017-12635` | add_remote_url | dockerfile | CKV_DOCKER_4 | Add Instead of Copy | Checkov 有而 trivy DS 族无 → 补 trivy 自定义检查或映射层规则；KICS 有 → 参考 KICS query 语义补 CM/DS 规则 |

### 4.2 Checkov 盲区 —— CM 抓到而 Checkov 漏掉

| 案例 | cat | 载体 | CM | 说明 |
|------|-----|------|----|------|
| `spring/CVE-2016-4977` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `spring/CVE-2018-1270` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `struts2/s2-045` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `struts2/s2-001` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `jenkins/CVE-2017-1000353` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `jenkins/CVE-2018-1000861` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `redis/4-unacc` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `postgres/CVE-2019-9193` | compose_weak_env_cred | compose | CM-0005 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `postgres/CVE-2019-9193` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `postgres/CVE-2018-1058` | compose_weak_env_cred | compose | CM-0005 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `postgres/CVE-2018-1058` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `postgres/CVE-2018-1058` | compose_host_mount | compose | CM-0004 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `mysql/CVE-2012-2122` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `mysql/CVE-2012-2122` | compose_weak_env_cred | compose | CM-0005 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `tomcat/CVE-2017-12615` | run_cd | dockerfile | DS-0013 | dockerfile 载体规则未覆盖 |
| `tomcat/CVE-2017-12615` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `tomcat/CVE-2020-1938` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `drupal/CVE-2018-7600` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `wordpress/pwnscriptum` | compose_weak_env_cred | compose | CM-0005 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `wordpress/pwnscriptum` | compose_weak_env_cred | compose | CM-0005 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `wordpress/pwnscriptum` | compose_floating_tag | compose | CM-0007 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `wordpress/pwnscriptum` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `phpmyadmin/WooYun-2016-199433` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `elasticsearch/CVE-2015-3337` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `elasticsearch/CVE-2015-1427` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `solr/CVE-2019-0193` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `nexus/CVE-2020-10199` | compose_host_mount | compose | CM-0004 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `nexus/CVE-2020-10199` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `confluence/CVE-2019-3396` | compose_weak_env_cred | compose | CM-0005 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `confluence/CVE-2019-3396` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `weblogic/weak_password` | compose_host_mount | compose | CM-0004 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `weblogic/weak_password` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `nginx/insecure-configuration` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `php/CVE-2019-11043` | compose_floating_tag | compose | CM-0007 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `php/CVE-2019-11043` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `php/xdebug-rce` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `python/unpickle` | compose_host_mount | compose | CM-0004 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `python/unpickle` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `docker/unauthorized-rce` | compose_privileged | compose | CM-0001 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `docker/unauthorized-rce` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `hadoop/unauthorized-yarn` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `couchdb/CVE-2017-12635` | compose_weak_env_cred | compose | CM-0005 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `couchdb/CVE-2017-12635` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `supervisor/CVE-2017-11610` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `django/CVE-2019-14234` | compose_weak_env_cred | compose | CM-0005 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |
| `django/CVE-2019-14234` | compose_port_published | compose | CM-0006 | compose 载体：checkov 3.4.9 无 docker_compose 框架（版本事实） |

### 4.3 KICS 盲区 —— CM 抓到而 KICS 漏掉

| 案例 | cat | 载体 | CM | 说明 |
|------|-----|------|----|------|
| `spring/CVE-2016-4977` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `spring/CVE-2018-1270` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `struts2/s2-045` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `struts2/s2-001` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `jenkins/CVE-2017-1000353` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `jenkins/CVE-2018-1000861` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `redis/4-unacc` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `postgres/CVE-2019-9193` | compose_weak_env_cred | compose | CM-0005 | compose 弱口令 env：dockerCompose 查询族无凭据检查（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 —— 映射口径只认 query 命中，故本行仍记 KICS 盲区） |
| `postgres/CVE-2019-9193` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `postgres/CVE-2018-1058` | compose_weak_env_cred | compose | CM-0005 | compose 弱口令 env：dockerCompose 查询族无凭据检查（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 —— 映射口径只认 query 命中，故本行仍记 KICS 盲区） |
| `postgres/CVE-2018-1058` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `postgres/CVE-2018-1058` | compose_host_mount | compose | CM-0004 | dockerCompose 查询族无对应检查 |
| `mysql/CVE-2012-2122` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `mysql/CVE-2012-2122` | compose_weak_env_cred | compose | CM-0005 | compose 弱口令 env：dockerCompose 查询族无凭据检查（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 —— 映射口径只认 query 命中，故本行仍记 KICS 盲区） |
| `tomcat/CVE-2017-12615` | run_cd | dockerfile | DS-0013 | dockerfile 查询族未命中 |
| `tomcat/CVE-2017-12615` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `tomcat/CVE-2020-1938` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `wordpress/pwnscriptum` | compose_weak_env_cred | compose | CM-0005 | compose 弱口令 env：dockerCompose 查询族无凭据检查（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 —— 映射口径只认 query 命中，故本行仍记 KICS 盲区） |
| `wordpress/pwnscriptum` | compose_weak_env_cred | compose | CM-0005 | compose 弱口令 env：dockerCompose 查询族无凭据检查（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 —— 映射口径只认 query 命中，故本行仍记 KICS 盲区） |
| `wordpress/pwnscriptum` | compose_floating_tag | compose | CM-0007 | dockerCompose 查询族无对应检查 |
| `elasticsearch/CVE-2015-3337` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `elasticsearch/CVE-2015-1427` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `solr/CVE-2019-0193` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `nexus/CVE-2020-10199` | compose_host_mount | compose | CM-0004 | dockerCompose 查询族无对应检查 |
| `nexus/CVE-2020-10199` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `confluence/CVE-2019-3396` | compose_weak_env_cred | compose | CM-0005 | compose 弱口令 env：dockerCompose 查询族无凭据检查（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 —— 映射口径只认 query 命中，故本行仍记 KICS 盲区） |
| `confluence/CVE-2019-3396` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `weblogic/weak_password` | compose_host_mount | compose | CM-0004 | dockerCompose 查询族无对应检查 |
| `weblogic/weak_password` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `nginx/insecure-configuration` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `php/CVE-2019-11043` | compose_floating_tag | compose | CM-0007 | dockerCompose 查询族无对应检查 |
| `python/unpickle` | compose_host_mount | compose | CM-0004 | dockerCompose 查询族无对应检查 |
| `python/unpickle` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `docker/unauthorized-rce` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `hadoop/unauthorized-yarn` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `couchdb/CVE-2017-12635` | compose_weak_env_cred | compose | CM-0005 | compose 弱口令 env：dockerCompose 查询族无凭据检查（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 —— 映射口径只认 query 命中，故本行仍记 KICS 盲区） |
| `couchdb/CVE-2017-12635` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `supervisor/CVE-2017-11610` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |
| `django/CVE-2019-14234` | compose_weak_env_cred | compose | CM-0005 | compose 弱口令 env：dockerCompose 查询族无凭据检查（但 KICS secrets 通道以 Generic Password 实测命中 6/7 案例、nexus 另 1 条额外，见 §5 —— 映射口径只认 query 命中，故本行仍记 KICS 盲区） |
| `django/CVE-2019-14234` | compose_port_published | compose | CM-0006 | compose 端口发布：KICS 仅查 <1024 特权端口 |

## 5. 工具独有检出（映射外，候选盲区/噪声）

| 工具 | 检查项 | 名称 | 次数 | 首个案例 |
|------|--------|------|------|----------|
| kics | `Container Capabilities Unrestricted` | - | 38 | `spring/CVE-2016-4977` |
| kics | `Cpus Not Limited` | - | 38 | `spring/CVE-2016-4977` |
| kics | `Healthcheck Not Set` | - | 38 | `spring/CVE-2016-4977` |
| kics | `Memory Not Limited` | - | 38 | `spring/CVE-2016-4977` |
| kics | `Security Opt Not Set` | - | 38 | `spring/CVE-2016-4977` |
| kics | `Pids Limit Not Set` | - | 37 | `spring/CVE-2016-4977` |
| kics | `Container Traffic Not Bound To Host Interface` | - | 30 | `spring/CVE-2016-4977` |
| kics | `Passwords And Secrets - Generic Password` | - | 8 | `postgres/CVE-2019-9193` |
| kics | `Apt Get Install Pin Version Not Defined` | - | 3 | `couchdb/CVE-2017-12635` |
| kics | `Pip install Keeping Cached Packages` | - | 2 | `python/unpickle` |
| kics | `Curl or Wget Instead of Add` | - | 1 | `couchdb/CVE-2017-12635` |
| kics | `Shell Running A Pipe Without Pipefail Flag` | - | 1 | `couchdb/CVE-2017-12635` |
| kics | `Unpinned Package Version in Pip Install` | - | 1 | `supervisor/CVE-2017-11610` |

处置口径：**不自动记 TP**。与现有真值语义重合的（如 apt-get 卫生类）属「真值未 curated 的额外问题」→ 可作为 EXPECTATIONS v2 的候选；与 IaC 无关的属噪声。逐条人眼裁决后才入库。

## 6. 映射表（可复核）

| cat | Checkov id | KICS queryName |
|-----|------------|----------------|
| add_local_instead_copy | `CKV_DOCKER_4` | Add Instead of Copy |
| add_remote_url | `CKV_DOCKER_4` | Add Instead of Copy |
| compose_floating_tag | （无=盲区） | （无=盲区） |
| compose_host_mount | （无=盲区） | Volume Has Sensitive Host Directory, Shared Volumes Between Containers, Volume Mounted In Multiple Containers |
| compose_host_namespace | （无=盲区） | Host Namespace is Shared, Shared Host Network Namespace, Shared Host IPC Namespace, Shared Host User Namespace |
| compose_port_published | （无=盲区） | Privileged Ports Mapped In Container |
| compose_privileged | （无=盲区） | Privileged Containers Enabled |
| compose_sock_mount | （无=盲区） | Docker Socket Mounted In Container |
| compose_weak_env_cred | （无=盲区） | （无=盲区） |
| from_missing_tag | `CKV_DOCKER_7` | Image Version Not Explicit, Image Version Using 'latest' |
| maintainer_deprecated | `CKV_DOCKER_6` | MAINTAINER Instruction Being Used |
| no_healthcheck | `CKV_DOCKER_2` | Healthcheck Instruction Missing, Healthcheck Not Set |
| no_user_nonroot | `CKV_DOCKER_3` | Missing User Instruction, Last User Is 'root' |
| run_cd | （无=盲区） | RUN Instruction Using 'cd' Instead of WORKDIR |

来源：Checkov 每条 id 均在本语料实证触发（CKV_DOCKER_2/3/4/6/7 语义为 python/unpickle + s2-001 探针取证）；KICS queryName 取自 `thirdparty/kics/assets/queries/{dockerCompose,dockerfile}/*/metadata.json` 全集枚举。

## 7. 附录：环境事实与安装口径

- 引擎：`vulnclaw.engines.iac_misconfig_engine.IacMisconfigEngine`（本次零改动）
- Checkov：3.4.9（venv pip 直装，Python 3.14 成功；依赖 semgrep 1.181.0 已在未重装）
- KICS：Keeping Infrastructure as Code Secure 2.1.20（thirdparty/kics/kics.exe）
- KICS 安装口径：任务指定的 v2.2.1 release **assets 数组为空**（api.github.com 实测 HTTP 200 + `assets: []`；资产直链 body="Not Found"）；v2.2.0/v2.1.21 同样无资产；取最后发二进制的 **v2.1.20**（资产名 windows_amd64 而非任务书写的 windows_x64）。zip sha256 与上游 checksums.txt 核对一致（6cad124791e829ccf55431498c6f94db0a43a8ae7208e8ba74850ca7580730fb）。
- KICS queries：Windows zip 只含 kics.exe；查询库来自 release 资产 extracted-info.zip（5710 条目，assets/queries + rego 库），解压至 thirdparty/kics/assets/queries。
- KICS 运行坑（复现要点）：①`kics version` 是子命令不是 --version；②本机 %TEMP% 不可写 + MSYS 路径形态会诱发 `mkdir C:\c: Access is denied` —— TEMP/TMP/TMPDIR 与 -p/-q/--output-path 全部传 Windows 原生路径（cygpath -w 形态）。
- 语料：vulhub 浅克隆，30 案例入选
- 供应链：kics 主 zip sha256 与上游 checksums.txt 一致；extracted-info.zip 上游 checksums.txt 无对照条目，完整性以 zip 中央目录 + testzip 为准（sha256=305fd652d9291fb5f0a3437a4f0a2c953fffa7d2827bb4fd4907c82c1a8cbad9）。

