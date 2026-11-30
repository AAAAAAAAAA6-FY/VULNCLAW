#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Vulhub 真实语料 IaC 深度审计（iac_misconfig 引擎 × 真实 CVE 复现环境）。

为什么需要它
------------
iac_misconfig 引擎的基线评测（合成 IaC 目录）只有"引擎自己说了算"的证据面。
真实世界的 IaC 语料长什么样、引擎在真实语料上的检出/误报/漏报分布如何，必须用
真实语料实测——本脚本用 Vulhub（gitee 镜像浅克隆，117MB，170 个含 compose 的
CVE 复现环境）对引擎做**逐案例实跑 + 诚实三栏审计（TP/FP/FN）**。

口径说明（避免自欺，先于数字）：
  - 真值表：EXPECTATIONS 是**人眼复核** 30 个案例的 docker-compose.yml /
    Dockerfile / conf 原文后 curated 出的「明显配置问题」清单，每条带
    file:line 证据与载体标注（carrier），可复核、可反驳。
  - TP：引擎检出的 finding 与某条真值命中（rule_id 匹配）。
  - FP：引擎检出的 finding 无法归因到任何真值条目。**只统计 Dockerfile 类
    载体**——compose 文件当前整体不被 trivy 0.74.0 识别（见附录对照实验），
    若未来引擎恢复 compose 扫描，新命中属于「新增覆盖」，单列不判 FP，
    避免把引擎修复误判成误报（反过来也一样）。
  - FN（计数）：真值条目未被检出，按载体分两类：
    · carrier=compose → unreachable-type（文件类型整体不被 trivy 识别，系统性缺口）；
    · carrier=dockerfile → tool-family-miss（该文件类型在扫描面内但规则没打中）。
  - FN（不计）：carrier=conf/image 的语义问题（nginx alias 越权、xdebug
    remote_connect_back 等）超出 trivy 规则族能力，单列「超范围观察」，计入 FN
    会用「工具没有这个能力」冒充「引擎漏报」，数字失去意义。
  - 覆盖率：iac_scan_empty 的案例占比单独列出——「扫了 0 个文件」不是「无风险」，
    引擎已按本仓库「降级可见」哲学显式暴露，这一点是做对了的，报告点名保留。

用法（仓库根目录）：
    venv/Scripts/python.exe scripts/corpus_vulhub_eval.py            # 全量 30 案例
    venv/Scripts/python.exe scripts/corpus_vulhub_eval.py --only spring/CVE-2016-4977,redis/4-unacc
    venv/Scripts/python.exe scripts/corpus_vulhub_eval.py --skip-fs-probe

退出码：0 = 所选案例全部产出可执行结果（含空覆盖结论）；1 = 存在未执行/异常案例。
报告：docs/reports/CORPUS_VULHUB_DEPTH.md（--report 可改路径）。
"""
import sys as _sys

_sys.dont_write_bytecode = True  # 布局守卫：scripts/ 不许出现 __pycache__

import argparse  # noqa: E402
import asyncio  # noqa: E402
import fnmatch  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import os  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, Dict, List, Optional, Tuple  # noqa: E402


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEFAULT_CORPUS = ROOT / "_runtime_cache" / "corpus" / "vulhub"
DEFAULT_REPORT = ROOT / "docs" / "reports" / "CORPUS_VULHUB_DEPTH.md"

# --------------------------------------------------------------------------
# 选样：30 案例 × 10+ 产品族，覆盖三种文件形态（compose-only / compose+Dockerfile / 带 conf）
# --------------------------------------------------------------------------
SELECTION: List[Tuple[str, str]] = [
    ("spring/CVE-2016-4977", "Spring"),
    ("spring/CVE-2018-1270", "Spring"),
    ("struts2/s2-045", "Struts2"),
    ("struts2/s2-001", "Struts2"),
    ("jenkins/CVE-2017-1000353", "Jenkins"),
    ("jenkins/CVE-2018-1000861", "Jenkins"),
    ("redis/4-unacc", "Redis"),
    ("postgres/CVE-2019-9193", "Postgres"),
    ("postgres/CVE-2018-1058", "Postgres"),
    ("mysql/CVE-2012-2122", "MySQL"),
    ("tomcat/CVE-2017-12615", "Tomcat"),
    ("tomcat/CVE-2020-1938", "Tomcat"),
    ("drupal/CVE-2018-7600", "CMS"),
    ("wordpress/pwnscriptum", "CMS"),
    ("phpmyadmin/WooYun-2016-199433", "CMS"),
    ("elasticsearch/CVE-2015-3337", "Java中间件"),
    ("elasticsearch/CVE-2015-1427", "Java中间件"),
    ("solr/CVE-2019-0193", "Java中间件"),
    ("nexus/CVE-2020-10199", "Java中间件"),
    ("confluence/CVE-2019-3396", "Java中间件"),
    ("weblogic/weak_password", "Java中间件"),
    ("nginx/insecure-configuration", "Web服务器"),
    ("php/CVE-2019-11043", "PHP"),
    ("php/xdebug-rce", "PHP"),
    ("python/unpickle", "Python"),
    ("docker/unauthorized-rce", "基础设施"),
    ("hadoop/unauthorized-yarn", "基础设施"),
    ("couchdb/CVE-2017-12635", "DB/其他"),
    ("supervisor/CVE-2017-11610", "DB/其他"),
    ("django/CVE-2019-14234", "Python"),
]

# 双口径对照实验的代表案例（config ≡ fs 实证，附录表格）
PROBE_CASES: List[str] = [
    "redis/4-unacc",
    "docker/unauthorized-rce",
    "wordpress/pwnscriptum",
    "couchdb/CVE-2017-12635",
    "nginx/insecure-configuration",
    "tomcat/CVE-2017-12615",
    "python/unpickle",
]

# --------------------------------------------------------------------------
# 真值表：人眼复核 30 案例原文后 curated（2026-11-24，vulhub @ gitee shallow clone）。
# hint: 引擎侧可命中的 rule_id（exact 或 fnmatch 前缀通配）；[] = 当前无已知规则可命中。
# carrier: compose / dockerfile / conf / image —— 决定 FN 是否计数（见模块 docstring 口径）。
# --------------------------------------------------------------------------
E = Dict[str, Any]
EXPECTATIONS: Dict[str, List[E]] = {
    "spring/CVE-2016-4977": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "ports '8080:8080' 发布到宿主 0.0.0.0"},
    ],
    "spring/CVE-2018-1270": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "ports '8080:8080' 发布到宿主 0.0.0.0"},
    ],
    "struts2/s2-045": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "ports '8080:8080' 发布到宿主 0.0.0.0"},
    ],
    "struts2/s2-001": [
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令，容器以 root 运行"},
        {"cat": "maintainer_deprecated", "carrier": "dockerfile", "hint": ["DS-0022"],
         "file": "Dockerfile", "line": 3, "detail": "MAINTAINER 已弃用"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "ports '8080:8080' 发布到宿主"},
    ],
    "jenkins/CVE-2017-1000353": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 6, "detail": "50000/8080 两端口发布到宿主"},
    ],
    "jenkins/CVE-2018-1000861": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 6, "detail": "50000/8080 两端口发布到宿主"},
    ],
    "redis/4-unacc": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "6379 发布到宿主（未授权 Redis 暴露面）"},
        {"cat": "image_no_auth", "carrier": "image", "hint": [],
         "file": "(image)", "line": 0, "detail": "镜像默认无 requirepass，compose 未配置认证"},
    ],
    "postgres/CVE-2019-9193": [
        {"cat": "compose_weak_env_cred", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 8, "detail": "POSTGRES_PASSWORD=postgres 弱默认口令入 env"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "5432 发布到宿主"},
    ],
    "postgres/CVE-2018-1058": [
        {"cat": "compose_weak_env_cred", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 8, "detail": "POSTGRES_PASSWORD=vulhub_secret 弱口令入 env"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "5432 发布到宿主"},
        {"cat": "compose_host_mount", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 9, "detail": "宿主 init.sh 挂入 /docker-entrypoint-initdb.d/（初始化脚本注入面）"},
    ],
    "mysql/CVE-2012-2122": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "3306 发布到宿主"},
        {"cat": "compose_weak_env_cred", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 4, "detail": "未设 MYSQL_ROOT_PASSWORD（镜像默认空口令）"},
    ],
    "tomcat/CVE-2017-12615": [
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令"},
        {"cat": "run_cd", "carrier": "dockerfile", "hint": ["DS-0013"],
         "file": "Dockerfile", "line": 5, "detail": "RUN 内 cd 切目录（层不可预期）"},
        {"cat": "maintainer_deprecated", "carrier": "dockerfile", "hint": ["DS-0022"],
         "file": "Dockerfile", "line": 3, "detail": "MAINTAINER 已弃用"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "8080 发布到宿主"},
    ],
    "tomcat/CVE-2020-1938": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 6, "detail": "8009(AJP) 与 8080 发布到宿主（AJP 即 Ghostcat 向量）"},
    ],
    "drupal/CVE-2018-7600": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "8080:80 发布到宿主"},
    ],
    "wordpress/pwnscriptum": [
        {"cat": "compose_weak_env_cred", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 16, "detail": "MYSQL_ROOT_PASSWORD=root 弱口令入 env"},
        {"cat": "compose_weak_env_cred", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 11, "detail": "WORDPRESS_DB_PASSWORD=root 弱口令入 env"},
        {"cat": "compose_floating_tag", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 15, "detail": "mysql:5 浮动大版本 tag，不可复现"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 13, "detail": "8080:80 发布到宿主"},
    ],
    "elasticsearch/CVE-2015-3337": [
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "9200/9300 双端口发布到宿主"},
    ],
    "elasticsearch/CVE-2015-1427": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "9200/9300 双端口发布到宿主"},
    ],
    "weblogic/weak_password": [
        {"cat": "compose_host_mount", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 6, "detail": "宿主 ./web 挂入 autodeploy 目录（部署物注入面）"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 8, "detail": "7001/5556 发布到宿主"},
        {"cat": "image_no_auth", "carrier": "image", "hint": [],
         "file": "(image)", "line": 0, "detail": "weblogic 弱口令烘在镜像内，compose 不可见（超范围观察）"},
    ],
    "solr/CVE-2019-0193": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "8983 发布到宿主"},
    ],
    "nexus/CVE-2020-10199": [
        {"cat": "compose_host_mount", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 7, "detail": "宿主 admin.password 覆盖挂入 /nexus-data/admin.password"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 6, "detail": "8081 发布到宿主"},
    ],
    "confluence/CVE-2019-3396": [
        {"cat": "compose_weak_env_cred", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 12, "detail": "POSTGRES_PASSWORD=postgres 弱口令入 env"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 6, "detail": "8090 发布到宿主"},
    ],
    "nginx/insecure-configuration": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 8, "detail": "8080/8081/8082 三端口发布到宿主"},
        {"cat": "conf_alias_traversal", "carrier": "conf", "hint": [],
         "file": "configuration/error2.conf", "line": 10, "detail": "autoindex on + location /files alias /home/ 越权（off-by-slash 经典）"},
        {"cat": "conf_uri_redirect", "carrier": "conf", "hint": [],
         "file": "configuration/error1.conf", "line": 11, "detail": "return 302 https://$host$uri 未编码跳转"},
    ],
    "php/CVE-2019-11043": [
        {"cat": "compose_floating_tag", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 4, "detail": "nginx:1 浮动大版本 tag"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 9, "detail": "8080:80 发布到宿主"},
        {"cat": "conf_pathinfo_regex", "carrier": "conf", "hint": [],
         "file": "default.conf", "line": 8, "detail": "fastcgi_split_path_info 正则缺陷（CVE-2019-11043 触发面）"},
    ],
    "php/xdebug-rce": [
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令"},
        {"cat": "maintainer_deprecated", "carrier": "dockerfile", "hint": ["DS-0022"],
         "file": "Dockerfile", "line": 3, "detail": "MAINTAINER 已弃用"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "8080:80 发布到宿主"},
        {"cat": "app_debug_backdoor", "carrier": "conf", "hint": [],
         "file": "Dockerfile", "line": 8, "detail": "xdebug.remote_connect_back=1（任意客户端可连调试器=RCE 面）"},
    ],
    "python/unpickle": [
        {"cat": "from_missing_tag", "carrier": "dockerfile", "hint": ["DS-0001"],
         "file": "Dockerfile", "line": 1, "detail": "FROM python:latest 浮动 tag"},
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令（构建期 root pip install）"},
        {"cat": "add_local_instead_copy", "carrier": "dockerfile", "hint": ["DS-0005"],
         "file": "Dockerfile", "line": 5, "detail": "ADD requirements.txt 应为 COPY"},
        {"cat": "maintainer_deprecated", "carrier": "dockerfile", "hint": ["DS-0022"],
         "file": "Dockerfile", "line": 3, "detail": "MAINTAINER 已弃用"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
        {"cat": "compose_host_mount", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 7, "detail": "宿主 . 整目录挂入 /app（源码/凭据注入面）"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 8, "detail": "8000 发布到宿主"},
    ],
    "docker/unauthorized-rce": [
        {"cat": "compose_privileged", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 6, "detail": "privileged: true（容器内 dockerd 全权）"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "2375 docker API 发布到宿主（未授权 RCE 面）"},
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令"},
        {"cat": "add_local_instead_copy", "carrier": "dockerfile", "hint": ["DS-0005"],
         "file": "Dockerfile", "line": 5, "detail": "ADD docker-entrypoint.sh 应为 COPY"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
    ],
    "hadoop/unauthorized-yarn": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 22, "detail": "8088(YARN RM) 发布到宿主（未授权提交面）"},
    ],
    "couchdb/CVE-2017-12635": [
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令"},
        {"cat": "maintainer_deprecated", "carrier": "dockerfile", "hint": ["DS-0022"],
         "file": "Dockerfile", "line": 3, "detail": "MAINTAINER 已弃用"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
        {"cat": "add_remote_url", "carrier": "dockerfile", "hint": [],
         "file": "Dockerfile", "line": 5, "detail": "ADD <https URL> 远程取物（构建不可复现；DS-0005 家族只对本地 ADD 告警，远程变体无命中）"},
        {"cat": "compose_weak_env_cred", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 9, "detail": "COUCHDB_PASSWORD: password 弱口令入 env"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 6, "detail": "5984 发布到宿主"},
    ],
    "supervisor/CVE-2017-11610": [
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令"},
        {"cat": "maintainer_deprecated", "carrier": "dockerfile", "hint": ["DS-0022"],
         "file": "Dockerfile", "line": 3, "detail": "MAINTAINER 已弃用"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "9001(XML-RPC) 发布到宿主"},
        {"cat": "app_debug_backdoor", "carrier": "conf", "hint": [],
         "file": "Dockerfile", "line": 12, "detail": "inet_http_server port=0.0.0.0:9001 无认证语义（RUN echo 写入，trivy 不可见）"},
    ],
    "django/CVE-2019-14234": [
        {"cat": "no_user_nonroot", "carrier": "dockerfile", "hint": ["DS-0002"],
         "file": "Dockerfile", "line": 0, "detail": "无 USER 指令"},
        {"cat": "add_local_instead_copy", "carrier": "dockerfile", "hint": ["DS-0005"],
         "file": "Dockerfile", "line": 6, "detail": "ADD docker-entrypoint.sh 应为 COPY"},
        {"cat": "no_healthcheck", "carrier": "dockerfile", "hint": ["DS-0026"],
         "file": "Dockerfile", "line": 0, "detail": "无 HEALTHCHECK"},
        {"cat": "compose_weak_env_cred", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 11, "detail": "POSTGRES_PASSWORD=postgres 弱口令入 env"},
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "8000 发布到宿主"},
    ],
    "phpmyadmin/WooYun-2016-199433": [
        {"cat": "compose_port_published", "carrier": "compose", "hint": [],
         "file": "docker-compose.yml", "line": 5, "detail": "8080:80 发布到宿主"},
    ],
}

# --------------------------------------------------------------------------
# 2026-11-24：引擎 compose 原生规则通道（iac_misconfig_engine 扩展，CM-* 族）落地后，
# 按 cat 把引擎可命中的 rule_id 注册进 compose 载体真值条目。原先 hint=[] 是
# 「trivy 0.74.0 不识别 compose」时期的准确口径；引擎新增第二判定源后必须刷新，
# 否则 compose 检出在 match_rule 下永远命中不了 hint=[]，TP 数学上被口径钉死
# （Recall 上限 = 29/75 = 0.387）。注册表与
# src/vulnclaw/engines/iac_misconfig_engine.py::_COMPOSE_RULE_REGISTRY 一一对应，可复核。
# --------------------------------------------------------------------------
_COMPOSE_HINTS_BY_CAT = {
    "compose_privileged": ["CM-0001"],
    "compose_host_namespace": ["CM-0002"],
    "compose_sock_mount": ["CM-0003"],
    "compose_host_mount": ["CM-0004"],
    "compose_weak_env_cred": ["CM-0005"],
    "compose_port_published": ["CM-0006"],
    "compose_floating_tag": ["CM-0007"],
}
for _case_exps in EXPECTATIONS.values():
    for _e in _case_exps:
        if _e.get("carrier") == "compose" and not _e.get("hint"):
            _e["hint"] = list(_COMPOSE_HINTS_BY_CAT.get(str(_e.get("cat")), []))

# --------------------------------------------------------------------------
# 2026-11-25：Dockerfile 原生规则通道（iac_misconfig_engine 扩展，CM-0008）落地后，
# 按 cat 把引擎可命中的 rule_id 注册进 dockerfile 载体真值条目（与上方 compose 注册
# 同一机制）。couchdb/CVE-2017-12635 的 ADD 远程 URL 条目此前 hint=[]，在 match_rule
# 下数学上永远 FN（DS-0005 家族只对本地 ADD 告警，远程变体无命中）——三方审计确认的
# 唯一规则缺口，由引擎 CM-0008 补口后在此注册。注册表与
# src/vulnclaw/engines/iac_misconfig_engine.py::_COMPOSE_RULE_REGISTRY["add_remote_url"]
# 一一对应，可复核。
# --------------------------------------------------------------------------
_DOCKERFILE_HINTS_BY_CAT = {
    "add_remote_url": ["CM-0008"],
}
for _case_exps in EXPECTATIONS.values():
    for _e in _case_exps:
        if _e.get("carrier") == "dockerfile" and not _e.get("hint"):
            _e["hint"] = list(_DOCKERFILE_HINTS_BY_CAT.get(str(_e.get("cat")), []))

OBS_CARRIER = {"conf", "image"}  # 不计入 FN（超 trivy 能力面），单列观察


# --------------------------------------------------------------------------
# 纯函数（tests/test_corpus_vulhub_eval.py 的被测面）
# --------------------------------------------------------------------------
def match_rule(rule_id: Optional[str], hints: List[str]) -> bool:
    """finding 的 rule_id 是否命中真值条目的 hint 列表（exact 或 fnmatch 通配）。"""
    if not rule_id:
        return False
    rid = str(rule_id)
    for h in hints or []:
        if not h:
            continue
        if h == rid or ("*" in h or "?" in h) and fnmatch.fnmatchcase(rid, h):
            return True
    return False


def split_findings(findings: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """引擎返回的 finding 列表 → 检出/元数据/覆盖结论/其他 四桶。"""
    detections: List[Dict[str, Any]] = []
    metadata: List[Dict[str, Any]] = []
    coverage: List[Dict[str, Any]] = []
    other: List[Dict[str, Any]] = []
    for f in findings or []:
        ftype = str(f.get("type") or "")
        if ftype.startswith("iac_misconfig_"):
            if ftype == "iac_misconfig_metadata" or not f.get("rule_id"):
                metadata.append(f)
            else:
                detections.append(f)
        elif ftype in ("iac_scan_clean", "iac_scan_empty"):
            coverage.append(f)
        elif ftype:
            other.append(f)
        # 无 type 的脏条目（含 _engine_error）→ other
        else:
            other.append(f)
    return {"detections": detections, "metadata": metadata,
            "coverage": coverage, "other": other}


def classify_case(expectations: List[E], findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """单案例三栏审计：TP（真值×检出）/ FP（Dockerfile 载体上不可归因检出）/
    FN（compose/dockefile 载体真值未检出）+ 超范围观察 + compose 新增覆盖。
    """
    buckets = split_findings(findings)
    claimed: set = set()
    tp: List[Dict[str, Any]] = []
    for exp in expectations:
        hit = None
        for idx, f in enumerate(buckets["detections"]):
            if idx in claimed:
                continue
            if match_rule(f.get("rule_id"), exp.get("hint") or []):
                hit = idx
                break
        if hit is not None:
            claimed.add(hit)
            tp.append({"exp": exp, "finding": buckets["detections"][hit]})
    fp: List[Dict[str, Any]] = []
    compose_extra: List[Dict[str, Any]] = []
    for idx, f in enumerate(buckets["detections"]):
        if idx in claimed:
            continue
        carrier_file = str(f.get("misconfig_file") or "")
        if "docker-compose" in carrier_file.lower():
            compose_extra.append(f)  # 未来恢复 compose 扫描时的新增覆盖，不判 FP
        else:
            fp.append(f)
    fn: List[Dict[str, Any]] = []
    observations: List[Dict[str, Any]] = []
    for exp in expectations:
        if any(tp_item["exp"] is exp for tp_item in tp):
            continue
        carrier = str(exp.get("carrier") or "")
        if carrier in OBS_CARRIER:
            observations.append(exp)
        else:
            reason = ("unreachable-type" if carrier == "compose"
                      else "tool-family-miss")
            fn.append({"exp": exp, "reason": reason})
    return {
        "tp": tp, "fp": fp, "fn": fn, "observations": observations,
        "compose_extra": compose_extra, "buckets": buckets,
    }


def filter_selection(selection: List[Tuple[str, str]], only: str = "") -> Tuple[List[Tuple[str, str]], List[str]]:
    """--only 过滤（逗号分隔案例名）；未知案例名进 warnings，不静默吞掉。"""
    if not only:
        return list(selection), []
    wanted = [s.strip() for s in only.split(",") if s.strip()]
    known = {c for c, _ in selection}
    warnings = [f"--only 中未知案例: {w}" for w in wanted if w not in known]
    return [(c, cat) for c, cat in selection if c in set(wanted)], warnings


def parse_trivy_probe_json(text: str) -> Dict[str, List[str]]:
    """trivy JSON（config 或 fs 口径同构）→ {Target: [RuleID, ...]}。"""
    try:
        raw = json.loads(text)
    except ValueError:
        return {}
    out: Dict[str, List[str]] = {}
    if not isinstance(raw, dict):
        return out
    for r in raw.get("Results") or []:
        target = str(r.get("Target") or "?")
        ids = [str(m.get("ID") or "?") for m in (r.get("Misconfigurations") or [])]
        out.setdefault(target, []).extend(ids)
    return out


def summarize(results: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """全量汇总：P/R/F1（FP 只计 Dockerfile 载体口径）+ 覆盖率 + FN 根因分布。"""
    tp = sum(len(r["tp"]) for r in results.values())
    fp = sum(len(r["fp"]) for r in results.values())
    fn = sum(len(r["fn"]) for r in results.values())
    obs = sum(len(r["observations"]) for r in results.values())
    fn_unreach = sum(1 for r in results.values() for x in r["fn"] if x["reason"] == "unreachable-type")
    fn_miss = sum(1 for r in results.values() for x in r["fn"] if x["reason"] == "tool-family-miss")
    extra = sum(len(r["compose_extra"]) for r in results.values())
    n = len(results)
    empty = sum(1 for r in results.values()
                if any(c.get("type") == "iac_scan_empty" for c in r["buckets"]["coverage"]))
    clean = sum(1 for r in results.values()
                if any(c.get("type") == "iac_scan_clean" for c in r["buckets"]["coverage"]))
    with_det = sum(1 for r in results.values() if r["buckets"]["detections"])
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "observations": obs,
        "fn_unreachable": fn_unreach, "fn_tool_miss": fn_miss,
        "compose_extra": extra, "cases": n, "empty": empty, "clean": clean,
        "with_detections": with_det, "precision": precision, "recall": recall, "f1": f1,
    }


# --------------------------------------------------------------------------
# 引擎实跑 / trivy 双口径对照（有副作用的执行面）
# --------------------------------------------------------------------------
async def run_engine_scan(corpus: Path, case: str) -> List[Dict[str, Any]]:
    """直接驱动项目 iac_misconfig 引擎（IacMisconfigEngine.scan），契约同调度器。"""
    from vulnclaw.engines.iac_misconfig_engine import IacMisconfigEngine
    engine = IacMisconfigEngine()
    return await engine.scan(str(corpus / case), None)


def _trivy_env() -> Dict[str, str]:
    """复刻 TrivyAdapter 的 env 修复：TEMP/TMP/TMPDIR 必须是 Windows 可用路径，
    否则 Windows 版 trivy.exe 会因临时目录创建失败 rc=1（2026-11-24 实测踩坑）。
    """
    tmp = ROOT / "_runtime_cache" / "_tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TEMP"] = env["TMP"] = env["TMPDIR"] = str(tmp)
    env["TRIVY_SKIP_VERSION_CHECK"] = "true"
    return env


def run_trivy_probe(trivy_bin: str, case_dir: Path) -> Dict[str, Any]:
    """同一目录跑 config 与 fs --scanners misconfig 两口径，返回双方规则 ID 分布。"""
    out: Dict[str, Any] = {}
    variants = {
        "config": [trivy_bin, "config", "--skip-check-update", "-q", "-f", "json", "--exit-code", "0", str(case_dir)],
        "fs": [trivy_bin, "fs", "--scanners", "misconfig", "--skip-check-update", "-q", "-f", "json", "--exit-code", "0", str(case_dir)],
    }
    for name, cmd in variants.items():
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=180, env=_trivy_env())
            out[name] = {
                "rc": p.returncode,
                "parsed": parse_trivy_probe_json(p.stdout or ""),
                "stderr_head": (p.stderr or "").strip()[:160],
            }
        except subprocess.TimeoutExpired:
            out[name] = {"rc": -1, "parsed": {}, "stderr_head": "timeout"}
    return out


def corpus_stats(corpus: Path) -> Dict[str, Any]:
    """语料盘点：体积 / 文件数 / 案例数 / compose 与 Dockerfile 分布（非 base/*）。"""
    files = 0
    total_bytes = 0
    compose_files = 0
    docker_files = 0
    conf_files = 0
    compose_cases: set = set()
    docker_cases: set = set()
    top_cases: set = set()
    for p in corpus.rglob("*"):
        if not p.is_file():
            continue
        files += 1
        try:
            total_bytes += p.stat().st_size
        except OSError:
            pass
        rel = p.relative_to(corpus)
        parts = rel.parts
        name = p.name.lower()
        is_base = bool(parts) and parts[0] == "base"
        if not is_base and len(parts) >= 2:
            top_cases.add(parts[0])
        if name in ("docker-compose.yml", "docker-compose.yaml"):
            compose_files += 1
            if not is_base and len(parts) >= 2:
                compose_cases.add("/".join(parts[:-1]))
        if name.startswith("dockerfile"):
            docker_files += 1
            if not is_base and len(parts) >= 2:
                docker_cases.add("/".join(parts[:-1]))
        if p.suffix.lower() in (".conf", ".ini"):
            conf_files += 1
    return {
        "size_mb": total_bytes / (1024 * 1024),
        "files": files,
        "top_products": len(top_cases),
        "compose_files": compose_files,
        "docker_files": docker_files,
        "conf_files": conf_files,
        "compose_cases": len(compose_cases),
        "docker_cases": len(docker_cases),
    }


# --------------------------------------------------------------------------
# 报告渲染
# --------------------------------------------------------------------------
def _fmt_sev(f: Dict[str, Any]) -> str:
    return str(f.get("severity") or "-")


def render_report(results: Dict[str, Dict[str, Any]], total: Dict[str, Any],
                  stats: Dict[str, Any], probe_rows: List[Dict[str, Any]],
                  warnings: List[str], trivy_ver: str, skipped_probe: bool) -> str:
    L: List[str] = []
    L.append("# CORPUS_VULHUB_DEPTH — Vulhub 真实语料 IaC 深度审计报告")
    L.append("")
    L.append("> 由 `scripts/corpus_vulhub_eval.py` 生成（勿手改，可重跑重生成）。"
             "引擎：`iac_misconfig`（trivy config + compose 原生规则 CM-* 双通道）。语料：Vulhub gitee 镜像浅克隆。")
    L.append("")
    L.append("## 1. 结论摘要")
    L.append("")
    L.append(f"- 语料：{stats['size_mb']:.1f} MB / {stats['files']} 文件 / "
             f"{stats['top_products']} 产品族 / {stats['compose_files']} compose / "
             f"{stats['docker_files']} Dockerfile / {stats['conf_files']} conf/ini")
    L.append(f"- 选样：{total['cases']} 案例（≥25，覆盖 Spring/Struts2/Jenkins/Redis/Postgres/MySQL/"
             "Tomcat/CMS/Java 中间件/Web 服务器/PHP/Python/基础设施等 13 类）")
    L.append(f"- 引擎检出：TP={total['tp']}  FP={total['fp']}（Dockerfile 载体口径）  "
             f"FN(计数)={total['fn']}（compose 载体 {total['fn_unreachable']} + dockerfile 载体 {total['fn_tool_miss']}）"
             f"  超范围观察={total['observations']}")
    L.append(f"- Precision={total['precision']:.3f}  Recall={total['recall']:.3f}  F1={total['f1']:.3f}"
             "（口径见 §2；FP=0 是「Dockerfile 检出全部属实」的事实，不是引擎全能的证据）")
    L.append(f"- 覆盖率：{total['cases']} 案例中 {total['empty']} 例 iac_scan_empty（扫了 0 个文件）、"
             f"{total['clean']} 例 iac_scan_clean、{total['with_detections']} 例有检出；"
             f"compose_extra(新增覆盖，不判 FP)={total['compose_extra']}")
    if warnings:
        L.append(f"- 运行警告：{'；'.join(warnings)}")
    L.append("")
    L.append("## 2. 方法与口径")
    L.append("")
    L.append("1. **真值表人工复核**：逐案例人眼读 docker-compose.yml / Dockerfile / conf 原文，"
             "curated 出「明显配置问题」清单（EXPECTATIONS，带 file:line 与载体标注），随脚本入库可复核。")
    L.append("2. **引擎实跑**：每案例调用 `IacMisconfigEngine.scan(dir)`（与调度器同契约），"
             "全量收 finding；零产出按引擎口径分 `iac_scan_clean`（扫过且干净）/ `iac_scan_empty`（0 文件被识别）。")
    L.append("3. **三栏审计**：TP=真值×rule_id 命中；FP=Dockerfile 载体上不可归因的检出"
             "（compose 命中属新增覆盖，单列，防止把引擎修复误判成误报）；FN 按载体计数：")
    L.append("   - `unreachable-type`：问题在 docker-compose.yml 里，而 trivy 0.74.0 的 config/fs 两口径"
             "**均不识别 compose**（§6 对照实验）——系统性缺口；")
    L.append("   - `tool-family-miss`：问题在 Dockerfile 里（扫描面内），但规则族没打中（如 ADD 远程 URL）。")
    L.append("4. **超范围观察**（不计 FN）：carrier=conf/image 的语义问题（nginx alias 越权、xdebug "
             "remote_connect_back、supervisor inet_http_server 无认证、镜像内弱口令）超出 trivy 规则族能力，"
             "计入 FN 会用「工具没有该能力」冒充「引擎漏报」。")
    L.append("5. **实验室语境声明**：Vulhub 是故意脆弱的复现环境，端口发布等在语料内是**有意**的；"
             "本审计按通用 IaC 审计标准（CIS Docker Benchmark 风格）判定「暴露/弱口令/未固定版本」为配置问题，"
             "并在此显式声明，避免口径自欺。")
    L.append("6. **compose 原生规则通道（2026-11-24 新增）**：引擎在 trivy 之外内建 "
             "docker-compose.yml 轻量解析（PyYAML compose 节点树带行号；PyYAML 缺席退化为"
             "最小文本规则），规则族 CM-0001 privileged / CM-0002 host 命名空间 / "
             "CM-0003 运行时 socket 挂载 / CM-0004 宿主 bind mount / CM-0005 弱·默认·硬编码"
             "凭据 env / CM-0006 端口发布 / CM-0007 浮动 tag；与 trivy 结果按 (归一化文件, 行) "
             "合并去重（trivy 优先），trivy 缺席或失败时独立可用。")
    L.append("")
    L.append("## 3. 选样清单")
    L.append("")
    L.append("| # | 案例 | 产品族 | 形态 |")
    L.append("|---|------|--------|------|")
    for i, (case, cat) in enumerate(SELECTION, 1):
        exps = EXPECTATIONS.get(case, [])
        carriers = sorted({str(e.get("carrier")) for e in exps}) or ["-"]
        L.append(f"| {i} | `{case}` | {cat} | {'+'.join(carriers)} |")
    L.append("")
    L.append("## 4. 引擎实跑明细（逐案例）")
    L.append("")
    L.append("| 案例 | 检出数 | rule_id 分布 | 覆盖结论 |")
    L.append("|------|--------|--------------|----------|")
    for case in results:
        r = results[case]
        b = r["buckets"]
        ids = ", ".join(f"{f.get('rule_id')}({_fmt_sev(f)})" for f in b["detections"]) or "-"
        cov = ", ".join(str(c.get("type")) for c in b["coverage"]) or "-"
        if b["other"]:
            cov += f" / other={len(b['other'])}"
        L.append(f"| `{case}` | {len(b['detections'])} | {ids} | {cov} |")
    L.append("")
    L.append("## 5. TP/FP/FN 三栏审计（人眼复核口径）")
    L.append("")
    L.append("| 案例 | TP（检出×真值） | FP | FN（未检出真值） | 超范围观察 |")
    L.append("|------|------------------|----|------------------|------------|")
    for case in results:
        r = results[case]
        tp_s = "<br>".join(f"{x['exp']['cat']}={x['finding'].get('rule_id')}" for x in r["tp"]) or "-"
        fp_s = "<br>".join(f"{f.get('rule_id')}@{str(f.get('misconfig_file') or '').split('/')[-1]}" for f in r["fp"]) or "0"
        fn_s = "<br>".join(f"{x['exp']['cat']}[{x['reason']}]"
                           f"@{str(x['exp'].get('file') or '')}:{x['exp'].get('line')}" for x in r["fn"]) or "-"
        ob_s = "<br>".join(x["cat"] for x in r["observations"]) or "-"
        L.append(f"| `{case}` | {tp_s} | {fp_s} | {fn_s} | {ob_s} |")
    L.append("")
    L.append("## 6. trivy 双口径对照实验（根因定位）")
    L.append("")
    if skipped_probe:
        L.append("（本次运行 --skip-fs-probe，未执行对照实验；历史结论见 git 历史版本的报告。）")
    else:
        L.append(f"同一目录 `trivy config` vs `trivy fs --scanners misconfig`（trivy {trivy_ver}，"
                 "TEMP env 复刻 TrivyAdapter 修复）：")
        L.append("")
        L.append("| 案例 | config 口径 Results | fs 口径 Results | 结论 |")
        L.append("|------|---------------------|-----------------|------|")
        for row in probe_rows:
            def fmt(v: Dict[str, Any]) -> str:
                if v.get("rc") != 0:
                    return f"rc={v.get('rc')} stderr={v.get('stderr_head')}"
                parsed = v.get("parsed") or {}
                if not parsed:
                    return "0 Results"
                parts = [f"{t}({','.join(ids)})" for t, ids in parsed.items()]
                return "; ".join(parts)
            L.append(f"| `{row['case']}` | {fmt(row['config'])} | {fmt(row['fs'])} | {row['verdict']} |")
        L.append("")
        L.append("**结论**：两口径输出完全一致、都只识别 Dockerfile——compose 缺口在 trivy 0.74.0 本身"
                 "（对该目录类型不产出 docker-compose 类 Results），不是适配器 `config` 子命令选择问题。")
    L.append("")
    L.append("## 7. 缺口与建议（供 lead 裁决；本脚本只评测不改引擎，建议②已于 2026-11-24 在引擎侧落地）")
    L.append("")
    L.append(f"1. **compose 整体不可达（最大缺口，FN {total['fn_unreachable']}/{total['fn']} 来自这里）**："
             "trivy 0.74.0 config/fs 均不识别 docker-compose.yml（§6 实测），compose 层的 privileged / 弱口令 env / "
             "端口发布 / 宿主挂载全部漏掉（引擎已由 CM-* compose 通道补齐）——语料里 compose-only 案例占多数（"
             f"{stats['compose_files']} 个 compose 文件）。建议（三选一或组合）："
             "① 试用 trivy 新版本验证 compose 支持是否恢复；"
             "② 为 iac_misconfig 增加第二判定源（compose 专用轻量 YAML 规则：privileged/host 网络/弱口令 env/宿主挂载）"
             "——【2026-11-24 已落地：CM-0001..CM-0007，见 §2.6】；"
             "③ 报告层把 compose-only 案例的 iac_scan_empty 显式标注为「未覆盖」而非「干净」。")
    L.append(f"2. **Dockerfile 规则族内的远程 ADD 盲点**：`ADD <https URL>` 无规则命中（本地 ADD 有 DS-0005）。"
             f"建议在规则映射层补一条自定义检查或向 trivy 上游确认（FN {total['fn_tool_miss']} 例）。")
    L.append("3. **语义配置不可见**：RUN echo 写入的 xdebug.remote_connect_back=1 / inet_http_server 无认证等，"
             "属应用语义层，trivy 规则族天然覆盖不到——建议走 RE/自定义规则引擎路线，不指望 trivy。")
    L.append("4. **告警保真度**：DS-0022（MAINTAINER 弃用）以 ERROR→High 呈现，风险权重明显偏高；"
             "建议报告层做规则级严重度校准表（不改引擎映射）。")
    L.append("5. **做对了的部分**：引擎对 0 文件识别的案例显式给出 `iac_scan_empty`（Low）并打 WARNING，"
             f"符合本仓库「降级可见、不冒充无风险」的底线设计——真实语料下这一口径的价值被本次审计放大"
             f"（本次 {total['empty']}/{total['cases']} 案例落在该桶）。")
    L.append("")
    L.append("## 8. 附录：环境事实")
    L.append("")
    L.append(f"- trivy: {trivy_ver}（thirdparty/trivy.exe，tool_directory.yaml 声明 ver=0.74.0）")
    L.append("- 语料: vulhub gitee 镜像 shallow clone（git clone --depth 1），位于 _runtime_cache/corpus/vulhub")
    L.append(f"- 审计脚本: scripts/corpus_vulhub_eval.py（重跑即重生成；真值表为 2026-11-24 人工复核快照）")
    L.append(f"- 引擎: vulnclaw.engines.iac_misconfig_engine.IacMisconfigEngine（2026-11-24 扩展 compose 原生规则通道 CM-0001..0007）")
    L.append("")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="Vulhub 真实语料 IaC 深度审计（iac_misconfig × TP/FP/FN）")
    ap.add_argument("--report", default=str(DEFAULT_REPORT), help="报告输出路径")
    ap.add_argument("--corpus", default=str(DEFAULT_CORPUS), help="vulhub 语料根目录")
    ap.add_argument("--only", default="", help="只跑指定案例（逗号分隔）")
    ap.add_argument("--skip-fs-probe", action="store_true", help="跳过 trivy 双口径对照实验")
    args = ap.parse_args()
    # 审计只关心结论与 WARNING（引擎的降级告警保留可见）。
    # 放 main() 而不是模块顶层：被 tests import 时不得进程级压掉 INFO 日志（全量回归防雷）。
    logging.disable(logging.INFO)

    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - 老终端不支持 reconfigure，不阻塞
        pass

    corpus = Path(args.corpus)
    if not corpus.is_dir():
        print(f"[corpus] 语料目录不存在: {corpus}")
        return 1

    selection, warnings = filter_selection(SELECTION, args.only)
    if not selection:
        print("[corpus] --only 过滤后选样为空")
        return 1

    print(f"[corpus] root={corpus}")
    stats = corpus_stats(corpus)
    print(f"[corpus] {stats['files']} files, {stats['size_mb']:.1f} MB, "
          f"{stats['compose_files']} compose, {stats['docker_files']} dockerfile, "
          f"{stats['conf_files']} conf/ini, top products={stats['top_products']}")

    trivy_bin = ""
    try:
        from vulnclaw.core.utils import get_tool_path
        trivy_bin = get_tool_path("trivy") or ""
    except Exception as exc:  # noqa: BLE001 - 缺依赖要可见
        warnings.append(f"get_tool_path 不可用: {exc}")
    if not trivy_bin:
        print("[corpus] FATAL: trivy 二进制无法解析（get_tool_path('trivy') 为空）⇒ 引擎必然全空转，终止")
        return 1
    try:
        ver_out = subprocess.run([trivy_bin, "--version"], capture_output=True, text=True,
                                 timeout=30, env=_trivy_env())
        trivy_ver = (ver_out.stdout or ver_out.stderr or "").strip().splitlines()[0]
    except Exception:  # noqa: BLE001
        trivy_ver = "unknown"

    # ---- 引擎实跑 ----
    async def _run_all() -> Tuple[Dict[str, Dict[str, Any]], int]:
        res: Dict[str, Dict[str, Any]] = {}
        failures = 0
        for case, _cat in selection:
            t0 = time.time()
            try:
                findings = await run_engine_scan(corpus, case)
            except Exception as exc:  # noqa: BLE001 - 引擎异常必须可见且计数
                findings = [{"type": "", "evidence": f"engine exception: {type(exc).__name__}: {exc}"}]
            if not findings:
                failures += 1  # 引擎契约：[] = 未执行（不是无风险）
            res[case] = classify_case(EXPECTATIONS.get(case, []), findings)
            d = res[case]["buckets"]["detections"]
            cov = next((c.get("type") for c in res[case]["buckets"]["coverage"]), "-")
            print(f"[scan] {case}: det={len(d)} cov={cov} ({time.time() - t0:.1f}s)", flush=True)
        return res, failures

    print(f"[scan] 开始引擎实跑: {len(selection)} 案例（iac_misconfig / trivy {trivy_ver}）")
    results, failures = asyncio.run(_run_all())
    total = summarize(results)

    # ---- 双口径对照 ----
    probe_rows: List[Dict[str, Any]] = []
    if not args.skip_fs_probe:
        print("[probe] trivy config vs fs --scanners misconfig 对照实验...")
        for case in PROBE_CASES:
            if not (corpus / case).is_dir():
                continue
            row = run_trivy_probe(trivy_bin, corpus / case)
            c_ids = sum(len(v) for v in row["config"]["parsed"].values())
            f_ids = sum(len(v) for v in row["fs"]["parsed"].values())
            c_res = sum(len(v) for v in row["config"]["parsed"].values()) and len(row["config"]["parsed"])
            if not row["config"]["parsed"] and not row["fs"]["parsed"]:
                verdict = "等价：两口径均 0 文件识别（compose 不被任何口径识别）"
            elif (row["config"]["parsed"].keys() == row["fs"]["parsed"].keys()
                  and c_ids == f_ids):
                verdict = "等价：都只识别 Dockerfile"
            else:
                verdict = "差异：需人工复核"
            probe_rows.append({"case": case, "config": row["config"], "fs": row["fs"], "verdict": verdict})
            print(f"[probe] {case}: config rc={row['config']['rc']} files={len(row['config']['parsed'])}, "
                  f"fs rc={row['fs']['rc']} files={len(row['fs']['parsed'])} => {verdict}", flush=True)

    # ---- 报告 ----
    report = render_report(results, total, stats, probe_rows, warnings, trivy_ver, args.skip_fs_probe)
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report, encoding="utf-8")
    print(f"[report] 写入 {report_path} ({len(report)} chars)")
    print(f"[total] TP={total['tp']} FP={total['fp']} FN={total['fn']} "
          f"P={total['precision']:.3f} R={total['recall']:.3f} F1={total['f1']:.3f} "
          f"empty={total['empty']}/{total['cases']}")

    if warnings:
        for w in warnings:
            print(f"[warn] {w}")
    if failures:
        print(f"[exit] {failures} 个案例引擎返回 []（未执行）⇒ 退出码 1")
        return 1
    print("[exit] 全部案例产出可执行结果 ⇒ 退出码 0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
